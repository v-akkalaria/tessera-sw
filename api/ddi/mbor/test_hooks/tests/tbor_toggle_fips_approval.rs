// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! TBOR approval-indicator validation for the firmware-approval toggle.
//!
//! TBOR `PartInfo`, `GetCertChainInfo` and `GetCertificate` report firmware
//! approval in the response header, independently of MBOR BK3 provisioning,
//! so no BK3 setup is needed. `ApiRev` always reports unapproved.
//!
//! Behaviour on this firmware:
//! - Requires a device (PF or VF); the socket simulator is skipped.
//! - Reads the firmware's test capabilities first. With FIPS validation hooks
//!   the toggle must flip the indicators and the second toggle must restore
//!   them; without them `ToggleFipsApprovedState` must return exactly
//!   [`DdiStatus::UnsupportedCmd`] and leave the indicators unchanged.
//!   Firmware that predates the capability query is skipped.
//! - The toggle is sent as an MBOR `TestAction` on a TBOR CU session, through
//!   the same device handle that owns that session.
//! - Holds the test-hook suite's cross-process lock.

#![allow(clippy::unwrap_used)]

mod common;

use common::HardwareTestLock;
use test_with_tracing::test;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::helper_test_capabilities;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::DDI_OP_TEST_ACTION;
use tsra_ddi_mbor_test_hooks::TEST_CAP_FIPS_VALIDATION_HOOKS;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_cu;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::ROTATED_CU_PSK;
use tsra_ddi_tbor_types::codec;
use tsra_ddi_tbor_types::TborApiRevReq;
use tsra_ddi_tbor_types::TborGetCertChainInfoReq;
use tsra_ddi_tbor_types::TborGetCertReq;
use tsra_ddi_tbor_types::TborOpReq;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborResp;
use tsra_ddi_tbor_types::TborRespSessionId;

/// Certificate chain slot read by the certificate services.
const CERT_SLOT: u8 = 0;

// Typed decoding drops the response header; keep its approval flag.
struct WithApproval<R>(R);

struct ApprovalResponse<R> {
    body: R,
    approved: bool,
}

impl<R: TborOpReq> TborOpReq for WithApproval<R> {
    const OPCODE: u8 = R::OPCODE;
    type OpResp = ApprovalResponse<R::OpResp>;

    fn encode_request<'b>(
        &self,
        buf: &'b mut [u8],
        api_rev: (u16, u16),
    ) -> Result<&'b [u8], codec::EncodeError> {
        self.0.encode_request(buf, api_rev)
    }
}

impl<R: TborResp> TborResp for ApprovalResponse<R> {
    const FIELD_TOC_COUNT: usize = R::FIELD_TOC_COUNT;

    fn decode_response(buf: &[u8]) -> Result<Self, codec::DecodeError> {
        Ok(Self {
            body: R::decode_response(buf)?,
            approved: codec::ResponseView::parse(buf)?.fips_approved(),
        })
    }
}

impl<R: TborRespSessionId> TborRespSessionId for ApprovalResponse<R> {
    fn resp_session_id(&self) -> Option<u16> {
        self.body.resp_session_id()
    }
}

fn approval(ctx: &TestCtx, req: impl TborOpReq) -> Result<bool, DdiError> {
    Ok(ctx.tbor(&WithApproval(req))?.approved)
}

#[derive(Debug, PartialEq, Eq)]
struct Indicators {
    part_info: bool,
    cert_chain_info: bool,
    certificate: bool,
    api_rev: bool,
}

impl Indicators {
    fn read(ctx: &TestCtx) -> Result<Self, DdiError> {
        Ok(Self {
            part_info: approval(ctx, TborPartInfoReq::new())?,
            cert_chain_info: approval(ctx, TborGetCertChainInfoReq::new(CERT_SLOT))?,
            certificate: approval(ctx, TborGetCertReq::new(CERT_SLOT, 0))?,
            api_rev: approval(ctx, TborApiRevReq::new())?,
        })
    }

    fn expected(approved: bool) -> Self {
        Self {
            part_info: approved,
            cert_chain_info: approved,
            certificate: approved,
            api_rev: false,
        }
    }
}

#[test]
fn test_tbor_toggle_fips_approved_state() {
    if tsra_ddi::sock_selected() {
        println!("Skipped TBOR approval toggle test on the socket simulator.");
        return;
    }
    let _hardware_test_lock = HardwareTestLock::acquire();
    let ctx = TestCtx::new();

    let baseline = Indicators::read(&ctx).expect("read baseline indicators");
    let approved = baseline.part_info;
    println!("baseline: {baseline:?}");
    assert_eq!(baseline, Indicators::expected(approved));

    let cu = bootstrap_rotated_cu(&ctx, &ROTATED_CU_PSK);

    // Read the test capabilities on the CU session (an in-session command).
    let caps = helper_test_capabilities(ctx.dev(), cu.session_id);
    if let Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd)) = &caps {
        println!("Firmware has no test-capability query; skipping.");
        let close = ctx.session_close(cu.session_id);
        assert!(close.is_ok(), "skip: CU session close failed: {close:?}");
        return;
    }
    assert!(caps.is_ok(), "TestCapabilities failed: {caps:?}");
    let has_fips_hooks = caps.unwrap() & TEST_CAP_FIPS_VALIDATION_HOOKS != 0;

    let toggled = helper_test_action_cmd(
        ctx.dev(),
        cu.session_id,
        TestActionRequest::ToggleFipsApprovedState,
    );
    if !has_fips_hooks {
        // Any other image must refuse the action and keep approval unchanged.
        println!("Firmware has no FIPS validation hooks; toggle returned {toggled:?}");
        assert!(
            matches!(toggled, Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd))),
            "without FIPS validation hooks the toggle must return UnsupportedCmd: {toggled:?}"
        );
        let after = Indicators::read(&ctx).expect("read indicators after refused toggle");
        assert_eq!(after, baseline);
        let close = ctx.session_close(cu.session_id);
        assert!(close.is_ok(), "CU session close failed: {close:?}");
        return;
    }
    let toggled = toggled.expect("ToggleFipsApprovedState");

    // Restore the firmware state even if the intermediate read failed.
    let during = Indicators::read(&ctx);
    let restored = helper_test_action_cmd(
        ctx.dev(),
        cu.session_id,
        TestActionRequest::ToggleFipsApprovedState,
    )
    .expect("restore firmware approval");
    let after = Indicators::read(&ctx).expect("read restored indicators");

    for reply in [toggled, restored] {
        assert_eq!(reply.hdr.op, DDI_OP_TEST_ACTION);
        assert_eq!(reply.hdr.sess_id, Some(cu.session_id));
        assert_eq!(reply.hdr.status, DdiStatus::Success);
        assert!(!reply.hdr.fips_approved);
        assert!(reply.data.result.is_none());
    }
    let during = during.expect("read indicators after toggle");
    println!("toggled: {during:?}\nrestored: {after:?}");
    assert_eq!(during, Indicators::expected(!approved));
    assert_eq!(after, baseline);

    let close = ctx.session_close(cu.session_id);
    assert!(close.is_ok(), "CU session close failed: {close:?}");
}
