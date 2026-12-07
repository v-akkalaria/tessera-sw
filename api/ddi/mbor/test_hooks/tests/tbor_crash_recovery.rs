// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Crash-recovery integration tests for a TBOR partition.
//!
//! Each test provisions the partition through TBOR to one lifecycle stage
//! (`Enabled`, `Initializing` after `PartInit`, or `Initialized` after
//! `PartFinal`), injects a crash with the test-hook
//! [`DdiTestAction::TriggerCrash`](tsra_ddi_mbor_test_hooks::DdiTestAction),
//! waits for the firmware and driver to recover, and then checks the
//! partition is `Enabled` with its identity kept and can be provisioned again.
//!
//! Behaviour on this firmware:
//! - Requires a device (PF or VF); the socket simulator is skipped.
//! - Reads the firmware's test capabilities first. With Tessera test hooks
//!   the crash path runs; without them `TriggerCrash` must return exactly
//!   [`DdiStatus::UnsupportedCmd`] (a production image), and the case ends
//!   there. Firmware that predates the capability query is skipped.
//! - The crash is sent as an MBOR `TestAction` on a TBOR CU session, through
//!   the same device handle that owns that session.
//! - Holds the test-hook suite's cross-process lock, so it never resets or
//!   crashes the device under another test-hook binary.
//! - A failure fails only its own test; cleanup of an injected crash is
//!   attempted first.

#![allow(clippy::unwrap_used)]

mod common;

use std::cell::Cell;
use std::panic::AssertUnwindSafe;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use common::HardwareTestLock;
use test_with_tracing::test;
use tsra_ddi::DdiError;
use tsra_ddi::DriverError;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::helper_test_capabilities;
use tsra_ddi_mbor_test_hooks::DdiTestActionCrashReqInfo;
use tsra_ddi_mbor_test_hooks::DdiTestActionCrashType;
use tsra_ddi_mbor_test_hooks::DdiTestActionSocCpuId;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::TEST_CAP_TSRA_TEST_HOOKS;
use tsra_ddi_mbor_types::DdiStatus;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_co;
use tsra_ddi_tbor_test_harness::bootstrap_rotated_cu;
use tsra_ddi_tbor_test_harness::x509_fixture::pta_pub_from_csr;
use tsra_ddi_tbor_test_harness::x509_fixture::PotaFixture;
use tsra_ddi_tbor_test_harness::SessionHandshake;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::TestPolicy;
use tsra_ddi_tbor_test_harness::ROTATED_CO_PSK;
use tsra_ddi_tbor_test_harness::ROTATED_CU_PSK;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborPartInfoResp;
use tsra_ddi_tbor_types::TborSessionClosePlainReq;
use tsra_ddi_tbor_types::MACH_SEED_LEN;
use tsra_ddi_tbor_types::POLICY_THUMBPRINT_LEN;

/// Time to leave the driver alone after the crash, so no command is sent
/// while its health monitor runs the Level-2 abort.
const RECOVERY_SETTLE: Duration = Duration::from_secs(10);

/// Upper bound on the whole recovery, generous for slow or busy hosts.
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(120);

/// `HsmPartState::Enabled` wire discriminant.
const PART_STATE_ENABLED: u8 = 2;

/// `HsmPartState::Initializing` wire discriminant.
const PART_STATE_INITIALIZING: u8 = 4;

/// `HsmPartState::Initialized` wire discriminant.
const PART_STATE_INITIALIZED: u8 = 5;

/// Filler SATA thumbprint; this test never verifies a sealing key.
const FILLER_SATA_THUMBPRINT: [u8; POLICY_THUMBPRINT_LEN] = [0x20; POLICY_THUMBPRINT_LEN];

fn mach_seed() -> [u8; MACH_SEED_LEN] {
    core::array::from_fn(|i| 0x40 + i as u8)
}

/// Partition policy bound to `pota`'s public key.
fn part_policy(pota: &PotaFixture) -> Vec<u8> {
    TestPolicy::new(pota.spki_thumbprint(), FILLER_SATA_THUMBPRINT)
        .with_info(&[0xAB; 64])
        .encode()
}

fn part_info(ctx: &TestCtx, context: &str) -> TborPartInfoResp {
    let info = ctx.tbor(&TborPartInfoReq::new());
    assert!(info.is_ok(), "{context}: PartInfo failed: {info:?}");
    info.unwrap()
}

/// Lifecycle stage the partition is provisioned to before the crash.
#[derive(Clone, Copy, Debug)]
enum Stage {
    /// No TBOR provisioning: `Enabled`.
    Enabled,
    /// `PartInit` only: `Initializing`.
    PartInit,
    /// `PartInit` and `PartFinal`: `Initialized`.
    PartFinal,
}

/// Provision the partition to `stage` on the CO `session`, leaving it in the
/// matching state.
fn provision_partition(
    ctx: &TestCtx,
    session: &SessionHandshake,
    pota: &PotaFixture,
    stage: Stage,
    context: &str,
) {
    let expected = match stage {
        Stage::Enabled => PART_STATE_ENABLED,
        Stage::PartInit | Stage::PartFinal => {
            let policy = part_policy(pota);
            let init = ctx.part_init(session, &mach_seed(), &policy);
            assert!(init.is_ok(), "{context}: PartInit failed: {init:?}");
            if let Stage::PartFinal = stage {
                let chain = pota.chain_for(&pta_pub_from_csr(&init.unwrap().pta_csr));
                let fin = ctx.part_final(session, &policy, &[], &chain.der_items());
                assert!(fin.is_ok(), "{context}: PartFinal failed: {fin:?}");
                PART_STATE_INITIALIZED
            } else {
                PART_STATE_INITIALIZING
            }
        }
    };
    assert_eq!(
        part_info(ctx, context).part_state,
        expected,
        "{context}: unexpected partition state after provisioning to {stage:?}",
    );
}

/// Wait for the host's recovery (Disable then Enable) to finish.
///
/// Until it does, `PartInfo` fails: it derives the identity public key from
/// the vault, which the crash erased, and only Enable re-imports the key.
/// So a successful `PartInfo` reporting `Enabled` marks the end of recovery,
/// even when the partition was already `Enabled` before the crash.
fn wait_for_recovery(ctx: &TestCtx) -> TborPartInfoResp {
    let result = poll_recovered(ctx);
    assert!(result.is_ok(), "{}", result.unwrap_err());
    result.unwrap()
}

/// Non-panicking body of [`wait_for_recovery`], also used by cleanup.
fn poll_recovered(ctx: &TestCtx) -> Result<TborPartInfoResp, String> {
    let start = Instant::now();
    thread::sleep(RECOVERY_SETTLE);
    loop {
        let info = ctx.tbor(&TborPartInfoReq::new());
        if let Ok(info) = &info {
            if info.part_state == PART_STATE_ENABLED {
                return Ok(*info);
            }
        }
        if start.elapsed() >= RECOVERY_TIMEOUT {
            return Err(format!(
                "partition not recovered after {RECOVERY_TIMEOUT:?}; last PartInfo: {info:?}"
            ));
        }
        thread::sleep(Duration::from_secs(1));
    }
}

/// Crash the Admin core with the partition provisioned to `stage`, then
/// confirm it recovers to `Enabled` with the same identity, and that the host
/// can provision it again and open CO and CU sessions.
///
/// Runs the test body under `catch_unwind`, attempts cleanup of an injected
/// crash, then re-raises the original failure. Not cleaned up here:
/// - Bootstrap sessions: closed by their `SessionGuard` on unwind; a pending
///   handshake is released by the next test's NSSR.
/// - Open CO/CU sessions: the next test opens fresh ones after its NSSR.
/// - A device that does not recover: later tests fail for that reason.
fn crash_and_recover(stage: Stage) {
    if tsra_ddi::sock_selected() {
        println!("Skipped TBOR crash test on the socket simulator.");
        return;
    }
    let _hardware_test_lock = HardwareTestLock::acquire();
    let ctx = TestCtx::new();

    // CU session that may carry a crash; set before `TriggerCrash` is sent.
    let crashed_cu = Cell::new(None);

    let result = std::panic::catch_unwind(AssertUnwindSafe(|| {
        crash_and_recover_body(&ctx, stage, &crashed_cu);
    }));

    // Cleanup: wait for recovery, then release the crashed CU slot. Failures
    // are reported, not raised, so the original failure is kept.
    if let Some(id) = crashed_cu.get() {
        match poll_recovered(&ctx) {
            Err(e) => eprintln!("cleanup: {e}; crashed CU {id} not released"),
            Ok(_) => {
                let close = ctx.tbor(&TborSessionClosePlainReq { session_id: id });
                if close.is_err() {
                    eprintln!("cleanup: crashed CU {id} close failed: {close:?}");
                }
            }
        }
    }

    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

/// The checks of [`crash_and_recover`].
fn crash_and_recover_body(ctx: &TestCtx, stage: Stage, crashed_cu: &Cell<Option<u16>>) {
    // Provision through TBOR with a rotated CO session. The driver allows one
    // open session per file handle, so close CO before opening the CU session
    // used to inject the crash.
    let pota = PotaFixture::generate();
    let co = bootstrap_rotated_co(ctx, &ROTATED_CO_PSK);
    provision_partition(ctx, &co, &pota, stage, "before crash");
    let before = part_info(ctx, "before crash");
    let close = ctx.session_close(co.session_id);
    assert!(
        close.is_ok(),
        "before crash: CO session close failed: {close:?}"
    );
    let cu = bootstrap_rotated_cu(ctx, &ROTATED_CU_PSK);

    // Read the test capabilities on the CU session (an in-session command).
    let caps = helper_test_capabilities(ctx.dev(), cu.session_id);
    if let Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd)) = &caps {
        println!("Firmware has no test-capability query; skipping.");
        let close = ctx.session_close(cu.session_id);
        assert!(close.is_ok(), "skip: CU session close failed: {close:?}");
        return;
    }
    assert!(caps.is_ok(), "TestCapabilities failed: {caps:?}");
    let has_test_hooks = caps.unwrap() & TEST_CAP_TSRA_TEST_HOOKS != 0;

    // Inject the crash through the handle that owns the CU session.
    if has_test_hooks {
        crashed_cu.set(Some(cu.session_id));
    }
    let resp = helper_test_action_cmd(
        ctx.dev(),
        cu.session_id,
        TestActionRequest::TriggerCrash(DdiTestActionCrashReqInfo {
            crash_type: DdiTestActionCrashType::HardFault,
            cpu_id: DdiTestActionSocCpuId::Admin,
        }),
    );
    if !has_test_hooks {
        // A production image must refuse the test action, and nothing else.
        println!("Firmware has no test hooks; TriggerCrash returned {resp:?}");
        assert!(
            matches!(resp, Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd))),
            "without test hooks TriggerCrash must return UnsupportedCmd: {resp:?}"
        );
        let close = ctx.session_close(cu.session_id);
        assert!(close.is_ok(), "CU session close failed: {close:?}");
        return;
    }
    // A real crash resets the device, so the driver aborts the IO. Any other
    // result means the crash was not injected.
    println!("TriggerCrash returned {resp:?}");
    assert!(
        matches!(resp, Err(DdiError::DriverError(DriverError::IoAborted))),
        "TriggerCrash must abort the IO: {resp:?}"
    );

    // The partition must be back to Enabled, ready to be provisioned again,
    // with its identity kept.
    let after = wait_for_recovery(ctx);
    assert_eq!(
        after.pid, before.pid,
        "after recovery: partition ID must be unchanged"
    );
    assert_eq!(
        after.pid_pub_key, before.pid_pub_key,
        "after recovery: partition identity key must be unchanged",
    );

    // Recovery's Disable leaves the crashed CU slot renegotiating, which
    // keeps it reserved across NSSR; release it with the plaintext close
    // (a protected close is rejected for a renegotiating slot).
    let close = ctx.tbor(&TborSessionClosePlainReq {
        session_id: cu.session_id,
    });
    assert!(
        close.is_ok(),
        "after recovery: crashed CU session close failed: {close:?}"
    );
    crashed_cu.set(None);

    let chain_info = ctx.cert_chain_info();
    assert!(
        chain_info.is_ok(),
        "after recovery: GetCertChainInfo failed"
    );

    // Repeat the full host provisioning flow on the recovered partition. The
    // driver allows one open session per file handle, so close CO before
    // opening CU.
    let co = bootstrap_rotated_co(ctx, &ROTATED_CO_PSK);
    provision_partition(ctx, &co, &pota, Stage::PartFinal, "after recovery");
    let close = ctx.session_close(co.session_id);
    assert!(
        close.is_ok(),
        "after recovery: CO session close failed: {close:?}"
    );

    let cu = bootstrap_rotated_cu(ctx, &ROTATED_CU_PSK);
    let close = ctx.session_close(cu.session_id);
    assert!(
        close.is_ok(),
        "after recovery: CU session close failed: {close:?}"
    );
}

/// Crash on an `Enabled` partition (no TBOR provisioning).
#[test]
fn test_tbor_crash_recovery_hard_fault_admin_enabled() {
    crash_and_recover(Stage::Enabled);
}

/// Crash on an `Initializing` partition (after `PartInit`).
#[test]
fn test_tbor_crash_recovery_hard_fault_admin_after_part_init() {
    crash_and_recover(Stage::PartInit);
}

/// Crash on an `Initialized` partition (after `PartFinal`).
#[test]
fn test_tbor_crash_recovery_hard_fault_admin_after_part_final() {
    crash_and_recover(Stage::PartFinal);
}
