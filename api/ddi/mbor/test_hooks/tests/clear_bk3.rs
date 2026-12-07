// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ClearBk3 validation against a physical device.
//!
//! Run after secure BK3 provisioning/sealing on a dedicated test device.
//! ClearBk3 zeroizes BK_BOOT, sealed BK3 and the derived session key, and
//! resets provisioning. The next init regenerates BK_BOOT without reallocating.
//! `TestCapabilities` selects the expectation: an image with FIPS validation
//! hooks must clear BK3; any other image must refuse with `UnsupportedCmd`
//! and leave BK3 untouched.

#![allow(clippy::unwrap_used)]

mod common;

use common::common_cleanup;
use common::common_setup;
use common::ddi_dev_test;
use common::helper_common_establish_credential_no_unwrap;
use common::helper_get_sealed_bk3;
use common::provision_mock_secure_bk3;
use common::TEST_CRED_ID;
use common::TEST_CRED_PIN;
use test_with_tracing::test;
use tsra_ddi::DdiError;
use tsra_ddi_mbor_test_hooks::helper_test_action_cmd;
use tsra_ddi_mbor_test_hooks::helper_test_capabilities;
use tsra_ddi_mbor_test_hooks::TestActionRequest;
use tsra_ddi_mbor_test_hooks::DDI_OP_TEST_ACTION;
use tsra_ddi_mbor_test_hooks::TEST_CAP_FIPS_VALIDATION_HOOKS;
use tsra_ddi_mbor_types::DdiStatus;

/// Requires mock sealing; TPM-backed provisioning is not supported.
#[test]
fn test_clear_bk3() {
    if std::env::var_os("TSRA_USE_TPM").is_some() {
        eprintln!("Skipping ClearBk3: this test requires mock sealing");
        return;
    }
    ddi_dev_test(
        common_setup,
        common_cleanup,
        |dev, ddi, path, session_id| {
            let before = helper_get_sealed_bk3(dev).expect("BK3 must be provisioned and sealed");
            assert!(!before.data.sealed_bk3.is_empty());

            let caps = helper_test_capabilities(dev, session_id);
            if let Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd)) = &caps {
                println!("Firmware has no test-capability query; skipping.");
                return;
            }
            assert!(caps.is_ok(), "TestCapabilities failed: {caps:?}");
            let has_fips_hooks = caps.unwrap() & TEST_CAP_FIPS_VALIDATION_HOOKS != 0;

            let resp = helper_test_action_cmd(dev, session_id, TestActionRequest::ClearBk3);
            if !has_fips_hooks {
                // Any other image must refuse the action and keep BK3.
                println!("Firmware has no FIPS validation hooks; ClearBk3 returned {resp:?}");
                assert!(
                    matches!(resp, Err(DdiError::DdiStatus(DdiStatus::UnsupportedCmd))),
                    "without FIPS validation hooks ClearBk3 must return UnsupportedCmd: {resp:?}"
                );
                let after = helper_get_sealed_bk3(dev).expect("BK3 must remain sealed");
                assert_eq!(
                    after.data.sealed_bk3.as_slice(),
                    before.data.sealed_bk3.as_slice()
                );
                return;
            }
            let resp = resp.expect("ClearBk3");
            assert_eq!(resp.hdr.op, DDI_OP_TEST_ACTION);
            assert_eq!(resp.hdr.sess_id, Some(session_id));
            assert_eq!(resp.hdr.status, DdiStatus::Success);
            assert!(resp.data.result.is_none());

            assert!(matches!(
                helper_get_sealed_bk3(dev),
                Err(DdiError::DdiStatus(DdiStatus::Bk3NotSecurelyProvisioned))
            ));
            // Clear retains the active credential; NSSR removes it while
            // preserving the allocation and cleared state until the next init.
            common_cleanup(dev, ddi, path, Some(session_id));
            provision_mock_secure_bk3(dev);
            helper_common_establish_credential_no_unwrap(dev, TEST_CRED_ID, TEST_CRED_PIN)
                .expect("establish with reprovisioned BK3");
        },
    );
}
