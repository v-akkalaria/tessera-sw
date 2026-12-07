// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![no_main]

#[path = "../../common.rs"]
mod common;

use std::sync::atomic::*;

use arbitrary::Arbitrary;
use common::*;
use libfuzzer_sys::fuzz_target;
use rand::rngs::StdRng;
use rand::*;
use tsra_ddi::*;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_helpers::*;
use tsra_ddi_mbor_types::*;

/// Fuzz input for RSA Mod Exp DDI op.
#[derive(Arbitrary, Debug)]
pub struct FuzzInput {
    /// Seed for deterministic random generation
    pub rand_seed: u64,
    /// If `true`, the fuzz test will generate a valid RSA key for modular exponentiation
    pub use_valid_key_id: bool,
    /// Specifies the availability property of the RSA key created during the test
    pub key_availability: DdiKeyAvailability,
    /// Size of the RSA key to generate
    pub key_size: RsaKeySize,
    /// A fuzzed `DdiRsaModExpReq` structure (used for fields except `y`)
    pub cmdreq_data: DdiRsaModExpReq,
}

fuzz_target!(|input: FuzzInput| {
    fuzz_ddi_rsa_mod_exp(input);
});

pub fn fuzz_ddi_rsa_mod_exp(input: FuzzInput) {
    let ddi = DdiTest::default();
    let dev_infos = ddi.dev_info_list();
    if dev_infos.is_empty() {
        panic!("No devices found");
    }

    let mut dev = ddi
        .open_dev(&dev_infos[0].path)
        .expect("Failed to open device");

    cleanup(&ddi, &dev_infos[0].path, None);
    helper_common_establish_credential(&mut dev, TEST_CRED_ID, TEST_CRED_PIN);

    let sess_id = match helper_common_open_session(&mut dev) {
        Ok(id) => id,
        Err(err) => {
            panic!("Could not open session: {}", err);
        }
    };

    let cmdreq_data = input.cmdreq_data;
    let rev = Some(DdiApiRev { major: 1, minor: 0 });
    let mut key_id = cmdreq_data.key_id;
    let key_size = input.key_size as usize;

    if input.use_valid_key_id {
        let key_usage = match cmdreq_data.op_type {
            DdiRsaOpType::Sign => DdiKeyUsage::SignVerify,
            _ => DdiKeyUsage::EncryptDecrypt,
        };
        let key_resp = import_rsa_key(
            &dev,
            sess_id,
            key_usage,
            input.key_availability,
            rev,
            key_size as u16,
        );

        key_id = match key_resp {
            Some(id) => id,
            None => {
                panic!("Could not get rsa key ID");
            }
        };
    }
    debug_print_control_flags(&format!(
        "Input use_valid_key_id: {}",
        input.use_valid_key_id
    ));
    let mut rng = StdRng::seed_from_u64(input.rand_seed);
    let mut y_buf = vec![0u8; key_size];
    rng.fill_bytes(&mut y_buf);

    let y = MborByteArray::from_slice(&y_buf).expect("Failed to create y buffer");

    static FUZZ_DDI_RSA_MOD_EXP_INVOCATION: AtomicUsize = AtomicUsize::new(0);
    let invocation = FUZZ_DDI_RSA_MOD_EXP_INVOCATION.fetch_add(1, Ordering::SeqCst) + 1;
    let effective_key_id = format!("Effective key_id: {:?}", key_id);
    let effective_info = format!("{}\nEffective y length: {}", effective_key_id, y.len());
    debug_print_request_with_meta(
        "fuzz_ddi_rsa_mod_exp",
        invocation,
        invocation,
        &cmdreq_data,
        Some(&effective_info),
    );

    let resp = helper_rsa_mod_exp(&dev, Some(sess_id), rev, key_id, y, cmdreq_data.op_type);

    if let Err(err) = &resp {
        if matches!(err, DdiError::DriverError(_)) {
            panic!("Crash Detected: {}", err);
        } else {
            debug_print_control_flags(&format!("Other error detected: {}", err));
        }
    }

    if input.use_valid_key_id {
        helper_delete_key(&dev, Some(sess_id), rev, key_id).expect("Could not delete RSA key");
    }

    cleanup_with_session(&dev, Some(sess_id));
}
