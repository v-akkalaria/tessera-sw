// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `TestCapabilities` (`DdiOp` 2009): report the test-only features built in.
//!
//! Compiled into every image, production included, so a host can tell a
//! production image (no bits set) from a test image without relying on
//! another command failing with `UnsupportedCmd`. The bits match the host
//! test-hooks crate's `TEST_CAP_*` constants; unassigned bits are reserved
//! and zero.

use tsra_fw_ddi_mbor::MborDecode;
use tsra_fw_ddi_mbor::MborDecoder;
use tsra_fw_ddi_mbor::MborMap;
use tsra_fw_ddi_mbor_derive::Ddi;
use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;

use super::common::ReqHdr;
use super::common::encode_resp;
use super::common::success_hdr;
use crate::UnoHsmIo;
use crate::pal::UnoHsmPal;

/// Tessera test hooks (`tsra_test_hooks`).
const TEST_CAP_TSRA_TEST_HOOKS: u32 = 1 << 0;

/// FIPS validation hooks (`fips_validation_hooks`).
const TEST_CAP_FIPS_VALIDATION_HOOKS: u32 = 1 << 1;

/// Test capabilities of this build.
const fn capabilities() -> u32 {
    let mut caps = 0;
    if cfg!(feature = "tsra_test_hooks") {
        caps |= TEST_CAP_TSRA_TEST_HOOKS;
    }
    if cfg!(feature = "fips_validation_hooks") {
        caps |= TEST_CAP_FIPS_VALIDATION_HOOKS;
    }
    caps
}

/// `TestCapabilities` response data.
#[derive(Debug, Ddi)]
#[ddi(map)]
struct DdiTestCapabilitiesResp {
    /// Bitmap of test capabilities.
    #[ddi(id = 1)]
    caps: u32,
}

/// Decode the empty request and answer with this build's capabilities.
pub(super) fn dispatch<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
    decoder: &mut MborDecoder<'_>,
    request_len: usize,
) -> HsmResult<&'p HsmDmaBuf> {
    let fields = MborMap::mbor_decode(decoder).map_err(|_| HsmError::DdiDecodeFailed)?;
    if fields.0 != 0 || decoder.position() != request_len {
        return Err(HsmError::DdiDecodeFailed);
    }

    let resp = DdiTestCapabilitiesResp {
        caps: capabilities(),
    };
    let resp = pal.dma_alloc_var(io, |buf| {
        encode_resp(&success_hdr(hdr, hdr.sess_id), &resp, buf)
    })?;
    Ok(resp)
}
