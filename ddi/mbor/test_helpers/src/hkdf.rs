// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

#[allow(unused, clippy::too_many_arguments)]
pub fn helper_hkdf_derive(
    dev: &<TsraDdi as Ddi>::Dev,
    sess_id: Option<u16>,
    rev: Option<DdiApiRev>,
    key_id: u16,
    hash_algorithm: DdiHashAlgorithm,
    salt: Option<MborByteArray<256>>,
    info: Option<MborByteArray<256>>,
    // info: Option<tsra_ddi_mbor_codec::MborByteArray<256>>,
    key_type: DdiKeyType,
    key_properties: DdiKeyProperties,
    key_length: Option<u8>,
) -> Result<DdiHkdfDeriveCmdResp, DdiError> {
    helper_hkdf_derive_with_tag(
        dev,
        sess_id,
        rev,
        key_id,
        hash_algorithm,
        salt,
        info,
        key_type,
        None,
        key_properties,
        key_length,
    )
}

/// Derive a key with HKDF and an optional key tag, forwarded unchanged.
#[allow(clippy::too_many_arguments)]
pub fn helper_hkdf_derive_with_tag(
    dev: &<TsraDdi as Ddi>::Dev,
    sess_id: Option<u16>,
    rev: Option<DdiApiRev>,
    key_id: u16,
    hash_algorithm: DdiHashAlgorithm,
    salt: Option<MborByteArray<256>>,
    info: Option<MborByteArray<256>>,
    key_type: DdiKeyType,
    key_tag: Option<u16>,
    key_properties: DdiKeyProperties,
    key_length: Option<u8>,
) -> Result<DdiHkdfDeriveCmdResp, DdiError> {
    let req = DdiHkdfDeriveCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::HkdfDerive,
            sess_id,
            rev,
        },
        data: DdiHkdfDeriveReq {
            key_id,
            hash_algorithm,
            salt,
            info,
            key_type,
            key_tag,
            key_properties: key_properties
                .try_into()
                .map_err(|_| DdiError::InvalidParameter)?,
            key_length,
        },
        ext: None,
    };
    let mut cookie = None;
    dev.exec_op_mbor(&req, &mut cookie)
}
