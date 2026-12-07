// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Key import shared by RSA and EC: the external key source (`tsra.input_key`
//! or `tsra.wrapped_key`) and the RSA-AES wrap against the HSM's unwrapping
//! key.

use std::path::Path;

use openssl::ec::EcKey;
use openssl::pkey::PKey;
use openssl::pkey::Private;
use tsra_api::HsmEncrypter;
use tsra_api::HsmHashAlgo;
use tsra_api::HsmRsaAesWrapAlgo;
use tsra_api::HsmRsaPublicKey;
use tsra_ossl_engine_core::error::EngineError;
use tsra_ossl_engine_core::error::EngineResult;
use zeroize::Zeroizing;

/// RSA-AES wrap parameters, matching the 3.x provider so a `wrapped_key` blob
/// produced against the exported unwrapping key interoperates: SHA-256
/// OAEP/MGF1 and a 256-bit (32-byte) AES KEK.
pub(crate) const WRAP_HASH: HsmHashAlgo = HsmHashAlgo::Sha256;
pub(crate) const WRAP_KEK_BYTES: usize = 32;

/// The external key material to import.
pub(crate) enum ImportSource {
    /// A plaintext DER private key (`tsra.input_key`); the engine wraps it.
    /// Held zeroizing — it is external private-key material.
    PlaintextDer(Zeroizing<Vec<u8>>),
    /// A pre-wrapped blob (`tsra.wrapped_key`); unwrapped directly.
    WrappedBlob(Zeroizing<Vec<u8>>),
}

impl ImportSource {
    /// Read the file `input_key` or `wrapped_key` names; `None` when neither
    /// is set, an error when both are.
    pub(crate) fn read(
        input_key: Option<&Path>,
        wrapped_key: Option<&Path>,
    ) -> EngineResult<Option<Self>> {
        match (input_key, wrapped_key) {
            (Some(_), Some(_)) => Err(EngineError::Other(
                "tsra.input_key and tsra.wrapped_key are mutually exclusive".into(),
            )),
            (Some(p), None) => Ok(Some(Self::PlaintextDer(crate::keyload::read_masked_key(
                p,
            )?))),
            (None, Some(p)) => Ok(Some(Self::WrappedBlob(crate::keyload::read_masked_key(p)?))),
            (None, None) => Ok(None),
        }
    }

    /// The blob to unwrap. A plaintext key is wrapped against `unwrap_pub`,
    /// exactly as an external party would for `wrapped_key`; the HSM unwrap
    /// parser expects unencrypted PKCS#8, so PKCS#1/SEC1 input is normalized
    /// first, as the provider does.
    pub(crate) fn wrapped(&self, unwrap_pub: &HsmRsaPublicKey) -> EngineResult<Zeroizing<Vec<u8>>> {
        match self {
            Self::PlaintextDer(der) => {
                let pkcs8 = to_pkcs8_der(der)?;
                let mut wrap = HsmRsaAesWrapAlgo::new(WRAP_HASH, WRAP_KEK_BYTES);
                HsmEncrypter::encrypt_vec(&mut wrap, unwrap_pub, &pkcs8)
                    .map(Zeroizing::new)
                    .map_err(|e| EngineError::wrap("RSA-AES wrap input key", e))
            }
            Self::WrappedBlob(blob) => Ok(blob.clone()),
        }
    }
}

/// Parse a plaintext private-key DER (`tsra.input_key`, PKCS#8 or traditional
/// PKCS#1/SEC1): one DER object with nothing after it, which OpenSSL's parser
/// would ignore.
pub(crate) fn parse_input_key(der: &[u8]) -> EngineResult<PKey<Private>> {
    let key = PKey::private_key_from_der(der)
        .map_err(|e| EngineError::wrap("parse tsra.input_key DER", e))?;
    if der_object_len(der) != Some(der.len()) {
        return Err(EngineError::Other(
            "tsra.input_key has data after its DER key".into(),
        ));
    }
    Ok(key)
}

/// Length of the DER object at the start of `der` (one-byte tag) from its
/// header; `None` for a short header or an indefinite or over-long length.
fn der_object_len(der: &[u8]) -> Option<usize> {
    let first = *der.get(1)?;
    if first < 0x80 {
        return Some(2 + usize::from(first));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return None;
    }
    let len = der
        .get(2..2 + count)?
        .iter()
        .fold(0usize, |len, b| (len << 8) | usize::from(*b));
    len.checked_add(2 + count)
}

/// Normalize a plaintext private-key DER to unencrypted PKCS#8 — the form the
/// HSM unwrap parser expects and the provider produces before RSA-AES
/// wrapping. An EC key is rebuilt from its components, so it carries its
/// public key uncompressed: the HSM refuses it without one or compressed.
fn to_pkcs8_der(der: &[u8]) -> EngineResult<Zeroizing<Vec<u8>>> {
    let mut pkey = parse_input_key(der)?;
    if let Ok(ec) = pkey.ec_key() {
        pkey = EcKey::from_private_components(ec.group(), ec.private_key(), ec.public_key())
            .and_then(PKey::from_ec_key)
            .map_err(|e| EngineError::wrap("rebuild input EC key", e))?;
    }
    pkey.private_key_to_pkcs8()
        .map(Zeroizing::new)
        .map_err(|e| EngineError::wrap("re-encode input key as PKCS#8", e))
}

/// `key`'s private-key DER in the forms import normalizes: PKCS#8 without
/// the public key, SEC1 and PKCS#8 with a compressed public key; and SEC1
/// without the public key, which OpenSSL 1.1.1 cannot parse.
#[cfg(test)]
#[allow(unsafe_code)]
pub(crate) fn ec_key_forms(key: &PKey<Private>) -> EngineResult<[(&'static str, Vec<u8>); 4]> {
    use foreign_types::ForeignType;
    use tsra_ossl_engine_core::ffi;

    let ec = key.ec_key().map_err(|e| EngineError::wrap("EC key", e))?;
    let copy = || {
        EcKey::from_private_components(ec.group(), ec.private_key(), ec.public_key())
            .map_err(|e| EngineError::wrap("copy EC key", e))
    };
    let no_pub = copy()?;
    let compressed = copy()?;
    // SAFETY: both are live EC_KEYs owned here; the setters change only how
    // the key is encoded.
    unsafe {
        ffi::EC_KEY_set_enc_flags(no_pub.as_ptr().cast(), ffi::EC_PKEY_NO_PUBKEY);
        ffi::EC_KEY_set_conv_form(
            compressed.as_ptr().cast(),
            ffi::point_conversion_form_t_POINT_CONVERSION_COMPRESSED,
        );
    }
    let sec1 = |ec: &EcKey<Private>| {
        ec.private_key_to_der()
            .map_err(|e| EngineError::wrap("encode SEC1", e))
    };
    let pkcs8 = |ec: EcKey<Private>| {
        PKey::from_ec_key(ec)
            .and_then(|k| k.private_key_to_pkcs8())
            .map_err(|e| EngineError::wrap("encode PKCS#8", e))
    };
    Ok([
        ("SEC1 without public key", sec1(&no_pub)?),
        ("SEC1 with compressed public key", sec1(&compressed)?),
        ("PKCS#8 without public key", pkcs8(no_pub)?),
        ("PKCS#8 with compressed public key", pkcs8(compressed)?),
    ])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use openssl::ec::EcGroup;
    use openssl::nid::Nid;
    use openssl::rsa::Rsa;

    use super::*;

    /// A fresh software EC key on `nid`.
    fn ec_key(nid: Nid) -> PKey<Private> {
        let group = EcGroup::from_curve_name(nid).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    /// Whole PKCS#8, SEC1 and PKCS#1 keys parse (short and long DER lengths);
    /// empty, truncated and trailing-byte input is refused.
    #[test]
    fn parse_input_key_takes_exactly_one_der_key() {
        let p256 = ec_key(Nid::X9_62_PRIME256V1);
        let p521 = ec_key(Nid::SECP521R1);
        let rsa = Rsa::generate(2048).unwrap();
        for der in [
            p256.private_key_to_pkcs8().unwrap(),
            p256.ec_key().unwrap().private_key_to_der().unwrap(),
            p521.private_key_to_pkcs8().unwrap(),
            rsa.private_key_to_der().unwrap(),
        ] {
            assert!(parse_input_key(&der).is_ok());
            let mut trailing = der.clone();
            trailing.push(0);
            let err = parse_input_key(&trailing).err().unwrap().to_string();
            assert!(err.contains("data after its DER key"), "{err}");
            assert!(parse_input_key(&der[..der.len() - 1]).is_err(), "truncated");
        }
        assert!(parse_input_key(&[]).is_err(), "empty");
    }

    /// Every EC form OpenSSL parses normalizes to the key's own PKCS#8, with
    /// the uncompressed public key.
    #[test]
    fn ec_input_normalizes_to_full_pkcs8() {
        for nid in [Nid::X9_62_PRIME256V1, Nid::SECP384R1, Nid::SECP521R1] {
            let key = ec_key(nid);
            let want = key.private_key_to_pkcs8().unwrap();
            let [no_pub_sec1, rest @ ..] = ec_key_forms(&key).unwrap();
            assert!(to_pkcs8_der(&no_pub_sec1.1).is_err(), "{}", no_pub_sec1.0);
            for (form, der) in rest {
                assert_eq!(to_pkcs8_der(&der).unwrap().as_slice(), want, "{form}");
            }
        }
    }
}
