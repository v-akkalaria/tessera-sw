// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! HSM EC key generation for `openssl genpkey -engine tsra` (and the
//! equivalent `EVP_PKEY_keygen` ABI path).
//!
//! The engine registers an EC `EVP_PKEY_METHOD` (see
//! [`tsra_ossl_engine_core::pkey_method`]) whose keygen hook lands here when
//! the context was armed with `tsra.masked_key:<path>` or
//! `tsra.session:true` — the same parameters the OpenSSL 3.x provider uses.
//! The handler generates a key pair on the HSM, writes the masked private-key
//! blob (owner-only) when a path is given, and returns an `EVP_PKEY` that is
//! immediately usable for ECDSA signing: the same engine-bound `EC_KEY` +
//! retained-HSM-key plumbing the loader produces, so generate→sign works
//! without a reload, and the blob reloads later via `ENGINE_load_private_key`.
//!
//! `tsra.key_usage` selects the pair's exclusive usage: `digitalSignature`
//! (sign/verify, the default) or `keyAgreement` (ECDH derive, see
//! [`crate::derive`]). `tsra.session:true` makes it a session key, dropped
//! when the HSM session closes; its blob only unmasks within that session, so
//! `tsra.masked_key` is optional for session keys.
//!
//! `tsra.input_key` (a DER private key) or `tsra.wrapped_key` (a blob wrapped
//! against the HSM's unwrapping key) imports an external key instead, as the
//! provider does (see [`crate::import`]). The key must be on the requested
//! curve.
//!
//! Unarmed keygen contexts never reach this module — the toolkit delegates
//! them to OpenSSL's software keygen (see the pkey_method module docs).

use std::ffi::c_int;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use openssl::nid::Nid;
use tsra_api::HsmEccCurve;
use tsra_api::HsmEccKeyGenAlgo;
use tsra_api::HsmEccKeyRsaAesKeyUnwrapAlgo;
use tsra_api::HsmKeyClass;
use tsra_api::HsmKeyCommonProps;
use tsra_api::HsmKeyKind;
use tsra_api::HsmKeyManager;
use tsra_api::HsmKeyPropsBuilder;
use tsra_ossl_engine_core::engine::Engine;
use tsra_ossl_engine_core::error::EngineError;
use tsra_ossl_engine_core::error::EngineResult;
use tsra_ossl_engine_core::error::ossl_check;
use tsra_ossl_engine_core::ffi;
use tsra_ossl_engine_core::pkey_method::EcKeyUsage;
use tsra_ossl_engine_core::pkey_method::EcKeygenHandler;
use tsra_ossl_engine_core::pkey_method::KeygenParams;
use zeroize::Zeroizing;

use crate::SECRET_FILE_MODE;
use crate::engine_impl::engine_data_slot;
use crate::import::ImportSource;
use crate::import::WRAP_HASH;

/// Marker type carrying the engine's EC keygen logic (see [`EcKeygenHandler`]).
pub(crate) struct TsraEcKeygen;

/// Map an OpenSSL curve NID to the HSM curve, rejecting curves the HSM does
/// not implement.
fn curve_from_nid(nid: c_int) -> EngineResult<HsmEccCurve> {
    #[allow(clippy::cast_possible_wrap)]
    match nid as u32 {
        ffi::NID_X9_62_prime256v1 => Ok(HsmEccCurve::P256),
        ffi::NID_secp384r1 => Ok(HsmEccCurve::P384),
        ffi::NID_secp521r1 => Ok(HsmEccCurve::P521),
        _ => Err(EngineError::Other(format!(
            "unsupported curve for tsra keygen (NID {nid}); supported: P-256, P-384, P-521"
        ))),
    }
}

/// Refuse an `input_key` that is not an EC key on the curve `curve_nid`,
/// before the HSM is touched.
fn check_input_curve(der: &[u8], curve_nid: c_int) -> EngineResult<()> {
    let key = crate::import::parse_input_key(der)?;
    let nid = key
        .ec_key()
        .ok()
        .and_then(|ec| ec.group().curve_name())
        .ok_or_else(|| {
            EngineError::Other("tsra.input_key is not an EC key on a named curve".into())
        })?;
    if nid.as_raw() != curve_nid {
        let name = |n: Nid| n.short_name().unwrap_or("unknown").to_owned();
        return Err(EngineError::Other(format!(
            "tsra.input_key is on curve {}, but ec_paramgen_curve is {}",
            name(nid),
            name(Nid::from_raw(curve_nid))
        )));
    }
    Ok(())
}

/// Write the masked blob with the engine's secret-file hardening, mirroring
/// the resiliency crate's write path: staged to an owner-only (0600) temp file
/// in the destination directory (`O_NOFOLLOW` refuses a pre-planted symlink),
/// fsynced, then atomically renamed into place — so a crash cannot leave a
/// torn blob, a pre-existing destination (symlink or wrong permissions) is
/// replaced rather than reused, and the result is always a fresh 0600 file.
pub(crate) fn write_masked_blob(path: &Path, blob: &[u8]) -> EngineResult<()> {
    let file_name = path.file_name().ok_or_else(|| {
        EngineError::Other(format!(
            "masked key path {} has no file name",
            path.display()
        ))
    })?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    // Unique staging name (pid + per-process counter) so concurrent keygens
    // cannot collide; a leftover from a crashed run is removed so create_new
    // below always creates a fresh file with the 0600 mode actually applied
    // (OpenOptions::mode only takes effect on creation).
    static STAGING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = parent.join(format!(
        ".{}.tsra-tmp.{}.{}",
        file_name.to_string_lossy(),
        std::process::id(),
        STAGING.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&tmp);

    let staged = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(SECRET_FILE_MODE)
            .open(&tmp)
            .map_err(|e| EngineError::wrap(format!("open masked key {}", tmp.display()), e))?;
        f.write_all(blob)
            .map_err(|e| EngineError::wrap(format!("write masked key {}", tmp.display()), e))?;
        f.sync_all()
            .map_err(|e| EngineError::wrap(format!("sync masked key {}", tmp.display()), e))?;
        // rename(2) replaces a pre-existing destination inode (including a
        // symlink itself, never its target) atomically; fsync the directory so
        // the rename itself is durable, like the resiliency crate's writes.
        std::fs::rename(&tmp, path)
            .map_err(|e| EngineError::wrap(format!("persist masked key {}", path.display()), e))?;
        std::fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|e| EngineError::wrap(format!("sync directory {}", parent.display()), e))
    })();
    if staged.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    staged
}

impl EcKeygenHandler for TsraEcKeygen {
    #[allow(unsafe_code)]
    fn keygen(
        engine: &Engine,
        params: &KeygenParams,
        pkey: *mut ffi::EVP_PKEY,
    ) -> EngineResult<()> {
        let curve = curve_from_nid(params.curve_nid)?;
        let source =
            ImportSource::read(params.input_key.as_deref(), params.wrapped_key.as_deref())?;
        if let Some(ImportSource::PlaintextDer(der)) = &source {
            check_input_curve(der, params.curve_nid)?;
        }
        let what = if source.is_some() {
            "imported EC private key"
        } else {
            "generated EC private key"
        };

        let slot = engine_data_slot()?;
        let data = slot
            .get(engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        // First caller may be the keygen itself (idempotent open).
        data.open_hsm_from_env()?;

        // Generate or import a key pair on the HSM (persistent, or a session
        // key that dies with the HSM session) and export the public-key DER,
        // plus the masked blob when a path will receive it. Usage is exclusive:
        // sign/verify for digitalSignature, derive on both halves for
        // keyAgreement.
        let agree = params.key_usage == EcKeyUsage::KeyAgreement;
        let (priv_key, blob, pub_der) = data.with_session(|session| {
            let priv_props = HsmKeyPropsBuilder::default()
                .class(HsmKeyClass::Private)
                .key_kind(HsmKeyKind::Ecc)
                .ecc_curve(curve)
                .is_session(params.session)
                .can_sign(!agree)
                .can_derive(agree)
                .build()
                .map_err(|e| EngineError::wrap("build private key props", e))?;
            let pub_props = HsmKeyPropsBuilder::default()
                .class(HsmKeyClass::Public)
                .key_kind(HsmKeyKind::Ecc)
                .ecc_curve(curve)
                .is_session(params.session)
                .can_verify(!agree)
                .can_derive(agree)
                .build()
                .map_err(|e| EngineError::wrap("build public key props", e))?;
            // The public half is a software wrapper without a device-side
            // handle (its delete_key is a documented no-op).
            let (priv_key, _pub) = match &source {
                None => {
                    let mut algo = HsmEccKeyGenAlgo::default();
                    HsmKeyManager::generate_key_pair(session, &mut algo, priv_props, pub_props)
                        .map_err(|e| EngineError::wrap("generate EC key pair", e))?
                }
                Some(source) => data.with_unwrapping_key(session, |unwrap_priv, unwrap_pub| {
                    let wrapped = source.wrapped(unwrap_pub)?;
                    let mut algo = HsmEccKeyRsaAesKeyUnwrapAlgo::new(WRAP_HASH);
                    HsmKeyManager::unwrap_key_pair(
                        &mut algo,
                        unwrap_priv,
                        &wrapped,
                        priv_props,
                        pub_props,
                    )
                    .map_err(|e| EngineError::wrap("unwrap EC key into HSM", e))
                })?,
            };
            // Zeroizing: the masked blob is the private key in its persistent
            // form.
            let exported = params
                .masked_key_path
                .as_ref()
                .map(|path| {
                    priv_key
                        .masked_key_vec()
                        .map(|masked| (path, Zeroizing::new(masked)))
                })
                .transpose()
                .map_err(|e| EngineError::wrap("export masked key", e))
                .and_then(|blob| {
                    priv_key
                        .pub_key_der_vec()
                        .map(|pub_der| (blob, pub_der))
                        .map_err(|e| EngineError::wrap("read public key DER", e))
                });
            match exported {
                Ok((blob, pub_der)) => Ok((priv_key, blob, pub_der)),
                Err(e) => {
                    crate::context::delete_hsm_key(priv_key, what);
                    Err(e)
                }
            }
        })?;

        // Persist the blob before touching `pkey`, so a write failure surfaces
        // cleanly. (A persistent key's blob stays valid independently of this
        // key handle: a later unmask imports it as a fresh handle.)
        if let Some((path, masked)) = &blob
            && let Err(e) = write_masked_blob(path, masked)
        {
            crate::context::delete_hsm_key(priv_key, what);
            return Err(e);
        }

        // Same engine-bound EC_KEY + retained-HSM-key construction as the
        // loader, then hand it to the caller's EVP_PKEY. set1 up-refs `ec`.
        let ec = crate::keyload::build_bound_ec_key(engine, data, &pub_der, priv_key)?;
        // SAFETY: pkey is the keygen out-key OpenSSL passed us; ec is our fresh
        // engine-bound EC_KEY, freed after set1 takes its own reference (the
        // OOM failure path also rolls back the HSM-key retain).
        unsafe {
            let rc = ffi::EVP_PKEY_set1_EC_KEY(pkey, ec);
            if let Err(e) = ossl_check(rc, "EVP_PKEY_set1_EC_KEY failed") {
                crate::keyload::free_bound_ec_key(data, ec);
                return Err(e);
            }
            ffi::EC_KEY_free(ec);
        }
        Ok(())
    }
}
