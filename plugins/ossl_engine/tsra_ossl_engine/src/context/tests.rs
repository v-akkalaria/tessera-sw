// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Unit tests (simulator) and hardware smoke tests for the engine context, split
//! out of `context.rs` for readability. Shared round-trip bodies live in
//! `round_trips`; `sim` runs them against the simulator, `hw_tests` against a
//! real device (`#[ignore]`d).

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::ptr::NonNull;

use tsra_ossl_engine_core::engine::Engine;
use tsra_ossl_engine_core::ffi;
use tsra_ossl_engine_core::rsa_pkey_method::ANY_KEYTYPE;

use super::*;

/// Credentials the simulated HSM is provisioned with by the API test suite
/// (`api/tests/src/utils/partition.rs`).
const DEFAULT_CRED_ID: [u8; CREDENTIALS_SIZE] = [1u8; CREDENTIALS_SIZE];
const DEFAULT_CRED_PIN: [u8; CREDENTIALS_SIZE] = [2u8; CREDENTIALS_SIZE];

/// Test helper: the API revisions `data`'s partition and session were opened
/// with, `None` while the HSM is not open.
fn opened_api_revs(data: &EngineData) -> Option<(HsmApiRev, HsmApiRev)> {
    let hsm = data.hsm.lock();
    let hsm = hsm.as_ref()?;
    Some((hsm.partition.api_rev(), hsm.session.api_rev()))
}

/// Test helper: write key-material bytes to `path` with owner-only permissions
/// and the same open hardening the engine uses for secret files — create a new
/// file (`O_EXCL`, no clobber) mode 0600 and refuse a symlink at the path
/// (`O_NOFOLLOW`). Used by the round-trip tests to stage a masked-key blob.
fn write_key_material(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(SECRET_FILE_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(data)
}

/// RAII cleanup guard: removes the file at `path` when dropped, so a test that
/// returns early or panics still cleans up its temp files (mirrors the `Scratch`
/// directory guard for individual files).
struct TempFile(std::path::PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Test helper: a throwaway ENGINE for driving `keyload::load_key` in-process.
/// The loader binds returned keys to it (`EC_KEY_new_method`), so it must
/// outlive the loaded `EVP_PKEY`; the raw structural ref is returned so the
/// caller frees it with `ENGINE_free` after dropping the key.
#[allow(unsafe_code)]
#[allow(clippy::unwrap_used)]
fn new_test_engine() -> (Engine, *mut ffi::ENGINE) {
    // SAFETY: ENGINE_new returns a fresh structural ref; wrapping it in Engine
    // is sound for the test, and the caller ENGINE_free's the returned raw ref.
    unsafe {
        let raw = ffi::ENGINE_new();
        assert!(!raw.is_null(), "ENGINE_new");
        let engine = Engine::from_ptr(NonNull::new(raw).unwrap());
        // The loader binds keys via EC_KEY_new_method, which needs an EC method
        // on the engine and adopts it — register the engine's ECDSA method,
        // exactly as bind_helper does in production.
        // SAFETY: ecdsa_method() is process-global and never freed, so it
        // outlives the engine.
        engine
            .set_ec_method(crate::sign::ecdsa_method().unwrap())
            .unwrap();
        // The RSA loader/import binds keys via RSA_new_method, which needs an
        // RSA method on the engine — register the engine's RSA sign method,
        // exactly as bind_helper does in production (HSM PKCS#1 v1.5 sign for
        // HSM-backed keys, software public ops otherwise).
        // SAFETY: rsa_sign_method() is process-global and never freed.
        engine
            .set_rsa_method(crate::rsasign::rsa_sign_method().unwrap())
            .unwrap();
        (engine, raw)
    }
}

/// Sign `msg` (hashed with `md`) through `pkey` via OpenSSL's EVP interface —
/// the same path the ABI and `openssl dgst -sign` take. Exercises the loaded
/// key's `EC_KEY_METHOD` `sign_sig` (→ HSM). Shared by simulator and hardware
/// sign tests.
#[allow(unsafe_code)]
fn evp_digest_sign(pkey: *mut ffi::EVP_PKEY, msg: &[u8], md: *const ffi::EVP_MD) -> Vec<u8> {
    // SAFETY: pkey is a valid EVP_PKEY and md a process-lifetime EVP_MD; the
    // calls follow the EVP_DigestSign contract and every return code is checked.
    unsafe {
        let ctx = ffi::EVP_MD_CTX_new();
        assert!(!ctx.is_null());
        assert_eq!(
            ffi::EVP_DigestSignInit(ctx, std::ptr::null_mut(), md, std::ptr::null_mut(), pkey),
            1,
            "EVP_DigestSignInit"
        );
        assert_eq!(
            ffi::EVP_DigestUpdate(ctx, msg.as_ptr().cast(), msg.len()),
            1,
            "EVP_DigestUpdate"
        );
        let mut siglen: usize = 0;
        assert_eq!(
            ffi::EVP_DigestSignFinal(ctx, std::ptr::null_mut(), &mut siglen),
            1,
            "EVP_DigestSignFinal (size query)"
        );
        let mut sig = vec![0u8; siglen];
        assert_eq!(
            ffi::EVP_DigestSignFinal(ctx, sig.as_mut_ptr(), &mut siglen),
            1,
            "EVP_DigestSignFinal"
        );
        sig.truncate(siglen);
        ffi::EVP_MD_CTX_free(ctx);
        sig
    }
}

/// Sign a pre-computed `digest` via `EVP_PKEY_sign` with the signature digest
/// set (the pre-hashed ABI path, distinct from `EVP_DigestSign`'s streaming
/// one). With a digest set, 1.1.1's `pkey_rsa_sign` routes this through
/// `RSA_sign` to the RSA_METHOD sign slot.
#[allow(unsafe_code)]
fn evp_pkey_sign(pkey: *mut ffi::EVP_PKEY, digest: &[u8], md: *const ffi::EVP_MD) -> Vec<u8> {
    // SAFETY: standard EVP_PKEY_sign sequence; the ctrl is what the
    // EVP_PKEY_CTX_set_signature_md macro expands to. Every rc is checked and the
    // ctx is freed.
    unsafe {
        let ctx = ffi::EVP_PKEY_CTX_new(pkey, std::ptr::null_mut());
        assert!(!ctx.is_null(), "EVP_PKEY_CTX_new");
        assert_eq!(ffi::EVP_PKEY_sign_init(ctx), 1, "EVP_PKEY_sign_init");
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl(
                ctx,
                ANY_KEYTYPE,
                ffi::EVP_PKEY_OP_TYPE_SIG_CONST,
                ffi::EVP_PKEY_CTRL_MD_CONST,
                0,
                md.cast_mut().cast(),
            ),
            1,
            "set signature md"
        );
        let mut siglen: usize = 0;
        assert_eq!(
            ffi::EVP_PKEY_sign(
                ctx,
                std::ptr::null_mut(),
                &mut siglen,
                digest.as_ptr(),
                digest.len(),
            ),
            1,
            "EVP_PKEY_sign (size query)"
        );
        let mut sig = vec![0u8; siglen];
        assert_eq!(
            ffi::EVP_PKEY_sign(
                ctx,
                sig.as_mut_ptr(),
                &mut siglen,
                digest.as_ptr(),
                digest.len()
            ),
            1,
            "EVP_PKEY_sign"
        );
        sig.truncate(siglen);
        ffi::EVP_PKEY_CTX_free(ctx);
        sig
    }
}

/// Shared round-trip test bodies, driven against an already-opened
/// [`EngineData`] so the same flow runs on the simulator (always) and on real
/// hardware (the `hw_tests` smokes). Only the `open` differs between the two.
mod round_trips {
    use std::ffi::CString;
    use std::ffi::c_int;
    use std::ffi::c_void;
    use std::os::unix::fs::PermissionsExt;
    use std::ptr::null;
    use std::ptr::null_mut;

    use foreign_types::ForeignType;
    use openssl::ec::EcGroup;
    use openssl::ec::EcKey;
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::pkey::Private;
    use openssl::pkey::Public;
    use openssl::sign::Verifier;
    use tsra_api::HsmAesCbcAlgo;
    use tsra_api::HsmAesGcmAlgo;
    use tsra_api::HsmAesGcmKey;
    use tsra_api::HsmAesGcmKeyUnmaskAlgo;
    use tsra_api::HsmAesKey;
    use tsra_api::HsmAesKeyGenAlgo;
    use tsra_api::HsmAesKeyUnmaskAlgo;
    use tsra_api::HsmAesXtsAlgo;
    use tsra_api::HsmAesXtsKey;
    use tsra_api::HsmAesXtsKeyUnmaskAlgo;
    use tsra_api::HsmEccCurve;
    use tsra_api::HsmEccKeyGenAlgo;
    use tsra_api::HsmEccPrivateKey;
    use tsra_api::HsmEncrypter;
    use tsra_api::HsmError;
    use tsra_api::HsmGenericSecretKeyUnmaskAlgo;
    use tsra_api::HsmHmacAlgo;
    use tsra_api::HsmHmacKeyUnmaskAlgo;
    use tsra_api::HsmKeyClass;
    use tsra_api::HsmKeyCommonProps;
    use tsra_api::HsmKeyDeleteOp;
    use tsra_api::HsmKeyKind;
    use tsra_api::HsmKeyManager;
    use tsra_api::HsmKeyPropsBuilder;
    use tsra_api::HsmKeyUnmaskOp;
    use tsra_api::HsmSession;
    use tsra_api::HsmSigner;
    use tsra_ossl_engine_core::cipher_method::AES_BLOCK;
    use tsra_ossl_engine_core::cipher_method::GCM_IV_LEN;
    use tsra_ossl_engine_core::cipher_method::GCM_TAG_LEN;
    use tsra_ossl_engine_core::cipher_method::TSRA_CTRL_SET_KEY_URI;
    use tsra_ossl_engine_core::cipher_method::XTS_MAX_DATA_UNIT;
    use tsra_ossl_engine_core::cipher_method::XTS_TWEAK_LEN;
    use tsra_ossl_engine_core::cipher_method::register_aes_ciphers;
    use tsra_ossl_engine_core::cipher_method::release_aes_ciphers;
    use tsra_ossl_engine_core::error::RetCode;

    use super::*;
    use crate::uri::AesKind;

    /// Generate a persistent EC P-384 signing key pair on the open HSM and
    /// return the private-key handle. Only the deletion tests take a
    /// live handle; the curve round trips use [`generate_masked`] instead.
    pub(super) fn generate_p384_key(data: &EngineData) -> EngineResult<HsmEccPrivateKey> {
        data.with_session(|session| {
            let priv_props = HsmKeyPropsBuilder::default()
                .class(HsmKeyClass::Private)
                .key_kind(HsmKeyKind::Ecc)
                .ecc_curve(HsmEccCurve::P384)
                .is_session(false)
                .can_sign(true)
                .build()
                .map_err(|e| EngineError::wrap("build private key props", e))?;
            let pub_props = HsmKeyPropsBuilder::default()
                .class(HsmKeyClass::Public)
                .key_kind(HsmKeyKind::Ecc)
                .ecc_curve(HsmEccCurve::P384)
                .is_session(false)
                .can_verify(true)
                .build()
                .map_err(|e| EngineError::wrap("build public key props", e))?;
            let mut algo = HsmEccKeyGenAlgo::default();
            HsmKeyManager::generate_key_pair(session, &mut algo, priv_props, pub_props)
                .map(|(private, _public)| private)
                .map_err(|e| EngineError::wrap("generate EC key pair", e))
        })
    }

    /// All curves the SDK supports; the round trips below run once per curve.
    pub(super) const CURVES: [HsmEccCurve; 3] =
        [HsmEccCurve::P256, HsmEccCurve::P384, HsmEccCurve::P521];

    /// Short tag for file names and messages.
    fn curve_tag(curve: HsmEccCurve) -> &'static str {
        match curve {
            HsmEccCurve::P256 => "p256",
            HsmEccCurve::P384 => "p384",
            HsmEccCurve::P521 => "p521",
        }
    }

    /// The conventional digest pairing for `curve`, as the raw `EVP_MD` (for
    /// `EVP_DigestSign*`) and the `openssl` crate's `MessageDigest` (for the
    /// software `Verifier`).
    #[allow(unsafe_code)]
    fn curve_md(curve: HsmEccCurve) -> (*const ffi::EVP_MD, MessageDigest) {
        // SAFETY: the EVP_sha* accessors return process-lifetime constants.
        unsafe {
            match curve {
                HsmEccCurve::P256 => (ffi::EVP_sha256(), MessageDigest::sha256()),
                HsmEccCurve::P384 => (ffi::EVP_sha384(), MessageDigest::sha384()),
                HsmEccCurve::P521 => (ffi::EVP_sha512(), MessageDigest::sha512()),
            }
        }
    }

    /// Generate a persistent EC key pair on `curve` on the open HSM and return
    /// its masked blob plus the public-key DER. The generator handle is deleted
    /// after export (the blob unmasks into a fresh handle later); device-resident
    /// keys are not deleted on drop, so a leak would accumulate across runs.
    fn generate_masked(data: &EngineData, curve: HsmEccCurve) -> EngineResult<(Vec<u8>, Vec<u8>)> {
        data.with_session(|session| {
            let priv_props = HsmKeyPropsBuilder::default()
                .class(HsmKeyClass::Private)
                .key_kind(HsmKeyKind::Ecc)
                .ecc_curve(curve)
                .is_session(false)
                .can_sign(true)
                .build()
                .map_err(|e| EngineError::wrap("build private key props", e))?;
            let pub_props = HsmKeyPropsBuilder::default()
                .class(HsmKeyClass::Public)
                .key_kind(HsmKeyKind::Ecc)
                .ecc_curve(curve)
                .is_session(false)
                .can_verify(true)
                .build()
                .map_err(|e| EngineError::wrap("build public key props", e))?;
            let mut algo = HsmEccKeyGenAlgo::default();
            let (priv_key, _pub) =
                HsmKeyManager::generate_key_pair(session, &mut algo, priv_props, pub_props)
                    .map_err(|e| EngineError::wrap("generate EC key pair", e))?;
            let masked = priv_key
                .masked_key_vec()
                .map_err(|e| EngineError::wrap("export masked key", e));
            let der = priv_key
                .pub_key_der_vec()
                .map_err(|e| EngineError::wrap("read public key DER", e));
            crate::context::delete_hsm_key(priv_key, "test generator key");
            Ok((masked?, der?))
        })
    }

    /// A transient masked-blob path for a round trip (removed by the caller).
    fn blob_path(tag: &str) -> std::path::PathBuf {
        // A per-call counter keeps every path unique within the process, so two
        // concurrent tests reaching the same curve (e.g. the P-384 sign smokes)
        // cannot clobber each other's blob between writing and loading it.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "engine-roundtrip-{tag}-{}-{n}.bin",
            std::process::id()
        ))
    }

    /// Generate a key on `curve` on `data`'s HSM, load it back through the
    /// engine, and verify the returned public key matches. Backend-agnostic:
    /// the caller opens `data` against the simulator or a real device.
    #[allow(unsafe_code)]
    pub(super) fn run_load(data: &EngineData, curve: HsmEccCurve) -> EngineResult<()> {
        let (masked, expected_pub_der) = generate_masked(data, curve)?;
        let path = blob_path(&format!("load-{}", curve_tag(curve)));
        let _ = std::fs::remove_file(&path);
        write_key_material(&path, &masked)
            .map_err(|e| EngineError::wrap(format!("write masked blob {}", path.display()), e))?;

        let (engine, engine_raw) = new_test_engine();
        let uri = format!("tsra://{};type=ec", path.display());
        let raw = crate::keyload::load_key(&engine, data, &uri)?;
        assert!(!raw.is_null(), "load_key returned a NULL EVP_PKEY");

        // SAFETY: raw is an owning *mut EVP_PKEY returned by load_key.
        let loaded: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        let loaded_der = loaded
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode loaded public key", e))?;
        assert_eq!(loaded_der, expected_pub_der, "loaded public key mismatch");
        drop(loaded);

        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    /// Generate a key on `curve` on `data`'s HSM, load it back through the
    /// engine, sign a digest through it (HSM `sign_sig` via `EVP_DigestSign*`,
    /// using the curve's conventional digest), and verify the signature against
    /// the public half in software. Backend-agnostic.
    pub(super) fn run_sign(data: &EngineData, curve: HsmEccCurve) -> EngineResult<()> {
        let (evp_md, verifier_md) = curve_md(curve);
        run_sign_with_md(data, curve, evp_md, verifier_md)
    }

    /// [`run_sign`] with an explicit digest, so a digest/curve mismatch (e.g. a
    /// digest longer than the curve order) can be exercised deliberately.
    #[allow(unsafe_code)]
    pub(super) fn run_sign_with_md(
        data: &EngineData,
        curve: HsmEccCurve,
        evp_md: *const ffi::EVP_MD,
        verifier_md: MessageDigest,
    ) -> EngineResult<()> {
        let (masked, expected_pub_der) = generate_masked(data, curve)?;
        let path = blob_path(&format!("sign-{}", curve_tag(curve)));
        let _ = std::fs::remove_file(&path);
        write_key_material(&path, &masked)
            .map_err(|e| EngineError::wrap(format!("write masked blob {}", path.display()), e))?;

        let (engine, engine_raw) = new_test_engine();
        let uri = format!("tsra://{};type=ec", path.display());
        let raw = crate::keyload::load_key(&engine, data, &uri)?;
        assert!(!raw.is_null(), "load_key returned a NULL EVP_PKEY");

        let msg = b"engine ecdsa signing over the EVP/ABI path";
        let sig = evp_digest_sign(raw, msg, evp_md);
        assert!(!sig.is_empty(), "engine produced an empty signature");
        // SAFETY: raw is an owning *mut EVP_PKEY returned by load_key.
        let loaded: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };

        let pubkey = PKey::public_key_from_der(&expected_pub_der)
            .map_err(|e| EngineError::wrap("parse public key", e))?;
        let mut verifier = Verifier::new(verifier_md, &pubkey)
            .map_err(|e| EngineError::wrap("init verifier", e))?;
        verifier
            .update(msg)
            .map_err(|e| EngineError::wrap("verifier update", e))?;
        assert!(
            verifier
                .verify(&sig)
                .map_err(|e| EngineError::wrap("verify", e))?,
            "engine ECDSA signature must verify against the public key"
        );
        drop(loaded);

        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    /// Park `data` in a fresh test engine's ex_data and register the keygen
    /// pkey method, as `bind_helper` does in production.
    pub(super) fn keygen_engine(data: EngineData) -> EngineResult<(Engine, *mut ffi::ENGINE)> {
        let (mut engine, engine_raw) = new_test_engine();
        let slot = crate::engine_impl::engine_data_slot()?;
        slot.set(&mut engine, Box::new(data))?;
        tsra_ossl_engine_core::pkey_method::register_ec_pkey_method::<
            crate::keygen::TsraEcKeygen,
            crate::derive::TsraEcDerive,
        >(&engine)?;
        tsra_ossl_engine_core::hkdf_method::register_hkdf_pkey_method::<crate::hkdf::TsraHkdf>(
            &engine,
        )?;
        tsra_ossl_engine_core::rsa_pkey_method::register_rsa_pkey_method::<
            crate::rsaimport::TsraRsaImport,
            crate::rsasign::TsraRsaPssSign,
            crate::rsadecrypt::TsraRsaDecrypt,
        >(&engine)?;
        Ok((engine, engine_raw))
    }

    /// Import an external RSA key through the real `EVP_PKEY_keygen` (import)
    /// path against our engine, with the given ctrl-string options. Returns the
    /// imported key, or the OpenSSL error text if import fails.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn try_rsa_import(
        engine_raw: *mut ffi::ENGINE,
        opts: &[(&str, &str)],
    ) -> Result<*mut ffi::EVP_PKEY, String> {
        use std::ffi::CString;
        use std::ffi::c_int;

        let cstr = |s: &str| CString::new(s).unwrap();
        let opts: Vec<_> = opts.iter().map(|(k, v)| (cstr(k), cstr(v))).collect();
        // SAFETY: standard EVP_PKEY keygen sequence against our engine; every
        // return code is checked and the ctx is freed on all paths.
        unsafe {
            let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_RSA as c_int, engine_raw);
            assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(RSA, engine)");
            assert_eq!(ffi::EVP_PKEY_keygen_init(ctx), 1, "EVP_PKEY_keygen_init");
            for (key, value) in &opts {
                assert_eq!(
                    ffi::EVP_PKEY_CTX_ctrl_str(ctx, key.as_ptr(), value.as_ptr()),
                    1,
                    "pkey option {key:?} must be accepted at the parameter surface"
                );
            }
            let mut pkey = std::ptr::null_mut();
            let rc = ffi::EVP_PKEY_keygen(ctx, &mut pkey);
            ffi::EVP_PKEY_CTX_free(ctx);
            if rc == 1 {
                assert!(!pkey.is_null(), "import returned a NULL EVP_PKEY");
                Ok(pkey)
            } else {
                if !pkey.is_null() {
                    ffi::EVP_PKEY_free(pkey);
                }
                Err(openssl::error::ErrorStack::get().to_string())
            }
        }
    }

    /// Import a software RSA key into the HSM through the real import path
    /// (`tsra.input_key`), reload the written masked blob through the loader,
    /// and prove the public modulus survives the round trip. Asserts the masked
    /// blob carries the requested key kind (RSA vs RSA-CRT). Backend-agnostic.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_rsa_import(data: EngineData, dir: &Path, crt: bool) -> EngineResult<()> {
        use openssl::rsa::Rsa;
        use tsra_api::HsmKeyCommonProps;
        use tsra_api::HsmKeyKind;
        use tsra_api::HsmKeyManager;
        use tsra_api::HsmRsaKeyUnmaskAlgo;

        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        // Fixture: a software RSA-2048 key as unencrypted PKCS#8 DER.
        let sw = Rsa::generate(2048).map_err(|e| EngineError::wrap("gen sw rsa", e))?;
        let sw_pkey = PKey::from_rsa(sw).map_err(|e| EngineError::wrap("wrap sw rsa", e))?;
        let input_der = sw_pkey
            .private_key_to_pkcs8()
            .map_err(|e| EngineError::wrap("encode pkcs8", e))?;
        let expected_pub = sw_pkey
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode sw pub", e))?;

        let tag = if crt { "crt" } else { "plain" };
        let input_path = dir.join(format!("rsa-input-{tag}-{}.der", std::process::id()));
        let blob_path = dir.join(format!("rsa-blob-{tag}-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&input_path);
        let _ = std::fs::remove_file(&blob_path);
        write_key_material(&input_path, &input_der)
            .map_err(|e| EngineError::wrap("write input der", e))?;

        // Import via the pkey method (genpkey-equivalent).
        let raw = try_rsa_import(
            engine_raw,
            &[
                ("rsa_keygen_bits", "2048"),
                ("tsra.input_key", input_path.to_str().unwrap()),
                ("tsra.masked_key", blob_path.to_str().unwrap()),
                ("tsra.key_kind", if crt { "RSA-CRT" } else { "RSA" }),
            ],
        )
        .map_err(|e| EngineError::Other(format!("RSA import failed: {e}")))?;
        assert!(
            std::fs::metadata(&blob_path)
                .map(|m| m.len() > 0)
                .unwrap_or(false),
            "masked blob not written"
        );

        // The imported key's public modulus matches the original.
        // SAFETY: raw is the owning EVP_PKEY from the import.
        let imported: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        let imported_pub = imported
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode imported pub", e))?;
        assert_eq!(imported_pub, expected_pub, "imported public key mismatch");

        // The masked blob carries the requested key kind.
        let blob = std::fs::read(&blob_path).map_err(|e| EngineError::wrap("read blob", e))?;
        slot.get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?
            .with_session(|session| {
                let mut algo = HsmRsaKeyUnmaskAlgo::default();
                let (priv_key, _pub) = HsmKeyManager::unmask_key_pair(session, &mut algo, &blob)
                    .map_err(|e| EngineError::wrap("unmask blob for kind check", e))?;
                let expected = if crt {
                    HsmKeyKind::RsaCrt
                } else {
                    HsmKeyKind::Rsa
                };
                assert_eq!(priv_key.kind(), expected, "masked blob key kind mismatch");
                crate::context::delete_hsm_key(priv_key, "rsa kind-check key");
                Ok(())
            })?;

        // The blob reloads through the loader with the same public key.
        let uri = format!("tsra://{};type=rsa", blob_path.display());
        let reloaded_raw = crate::keyload::load_key(
            &engine,
            slot.get(&engine)
                .ok_or(EngineError::NullParam("engine_data"))?,
            &uri,
        )?;
        // SAFETY: reloaded_raw is the owning EVP_PKEY from load_key.
        let reloaded: PKey<Public> = unsafe { PKey::from_ptr(reloaded_raw.cast()) };
        let reloaded_pub = reloaded
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode reloaded pub", e))?;
        assert_eq!(reloaded_pub, expected_pub, "reloaded public key mismatch");

        // Teardown: drop keys (release engine refs), drop EngineData (delete
        // HSM keys), free the engine, drop the stale pkey-table entries.
        drop(imported);
        drop(reloaded);
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        let _ = std::fs::remove_file(&input_path);
        let _ = std::fs::remove_file(&blob_path);
        Ok(())
    }

    /// Session keys through the real keygen/import paths: `tsra.session:true`
    /// with no `tsra.masked_key` (a session key's blob would only unmask
    /// within the creating HSM session). Generates EC P-384 signing and
    /// agreement keys and imports a software RSA key; each must carry the HSM
    /// session flag, the signing keys sign through the engine (verifying in
    /// software) and the agreement key derives. Backend-agnostic.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_session_keys(data: EngineData, dir: &Path) -> EngineResult<()> {
        use openssl::rsa::Rsa;

        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        let verify = |pub_der: &[u8], md: MessageDigest, msg: &[u8], sig: &[u8]| {
            let pubkey = PKey::public_key_from_der(pub_der).unwrap();
            let mut verifier = Verifier::new(md, &pubkey).unwrap();
            verifier.update(msg).unwrap();
            verifier.verify(sig).unwrap()
        };

        // EC: session keygen, no blob.
        let ec_raw = try_armed_keygen(engine_raw, "P-384", None, &[("tsra.session", "true")])
            .map_err(|e| EngineError::Other(format!("EC session keygen failed: {e}")))?;
        // SAFETY: ec_raw is the owning EVP_PKEY from keygen; the HSM key its
        // EC_KEY carries is retained by the engine data while the key lives.
        let ec_session = unsafe {
            let hsm = crate::keyload::ec_key_hsm_key(ffi::EVP_PKEY_get0_EC_KEY(ec_raw));
            !hsm.is_null() && (*hsm).is_session()
        };
        assert!(ec_session, "generated EC key must be an HSM session key");
        let msg = b"engine session key signing";
        // SAFETY: EVP_sha384 returns a process-lifetime constant.
        let sig = evp_digest_sign(ec_raw, msg, unsafe { ffi::EVP_sha384() });
        // SAFETY: ec_raw is the owning EVP_PKEY from keygen.
        let ec_key: PKey<Public> = unsafe { PKey::from_ptr(ec_raw.cast()) };
        let ec_pub = ec_key
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode EC session pub", e))?;
        assert!(
            verify(&ec_pub, MessageDigest::sha384(), msg, &sig),
            "EC session key signature must verify"
        );

        // EC keyAgreement: a session agreement key derives against a software
        // peer (buffer mode yields the derived secret's masked blob).
        let agree_raw = try_armed_keygen(
            engine_raw,
            "P-384",
            None,
            &[("tsra.session", "true"), ("tsra.key_usage", "keyAgreement")],
        )
        .map_err(|e| EngineError::Other(format!("EC session agreement keygen failed: {e}")))?;
        // SAFETY: agree_raw is the owning EVP_PKEY from keygen (see above).
        let agree_session = unsafe {
            let hsm = crate::keyload::ec_key_hsm_key(ffi::EVP_PKEY_get0_EC_KEY(agree_raw));
            !hsm.is_null() && (*hsm).is_session()
        };
        assert!(
            agree_session,
            "generated agreement key must be an HSM session key"
        );
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let peer = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let derived = derive_masked(engine_raw, agree_raw, peer.as_ptr().cast(), None);
        assert!(!derived.is_empty(), "EC session agreement key must derive");
        // SAFETY: agree_raw is the owning EVP_PKEY from keygen.
        unsafe { ffi::EVP_PKEY_free(agree_raw) };

        // RSA: session import, no blob.
        let sw = Rsa::generate(2048).map_err(|e| EngineError::wrap("gen sw rsa", e))?;
        let sw_pkey = PKey::from_rsa(sw).map_err(|e| EngineError::wrap("wrap sw rsa", e))?;
        let input_der = sw_pkey
            .private_key_to_pkcs8()
            .map_err(|e| EngineError::wrap("encode pkcs8", e))?;
        let rsa_pub = sw_pkey
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode sw pub", e))?;
        let input_path = dir.join(format!("rsa-session-in-{}.der", std::process::id()));
        let _input_guard = TempFile(input_path.clone());
        write_key_material(&input_path, &input_der)
            .map_err(|e| EngineError::wrap("write input der", e))?;
        let rsa_raw = try_rsa_import(
            engine_raw,
            &[
                ("rsa_keygen_bits", "2048"),
                ("tsra.input_key", input_path.to_str().unwrap()),
                ("tsra.session", "true"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("RSA session import failed: {e}")))?;
        let hsm = crate::rsasign::hsm_key_from_pkey(rsa_raw);
        // SAFETY: the imported key's HSM handle is retained by the engine data
        // while rsa_raw lives.
        let rsa_session = !hsm.is_null() && unsafe { (*hsm).is_session() };
        assert!(rsa_session, "imported RSA key must be an HSM session key");
        // SAFETY: EVP_sha256 returns a process-lifetime constant.
        let sig = evp_digest_sign(rsa_raw, msg, unsafe { ffi::EVP_sha256() });
        assert!(
            verify(&rsa_pub, MessageDigest::sha256(), msg, &sig),
            "RSA session key signature must verify"
        );

        // SAFETY: rsa_raw is the owning EVP_PKEY from the import.
        unsafe { ffi::EVP_PKEY_free(rsa_raw) };
        drop(ec_key);
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        Ok(())
    }

    /// `len` bytes of a repeating 0..=255 pattern.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from(i & usize::from(u8::MAX)).unwrap_or_default())
            .collect()
    }

    /// Run `input` through a fresh context of `engine_raw`'s AES-CBC `nid`
    /// cipher with the key at `uri` attached (init, ctrl, then an init setting
    /// `iv`), in `chunk`-byte updates plus the final. `None` if a step fails.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    fn aes_cbc(
        engine_raw: *mut ffi::ENGINE,
        nid: c_int,
        uri: &str,
        iv: &[u8],
        encrypt: bool,
        input: &[u8],
        chunk: usize,
    ) -> Option<Vec<u8>> {
        let ok = RetCode::Success as c_int;
        let uri = CString::new(uri).unwrap();
        let enc = c_int::from(encrypt);
        // Room for every byte plus a block of buffering and a block of padding.
        let mut out = vec![0u8; input.len().saturating_add(AES_BLOCK.saturating_mul(2))];
        let mut total = 0usize;
        let mut n: c_int = 0;
        // SAFETY: standard EVP cipher calls on a fresh context, freed below; uri
        // is NUL-terminated and out has room for everything written.
        let done = unsafe {
            let cipher = ffi::ENGINE_get_cipher(engine_raw, nid);
            assert!(!cipher.is_null(), "engine cipher {nid}");
            let ctx = ffi::EVP_CIPHER_CTX_new();
            assert!(!ctx.is_null());
            let uri_ptr = uri.as_ptr().cast_mut().cast::<c_void>();
            let mut done = ffi::EVP_CipherInit_ex(ctx, cipher, engine_raw, null(), null(), enc)
                == ok
                && ffi::EVP_CIPHER_CTX_ctrl(ctx, TSRA_CTRL_SET_KEY_URI, 0, uri_ptr) == ok
                && ffi::EVP_CipherInit_ex(ctx, null(), null_mut(), null(), iv.as_ptr(), enc) == ok;
            for piece in input.chunks(chunk) {
                let len = c_int::try_from(piece.len()).unwrap();
                done = done
                    && ffi::EVP_CipherUpdate(
                        ctx,
                        out[total..].as_mut_ptr(),
                        &mut n,
                        piece.as_ptr(),
                        len,
                    ) == ok;
                total = total.saturating_add(usize::try_from(n).unwrap());
            }
            done = done && ffi::EVP_CipherFinal_ex(ctx, out[total..].as_mut_ptr(), &mut n) == ok;
            ffi::EVP_CIPHER_CTX_free(ctx);
            ffi::ERR_clear_error();
            done
        };
        out.truncate(total.saturating_add(usize::try_from(n).unwrap()));
        done.then_some(out)
    }

    /// The SDK's own AES-CBC (PKCS#7) encryption of `msg` under `key` and
    /// `iv`: the reference the engine's output must equal.
    fn sdk_cbc_encrypt(key: &HsmAesKey, iv: &[u8], msg: &[u8]) -> EngineResult<Vec<u8>> {
        let mut algo = HsmAesCbcAlgo::with_padding(iv.to_vec())
            .map_err(|e| EngineError::wrap("AES-CBC algo", e))?;
        HsmEncrypter::encrypt_vec(&mut algo, key, msg)
            .map_err(|e| EngineError::wrap("SDK AES-CBC", e))
    }

    /// Generate a persistent `bits`-bit AES key on the open HSM and write its
    /// masked blob to `path`. The key is deleted again if the blob cannot be
    /// written.
    fn generate_aes_blob(data: &EngineData, bits: u32, path: &Path) -> EngineResult<HsmAesKey> {
        let key = data.with_session(|session| {
            let props = HsmKeyPropsBuilder::default()
                .class(HsmKeyClass::Secret)
                .key_kind(HsmKeyKind::Aes)
                .bits(bits)
                .can_encrypt(true)
                .can_decrypt(true)
                .is_session(false)
                .build()
                .map_err(|e| EngineError::wrap("build AES props", e))?;
            HsmKeyManager::generate_key(session, &mut HsmAesKeyGenAlgo::default(), props)
                .map_err(|e| EngineError::wrap("generate AES key", e))
        })?;
        let written = key
            .masked_key_vec()
            .map_err(|e| EngineError::wrap("export AES masked key", e))
            .and_then(|masked| {
                write_key_material(path, &masked)
                    .map_err(|e| EngineError::wrap("write AES blob", e))
            });
        match written {
            Ok(()) => Ok(key),
            Err(e) => {
                crate::context::delete_hsm_key(key, "AES test key");
                Err(e)
            }
        }
    }

    /// AES-CBC with HSM keys through the engine's ciphers. An AES key of each
    /// size is generated in the HSM and its masked blob attached to engine
    /// cipher contexts: the output for messages up to several device requests
    /// long equals the SDK's own AES-CBC with the same key and decrypts back;
    /// a key attaches only to the cipher of its size; a non-AES URI and
    /// missing, garbage or EC blobs are refused; a released key is deleted from
    /// the HSM. Backend-agnostic.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_aes_cbc(data: EngineData, dir: &Path) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        register_aes_ciphers::<crate::aes::TsraAes>(&engine)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        let data = slot
            .get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        let pid = std::process::id();
        let iv = [0x24u8; AES_BLOCK];
        let ciphers = [
            (c_int::try_from(ffi::NID_aes_128_cbc).unwrap(), 128u32),
            (c_int::try_from(ffi::NID_aes_192_cbc).unwrap(), 192),
            (c_int::try_from(ffi::NID_aes_256_cbc).unwrap(), 256),
        ];

        // An AES key of each size in the HSM, and its masked blob on disk.
        let mut guards = Vec::new();
        let mut keys = Vec::new();
        for (_, bits) in ciphers {
            let path = dir.join(format!("aes-cbc-{bits}-{pid}.bin"));
            guards.push(TempFile(path.clone()));
            let key = generate_aes_blob(data, bits, &path)?;
            keys.push((bits, key, format!("tsra://{};type=aes", path.display())));
        }

        for (key_bits, key, uri) in &keys {
            for (nid, bits) in ciphers {
                if bits != *key_bits {
                    assert!(
                        aes_cbc(engine_raw, nid, uri, &iv, true, b"x", AES_BLOCK).is_none(),
                        "a {key_bits}-bit key must not attach to AES-{bits}-CBC"
                    );
                    continue;
                }
                for len in [0usize, 33, 4113] {
                    let msg = pattern(len);
                    let expected = sdk_cbc_encrypt(key, &iv, &msg)?;
                    for chunk in [1, 1000] {
                        let ct = aes_cbc(engine_raw, nid, uri, &iv, true, &msg, chunk);
                        assert_eq!(
                            ct.as_ref(),
                            Some(&expected),
                            "{bits}-bit, {len} bytes, chunk {chunk}"
                        );
                    }
                    let pt = aes_cbc(engine_raw, nid, uri, &iv, false, &expected, 1000);
                    assert_eq!(pt, Some(msg), "{bits}-bit, {len} bytes");
                }
            }
        }

        // Refused key URIs: another key type, a missing blob, a garbage blob,
        // and an EC key's blob labelled aes.
        let (nid128, _) = ciphers[0];
        let garbage = dir.join(format!("aes-cbc-garbage-{pid}.bin"));
        let _garbage_guard = TempFile(garbage.clone());
        write_key_material(&garbage, &[0x5au8; 64])
            .map_err(|e| EngineError::wrap("write garbage blob", e))?;
        let ec_path = dir.join(format!("aes-cbc-ec-{pid}.bin"));
        let _ec_guard = TempFile(ec_path.clone());
        let (ec_blob, _) = generate_masked(data, HsmEccCurve::P256)?;
        write_key_material(&ec_path, &ec_blob)
            .map_err(|e| EngineError::wrap("write EC blob", e))?;
        for uri in [
            format!("tsra://{};type=ec", guards[0].0.display()),
            format!(
                "tsra://{};type=aes",
                dir.join("no-such-aes-key.bin").display()
            ),
            format!("tsra://{};type=aes", garbage.display()),
            format!("tsra://{};type=aes", ec_path.display()),
        ] {
            assert!(
                aes_cbc(engine_raw, nid128, &uri, &iv, true, b"x", AES_BLOCK).is_none(),
                "{uri} must be refused"
            );
        }

        // A released key is deleted from the HSM: the engine's key wrapper
        // deletes it on drop, which a second handle observes.
        for (bits, key, _) in keys {
            let observer = key.clone();
            assert!(
                sdk_cbc_encrypt(&observer, &iv, b"x").is_ok(),
                "{bits}-bit key usable"
            );
            drop(crate::aes::CipherKey::new(key));
            assert!(
                sdk_cbc_encrypt(&observer, &iv, b"x").is_err(),
                "a released {bits}-bit key must be deleted from the HSM"
            );
        }

        let _ = slot.take(&mut engine)?;
        // SAFETY: every cipher context above is freed; engine_raw is the
        // ENGINE_new ref from new_test_engine.
        unsafe {
            release_aes_ciphers(&engine);
            ffi::ENGINE_free(engine_raw);
        }
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        Ok(())
    }

    /// Run the `GENERATE_KEY` ctrl command on `engine_raw` with `uri`, as
    /// `ENGINE_ctrl_cmd_string` callers and `openssl engine -post` do; `true`
    /// on success.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    fn generate_key_cmd(engine_raw: *mut ffi::ENGINE, uri: &str) -> bool {
        let uri = CString::new(uri).unwrap();
        // SAFETY: engine_raw is a live ENGINE; name and argument are
        // NUL-terminated.
        unsafe {
            let rc =
                ffi::ENGINE_ctrl_cmd_string(engine_raw, c"GENERATE_KEY".as_ptr(), uri.as_ptr(), 0);
            ffi::ERR_clear_error();
            rc == RetCode::Success as c_int
        }
    }

    /// Unmask `masked` with `algo` and return the key's kind and size; the key
    /// is deleted again.
    fn unmasked_kind_bits<A>(
        data: &EngineData,
        mut algo: A,
        masked: &[u8],
    ) -> EngineResult<(HsmKeyKind, u32)>
    where
        A: HsmKeyUnmaskOp<Session = HsmSession, Error = HsmError>,
        A::Key: HsmKeyCommonProps + HsmKeyDeleteOp,
    {
        data.with_session(|session| {
            let key = HsmKeyManager::unmask_key(session, &mut algo, masked)
                .map_err(|e| EngineError::wrap("unmask generated key", e))?;
            let found = (key.kind(), key.bits());
            crate::context::delete_hsm_key(key, "generated test key");
            Ok(found)
        })
    }

    /// The `GENERATE_KEY` ctrl command: every AES key kind and size writes an
    /// owner-only masked blob that unmasks to a key of that kind and size
    /// (`type=aes` defaulting to 256 bits); a CBC key serves the AES-CBC
    /// cipher of its size, matching the SDK's AES-CBC, also through the
    /// generating URI; GCM and XTS keys, and a URI whose `bits=` disagrees with
    /// the cipher, do not attach; a second run replaces the blob; bad types,
    /// sizes and paths fail without writing a file. Backend-agnostic.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_generate_key(data: EngineData, dir: &Path) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        engine.set_ctrl::<crate::engine_impl::TsraCtrl>()?;
        register_aes_ciphers::<crate::aes::TsraAes>(&engine)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        let data = slot
            .get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        let pid = std::process::id();
        let iv = [0x24u8; AES_BLOCK];
        let msg = pattern(4113);
        let nid = |n: u32| c_int::try_from(n).unwrap();
        let aes256 = nid(ffi::NID_aes_256_cbc);

        // (type, bits=, kind, key size, AES-CBC cipher of that size)
        let cases = [
            (
                "aes",
                Some(128u32),
                AesKind::Cbc,
                128u32,
                Some(nid(ffi::NID_aes_128_cbc)),
            ),
            (
                "aes",
                Some(192),
                AesKind::Cbc,
                192,
                Some(nid(ffi::NID_aes_192_cbc)),
            ),
            ("aes", Some(256), AesKind::Cbc, 256, Some(aes256)),
            ("aes", None, AesKind::Cbc, 256, Some(aes256)),
            ("aes-gcm", None, AesKind::Gcm, 256, None),
            ("aes-gcm", Some(256), AesKind::Gcm, 256, None),
            ("aes-xts", None, AesKind::Xts, 512, None),
            ("aes-xts", Some(512), AesKind::Xts, 512, None),
        ];
        for (i, (ty, bits, kind, key_bits, cbc)) in cases.into_iter().enumerate() {
            let path = dir.join(format!("generated-{i}-{pid}.bin"));
            let _guard = TempFile(path.clone());
            let bits_attr = bits.map(|b| format!(";bits={b}")).unwrap_or_default();
            let uri = format!("tsra://{};type={ty}{bits_attr}", path.display());
            assert!(generate_key_cmd(engine_raw, &uri), "{uri}");
            let meta = std::fs::metadata(&path)
                .map_err(|e| EngineError::wrap("stat generated blob", e))?;
            // Permission bits: all but the file type.
            assert_eq!(
                meta.permissions().mode() & !libc::S_IFMT,
                SECRET_FILE_MODE,
                "{uri}"
            );
            let masked =
                std::fs::read(&path).map_err(|e| EngineError::wrap("read generated blob", e))?;
            let (found, expected_kind) = match kind {
                AesKind::Cbc => (
                    unmasked_kind_bits(data, HsmAesKeyUnmaskAlgo::default(), &masked)?,
                    HsmKeyKind::Aes,
                ),
                AesKind::Gcm => (
                    unmasked_kind_bits(data, HsmAesGcmKeyUnmaskAlgo::default(), &masked)?,
                    HsmKeyKind::AesGcm,
                ),
                AesKind::Xts => (
                    unmasked_kind_bits(data, HsmAesXtsKeyUnmaskAlgo::default(), &masked)?,
                    HsmKeyKind::AesXts,
                ),
            };
            assert_eq!(found, (expected_kind, key_bits), "{uri}");

            let plain_uri = format!("tsra://{};type=aes", path.display());
            let Some(cbc) = cbc else {
                // Refused by type, or by the HSM's key-kind check.
                for key_uri in [&uri, &plain_uri] {
                    assert!(
                        aes_cbc(engine_raw, aes256, key_uri, &iv, true, b"x", AES_BLOCK).is_none(),
                        "{key_uri} must not attach to AES-256-CBC"
                    );
                }
                continue;
            };
            let key = data.with_session(|session| {
                HsmKeyManager::unmask_key(session, &mut HsmAesKeyUnmaskAlgo::default(), &masked)
                    .map_err(|e| EngineError::wrap("unmask generated key", e))
            })?;
            let expected = sdk_cbc_encrypt(&key, &iv, &msg);
            crate::context::delete_hsm_key(key, "generated test key");
            let expected = expected?;
            for key_uri in [&uri, &plain_uri] {
                let ct = aes_cbc(engine_raw, cbc, key_uri, &iv, true, &msg, 1000);
                assert_eq!(ct.as_ref(), Some(&expected), "{key_uri}");
                let pt = aes_cbc(engine_raw, cbc, key_uri, &iv, false, &expected, 1000);
                assert_eq!(pt.as_ref(), Some(&msg), "{key_uri}");
            }
        }

        // bits= that disagrees with the cipher is refused, even for a key of
        // the cipher's size; a second run replaces the blob with a new key's.
        let path = dir.join(format!("generated-again-{pid}.bin"));
        let _guard = TempFile(path.clone());
        let uri = format!("tsra://{};type=aes", path.display());
        assert!(generate_key_cmd(engine_raw, &uri), "{uri}");
        let mismatched = format!("{uri};bits=128");
        assert!(
            aes_cbc(engine_raw, aes256, &mismatched, &iv, true, b"x", AES_BLOCK).is_none(),
            "{mismatched} must not attach to AES-256-CBC"
        );
        let first = std::fs::read(&path).map_err(|e| EngineError::wrap("read blob", e))?;
        assert!(generate_key_cmd(engine_raw, &uri), "{uri} again");
        let second = std::fs::read(&path).map_err(|e| EngineError::wrap("read blob", e))?;
        assert_ne!(first, second, "a second run must write a new key's blob");

        // Bad types, sizes and paths fail and write nothing.
        let bad = dir.join(format!("generated-bad-{pid}.bin"));
        let _bad_guard = TempFile(bad.clone());
        let bad_path = bad.display();
        let missing_dir = dir.join(format!("no-such-dir-{pid}")).join("key.bin");
        for uri in [
            format!("tsra://{bad_path};type=aes;bits=100"),
            format!("tsra://{bad_path};type=aes;bits=512"),
            format!("tsra://{bad_path};type=aes-gcm;bits=128"),
            format!("tsra://{bad_path};type=aes-xts;bits=256"),
            format!("tsra://{bad_path};type=ec"),
            format!("tsra://{bad_path};type=rsa"),
            format!("tsra://{bad_path}"),
            format!("tsra://{bad_path};type=aes;foo=bar"),
            format!("{bad_path};type=aes"),
            format!("tsra://{};type=aes", missing_dir.display()),
        ] {
            assert!(!generate_key_cmd(engine_raw, &uri), "{uri}");
            assert!(!bad.exists(), "{uri} must not write a file");
        }

        let _ = slot.take(&mut engine)?;
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        // SAFETY: every cipher context above is freed; engine_raw is the
        // ENGINE_new ref from new_test_engine.
        unsafe {
            release_aes_ciphers(&engine);
            ffi::ENGINE_free(engine_raw);
        }
        Ok(())
    }

    /// One message under the key at `uri`: encrypts without `tag`, decrypts
    /// with it.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    fn aes_gcm(
        engine_raw: *mut ffi::ENGINE,
        uri: &str,
        iv: &[u8; GCM_IV_LEN],
        aad: &[u8],
        input: &[u8],
        tag: Option<&[u8; GCM_TAG_LEN]>,
    ) -> Option<(Vec<u8>, [u8; GCM_TAG_LEN])> {
        let ok = RetCode::Success as c_int;
        let enc = c_int::from(tag.is_none());
        let uri = CString::new(uri).unwrap();
        let tag_len = c_int::try_from(GCM_TAG_LEN).unwrap();
        let mut tag_out = tag.copied().unwrap_or_default();
        let mut out = vec![0u8; input.len()];
        let mut n: c_int = 0;
        let mut fin: c_int = 0;
        let len = |b: &[u8]| c_int::try_from(b.len()).unwrap();
        // SAFETY: standard EVP cipher calls on a fresh context, freed below; uri
        // is NUL-terminated, tag_out holds the tag and out has room for input.
        let done = unsafe {
            let nid = c_int::try_from(ffi::NID_aes_256_gcm).unwrap();
            let cipher = ffi::ENGINE_get_cipher(engine_raw, nid);
            assert!(!cipher.is_null(), "engine AES-256-GCM cipher");
            let ctx = ffi::EVP_CIPHER_CTX_new();
            assert!(!ctx.is_null());
            let tag_ptr = tag_out.as_mut_ptr().cast::<c_void>();
            let uri_ptr = uri.as_ptr().cast_mut().cast::<c_void>();
            let done = ffi::EVP_CipherInit_ex(ctx, cipher, engine_raw, null(), null(), enc) == ok
                && ffi::EVP_CIPHER_CTX_ctrl(ctx, TSRA_CTRL_SET_KEY_URI, 0, uri_ptr) == ok
                && ffi::EVP_CipherInit_ex(ctx, null(), null_mut(), null(), iv.as_ptr(), enc) == ok
                && (tag.is_none()
                    || ffi::EVP_CIPHER_CTX_ctrl(ctx, set_tag_ctrl(), tag_len, tag_ptr) == ok)
                && ffi::EVP_CipherUpdate(ctx, null_mut(), &mut n, aad.as_ptr(), len(aad)) == ok
                && ffi::EVP_CipherUpdate(ctx, out.as_mut_ptr(), &mut n, input.as_ptr(), len(input))
                    == ok
                && ffi::EVP_CipherFinal_ex(ctx, out.as_mut_ptr(), &mut fin) == ok
                && fin == 0
                && (tag.is_some()
                    || ffi::EVP_CIPHER_CTX_ctrl(ctx, get_tag_ctrl(), tag_len, tag_ptr) == ok);
            ffi::EVP_CIPHER_CTX_free(ctx);
            ffi::ERR_clear_error();
            done
        };
        out.truncate(usize::try_from(n).unwrap());
        done.then_some((out, tag_out))
    }

    /// `EVP_CTRL_AEAD_SET_TAG` as the `ctrl` type argument.
    #[allow(clippy::unwrap_used)]
    fn set_tag_ctrl() -> c_int {
        c_int::try_from(ffi::EVP_CTRL_AEAD_SET_TAG).unwrap()
    }

    /// `EVP_CTRL_AEAD_GET_TAG` as the `ctrl` type argument.
    #[allow(clippy::unwrap_used)]
    fn get_tag_ctrl() -> c_int {
        c_int::try_from(ffi::EVP_CTRL_AEAD_GET_TAG).unwrap()
    }

    /// The reference ciphertext and tag.
    fn sdk_gcm_encrypt(
        key: &HsmAesGcmKey,
        iv: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> EngineResult<(Vec<u8>, [u8; GCM_TAG_LEN])> {
        let mut algo = HsmAesGcmAlgo::new_for_encryption(iv.to_vec(), Some(aad.to_vec()))
            .map_err(|e| EngineError::wrap("AES-GCM algo", e))?;
        let ct = HsmEncrypter::encrypt_vec(&mut algo, key, msg)
            .map_err(|e| EngineError::wrap("SDK AES-GCM", e))?;
        let tag = algo
            .tag()
            .copied()
            .ok_or(EngineError::Other("SDK AES-GCM produced no tag".into()))?;
        Ok((ct, tag))
    }

    /// A fresh random IV, so no two runs share one.
    #[allow(clippy::unwrap_used)]
    fn random_gcm_iv() -> [u8; GCM_IV_LEN] {
        let mut iv = [0u8; GCM_IV_LEN];
        openssl::rand::rand_bytes(&mut iv).unwrap();
        iv
    }

    /// AES-256-GCM with a `GENERATE_KEY` key matches the SDK's; backend-agnostic.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_aes_gcm(data: EngineData, dir: &Path) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        engine.set_ctrl::<crate::engine_impl::TsraCtrl>()?;
        register_aes_ciphers::<crate::aes::TsraAes>(&engine)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        let data = slot
            .get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        let pid = std::process::id();
        let path = dir.join(format!("aes-gcm-{pid}.bin"));
        let _guard = TempFile(path.clone());
        let uri = format!("tsra://{};type=aes-gcm", path.display());
        assert!(generate_key_cmd(engine_raw, &uri), "{uri}");
        let masked = std::fs::read(&path).map_err(|e| EngineError::wrap("read GCM blob", e))?;
        let key = data.with_session(|session| {
            HsmKeyManager::unmask_key(session, &mut HsmAesGcmKeyUnmaskAlgo::default(), &masked)
                .map_err(|e| EngineError::wrap("unmask GCM key", e))
        })?;

        let iv = random_gcm_iv();
        for aad_len in [0usize, 13, 64] {
            let aad = pattern(aad_len);
            for len in [0usize, 33, 4113] {
                let msg = pattern(len);
                let (ct, tag) = sdk_gcm_encrypt(&key, &iv, &aad, &msg)?;
                assert_eq!(
                    aes_gcm(engine_raw, &uri, &iv, &aad, &msg, None),
                    Some((ct.clone(), tag)),
                    "aad {aad_len}, {len} bytes"
                );
                let pt = aes_gcm(engine_raw, &uri, &iv, &aad, &ct, Some(&tag)).map(|(pt, _)| pt);
                assert_eq!(pt, Some(msg), "aad {aad_len}, {len} bytes");
            }
        }

        let (aad, msg) = (pattern(13), pattern(33));
        let (ct, tag) = sdk_gcm_encrypt(&key, &iv, &aad, &msg)?;
        let flip = |bytes: &[u8]| {
            let mut v = bytes.to_vec();
            v[0] ^= 1;
            v
        };
        let bad_tag: [u8; GCM_TAG_LEN] = flip(&tag).try_into().unwrap();
        let bad_iv: [u8; GCM_IV_LEN] = flip(&iv).try_into().unwrap();
        for (what, iv, aad, ct, tag) in [
            ("ciphertext", &iv, &aad, &flip(&ct), &tag),
            ("tag", &iv, &aad, &ct, &bad_tag),
            ("AAD", &iv, &flip(&aad), &ct, &tag),
            ("IV", &bad_iv, &aad, &ct, &tag),
        ] {
            assert!(
                aes_gcm(engine_raw, &uri, iv, aad, ct, Some(tag)).is_none(),
                "a changed {what} must fail"
            );
        }

        let aes_path = dir.join(format!("aes-gcm-plain-{pid}.bin"));
        let _aes_guard = TempFile(aes_path.clone());
        assert!(generate_key_cmd(
            engine_raw,
            &format!("tsra://{};type=aes", aes_path.display())
        ));
        let garbage = dir.join(format!("aes-gcm-garbage-{pid}.bin"));
        let _garbage_guard = TempFile(garbage.clone());
        write_key_material(&garbage, &[0x5au8; 64])
            .map_err(|e| EngineError::wrap("write garbage blob", e))?;
        for bad_uri in [
            format!("tsra://{};type=aes", path.display()),
            format!("{uri};bits=128"),
            format!("tsra://{};type=aes-gcm", aes_path.display()),
            format!(
                "tsra://{};type=aes-gcm",
                dir.join("no-such-gcm-key.bin").display()
            ),
            format!("tsra://{};type=aes-gcm", garbage.display()),
        ] {
            assert!(
                aes_gcm(engine_raw, &bad_uri, &iv, &[], &msg, None).is_none(),
                "{bad_uri} must be refused"
            );
        }

        // A second handle observes the wrapper's delete on drop.
        let observer = key.clone();
        assert!(
            sdk_gcm_encrypt(&observer, &iv, &[], b"x").is_ok(),
            "key usable"
        );
        drop(crate::aes::CipherKey::new(key));
        assert!(
            sdk_gcm_encrypt(&observer, &iv, &[], b"x").is_err(),
            "a released key must be deleted from the HSM"
        );

        let _ = slot.take(&mut engine)?;
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        // SAFETY: every cipher context above is freed; engine_raw is the
        // ENGINE_new ref from new_test_engine.
        unsafe {
            release_aes_ciphers(&engine);
            ffi::ENGINE_free(engine_raw);
        }
        Ok(())
    }

    /// Each `(tweak, data unit)` of `units` in turn through one context of
    /// `engine_raw`'s AES-256-XTS cipher with the key at `uri` attached: an
    /// init setting the tweak, then one update; the final must write nothing.
    /// The concatenated output, or `None` if a step fails.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    fn aes_xts(
        engine_raw: *mut ffi::ENGINE,
        uri: &str,
        encrypt: bool,
        units: &[(&[u8; XTS_TWEAK_LEN], &[u8])],
    ) -> Option<Vec<u8>> {
        let ok = RetCode::Success as c_int;
        let uri = CString::new(uri).unwrap();
        let enc = c_int::from(encrypt);
        let mut out = vec![0u8; units.iter().map(|(_, unit)| unit.len()).sum()];
        let mut total = 0usize;
        let mut n: c_int = 0;
        // SAFETY: standard EVP cipher calls on a fresh context, freed below; uri
        // is NUL-terminated and out has room for every data unit.
        let done = unsafe {
            let nid = c_int::try_from(ffi::NID_aes_256_xts).unwrap();
            let cipher = ffi::ENGINE_get_cipher(engine_raw, nid);
            assert!(!cipher.is_null(), "engine AES-256-XTS cipher");
            let ctx = ffi::EVP_CIPHER_CTX_new();
            assert!(!ctx.is_null());
            let uri_ptr = uri.as_ptr().cast_mut().cast::<c_void>();
            let mut done = ffi::EVP_CipherInit_ex(ctx, cipher, engine_raw, null(), null(), enc)
                == ok
                && ffi::EVP_CIPHER_CTX_ctrl(ctx, TSRA_CTRL_SET_KEY_URI, 0, uri_ptr) == ok;
            for (tweak, unit) in units {
                let len = c_int::try_from(unit.len()).unwrap();
                done = done
                    && ffi::EVP_CipherInit_ex(ctx, null(), null_mut(), null(), tweak.as_ptr(), enc)
                        == ok
                    && ffi::EVP_CipherUpdate(
                        ctx,
                        out[total..].as_mut_ptr(),
                        &mut n,
                        unit.as_ptr(),
                        len,
                    ) == ok
                    && n == len;
                if !done {
                    break;
                }
                total = total.saturating_add(unit.len());
            }
            done = done && ffi::EVP_CipherFinal_ex(ctx, out.as_mut_ptr(), &mut n) == ok && n == 0;
            ffi::EVP_CIPHER_CTX_free(ctx);
            ffi::ERR_clear_error();
            done
        };
        done.then_some(out)
    }

    /// The SDK's own AES-XTS encryption of `msg` under `key`, in data units
    /// of `dul` bytes from `tweak` on: the reference the engine's output must
    /// equal.
    fn sdk_xts_encrypt(
        key: &HsmAesXtsKey,
        tweak: &[u8; XTS_TWEAK_LEN],
        dul: usize,
        msg: &[u8],
    ) -> EngineResult<Vec<u8>> {
        let mut algo =
            HsmAesXtsAlgo::new(tweak, dul).map_err(|e| EngineError::wrap("AES-XTS algo", e))?;
        HsmEncrypter::encrypt_vec(&mut algo, key, msg)
            .map_err(|e| EngineError::wrap("SDK AES-XTS", e))
    }

    /// AES-256-XTS with a `GENERATE_KEY` key matches the SDK's, one data unit
    /// per update under the tweak set for it; data units that are not whole
    /// blocks or exceed the limit, and keys of another kind, size or file, are
    /// refused. Backend-agnostic.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_aes_xts(data: EngineData, dir: &Path) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        engine.set_ctrl::<crate::engine_impl::TsraCtrl>()?;
        register_aes_ciphers::<crate::aes::TsraAes>(&engine)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        let data = slot
            .get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        let pid = std::process::id();
        let path = dir.join(format!("aes-xts-{pid}.bin"));
        let _guard = TempFile(path.clone());
        let uri = format!("tsra://{};type=aes-xts", path.display());
        assert!(generate_key_cmd(engine_raw, &uri), "{uri}");
        let masked = std::fs::read(&path).map_err(|e| EngineError::wrap("read XTS blob", e))?;
        let key = data.with_session(|session| {
            HsmKeyManager::unmask_key(session, &mut HsmAesXtsKeyUnmaskAlgo::default(), &masked)
                .map_err(|e| EngineError::wrap("unmask XTS key", e))
        })?;

        // Every byte set, and the next data unit's tweak carries out of the
        // first byte: a dropped or byte-swapped tweak changes the output.
        let tweak: [u8; XTS_TWEAK_LEN] = [
            0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xf1,
        ];
        let next_tweak = u128::from_le_bytes(tweak).wrapping_add(1).to_le_bytes();
        for len in [AES_BLOCK, 48, 512, 4096, XTS_MAX_DATA_UNIT] {
            let msg = pattern(len);
            let ct = sdk_xts_encrypt(&key, &tweak, len, &msg)?;
            assert_ne!(ct, msg, "{len} bytes");
            assert_eq!(
                aes_xts(engine_raw, &uri, true, &[(&tweak, &msg)]),
                Some(ct.clone()),
                "{len} bytes"
            );
            assert_eq!(
                aes_xts(engine_raw, &uri, false, &[(&tweak, &ct)]),
                Some(msg),
                "{len} bytes"
            );
        }

        // Two equal data units on one context, each under its own tweak,
        // against the SDK's run over both from the first tweak.
        let unit = pattern(512);
        let both = [unit.as_slice(), unit.as_slice()].concat();
        let ct = sdk_xts_encrypt(&key, &tweak, unit.len(), &both)?;
        let (ct_first, ct_second) = ct.split_at(unit.len());
        assert_ne!(ct_first, ct_second, "the tweak must change the output");
        assert_eq!(
            aes_xts(
                engine_raw,
                &uri,
                true,
                &[(&tweak, &unit), (&next_tweak, &unit)]
            ),
            Some(ct.clone())
        );
        assert_eq!(
            aes_xts(
                engine_raw,
                &uri,
                false,
                &[(&tweak, ct_first), (&next_tweak, ct_second)]
            ),
            Some(both)
        );
        // The context does not advance the tweak itself.
        assert_eq!(
            aes_xts(engine_raw, &uri, true, &[(&tweak, &unit), (&tweak, &unit)]),
            Some([ct_first, ct_first].concat())
        );
        // The SDK cannot advance the all-ones tweak; the engine refuses it.
        let ones = [u8::MAX; XTS_TWEAK_LEN];
        assert!(sdk_xts_encrypt(&key, &ones, unit.len(), &unit).is_err());
        assert!(aes_xts(engine_raw, &uri, true, &[(&ones, &unit)]).is_none());
        assert!(aes_xts(engine_raw, &uri, false, &[(&ones, &unit)]).is_none());

        for len in [
            1usize,
            AES_BLOCK.saturating_sub(1),
            AES_BLOCK.saturating_add(1),
            XTS_MAX_DATA_UNIT.saturating_sub(1),
            XTS_MAX_DATA_UNIT.saturating_add(AES_BLOCK),
        ] {
            assert!(
                aes_xts(engine_raw, &uri, true, &[(&tweak, &pattern(len))]).is_none(),
                "a {len}-byte data unit must be refused"
            );
        }

        let aes_path = dir.join(format!("aes-xts-plain-{pid}.bin"));
        let _aes_guard = TempFile(aes_path.clone());
        assert!(generate_key_cmd(
            engine_raw,
            &format!("tsra://{};type=aes", aes_path.display())
        ));
        let gcm_path = dir.join(format!("aes-xts-gcm-{pid}.bin"));
        let _gcm_guard = TempFile(gcm_path.clone());
        assert!(generate_key_cmd(
            engine_raw,
            &format!("tsra://{};type=aes-gcm", gcm_path.display())
        ));
        let garbage = dir.join(format!("aes-xts-garbage-{pid}.bin"));
        let _garbage_guard = TempFile(garbage.clone());
        write_key_material(&garbage, &[0x5au8; 64])
            .map_err(|e| EngineError::wrap("write garbage blob", e))?;
        for bad_uri in [
            format!("tsra://{};type=aes", path.display()),
            format!("tsra://{};type=aes-gcm", path.display()),
            format!("{uri};bits=256"),
            format!("tsra://{};type=aes-xts", aes_path.display()),
            format!("tsra://{};type=aes-xts", gcm_path.display()),
            format!(
                "tsra://{};type=aes-xts",
                dir.join("no-such-xts-key.bin").display()
            ),
            format!("tsra://{};type=aes-xts", garbage.display()),
        ] {
            assert!(
                aes_xts(engine_raw, &bad_uri, true, &[(&tweak, &unit)]).is_none(),
                "{bad_uri} must be refused"
            );
        }
        // The XTS key serves no other cipher.
        assert!(
            aes_gcm(engine_raw, &uri, &random_gcm_iv(), &[], &unit, None).is_none(),
            "an XTS key must not attach to AES-256-GCM"
        );
        let aes256 = c_int::try_from(ffi::NID_aes_256_cbc).unwrap();
        assert!(
            aes_cbc(engine_raw, aes256, &uri, &tweak, true, &unit, unit.len()).is_none(),
            "an XTS key must not attach to AES-256-CBC"
        );

        // A second handle observes the wrapper's delete on drop.
        let observer = key.clone();
        assert!(
            sdk_xts_encrypt(&observer, &tweak, unit.len(), &unit).is_ok(),
            "key usable"
        );
        drop(crate::aes::CipherKey::new(key));
        assert!(
            sdk_xts_encrypt(&observer, &tweak, unit.len(), &unit).is_err(),
            "a released key must be deleted from the HSM"
        );

        let _ = slot.take(&mut engine)?;
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        // SAFETY: every cipher context above is freed; engine_raw is the
        // ENGINE_new ref from new_test_engine.
        unsafe {
            release_aes_ciphers(&engine);
            ffi::ENGINE_free(engine_raw);
        }
        Ok(())
    }

    /// Import a software RSA key into the HSM, then sign a digest through the
    /// engine (HSM PKCS#1 v1.5 via `EVP_DigestSign`, routed to our RSA_METHOD
    /// sign slot) and verify the signature against the public half in software.
    /// Backend-agnostic.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_rsa_sign(data: EngineData, dir: &Path) -> EngineResult<()> {
        use openssl::hash::MessageDigest;
        use openssl::rsa::Rsa;
        use openssl::sign::Verifier;

        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        // Fixture: a software RSA-2048 key as unencrypted PKCS#8 DER, plus its
        // public DER for software verification.
        let sw = Rsa::generate(2048).map_err(|e| EngineError::wrap("gen sw rsa", e))?;
        let sw_pkey = PKey::from_rsa(sw).map_err(|e| EngineError::wrap("wrap sw rsa", e))?;
        let input_der = sw_pkey
            .private_key_to_pkcs8()
            .map_err(|e| EngineError::wrap("encode pkcs8", e))?;
        let expected_pub = sw_pkey
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode sw pub", e))?;

        let input_path = dir.join(format!("rsa-sign-in-{}.der", std::process::id()));
        let _ = std::fs::remove_file(&input_path);
        // Remove the input DER on any exit (early return or panic), not just the
        // happy path.
        let _input_guard = TempFile(input_path.clone());
        write_key_material(&input_path, &input_der)
            .map_err(|e| EngineError::wrap("write input der", e))?;

        // Import into the HSM; the returned EVP_PKEY is HSM-backed.
        let raw = try_rsa_import(
            engine_raw,
            &[
                ("rsa_keygen_bits", "2048"),
                ("tsra.input_key", input_path.to_str().unwrap()),
                ("tsra.key_kind", "RSA-CRT"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("RSA import failed: {e}")))?;

        // Sign through the engine under each supported digest (EVP_DigestSign
        // routes to our RSA_METHOD sign slot → HSM) and verify each signature
        // against the public half in software.
        let msg = b"engine rsa signing over the EVP/ABI path";
        let pubkey = PKey::public_key_from_der(&expected_pub)
            .map_err(|e| EngineError::wrap("parse public key", e))?;
        // SAFETY: the EVP_shaN accessors return process-lifetime constants.
        let cases: [(*const ffi::EVP_MD, MessageDigest); 3] = unsafe {
            [
                (ffi::EVP_sha256(), MessageDigest::sha256()),
                (ffi::EVP_sha384(), MessageDigest::sha384()),
                (ffi::EVP_sha512(), MessageDigest::sha512()),
            ]
        };
        for (evp_md, verifier_md) in cases {
            let sig = evp_digest_sign(raw, msg, evp_md);
            assert!(!sig.is_empty(), "engine produced an empty RSA signature");
            let mut verifier = Verifier::new(verifier_md, &pubkey)
                .map_err(|e| EngineError::wrap("init verifier", e))?;
            verifier
                .update(msg)
                .map_err(|e| EngineError::wrap("verifier update", e))?;
            assert!(
                verifier
                    .verify(&sig)
                    .map_err(|e| EngineError::wrap("verify", e))?,
                "engine RSA signature must verify against the public key"
            );
        }

        // Also exercise the pre-hashed EVP_PKEY_sign ABI (digest set) — the other
        // entry that must reach the sign slot, distinct from EVP_DigestSign.
        // SAFETY: EVP_sha256 returns a process-lifetime constant.
        let md256 = unsafe { ffi::EVP_sha256() };
        let digest = openssl::hash::hash(MessageDigest::sha256(), msg)
            .map_err(|e| EngineError::wrap("hash msg", e))?;
        let sig = evp_pkey_sign(raw, &digest, md256);
        assert!(!sig.is_empty(), "EVP_PKEY_sign produced an empty signature");
        let mut verifier = Verifier::new(MessageDigest::sha256(), &pubkey)
            .map_err(|e| EngineError::wrap("init verifier", e))?;
        verifier
            .update(msg)
            .map_err(|e| EngineError::wrap("verifier update", e))?;
        assert!(
            verifier
                .verify(&sig)
                .map_err(|e| EngineError::wrap("verify", e))?,
            "EVP_PKEY_sign (pre-hashed, digest set) signature must verify"
        );

        // Teardown: own the imported EVP_PKEY to free it, drop keys, free engine.
        // SAFETY: raw is the owning EVP_PKEY from the import.
        let imported: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        drop(imported);
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        // input_path removed by _input_guard on drop.
        Ok(())
    }

    /// A pure software RSA key (no HSM handle) signed with PSS through the engine
    /// must be REJECTED, never delegated to a software signature. This exercises
    /// the real `EVP_PKEY_sign` dispatch on a ctx bound to the engine — so our
    /// `EVP_PKEY_METHOD` sign override actually runs — rather than calling the
    /// handler directly; a regression that delegated software PSS would fail here.
    /// No HSM is opened (the reject precedes any HSM work); only simulator unit
    /// test drives it (the hardware smokes do not need a software-key path).
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_rsa_pss_rejects_software_key(data: EngineData) -> EngineResult<()> {
        use std::ffi::CString;

        use openssl::rsa::Rsa;

        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        // A software RSA-2048 key that was never imported into the HSM.
        let sw = Rsa::generate(2048).map_err(|e| EngineError::wrap("gen sw rsa", e))?;
        let sw_pkey = PKey::from_rsa(sw).map_err(|e| EngineError::wrap("wrap sw rsa", e))?;

        let pad_key = CString::new("rsa_padding_mode").unwrap();
        let pad_val = CString::new("pss").unwrap();
        let digest = [0u8; 32];
        // SAFETY: a standard EVP_PKEY_sign sequence on a ctx bound to our engine
        // (so the override dispatches); the software key carries no HSM handle, so
        // the real sign must fail. Every rc is checked and the ctx is freed.
        let rejected = unsafe {
            let ctx = ffi::EVP_PKEY_CTX_new(sw_pkey.as_ptr().cast(), engine_raw);
            assert!(!ctx.is_null(), "EVP_PKEY_CTX_new(sw pkey, engine)");
            assert_eq!(ffi::EVP_PKEY_sign_init(ctx), 1, "EVP_PKEY_sign_init");
            let md256 = ffi::EVP_sha256();
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl(
                    ctx,
                    ANY_KEYTYPE,
                    ffi::EVP_PKEY_OP_TYPE_SIG_CONST,
                    ffi::EVP_PKEY_CTRL_MD_CONST,
                    0,
                    md256.cast_mut().cast(),
                ),
                1,
                "set signature md"
            );
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(ctx, pad_key.as_ptr(), pad_val.as_ptr()),
                1,
                "set rsa_padding_mode:pss"
            );
            // The size query succeeds (AUTOARGLEN, no ownership check); the real
            // sign must then fail for this software key.
            let mut siglen: usize = 0;
            assert_eq!(
                ffi::EVP_PKEY_sign(
                    ctx,
                    std::ptr::null_mut(),
                    &mut siglen,
                    digest.as_ptr(),
                    digest.len(),
                ),
                1,
                "PSS size query"
            );
            let mut sig = vec![0u8; siglen];
            let rc = ffi::EVP_PKEY_sign(
                ctx,
                sig.as_mut_ptr(),
                &mut siglen,
                digest.as_ptr(),
                digest.len(),
            );
            ffi::EVP_PKEY_CTX_free(ctx);
            rc != 1
        };
        // Capture the queued error to pin that the ownership gate in sign_inner
        // rejected — not pss_sign's backstop null-key guard. A regression removing
        // only the owns() early-reject would fall through to pss_sign (whose guard
        // still errors), so `rejected` alone would not catch it; the distinct
        // gate message would.
        let err_text = openssl::error::ErrorStack::get().to_string();
        assert!(
            rejected,
            "software-key RSA-PSS through the engine must be rejected, not signed"
        );
        assert!(
            err_text.contains("software RSA signing through the engine is not supported"),
            "expected the ownership gate to reject, not pss_sign's backstop; got: {err_text}"
        );

        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        Ok(())
    }

    /// Export the HSM's unwrapping public key through the import path
    /// (`genpkey ... -pkeyopt tsra.key_usage:keyWrapping`) and prove it is a
    /// usable 2048-bit RSA public key. Also pins that a non-2048 size is
    /// rejected up front (the HSM unwrapping key is fixed at 2048 bits). Only
    /// simulator test exercises this today; the hardware smoke follows.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_rsa_export_unwrapping_key(data: EngineData) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        // A non-2048 size is rejected before any export work.
        let err = try_rsa_import(
            engine_raw,
            &[
                ("rsa_keygen_bits", "3072"),
                ("tsra.key_usage", "keyWrapping"),
            ],
        )
        .expect_err("keyWrapping must reject a non-2048 size");
        let bits = crate::context::RSA_UNWRAPPING_KEY_BITS;
        assert!(
            err.contains(&format!("requires rsa_keygen_bits={bits}")),
            "unexpected error: {err}"
        );

        // The 2048 export yields a usable 2048-bit RSA public key.
        let raw = try_rsa_import(
            engine_raw,
            &[
                ("rsa_keygen_bits", bits.to_string().as_str()),
                ("tsra.key_usage", "keyWrapping"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("keyWrapping export failed: {e}")))?;
        // SAFETY: raw is the owning EVP_PKEY from the export.
        let exported: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        let rsa = exported
            .rsa()
            .map_err(|e| EngineError::wrap("exported key is not RSA", e))?;
        assert_eq!(
            rsa.size().checked_mul(u8::BITS),
            Some(bits),
            "unwrapping key must be a {bits}-bit RSA key"
        );

        // Teardown.
        drop(exported);
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        Ok(())
    }

    /// Import an external RSA key through the pre-wrapped path
    /// (`tsra.wrapped_key`): pre-wrap a software PKCS#8 key against the HSM's
    /// unwrapping public key (RSA-OAEP-SHA256 + AES-256-KWP, via the same wrap
    /// an external SDK holder would use), import the blob, and prove the masked
    /// kind and reloaded public key — the wrapped-blob analogue of
    /// [`run_rsa_import`]. It uses the cached unwrapping key handle.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_rsa_import_wrapped(data: EngineData, dir: &Path) -> EngineResult<()> {
        use openssl::rsa::Rsa;
        use tsra_api::HsmEncrypter;
        use tsra_api::HsmKeyCommonProps;
        use tsra_api::HsmKeyKind;
        use tsra_api::HsmKeyManager;
        use tsra_api::HsmRsaAesWrapAlgo;
        use tsra_api::HsmRsaKeyUnmaskAlgo;
        use zeroize::Zeroizing;

        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        // Software RSA-2048 as unencrypted PKCS#8, plus its public DER.
        let sw = Rsa::generate(2048).map_err(|e| EngineError::wrap("gen sw rsa", e))?;
        let sw_pkey = PKey::from_rsa(sw).map_err(|e| EngineError::wrap("wrap sw rsa", e))?;
        let pkcs8 = Zeroizing::new(
            sw_pkey
                .private_key_to_pkcs8()
                .map_err(|e| EngineError::wrap("encode pkcs8", e))?,
        );
        let expected_pub = sw_pkey
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode sw pub", e))?;

        // Pre-wrap the PKCS#8 against the HSM's unwrapping public key, exactly as
        // an external party holding that key would, so the wrapped_key path
        // receives a blob produced outside the import itself.
        let wrapped = {
            let ed = slot
                .get(&engine)
                .ok_or(EngineError::NullParam("engine_data"))?;
            ed.with_session(|session| {
                ed.with_unwrapping_key(session, |_unwrap_priv, unwrap_pub| {
                    let mut wrap = HsmRsaAesWrapAlgo::new(
                        crate::import::WRAP_HASH,
                        crate::import::WRAP_KEK_BYTES,
                    );
                    HsmEncrypter::encrypt_vec(&mut wrap, unwrap_pub, &pkcs8)
                        .map_err(|e| EngineError::wrap("external RSA-AES wrap", e))
                })
            })?
        };

        let blob_in = dir.join(format!("rsa-wrapped-in-{}.bin", std::process::id()));
        let blob_out = dir.join(format!("rsa-wrapped-out-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&blob_in);
        let _ = std::fs::remove_file(&blob_out);
        write_key_material(&blob_in, &wrapped)
            .map_err(|e| EngineError::wrap("write wrapped blob", e))?;

        // Import through the pre-wrapped path.
        let raw = try_rsa_import(
            engine_raw,
            &[
                ("rsa_keygen_bits", "2048"),
                ("tsra.wrapped_key", blob_in.to_str().unwrap()),
                ("tsra.masked_key", blob_out.to_str().unwrap()),
                ("tsra.key_kind", "RSA-CRT"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("wrapped_key import failed: {e}")))?;

        // SAFETY: raw is the owning EVP_PKEY from the import.
        let imported: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        let imported_pub = imported
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode imported pub", e))?;
        assert_eq!(
            imported_pub, expected_pub,
            "wrapped import public key mismatch"
        );

        // The masked blob carries RSA-CRT.
        let blob = std::fs::read(&blob_out).map_err(|e| EngineError::wrap("read blob", e))?;
        slot.get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?
            .with_session(|session| {
                let mut algo = HsmRsaKeyUnmaskAlgo::default();
                let (priv_key, _pub) = HsmKeyManager::unmask_key_pair(session, &mut algo, &blob)
                    .map_err(|e| EngineError::wrap("unmask blob for kind check", e))?;
                assert_eq!(
                    priv_key.kind(),
                    HsmKeyKind::RsaCrt,
                    "wrapped masked blob key kind mismatch"
                );
                crate::context::delete_hsm_key(priv_key, "rsa wrapped kind-check key");
                Ok(())
            })?;

        // The blob reloads through the loader with the same public key.
        let uri = format!("tsra://{};type=rsa", blob_out.display());
        let reloaded_raw = crate::keyload::load_key(
            &engine,
            slot.get(&engine)
                .ok_or(EngineError::NullParam("engine_data"))?,
            &uri,
        )?;
        // SAFETY: reloaded_raw is the owning EVP_PKEY from load_key.
        let reloaded: PKey<Public> = unsafe { PKey::from_ptr(reloaded_raw.cast()) };
        let reloaded_pub = reloaded
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode reloaded pub", e))?;
        assert_eq!(reloaded_pub, expected_pub, "reloaded public key mismatch");

        // Teardown.
        drop(imported);
        drop(reloaded);
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        let _ = std::fs::remove_file(&blob_in);
        let _ = std::fs::remove_file(&blob_out);
        Ok(())
    }

    /// A direct-ABI keygen-bits setter (`EVP_PKEY_CTX_set_rsa_keygen_bits`,
    /// which dispatches the numeric `EVP_PKEY_CTRL_RSA_KEYGEN_BITS` ctrl, not
    /// the string form) must be recorded in the import state. Request
    /// keyWrapping with a direct-set 3072 and confirm it is rejected for not
    /// being 2048 — it would wrongly fall back to the 2048 default if the
    /// numeric ctrl were not recorded.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_rsa_keygen_bits_direct_ctrl(data: EngineData) -> EngineResult<()> {
        use std::ffi::CString;
        use std::ffi::c_int;

        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        // SAFETY: standard keygen ctx; bits set through the numeric ctrl, then a
        // keygen that must fail the keyWrapping non-2048 check. Freed on all paths.
        let err = unsafe {
            let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_RSA as c_int, engine_raw);
            assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(RSA, engine)");
            assert_eq!(ffi::EVP_PKEY_keygen_init(ctx), 1, "EVP_PKEY_keygen_init");
            let usage = CString::new("tsra.key_usage").unwrap();
            let wrapping = CString::new("keyWrapping").unwrap();
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(ctx, usage.as_ptr(), wrapping.as_ptr()),
                1,
                "key_usage must be accepted"
            );
            assert!(
                ffi::EVP_PKEY_CTX_ctrl(
                    ctx,
                    ffi::EVP_PKEY_RSA as c_int,
                    ffi::EVP_PKEY_OP_KEYGEN_CONST,
                    ffi::EVP_PKEY_CTRL_RSA_KEYGEN_BITS_CONST,
                    3072,
                    std::ptr::null_mut(),
                ) > 0,
                "direct keygen_bits ctrl must be accepted"
            );
            let mut pkey = std::ptr::null_mut();
            let rc = ffi::EVP_PKEY_keygen(ctx, &mut pkey);
            let err = openssl::error::ErrorStack::get().to_string();
            if !pkey.is_null() {
                ffi::EVP_PKEY_free(pkey);
            }
            ffi::EVP_PKEY_CTX_free(ctx);
            assert_ne!(
                rc, 1,
                "keyWrapping with a direct-set 3072 bits must be rejected"
            );
            err
        };
        assert!(
            err.contains(&format!(
                "requires rsa_keygen_bits={}",
                crate::context::RSA_UNWRAPPING_KEY_BITS
            )),
            "unexpected error: {err}"
        );

        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        Ok(())
    }

    /// Run an HKDF derive on a `NID_hkdf` context against `engine_raw` with
    /// the given ctrl-string options. Returns the output bytes, or the
    /// OpenSSL error text if an option or the derive is rejected.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn try_hkdf(
        engine_raw: *mut ffi::ENGINE,
        opts: &[(&str, &str)],
        len_hint: Option<usize>,
    ) -> Result<Vec<u8>, String> {
        use std::ffi::CString;
        use std::ffi::c_int;

        // SAFETY: standard NID_hkdf derive sequence; ctx freed on all paths.
        unsafe {
            let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::NID_hkdf as c_int, engine_raw);
            assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(NID_hkdf, engine)");
            assert_eq!(ffi::EVP_PKEY_derive_init(ctx), 1, "EVP_PKEY_derive_init");
            for (k, v) in opts {
                let key = CString::new(*k).unwrap();
                let value = CString::new(*v).unwrap();
                if ffi::EVP_PKEY_CTX_ctrl_str(ctx, key.as_ptr(), value.as_ptr()) != 1 {
                    let err = openssl::error::ErrorStack::get().to_string();
                    ffi::EVP_PKEY_CTX_free(ctx);
                    return Err(format!("option {k} rejected: {err}"));
                }
            }
            // The built-in HKDF has no size query (pkeyutl requires -kdflen),
            // so software-path callers pass the length; armed callers query.
            let mut len = match len_hint {
                Some(n) => n,
                None => {
                    let mut len = 0usize;
                    if ffi::EVP_PKEY_derive(ctx, std::ptr::null_mut(), &mut len) != 1 {
                        let err = openssl::error::ErrorStack::get().to_string();
                        ffi::EVP_PKEY_CTX_free(ctx);
                        return Err(format!("size query failed: {err}"));
                    }
                    len
                }
            };
            let mut buf = vec![0u8; len.max(1)];
            let rc = ffi::EVP_PKEY_derive(ctx, buf.as_mut_ptr(), &mut len);
            ffi::EVP_PKEY_CTX_free(ctx);
            if rc != 1 {
                return Err(openssl::error::ErrorStack::get().to_string());
            }
            buf.truncate(len);
            Ok(buf)
        }
    }

    /// Chained ECDH → HKDF round trip: derive a masked shared secret with a
    /// keyAgreement key, then HKDF it into masked AES and HMAC keys, in
    /// buffer, file-IKM and output_file modes. Negatives pin the parameter
    /// validation.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_hkdf(data: EngineData, dir: &Path) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        // ECDH: keyAgreement key + software peer → masked shared secret.
        let agree_blob = dir.join(format!("hkdf-agree-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&agree_blob);
        let raw = try_armed_keygen(
            engine_raw,
            "P-384",
            Some(&agree_blob),
            &[("tsra.key_usage", "keyAgreement")],
        )
        .map_err(|e| EngineError::Other(format!("keyAgreement keygen failed: {e}")))?;
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let peer = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let secret_blob = derive_masked(engine_raw, raw, peer.as_ptr().cast(), None);
        assert!(!secret_blob.is_empty(), "no shared-secret blob");
        let ikm_path = dir.join(format!("hkdf-ikm-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&ikm_path);
        write_key_material(&ikm_path, &secret_blob)
            .map_err(|e| EngineError::wrap(format!("write IKM blob {}", ikm_path.display()), e))?;

        // HMAC-kind derived key, IKM by file, blob to buffer.
        let ikm = ikm_path.to_str().unwrap();
        let hmac_blob = try_hkdf(
            engine_raw,
            &[
                ("md", "SHA384"),
                ("salt", "test-salt"),
                ("info", "engine-hkdf"),
                ("tsra.ikm_file", ikm),
                ("derived_key_type", "hmac"),
                ("derived_key_bits", "384"),
            ],
            None,
        )
        .expect("hmac-kind HKDF failed");
        assert!(!hmac_blob.is_empty(), "empty hmac-kind blob");

        // AES-kind derived key with defaults (type aes, 256 bits).
        let aes_blob = try_hkdf(
            engine_raw,
            &[
                ("md", "SHA256"),
                ("tsra.ikm_file", ikm),
                ("derived_key_type", "aes"),
            ],
            None,
        )
        .expect("aes-kind HKDF failed");
        assert!(!aes_blob.is_empty(), "empty aes-kind blob");

        // No md: defaults to SHA-256 for provider parity. An hmac derive with
        // neither md nor derived_key_bits must succeed as HMAC-SHA256/256 — this
        // only holds if the default digest is SHA-256, since HMAC bits must match
        // the digest size (a different default would mismatch the 256-bit default).
        let default_md_blob = try_hkdf(
            engine_raw,
            &[("tsra.ikm_file", ikm), ("derived_key_type", "hmac")],
            None,
        )
        .expect("HKDF with the default md (SHA-256) failed");
        assert!(!default_md_blob.is_empty(), "empty default-md blob");

        // Armed in-memory IKM: the masked shared secret as hexkey bytes.
        let hex_ikm: String = secret_blob.iter().map(|b| format!("{b:02x}")).collect();
        let mem_blob = try_hkdf(
            engine_raw,
            &[
                ("md", "SHA256"),
                ("hexkey", hex_ikm.as_str()),
                ("derived_key_type", "aes"),
            ],
            None,
        )
        .expect("hexkey-armed HKDF failed");
        assert!(!mem_blob.is_empty(), "empty blob from in-memory IKM");

        // key/hexkey and tsra.ikm_file are mutually exclusive.
        let err = try_hkdf(
            engine_raw,
            &[
                ("md", "SHA256"),
                ("hexkey", hex_ikm.as_str()),
                ("tsra.ikm_file", ikm),
                ("derived_key_type", "aes"),
            ],
            None,
        )
        .expect_err("both IKM sources must fail");
        assert!(
            err.contains("mutually exclusive"),
            "unexpected error: {err}"
        );

        // Only extract-and-expand is supported armed; each other mode is
        // accepted as a ctrl but rejected at derive time.
        for bad_mode in ["EXTRACT_ONLY", "EXPAND_ONLY"] {
            let err = try_hkdf(
                engine_raw,
                &[
                    ("md", "SHA256"),
                    ("tsra.ikm_file", ikm),
                    ("derived_key_type", "aes"),
                    ("mode", bad_mode),
                ],
                None,
            )
            .expect_err("non-default HKDF mode must be rejected");
            assert!(
                err.contains("extract-and-expand"),
                "unexpected error for mode {bad_mode}: {err}"
            );
        }

        // output_file mode: blob to disk, nothing in the buffer.
        let out = dir.join(format!("hkdf-derived-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&out);
        let returned = try_hkdf(
            engine_raw,
            &[
                ("md", "SHA256"),
                ("tsra.ikm_file", ikm),
                ("derived_key_type", "hmac"),
                ("derived_key_bits", "256"),
                ("output_file", out.to_str().unwrap()),
            ],
            None,
        )
        .expect("output_file HKDF failed");
        assert!(returned.is_empty(), "file mode must return no bytes");
        assert!(
            std::fs::metadata(&out)
                .map(|m| m.len() > 0)
                .unwrap_or(false),
            "derived blob not written"
        );

        // Negatives: hmac bits must be a SHA-2 size; md is required; an armed
        // ctx without any IKM is rejected.
        let err = try_hkdf(
            engine_raw,
            &[
                ("md", "SHA256"),
                ("tsra.ikm_file", ikm),
                ("derived_key_type", "hmac"),
                ("derived_key_bits", "128"),
            ],
            None,
        )
        .expect_err("hmac/128 must fail");
        assert!(
            err.contains("must match the HKDF digest size"),
            "unexpected error: {err}"
        );
        // Digest/bits mismatch: the HMAC kind follows md, so SHA-256 with
        // 384-bit keys must be rejected.
        let err = try_hkdf(
            engine_raw,
            &[
                ("md", "SHA256"),
                ("tsra.ikm_file", ikm),
                ("derived_key_type", "hmac"),
                ("derived_key_bits", "384"),
            ],
            None,
        )
        .expect_err("md/bits mismatch must fail");
        assert!(
            err.contains("must match the HKDF digest size"),
            "unexpected error: {err}"
        );
        // (Missing md is no longer an error: it defaults to SHA-256 for provider
        // parity — covered by the default-md derive above.)
        let err = try_hkdf(
            engine_raw,
            &[("md", "SHA256"), ("derived_key_type", "aes")],
            None,
        )
        .expect_err("missing IKM must fail");
        assert!(err.contains("requires an IKM"), "unexpected error: {err}");

        // The blobs' properties are the observable contract: unmask each and
        // check kind, size and usage flags; prove the HMAC key signs.
        let data = slot
            .get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        data.with_session(|session| {
            let mut unmask = HsmGenericSecretKeyUnmaskAlgo::default();
            let k = HsmKeyManager::unmask_key(session, &mut unmask, &hmac_blob)
                .map_err(|e| EngineError::wrap("unmask hmac blob", e))?;
            assert_eq!(k.kind(), HsmKeyKind::HmacSha384, "hmac kind follows md");
            assert_eq!(k.bits(), 384);
            assert!(k.can_sign() && k.can_verify(), "hmac usage flags");
            crate::context::delete_hsm_key(k, "hkdf test hmac props key");

            let mut unmask = HsmGenericSecretKeyUnmaskAlgo::default();
            let k = HsmKeyManager::unmask_key(session, &mut unmask, &aes_blob)
                .map_err(|e| EngineError::wrap("unmask aes blob", e))?;
            assert_eq!(k.kind(), HsmKeyKind::Aes);
            assert_eq!(
                k.bits(),
                tsra_ossl_engine_core::hkdf_method::DEFAULT_DERIVED_KEY_BITS
            );
            assert!(k.can_encrypt() && k.can_decrypt(), "aes usage flags");
            crate::context::delete_hsm_key(k, "hkdf test aes props key");

            // Usability: the derived key produces an HMAC tag of the digest
            // size.
            let mut unmask = HsmHmacKeyUnmaskAlgo::default();
            let hk = HsmKeyManager::unmask_key(session, &mut unmask, &hmac_blob)
                .map_err(|e| EngineError::wrap("unmask hmac key", e))?;
            let mut algo = HsmHmacAlgo::new();
            let tag = HsmSigner::sign_vec(&mut algo, &hk, b"hkdf playground tag");
            crate::context::delete_hsm_key(hk, "hkdf test hmac sign key");
            let tag = tag.map_err(|e| EngineError::wrap("hmac sign", e))?;
            assert_eq!(tag.len(), 48, "hmac-sha384 tag size");
            Ok(())
        })?;

        // Matrix coverage: derive across digests (HMAC kind follows the digest)
        // and AES key sizes, unmask each and confirm the kind and bit length.
        // SHA-384/HMAC and AES-256 are already covered above.
        //
        // Each derive is driven through the engine (try_hkdf → EVP_PKEY_derive
        // → the handler's own with_session), so the blobs are collected first
        // and unmasked afterwards: unmasking inside a with_session that also
        // drove a derive would re-enter the session lock and deadlock.
        let matrix = [
            ("SHA256", "hmac", 256u32, HsmKeyKind::HmacSha256),
            ("SHA512", "hmac", 512, HsmKeyKind::HmacSha512),
            ("SHA256", "aes", 128, HsmKeyKind::Aes),
            ("SHA256", "aes", 192, HsmKeyKind::Aes),
        ];
        let mut derived = Vec::new();
        for (md, ktype, bits, kind) in matrix {
            let bits_s = bits.to_string();
            let blob = try_hkdf(
                engine_raw,
                &[
                    ("md", md),
                    ("tsra.ikm_file", ikm),
                    ("derived_key_type", ktype),
                    ("derived_key_bits", bits_s.as_str()),
                ],
                None,
            )
            .map_err(|e| EngineError::Other(format!("hkdf {md}/{ktype}/{bits} failed: {e}")))?;
            assert!(!blob.is_empty(), "empty {ktype}/{bits} blob");
            derived.push((blob, bits, kind, md, ktype));
        }
        data.with_session(|session| {
            for (blob, bits, kind, md, ktype) in &derived {
                let mut unmask = HsmGenericSecretKeyUnmaskAlgo::default();
                let k = HsmKeyManager::unmask_key(session, &mut unmask, blob)
                    .map_err(|e| EngineError::wrap("unmask matrix blob", e))?;
                assert_eq!(k.kind(), *kind, "kind for {md}/{ktype}/{bits}");
                assert_eq!(k.bits(), *bits, "bits for {md}/{ktype}/{bits}");
                crate::context::delete_hsm_key(k, "hkdf matrix key");
            }
            Ok(())
        })?;

        // Teardown (see run_keygen for the release ordering contract).
        // SAFETY: raw is the owning key from keygen.
        let agreed: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        drop(agreed);
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        for p in [&agree_blob, &ikm_path, &out] {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }

    /// Derive through `EVP_PKEY_derive` against our engine: returns the masked
    /// blob (buffer mode) or an empty vec after writing `output_file`.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn derive_masked(
        engine_raw: *mut ffi::ENGINE,
        local: *mut ffi::EVP_PKEY,
        peer: *mut ffi::EVP_PKEY,
        output_file: Option<&Path>,
    ) -> Vec<u8> {
        use std::ffi::CString;

        // SAFETY: standard EVP derive sequence; all return codes checked.
        unsafe {
            let ctx = ffi::EVP_PKEY_CTX_new(local, engine_raw);
            assert!(!ctx.is_null(), "EVP_PKEY_CTX_new(pkey, engine)");
            assert_eq!(ffi::EVP_PKEY_derive_init(ctx), 1, "EVP_PKEY_derive_init");
            assert_eq!(
                ffi::EVP_PKEY_derive_set_peer(ctx, peer),
                1,
                "EVP_PKEY_derive_set_peer"
            );
            if let Some(path) = output_file {
                let k = CString::new("output_file").unwrap();
                let v = CString::new(path.to_str().unwrap()).unwrap();
                assert_eq!(
                    ffi::EVP_PKEY_CTX_ctrl_str(ctx, k.as_ptr(), v.as_ptr()),
                    1,
                    "output_file"
                );
            }
            let mut len = 0usize;
            assert_eq!(
                ffi::EVP_PKEY_derive(ctx, std::ptr::null_mut(), &mut len),
                1,
                "derive size query"
            );
            let expected = if output_file.is_some() {
                tsra_ossl_engine_core::FILE_OUTPUT_SIZE_HINT
            } else {
                tsra_ossl_engine_core::MASKED_KEY_MAX_BUFFER
            };
            assert_eq!(len, expected);
            let mut buf = vec![0u8; len];
            assert_eq!(
                ffi::EVP_PKEY_derive(ctx, buf.as_mut_ptr(), &mut len),
                1,
                "derive"
            );
            buf.truncate(len);
            ffi::EVP_PKEY_CTX_free(ctx);
            buf
        }
    }

    /// Generate a keyAgreement key through the pkey method, derive against a
    /// software peer in buffer and output_file modes, reload the masked EC
    /// blob and derive again, and pin the negatives (agreement keys must not
    /// sign; a peer on another curve is rejected at set_peer).
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn run_derive(data: EngineData, dir: &Path, curve: &str) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        let blob_path = dir.join(format!("engine-agree-{curve}-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&blob_path);
        let raw = try_armed_keygen(
            engine_raw,
            curve,
            Some(&blob_path),
            &[
                ("tsra.session", "false"),
                ("tsra.key_usage", "keyAgreement"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("keyAgreement keygen failed: {e}")))?;

        // Software peer on the same curve.
        let nid = match curve {
            "P-256" => Nid::X9_62_PRIME256V1,
            "P-521" => Nid::SECP521R1,
            _ => Nid::SECP384R1,
        };
        let group = EcGroup::from_curve_name(nid).unwrap();
        let peer = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let peer_raw: *mut ffi::EVP_PKEY = peer.as_ptr().cast();

        // Buffer mode: the masked blob of the derived secret.
        let blob = derive_masked(engine_raw, raw, peer_raw, None);
        assert!(!blob.is_empty(), "buffer-mode derive produced no blob");

        // File mode: blob to disk, nothing in the buffer.
        let out = dir.join(format!("engine-derived-{curve}-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&out);
        let returned = derive_masked(engine_raw, raw, peer_raw, Some(&out));
        assert!(returned.is_empty(), "file-mode derive must return no bytes");
        let written = std::fs::metadata(&out)
            .map_err(|e| EngineError::wrap("stat derived blob", e))?
            .len();
        assert!(written > 0, "derived blob not written");

        // An agreement key must not sign.
        // SAFETY: DigestSign on the agreement key must fail at the HSM.
        unsafe {
            let md_ctx = ffi::EVP_MD_CTX_new();
            assert!(!md_ctx.is_null());
            assert_eq!(
                ffi::EVP_DigestSignInit(
                    md_ctx,
                    std::ptr::null_mut(),
                    ffi::EVP_sha384(),
                    std::ptr::null_mut(),
                    raw
                ),
                1
            );
            let msg = b"keyAgreement keys must not sign";
            let mut sig_len = 0usize;
            let mut rc = ffi::EVP_DigestSign(
                md_ctx,
                std::ptr::null_mut(),
                &mut sig_len,
                msg.as_ptr(),
                msg.len(),
            );
            if rc == 1 {
                let mut sig = vec![0u8; sig_len];
                rc = ffi::EVP_DigestSign(
                    md_ctx,
                    sig.as_mut_ptr(),
                    &mut sig_len,
                    msg.as_ptr(),
                    msg.len(),
                );
            }
            assert_ne!(rc, 1, "keyAgreement key must not sign");
            ffi::ERR_clear_error();
            ffi::EVP_MD_CTX_free(md_ctx);
        }

        // The masked EC blob reloads and derives (the loaded-key path).
        let uri = format!("tsra://{};type=ec", blob_path.display());
        let reloaded_raw = crate::keyload::load_key(
            &engine,
            slot.get(&engine)
                .ok_or(EngineError::NullParam("engine_data"))?,
            &uri,
        )?;
        let blob2 = derive_masked(engine_raw, reloaded_raw, peer_raw, None);
        assert!(!blob2.is_empty(), "loaded-key derive produced no blob");

        // A peer on a different curve is rejected at set_peer.
        let other = if nid == Nid::SECP384R1 {
            Nid::X9_62_PRIME256V1
        } else {
            Nid::SECP384R1
        };
        let other_group = EcGroup::from_curve_name(other).unwrap();
        let bad_peer = PKey::from_ec_key(EcKey::generate(&other_group).unwrap()).unwrap();
        // SAFETY: set_peer must reject the group mismatch; ctx is freed here.
        unsafe {
            let ctx = ffi::EVP_PKEY_CTX_new(raw, engine_raw);
            assert!(!ctx.is_null());
            assert_eq!(ffi::EVP_PKEY_derive_init(ctx), 1);
            assert_ne!(
                ffi::EVP_PKEY_derive_set_peer(ctx, bad_peer.as_ptr().cast()),
                1,
                "curve-mismatch peer must be rejected"
            );
            ffi::ERR_clear_error();
            ffi::EVP_PKEY_CTX_free(ctx);
        }

        // Teardown (see run_keygen for the release ordering contract).
        // SAFETY: raw is the owning key from keygen.
        let generated: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        // SAFETY: reloaded_raw is the owning key from load_key.
        let reloaded: PKey<Public> = unsafe { PKey::from_ptr(reloaded_raw.cast()) };
        drop(generated);
        drop(reloaded);
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        let _ = std::fs::remove_file(&blob_path);
        let _ = std::fs::remove_file(&out);
        Ok(())
    }

    /// Create an EC keygen context against `engine_raw`, apply
    /// `ec_paramgen_curve:<curve>` + `tsra.masked_key:<blob>` + `extra`
    /// control strings (each must be accepted at the parameter surface), and
    /// run `EVP_PKEY_keygen`. Returns the generated key, or the OpenSSL error
    /// stack text if keygen itself fails.
    #[allow(unsafe_code)]
    #[allow(clippy::unwrap_used)]
    pub(super) fn try_armed_keygen(
        engine_raw: *mut ffi::ENGINE,
        curve: &str,
        blob: Option<&Path>,
        extra: &[(&str, &str)],
    ) -> Result<*mut ffi::EVP_PKEY, String> {
        use std::ffi::CString;
        use std::ffi::c_int;

        let cstr = |s: &str| CString::new(s).unwrap();
        let mut opts = vec![(cstr("ec_paramgen_curve"), cstr(curve))];
        if let Some(blob) = blob {
            opts.push((cstr("tsra.masked_key"), cstr(blob.to_str().unwrap())));
        }
        opts.extend(extra.iter().map(|(k, v)| (cstr(k), cstr(v))));

        // SAFETY: standard EVP_PKEY keygen sequence against our engine; every
        // return code is checked and the ctx is freed on all paths.
        unsafe {
            let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_EC as c_int, engine_raw);
            assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(EC, engine)");
            assert_eq!(ffi::EVP_PKEY_keygen_init(ctx), 1, "EVP_PKEY_keygen_init");
            for (key, value) in &opts {
                assert_eq!(
                    ffi::EVP_PKEY_CTX_ctrl_str(ctx, key.as_ptr(), value.as_ptr()),
                    1,
                    "pkey option {key:?} must be accepted at the parameter surface"
                );
            }
            let mut pkey = std::ptr::null_mut();
            let rc = ffi::EVP_PKEY_keygen(ctx, &mut pkey);
            ffi::EVP_PKEY_CTX_free(ctx);
            if rc == 1 {
                assert!(!pkey.is_null(), "keygen returned a NULL EVP_PKEY");
                Ok(pkey)
            } else {
                if !pkey.is_null() {
                    ffi::EVP_PKEY_free(pkey);
                }
                Err(openssl::error::ErrorStack::get().to_string())
            }
        }
    }

    /// Generate a key on the HSM through the real `EVP_PKEY_keygen` path (see
    /// [`keygen_engine`] / [`try_armed_keygen`]). Signs with the returned key,
    /// verifies in software, and reloads the written masked blob through the
    /// loader to prove the generate→persist→reload cycle closes. `curve` is
    /// the OpenSSL curve name (e.g. "P-384"). Backend-agnostic: the caller
    /// opens `data` against the simulator or a real device.
    #[allow(unsafe_code)]
    pub(super) fn run_keygen(data: EngineData, dir: &Path, curve: &str) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        tsra_ossl_engine_core::asn1_method::register_ec_asn1_method::<crate::asn1::TsraEcAsn1>(
            &engine,
        )?;

        let blob_path = dir.join(format!("engine-keygen-{curve}-{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&blob_path);
        // The curve's conventional digest.
        // SAFETY: the EVP_sha* accessors return process-lifetime constants.
        let (evp_md, verifier_md) = unsafe {
            match curve {
                "P-256" => (ffi::EVP_sha256(), MessageDigest::sha256()),
                "P-521" => (ffi::EVP_sha512(), MessageDigest::sha512()),
                _ => (ffi::EVP_sha384(), MessageDigest::sha384()),
            }
        };

        // The provider-parity companions are passed explicitly with their
        // (only) supported values.
        let raw = try_armed_keygen(
            engine_raw,
            curve,
            Some(&blob_path),
            &[
                ("tsra.session", "false"),
                ("tsra.key_usage", "digitalSignature"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("keygen failed: {e}")))?;
        let blob_len = std::fs::metadata(&blob_path)
            .map_err(|e| EngineError::wrap("stat masked blob", e))?
            .len();
        assert!(blob_len > 0, "masked blob not written");

        // The generated key must sign immediately (HSM sign_sig), verifying in
        // software against its own public half.
        let msg = b"engine ecdsa signing with a generated key";
        let sig = evp_digest_sign(raw, msg, evp_md);
        assert!(!sig.is_empty(), "generated key produced an empty signature");
        // SAFETY: raw is the owning EVP_PKEY from keygen.
        let generated: PKey<Public> = unsafe { PKey::from_ptr(raw.cast()) };
        let pub_der = generated
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode generated public key", e))?;
        let pubkey = PKey::public_key_from_der(&pub_der)
            .map_err(|e| EngineError::wrap("parse public key", e))?;
        let mut verifier = Verifier::new(verifier_md, &pubkey)
            .map_err(|e| EngineError::wrap("init verifier", e))?;
        verifier
            .update(msg)
            .map_err(|e| EngineError::wrap("verifier update", e))?;
        assert!(
            verifier
                .verify(&sig)
                .map_err(|e| EngineError::wrap("verify", e))?,
            "generated key's signature must verify"
        );

        // Provider parity: -text (EVP_PKEY_print_private) prints the info
        // block, and a private-key export fails with the one clear refusal
        // instead of the raw i2d error trail.
        // SAFETY: mem BIO + valid pkey; BIO_ctrl(BIO_CTRL_INFO) hands out a
        // borrowed pointer to the BIO's buffer.
        unsafe {
            let bio = ffi::BIO_new(ffi::BIO_s_mem());
            assert!(!bio.is_null());
            assert_eq!(
                ffi::EVP_PKEY_print_private(bio, raw, 0, std::ptr::null_mut()),
                1,
                "EVP_PKEY_print_private"
            );
            let mut data: *mut std::ffi::c_char = std::ptr::null_mut();
            let len = ffi::BIO_ctrl(
                bio,
                ffi::BIO_CTRL_INFO as std::ffi::c_int,
                0,
                (&raw mut data).cast::<std::ffi::c_void>(),
            );
            assert!(len > 0);
            let text = std::str::from_utf8(std::slice::from_raw_parts(
                data.cast::<u8>(),
                usize::try_from(len).map_err(|_| EngineError::Other("BIO len".into()))?,
            ))
            .map_err(|_| EngineError::Other("print output is not UTF-8".into()))?;
            assert!(
                text.contains("==== PrivateKeyInfo (PKCS#8) ===="),
                "missing provider-parity block: {text}"
            );
            assert!(
                text.contains(&format!("curve                : {curve}")),
                "missing curve line for {curve}: {text}"
            );
            ffi::BIO_free(bio);

            let p8 = ffi::EVP_PKEY2PKCS8(raw);
            assert!(
                p8.is_null(),
                "private export of an HSM-backed key must be refused"
            );
            let err = openssl::error::ErrorStack::get().to_string();
            assert!(
                err.contains("cannot be exported"),
                "missing refusal message: {err}"
            );
        }

        // The written blob must reload through the loader and carry the same
        // public key.
        let uri = format!("tsra://{};type=ec", blob_path.display());
        let reloaded_raw = crate::keyload::load_key(
            &engine,
            slot.get(&engine)
                .ok_or(EngineError::NullParam("engine_data"))?,
            &uri,
        )?;
        // SAFETY: reloaded_raw is the owning EVP_PKEY from load_key.
        let reloaded: PKey<Public> = unsafe { PKey::from_ptr(reloaded_raw.cast()) };
        let reloaded_der = reloaded
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode reloaded public key", e))?;
        assert_eq!(reloaded_der, pub_der, "reloaded blob public key mismatch");

        // Drop the keys (releasing their engine refs), drop the parked
        // EngineData (deleting the HSM keys), then the test engine.
        drop(generated);
        drop(reloaded);
        let _ = slot.take(&mut engine)?;
        // Leave the global ASN1 table while the ENGINE is still alive
        // (production does this in the destroy hook, which runs mid-free).
        tsra_ossl_engine_core::asn1_method::release_ec_asn1_method(&engine);
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        // The framework freed this engine's pkey method during ENGINE_free;
        // drop the stale table entry (address-only, nothing dereferenced).
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        let _ = std::fs::remove_file(&blob_path);
        Ok(())
    }

    /// A software key on `curve` (an OpenSSL curve name) with its digests:
    /// the `EVP_MD` for engine signing and the `MessageDigest` for software
    /// verification.
    #[allow(unsafe_code)]
    fn software_ec_key(
        curve: &str,
    ) -> EngineResult<(PKey<Private>, *const ffi::EVP_MD, MessageDigest)> {
        // SAFETY: the EVP_sha* accessors return process-lifetime constants.
        let (nid, evp_md, md) = unsafe {
            match curve {
                "P-256" => (
                    Nid::X9_62_PRIME256V1,
                    ffi::EVP_sha256(),
                    MessageDigest::sha256(),
                ),
                "P-384" => (Nid::SECP384R1, ffi::EVP_sha384(), MessageDigest::sha384()),
                "P-521" => (Nid::SECP521R1, ffi::EVP_sha512(), MessageDigest::sha512()),
                other => return Err(EngineError::Other(format!("no test curve {other}"))),
            }
        };
        let group = EcGroup::from_curve_name(nid).map_err(|e| EngineError::wrap("ec group", e))?;
        let ec = EcKey::generate(&group).map_err(|e| EngineError::wrap("gen sw ec", e))?;
        let key = PKey::from_ec_key(ec).map_err(|e| EngineError::wrap("wrap sw ec", e))?;
        Ok((key, evp_md, md))
    }

    /// Wrap `pkcs8` against the HSM's unwrapping public key, as an external
    /// party holding that key would for `tsra.wrapped_key`.
    fn wrap_for_import(engine: &Engine, pkcs8: &[u8]) -> EngineResult<Vec<u8>> {
        let slot = crate::engine_impl::engine_data_slot()?;
        let data = slot
            .get(engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        data.with_session(|session| {
            data.with_unwrapping_key(session, |_unwrap_priv, unwrap_pub| {
                let mut wrap = tsra_api::HsmRsaAesWrapAlgo::new(
                    crate::import::WRAP_HASH,
                    crate::import::WRAP_KEK_BYTES,
                );
                HsmEncrypter::encrypt_vec(&mut wrap, unwrap_pub, pkcs8)
                    .map_err(|e| EngineError::wrap("external RSA-AES wrap", e))
            })
        })
    }

    /// The DER public key of the live `raw`.
    #[allow(unsafe_code)]
    fn public_der(raw: *mut ffi::EVP_PKEY) -> EngineResult<Vec<u8>> {
        // SAFETY: raw is a live EVP_PKEY; up-ref it so the wrapper owns its own
        // reference.
        let key: PKey<Public> = unsafe {
            ffi::EVP_PKEY_up_ref(raw);
            PKey::from_ptr(raw.cast())
        };
        key.public_key_to_der()
            .map_err(|e| EngineError::wrap("encode public key", e))
    }

    /// Sign through the engine key `raw` with `evp_md` and assert the signature
    /// verifies under the software key `sw` with `md`.
    fn assert_signs_as(
        raw: *mut ffi::EVP_PKEY,
        sw: &PKey<Private>,
        evp_md: *const ffi::EVP_MD,
        md: MessageDigest,
    ) -> EngineResult<()> {
        let msg = b"engine ecdsa signing with an imported key";
        let sig = evp_digest_sign(raw, msg, evp_md);
        let mut verifier =
            Verifier::new(md, sw).map_err(|e| EngineError::wrap("init verifier", e))?;
        verifier
            .update(msg)
            .map_err(|e| EngineError::wrap("verifier update", e))?;
        assert!(
            verifier
                .verify(&sig)
                .map_err(|e| EngineError::wrap("verify", e))?,
            "the engine key's signature must verify under the software key"
        );
        Ok(())
    }

    /// Import a software EC key on `curve` through `EVP_PKEY_keygen` from each
    /// source — `tsra.input_key` as PKCS#8 and as SEC1 DER (also without or
    /// with a compressed public key, see
    /// [`ec_key_forms`](crate::import::ec_key_forms)), `tsra.wrapped_key` —
    /// and check the result is that key: same public key, its signatures
    /// verify in software, and the masked blob reloads with the same public
    /// key. Also imports it as a `keyAgreement` key (derives) and as a session
    /// key without a blob (signs). Backend-agnostic.
    #[allow(unsafe_code)]
    pub(super) fn run_ec_import(data: EngineData, dir: &Path, curve: &str) -> EngineResult<()> {
        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        tsra_ossl_engine_core::asn1_method::register_ec_asn1_method::<crate::asn1::TsraEcAsn1>(
            &engine,
        )?;

        let (sw, evp_md, md) = software_ec_key(curve)?;
        let sw_pub = sw
            .public_key_to_der()
            .map_err(|e| EngineError::wrap("encode sw pub", e))?;
        let pkcs8 = sw
            .private_key_to_pkcs8()
            .map_err(|e| EngineError::wrap("encode pkcs8", e))?;
        let sec1 = sw
            .ec_key()
            .and_then(|ec| ec.private_key_to_der())
            .map_err(|e| EngineError::wrap("encode sec1", e))?;
        let wrapped = wrap_for_import(&engine, &pkcs8)?;

        let tag = format!("{curve}-{}", std::process::id());
        let pkcs8_path = dir.join(format!("ec-import-pkcs8-{tag}.der"));
        let sec1_path = dir.join(format!("ec-import-sec1-{tag}.der"));
        let wrapped_path = dir.join(format!("ec-import-wrapped-{tag}.bin"));
        let blob_path = dir.join(format!("ec-import-masked-{tag}.bin"));
        // The forms OpenSSL parses; SEC1 without a public key is a reject.
        let [_, forms @ ..] = crate::import::ec_key_forms(&sw)?;
        let form_paths: Vec<_> = (0..forms.len())
            .map(|i| dir.join(format!("ec-import-form{i}-{tag}.der")))
            .collect();
        for (path, bytes) in [
            (&pkcs8_path, &pkcs8),
            (&sec1_path, &sec1),
            (&wrapped_path, &wrapped),
        ]
        .into_iter()
        .chain(form_paths.iter().zip(forms.iter().map(|(_, der)| der)))
        {
            let _ = std::fs::remove_file(path);
            write_key_material(path, bytes).map_err(|e| EngineError::wrap("write source", e))?;
        }
        let path_str = |p: &Path| {
            p.to_str()
                .map(str::to_owned)
                .ok_or(EngineError::Other("path".into()))
        };

        for (option, source) in [
            ("tsra.input_key", &pkcs8_path),
            ("tsra.input_key", &sec1_path),
            ("tsra.wrapped_key", &wrapped_path),
        ]
        .into_iter()
        .chain(form_paths.iter().map(|p| ("tsra.input_key", p)))
        {
            let _ = std::fs::remove_file(&blob_path);
            let raw = try_armed_keygen(
                engine_raw,
                curve,
                Some(&blob_path),
                &[(option, &path_str(source)?)],
            )
            .map_err(|e| {
                EngineError::Other(format!("{option} {} import: {e}", source.display()))
            })?;
            assert_eq!(public_der(raw)?, sw_pub, "imported public key ({option})");
            assert_signs_as(raw, &sw, evp_md, md)?;

            let uri = format!("tsra://{};type=ec", blob_path.display());
            let reloaded = crate::keyload::load_key(
                &engine,
                slot.get(&engine)
                    .ok_or(EngineError::NullParam("engine_data"))?,
                &uri,
            )?;
            assert_eq!(
                public_der(reloaded)?,
                sw_pub,
                "reloaded public key ({option})"
            );
            assert_signs_as(reloaded, &sw, evp_md, md)?;
            // SAFETY: raw and reloaded are the owning keys from keygen/load.
            unsafe {
                ffi::EVP_PKEY_free(raw);
                ffi::EVP_PKEY_free(reloaded);
            }
        }

        // keyAgreement: derives against a software peer.
        let (peer, _, _) = software_ec_key(curve)?;
        let raw = try_armed_keygen(
            engine_raw,
            curve,
            Some(&blob_path),
            &[
                ("tsra.input_key", &path_str(&pkcs8_path)?),
                ("tsra.key_usage", "keyAgreement"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("keyAgreement import: {e}")))?;
        assert_eq!(public_der(raw)?, sw_pub, "imported keyAgreement public key");
        let secret = derive_masked(engine_raw, raw, peer.as_ptr().cast(), None);
        assert!(
            !secret.is_empty(),
            "the imported keyAgreement key must derive"
        );
        // SAFETY: raw is the owning key from keygen.
        unsafe { ffi::EVP_PKEY_free(raw) };

        // Session key: no blob needed.
        let raw = try_armed_keygen(
            engine_raw,
            curve,
            None,
            &[
                ("tsra.input_key", &path_str(&pkcs8_path)?),
                ("tsra.session", "true"),
            ],
        )
        .map_err(|e| EngineError::Other(format!("session import: {e}")))?;
        assert_eq!(public_der(raw)?, sw_pub, "imported session public key");
        assert_signs_as(raw, &sw, evp_md, md)?;
        // SAFETY: raw is the owning key from keygen.
        unsafe { ffi::EVP_PKEY_free(raw) };

        // Teardown (see run_keygen for the release ordering contract).
        let _ = slot.take(&mut engine)?;
        tsra_ossl_engine_core::asn1_method::release_ec_asn1_method(&engine);
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        for p in [&pkcs8_path, &sec1_path, &wrapped_path, &blob_path]
            .into_iter()
            .chain(&form_paths)
        {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }

    /// EC imports that must fail with nothing written: both sources, no
    /// `tsra.masked_key`/`tsra.session`, a key on each curve requested as each
    /// other curve (either source), an RSA key or RSA wrapped blob, a
    /// corrupted, truncated or empty blob, bad plaintext (empty, truncated,
    /// trailing byte, not DER, SEC1 without public key) as `tsra.input_key`
    /// and wrapped as `tsra.wrapped_key`, a missing or symlinked source file.
    /// Backend-agnostic.
    #[allow(unsafe_code)]
    pub(super) fn run_ec_import_rejects(data: EngineData, dir: &Path) -> EngineResult<()> {
        use openssl::rsa::Rsa;

        let (mut engine, engine_raw) = keygen_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;

        let (p384, _, _) = software_ec_key("P-384")?;
        let pkcs8 = p384
            .private_key_to_pkcs8()
            .map_err(|e| EngineError::wrap("encode pkcs8", e))?;
        let wrapped = wrap_for_import(&engine, &pkcs8)?;
        let rsa = PKey::from_rsa(Rsa::generate(2048).map_err(|e| EngineError::wrap("gen rsa", e))?)
            .map_err(|e| EngineError::wrap("wrap rsa", e))?;
        let rsa_pkcs8 = rsa
            .private_key_to_pkcs8()
            .map_err(|e| EngineError::wrap("encode rsa pkcs8", e))?;
        let rsa_wrapped = wrap_for_import(&engine, &rsa_pkcs8)?;
        let mut corrupted = wrapped.clone();
        if let Some(last) = corrupted.last_mut() {
            *last ^= 1;
        }
        let truncated = wrapped[..wrapped.len() / 2].to_vec();
        let empty = Vec::new();

        let tag = std::process::id();
        let file = |name: &str| dir.join(format!("ec-import-reject-{name}-{tag}"));
        let sources = [
            ("pkcs8", &pkcs8),
            ("wrapped", &wrapped),
            ("rsa", &rsa_pkcs8),
            ("rsa-wrapped", &rsa_wrapped),
            ("corrupted", &corrupted),
            ("truncated", &truncated),
            ("empty", &empty),
        ];
        for (name, bytes) in sources {
            let _ = std::fs::remove_file(file(name));
            write_key_material(&file(name), bytes)
                .map_err(|e| EngineError::wrap("write source", e))?;
        }
        let symlink = file("symlink");
        let _ = std::fs::remove_file(&symlink);
        std::os::unix::fs::symlink(file("pkcs8"), &symlink)
            .map_err(|e| EngineError::wrap("symlink source", e))?;
        let missing = file("missing");
        let _ = std::fs::remove_file(&missing);
        let blob = file("masked");
        let s = |p: &Path| p.to_str().unwrap_or_default().to_owned();

        let cases: [(&str, &str, Option<&Path>, Vec<(&str, String)>, &str); 9] = [
            (
                "both sources",
                "P-384",
                Some(blob.as_path()),
                vec![
                    ("tsra.input_key", s(&file("pkcs8"))),
                    ("tsra.wrapped_key", s(&file("wrapped"))),
                ],
                "mutually exclusive",
            ),
            (
                "no masked_key or session",
                "P-384",
                None,
                vec![("tsra.input_key", s(&file("pkcs8")))],
                "need tsra.masked_key",
            ),
            (
                "RSA input_key",
                "P-384",
                Some(blob.as_path()),
                vec![("tsra.input_key", s(&file("rsa")))],
                "not an EC key",
            ),
            (
                "RSA wrapped_key",
                "P-384",
                Some(blob.as_path()),
                vec![("tsra.wrapped_key", s(&file("rsa-wrapped")))],
                "unwrap EC key",
            ),
            (
                "corrupted wrapped_key",
                "P-384",
                Some(blob.as_path()),
                vec![("tsra.wrapped_key", s(&file("corrupted")))],
                "unwrap EC key",
            ),
            (
                "truncated wrapped_key",
                "P-384",
                Some(blob.as_path()),
                vec![("tsra.wrapped_key", s(&file("truncated")))],
                "unwrap EC key",
            ),
            (
                "empty wrapped_key",
                "P-384",
                Some(blob.as_path()),
                vec![("tsra.wrapped_key", s(&file("empty")))],
                "unwrap EC key",
            ),
            (
                "missing input_key",
                "P-384",
                Some(blob.as_path()),
                vec![("tsra.input_key", s(&missing))],
                "masked key",
            ),
            (
                "symlinked input_key",
                "P-384",
                Some(blob.as_path()),
                vec![("tsra.input_key", s(&symlink))],
                "masked key",
            ),
        ];
        let check = |name: &str,
                     curve: &str,
                     masked: Option<&Path>,
                     opts: &[(&str, String)],
                     expected: &str|
         -> EngineResult<()> {
            let _ = std::fs::remove_file(&blob);
            let opts: Vec<(&str, &str)> = opts.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let result = try_armed_keygen(engine_raw, curve, masked, &opts);
            if let Ok(raw) = result {
                // SAFETY: raw is the owning key from keygen.
                unsafe { ffi::EVP_PKEY_free(raw) };
                return Err(EngineError::Other(format!("{name}: the import must fail")));
            }
            let err = result.err().unwrap_or_default();
            assert!(
                err.contains(expected),
                "{name}: expected {expected:?} in {err}"
            );
            assert!(!blob.exists(), "{name}: no masked blob may be written");
            Ok(())
        };
        for (name, curve, masked, opts, expected) in cases {
            check(name, curve, masked, &opts, expected)?;
        }

        let mut extra_files = Vec::new();
        let mut write_extra = |name: String, bytes: &[u8]| -> EngineResult<String> {
            let path = file(&name);
            let _ = std::fs::remove_file(&path);
            write_key_material(&path, bytes).map_err(|e| EngineError::wrap("write source", e))?;
            let path_str = s(&path);
            extra_files.push(path);
            Ok(path_str)
        };

        // A key on each curve, requested as each other curve.
        let curves = ["P-256", "P-384", "P-521"];
        for key_curve in curves {
            let (key, _, _) = software_ec_key(key_curve)?;
            let der = key
                .private_key_to_pkcs8()
                .map_err(|e| EngineError::wrap("encode pkcs8", e))?;
            let plain = write_extra(format!("curve-{key_curve}"), &der)?;
            let wrapped = write_extra(
                format!("curve-{key_curve}-wrapped"),
                &wrap_for_import(&engine, &der)?,
            )?;
            for curve in curves.into_iter().filter(|c| *c != key_curve) {
                check(
                    &format!("{key_curve} input_key as {curve}"),
                    curve,
                    Some(blob.as_path()),
                    &[("tsra.input_key", plain.clone())],
                    "is on curve",
                )?;
                check(
                    &format!("{key_curve} wrapped_key as {curve}"),
                    curve,
                    Some(blob.as_path()),
                    &[("tsra.wrapped_key", wrapped.clone())],
                    "unwrap EC key",
                )?;
            }
        }

        // Bad plaintext, as tsra.input_key and wrapped as tsra.wrapped_key.
        let mut trailing = pkcs8.clone();
        trailing.push(0);
        let [(no_pub_name, no_pub), ..] = crate::import::ec_key_forms(&p384)?;
        let bad = [
            ("empty", Vec::new(), "parse tsra.input_key DER"),
            (
                "truncated",
                pkcs8[..pkcs8.len() / 2].to_vec(),
                "parse tsra.input_key DER",
            ),
            ("trailing byte", trailing, "data after its DER key"),
            ("not DER", vec![0x41; 64], "parse tsra.input_key DER"),
            (no_pub_name, no_pub, "parse tsra.input_key DER"),
        ];
        for (i, (name, der, expected)) in bad.iter().enumerate() {
            let plain = write_extra(format!("bad-{i}"), der)?;
            let wrapped = write_extra(format!("bad-{i}-wrapped"), &wrap_for_import(&engine, der)?)?;
            check(
                &format!("{name} input_key"),
                "P-384",
                Some(blob.as_path()),
                &[("tsra.input_key", plain)],
                expected,
            )?;
            check(
                &format!("{name} wrapped_key"),
                "P-384",
                Some(blob.as_path()),
                &[("tsra.wrapped_key", wrapped)],
                "unwrap EC key",
            )?;
        }

        // Teardown (see run_keygen for the release ordering contract).
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        for name in [
            "pkcs8",
            "wrapped",
            "rsa",
            "rsa-wrapped",
            "corrupted",
            "truncated",
            "empty",
            "symlink",
            "masked",
        ] {
            let _ = std::fs::remove_file(file(name));
        }
        for path in extra_files {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }

    /// The HMAC key kinds: the HKDF digest name, the key bits and the matching
    /// EVP digest.
    #[allow(unsafe_code)]
    fn hmac_kinds() -> [(&'static str, u32, *const ffi::EVP_MD); 3] {
        // SAFETY: the EVP_sha* accessors return process-lifetime constants.
        unsafe {
            [
                ("SHA256", 256, ffi::EVP_sha256()),
                ("SHA384", 384, ffi::EVP_sha384()),
                ("SHA512", 512, ffi::EVP_sha512()),
            ]
        }
    }

    /// A masked ECDH shared secret written to `dir`, the IKM HMAC keys are
    /// derived from (HMAC keys come from HKDF; the HSM does not generate them
    /// on this session type).
    #[allow(unsafe_code)]
    fn hmac_ikm(engine_raw: *mut ffi::ENGINE, dir: &Path) -> EngineResult<std::path::PathBuf> {
        let tag = std::process::id();
        let agree_blob = dir.join(format!("hmac-agree-{tag}.bin"));
        let _ = std::fs::remove_file(&agree_blob);
        let raw = try_armed_keygen(
            engine_raw,
            "P-384",
            Some(&agree_blob),
            &[("tsra.key_usage", "keyAgreement")],
        )
        .map_err(|e| EngineError::Other(format!("keyAgreement keygen failed: {e}")))?;
        let group =
            EcGroup::from_curve_name(Nid::SECP384R1).map_err(|e| EngineError::wrap("group", e))?;
        let peer =
            PKey::from_ec_key(EcKey::generate(&group).map_err(|e| EngineError::wrap("peer", e))?)
                .map_err(|e| EngineError::wrap("peer", e))?;
        let secret = derive_masked(engine_raw, raw, peer.as_ptr().cast(), None);
        // SAFETY: raw is the owning key from keygen.
        unsafe { ffi::EVP_PKEY_free(raw) };
        let _ = std::fs::remove_file(&agree_blob);
        let ikm = dir.join(format!("hmac-ikm-{tag}.bin"));
        let _ = std::fs::remove_file(&ikm);
        write_key_material(&ikm, &secret).map_err(|e| EngineError::wrap("write IKM", e))?;
        Ok(ikm)
    }

    /// Derive an HMAC key with HKDF (`md`, `bits`) from `ikm`, write its masked
    /// blob to `path`, and return the SDK's MAC of each of `messages` under it.
    fn hmac_blob(
        engine_raw: *mut ffi::ENGINE,
        data: &EngineData,
        ikm: &Path,
        (md, bits): (&str, u32),
        path: &Path,
        messages: &[&[u8]],
    ) -> EngineResult<Vec<Vec<u8>>> {
        let ikm = ikm.to_str().ok_or(EngineError::Other("IKM path".into()))?;
        let bits_str = bits.to_string();
        let masked = try_hkdf(
            engine_raw,
            &[
                ("md", md),
                ("tsra.ikm_file", ikm),
                ("derived_key_type", "hmac"),
                ("derived_key_bits", &bits_str),
            ],
            None,
        )
        .map_err(|e| EngineError::Other(format!("HKDF-{md} HMAC key: {e}")))?;
        let macs = data.with_session(|session| {
            let key = HsmKeyManager::unmask_key(
                session,
                &mut tsra_api::HsmHmacKeyUnmaskAlgo::default(),
                &masked,
            )
            .map_err(|e| EngineError::wrap("unmask HMAC key", e))?;
            let macs = messages
                .iter()
                .map(|m| {
                    HsmSigner::sign_vec(&mut tsra_api::HsmHmacAlgo::new(), &key, m)
                        .map_err(|e| EngineError::wrap("SDK HMAC", e))
                })
                .collect::<EngineResult<Vec<_>>>();
            crate::context::delete_hsm_key(key, "test HMAC key");
            macs
        })?;
        let _ = std::fs::remove_file(path);
        write_key_material(path, &masked).map_err(|e| EngineError::wrap("write HMAC blob", e))?;
        Ok(macs)
    }

    /// MAC `chunks` (one update each) with `pkey` and `md` through
    /// `EVP_DigestSign*`; the OpenSSL error text on failure.
    #[allow(unsafe_code)]
    pub(super) fn try_hmac(
        pkey: *mut ffi::EVP_PKEY,
        md: *const ffi::EVP_MD,
        chunks: &[&[u8]],
    ) -> Result<Vec<u8>, String> {
        // SAFETY: the EVP_DigestSign sequence on a live key; the context is
        // freed on every path.
        unsafe {
            let ctx = ffi::EVP_MD_CTX_new();
            assert!(!ctx.is_null(), "EVP_MD_CTX_new");
            let result = (|| {
                if ffi::EVP_DigestSignInit(ctx, null_mut(), md, null_mut(), pkey) != 1 {
                    return Err(());
                }
                for chunk in chunks {
                    if ffi::EVP_DigestUpdate(ctx, chunk.as_ptr().cast(), chunk.len()) != 1 {
                        return Err(());
                    }
                }
                let mut len = 0usize;
                if ffi::EVP_DigestSignFinal(ctx, null_mut(), &mut len) != 1 {
                    return Err(());
                }
                let mut mac = vec![0u8; len];
                if ffi::EVP_DigestSignFinal(ctx, mac.as_mut_ptr(), &mut len) != 1 {
                    return Err(());
                }
                mac.truncate(len);
                Ok(mac)
            })();
            ffi::EVP_MD_CTX_free(ctx);
            result.map_err(|()| openssl::error::ErrorStack::get().to_string())
        }
    }

    /// An engine for the HMAC tests: the pkey methods, including HMAC. Undo with
    /// [`hmac_engine_teardown`].
    fn hmac_engine(data: EngineData) -> EngineResult<(Engine, *mut ffi::ENGINE)> {
        let (engine, engine_raw) = keygen_engine(data)?;
        tsra_ossl_engine_core::hmac_method::register_hmac_pkey_method(&engine)?;
        Ok((engine, engine_raw))
    }

    /// Drop the engine's HMAC keys and the parked EngineData, then free the
    /// engine (see run_keygen for the release ordering contract).
    #[allow(unsafe_code)]
    fn hmac_engine_teardown(mut engine: Engine, engine_raw: *mut ffi::ENGINE) -> EngineResult<()> {
        tsra_ossl_engine_core::hmac_method::release_hmac_keys(&engine);
        let slot = crate::engine_impl::engine_data_slot()?;
        let _ = slot.take(&mut engine)?;
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        Ok(())
    }

    /// HMAC with HSM keys of every kind through `EVP_DigestSign*` equals the
    /// SDK's HMAC under the same key, for 0, 1 and 1024 message bytes, in one
    /// update or in pieces; with no digest given (SHA-256) only the SHA-256 key
    /// MACs. Software HMAC keys keep working (RFC 4231 case 2) and a software
    /// key without key bytes is refused. Backend-agnostic.
    #[allow(unsafe_code)]
    pub(super) fn run_hmac(data: EngineData, dir: &Path) -> EngineResult<()> {
        use tsra_ossl_engine_core::hmac_method::HMAC_MAX_MESSAGE;

        let (engine, engine_raw) = hmac_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        let ed = slot
            .get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        let msg = pattern(HMAC_MAX_MESSAGE);
        let messages: [&[u8]; 3] = [&[], &msg[..1], &msg];
        let ikm = hmac_ikm(engine_raw, dir)?;

        for (md_name, bits, md) in hmac_kinds() {
            let path = dir.join(format!("hmac-{bits}-{}.bin", std::process::id()));
            let expected = hmac_blob(engine_raw, ed, &ikm, (md_name, bits), &path, &messages)?;
            let uri = format!("tsra://{};type=hmac", path.display());
            let pkey = crate::keyload::load_key(&engine, ed, &uri)?;
            for (m, want) in messages.iter().zip(&expected) {
                let mac = try_hmac(pkey, md, &[m])
                    .map_err(|e| EngineError::Other(format!("HMAC-{bits}: {e}")))?;
                assert_eq!(&mac, want, "HMAC-{bits} over {} bytes", m.len());
            }
            let pieces = try_hmac(pkey, md, &[&msg[..1], &msg[1..512], &msg[512..]])
                .map_err(|e| EngineError::Other(format!("HMAC-{bits} in pieces: {e}")))?;
            assert_eq!(pieces, expected[2], "HMAC-{bits} in pieces");
            // No digest given: OpenSSL's HMAC default, SHA-256.
            let default = try_hmac(pkey, std::ptr::null(), &[&msg]);
            if bits == 256 {
                assert_eq!(
                    default.map_err(EngineError::Other)?,
                    expected[2],
                    "default digest"
                );
            } else {
                assert!(
                    default.is_err_and(|e| e.contains("computes with digest")),
                    "HMAC-{bits} with the default digest"
                );
            }
            // SAFETY: pkey is the owning key from load_key.
            unsafe { ffi::EVP_PKEY_free(pkey) };
            let _ = std::fs::remove_file(&path);
        }
        let _ = std::fs::remove_file(&ikm);

        // SAFETY: software HMAC keys built through the public API, freed below.
        unsafe {
            let key = b"Jefe";
            let sw = ffi::EVP_PKEY_new_raw_private_key(
                ffi::EVP_PKEY_HMAC as c_int,
                null_mut(),
                key.as_ptr(),
                key.len(),
            );
            assert!(!sw.is_null(), "software HMAC key");
            let mac = try_hmac(sw, ffi::EVP_sha256(), &[b"what do ya want for nothing?"])
                .map_err(EngineError::Other)?;
            let rfc4231_case2: [u8; 32] = [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43,
            ];
            assert_eq!(mac, rfc4231_case2, "software HMAC (RFC 4231 test case 2)");

            let empty = ffi::EVP_PKEY_new();
            assert!(!empty.is_null());
            assert_eq!(
                ffi::EVP_PKEY_assign(
                    empty,
                    ffi::EVP_PKEY_HMAC as c_int,
                    ffi::ASN1_STRING_new().cast()
                ),
                1
            );
            assert!(
                try_hmac(empty, ffi::EVP_sha256(), &[b"m"]).is_err(),
                "a software key without key bytes must be refused"
            );
            ffi::EVP_PKEY_free(sw);
            ffi::EVP_PKEY_free(empty);
        }

        hmac_engine_teardown(engine, engine_raw)
    }

    /// HMAC uses that must fail: a digest other than the key's (incl. SHA-1),
    /// more than 1024 message bytes (at the update that crosses the limit), a
    /// short output buffer, a raw key on an HSM key's context, and HMAC and EC
    /// blobs under each other's URI type.
    /// Backend-agnostic.
    #[allow(unsafe_code)]
    pub(super) fn run_hmac_rejects(data: EngineData, dir: &Path) -> EngineResult<()> {
        use std::ffi::CString;

        use tsra_ossl_engine_core::hmac_method::HMAC_MAX_MESSAGE;

        let (engine, engine_raw) = hmac_engine(data)?;
        let slot = crate::engine_impl::engine_data_slot()?;
        let ed = slot
            .get(&engine)
            .ok_or(EngineError::NullParam("engine_data"))?;
        let path = dir.join(format!("hmac-reject-{}.bin", std::process::id()));
        let ikm = hmac_ikm(engine_raw, dir)?;
        hmac_blob(engine_raw, ed, &ikm, ("SHA256", 256), &path, &[])?;
        let _ = std::fs::remove_file(&ikm);
        let uri = format!("tsra://{};type=hmac", path.display());
        let pkey = crate::keyload::load_key(&engine, ed, &uri)?;
        let msg = pattern(HMAC_MAX_MESSAGE + 1);

        // SAFETY: EVP digest accessors return process-lifetime constants; the
        // contexts are freed on every path.
        unsafe {
            for (name, md) in [("SHA-384", ffi::EVP_sha384()), ("SHA-1", ffi::EVP_sha1())] {
                let err = try_hmac(pkey, md, &[b"m"]).expect_err(name);
                assert!(err.contains("computes with digest"), "{name}: {err}");
            }
            let err = try_hmac(pkey, ffi::EVP_sha256(), &[&msg[..1000], &msg[1000..]])
                .expect_err("1025 bytes");
            assert!(err.contains("at most 1024"), "1025 bytes: {err}");

            let ctx = ffi::EVP_MD_CTX_new();
            let mut pctx = null_mut();
            assert_eq!(
                ffi::EVP_DigestSignInit(ctx, &mut pctx, ffi::EVP_sha256(), null_mut(), pkey),
                1
            );
            let key = CString::new("key").unwrap_or_default();
            let value = CString::new("raw").unwrap_or_default();
            assert!(
                ffi::EVP_PKEY_CTX_ctrl_str(pctx, key.as_ptr(), value.as_ptr()) <= 0,
                "a raw key on an HSM key's context must be refused"
            );
            let mut short = [0u8; 16];
            let mut len = short.len();
            assert_ne!(
                ffi::EVP_DigestSignFinal(ctx, short.as_mut_ptr(), &mut len),
                1,
                "a 16-byte buffer for a 32-byte MAC must be refused"
            );
            let err = openssl::error::ErrorStack::get().to_string();
            assert!(err.contains("fewer than 32"), "short buffer: {err}");
            ffi::EVP_MD_CTX_free(ctx);
            ffi::EVP_PKEY_free(pkey);
        }

        let ec_path = dir.join(format!("hmac-reject-ec-{}.bin", std::process::id()));
        let (ec_blob, _) = generate_masked(ed, HsmEccCurve::P384)?;
        let _ = std::fs::remove_file(&ec_path);
        write_key_material(&ec_path, &ec_blob)
            .map_err(|e| EngineError::wrap("write EC blob", e))?;
        for uri in [
            format!("tsra://{};type=hmac", ec_path.display()),
            format!("tsra://{};type=ec", path.display()),
        ] {
            assert!(
                crate::keyload::load_key(&engine, ed, &uri).is_err(),
                "{uri} must not load"
            );
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&ec_path);

        hmac_engine_teardown(engine, engine_raw)
    }
}

#[cfg(test)]
mod sim {
    #![allow(clippy::unwrap_used)]

    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

    use openssl::ec::EcGroup;
    use openssl::ec::EcKey;
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use serial_test::serial;
    use tsra_api::HsmEccCurve;
    use tsra_api::HsmEccPrivateKey;
    use tsra_api::HsmEccSignAlgo;
    use tsra_api::HsmSigner;

    use super::*;

    /// Shared per-process MOBK path. The simulated device's BK3 is global to the
    /// process: the first test establishes it (plaintext OBK) and the engine
    /// persists the MOBK here; later tests re-init from that MOBK (re-running
    /// init_bk3 fails). Shared across tests so the second open sees the first
    /// open's persisted MOBK.
    fn shared_mobk_path() -> PathBuf {
        std::env::temp_dir().join(format!("engine-test-mobk-{}.bin", std::process::id()))
    }

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let n = N.fetch_add(1, Ordering::SeqCst);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("engine-ctx-{tag}-{pid}-{n}"));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Materialize a fresh P-384 key pair on disk + a 48-byte OBK, return
    /// settings pointing at them with resiliency enabled.
    fn caller_settings(scratch: &Scratch) -> ResiliencySettings {
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        // PKCS#8: FilePotaCallback signs via tsra_crypto, which accepts only
        // that private-key format.
        let priv_der = pkey.private_key_to_pkcs8().unwrap();
        let pub_der = pkey.public_key_to_der().unwrap();

        let priv_path = scratch.0.join("pota_priv.der");
        let pub_path = scratch.0.join("pota_pub.der");
        let obk_path = scratch.0.join("obk.bin");
        fs::write(&priv_path, &priv_der).unwrap();
        fs::write(&pub_path, &pub_der).unwrap();
        fs::write(&obk_path, vec![0u8; tsra_ossl_engine_resiliency::OBK_LEN]).unwrap();

        ResiliencySettings {
            enabled: true,
            storage_dir: scratch.0.join("res"),
            obk_source: HsmOwnerBackupKeySource::Caller,
            obk_path,
            mobk_path: shared_mobk_path(),
            pota_source: HsmPotaEndorsementSource::Caller,
            pota_priv_path: Some(priv_path),
            pota_pub_path: Some(pub_path),
        }
    }

    // `#[serial]`: these share the process-global simulated device (BK3 state),
    // so they must not run concurrently.
    #[test]
    #[serial]
    fn open_hsm_with_resiliency_succeeds() {
        let scratch = Scratch::new("open");
        // The storage dir is created by the open path (setup_storage_dir) with
        // mode 0700; pre-creating it here would inherit the umask and could be
        // rejected, so leave it to the open path to stay umask-independent.
        let settings = caller_settings(&scratch);
        let creds = HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN);

        let data = EngineData::new();
        assert!(!data.is_hsm_open());
        data.open_hsm_with(settings, creds).unwrap();
        assert!(data.is_hsm_open());
        // The simulator also offers 1.1.
        assert_eq!(opened_api_revs(&data), Some((API_REV, API_REV)));
    }

    /// Full engine key-load round trip: generate an EC key + its masked blob in
    /// the HSM, write the blob to disk, load it back through the engine's
    /// `load_private_key` path, and verify the returned EVP_PKEY's public key
    /// matches. Dropping the EVP_PKEY (no ex_data free callback) and then the
    /// EngineData (which deletes the loaded key from the HSM) must not crash.
    #[test]
    #[serial]
    fn load_ec_key_round_trips_through_engine() {
        let scratch = Scratch::new("load");
        // Leave the `res` storage dir to the open path (setup_storage_dir),
        // which creates it mode 0700; pre-creating it here would inherit the
        // umask and be rejected as insecure (see open_hsm_with_resiliency_succeeds).
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        for curve in round_trips::CURVES {
            round_trips::run_load(&data, curve).unwrap();
        }
    }

    /// Whether `key` can still sign on the device — the observation channel
    /// for the deletion tests. Signing is a real HSM round trip, unlike e.g.
    /// masked_key_vec, which returns a blob cached at key creation.
    fn hsm_sign_works(key: &HsmEccPrivateKey) -> bool {
        let mut algo = HsmEccSignAlgo::default();
        HsmSigner::sign_vec(&mut algo, key, &[0u8; 48]).is_ok()
    }

    // release_loaded_key must delete the key from the HSM, not merely drop
    // the Rust handle: signing through a surviving clone (Arc-shared device
    // handle) must fail after the release.
    #[test]
    #[serial]
    fn release_loaded_key_deletes_key_from_hsm() {
        let scratch = Scratch::new("release-del");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();

        let key = round_trips::generate_p384_key(&data).unwrap();
        let observer = key.clone();
        assert!(
            hsm_sign_works(&observer),
            "key must be usable before release"
        );

        let owner = std::ptr::dangling::<ffi::EC_KEY>();
        let _ = data.retain_loaded_key(key, owner);
        data.release_loaded_key(owner);
        assert!(
            !hsm_sign_works(&observer),
            "release_loaded_key must delete the key from the HSM"
        );
    }

    // EngineData teardown must delete every retained key (the Drop impl).
    // The observer's cloned session keeps the session alive, so the failure
    // is attributable to deletion, not to the session closing.
    #[test]
    #[serial]
    fn engine_teardown_deletes_retained_keys() {
        let scratch = Scratch::new("teardown-del");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();

        let key = round_trips::generate_p384_key(&data).unwrap();
        let observer = key.clone();
        assert!(
            hsm_sign_works(&observer),
            "key must be usable before teardown"
        );

        let _ = data.retain_loaded_key(key, std::ptr::dangling::<ffi::EC_KEY>());
        drop(data);
        assert!(
            !hsm_sign_works(&observer),
            "EngineData teardown must delete retained keys from the HSM"
        );
    }

    // Freeing an engine-bound EC_KEY must delete its HSM key once no copy uses
    // it (the EC_KEY_METHOD finish/copy hooks), not defer it to teardown.
    #[test]
    #[serial]
    #[allow(unsafe_code)]
    fn freeing_bound_ec_key_deletes_key_from_hsm() {
        let scratch = Scratch::new("free-del");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();

        let key = round_trips::generate_p384_key(&data).unwrap();
        let observer = key.clone();
        let der = tsra_api::HsmKeyCommonProps::pub_key_der_vec(&key).unwrap();
        let (engine, engine_raw) = round_trips::keygen_engine(data).unwrap();
        let slot = crate::engine_impl::engine_data_slot().unwrap();
        let data = slot.get(&engine).unwrap();
        let ec = crate::keyload::build_bound_ec_key(&engine, data, &der, key).unwrap();

        // SAFETY: ec is our engine-bound EC_KEY; the dup and both frees are
        // standard OpenSSL calls on keys we own. engine_raw is the ENGINE_new
        // ref from keygen_engine, freed after every key bound to it.
        unsafe {
            let dup = ffi::EC_KEY_dup(ec);
            assert!(!dup.is_null(), "EC_KEY_dup of a bound key");
            ffi::EC_KEY_free(ec);
            assert!(
                hsm_sign_works(&observer),
                "a live EC_KEY copy must keep the HSM key"
            );
            ffi::EC_KEY_free(dup);
            assert!(
                !hsm_sign_works(&observer),
                "freeing the last EC_KEY must delete its HSM key"
            );
            ffi::ENGINE_free(engine_raw);
        }
    }

    // EC_KEY_copy into an EC_KEY already bound to another HSM key overwrites
    // its ex_data without a finish: the displaced key must still be deleted,
    // and the shared one only once both EC_KEYs are gone.
    #[test]
    #[serial]
    #[allow(unsafe_code)]
    fn copy_into_bound_ec_key_deletes_displaced_key() {
        let scratch = Scratch::new("copy-over");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();

        let src_key = round_trips::generate_p384_key(&data).unwrap();
        let src_observer = src_key.clone();
        let src_der = tsra_api::HsmKeyCommonProps::pub_key_der_vec(&src_key).unwrap();
        let mut dest_keys = Vec::new();
        for _ in 0..3 {
            let key = round_trips::generate_p384_key(&data).unwrap();
            let der = tsra_api::HsmKeyCommonProps::pub_key_der_vec(&key).unwrap();
            dest_keys.push((key, der));
        }
        let (engine, engine_raw) = round_trips::keygen_engine(data).unwrap();
        let slot = crate::engine_impl::engine_data_slot().unwrap();
        let data = slot.get(&engine).unwrap();
        let src = crate::keyload::build_bound_ec_key(&engine, data, &src_der, src_key).unwrap();

        // SAFETY: src/dest are our engine-bound EC_KEYs; the copies and frees
        // are standard OpenSSL calls on keys we own. engine_raw is the
        // ENGINE_new ref from keygen_engine, freed after every key bound to it.
        unsafe {
            for (key, der) in dest_keys {
                let observer = key.clone();
                let dest = crate::keyload::build_bound_ec_key(&engine, data, &der, key).unwrap();
                assert!(!ffi::EC_KEY_copy(dest, src).is_null(), "EC_KEY_copy");
                assert!(
                    !hsm_sign_works(&observer),
                    "the key displaced by EC_KEY_copy must be deleted"
                );
                ffi::EC_KEY_free(dest);
                assert!(
                    hsm_sign_works(&src_observer),
                    "freeing a copy must keep the source's HSM key"
                );
            }
            ffi::EC_KEY_free(src);
            assert!(
                !hsm_sign_works(&src_observer),
                "freeing the last EC_KEY must delete its HSM key"
            );
            ffi::ENGINE_free(engine_raw);
        }
    }

    // EC_KEY_set_method runs finish on a still-live key: its HSM key must be
    // released and detached, so the later free neither touches nor releases
    // the freed pointer again.
    #[test]
    #[serial]
    #[allow(unsafe_code)]
    fn set_method_detaches_and_releases_ec_key() {
        let scratch = Scratch::new("set-method");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();

        let key = round_trips::generate_p384_key(&data).unwrap();
        let observer = key.clone();
        let der = tsra_api::HsmKeyCommonProps::pub_key_der_vec(&key).unwrap();
        let (engine, engine_raw) = round_trips::keygen_engine(data).unwrap();
        let slot = crate::engine_impl::engine_data_slot().unwrap();
        let data = slot.get(&engine).unwrap();
        let ec = crate::keyload::build_bound_ec_key(&engine, data, &der, key).unwrap();

        // SAFETY: ec is our engine-bound EC_KEY; set_method and free are
        // standard OpenSSL calls on a key we own. engine_raw is the ENGINE_new
        // ref from keygen_engine, freed after every key bound to it.
        unsafe {
            assert_eq!(ffi::EC_KEY_set_method(ec, ffi::EC_KEY_OpenSSL()), 1);
            assert!(
                crate::keyload::ec_key_hsm_key(ec).is_null(),
                "finish must detach the HSM key from a live EC_KEY"
            );
            assert!(
                !hsm_sign_works(&observer),
                "finish must release the HSM key"
            );
            ffi::EC_KEY_free(ec);
            ffi::ENGINE_free(engine_raw);
        }
    }

    // Ownership is tracked per owner: rebinding moves an owner off its old
    // key (returning it once unowned) and shared keys live until their last
    // owner goes.
    #[test]
    fn retained_keys_track_owners() {
        let keys = RetainedKeys::<u32>::new();
        let a = keys.retain(1, 10);
        let b = keys.retain(2, 20);
        assert_eq!(keys.rebind(30, a), (true, None));
        assert_eq!(keys.rebind(20, a), (true, Some(2)));
        assert_eq!(keys.rebind(20, a), (true, None));
        assert_eq!(keys.rebind(40, b), (false, None));
        assert_eq!(keys.release(10), None);
        assert_eq!(keys.release(30), None);
        assert_eq!(keys.rebind(20, std::ptr::null()), (true, Some(1)));
        assert_eq!(keys.release(20), None);
    }

    // A signature produced through a loaded key (HSM sign via our EC_KEY_METHOD,
    // reached the same way the ABI and CLI do — EVP_DigestSign*) must verify
    // against the key's public half in software.
    #[test]
    #[serial]
    fn sign_through_loaded_key_verifies() {
        let scratch = Scratch::new("sign");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        for curve in round_trips::CURVES {
            round_trips::run_sign(&data, curve).unwrap();
        }
    }

    // A digest longer than the curve order (SHA-512 over P-384, 64 > 48
    // bytes): software OpenSSL truncates the digest per the ECDSA spec, and the
    // HSM must agree — the signature it produces must verify in software with
    // the same digest. Pins the behavior so a firmware change breaking the
    // truncation convention is caught.
    #[test]
    #[serial]
    #[allow(unsafe_code)]
    fn sign_with_digest_longer_than_curve_order_verifies() {
        let scratch = Scratch::new("digestlen");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        // SAFETY: EVP_sha512 returns a process-lifetime constant.
        let md = unsafe { ffi::EVP_sha512() };
        round_trips::run_sign_with_md(&data, HsmEccCurve::P384, md, MessageDigest::sha512())
            .unwrap();
    }

    // Generate keys on the HSM through the real EVP_PKEY_keygen path — the
    // ABI equivalent of `openssl genpkey -engine tsra -algorithm EC
    // -pkeyopt ec_paramgen_curve:<curve> -pkeyopt tsra.masked_key:<path>` —
    // one round trip per supported curve (see round_trips::run_keygen).
    #[test]
    #[serial]
    fn keygen_via_pkey_method_signs_and_reloads() {
        for curve in ["P-256", "P-384", "P-521"] {
            let scratch = Scratch::new("keygen");
            let data = EngineData::new();
            data.open_hsm_with(
                caller_settings(&scratch),
                HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
            )
            .unwrap();
            round_trips::run_keygen(data, &scratch.0, curve).unwrap();
        }
    }

    // Import a software key into the HSM through the real EVP_PKEY_keygen path
    // — the ABI equivalent of `openssl genpkey -engine tsra -algorithm EC
    // -pkeyopt ec_paramgen_curve:<curve> -pkeyopt tsra.input_key:<der>
    // -pkeyopt tsra.masked_key:<path>` — from every source, per supported
    // curve (see round_trips::run_ec_import).
    #[test]
    #[serial]
    fn ec_import_via_pkey_method_matches_software_key() {
        for curve in ["P-256", "P-384", "P-521"] {
            let scratch = Scratch::new("ec-import");
            let data = EngineData::new();
            data.open_hsm_with(
                caller_settings(&scratch),
                HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
            )
            .unwrap();
            round_trips::run_ec_import(data, &scratch.0, curve).unwrap();
        }
    }

    // Bad EC imports fail with nothing written (see
    // round_trips::run_ec_import_rejects).
    #[test]
    #[serial]
    fn ec_import_rejects_bad_input() {
        let scratch = Scratch::new("ec-import-reject");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_ec_import_rejects(data, &scratch.0).unwrap();
    }

    // HMAC with HSM keys through EVP_DigestSign*, every key kind (see
    // round_trips::run_hmac).
    #[test]
    #[serial]
    fn hmac_via_pkey_method_matches_sdk() {
        let scratch = Scratch::new("hmac");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_hmac(data, &scratch.0).unwrap();
    }

    // HMAC uses that must fail (see round_trips::run_hmac_rejects).
    #[test]
    #[serial]
    fn hmac_rejects_bad_use() {
        let scratch = Scratch::new("hmac-reject");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_hmac_rejects(data, &scratch.0).unwrap();
    }

    // Import an external RSA key into the HSM through the real EVP_PKEY_keygen
    // (import) path — the ABI equivalent of `openssl genpkey -engine tsra
    // -algorithm RSA -pkeyopt tsra.input_key:<der> -pkeyopt
    // tsra.masked_key:<path>` — for both RSA-CRT (default) and plain RSA,
    // asserting the masked blob's kind and the reloaded public key (see
    // round_trips::run_rsa_import).
    #[test]
    #[serial]
    fn rsa_import_via_pkey_method_reloads() {
        for crt in [true, false] {
            let scratch = Scratch::new("rsa-import");
            let data = EngineData::new();
            data.open_hsm_with(
                caller_settings(&scratch),
                HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
            )
            .unwrap();
            round_trips::run_rsa_import(data, &scratch.0, crt).unwrap();
        }
    }

    // AES-CBC with HSM keys through the engine's ciphers, cross-checked
    // against the SDK on the same device (see round_trips::run_aes_cbc).
    #[test]
    #[serial]
    fn aes_cbc_via_engine_ciphers() {
        let scratch = Scratch::new("aes-cbc");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_aes_cbc(data, &scratch.0).unwrap();
    }

    #[test]
    #[serial]
    fn aes_gcm_via_engine_cipher() {
        let scratch = Scratch::new("aes-gcm");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_aes_gcm(data, &scratch.0).unwrap();
    }

    // AES-256-XTS with an HSM key through the engine's cipher, cross-checked
    // against the SDK on the same device (see round_trips::run_aes_xts).
    #[test]
    #[serial]
    fn aes_xts_via_engine_cipher() {
        let scratch = Scratch::new("aes-xts");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_aes_xts(data, &scratch.0).unwrap();
    }

    // The GENERATE_KEY ctrl command for every AES key kind and size (see
    // round_trips::run_generate_key).
    #[test]
    #[serial]
    fn generate_key_via_engine_ctrl() {
        let scratch = Scratch::new("generate-key");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_generate_key(data, &scratch.0).unwrap();
    }

    // A signature produced through a loaded/imported RSA key (HSM PKCS#1 v1.5
    // via our RSA_METHOD sign slot, reached through EVP_DigestSign like the ABI
    // and CLI do) must verify against the key's public half in software (see
    // round_trips::run_rsa_sign).
    #[test]
    #[serial]
    fn rsa_sign_through_loaded_key_verifies() {
        let scratch = Scratch::new("rsa-sign");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_rsa_sign(data, &scratch.0).unwrap();
    }

    // A software RSA key signed with PSS through the engine must be rejected (the
    // sign override never falls back to a software signature) — driven through a
    // real EVP_PKEY_sign on an engine-bound ctx, not the handler directly (see
    // round_trips::run_rsa_pss_rejects_software_key). No HSM is opened.
    #[test]
    #[serial]
    fn rsa_pss_software_key_rejected() {
        round_trips::run_rsa_pss_rejects_software_key(EngineData::new()).unwrap();
    }

    // Import an external RSA key through the pre-wrapped path
    // (`tsra.wrapped_key`): wrap a software PKCS#8 against the HSM's
    // unwrapping public key, import, and verify the masked kind and reloaded
    // public key (see round_trips::run_rsa_import_wrapped).
    #[test]
    #[serial]
    fn rsa_import_wrapped_via_pkey_method_reloads() {
        let scratch = Scratch::new("rsa-wrapped");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_rsa_import_wrapped(data, &scratch.0).unwrap();
    }

    // Export the HSM's unwrapping public key via `genpkey -algorithm RSA
    // -pkeyopt tsra.key_usage:keyWrapping`, asserting a usable 2048-bit RSA
    // public key and the non-2048 rejection (see
    // round_trips::run_rsa_export_unwrapping_key).
    #[test]
    #[serial]
    fn rsa_export_unwrapping_key_via_pkey_method() {
        let scratch = Scratch::new("rsa-export");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_rsa_export_unwrapping_key(data).unwrap();
    }

    // A direct-ABI keygen-bits setter (numeric ctrl, not the string form) must
    // be recorded so an armed import honors it — here keyWrapping with a
    // direct-set 3072 is rejected for not being 2048 (see
    // round_trips::run_rsa_keygen_bits_direct_ctrl).
    #[test]
    #[serial]
    fn rsa_keygen_bits_direct_ctrl_is_recorded() {
        let scratch = Scratch::new("rsa-bits");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_rsa_keygen_bits_direct_ctrl(data).unwrap();
    }

    // ECDH through the real EVP_PKEY_derive path — buffer and output_file
    // modes, blob reload, and the negatives — one round trip per supported
    // curve (see round_trips::run_derive).
    #[test]
    #[serial]
    fn derive_via_pkey_method_produces_masked_secret() {
        for curve in ["P-256", "P-384", "P-521"] {
            let scratch = Scratch::new("derive");
            let data = EngineData::new();
            data.open_hsm_with(
                caller_settings(&scratch),
                HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
            )
            .unwrap();
            round_trips::run_derive(data, &scratch.0, curve).unwrap();
        }
    }

    // Chained ECDH → HKDF: masked shared secret in, masked AES/HMAC keys
    // out, in all modes, plus the parameter negatives (see
    // round_trips::run_hkdf).
    #[test]
    #[serial]
    fn hkdf_via_pkey_method_derives_masked_keys() {
        let scratch = Scratch::new("hkdf");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_hkdf(data, &scratch.0).unwrap();
    }

    // An unarmed NID_hkdf context resolved through the engine must match the
    // built-in software HKDF byte-for-byte.
    #[test]
    #[serial]
    fn software_hkdf_delegates_unchanged() {
        let scratch = Scratch::new("hkdf-sw");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        let (mut engine, engine_raw) = round_trips::keygen_engine(data).unwrap();

        let opts = [
            ("md", "SHA256"),
            // Colon-delimited: OpenSSL's hex grammar must be accepted.
            ("hexkey", "00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"),
            ("salt", "pepper"),
            ("info", "context"),
        ];
        let via_engine = round_trips::try_hkdf(engine_raw, &opts, Some(42)).unwrap();
        let builtin = round_trips::try_hkdf(std::ptr::null_mut(), &opts, Some(42)).unwrap();
        assert_eq!(via_engine.len(), 42);
        assert_eq!(via_engine, builtin, "software HKDF must be unchanged");

        let slot = crate::engine_impl::engine_data_slot().unwrap();
        let _ = slot.take(&mut engine).unwrap();
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        #[allow(unsafe_code)]
        unsafe {
            ffi::ENGINE_free(engine_raw)
        };
    }

    // With the engine's ASN1 method globally registered, plain software EC
    // keys must serialize and parse exactly as before (the ported built-in
    // fallbacks; byte-exactness is pinned in engine-core's asn1_method tests).
    #[test]
    #[serial]
    #[allow(unsafe_code)]
    fn software_ec_keys_serialize_unchanged_under_registered_asn1_method() {
        let (engine, engine_raw) = new_test_engine();
        tsra_ossl_engine_core::asn1_method::register_ec_asn1_method::<crate::asn1::TsraEcAsn1>(
            &engine,
        )
        .unwrap();

        // Software key: generate, PKCS#8-encode (through our registered
        // priv_encode), parse back (through our priv_decode), and compare.
        let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let der = pkey.private_key_to_pkcs8().unwrap();
        let parsed = PKey::private_key_from_pkcs8(&der).unwrap();
        assert_eq!(
            parsed.public_key_to_der().unwrap(),
            pkey.public_key_to_der().unwrap(),
            "software key must round-trip unchanged"
        );

        tsra_ossl_engine_core::asn1_method::release_ec_asn1_method(&engine);
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
    }

    // `tsra.session:true` generates EC keys and imports an RSA key as HSM
    // session keys without a masked blob (see round_trips::run_session_keys).
    #[test]
    #[serial]
    fn session_keys_via_pkey_methods() {
        let scratch = Scratch::new("session-keys");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        round_trips::run_session_keys(data, &scratch.0).unwrap();
    }

    // A curve the HSM does not implement must fail keygen cleanly (the armed
    // context reaches our handler, which rejects the NID).
    #[test]
    #[serial]
    #[allow(unsafe_code)]
    fn keygen_rejects_unsupported_curve() {
        let scratch = Scratch::new("keygen-bad");
        let data = EngineData::new();
        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        let (mut engine, engine_raw) = round_trips::keygen_engine(data).unwrap();

        let blob = scratch.0.join("bad_curve.bin");
        let err = round_trips::try_armed_keygen(engine_raw, "secp256k1", Some(&blob), &[])
            .expect_err("keygen with an unsupported curve must fail");
        assert!(
            err.contains("unsupported curve"),
            "missing clear error: {err}"
        );
        assert!(!blob.exists(), "no blob may be written on failure");

        let slot = crate::engine_impl::engine_data_slot().unwrap();
        let _ = slot.take(&mut engine).unwrap();
        tsra_ossl_engine_core::pkey_method::release_pkey_methods(&engine);
        // SAFETY: engine_raw is the ENGINE_new ref from new_test_engine.
        unsafe { ffi::ENGINE_free(engine_raw) };
    }

    #[test]
    #[serial]
    fn open_hsm_is_idempotent() {
        let scratch = Scratch::new("idem");
        // See open_hsm_with_resiliency_succeeds: let the open path create the
        // storage dir at 0700 rather than depending on the umask here.
        let data = EngineData::new();
        let creds = HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN);

        data.open_hsm_with(
            caller_settings(&scratch),
            HsmCredentials::new(&DEFAULT_CRED_ID, &DEFAULT_CRED_PIN),
        )
        .unwrap();
        // Second call must not panic, must not re-open, must succeed.
        data.open_hsm_with(caller_settings(&scratch), creds)
            .unwrap();
        assert!(data.is_hsm_open());
    }

    /// Test helper: the revision range `min..=max`, each as (major, minor).
    fn rev_range(min: (u32, u32), max: (u32, u32)) -> HsmApiRevRange {
        HsmApiRevRange::new(
            HsmApiRev {
                major: min.0,
                minor: min.1,
            },
            HsmApiRev {
                major: max.0,
                minor: max.1,
            },
        )
    }

    /// Any range covering [`API_REV`] yields it, also when the device supports
    /// newer revisions.
    #[test]
    fn supported_api_rev_within_range() {
        for (min, max) in [((1, 0), (1, 0)), ((1, 0), (1, 1)), ((0, 9), (2, 0))] {
            let rev = supported_api_rev("part", rev_range(min, max)).unwrap();
            assert_eq!(rev, API_REV, "range {min:?}..={max:?}");
        }
    }

    /// A range above or below [`API_REV`] is refused, with both named in the
    /// error.
    #[test]
    fn supported_api_rev_outside_range_is_refused() {
        for (min, max, range) in [
            ((1, 1), (2, 0), "1.1 to 2.0"),
            ((2, 0), (2, 0), "2.0 to 2.0"),
            ((0, 1), (0, 9), "0.1 to 0.9"),
        ] {
            let err = supported_api_rev("part", rev_range(min, max))
                .unwrap_err()
                .to_string();
            let needs = format!("needs {}.{}", API_REV.major, API_REV.minor);
            assert!(err.contains("partition part"), "{err}");
            assert!(err.contains(range), "{err}");
            assert!(err.contains(&needs), "{err}");
        }
    }

    #[test]
    fn hex_decode_rejects_wrong_length() {
        assert!(decode_credential_hex("abcd", "X").is_err());
    }

    #[test]
    fn hex_decode_rejects_non_hex() {
        let s = "g".repeat(CREDENTIALS_HEX_SIZE);
        let err = decode_credential_hex(&s, "X").unwrap_err();
        assert!(err.to_string().contains("non-hex"), "{err}");
    }

    #[test]
    fn hex_decode_round_trip() {
        let s = "000102030405060708090a0b0c0d0e0f";
        assert_eq!(
            decode_credential_hex(s, "X").unwrap(),
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
    }

    // An unset credential must be a hard error, not a silent fallback.
    #[test]
    fn cred_field_missing_errors() {
        let r = cred_field("TSRA_CRED_FIELD_DEFINITELY_UNSET_XYZ");
        assert!(matches!(r, Err(EngineError::Other(_))));
    }
}

/// Hardware smoke test. Drives the full device open (`open_hsm_from_env`:
/// partition open → init → session) using the ambient `TSRA_*` environment,
/// so a real HSM host can validate a configuration end to end — e.g. the TPM
/// OBK/POTA sources, which the simulator cannot exercise.
///
/// Compiled only in non-sock builds and `#[ignore]`d, so it never runs in the
/// normal (sock) CI cell — invoke it explicitly on a provisioned host:
///
/// ```text
/// export TSRA_CREDENTIALS_ID=<32 hex>  TSRA_CREDENTIALS_PIN=<32 hex>
/// export TSRA_RESILIENCY_ENABLED=1        # turns on resiliency persistence (storage dir + MOBK/POTA callbacks)
/// export TSRA_OBK_SOURCE=tpm  TSRA_POTA_SOURCE=tpm  # source selection applies regardless of the flag above
/// # Storage dir must already exist, be mode 0700, and be owned by you. The
/// # default is /var/lib/tsra/resiliency; create it once (override with
/// # TSRA_RESILIENCY_STORAGE_DIR to use e.g. a path under $HOME):
/// sudo install -d -m 700 -o "$USER" /var/lib/tsra/resiliency
/// umask 0077
/// cargo test -p tsra_ossl_engine --features engine open_from_env_smoke -- --ignored --nocapture
/// ```
#[cfg(test)]
mod hw_tests {
    use openssl::hash::MessageDigest;
    use tsra_api::HsmEccCurve;

    use super::*;

    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn open_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        assert!(
            data.is_hsm_open(),
            "HSM should be open after open_hsm_from_env"
        );
        assert_eq!(opened_api_revs(&data), Some((API_REV, API_REV)));
        Ok(())
    }

    /// Hardware key-loading round trips against a real device, one per
    /// supported curve — the same flow
    /// `sim::load_ec_key_round_trips_through_engine` runs on the simulator (see
    /// [`super::round_trips::run_load`]).
    ///
    /// Same env setup as `open_from_env_smoke` (configure `TSRA_*` first):
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine load_ec_key_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn load_ec_key_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        for curve in round_trips::CURVES {
            round_trips::run_load(&data, curve)?;
        }
        Ok(())
    }

    /// Hardware ECDSA signing round trips against a real device, one per
    /// supported curve — the same flow
    /// `sim::sign_through_loaded_key_verifies` runs on the simulator (see
    /// [`super::round_trips::run_sign`]). Proves the device produces a valid
    /// ECDSA signature.
    ///
    /// Same env setup as `open_from_env_smoke` (configure `TSRA_*` first):
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine sign_ec_key_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn sign_ec_key_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        for curve in round_trips::CURVES {
            round_trips::run_sign(&data, curve)?;
        }
        Ok(())
    }

    /// A digest longer than the curve order (SHA-512 over P-384, 64 > 48 bytes)
    /// on a real device — the hardware counterpart of
    /// `sim::sign_with_digest_longer_than_curve_order_verifies`. The device
    /// must truncate per the ECDSA spec (its signature must verify in software
    /// with the same digest), so a firmware change breaking the truncation
    /// convention is caught on hardware, not only on the simulator.
    ///
    /// Same env setup as `open_from_env_smoke` (configure `TSRA_*` first):
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine sign_long_digest_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    #[allow(unsafe_code)]
    fn sign_long_digest_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        // SAFETY: EVP_sha512 returns a process-lifetime constant.
        let md = unsafe { ffi::EVP_sha512() };
        round_trips::run_sign_with_md(&data, HsmEccCurve::P384, md, MessageDigest::sha512())
    }

    /// Hardware EC keygen round trips against a real device, one per supported
    /// curve — the same flow `sim::keygen_via_pkey_method_signs_and_reloads`
    /// runs on the simulator (see [`super::round_trips::run_keygen`]): generate
    /// through `EVP_PKEY_keygen`, sign, verify in software, and reload the
    /// written masked blob.
    ///
    /// Same env setup as `open_from_env_smoke` (configure `TSRA_*` first):
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine keygen_ec_key_from_env_smoke -- --ignored --nocapture
    /// ```
    /// Hardware HMAC, same flows as the simulator tests (see
    /// [`super::round_trips::run_hmac`] and
    /// [`super::round_trips::run_hmac_rejects`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine hmac_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn hmac_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_hmac(data, &std::env::temp_dir())?;
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_hmac_rejects(data, &std::env::temp_dir())
    }

    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn keygen_ec_key_from_env_smoke() -> EngineResult<()> {
        for curve in ["P-256", "P-384", "P-521"] {
            let data = EngineData::new();
            data.open_hsm_from_env()?;
            round_trips::run_keygen(data, &std::env::temp_dir(), curve)?;
        }
        Ok(())
    }

    /// Hardware EC import from every source and the rejected inputs, same flow
    /// as the simulator tests (see [`super::round_trips::run_ec_import`] and
    /// [`super::round_trips::run_ec_import_rejects`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine ec_import_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn ec_import_from_env_smoke() -> EngineResult<()> {
        for curve in ["P-256", "P-384", "P-521"] {
            let data = EngineData::new();
            data.open_hsm_from_env()?;
            round_trips::run_ec_import(data, &std::env::temp_dir(), curve)?;
        }
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_ec_import_rejects(data, &std::env::temp_dir())
    }

    /// Hardware ECDH round trips, same flow as the simulator test (see
    /// [`super::round_trips::run_derive`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine derive_ec_key_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn derive_ec_key_from_env_smoke() -> EngineResult<()> {
        for curve in ["P-256", "P-384", "P-521"] {
            let data = EngineData::new();
            data.open_hsm_from_env()?;
            round_trips::run_derive(data, &std::env::temp_dir(), curve)?;
        }
        Ok(())
    }

    /// Hardware RSA import round trips, same flow as the simulator test (see
    /// [`super::round_trips::run_rsa_import`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine rsa_import_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn rsa_import_from_env_smoke() -> EngineResult<()> {
        for crt in [true, false] {
            let data = EngineData::new();
            data.open_hsm_from_env()?;
            round_trips::run_rsa_import(data, &std::env::temp_dir(), crt)?;
        }
        Ok(())
    }

    /// Hardware RSA sign round trip, same flow as the simulator test (see
    /// [`super::round_trips::run_rsa_sign`]): import a software RSA key, sign a
    /// digest on the device via `EVP_DigestSign`, and verify in software. Env
    /// setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine rsa_sign_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn rsa_sign_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_rsa_sign(data, &std::env::temp_dir())
    }

    /// Hardware ECDH → HKDF chain, same flow as the simulator test (see
    /// [`super::round_trips::run_hkdf`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine hkdf_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn hkdf_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_hkdf(data, &std::env::temp_dir())
    }

    /// Hardware session keys, same flow as the simulator test (see
    /// [`super::round_trips::run_session_keys`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine session_keys_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn session_keys_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_session_keys(data, &std::env::temp_dir())
    }

    /// Hardware AES-CBC through the engine's ciphers, same flow as the simulator
    /// test (see [`super::round_trips::run_aes_cbc`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine aes_cbc_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn aes_cbc_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_aes_cbc(data, &std::env::temp_dir())
    }

    /// [`super::round_trips::run_aes_gcm`] on hardware; env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine aes_gcm_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn aes_gcm_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_aes_gcm(data, &std::env::temp_dir())
    }

    /// [`super::round_trips::run_aes_xts`] on hardware; env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine aes_xts_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn aes_xts_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_aes_xts(data, &std::env::temp_dir())
    }

    /// Hardware `GENERATE_KEY`, same flow as the simulator test (see
    /// [`super::round_trips::run_generate_key`]); env setup as above:
    ///
    /// ```text
    /// cargo test -p tsra_ossl_engine --features engine generate_key_from_env_smoke -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requires a provisioned HSM host; configure TSRA_* env first"]
    fn generate_key_from_env_smoke() -> EngineResult<()> {
        let data = EngineData::new();
        data.open_hsm_from_env()?;
        round_trips::run_generate_key(data, &std::env::temp_dir())
    }
}
