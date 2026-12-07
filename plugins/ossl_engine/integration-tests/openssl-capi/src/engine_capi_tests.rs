// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! ABI integration tests for the OpenSSL 1.1.x engine.
//!
//! Drive the real C API: `ENGINE_by_id("dynamic")` + `SO_PATH`/`ID`/`LOAD`,
//! `ENGINE_init`, then `ENGINE_load_private_key` on an `tsra://` URI — the
//! load path the in-crate unit tests (which call `keyload::load_key` directly)
//! bypass — and sign through the loaded key via `EVP_DigestSign*` (verifying in
//! software with the public half on the same `EVP_PKEY`).
//!
//! Requires `ENGINE_SO` (the engine `.so`) and `MASKED_KEYGEN` (the helper that
//! stages the blob), set by `xtask integration-tests` / the engine matrix. The
//! blob is staged out-of-process, sharing the keymat set up here so it unmasks.
//!
//! Run with `cargo nextest`, as the engine matrix does: a dynamic engine binds
//! at most once per process, so each test needs its own process, which also
//! gives it its own auto-started simulator and keymat. A plain `cargo test`
//! fails every test after the first at `LOAD`.

#![cfg(feature = "integration")]
#![allow(clippy::unwrap_used)]

// Starts an in-process DDI sock server before `main`; the children this
// harness spawns inherit its endpoint via `TSRA_TEST_ARGS`.
use std::ffi::CString;
use std::path::PathBuf;
use std::process::Command;

use ddi_sock_server as _;
use openssl::cipher_ctx::CipherCtx;
use openssl::cipher_ctx::CipherCtxFlags;
use openssl::ec::EcGroup;
use openssl::ec::EcKey;
use openssl::encrypt::Encrypter;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::pkey::Private;
use openssl::pkey::Public;
use openssl::rsa::Padding;
use openssl::rsa::Rsa;
use openssl::sign::RsaPssSaltlen;
use openssl::sign::Verifier;
use openssl::symm::Cipher;
use serial_test::serial;
use tsra_ossl_engine_sys as ffi;

/// The engine's answers to an armed derive size query (core `method_table.rs`):
/// the masked-blob buffer size, and the hint in `output_file` mode.
const MASKED_KEY_MAX_BUFFER: usize = 8192;
const FILE_OUTPUT_SIZE_HINT: usize = 1;

/// The AES-GCM tag size (core `cipher_method::GCM_TAG_LEN`).
const GCM_TAG_LEN: usize = 16;

/// The AES-XTS tweak size (core `cipher_method::XTS_TWEAK_LEN`).
const XTS_TWEAK_LEN: usize = 16;

/// The longest AES-XTS data unit with an HSM key (core
/// `cipher_method::XTS_MAX_DATA_UNIT`).
const XTS_MAX_DATA_UNIT: usize = 8192;

/// OpenSSL's success return.
const OSSL_OK: std::ffi::c_int = 1;

/// Write owner-only (0600) key material.
fn write_secret(path: &std::path::Path, data: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(data).unwrap();
}

/// Provision the shared keymat and export the `TSRA_*` environment both the
/// generator and the engine read, returning the keymat dir.
#[allow(unsafe_code)]
fn setup_keymat() -> PathBuf {
    use std::os::unix::fs::DirBuilderExt;

    // Owner-only (0700): the dir holds secret key material.
    let dir = std::env::temp_dir().join(format!("engine-capi-keymat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mkdir = |p: &std::path::Path| {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(p)
            .unwrap();
    };
    mkdir(&dir);
    let res = dir.join("res");
    mkdir(&res);

    // OBK: 48 random bytes (= BK3). Owner-only — it seeds HSM key derivation.
    let mut obk = [0u8; 48];
    openssl::rand::rand_bytes(&mut obk).unwrap();
    write_secret(&dir.join("obk.bin"), &obk);

    // Caller POTA P-384 keypair, PKCS#8 priv + SPKI pub (what tsra_crypto wants).
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();
    write_secret(
        &dir.join("pota_priv.der"),
        &pkey.private_key_to_pkcs8().unwrap(),
    );
    std::fs::write(dir.join("pota_pub.der"), pkey.public_key_to_der().unwrap()).unwrap();

    let set = |k: &str, v: String| {
        // SAFETY: single-threaded test setup before any HSM/engine call.
        unsafe { std::env::set_var(k, v) };
    };
    // Credentials the simulated HSM is provisioned with by the test suite.
    set("TSRA_CREDENTIALS_ID", "01".repeat(16));
    set("TSRA_CREDENTIALS_PIN", "02".repeat(16));
    set("TSRA_RESILIENCY_ENABLED", "1".into());
    set("TSRA_RESILIENCY_STORAGE_DIR", res.display().to_string());
    set("TSRA_OBK_SOURCE", "caller".into());
    set("TSRA_OBK_PATH", dir.join("obk.bin").display().to_string());
    set("TSRA_MOBK_PATH", dir.join("mobk.bin").display().to_string());
    set("TSRA_POTA_SOURCE", "caller".into());
    set(
        "TSRA_POTA_PRIVATE_KEY_PATH",
        dir.join("pota_priv.der").display().to_string(),
    );
    set(
        "TSRA_POTA_PUBLIC_KEY_PATH",
        dir.join("pota_pub.der").display().to_string(),
    );
    dir
}

/// Dynamically load the tsra engine and return the initialized `*mut ENGINE`
/// (release with `ENGINE_finish` + `ENGINE_free`).
#[allow(unsafe_code)]
fn open_dynamic_engine(engine_so: &str) -> *mut ffi::ENGINE {
    let dynamic = CString::new("dynamic").unwrap();
    let so_path = CString::new("SO_PATH").unwrap();
    let so_val = CString::new(engine_so).unwrap();
    let id_cmd = CString::new("ID").unwrap();
    let id_val = CString::new("tsra").unwrap();
    let load_cmd = CString::new("LOAD").unwrap();

    // SAFETY: standard dynamic-engine load sequence; every return code is checked.
    unsafe {
        // The built-in "dynamic" engine is reachable via ENGINE_by_id in 1.1.x.
        let e = ffi::ENGINE_by_id(dynamic.as_ptr());
        assert!(!e.is_null(), "ENGINE_by_id(dynamic)");
        assert_eq!(
            ffi::ENGINE_ctrl_cmd_string(e, so_path.as_ptr(), so_val.as_ptr(), 0),
            1,
            "SO_PATH"
        );
        assert_eq!(
            ffi::ENGINE_ctrl_cmd_string(e, id_cmd.as_ptr(), id_val.as_ptr(), 0),
            1,
            "ID"
        );
        let load_rc = ffi::ENGINE_ctrl_cmd_string(e, load_cmd.as_ptr(), std::ptr::null(), 0);
        assert_eq!(
            load_rc,
            1,
            "LOAD failed: {}",
            openssl::error::ErrorStack::get()
        );
        assert_eq!(ffi::ENGINE_init(e), 1, "ENGINE_init");
        e
    }
}

/// Load `key_id` through a dynamically loaded tsra engine, returning the owning
/// `*mut EVP_PKEY`. The engine's own functional ref (taken when the loader builds
/// the key via `EC_KEY_new_method`) keeps it alive after we finish/free our
/// handle, so the returned key stays valid.
#[allow(unsafe_code)]
fn load_via_engine(engine_so: &str, key_id: &str) -> *mut ffi::EVP_PKEY {
    let key = CString::new(key_id).unwrap();
    let e = open_dynamic_engine(engine_so);
    // SAFETY: e is the initialized ENGINE from open_dynamic_engine; the key
    // holds the engine alive via its own ref after we release our handle.
    unsafe {
        let pkey = ffi::ENGINE_load_private_key(
            e,
            key.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
        pkey
    }
}

/// Stage a masked EC blob out-of-process (sharing the keymat set up by
/// [`setup_keymat`]) and return its `tsra://` URI.
fn stage_masked_blob(keygen: &str, dir: &std::path::Path, name: &str) -> String {
    let blob = dir.join(name);
    let status = Command::new(keygen).arg(&blob).status().unwrap();
    assert!(status.success(), "masked-keygen failed: {status}");
    format!("tsra://{};type=ec", blob.display())
}

#[test]
#[serial]
#[allow(unsafe_code)]
fn load_ec_key_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let keygen = std::env::var("MASKED_KEYGEN").expect("MASKED_KEYGEN must point to the helper");

    let dir = setup_keymat();
    let uri = stage_masked_blob(&keygen, &dir, "ec_key.bin");
    let raw = load_via_engine(&engine_so, &uri);
    assert!(!raw.is_null(), "ENGINE_load_private_key returned NULL");

    // Confirm a usable EC public key came back through the C API, then free the
    // EVP_PKEY (which releases the engine ref the loaded key holds).
    // SAFETY: raw is a valid owning *mut EVP_PKEY from ENGINE_load_private_key.
    unsafe {
        let ec = ffi::EVP_PKEY_get0_EC_KEY(raw);
        assert!(!ec.is_null(), "loaded EVP_PKEY has no EC_KEY");
        assert!(
            !ffi::EC_KEY_get0_public_key(ec).is_null(),
            "loaded key carries no public point"
        );
        ffi::EVP_PKEY_free(raw);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Sign `msg` (SHA-384) through `pkey` via `EVP_DigestSign*` — the ABI path an
/// application takes — exercising the loaded key's `sign_sig` (→ HSM).
#[allow(unsafe_code)]
fn evp_digest_sign_sha384(pkey: *mut ffi::EVP_PKEY, msg: &[u8]) -> Vec<u8> {
    // SAFETY: pkey is a valid EVP_PKEY; the calls follow the EVP_DigestSign
    // contract and every return code is checked.
    unsafe {
        let ctx = ffi::EVP_MD_CTX_new();
        assert!(!ctx.is_null());
        assert_eq!(
            ffi::EVP_DigestSignInit(
                ctx,
                std::ptr::null_mut(),
                ffi::EVP_sha384(),
                std::ptr::null_mut(),
                pkey,
            ),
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
        let rc = ffi::EVP_DigestSignFinal(ctx, sig.as_mut_ptr(), &mut siglen);
        assert_eq!(
            rc,
            1,
            "EVP_DigestSignFinal: {}",
            openssl::error::ErrorStack::get()
        );
        sig.truncate(siglen);
        ffi::EVP_MD_CTX_free(ctx);
        sig
    }
}

/// Verify `sig` over `msg` (SHA-384) with `pkey` via `EVP_DigestVerify*`.
/// Software verify: the loaded key's method keeps OpenSSL's default verify and
/// uses the public half on the `EVP_PKEY`. Returns the final return code.
#[allow(unsafe_code)]
fn evp_digest_verify_sha384(pkey: *mut ffi::EVP_PKEY, msg: &[u8], sig: &[u8]) -> i32 {
    // SAFETY: pkey is a valid EVP_PKEY and sig a valid buffer; the calls follow
    // the EVP_DigestVerify contract and setup return codes are checked.
    unsafe {
        let ctx = ffi::EVP_MD_CTX_new();
        assert!(!ctx.is_null());
        assert_eq!(
            ffi::EVP_DigestVerifyInit(
                ctx,
                std::ptr::null_mut(),
                ffi::EVP_sha384(),
                std::ptr::null_mut(),
                pkey,
            ),
            1,
            "EVP_DigestVerifyInit"
        );
        assert_eq!(
            ffi::EVP_DigestUpdate(ctx, msg.as_ptr().cast(), msg.len()),
            1,
            "EVP_DigestUpdate"
        );
        let rc = ffi::EVP_DigestVerifyFinal(ctx, sig.as_ptr(), sig.len());
        ffi::EVP_MD_CTX_free(ctx);
        // A failed verify pushes to the error queue; clear it so it can't leak
        // into a later assertion's context.
        ffi::ERR_clear_error();
        rc
    }
}

#[test]
#[serial]
#[allow(unsafe_code)]
fn sign_ec_key_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let keygen = std::env::var("MASKED_KEYGEN").expect("MASKED_KEYGEN must point to the helper");

    let dir = setup_keymat();
    let uri = stage_masked_blob(&keygen, &dir, "ec_sign_key.bin");
    let raw = load_via_engine(&engine_so, &uri);
    assert!(!raw.is_null(), "ENGINE_load_private_key returned NULL");

    // Sign through the loaded key. Our own ENGINE handle was already released
    // by load_via_engine (ENGINE_finish + ENGINE_free), so this also proves the
    // key's engine reference — taken by EC_KEY_new_method and preserved by the
    // engine-wide EC method — keeps the engine and the HSM key alive: a per-key
    // EC_KEY_set_method would drop that reference and this sign would fail.
    let msg = b"engine ecdsa signing over the capi path";
    let sig = evp_digest_sign_sha384(raw, msg);
    assert!(!sig.is_empty(), "engine produced an empty signature");

    // Verify in software with the public half on the same EVP_PKEY: proves the
    // HSM signed the right digest with the matching private key.
    assert_eq!(
        evp_digest_verify_sha384(raw, msg, &sig),
        1,
        "engine ECDSA signature must verify against the public key"
    );

    // A tampered message must not verify.
    let tampered = b"engine ecdsa signing over the capi path?";
    assert_eq!(
        evp_digest_verify_sha384(raw, tampered, &sig),
        0,
        "tampered message unexpectedly verified"
    );

    // SAFETY: raw is the owning EVP_PKEY from ENGINE_load_private_key.
    unsafe { ffi::EVP_PKEY_free(raw) };

    let _ = std::fs::remove_dir_all(&dir);
}

/// Generate a key on the HSM through the real C keygen ABI —
/// `EVP_PKEY_CTX_new_id(EVP_PKEY_EC, engine)` + `-pkeyopt`-equivalent control
/// strings + `EVP_PKEY_keygen` — with every engine handle released before the
/// key is used, pinning the lifetime guarantees. The generated key signs via
/// the HSM and verifies in software; the masked blob lands on disk.
#[test]
#[serial]
#[allow(unsafe_code)]
fn keygen_ec_key_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");

    let dir = setup_keymat();
    let blob = dir.join("created_ec_key.bin");

    let curve_key = CString::new("ec_paramgen_curve").unwrap();
    let curve_val = CString::new("P-384").unwrap();
    let masked_key = CString::new("tsra.masked_key").unwrap();
    let blob_arg = CString::new(blob.to_str().unwrap()).unwrap();
    let session_key = CString::new("tsra.session").unwrap();
    let session_val = CString::new("false").unwrap();
    let usage_key = CString::new("tsra.key_usage").unwrap();
    let usage_val = CString::new("digitalSignature").unwrap();

    let e = open_dynamic_engine(&engine_so);
    // SAFETY: standard EVP_PKEY keygen sequence; every return code is checked.
    // Our engine handle is deliberately released right after the ctx is
    // created: int_ctx_new (pmeth_lib.c) calls ENGINE_init(e) and the ctx
    // keeps that functional reference until EVP_PKEY_CTX_free, so the early
    // release pins exactly that guarantee. The ctx is then freed before the
    // key is used — the generated key alone must keep the engine and HSM
    // state alive, exactly like a loaded key.
    let raw = unsafe {
        let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_EC as std::ffi::c_int, e);
        assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(EC, engine)");
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
        assert_eq!(ffi::EVP_PKEY_keygen_init(ctx), 1, "EVP_PKEY_keygen_init");
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(ctx, curve_key.as_ptr(), curve_val.as_ptr()),
            1,
            "ec_paramgen_curve"
        );
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(ctx, masked_key.as_ptr(), blob_arg.as_ptr()),
            1,
            "tsra.masked_key"
        );
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(ctx, session_key.as_ptr(), session_val.as_ptr()),
            1,
            "tsra.session"
        );
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(ctx, usage_key.as_ptr(), usage_val.as_ptr()),
            1,
            "tsra.key_usage"
        );
        let mut pkey = std::ptr::null_mut();
        assert_eq!(ffi::EVP_PKEY_keygen(ctx, &mut pkey), 1, "EVP_PKEY_keygen");
        ffi::EVP_PKEY_CTX_free(ctx);
        pkey
    };
    assert!(!raw.is_null(), "keygen returned a NULL EVP_PKEY");
    assert!(
        blob.is_file() && std::fs::metadata(&blob).unwrap().len() > 0,
        "masked blob not written"
    );

    // Sign through the generated key (HSM sign_sig) and verify in software
    // with the public half on the same EVP_PKEY; a tampered message must fail.
    let msg = b"engine ecdsa signing with a capi-generated key";
    let sig = evp_digest_sign_sha384(raw, msg);
    assert!(!sig.is_empty(), "engine produced an empty signature");
    assert_eq!(
        evp_digest_verify_sha384(raw, msg, &sig),
        1,
        "generated key's signature must verify"
    );
    let tampered = b"engine ecdsa signing with a capi-generated key?";
    assert_eq!(
        evp_digest_verify_sha384(raw, tampered, &sig),
        0,
        "tampered message unexpectedly verified"
    );

    // SAFETY: raw is the owning EVP_PKEY from EVP_PKEY_keygen.
    unsafe { ffi::EVP_PKEY_free(raw) };

    let _ = std::fs::remove_dir_all(&dir);
}

/// The DER SubjectPublicKeyInfo of `pkey`.
#[allow(unsafe_code)]
fn pub_der(pkey: *mut ffi::EVP_PKEY) -> Vec<u8> {
    // SAFETY: two-pass i2d on a live key: the size query, then the encoding
    // into a buffer of that size.
    unsafe {
        let len = ffi::i2d_PUBKEY(pkey, std::ptr::null_mut());
        assert!(len > 0, "i2d_PUBKEY size");
        let mut der = vec![0u8; usize::try_from(len).unwrap()];
        let mut p = der.as_mut_ptr();
        assert_eq!(ffi::i2d_PUBKEY(pkey, &mut p), len, "i2d_PUBKEY");
        der
    }
}

/// Wrap `pkcs8` for `tsra.wrapped_key` the way an external party does with
/// OpenSSL 1.1.1 against the exported unwrapping key `unwrap_pub`: RSA-OAEP
/// (SHA-256, MGF1 SHA-256, no label) of a random 32-byte KEK, followed by the
/// AES-256 key wrap with padding (RFC 5649) of the key under that KEK.
fn external_rsa_aes_wrap(unwrap_pub: &PKey<Public>, pkcs8: &[u8]) -> Vec<u8> {
    let mut kek = [0u8; 32];
    openssl::rand::rand_bytes(&mut kek).unwrap();
    let mut rsa = Encrypter::new(unwrap_pub).unwrap();
    rsa.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
    rsa.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
    rsa.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    let mut wrapped = vec![0u8; rsa.encrypt_len(&kek).unwrap()];
    let len = rsa.encrypt(&kek, &mut wrapped).unwrap();
    wrapped.truncate(len);

    // `openssl enc` refuses wrap ciphers in 1.1.1; EVP needs WRAP_ALLOW.
    let mut kwp = CipherCtx::new().unwrap();
    kwp.set_flags(CipherCtxFlags::FLAG_WRAP_ALLOW);
    kwp.encrypt_init(
        Some(openssl::cipher::Cipher::aes_256_wrap_pad()),
        Some(&kek),
        None,
    )
    .unwrap();
    kwp.cipher_update_vec(pkcs8, &mut wrapped).unwrap();
    kwp.cipher_final_vec(&mut wrapped).unwrap();
    wrapped
}

/// EC import over the real C ABI from both sources: a software P-384 key as
/// `tsra.input_key`, and as `tsra.wrapped_key` wrapped with plain OpenSSL
/// against the unwrapping key the engine exports. Each import carries the
/// software key's public key, signs verifiably under it, and writes a masked
/// blob that loads through `ENGINE_load_private_key`.
#[test]
#[serial]
#[allow(unsafe_code)]
fn import_ec_key_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);

    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let sw = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let sw_pub = sw.public_key_to_der().unwrap();
    let pkcs8 = sw.private_key_to_pkcs8().unwrap();
    let input = dir.join("ec_import_input.der");
    write_secret(&input, &pkcs8);

    let unwrap_key = capi_keygen(
        e,
        ffi::EVP_PKEY_RSA as std::ffi::c_int,
        &[
            ("rsa_keygen_bits", "2048"),
            ("tsra.key_usage", "keyWrapping"),
        ],
    );
    let unwrap_pub = PKey::public_key_from_der(&pub_der(unwrap_key)).unwrap();
    // SAFETY: unwrap_key is the owning EVP_PKEY from capi_keygen.
    unsafe { ffi::EVP_PKEY_free(unwrap_key) };
    let wrapped = dir.join("ec_import_wrapped.bin");
    write_secret(&wrapped, &external_rsa_aes_wrap(&unwrap_pub, &pkcs8));

    let blob = dir.join("ec_import_masked.bin");
    for (option, source) in [("tsra.input_key", &input), ("tsra.wrapped_key", &wrapped)] {
        let _ = std::fs::remove_file(&blob);
        let imported = capi_keygen(
            e,
            ffi::EVP_PKEY_EC as std::ffi::c_int,
            &[
                ("ec_paramgen_curve", "P-384"),
                (option, source.to_str().unwrap()),
                ("tsra.masked_key", blob.to_str().unwrap()),
            ],
        );
        assert_eq!(pub_der(imported), sw_pub, "{option}: imported public key");

        let msg = b"engine ecdsa signing with a capi-imported key";
        let sig = evp_digest_sign_sha384(imported, msg);
        let mut verifier = Verifier::new(MessageDigest::sha384(), &sw).unwrap();
        verifier.update(msg).unwrap();
        assert!(
            verifier.verify(&sig).unwrap(),
            "{option}: the signature must verify under the software key"
        );

        let uri = CString::new(format!("tsra://{};type=ec", blob.display())).unwrap();
        // SAFETY: e is a live, initialised engine handle; uri is NUL-terminated.
        let loaded = unsafe {
            ffi::ENGINE_load_private_key(
                e,
                uri.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert!(!loaded.is_null(), "{option}: the masked blob must load");
        assert_eq!(pub_der(loaded), sw_pub, "{option}: loaded public key");
        // SAFETY: both are owning EVP_PKEYs (keygen, ENGINE_load_private_key).
        unsafe {
            ffi::EVP_PKEY_free(imported);
            ffi::EVP_PKEY_free(loaded);
        }
    }

    // SAFETY: e is ours.
    unsafe {
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// ECDH through the real C ABI for one curve: generate a keyAgreement key on
/// `e`, then derive against a software peer through contexts created WITHOUT
/// an engine handle — the ameth-bound key must resolve the engine on its own
/// (the early-release lifetime pin lives in the keygen test). Buffer and
/// output_file modes.
#[allow(unsafe_code)]
fn capi_derive_roundtrip(e: *mut ffi::ENGINE, dir: &std::path::Path, curve: &str) {
    let tag = curve.to_lowercase().replace('-', "");
    let blob = dir.join(format!("agree_ec_key_{tag}.bin"));
    let out = dir.join(format!("derived_secret_{tag}.bin"));

    let cstr = |s: &str| CString::new(s).unwrap();
    let curve_key = cstr("ec_paramgen_curve");
    let curve_val = cstr(curve);
    let masked_key = cstr("tsra.masked_key");
    let blob_arg = cstr(blob.to_str().unwrap());
    let usage_key = cstr("tsra.key_usage");
    let usage_val = cstr("keyAgreement");
    let out_key = cstr("output_file");
    let out_val = cstr(out.to_str().unwrap());

    // SAFETY: standard keygen + derive ABI sequences; all return codes
    // checked, every ctx freed.
    unsafe {
        // keyAgreement keygen on the caller's engine handle.
        let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_EC as std::ffi::c_int, e);
        assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(EC, engine)");
        assert_eq!(ffi::EVP_PKEY_keygen_init(ctx), 1);
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(ctx, curve_key.as_ptr(), curve_val.as_ptr()),
            1
        );
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(ctx, masked_key.as_ptr(), blob_arg.as_ptr()),
            1
        );
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(ctx, usage_key.as_ptr(), usage_val.as_ptr()),
            1
        );
        let mut pkey = std::ptr::null_mut();
        assert_eq!(
            ffi::EVP_PKEY_keygen(ctx, &mut pkey),
            1,
            "EVP_PKEY_keygen {curve}"
        );
        ffi::EVP_PKEY_CTX_free(ctx);
        assert!(!pkey.is_null());
        assert!(
            blob.is_file() && std::fs::metadata(&blob).unwrap().len() > 0,
            "masked blob not written for {curve}"
        );

        // Software peer on the same curve via the built-in keygen.
        let pctx =
            ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_EC as std::ffi::c_int, std::ptr::null_mut());
        assert!(!pctx.is_null());
        assert_eq!(ffi::EVP_PKEY_keygen_init(pctx), 1);
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(pctx, curve_key.as_ptr(), curve_val.as_ptr()),
            1
        );
        let mut peer = std::ptr::null_mut();
        assert_eq!(ffi::EVP_PKEY_keygen(pctx, &mut peer), 1, "peer keygen");
        ffi::EVP_PKEY_CTX_free(pctx);

        // Buffer mode.
        let dctx = ffi::EVP_PKEY_CTX_new(pkey, std::ptr::null_mut());
        assert!(!dctx.is_null(), "EVP_PKEY_CTX_new(pkey, NULL)");
        assert_eq!(ffi::EVP_PKEY_derive_init(dctx), 1);
        assert_eq!(ffi::EVP_PKEY_derive_set_peer(dctx, peer), 1);
        let mut len = 0usize;
        assert_eq!(
            ffi::EVP_PKEY_derive(dctx, std::ptr::null_mut(), &mut len),
            1,
            "derive size query"
        );
        assert_eq!(
            len, MASKED_KEY_MAX_BUFFER,
            "size query must report the blob max for {curve}"
        );
        let mut buf = vec![0u8; len];
        assert_eq!(ffi::EVP_PKEY_derive(dctx, buf.as_mut_ptr(), &mut len), 1);
        assert!(len > 0, "empty masked secret for {curve}");
        ffi::EVP_PKEY_CTX_free(dctx);

        // output_file mode: blob to disk, no bytes returned.
        let fctx = ffi::EVP_PKEY_CTX_new(pkey, std::ptr::null_mut());
        assert!(!fctx.is_null());
        assert_eq!(ffi::EVP_PKEY_derive_init(fctx), 1);
        assert_eq!(ffi::EVP_PKEY_derive_set_peer(fctx, peer), 1);
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(fctx, out_key.as_ptr(), out_val.as_ptr()),
            1,
            "output_file"
        );
        let mut n = 0usize;
        assert_eq!(ffi::EVP_PKEY_derive(fctx, std::ptr::null_mut(), &mut n), 1);
        assert_eq!(
            n, FILE_OUTPUT_SIZE_HINT,
            "file-mode size query must report the hint"
        );
        let mut hint_buf = [0u8; FILE_OUTPUT_SIZE_HINT];
        assert_eq!(ffi::EVP_PKEY_derive(fctx, hint_buf.as_mut_ptr(), &mut n), 1);
        assert_eq!(n, 0, "file mode must return no bytes");
        assert!(
            out.is_file() && std::fs::metadata(&out).unwrap().len() > 0,
            "derived blob not written for {curve}"
        );
        ffi::EVP_PKEY_CTX_free(fctx);

        ffi::EVP_PKEY_free(peer);
        ffi::EVP_PKEY_free(pkey);
    }
}

/// A masked ECDH shared secret on engine `e`, the IKM for an HKDF derive:
/// generate a P-384 keyAgreement key with [`capi_keygen`] (its blob
/// `<tag>_agree_ec.bin`), derive against a software peer, and write the
/// secret's masked blob to `<tag>_ikm.bin`, returning that path.
#[allow(unsafe_code)]
fn capi_ecdh_ikm(e: *mut ffi::ENGINE, dir: &std::path::Path, tag: &str) -> PathBuf {
    let blob = dir.join(format!("{tag}_agree_ec.bin"));
    let ikm = dir.join(format!("{tag}_ikm.bin"));
    let pkey = capi_keygen(
        e,
        ffi::EVP_PKEY_EC as std::ffi::c_int,
        &[
            ("ec_paramgen_curve", "P-384"),
            ("tsra.masked_key", blob.to_str().unwrap()),
            ("tsra.key_usage", "keyAgreement"),
        ],
    );
    let curve_key = CString::new("ec_paramgen_curve").unwrap();
    let curve_val = CString::new("P-384").unwrap();
    // SAFETY: standard keygen/derive ABI sequences; all return codes checked,
    // every ctx and key freed.
    unsafe {
        // Software peer + ECDH (buffer mode).
        let pctx =
            ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_EC as std::ffi::c_int, std::ptr::null_mut());
        assert!(!pctx.is_null());
        assert_eq!(ffi::EVP_PKEY_keygen_init(pctx), 1);
        assert_eq!(
            ffi::EVP_PKEY_CTX_ctrl_str(pctx, curve_key.as_ptr(), curve_val.as_ptr()),
            1
        );
        let mut peer = std::ptr::null_mut();
        assert_eq!(ffi::EVP_PKEY_keygen(pctx, &mut peer), 1, "peer keygen");
        ffi::EVP_PKEY_CTX_free(pctx);

        let dctx = ffi::EVP_PKEY_CTX_new(pkey, std::ptr::null_mut());
        assert!(!dctx.is_null());
        assert_eq!(ffi::EVP_PKEY_derive_init(dctx), 1);
        assert_eq!(ffi::EVP_PKEY_derive_set_peer(dctx, peer), 1);
        let mut len = 0usize;
        assert_eq!(
            ffi::EVP_PKEY_derive(dctx, std::ptr::null_mut(), &mut len),
            1
        );
        let mut secret = vec![0u8; len];
        assert_eq!(ffi::EVP_PKEY_derive(dctx, secret.as_mut_ptr(), &mut len), 1);
        secret.truncate(len);
        ffi::EVP_PKEY_CTX_free(dctx);
        assert!(!secret.is_empty(), "empty shared-secret blob");
        write_secret(&ikm, &secret);
        ffi::EVP_PKEY_free(peer);
        ffi::EVP_PKEY_free(pkey);
    }
    ikm
}

/// Derive an HMAC key with HKDF (`md`, `bits`) from the masked secret `ikm`
/// on engine `e`, writing its masked blob to `out`.
#[allow(unsafe_code)]
fn capi_hkdf_hmac_key(
    e: *mut ffi::ENGINE,
    ikm: &std::path::Path,
    md: &str,
    bits: &str,
    out: &std::path::Path,
) {
    let cstr = |s: &str| CString::new(s).unwrap();
    // SAFETY: standard NID_hkdf derive sequence; all return codes checked and
    // the ctx freed.
    unsafe {
        let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::NID_hkdf as std::ffi::c_int, e);
        assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(NID_hkdf, engine)");
        assert_eq!(ffi::EVP_PKEY_derive_init(ctx), 1);
        for (k, v) in [
            ("md", md),
            ("tsra.ikm_file", ikm.to_str().unwrap()),
            ("derived_key_type", "hmac"),
            ("derived_key_bits", bits),
            ("output_file", out.to_str().unwrap()),
        ] {
            let key = cstr(k);
            let value = cstr(v);
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(ctx, key.as_ptr(), value.as_ptr()),
                1,
                "HKDF option {k}"
            );
        }
        let mut n = FILE_OUTPUT_SIZE_HINT;
        let mut hint = vec![0u8; n];
        assert_eq!(
            ffi::EVP_PKEY_derive(ctx, hint.as_mut_ptr(), &mut n),
            1,
            "HKDF derive"
        );
        ffi::EVP_PKEY_CTX_free(ctx);
    }
    assert!(out.is_file(), "HMAC key blob not written");
}

/// MAC `chunks` (one update each) with `pkey` and `md` through
/// `EVP_DigestSign*` on a NULL-engine context; `None` if any step fails.
#[allow(unsafe_code)]
fn capi_hmac(
    pkey: *mut ffi::EVP_PKEY,
    md: *const ffi::EVP_MD,
    chunks: &[&[u8]],
) -> Option<Vec<u8>> {
    // SAFETY: the EVP_DigestSign sequence on a live key; ctx freed on every
    // path.
    unsafe {
        let ctx = ffi::EVP_MD_CTX_new();
        assert!(!ctx.is_null());
        let mac = (|| {
            if ffi::EVP_DigestSignInit(ctx, std::ptr::null_mut(), md, std::ptr::null_mut(), pkey)
                != OSSL_OK
            {
                return None;
            }
            for chunk in chunks {
                if ffi::EVP_DigestUpdate(ctx, chunk.as_ptr().cast(), chunk.len()) != OSSL_OK {
                    return None;
                }
            }
            let mut len = 0usize;
            if ffi::EVP_DigestSignFinal(ctx, std::ptr::null_mut(), &mut len) != OSSL_OK {
                return None;
            }
            let mut mac = vec![0u8; len];
            if ffi::EVP_DigestSignFinal(ctx, mac.as_mut_ptr(), &mut len) != OSSL_OK {
                return None;
            }
            mac.truncate(len);
            Some(mac)
        })();
        ffi::EVP_MD_CTX_free(ctx);
        mac
    }
}

/// HMAC over the real C ABI: an HKDF-derived HMAC-SHA256 key loaded through
/// `ENGINE_load_private_key` MACs through `EVP_DigestSign*`. The MAC repeats
/// for the same message (also in pieces) and differs for another; SHA-384 and
/// a 1025-byte message are refused; a software HMAC key computes the RFC 4231
/// vector with the engine loaded.
#[test]
#[serial]
#[allow(unsafe_code)]
fn hmac_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let ikm = capi_ecdh_ikm(e, &dir, "hmac");
    let blob = dir.join("hmac_key.bin");
    capi_hkdf_hmac_key(e, &ikm, "SHA256", "256", &blob);

    let uri = CString::new(format!("tsra://{};type=hmac", blob.display())).unwrap();
    // SAFETY: e is a live, initialized engine; uri is NUL-terminated; the
    // digest accessors return process-lifetime constants; every key is freed.
    unsafe {
        let key = ffi::ENGINE_load_private_key(
            e,
            uri.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        assert!(!key.is_null(), "ENGINE_load_private_key(type=hmac)");
        let sha256 = ffi::EVP_sha256();
        let msg = b"engine hmac over the capi path";
        let mac = capi_hmac(key, sha256, &[msg]).expect("HMAC");
        assert_eq!(mac.len(), 32, "HMAC-SHA256 length");
        assert_eq!(capi_hmac(key, sha256, &[msg]), Some(mac.clone()), "repeat");
        assert_eq!(
            capi_hmac(key, sha256, &[&msg[..7], &msg[7..]]),
            Some(mac.clone()),
            "pieces"
        );
        assert_ne!(
            capi_hmac(key, sha256, &[b"another message"]),
            Some(mac),
            "another message"
        );
        assert_eq!(capi_hmac(key, ffi::EVP_sha384(), &[msg]), None, "SHA-384");
        assert_eq!(capi_hmac(key, sha256, &[&[0u8; 1025]]), None, "1025 bytes");
        ffi::EVP_PKEY_free(key);

        let sw_key = b"Jefe";
        let sw = ffi::EVP_PKEY_new_raw_private_key(
            ffi::EVP_PKEY_HMAC as std::ffi::c_int,
            std::ptr::null_mut(),
            sw_key.as_ptr(),
            sw_key.len(),
        );
        assert!(!sw.is_null(), "software HMAC key");
        let rfc4231_case2: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(
            capi_hmac(sw, sha256, &[b"what do ya want for nothing?"]),
            Some(rfc4231_case2.to_vec()),
            "software HMAC (RFC 4231 test case 2)"
        );
        ffi::EVP_PKEY_free(sw);
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Chained ECDH → HKDF through the C ABI: derive a masked shared secret,
/// then run a NID_hkdf derive on the engine with the blob as IKM, in buffer
/// and output_file modes.
#[test]
#[serial]
#[allow(unsafe_code)]
fn hkdf_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let out = dir.join("hkdf_derived.bin");

    let cstr = |s: &str| CString::new(s).unwrap();
    let e = open_dynamic_engine(&engine_so);
    let ikm = capi_ecdh_ikm(e, &dir, "hkdf");
    // SAFETY: standard HKDF ABI sequences; all return codes checked, every
    // ctx freed.
    unsafe {
        // HKDF on the blob, buffer mode, across digests (the HMAC kind follows
        // the digest). The armed size query reports the shared masked-blob
        // buffer size (MASKED_KEY_MAX_BUFFER), which the buffer must fit.
        for (md, bits) in [("SHA256", "256"), ("SHA384", "384"), ("SHA512", "512")] {
            let kctx = ffi::EVP_PKEY_CTX_new_id(ffi::NID_hkdf as std::ffi::c_int, e);
            assert!(!kctx.is_null(), "EVP_PKEY_CTX_new_id(NID_hkdf, engine)");
            assert_eq!(ffi::EVP_PKEY_derive_init(kctx), 1);
            for (k, v) in [
                ("md", md),
                ("tsra.ikm_file", ikm.to_str().unwrap()),
                ("derived_key_type", "hmac"),
                ("derived_key_bits", bits),
            ] {
                let key = cstr(k);
                let value = cstr(v);
                assert_eq!(
                    ffi::EVP_PKEY_CTX_ctrl_str(kctx, key.as_ptr(), value.as_ptr()),
                    1,
                    "HKDF option {k} ({md})"
                );
            }
            let mut klen = 0usize;
            assert_eq!(
                ffi::EVP_PKEY_derive(kctx, std::ptr::null_mut(), &mut klen),
                1,
                "HKDF size query ({md})"
            );
            assert_eq!(
                klen, MASKED_KEY_MAX_BUFFER,
                "size query must report the blob max ({md})"
            );
            let mut kbuf = vec![0u8; klen];
            assert_eq!(
                ffi::EVP_PKEY_derive(kctx, kbuf.as_mut_ptr(), &mut klen),
                1,
                "HKDF derive ({md})"
            );
            assert!(klen > 0, "empty derived-key blob ({md})");
            ffi::EVP_PKEY_CTX_free(kctx);
        }

        // output_file mode on a fresh ctx.
        let fctx = ffi::EVP_PKEY_CTX_new_id(ffi::NID_hkdf as std::ffi::c_int, e);
        assert!(!fctx.is_null());
        assert_eq!(ffi::EVP_PKEY_derive_init(fctx), 1);
        for (k, v) in [
            ("md", "SHA256"),
            ("tsra.ikm_file", ikm.to_str().unwrap()),
            ("derived_key_type", "aes"),
            ("output_file", out.to_str().unwrap()),
        ] {
            let key = cstr(k);
            let value = cstr(v);
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(fctx, key.as_ptr(), value.as_ptr()),
                1,
                "HKDF option {k}"
            );
        }
        let mut n = 0usize;
        assert_eq!(ffi::EVP_PKEY_derive(fctx, std::ptr::null_mut(), &mut n), 1);
        assert_eq!(
            n, FILE_OUTPUT_SIZE_HINT,
            "file-mode size query must report the hint"
        );
        let mut hint_buf = [0u8; FILE_OUTPUT_SIZE_HINT];
        assert_eq!(ffi::EVP_PKEY_derive(fctx, hint_buf.as_mut_ptr(), &mut n), 1);
        assert_eq!(n, 0, "file mode must return no bytes");
        assert!(
            out.is_file() && std::fs::metadata(&out).unwrap().len() > 0,
            "derived blob not written"
        );
        ffi::EVP_PKEY_CTX_free(fctx);

        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Sign `msg` (SHA-256) through `pkey` via `EVP_DigestSign*`, optionally under
/// RSA-PSS (`rsa_padding_mode:pss`, `rsa_pss_saltlen:digest`). The engine is NOT
/// passed to `EVP_DigestSignInit` (that would also try to fetch the digest from
/// the engine, which provides none); the loaded key is bound to the engine via
/// `EVP_PKEY_set1_engine` by the caller, so the pkey ctx resolves to the engine's
/// RSA `EVP_PKEY_METHOD` (reaching the PSS override) while the digest stays
/// software.
#[allow(unsafe_code)]
fn capi_rsa_digest_sign(pkey: *mut ffi::EVP_PKEY, msg: &[u8], pss: bool) -> Vec<u8> {
    let pad_key = CString::new("rsa_padding_mode").unwrap();
    let pad_val = CString::new("pss").unwrap();
    let salt_key = CString::new("rsa_pss_saltlen").unwrap();
    let salt_val = CString::new("digest").unwrap();
    // SAFETY: EVP_DigestSign sequence; pctx is owned by the md ctx (not freed
    // separately), every return code is checked, and the md ctx is freed.
    unsafe {
        let ctx = ffi::EVP_MD_CTX_new();
        assert!(!ctx.is_null());
        let mut pctx: *mut ffi::EVP_PKEY_CTX = std::ptr::null_mut();
        assert_eq!(
            ffi::EVP_DigestSignInit(
                ctx,
                &mut pctx,
                ffi::EVP_sha256(),
                std::ptr::null_mut(),
                pkey,
            ),
            1,
            "EVP_DigestSignInit"
        );
        if pss {
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(pctx, pad_key.as_ptr(), pad_val.as_ptr()),
                1,
                "rsa_padding_mode:pss"
            );
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(pctx, salt_key.as_ptr(), salt_val.as_ptr()),
                1,
                "rsa_pss_saltlen:digest"
            );
        }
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
        let rc = ffi::EVP_DigestSignFinal(ctx, sig.as_mut_ptr(), &mut siglen);
        assert_eq!(
            rc,
            1,
            "EVP_DigestSignFinal: {}",
            openssl::error::ErrorStack::get()
        );
        sig.truncate(siglen);
        ffi::EVP_MD_CTX_free(ctx);
        sig
    }
}

/// Software SHA-256 verify of `sig` over `msg` with `pub_der` (SPKI), optionally
/// under RSA-PSS with a digest-length salt. Returns whether it verifies.
fn sw_rsa_verify(pub_der: &[u8], msg: &[u8], sig: &[u8], pss: bool) -> bool {
    let pubkey = PKey::public_key_from_der(pub_der).unwrap();
    let mut v = Verifier::new(MessageDigest::sha256(), &pubkey).unwrap();
    if pss {
        v.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).unwrap();
    }
    v.update(msg).unwrap();
    v.verify(sig).unwrap()
}

/// RSA import + load + sign over the real C ABI: import a software RSA key into
/// the HSM through `EVP_PKEY_CTX_new_id(RSA, engine)` + `tsra.input_key`
/// control strings + `EVP_PKEY_keygen` (writing the masked blob), load the blob
/// back through `ENGINE_load_private_key` (`tsra://…;type=rsa`), then sign with
/// it under both PKCS#1 v1.5 (RSA_METHOD sign slot) and PSS (the RSA
/// EVP_PKEY_METHOD sign override) via `EVP_DigestSign`, verifying each in
/// software against the public half. A single engine load covers the whole flow.
#[test]
#[serial]
#[allow(unsafe_code)]
fn sign_rsa_key_via_engine_capi() {
    use std::ffi::c_int;

    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();

    // Fixture: a software RSA-2048 key as unencrypted PKCS#8 DER, plus its SPKI.
    let sw = Rsa::generate(2048).unwrap();
    let sw_pkey = PKey::from_rsa(sw).unwrap();
    let input_der = sw_pkey.private_key_to_pkcs8().unwrap();
    let pub_der = sw_pkey.public_key_to_der().unwrap();
    let input_path = dir.join("rsa_input.der");
    write_secret(&input_path, &input_der);
    let blob = dir.join("rsa_key.bin");

    let e = open_dynamic_engine(&engine_so);

    // Import into the HSM via the keygen ABI (genpkey-equivalent), discarding the
    // returned key — the point is to exercise the load path next.
    let cstr = |s: &str| CString::new(s).unwrap();
    // SAFETY: standard EVP_PKEY keygen (import) sequence on the engine handle;
    // every return code is checked and both the ctx and the key are freed.
    unsafe {
        let ctx = ffi::EVP_PKEY_CTX_new_id(ffi::EVP_PKEY_RSA as c_int, e);
        assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id(RSA, engine)");
        assert_eq!(ffi::EVP_PKEY_keygen_init(ctx), 1, "EVP_PKEY_keygen_init");
        for (k, v) in [
            ("rsa_keygen_bits", "2048"),
            ("tsra.input_key", input_path.to_str().unwrap()),
            ("tsra.masked_key", blob.to_str().unwrap()),
            ("tsra.key_kind", "RSA-CRT"),
        ] {
            let key = cstr(k);
            let value = cstr(v);
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(ctx, key.as_ptr(), value.as_ptr()),
                1,
                "import option {k}"
            );
        }
        let mut imported = std::ptr::null_mut();
        assert_eq!(
            ffi::EVP_PKEY_keygen(ctx, &mut imported),
            1,
            "EVP_PKEY_keygen (import): {}",
            openssl::error::ErrorStack::get()
        );
        ffi::EVP_PKEY_CTX_free(ctx);
        ffi::EVP_PKEY_free(imported);
    }
    assert!(
        blob.is_file() && std::fs::metadata(&blob).unwrap().len() > 0,
        "masked blob not written"
    );

    // Load the masked blob through the real loader on the same engine.
    let uri = cstr(&format!("tsra://{};type=rsa", blob.display()));
    // SAFETY: e is the initialized engine; uri is a valid NUL-terminated string.
    let raw = unsafe {
        ffi::ENGINE_load_private_key(e, uri.as_ptr(), std::ptr::null_mut(), std::ptr::null_mut())
    };
    assert!(!raw.is_null(), "ENGINE_load_private_key returned NULL");

    // Bind the loaded key to the engine so a NULL-engine EVP_DigestSignInit still
    // resolves PSS to the engine's RSA EVP_PKEY_METHOD (the digest stays software).
    // SAFETY: raw is a valid EVP_PKEY; e is the initialized engine.
    let bind_rc = unsafe { ffi::EVP_PKEY_set1_engine(raw, e) };
    assert_eq!(bind_rc, 1, "EVP_PKEY_set1_engine");

    let msg = b"engine rsa signing over the capi path";

    // PKCS#1 v1.5 (reaches the RSA_METHOD sign slot) and PSS (reaches the RSA
    // EVP_PKEY_METHOD sign override) — each verified in software.
    let sig_v15 = capi_rsa_digest_sign(raw, msg, false);
    assert!(!sig_v15.is_empty(), "empty v1.5 signature");
    assert!(
        sw_rsa_verify(&pub_der, msg, &sig_v15, false),
        "v1.5 signature must verify against the public key"
    );

    let sig_pss = capi_rsa_digest_sign(raw, msg, true);
    assert!(!sig_pss.is_empty(), "empty PSS signature");
    assert!(
        sw_rsa_verify(&pub_der, msg, &sig_pss, true),
        "PSS signature must verify against the public key"
    );

    // A tampered message must not verify under PSS.
    assert!(
        !sw_rsa_verify(
            &pub_der,
            b"engine rsa signing over the capi path?",
            &sig_pss,
            true
        ),
        "tampered message unexpectedly verified"
    );

    // SAFETY: raw is the owning EVP_PKEY from ENGINE_load_private_key; e is ours.
    unsafe {
        ffi::EVP_PKEY_free(raw);
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Generate or import a key through `EVP_PKEY_CTX_new_id(nid, e)` +
/// `-pkeyopt`-equivalent control strings + `EVP_PKEY_keygen`, binding the
/// returned key to `e` (`EVP_PKEY_set1_engine`) so NULL-engine contexts built
/// on it resolve to the engine's `EVP_PKEY_METHOD`. Returns the owning key.
fn capi_keygen(
    e: *mut ffi::ENGINE,
    nid: std::ffi::c_int,
    opts: &[(&str, &str)],
) -> *mut ffi::EVP_PKEY {
    capi_try_keygen(e, nid, opts).unwrap_or_else(|err| panic!("EVP_PKEY_keygen: {err}"))
}

/// [`capi_keygen`] that returns a failing `EVP_PKEY_keygen`'s error stack
/// instead of panicking (the options themselves must still be accepted).
#[allow(unsafe_code)]
fn capi_try_keygen(
    e: *mut ffi::ENGINE,
    nid: std::ffi::c_int,
    opts: &[(&str, &str)],
) -> Result<*mut ffi::EVP_PKEY, String> {
    let cstr = |s: &str| CString::new(s).unwrap();
    // SAFETY: standard EVP_PKEY keygen sequence on the engine handle; every
    // return code is checked and the ctx is freed.
    unsafe {
        let ctx = ffi::EVP_PKEY_CTX_new_id(nid, e);
        assert!(!ctx.is_null(), "EVP_PKEY_CTX_new_id({nid}, engine)");
        assert_eq!(ffi::EVP_PKEY_keygen_init(ctx), 1, "EVP_PKEY_keygen_init");
        for (k, v) in opts {
            let key = cstr(k);
            let value = cstr(v);
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(ctx, key.as_ptr(), value.as_ptr()),
                1,
                "keygen option {k}"
            );
        }
        let mut pkey = std::ptr::null_mut();
        let rc = ffi::EVP_PKEY_keygen(ctx, &mut pkey);
        ffi::EVP_PKEY_CTX_free(ctx);
        if rc != 1 {
            assert!(pkey.is_null(), "a failed keygen returned a key");
            return Err(openssl::error::ErrorStack::get().to_string());
        }
        assert!(!pkey.is_null(), "keygen returned a NULL EVP_PKEY");
        assert_eq!(
            ffi::EVP_PKEY_set1_engine(pkey, e),
            1,
            "EVP_PKEY_set1_engine"
        );
        Ok(pkey)
    }
}

/// Software RSA-2048 fixture: its unencrypted PKCS#8 DER written to `path`
/// (an `tsra.input_key`), returning the key for software verify/encrypt.
fn sw_rsa_input(path: &std::path::Path) -> PKey<Private> {
    let sw = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    write_secret(path, &sw.private_key_to_pkcs8().unwrap());
    sw
}

/// Software RSA encrypt of `msg` with `pubkey`: OAEP (SHA-256 OAEP and MGF1)
/// or PKCS#1 v1.5.
fn sw_rsa_encrypt(pubkey: &PKey<Private>, msg: &[u8], oaep: bool) -> Vec<u8> {
    let mut enc = Encrypter::new(pubkey).unwrap();
    if oaep {
        enc.set_rsa_padding(Padding::PKCS1_OAEP).unwrap();
        enc.set_rsa_oaep_md(MessageDigest::sha256()).unwrap();
        enc.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    } else {
        enc.set_rsa_padding(Padding::PKCS1).unwrap();
    }
    let mut ct = vec![0u8; enc.encrypt_len(msg).unwrap()];
    let n = enc.encrypt(msg, &mut ct).unwrap();
    ct.truncate(n);
    ct
}

/// Decrypt `ct` through an engine-bound HSM RSA key via `EVP_PKEY_decrypt` on a
/// NULL-engine ctx (resolving to the engine's RSA `EVP_PKEY_METHOD` decrypt
/// override): OAEP with SHA-256 OAEP/MGF1, or PKCS#1 v1.5. `None` if the
/// decrypt fails.
#[allow(unsafe_code)]
fn capi_rsa_decrypt(pkey: *mut ffi::EVP_PKEY, ct: &[u8], oaep: bool) -> Option<Vec<u8>> {
    let opts: &[(&str, &str)] = if oaep {
        &[
            ("rsa_padding_mode", "oaep"),
            ("rsa_oaep_md", "sha256"),
            ("rsa_mgf1_md", "sha256"),
        ]
    } else {
        &[("rsa_padding_mode", "pkcs1")]
    };
    // SAFETY: EVP_PKEY_decrypt sequence; every setup return code is checked
    // and the ctx is freed on all paths.
    unsafe {
        let ctx = ffi::EVP_PKEY_CTX_new(pkey, std::ptr::null_mut());
        assert!(!ctx.is_null(), "EVP_PKEY_CTX_new");
        assert_eq!(ffi::EVP_PKEY_decrypt_init(ctx), 1, "EVP_PKEY_decrypt_init");
        for (k, v) in opts {
            let key = CString::new(*k).unwrap();
            let value = CString::new(*v).unwrap();
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(ctx, key.as_ptr(), value.as_ptr()),
                1,
                "decrypt option {k}"
            );
        }
        let mut outlen: usize = 0;
        let mut out = Vec::new();
        let mut rc = ffi::EVP_PKEY_decrypt(
            ctx,
            std::ptr::null_mut(),
            &mut outlen,
            ct.as_ptr(),
            ct.len(),
        );
        if rc == 1 {
            out.resize(outlen, 0);
            rc = ffi::EVP_PKEY_decrypt(ctx, out.as_mut_ptr(), &mut outlen, ct.as_ptr(), ct.len());
        }
        ffi::EVP_PKEY_CTX_free(ctx);
        (rc == 1).then(|| {
            out.truncate(outlen);
            out
        })
    }
}

/// RSA decrypt over the real C ABI: import a software RSA key with
/// `keyEncipherment` usage (writing the masked blob), load it back through
/// `ENGINE_load_private_key`, and decrypt a software-encrypted OAEP ciphertext
/// with it on the HSM. A tampered OAEP ciphertext must fail. PKCS#1 v1.5
/// decryption is refused with the same error for a valid and a tampered
/// ciphertext.
#[test]
#[serial]
#[allow(unsafe_code)]
fn decrypt_rsa_key_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let input_path = dir.join("rsa_dec_input.der");
    let sw = sw_rsa_input(&input_path);
    let blob = dir.join("rsa_dec_key.bin");

    let e = open_dynamic_engine(&engine_so);
    let imported = capi_keygen(
        e,
        ffi::EVP_PKEY_RSA as std::ffi::c_int,
        &[
            ("rsa_keygen_bits", "2048"),
            ("tsra.input_key", input_path.to_str().unwrap()),
            ("tsra.masked_key", blob.to_str().unwrap()),
            ("tsra.key_usage", "keyEncipherment"),
        ],
    );
    // SAFETY: imported is the owning key from capi_keygen; only the blob is
    // needed from here on.
    unsafe { ffi::EVP_PKEY_free(imported) };
    assert!(
        blob.is_file() && std::fs::metadata(&blob).unwrap().len() > 0,
        "masked blob not written"
    );

    let uri = CString::new(format!("tsra://{};type=rsa", blob.display())).unwrap();
    // SAFETY: e is the initialized engine; uri is a valid NUL-terminated string.
    let raw = unsafe {
        ffi::ENGINE_load_private_key(e, uri.as_ptr(), std::ptr::null_mut(), std::ptr::null_mut())
    };
    assert!(!raw.is_null(), "ENGINE_load_private_key returned NULL");
    // SAFETY: raw is a valid EVP_PKEY; e is the initialized engine.
    assert_eq!(unsafe { ffi::EVP_PKEY_set1_engine(raw, e) }, 1);

    let msg = b"engine rsa decryption over the capi path";
    let ct = sw_rsa_encrypt(&sw, msg, true);
    let pt = capi_rsa_decrypt(raw, &ct, true).expect("HSM decrypt failed");
    assert_eq!(pt, msg, "decrypted plaintext mismatch");
    let mut bad = sw_rsa_encrypt(&sw, msg, true);
    bad[0] ^= 0xff;
    assert!(
        capi_rsa_decrypt(raw, &bad, true).is_none(),
        "tampered ciphertext unexpectedly decrypted"
    );

    let pkcs1 = sw_rsa_encrypt(&sw, msg, false);
    let mut pkcs1_bad = pkcs1.clone();
    pkcs1_bad[0] ^= 0xff;
    for ct in [&pkcs1, &pkcs1_bad] {
        // Drop errors left by the tampered OAEP decrypt above.
        drop(openssl::error::ErrorStack::get());
        assert!(
            capi_rsa_decrypt(raw, ct, false).is_none(),
            "PKCS#1 v1.5 decryption must be refused"
        );
        let err = openssl::error::ErrorStack::get().to_string();
        assert!(
            err.contains("PKCS#1 v1.5 decryption is not supported"),
            "unexpected error: {err}"
        );
    }

    // SAFETY: raw is the owning EVP_PKEY from ENGINE_load_private_key; e is ours.
    unsafe {
        ffi::EVP_PKEY_free(raw);
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Session keys over the real C ABI (`tsra.session:true`, no
/// `tsra.masked_key`: a session key's blob would only unmask within the
/// creating HSM session, so the keys are used in-process): an EC P-384 keygen
/// and an RSA import (digitalSignature) sign, verifying in software, and an RSA
/// import with keyEncipherment decrypts.
#[test]
#[serial]
#[allow(unsafe_code)]
fn session_keys_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let msg = b"engine session keys over the capi path";

    let ec = capi_keygen(
        e,
        ffi::EVP_PKEY_EC as std::ffi::c_int,
        &[("ec_paramgen_curve", "P-384"), ("tsra.session", "true")],
    );
    let sig = evp_digest_sign_sha384(ec, msg);
    assert_eq!(
        evp_digest_verify_sha384(ec, msg, &sig),
        1,
        "EC session key signature must verify"
    );

    let sign_input = dir.join("rsa_session_sign.der");
    let sw_sign = sw_rsa_input(&sign_input);
    let pub_der = sw_sign.public_key_to_der().unwrap();
    let rsa_sign = capi_keygen(
        e,
        ffi::EVP_PKEY_RSA as std::ffi::c_int,
        &[
            ("rsa_keygen_bits", "2048"),
            ("tsra.input_key", sign_input.to_str().unwrap()),
            ("tsra.session", "true"),
        ],
    );
    for pss in [false, true] {
        let sig = capi_rsa_digest_sign(rsa_sign, msg, pss);
        assert!(
            sw_rsa_verify(&pub_der, msg, &sig, pss),
            "RSA session key signature must verify (pss={pss})"
        );
    }

    let dec_input = dir.join("rsa_session_dec.der");
    let sw_dec = sw_rsa_input(&dec_input);
    let rsa_dec = capi_keygen(
        e,
        ffi::EVP_PKEY_RSA as std::ffi::c_int,
        &[
            ("rsa_keygen_bits", "2048"),
            ("tsra.input_key", dec_input.to_str().unwrap()),
            ("tsra.key_usage", "keyEncipherment"),
            ("tsra.session", "true"),
        ],
    );
    let ct = sw_rsa_encrypt(&sw_dec, msg, true);
    let pt = capi_rsa_decrypt(rsa_dec, &ct, true).expect("HSM decrypt failed");
    assert_eq!(pt, msg, "RSA session key decrypted plaintext mismatch");

    // SAFETY: each key is the owning EVP_PKEY from capi_keygen; e is ours.
    unsafe {
        ffi::EVP_PKEY_free(ec);
        ffi::EVP_PKEY_free(rsa_sign);
        ffi::EVP_PKEY_free(rsa_dec);
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key whose `tsra.masked_key` cannot be written must fail cleanly: a
/// persistent and a session EC keygen and an RSA import, each with a missing
/// parent directory, a path naming a directory and an empty path, return no
/// key and leave nothing behind (not even the staging file). The engine stays
/// usable: a valid path still generates afterwards.
#[test]
#[serial]
#[allow(unsafe_code)]
fn invalid_masked_key_path_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let ec = ffi::EVP_PKEY_EC as std::ffi::c_int;
    let input_path = dir.join("rsa_bad_path_input.der");
    sw_rsa_input(&input_path);
    // Blob paths live under their own dir, so the leftover check below is not
    // confused by the keymat files the HSM open writes.
    let out = dir.join("out");
    let missing_parent = out.join("no_such_dir").join("key.bin");
    let a_directory = out.join("a_directory");
    std::fs::create_dir_all(&a_directory).unwrap();

    for bad in [
        missing_parent.to_str().unwrap(),
        a_directory.to_str().unwrap(),
        "",
    ] {
        let attempts: [(std::ffi::c_int, &[(&str, &str)]); 3] = [
            (
                ec,
                &[("ec_paramgen_curve", "P-384"), ("tsra.masked_key", bad)],
            ),
            (
                ec,
                &[
                    ("ec_paramgen_curve", "P-384"),
                    ("tsra.session", "true"),
                    ("tsra.masked_key", bad),
                ],
            ),
            (
                ffi::EVP_PKEY_RSA as std::ffi::c_int,
                &[
                    ("rsa_keygen_bits", "2048"),
                    ("tsra.input_key", input_path.to_str().unwrap()),
                    ("tsra.masked_key", bad),
                ],
            ),
        ];
        for (nid, opts) in attempts {
            let err = capi_try_keygen(e, nid, opts).expect_err(&format!(
                "keygen with an unwritable blob path succeeded: {opts:?}"
            ));
            assert!(
                err.contains("masked key"),
                "{opts:?} failed for another reason: {err}"
            );
        }
    }
    let left: Vec<_> = std::fs::read_dir(&out)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        left,
        ["a_directory"],
        "a failed blob write left files behind"
    );
    assert_eq!(std::fs::read_dir(&a_directory).unwrap().count(), 0);

    let good = out.join("after_bad_paths.bin");
    let pkey = capi_keygen(
        e,
        ec,
        &[
            ("ec_paramgen_curve", "P-384"),
            ("tsra.masked_key", good.to_str().unwrap()),
        ],
    );
    assert!(good.is_file(), "masked blob not written");

    // SAFETY: pkey is the owning EVP_PKEY from capi_keygen; e is ours.
    unsafe {
        ffi::EVP_PKEY_free(pkey);
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// One ABI derive round trip per supported curve, under a single engine load:
/// the global ASN1-method registration holds an engine reference until
/// ENGINE_cleanup, so a dynamic engine loads once per process (a second LOAD
/// is refused via its still-listed dynamic_id).
#[test]
#[serial]
#[allow(unsafe_code)]
fn derive_ec_key_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    for curve in ["P-256", "P-384", "P-521"] {
        capi_derive_roundtrip(e, &dir, curve);
    }
    // SAFETY: e is the initialized ENGINE from open_dynamic_engine.
    unsafe {
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `TSRA_CTRL_SET_KEY_URI`, read from the engine's public C header as a C
/// application would get it.
fn ctrl_set_key_uri() -> std::ffi::c_int {
    let header = include_str!("../../../inc/tsra_ossl_engine.h");
    let hex = header
        .lines()
        .find_map(|l| l.strip_prefix("#define TSRA_CTRL_SET_KEY_URI 0x"))
        .expect("TSRA_CTRL_SET_KEY_URI define");
    std::ffi::c_int::from_str_radix(hex.trim(), 16).unwrap()
}

/// Derive a masked AES-`bits` key blob into `dir` on engine `e`: ECDH (see
/// [`capi_ecdh_ikm`]), then HKDF with `derived_key_type:aes` and
/// `output_file`. Returns the blob's path.
#[allow(unsafe_code)]
fn capi_derive_aes_blob(e: *mut ffi::ENGINE, dir: &std::path::Path, bits: u32) -> PathBuf {
    let ikm = capi_ecdh_ikm(e, dir, &format!("aes{bits}"));
    let out = dir.join(format!("aes_{bits}.bin"));
    // SAFETY: standard HKDF ABI sequence; every rc is checked and the ctx is
    // freed.
    unsafe {
        let kctx = ffi::EVP_PKEY_CTX_new_id(ffi::NID_hkdf as std::ffi::c_int, e);
        assert!(!kctx.is_null(), "EVP_PKEY_CTX_new_id(NID_hkdf, engine)");
        assert_eq!(ffi::EVP_PKEY_derive_init(kctx), 1);
        for (k, v) in [
            ("md", "SHA256"),
            ("tsra.ikm_file", ikm.to_str().unwrap()),
            ("derived_key_type", "aes"),
            ("derived_key_bits", &bits.to_string()),
            ("output_file", out.to_str().unwrap()),
        ] {
            let (key, value) = (CString::new(k).unwrap(), CString::new(v).unwrap());
            assert_eq!(
                ffi::EVP_PKEY_CTX_ctrl_str(kctx, key.as_ptr(), value.as_ptr()),
                1,
                "HKDF option {k}"
            );
        }
        let mut n = 0usize;
        assert_eq!(ffi::EVP_PKEY_derive(kctx, std::ptr::null_mut(), &mut n), 1);
        let mut hint_buf = [0u8; FILE_OUTPUT_SIZE_HINT];
        assert_eq!(
            ffi::EVP_PKEY_derive(kctx, hint_buf.as_mut_ptr(), &mut n),
            1,
            "HKDF"
        );
        ffi::EVP_PKEY_CTX_free(kctx);
    }
    assert!(
        std::fs::metadata(&out).unwrap().len() > 0,
        "AES blob not written"
    );
    out
}

/// The bytes of the hex string `s`.
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// `len` bytes of a repeating 0..=255 pattern.
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i & usize::from(u8::MAX)).unwrap())
        .collect()
}

/// Feed `input` through the initialized cipher `ctx` in `chunk`-byte updates
/// plus the final. `None` if any step fails (its errors are cleared).
#[allow(unsafe_code)]
fn capi_cipher_run(ctx: *mut ffi::EVP_CIPHER_CTX, input: &[u8], chunk: usize) -> Option<Vec<u8>> {
    // Room for every byte plus a block of buffering and a block of padding.
    let block = Cipher::aes_128_cbc().block_size();
    let mut out = vec![0u8; input.len() + 2 * block];
    let mut total = 0usize;
    // SAFETY: standard update/final calls on a live context; out has room for
    // everything they write.
    unsafe {
        let mut ok = true;
        for piece in input.chunks(chunk) {
            let mut n: std::ffi::c_int = 0;
            ok = ok
                && ffi::EVP_CipherUpdate(
                    ctx,
                    out[total..].as_mut_ptr(),
                    &mut n,
                    piece.as_ptr(),
                    std::ffi::c_int::try_from(piece.len()).unwrap(),
                ) == 1;
            total += usize::try_from(n).unwrap();
        }
        let mut n: std::ffi::c_int = 0;
        ok = ok && ffi::EVP_CipherFinal_ex(ctx, out[total..].as_mut_ptr(), &mut n) == 1;
        total += usize::try_from(n).unwrap();
        if !ok {
            ffi::ERR_clear_error();
            return None;
        }
    }
    out.truncate(total);
    Some(out)
}

/// Run `input` through engine `e`'s AES-CBC `nid` cipher with the masked key
/// `blob` attached between the init that selects the cipher (passing `e`) and
/// the one that sets the IV. `None` if any step fails.
#[allow(unsafe_code)]
fn capi_aes_cbc(
    e: *mut ffi::ENGINE,
    nid: u32,
    blob: &std::path::Path,
    encrypt: bool,
    iv: &[u8],
    input: &[u8],
    chunk: usize,
) -> Option<Vec<u8>> {
    let enc = std::ffi::c_int::from(encrypt);
    let (null, no_engine) = (std::ptr::null(), std::ptr::null_mut());
    let uri = CString::new(format!("tsra://{};type=aes", blob.display())).unwrap();
    // SAFETY: standard EVP cipher calls on a fresh context, freed below; uri is
    // NUL-terminated and iv holds the IV length.
    unsafe {
        let cipher = ffi::ENGINE_get_cipher(e, std::ffi::c_int::try_from(nid).unwrap());
        assert!(!cipher.is_null(), "ENGINE_get_cipher({nid})");
        let ctx = ffi::EVP_CIPHER_CTX_new();
        let ready = ffi::EVP_CipherInit_ex(ctx, cipher, e, null, null, enc) == 1
            && ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl_set_key_uri(), 0, uri.as_ptr().cast_mut().cast())
                == 1
            && ffi::EVP_CipherInit_ex(ctx, std::ptr::null(), no_engine, null, iv.as_ptr(), enc)
                == 1;
        let out = if ready {
            capi_cipher_run(ctx, input, chunk)
        } else {
            ffi::ERR_clear_error();
            None
        };
        ffi::EVP_CIPHER_CTX_free(ctx);
        out
    }
}

/// AES-CBC with HSM keys over the real C ABI: AES-128/192/256 blobs derived on
/// the engine attach (`TSRA_CTRL_SET_KEY_URI`, read from the public header)
/// and round-trip a message several device requests long; a key does not
/// attach to a cipher of another size. (Equality with the SDK's own AES is the
/// emu round trip's check; raw keys are the engine-as-default test's.)
#[test]
#[serial]
#[allow(unsafe_code)]
fn aes_cbc_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let iv = vec![0x42u8; Cipher::aes_128_cbc().iv_len().unwrap()];
    let block = Cipher::aes_128_cbc().block_size();
    let msg = pattern(4113);

    let mut blobs = Vec::new();
    for (nid, bits) in [
        (ffi::NID_aes_128_cbc, 128u32),
        (ffi::NID_aes_192_cbc, 192),
        (ffi::NID_aes_256_cbc, 256),
    ] {
        let blob = capi_derive_aes_blob(e, &dir, bits);
        let ct = capi_aes_cbc(e, nid, &blob, true, &iv, &msg, 1000).expect("HSM AES-CBC encrypt");
        assert_eq!(
            ct.len(),
            (msg.len() / block + 1) * block,
            "PKCS#7 pads to whole blocks"
        );
        let pt = capi_aes_cbc(e, nid, &blob, false, &iv, &ct, 1000).expect("HSM AES-CBC decrypt");
        assert_eq!(pt, msg, "{bits}-bit key round trip");
        blobs.push(blob);
    }
    assert!(
        capi_aes_cbc(e, ffi::NID_aes_256_cbc, &blobs[0], true, &iv, b"x", block).is_none(),
        "a 128-bit key must not attach to AES-256-CBC"
    );

    // SAFETY: e is the initialized ENGINE from open_dynamic_engine.
    unsafe {
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `TSRA_CMD_GENERATE_KEY`, read from the engine's public C header as a C
/// application would get it.
fn cmd_generate_key() -> CString {
    let header = include_str!("../../../inc/tsra_ossl_engine.h");
    let name = header
        .lines()
        .find_map(|l| l.strip_prefix("#define TSRA_CMD_GENERATE_KEY "))
        .expect("TSRA_CMD_GENERATE_KEY define");
    CString::new(name.trim().trim_matches('"')).unwrap()
}

/// Run the `GENERATE_KEY` ctrl command on engine `e` with `uri`; `true` on
/// success (errors are cleared).
#[allow(unsafe_code)]
fn capi_generate_key(e: *mut ffi::ENGINE, uri: &str) -> bool {
    let uri = CString::new(uri).unwrap();
    // SAFETY: e is a live ENGINE; name and argument are NUL-terminated.
    unsafe {
        let rc = ffi::ENGINE_ctrl_cmd_string(e, cmd_generate_key().as_ptr(), uri.as_ptr(), 0);
        ffi::ERR_clear_error();
        rc == 1
    }
}

/// AES key generation over the real C ABI (`ENGINE_ctrl_cmd_string` with the
/// header's command name): generated AES-128/192/256 keys round-trip through
/// the AES-CBC cipher of their size, GCM and XTS keys are written but do not
/// attach to AES-CBC, and bad sizes and types fail without writing a file.
#[test]
#[serial]
#[allow(unsafe_code)]
fn generate_key_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let iv = vec![0x42u8; Cipher::aes_128_cbc().iv_len().unwrap()];
    let msg = pattern(4113);

    for (nid, bits) in [
        (ffi::NID_aes_128_cbc, 128u32),
        (ffi::NID_aes_192_cbc, 192),
        (ffi::NID_aes_256_cbc, 256),
    ] {
        let blob = dir.join(format!("generated_aes_{bits}.bin"));
        let uri = format!("tsra://{};type=aes;bits={bits}", blob.display());
        assert!(capi_generate_key(e, &uri), "{uri}");
        let ct = capi_aes_cbc(e, nid, &blob, true, &iv, &msg, 1000).expect("HSM AES-CBC encrypt");
        let pt = capi_aes_cbc(e, nid, &blob, false, &iv, &ct, 1000).expect("HSM AES-CBC decrypt");
        assert_eq!(pt, msg, "{bits}-bit generated key round trip");
    }
    for ty in ["aes-gcm", "aes-xts"] {
        let blob = dir.join(format!("generated_{ty}.bin"));
        let uri = format!("tsra://{};type={ty}", blob.display());
        assert!(capi_generate_key(e, &uri), "{uri}");
        assert!(std::fs::metadata(&blob).unwrap().len() > 0, "{uri}");
        assert!(
            capi_aes_cbc(e, ffi::NID_aes_256_cbc, &blob, true, &iv, b"x", 1000).is_none(),
            "a {ty} key must not attach to AES-256-CBC"
        );
    }

    let bad = dir.join("generated_bad.bin");
    for attrs in [
        "type=aes;bits=100",
        "type=aes-gcm;bits=128",
        "type=aes-xts;bits=256",
        "type=ec",
    ] {
        let uri = format!("tsra://{};{attrs}", bad.display());
        assert!(!capi_generate_key(e, &uri), "{uri}");
        assert!(!bad.exists(), "{uri} must not write a file");
    }

    // SAFETY: e is the initialized ENGINE from open_dynamic_engine.
    unsafe {
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The engine as the process default for AES-CBC (`ENGINE_set_default_ciphers`),
/// as `-engine tsra` makes it: a context initialized with OpenSSL's own
/// `EVP_aes_256_cbc()` and no ENGINE runs on the engine's cipher yet matches
/// the NIST SP 800-38A F.2.5 vector (the openssl crate would now route through
/// the engine too, so it is no reference), and an HSM key attaches to such a
/// context as well. Unregistering restores the built-in.
#[test]
#[serial]
#[allow(unsafe_code)]
fn aes_cbc_engine_as_default_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let blob = capi_derive_aes_blob(e, &dir, 256);
    let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    let iv = hex("000102030405060708090a0b0c0d0e0f");
    let pt = hex(concat!(
        "6bc1bee22e409f96e93d7e117393172a",
        "ae2d8a571e03ac9c9eb76fac45af8e51",
        "30c81c46a35ce411e5fbc1191a0a52ef",
        "f69f2445df4f9b17ad2b417be66c3710"
    ));
    let ct = hex(concat!(
        "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
        "9cfc4e967edb808d679f777bc6702c7d",
        "39f23369a9d9bacfa530e26304231461",
        "b2eb05e2c39be9fcda6c19078c6a9d1b"
    ));
    let nid = ffi::NID_aes_256_cbc as std::ffi::c_int;
    let (null, no_engine) = (std::ptr::null(), std::ptr::null_mut());
    // SAFETY: standard ENGINE/EVP calls; every context is freed and the
    // default registration is undone before the engine is released.
    unsafe {
        assert_eq!(ffi::ENGINE_set_default_ciphers(e), 1);
        let ours = ffi::ENGINE_get_cipher(e, nid);

        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(
                ctx,
                ffi::EVP_aes_256_cbc(),
                no_engine,
                key.as_ptr(),
                iv.as_ptr()
            ),
            1
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_cipher(ctx),
            ours,
            "the default engine must serve AES-256-CBC"
        );
        assert_eq!(ffi::EVP_CIPHER_CTX_set_padding(ctx, 0), 1);
        assert_eq!(
            capi_cipher_run(ctx, &pt, 16),
            Some(ct),
            "NIST CBC-AES256 vector"
        );
        ffi::EVP_CIPHER_CTX_free(ctx);

        let uri = CString::new(format!("tsra://{};type=aes", blob.display())).unwrap();
        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, ffi::EVP_aes_256_cbc(), no_engine, null, null),
            1
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl_set_key_uri(), 0, uri.as_ptr().cast_mut().cast()),
            1,
            "an HSM key must attach to a default-engine context"
        );
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, std::ptr::null(), no_engine, null, iv.as_ptr()),
            1
        );
        let hsm_ct = capi_cipher_run(ctx, &pt, 16).expect("HSM AES-CBC encrypt");
        ffi::EVP_CIPHER_CTX_free(ctx);
        assert_eq!(
            capi_aes_cbc(e, ffi::NID_aes_256_cbc, &blob, false, &iv, &hsm_ct, 16),
            Some(pt),
            "HSM AES-CBC decrypt"
        );

        ffi::ENGINE_unregister_ciphers(e);
        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(
                ctx,
                ffi::EVP_aes_256_cbc(),
                no_engine,
                key.as_ptr(),
                iv.as_ptr()
            ),
            1
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_cipher(ctx),
            ffi::EVP_aes_256_cbc(),
            "unregistering must restore the built-in"
        );
        ffi::EVP_CIPHER_CTX_free(ctx);

        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A fresh random IV, so no two runs share one.
fn random_gcm_iv() -> Vec<u8> {
    let mut iv = vec![0u8; Cipher::aes_256_gcm().iv_len().unwrap()];
    openssl::rand::rand_bytes(&mut iv).unwrap();
    iv
}

/// An AES-256-GCM context with `blob` attached and `iv` set; `None` (errors
/// cleared) if a step fails.
#[allow(unsafe_code)]
fn capi_gcm_ctx(
    e: *mut ffi::ENGINE,
    blob: &std::path::Path,
    encrypt: bool,
    iv: &[u8],
) -> Option<*mut ffi::EVP_CIPHER_CTX> {
    let enc = std::ffi::c_int::from(encrypt);
    let (null, no_engine) = (std::ptr::null(), std::ptr::null_mut());
    let uri = CString::new(format!("tsra://{};type=aes-gcm", blob.display())).unwrap();
    let nid = std::ffi::c_int::try_from(ffi::NID_aes_256_gcm).unwrap();
    // SAFETY: standard EVP cipher calls on a fresh context, freed on failure;
    // uri is NUL-terminated and iv holds the IV length.
    unsafe {
        let cipher = ffi::ENGINE_get_cipher(e, nid);
        assert!(!cipher.is_null(), "ENGINE_get_cipher(AES-256-GCM)");
        let ctx = ffi::EVP_CIPHER_CTX_new();
        let ready = ffi::EVP_CipherInit_ex(ctx, cipher, e, null, null, enc) == OSSL_OK
            && ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl_set_key_uri(), 0, uri.as_ptr().cast_mut().cast())
                == OSSL_OK
            && ffi::EVP_CipherInit_ex(ctx, std::ptr::null(), no_engine, null, iv.as_ptr(), enc)
                == OSSL_OK;
        if ready {
            Some(ctx)
        } else {
            ffi::EVP_CIPHER_CTX_free(ctx);
            ffi::ERR_clear_error();
            None
        }
    }
}

/// One message with `tag` set first (decryption) or read after (encryption);
/// `None` (errors cleared) if a step fails.
#[allow(unsafe_code)]
fn capi_gcm_run(
    ctx: *mut ffi::EVP_CIPHER_CTX,
    aad: &[u8],
    input: &[u8],
    tag: Option<&[u8; GCM_TAG_LEN]>,
) -> Option<(Vec<u8>, [u8; GCM_TAG_LEN])> {
    let len = |b: &[u8]| std::ffi::c_int::try_from(b.len()).unwrap();
    let ctrl = |typ: u32| std::ffi::c_int::try_from(typ).unwrap();
    let tag_len = std::ffi::c_int::try_from(GCM_TAG_LEN).unwrap();
    let mut tag_buf = tag.copied().unwrap_or_default();
    let mut out = vec![0u8; input.len()];
    let (mut n, mut fin) = (0, 0);
    // SAFETY: update/final/ctrl calls on a live context; out has room for
    // input and tag_buf holds a whole tag.
    unsafe {
        let tag_ptr = tag_buf.as_mut_ptr().cast();
        let ok = (tag.is_none()
            || ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl(ffi::EVP_CTRL_AEAD_SET_TAG), tag_len, tag_ptr)
                == OSSL_OK)
            && ffi::EVP_CipherUpdate(ctx, std::ptr::null_mut(), &mut n, aad.as_ptr(), len(aad))
                == OSSL_OK
            && ffi::EVP_CipherUpdate(ctx, out.as_mut_ptr(), &mut n, input.as_ptr(), len(input))
                == OSSL_OK
            && ffi::EVP_CipherFinal_ex(
                ctx,
                out[usize::try_from(n).unwrap()..].as_mut_ptr(),
                &mut fin,
            ) == OSSL_OK
            && (tag.is_some()
                || ffi::EVP_CIPHER_CTX_ctrl(
                    ctx,
                    ctrl(ffi::EVP_CTRL_AEAD_GET_TAG),
                    tag_len,
                    tag_ptr,
                ) == OSSL_OK);
        if !ok {
            ffi::ERR_clear_error();
            return None;
        }
    }
    out.truncate(usize::try_from(n + fin).unwrap());
    Some((out, tag_buf))
}

/// Encrypts without `tag`, decrypts with it.
#[allow(unsafe_code)]
fn capi_aes_gcm(
    e: *mut ffi::ENGINE,
    blob: &std::path::Path,
    iv: &[u8],
    aad: &[u8],
    input: &[u8],
    tag: Option<&[u8; GCM_TAG_LEN]>,
) -> Option<(Vec<u8>, [u8; GCM_TAG_LEN])> {
    let ctx = capi_gcm_ctx(e, blob, tag.is_none(), iv)?;
    let out = capi_gcm_run(ctx, aad, input, tag);
    // SAFETY: ctx is the live context from capi_gcm_ctx, not used afterwards.
    unsafe { ffi::EVP_CIPHER_CTX_free(ctx) };
    out
}

/// AES-256-GCM with an HSM key over the C ABI; the emu round trip checks
/// equality with the SDK.
#[test]
#[serial]
#[allow(unsafe_code)]
fn aes_gcm_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let blob = dir.join("aes_gcm.bin");
    assert!(capi_generate_key(
        e,
        &format!("tsra://{};type=aes-gcm", blob.display())
    ));
    let iv = random_gcm_iv();
    // The firmware's limit: AAD padded to 32 bytes, plus data.
    let max = 16 * 1024;

    for (aad, room) in [(Vec::new(), max), (pattern(20), max - 32)] {
        assert!(
            capi_aes_gcm(e, &blob, &iv, &aad, &pattern(room + 1), None).is_none(),
            "over the limit with {} bytes of AAD",
            aad.len()
        );
        for len in [0, 4113, room] {
            let msg = pattern(len);
            let (ct, tag) =
                capi_aes_gcm(e, &blob, &iv, &aad, &msg, None).expect("HSM AES-GCM encrypt");
            assert_eq!(ct.len(), msg.len(), "GCM does not pad");
            let (pt, _) =
                capi_aes_gcm(e, &blob, &iv, &aad, &ct, Some(&tag)).expect("HSM AES-GCM decrypt");
            assert_eq!(pt, msg, "{len} bytes, {} bytes of AAD", aad.len());
            let mut bad_tag = tag;
            bad_tag[0] ^= 1;
            assert!(
                capi_aes_gcm(e, &blob, &iv, &aad, &ct, Some(&bad_tag)).is_none(),
                "a changed tag must fail"
            );
        }
    }

    let msg = pattern(40);
    let (ct, _) = capi_aes_gcm(e, &blob, &iv, &[], &msg, None).expect("HSM AES-GCM encrypt");
    let mut out = vec![0u8; msg.len()];
    let mut n = 0;
    let ivlen = std::ffi::c_int::try_from(ffi::EVP_CTRL_AEAD_SET_IVLEN).unwrap();
    let (half, rest) = (
        msg.len() / 2,
        std::ffi::c_int::try_from(msg.len() / 2).unwrap(),
    );
    // SAFETY: standard EVP calls on live contexts from capi_gcm_ctx, freed
    // below; out has room for the whole message.
    unsafe {
        let ctx = capi_gcm_ctx(e, &blob, false, &iv).unwrap();
        let len = std::ffi::c_int::try_from(ct.len()).unwrap();
        assert_eq!(
            ffi::EVP_DecryptUpdate(ctx, out.as_mut_ptr(), &mut n, ct.as_ptr(), len),
            0,
            "the tag must come before the ciphertext"
        );
        ffi::EVP_CIPHER_CTX_free(ctx);

        let ctx = capi_gcm_ctx(e, &blob, true, &iv).unwrap();
        assert_eq!(
            ffi::EVP_CIPHER_CTX_ctrl(ctx, ivlen, 16, std::ptr::null_mut()),
            0,
            "a 16-byte IV length"
        );
        assert_eq!(
            ffi::EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut n, msg.as_ptr(), rest),
            1
        );
        assert_eq!(
            ffi::EVP_EncryptUpdate(
                ctx,
                out[half..].as_mut_ptr(),
                &mut n,
                msg[half..].as_ptr(),
                rest
            ),
            0,
            "a second data update"
        );
        assert_eq!(
            ffi::EVP_EncryptFinal_ex(ctx, out.as_mut_ptr(), &mut n),
            0,
            "the failed message's final"
        );
        ffi::EVP_CIPHER_CTX_free(ctx);
        ffi::ERR_clear_error();
    }

    let plain = dir.join("aes_plain.bin");
    assert!(capi_generate_key(
        e,
        &format!("tsra://{};type=aes", plain.display())
    ));
    assert!(
        capi_gcm_ctx(e, &plain, true, &iv).is_none(),
        "a plain AES key must not attach to AES-256-GCM"
    );

    // SAFETY: e is the initialized ENGINE from open_dynamic_engine.
    unsafe {
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The engine as the default AES-256-GCM: raw keys still match GCM test case
/// 16 (McGrew and Viega).
#[test]
#[serial]
#[allow(unsafe_code)]
fn aes_gcm_engine_as_default_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let blob = dir.join("aes_gcm.bin");
    assert!(capi_generate_key(
        e,
        &format!("tsra://{};type=aes-gcm", blob.display())
    ));
    let key = hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    let iv = hex("cafebabefacedbaddecaf888");
    let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let pt = hex(concat!(
        "d9313225f88406e5a55909c5aff5269a",
        "86a7a9531534f7da2e4c303d8a318a72",
        "1c3c0c95956809532fcf0e2449a6b525",
        "b16aedf5aa0de657ba637b39"
    ));
    let ct = hex(concat!(
        "522dc1f099567d07f47f37a32a84427d",
        "643a8cdcbfe5c0c97598a2bd2555d1aa",
        "8cb08e48590dbb3da7b08b1056828838",
        "c5f61e6393ba7a0abcc9f662"
    ));
    let tag: [u8; GCM_TAG_LEN] = hex("76fc6ece0f4e1768cddf8853bb2d551b").try_into().unwrap();
    let nid = std::ffi::c_int::try_from(ffi::NID_aes_256_gcm).unwrap();
    let ctrl = |typ: u32| std::ffi::c_int::try_from(typ).unwrap();
    let tag_len = std::ffi::c_int::try_from(GCM_TAG_LEN).unwrap();
    let aad_len = std::ffi::c_int::try_from(aad.len()).unwrap();
    let (null, no_engine) = (std::ptr::null(), std::ptr::null_mut());
    // SAFETY: standard ENGINE/EVP calls; every context is freed and the
    // default registration is undone before the engine is released.
    unsafe {
        assert_eq!(ffi::ENGINE_set_default_ciphers(e), 1);
        let ours = ffi::ENGINE_get_cipher(e, nid);

        let ctx = ffi::EVP_CIPHER_CTX_new();
        let builtin = ffi::EVP_aes_256_gcm();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, builtin, no_engine, key.as_ptr(), iv.as_ptr()),
            1
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_cipher(ctx),
            ours,
            "the default engine must serve AES-256-GCM"
        );
        assert_eq!(
            capi_gcm_run(ctx, &aad, &pt, None),
            Some((ct.clone(), tag)),
            "GCM test case 16"
        );
        ffi::EVP_CIPHER_CTX_free(ctx);

        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, builtin, no_engine, key.as_ptr(), iv.as_ptr()),
            1
        );
        let mut n = 0;
        assert_eq!(
            ffi::EVP_EncryptUpdate(ctx, std::ptr::null_mut(), &mut n, aad.as_ptr(), aad_len),
            1
        );
        assert_eq!(
            capi_cipher_run(ctx, &pt, 16),
            Some(ct.clone()),
            "16-byte updates"
        );
        let mut got = [0u8; GCM_TAG_LEN];
        let got_ptr = got.as_mut_ptr().cast();
        let get_tag = ctrl(ffi::EVP_CTRL_AEAD_GET_TAG);
        assert_eq!(ffi::EVP_CIPHER_CTX_ctrl(ctx, get_tag, tag_len, got_ptr), 1);
        assert_eq!(got, tag);
        ffi::EVP_CIPHER_CTX_free(ctx);

        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_DecryptInit_ex(ctx, builtin, no_engine, key.as_ptr(), iv.as_ptr()),
            1
        );
        let mut out = vec![0u8; ct.len()];
        let mut fin = 0;
        let ct_len = std::ffi::c_int::try_from(ct.len()).unwrap();
        let mut expected = tag;
        let set_tag = ctrl(ffi::EVP_CTRL_AEAD_SET_TAG);
        assert_eq!(
            ffi::EVP_DecryptUpdate(ctx, std::ptr::null_mut(), &mut n, aad.as_ptr(), aad_len),
            1
        );
        assert_eq!(
            ffi::EVP_DecryptUpdate(ctx, out.as_mut_ptr(), &mut n, ct.as_ptr(), ct_len),
            1
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_ctrl(ctx, set_tag, tag_len, expected.as_mut_ptr().cast()),
            1,
            "the tag after the ciphertext"
        );
        assert_eq!(ffi::EVP_DecryptFinal_ex(ctx, out.as_mut_ptr(), &mut fin), 1);
        assert_eq!(out, pt);
        ffi::EVP_CIPHER_CTX_free(ctx);

        let uri = CString::new(format!("tsra://{};type=aes-gcm", blob.display())).unwrap();
        let hsm_iv = random_gcm_iv();
        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, builtin, no_engine, null, null),
            1
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl_set_key_uri(), 0, uri.as_ptr().cast_mut().cast()),
            1,
            "an HSM key must attach to a default-engine context"
        );
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, std::ptr::null(), no_engine, null, hsm_iv.as_ptr()),
            1
        );
        let (hsm_ct, hsm_tag) = capi_gcm_run(ctx, &aad, &pt, None).expect("HSM AES-GCM encrypt");
        ffi::EVP_CIPHER_CTX_free(ctx);
        assert_eq!(
            capi_aes_gcm(e, &blob, &hsm_iv, &aad, &hsm_ct, Some(&hsm_tag)).map(|(p, _)| p),
            Some(pt),
            "HSM AES-GCM decrypt"
        );

        ffi::ENGINE_unregister_ciphers(e);
        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, builtin, no_engine, key.as_ptr(), iv.as_ptr()),
            1
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_cipher(ctx),
            builtin,
            "unregistering must restore the built-in"
        );
        ffi::EVP_CIPHER_CTX_free(ctx);

        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// An AES-256-XTS context with `blob` attached and no tweak set yet; `None`
/// (errors cleared) if a step fails.
#[allow(unsafe_code)]
fn capi_xts_ctx(
    e: *mut ffi::ENGINE,
    blob: &std::path::Path,
    encrypt: bool,
) -> Option<*mut ffi::EVP_CIPHER_CTX> {
    let enc = std::ffi::c_int::from(encrypt);
    let null = std::ptr::null();
    let uri = CString::new(format!("tsra://{};type=aes-xts", blob.display())).unwrap();
    let nid = std::ffi::c_int::try_from(ffi::NID_aes_256_xts).unwrap();
    // SAFETY: standard EVP cipher calls on a fresh context, freed on failure;
    // uri is NUL-terminated.
    unsafe {
        let cipher = ffi::ENGINE_get_cipher(e, nid);
        assert!(!cipher.is_null(), "ENGINE_get_cipher(AES-256-XTS)");
        let ctx = ffi::EVP_CIPHER_CTX_new();
        let ready = ffi::EVP_CipherInit_ex(ctx, cipher, e, null, null, enc) == OSSL_OK
            && ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl_set_key_uri(), 0, uri.as_ptr().cast_mut().cast())
                == OSSL_OK;
        if ready {
            Some(ctx)
        } else {
            ffi::EVP_CIPHER_CTX_free(ctx);
            ffi::ERR_clear_error();
            None
        }
    }
}

/// One data unit on `ctx`: an init setting `tweak` (keeping the direction),
/// then one update that must write all of it. `None` (errors cleared) if a
/// step fails.
#[allow(unsafe_code)]
fn capi_xts_unit(
    ctx: *mut ffi::EVP_CIPHER_CTX,
    tweak: &[u8; XTS_TWEAK_LEN],
    input: &[u8],
) -> Option<Vec<u8>> {
    // EVP_CipherInit_ex's "keep the direction".
    let keep = -1;
    let len = std::ffi::c_int::try_from(input.len()).unwrap();
    let (null, no_engine) = (std::ptr::null(), std::ptr::null_mut());
    let mut out = vec![0u8; input.len()];
    let mut n = 0;
    // SAFETY: init/update calls on a live context; tweak holds the IV length
    // and out has room for input.
    let ok = unsafe {
        ffi::EVP_CipherInit_ex(ctx, std::ptr::null(), no_engine, null, tweak.as_ptr(), keep)
            == OSSL_OK
            && ffi::EVP_CipherUpdate(ctx, out.as_mut_ptr(), &mut n, input.as_ptr(), len) == OSSL_OK
            && n == len
    };
    if !ok {
        // SAFETY: clears this thread's error queue.
        unsafe { ffi::ERR_clear_error() };
        return None;
    }
    Some(out)
}

/// One data unit under `tweak` on a fresh context with `blob` attached; `None`
/// if a step fails.
#[allow(unsafe_code)]
fn capi_aes_xts(
    e: *mut ffi::ENGINE,
    blob: &std::path::Path,
    encrypt: bool,
    tweak: &[u8; XTS_TWEAK_LEN],
    input: &[u8],
) -> Option<Vec<u8>> {
    let ctx = capi_xts_ctx(e, blob, encrypt)?;
    let out = capi_xts_unit(ctx, tweak, input);
    // SAFETY: ctx is the live context from capi_xts_ctx, not used afterwards.
    unsafe { ffi::EVP_CIPHER_CTX_free(ctx) };
    out
}

/// AES-256-XTS with an HSM key over the C ABI, one data unit per update under
/// the tweak set for it; the emu round trip checks equality with the SDK.
#[test]
#[serial]
#[allow(unsafe_code)]
fn aes_xts_via_engine_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let blob = dir.join("aes_xts.bin");
    assert!(capi_generate_key(
        e,
        &format!("tsra://{};type=aes-xts", blob.display())
    ));
    // The AES block: the XTS cipher itself reports a block size of 1.
    let block = Cipher::aes_128_cbc().block_size();
    let tweak: [u8; XTS_TWEAK_LEN] = pattern(XTS_TWEAK_LEN).try_into().unwrap();
    let mut other_tweak = tweak;
    other_tweak[XTS_TWEAK_LEN - 1] ^= 1;

    for len in [block, 512, 4096, XTS_MAX_DATA_UNIT] {
        let msg = pattern(len);
        let ct = capi_aes_xts(e, &blob, true, &tweak, &msg).expect("HSM AES-XTS encrypt");
        assert_ne!(ct, msg, "{len} bytes");
        assert_eq!(
            capi_aes_xts(e, &blob, false, &tweak, &ct),
            Some(msg.clone()),
            "{len} bytes"
        );
        let wrong = capi_aes_xts(e, &blob, false, &other_tweak, &ct).expect("HSM AES-XTS decrypt");
        assert_ne!(wrong, msg, "{len} bytes under another tweak");
    }
    for len in [1, block - 1, block + 1, XTS_MAX_DATA_UNIT + block] {
        assert!(
            capi_aes_xts(e, &blob, true, &tweak, &pattern(len)).is_none(),
            "a {len}-byte data unit must be refused"
        );
    }
    for encrypt in [true, false] {
        assert!(
            capi_aes_xts(e, &blob, encrypt, &[u8::MAX; XTS_TWEAK_LEN], &pattern(512)).is_none(),
            "the all-ones tweak must be refused"
        );
    }

    let msg = pattern(512);
    let mut out = vec![0u8; msg.len()];
    let mut n = 0;
    let len = std::ffi::c_int::try_from(msg.len()).unwrap();
    // SAFETY: standard EVP calls on live contexts from capi_xts_ctx, freed
    // below; out has room for the whole message.
    unsafe {
        let ctx = capi_xts_ctx(e, &blob, true).unwrap();
        assert_ne!(
            ffi::EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut n, msg.as_ptr(), len),
            OSSL_OK,
            "a data unit before the tweak is set"
        );
        ffi::ERR_clear_error();
        let first = capi_xts_unit(ctx, &tweak, &msg).expect("first data unit");
        assert_eq!(
            ffi::EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut n, msg.as_ptr(), len),
            OSSL_OK
        );
        assert_eq!(out, first, "the tweak stays as set");
        let second = capi_xts_unit(ctx, &other_tweak, &msg).expect("second data unit");
        assert_ne!(second, first, "a new tweak changes the output");
        assert_eq!(
            ffi::EVP_EncryptFinal_ex(ctx, out.as_mut_ptr(), &mut n),
            OSSL_OK
        );
        assert_eq!(n, 0, "the final writes nothing");
        ffi::EVP_CIPHER_CTX_free(ctx);
    }

    for ty in ["aes", "aes-gcm"] {
        let other = dir.join(format!("xts_other_{ty}.bin"));
        assert!(capi_generate_key(
            e,
            &format!("tsra://{};type={ty}", other.display())
        ));
        assert!(
            capi_xts_ctx(e, &other, true).is_none(),
            "an {ty} key must not attach to AES-256-XTS"
        );
    }

    // SAFETY: e is the initialized ENGINE from open_dynamic_engine.
    unsafe {
        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The first two blocks of IEEE Std 1619 XTS-AES-256 vector 10 (whole blocks
/// are enciphered independently): key, tweak, plaintext and ciphertext.
fn xts_vector_10() -> (Vec<u8>, [u8; XTS_TWEAK_LEN], Vec<u8>, Vec<u8>) {
    let key = hex(concat!(
        "2718281828459045235360287471352662497757247093699959574966967627",
        "3141592653589793238462643383279502884197169399375105820974944592"
    ));
    let tweak = hex("ff000000000000000000000000000000").try_into().unwrap();
    let ct = hex("1c3b3a102f770386e4836c99e370cf9bea00803f5e482357a4ae12d414a3e63b");
    (key, tweak, pattern(32), ct)
}

/// How an AES-256-XTS context holds its key over the C ABI: none yet, in
/// place, across a copy, after another attach and after a raw key.
#[test]
#[serial]
#[allow(unsafe_code)]
fn aes_xts_context_handling_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let blob = dir.join("aes_xts.bin");
    let uri = CString::new(format!("tsra://{};type=aes-xts", blob.display())).unwrap();
    assert!(capi_generate_key(e, uri.to_str().unwrap()));
    let tweak: [u8; XTS_TWEAK_LEN] = pattern(XTS_TWEAK_LEN).try_into().unwrap();
    let msg = pattern(512);
    let len = std::ffi::c_int::try_from(msg.len()).unwrap();
    let ct = capi_aes_xts(e, &blob, true, &tweak, &msg).expect("HSM AES-XTS encrypt");
    let nid = std::ffi::c_int::try_from(ffi::NID_aes_256_xts).unwrap();
    // EVP_CipherInit_ex's "keep the direction".
    let keep = -1;
    let (null, no_cipher, no_engine) = (std::ptr::null(), std::ptr::null(), std::ptr::null_mut());
    let mut out = vec![0u8; msg.len()];
    let mut n = 0;
    // SAFETY: standard EVP calls on live contexts, each freed below; the
    // buffers hold len bytes and uri is NUL-terminated.
    unsafe {
        // No key: an IV alone does not make the context usable.
        let ctx = ffi::EVP_CIPHER_CTX_new();
        let cipher = ffi::ENGINE_get_cipher(e, nid);
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, cipher, e, null, tweak.as_ptr()),
            OSSL_OK
        );
        assert_ne!(
            ffi::EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut n, msg.as_ptr(), len),
            OSSL_OK,
            "a data unit without a key"
        );
        ffi::ERR_clear_error();
        ffi::EVP_CIPHER_CTX_free(ctx);

        // In place, both directions.
        let mut buf = msg.clone();
        for (encrypt, expected) in [(true, &ct), (false, &msg)] {
            let ctx = capi_xts_ctx(e, &blob, encrypt).unwrap();
            assert_eq!(
                ffi::EVP_CipherInit_ex(ctx, no_cipher, no_engine, null, tweak.as_ptr(), keep),
                OSSL_OK
            );
            let data = buf.as_mut_ptr();
            assert_eq!(
                ffi::EVP_CipherUpdate(ctx, data, &mut n, data.cast_const(), len),
                OSSL_OK
            );
            assert_eq!(&buf, expected, "in place, encrypt {encrypt}");
            ffi::EVP_CIPHER_CTX_free(ctx);
        }

        // A copy carries the key and the tweak.
        let ctx = capi_xts_ctx(e, &blob, true).unwrap();
        assert_eq!(capi_xts_unit(ctx, &tweak, &msg).as_ref(), Some(&ct));
        let dup = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(ffi::EVP_CIPHER_CTX_copy(dup, ctx), OSSL_OK);
        assert_eq!(
            ffi::EVP_EncryptUpdate(dup, out.as_mut_ptr(), &mut n, msg.as_ptr(), len),
            OSSL_OK
        );
        assert_eq!(out, ct, "the copy's data unit");

        // Another attach clears the tweak, on its own context only.
        assert_eq!(
            ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl_set_key_uri(), 0, uri.as_ptr().cast_mut().cast()),
            OSSL_OK
        );
        assert_ne!(
            ffi::EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut n, msg.as_ptr(), len),
            OSSL_OK,
            "a data unit before the tweak is set again"
        );
        ffi::ERR_clear_error();
        assert_eq!(capi_xts_unit(ctx, &tweak, &msg).as_ref(), Some(&ct));
        ffi::EVP_CIPHER_CTX_free(ctx);
        out.fill(0);
        assert_eq!(
            ffi::EVP_EncryptUpdate(dup, out.as_mut_ptr(), &mut n, msg.as_ptr(), len),
            OSSL_OK
        );
        assert_eq!(out, ct, "the copy outlives its source");

        // A raw key replaces the HSM key.
        let (raw_key, raw_tweak, raw_pt, raw_ct) = xts_vector_10();
        assert_eq!(
            ffi::EVP_CipherInit_ex(
                dup,
                no_cipher,
                no_engine,
                raw_key.as_ptr(),
                raw_tweak.as_ptr(),
                keep
            ),
            OSSL_OK
        );
        assert_eq!(
            capi_cipher_run(dup, &raw_pt, raw_pt.len()),
            Some(raw_ct),
            "IEEE 1619 vector 10 after an HSM key"
        );
        ffi::EVP_CIPHER_CTX_free(dup);

        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The engine as the default AES-256-XTS: raw keys still match IEEE Std 1619
/// XTS-AES-256 vector 10, and an HSM key attaches to such a context as well.
/// Unregistering restores the built-in.
#[test]
#[serial]
#[allow(unsafe_code)]
fn aes_xts_engine_as_default_capi() {
    let engine_so = std::env::var("ENGINE_SO").expect("ENGINE_SO must point to the engine .so");
    let dir = setup_keymat();
    let e = open_dynamic_engine(&engine_so);
    let blob = dir.join("aes_xts.bin");
    assert!(capi_generate_key(
        e,
        &format!("tsra://{};type=aes-xts", blob.display())
    ));
    let (key, iv, pt, ct) = xts_vector_10();
    let nid = std::ffi::c_int::try_from(ffi::NID_aes_256_xts).unwrap();
    let (null, no_engine) = (std::ptr::null(), std::ptr::null_mut());
    // SAFETY: standard ENGINE/EVP calls; every context is freed and the
    // default registration is undone before the engine is released.
    unsafe {
        assert_eq!(ffi::ENGINE_set_default_ciphers(e), OSSL_OK);
        let ours = ffi::ENGINE_get_cipher(e, nid);

        let builtin = ffi::EVP_aes_256_xts();
        for (encrypt, input, expected) in [(true, &pt, &ct), (false, &ct, &pt)] {
            let ctx = ffi::EVP_CIPHER_CTX_new();
            let enc = std::ffi::c_int::from(encrypt);
            assert_eq!(
                ffi::EVP_CipherInit_ex(ctx, builtin, no_engine, key.as_ptr(), iv.as_ptr(), enc),
                OSSL_OK
            );
            assert_eq!(
                ffi::EVP_CIPHER_CTX_cipher(ctx),
                ours,
                "the default engine must serve AES-256-XTS"
            );
            assert_eq!(
                capi_cipher_run(ctx, input, input.len()).as_ref(),
                Some(expected),
                "IEEE 1619 vector 10, encrypt {encrypt}"
            );
            ffi::EVP_CIPHER_CTX_free(ctx);
        }

        let uri = CString::new(format!("tsra://{};type=aes-xts", blob.display())).unwrap();
        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, builtin, no_engine, null, null),
            OSSL_OK
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_ctrl(ctx, ctrl_set_key_uri(), 0, uri.as_ptr().cast_mut().cast()),
            OSSL_OK,
            "an HSM key must attach to a default-engine context"
        );
        let hsm_ct = capi_xts_unit(ctx, &iv, &pt).expect("HSM AES-XTS encrypt");
        ffi::EVP_CIPHER_CTX_free(ctx);
        assert_ne!(hsm_ct, ct, "the HSM key is not the raw key");
        assert_eq!(
            capi_aes_xts(e, &blob, false, &iv, &hsm_ct),
            Some(pt),
            "HSM AES-XTS decrypt"
        );

        ffi::ENGINE_unregister_ciphers(e);
        let ctx = ffi::EVP_CIPHER_CTX_new();
        assert_eq!(
            ffi::EVP_EncryptInit_ex(ctx, builtin, no_engine, key.as_ptr(), iv.as_ptr()),
            OSSL_OK
        );
        assert_eq!(
            ffi::EVP_CIPHER_CTX_cipher(ctx),
            builtin,
            "unregistering must restore the built-in"
        );
        ffi::EVP_CIPHER_CTX_free(ctx);

        ffi::ENGINE_finish(e);
        ffi::ENGINE_free(e);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
