// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Shared types and helpers for TBOR fuzz targets.

#![allow(dead_code)]

// Starts a private in-process DDI sock server before the fuzzer's `main`;
// libFuzzer `-jobs`/`-fork` workers each get their own.
use std::env;
use std::fmt::Debug;
use std::fs::OpenOptions;
use std::fs::create_dir_all;
use std::io::Write;
use std::path::PathBuf;

use ddi_sock_server as _;
use libfuzzer_sys::arbitrary;
use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::arbitrary::Unstructured;
use rand::Rng;
use rand::RngExt;
use rand::SeedableRng;
use tsra_cred_encrypt::DeviceCredKey;
use tsra_crypto::AesKey;
use tsra_crypto::EcdsaAlgo;
use tsra_crypto::EncryptOp;
use tsra_crypto::ExportableKey;
use tsra_crypto::HashAlgo;
use tsra_crypto::ImportableKey;
use tsra_crypto::KeyGenerationOp;
use tsra_crypto::RsaAesKeyWrap;
use tsra_crypto::RsaPrivateKey;
use tsra_crypto::RsaPublicKey;
use tsra_crypto::Signer;
use tsra_crypto::aead_envelope::AeadAlg;
use tsra_crypto::aead_envelope::{self};
use tsra_crypto::*;
use tsra_ddi::TsraDdi;
use tsra_ddi::*;
use tsra_ddi_interface::Ddi;
use tsra_ddi_interface::DdiError;
use tsra_ddi_mbor_codec::MborByteArray;
use tsra_ddi_mbor_test_helpers::*;
use tsra_ddi_mbor_test_hooks::*;
use tsra_ddi_mbor_types::*;
use tsra_ddi_tbor_codec::Encoder;
use tsra_ddi_tbor_codec::Header;
use tsra_ddi_tbor_codec::MAX_DATA_SIZE;
use tsra_ddi_tbor_codec::MAX_TOC_ENTRIES;
use tsra_ddi_tbor_codec::REQ_HEADER_LEN;
use tsra_ddi_tbor_codec::RESP_HEADER_LEN;
use tsra_ddi_tbor_codec::TOC_ENTRY_LEN;
use tsra_ddi_tbor_codec::TocEntry;
use tsra_ddi_tbor_test_harness::CO_PSK_ID as CO;
use tsra_ddi_tbor_test_harness::CU_PSK_ID as CU;
use tsra_ddi_tbor_test_harness::SessionHandshake;
use tsra_ddi_tbor_test_harness::SessionSuite;
use tsra_ddi_tbor_test_harness::TestCtx;
use tsra_ddi_tbor_test_harness::TestPolicy;
use tsra_ddi_tbor_test_harness::dev_rev;
use tsra_ddi_tbor_test_harness::dev_rev_in_place;
use tsra_ddi_tbor_test_harness::policy::TestBackupPart;
use tsra_ddi_tbor_test_harness::wire_coord_len;
use tsra_ddi_tbor_test_harness::x509_fixture::CaKey;
use tsra_ddi_tbor_test_harness::x509_fixture::RAW_PUB_LEN;
use tsra_ddi_tbor_test_harness::x509_fixture::make_chain;
use tsra_ddi_tbor_test_harness::x509_fixture::make_pta_chain;
use tsra_ddi_tbor_test_harness::x509_fixture::pta_pub_from_csr;
use tsra_ddi_tbor_test_harness::x509_fixture::spki_thumbprint;
use tsra_ddi_tbor_types::AES_KEY_SIZE_128;
use tsra_ddi_tbor_types::AES_KEY_SIZE_192;
use tsra_ddi_tbor_types::AES_KEY_SIZE_256;
use tsra_ddi_tbor_types::CertDescriptor;
use tsra_ddi_tbor_types::ECC_CURVE_P256;
use tsra_ddi_tbor_types::ECC_CURVE_P384;
use tsra_ddi_tbor_types::ECC_CURVE_P521;
use tsra_ddi_tbor_types::KEY_REPORT_DATA_LEN;
use tsra_ddi_tbor_types::MACH_SEED_ENVELOPE_MAX_LEN;
use tsra_ddi_tbor_types::MACH_SEED_LEN;
use tsra_ddi_tbor_types::PART_POLICY_MAX_LEN;
use tsra_ddi_tbor_types::POLICY_BACKUP_PART_ID_LEN;
use tsra_ddi_tbor_types::POLICY_INFO_MAX_LEN;
use tsra_ddi_tbor_types::POLICY_THUMBPRINT_LEN;
use tsra_ddi_tbor_types::POLICY_VERSION;
use tsra_ddi_tbor_types::PolicyFlags;
use tsra_ddi_tbor_types::PolicyKey;
use tsra_ddi_tbor_types::ReportDescriptor;
use tsra_ddi_tbor_types::TborKeyReportReq;
use tsra_ddi_tbor_types::TborPartInfoReq;
use tsra_ddi_tbor_types::TborSdCreateRemoteBackupReq;
use tsra_ddi_tbor_types::TborSdSealingKeyGenReq;
use tsra_ddi_tbor_types::TborStatus;
use tsra_ddi_tbor_types::*;
use x509::X509Certificate;
use x509::X509CertificateOp;

pub type DdiTest = TsraDdi;

pub const COORD_LEN: usize = RAW_PUB_LEN / 2;

/// Generate and import a host RSA private key as a caller-held masked key.
pub fn import_rsa_private_key(
    ctx: &TestCtx,
    session_id: u16,
    modulus_bytes: usize,
    crt: bool,
    scope: u8,
    key_usage: u64,
    key_label: &[u8],
) -> Result<(Vec<u8>, RsaPrivateKey), DdiError> {
    let key = RsaPrivateKey::generate(modulus_bytes).expect("generate host RSA key");
    let private_der = key.to_vec().expect("export host RSA private key");
    let unwrapping_key = ctx
        .tbor(&TborGetUnwrappingKeyReq { session_id })
        .expect("get built-in unwrapping public key")
        .pub_key;
    assert_eq!(unwrapping_key.len(), 260);
    let mut public_key_be = Vec::with_capacity(unwrapping_key.len());
    public_key_be.extend(unwrapping_key[..256].iter().rev());
    public_key_be.extend(unwrapping_key[256..].iter().rev());
    let public_key =
        RsaPublicKey::from_hsm_bytes(&public_key_be).expect("parse unwrapping public key");

    let kek = [0xA7u8; 32];
    let mut encrypted_kek = Encrypter::encrypt_vec(
        &mut RsaEncryptAlgo::with_oaep_padding(HashAlgo::sha256(), None),
        &public_key,
        &kek,
    )
    .expect("RSA-OAEP wrap AES key");
    encrypted_kek.reverse();
    let kek = AesKey::from_bytes(&kek).expect("construct AES key-encryption key");
    let encrypted_private_key =
        Encrypter::encrypt_vec(&mut AesKeyWrapPadAlgo::default(), &kek, &private_der)
            .expect("AES-KWP wrap RSA private key");
    let mut wrapped_blob = encrypted_kek;
    wrapped_blob.extend(encrypted_private_key);
    let key_class = if crt {
        KEY_CLASS_RSA_CRT
    } else {
        KEY_CLASS_RSA
    };

    ctx.tbor(&TborUnwrapKeyReq {
        session_id,
        scope,
        key_class,
        key_usage,
        oaep_hash_algo: 1,
        wrapped_blob,
        key_label: key_label.to_vec(),
    })
    .map(|resp| (resp.masked_key, key))
}

const MACH_SEED_PATTERN_BASE: u8 = 0x40;
const SATA_THUMBPRINT_PATTERN_BASE: u8 = 0x20;
const POLICY_INFO_FILL: u8 = 0xAB;

/// Wire discriminants for the TBOR `KeyScope` enum.
pub const KEY_SCOPE_UNSPECIFIED: u8 = 0b000;
pub const KEY_SCOPE_SESSION: u8 = 0b001;
pub const KEY_SCOPE_EPHEMERAL: u8 = 0b010;
pub const KEY_SCOPE_LOCAL: u8 = 0b011;
pub const KEY_SCOPE_SECURITY_DOMAIN: u8 = 0b100;
pub const KEY_SCOPE_INTERNAL: u8 = 0b101;

/// Map an arbitrary byte to a known TBOR `KeyScope` wire discriminant.
pub fn derive_valid_key_scope(key_scope: u8) -> u8 {
    key_scope % (KEY_SCOPE_INTERNAL + 1)
}

/// TBOR key scopes (wire `KeyScope` discriminants) used by fuzz targets.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyScope {
    Unspecified,
    Session,
    Ephemeral,
    Local,
    SecurityDomain,
    Internal,
}

impl KeyScope {
    pub fn to_tbor(self) -> u8 {
        match self {
            Self::Unspecified => KEY_SCOPE_UNSPECIFIED,
            Self::Session => KEY_SCOPE_SESSION,
            Self::Ephemeral => KEY_SCOPE_EPHEMERAL,
            Self::Local => KEY_SCOPE_LOCAL,
            Self::SecurityDomain => KEY_SCOPE_SECURITY_DOMAIN,
            Self::Internal => KEY_SCOPE_INTERNAL,
        }
    }
}

/// Fuzz operations corresponding to the TOC builder methods on
/// [`Encoder`].
#[derive(Arbitrary, Debug)]
pub enum EncoderTOCBuilders {
    SessionId(u16),
    KeyId(u16),
    Uint8(u8),
    Uint16(u16),
    Uint32(u32),
    Uint64(u64),
    Buffer(Vec<u8>),
    BufferReserve(u16),
    SealedKey(Vec<u8>),
    None,
    Padding(u16),
}

/// Which role's session to open for this iteration.
#[derive(Arbitrary, Debug)]
pub enum FuzzRole {
    /// `psk_id = 0`, ECDH-P384 suite
    Co,
    /// `psk_id = 1`, ECDH-P384 suite
    Cu,
}

impl FuzzRole {
    pub fn psk_id(&self) -> u8 {
        match self {
            FuzzRole::Co => CO,
            FuzzRole::Cu => CU,
        }
    }

    pub fn suite(&self) -> SessionSuite {
        match self {
            FuzzRole::Co => SessionSuite::EcdhP384,
            FuzzRole::Cu => SessionSuite::EcdhP384,
        }
    }
}

/// TBOR ECC curves (wire `EccCurve` discriminants) for generated keys.
///
/// Shadows the `tsra_crypto::EccCurve` glob import within this module.
#[derive(Arbitrary, Debug, Clone, Copy)]
pub enum EccCurve {
    P256,
    P384,
    P521,
}

impl EccCurve {
    pub fn to_tbor(self) -> u8 {
        match self {
            Self::P256 => ECC_CURVE_P256,
            Self::P384 => ECC_CURVE_P384,
            Self::P521 => ECC_CURVE_P521,
        }
    }

    /// Raw (unpadded) coordinate length in bytes; also the length of an
    /// ECDH shared secret (the X coordinate).
    pub fn coord_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// Device coordinate width, including lane padding (P-521: 66 -> 68 or 72 bytes).
    pub fn wire_coord_len(self) -> usize {
        wire_coord_len(self.coord_len())
    }

    /// Largest digest the firmware zero-extends into the ECDSA field.
    pub fn max_digest_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 64,
        }
    }

    /// Wire `r ‖ s` length, each component padded to the coordinate width.
    pub fn wire_sig_len(self) -> usize {
        self.wire_coord_len() * 2
    }

    /// Wire `x ‖ y` public-key length, each coordinate padded to the wire
    /// coordinate width (P-521: 68 or 72 bytes).
    pub fn wire_pub_key_len(self) -> usize {
        self.wire_coord_len() * 2
    }

    /// Convert a wire `x || y` or `r || s` pair to unpadded big-endian bytes.
    pub fn wire_pair_to_be(self, wire: &[u8]) -> Vec<u8> {
        assert_eq!(wire.len(), self.wire_coord_len() * 2, "wire pair length");
        let mut result = Vec::with_capacity(self.coord_len() * 2);
        for component in wire.chunks_exact(self.wire_coord_len()) {
            assert!(
                component[self.coord_len()..].iter().all(|&b| b == 0),
                "wire component padding"
            );
            result.extend(dev_rev(&component[..self.coord_len()]));
        }
        result
    }
}

/// TBOR AES key sizes supported by `AesGenerateKey`.
#[derive(Arbitrary, Debug)]
pub enum AesKeySize {
    Aes128,
    Aes192,
    Aes256,
}

impl AesKeySize {
    pub fn to_tbor(&self) -> u8 {
        match self {
            Self::Aes128 => AES_KEY_SIZE_128,
            Self::Aes192 => AES_KEY_SIZE_192,
            Self::Aes256 => AES_KEY_SIZE_256,
        }
    }
}

fn bounded_appended_bytes(u: &mut arbitrary::Unstructured<'_>) -> arbitrary::Result<Vec<u8>> {
    let len = usize::arbitrary(u)? % (MACH_SEED_ENVELOPE_MAX_LEN + 1);
    Ok(u.bytes(len)?.to_vec())
}

/// Post-seal mutation applied to a wire-valid `PartInit`
/// `mach_seed_envelope`.
///
/// `None` ships the sealed envelope untouched so the handler advances
/// past AEAD authentication into the policy / thumbprint / seed
/// pipeline. The other variants exercise the envelope parser's header,
/// AAD, ciphertext, tag, and length-reject paths without leaving them
/// buried under negligible-probability arbitrary-byte inputs.
#[derive(Arbitrary, Debug)]
pub enum EnvelopeMutation {
    /// Ship the sealed envelope unchanged.
    None,
    /// XOR a fuzzed mask into a fuzzed offset (offset wrapped modulo
    /// envelope length). Exercises AEAD tag / ciphertext tampering.
    FlipByte { offset: u16, mask: u8 },
    /// Truncate to `len % (envelope.len() + 1)` bytes. Exercises
    /// short-envelope rejects and post-decrypt length checks.
    Truncate { len: u16 },
    /// Append fuzzed trailing bytes (bounded) to exercise over-length
    /// rejects.
    Append(#[arbitrary(with = bounded_appended_bytes)] Vec<u8>),
}

impl EnvelopeMutation {
    pub fn apply(&self, envelope: &mut Vec<u8>) {
        match self {
            EnvelopeMutation::None => {}
            EnvelopeMutation::FlipByte { offset, mask } => {
                if !envelope.is_empty() && *mask != 0 {
                    let idx = (*offset as usize) % envelope.len();
                    envelope[idx] ^= *mask;
                }
            }
            EnvelopeMutation::Truncate { len } => {
                let cap = envelope.len() + 1;
                envelope.truncate((*len as usize) % cap);
            }
            EnvelopeMutation::Append(extra) => {
                envelope.extend_from_slice(extra);
            }
        }
    }

    /// `true` iff this mutation would leave the sealed envelope byte-
    /// identical (matches the `None` variant or a no-op offset/mask/len/
    /// extra choice inside a mutation variant). Drives the "expect
    /// success" classification for the result assertion.
    pub fn is_noop(&self, envelope: &[u8]) -> bool {
        match self {
            EnvelopeMutation::None => true,
            EnvelopeMutation::FlipByte { mask, .. } => *mask == 0 || envelope.is_empty(),
            EnvelopeMutation::Truncate { len } => {
                // `Vec::truncate(new_len)` only shrinks when `new_len <
                // envelope.len()`; `apply` computes
                // `len % (envelope.len() + 1)` so a no-op requires the
                // modulo to land on `envelope.len()`.
                (*len as usize) % (envelope.len() + 1) == envelope.len()
            }
            EnvelopeMutation::Append(extra) => extra.is_empty(),
        }
    }
}

/// Buffer size used by request encoder fuzz targets.
///
/// Sized to hold the worst-case request: a full header, the maximum number
/// of TOC entries (each a 4-byte / `u32` wire word), and the maximum data
/// section.
pub const FUZZ_REQ_BUF_SIZE: usize =
    REQ_HEADER_LEN + MAX_TOC_ENTRIES * TOC_ENTRY_LEN + MAX_DATA_SIZE;

/// Buffer size used by response encoder fuzz targets.
pub const FUZZ_RESP_BUF_SIZE: usize =
    RESP_HEADER_LEN + MAX_TOC_ENTRIES * TOC_ENTRY_LEN + MAX_DATA_SIZE;

static mut DEVICE_DISPLAY: bool = false;

pub fn common_fuzz_test(test: &dyn Fn(&TestCtx, &str)) {
    let ddi = DdiTest::default();
    let dev_infos = ddi.dev_info_list();
    if dev_infos.is_empty() {
        panic!("No devices found");
    }

    let path = match std::env::var("FUZZ_DEVICE") {
        Ok(path) => path,
        Err(_) => dev_infos.first().unwrap().path.clone(),
    };

    // Display all device paths and the selected device path if it hasn't been
    // displayed yet.
    unsafe {
        if !DEVICE_DISPLAY {
            for dev_info in &dev_infos {
                println!("Found device: {}", dev_info.path);
            }
            println!("Selected device: {}", path);
            DEVICE_DISPLAY = true;
        }
    }

    let ctx = TestCtx::new_primary_with_path(&path);

    test(&ctx, &path);
}

/// Two-phase AES-GCM-256 AEAD seal: size-query, allocate, then fill
pub fn seal_aead_envelope(key: &AesKey, iv: &[u8], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let total = aead_envelope::seal(AeadAlg::AesGcm256, key, iv, aad, pt, None)
        .expect("aead seal size query should succeed");
    let mut buf = vec![0u8; total];
    let written = aead_envelope::seal(AeadAlg::AesGcm256, key, iv, aad, pt, Some(&mut buf))
        .expect("aead seal should succeed");
    buf.truncate(written);
    buf
}

/// Apply a sequence of TOC builder operations to an encoder, returning
/// the encoded bytes on success or `None` if any step (including
/// [`Encoder::finish`]) fails.
pub fn run_encoder<'a, H: Header>(
    mut encoder: Encoder<'a, H>,
    ops: &[EncoderTOCBuilders],
) -> Option<&'a [u8]> {
    for op in ops {
        let result = match op {
            EncoderTOCBuilders::SessionId(id) => encoder.session_id(*id),
            EncoderTOCBuilders::KeyId(id) => encoder.key_id(*id),
            EncoderTOCBuilders::Uint8(v) => encoder.uint8(*v),
            EncoderTOCBuilders::Uint16(v) => encoder.uint16(*v),
            EncoderTOCBuilders::Uint32(v) => encoder.uint32(*v),
            EncoderTOCBuilders::Uint64(v) => encoder.uint64(*v),
            EncoderTOCBuilders::Buffer(data) => encoder.buffer(data),
            EncoderTOCBuilders::BufferReserve(len) => encoder.buffer_reserve(*len as usize),
            EncoderTOCBuilders::SealedKey(data) => encoder.sealed_key(data),
            EncoderTOCBuilders::None => encoder.none(),
            EncoderTOCBuilders::Padding(len) => encoder.padding(*len as usize),
        };
        match result {
            Ok(enc) => encoder = enc,
            Err(_) => return None,
        }
    }

    encoder.finish().ok()
}

pub fn validate_toc_entry(op: &EncoderTOCBuilders, entry: TocEntry<'_>) {
    match (op, entry) {
        (EncoderTOCBuilders::SessionId(expected), TocEntry::SessionId(actual)) => {
            assert_eq!(*expected, actual);
        }
        (EncoderTOCBuilders::KeyId(expected), TocEntry::KeyId(actual)) => {
            assert_eq!(*expected, actual);
        }
        (EncoderTOCBuilders::Uint8(expected), TocEntry::Uint8(actual)) => {
            assert_eq!(*expected, actual);
        }
        (EncoderTOCBuilders::Uint16(expected), TocEntry::Uint16(actual)) => {
            assert_eq!(*expected, actual);
        }
        (EncoderTOCBuilders::Uint32(expected), TocEntry::Uint32(actual)) => {
            assert_eq!(*expected, actual);
        }
        (EncoderTOCBuilders::Uint64(expected), TocEntry::Uint64(actual)) => {
            assert_eq!(*expected, actual);
        }
        (EncoderTOCBuilders::Buffer(expected), TocEntry::Buffer(actual)) => {
            assert_eq!(expected, actual);
        }
        (EncoderTOCBuilders::BufferReserve(expected), TocEntry::Buffer(actual)) => {
            assert_eq!(usize::from(*expected), actual.len());
        }
        (EncoderTOCBuilders::SealedKey(expected), TocEntry::SealedKey(actual)) => {
            assert_eq!(expected, actual);
        }
        (EncoderTOCBuilders::None, TocEntry::None) => {}
        (EncoderTOCBuilders::Padding(expected), TocEntry::Padding(actual)) => {
            assert_eq!(usize::from(*expected), actual.len());
            assert!(actual.iter().all(|byte| *byte == 0));
        }
        (expected, actual) => panic!("operation {expected:?} decoded as {actual:?}"),
    }
}

/// Fixed `PartInit` machine seed (`0x40 + i`), mirroring the canonical
/// fixture used by the `PartInit` integration suite.
pub fn mach_seed() -> [u8; MACH_SEED_LEN] {
    core::array::from_fn(|i| MACH_SEED_PATTERN_BASE + i as u8)
}

/// Deterministic synthetic thumbprint `fill + i`, for policy slots whose
/// chain the fuzz target never walks.
pub fn pattern_thumbprint(fill: u8) -> [u8; POLICY_THUMBPRINT_LEN] {
    core::array::from_fn(|i| fill.wrapping_add(i as u8))
}

/// Known-good partition policy: version 1, the given POTA thumbprint, a
/// synthetic SATA thumbprint and a full-length `info` field. SAPOTA, backup
/// partition and DATA are absent.
///
/// `PartFinal` fuzz targets pass the real CA's thumbprint (via
/// `CaKey::spki_thumbprint`) so the cert-chain walk anchors against it;
/// `PartInit`-only fuzz targets may pass [`pattern_thumbprint`].
pub fn known_good_test_policy(pota_spki_thumbprint: [u8; POLICY_THUMBPRINT_LEN]) -> TestPolicy {
    TestPolicy::new(
        pota_spki_thumbprint,
        pattern_thumbprint(SATA_THUMBPRINT_PATTERN_BASE),
    )
    .with_info(&[POLICY_INFO_FILL; POLICY_INFO_MAX_LEN])
}

/// Deterministic CBOR encoding of [`known_good_test_policy`].
pub fn known_good_part_policy(pota_spki_thumbprint: [u8; POLICY_THUMBPRINT_LEN]) -> Vec<u8> {
    known_good_test_policy(pota_spki_thumbprint).encode()
}

/// [`known_good_test_policy`] anchored to `pota` and `sata` and naming the
/// partition (`pid`, raw big-endian `pid_pub`) as its backing partition.
pub fn backup_test_policy(
    pota: &CaKey,
    sata: &CaKey,
    pid: &[u8],
    pid_pub: &[u8; RAW_PUB_LEN],
) -> TestPolicy {
    let pid: [u8; POLICY_BACKUP_PART_ID_LEN] = pid
        .try_into()
        .expect("PartInfo PID should have the policy length");
    let mut policy = known_good_test_policy(pota.spki_thumbprint())
        .with_backup_part(pid, spki_thumbprint(pid_pub));
    policy.sata_spki_thumbprint = sata.spki_thumbprint();
    policy
}

/// Fuzzed field values for [`FuzzPolicy::Structured`]; out-of-range `flags`
/// or `info` lengths yield a schema-invalid document.
#[derive(Arbitrary, Debug)]
pub struct StructuredPolicy {
    pub pota: [u8; POLICY_THUMBPRINT_LEN],
    pub sata: [u8; POLICY_THUMBPRINT_LEN],
    pub sapota: Option<[u8; POLICY_THUMBPRINT_LEN]>,
    pub backup_part: Option<([u8; POLICY_BACKUP_PART_ID_LEN], [u8; POLICY_THUMBPRINT_LEN])>,
    pub flags: u8,
    pub info: Option<Vec<u8>>,
    pub data: Option<[u8; POLICY_THUMBPRINT_LEN]>,
}

/// Fuzzed partition policy document for `PartInit`-style requests.
#[derive(Arbitrary, Debug)]
pub enum FuzzPolicy {
    /// [`known_good_part_policy`] with a synthetic POTA thumbprint.
    KnownGood,
    /// Canonically encoded policy built from fuzzed field values.
    Structured(Box<StructuredPolicy>),
    /// Arbitrary bytes, exercising the firmware CBOR decoder directly.
    Raw(Vec<u8>),
}

impl FuzzPolicy {
    /// Wire bytes of the fuzzed policy document.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::KnownGood => known_good_part_policy(pattern_thumbprint(0x10)),
            Self::Structured(p) => TestPolicy {
                flags: u64::from(p.flags),
                sapota_spki_thumbprint: p.sapota,
                backup_part: p.backup_part.map(|(id, spki_thumbprint)| TestBackupPart {
                    id,
                    spki_thumbprint,
                }),
                info: p.info.clone(),
                data_spki_thumbprint: p.data,
                ..TestPolicy::new(p.pota, p.sata)
            }
            .encode(),
            Self::Raw(bytes) => bytes.clone(),
        }
    }
}

/// XOR `mask` into the final byte of an encoded policy. The last field of
/// every fixture policy is a byte string, so the document stays canonical
/// and schema-valid while its hash no longer matches the bound policy.
pub fn mutate_policy_tail(policy: &mut [u8], mask: u8) {
    *policy.last_mut().expect("encoded policy must be non-empty") ^= mask;
}

/// Host-side mirror of the firmware policy decoder: `bytes` is accepted iff
/// it decodes to a schema-valid policy whose deterministic re-encoding is
/// byte-identical (which rejects non-canonical heads, unordered, duplicate
/// or unknown keys, indefinite lengths and trailing bytes).
pub fn is_valid_part_policy(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= PART_POLICY_MAX_LEN
        && decode_test_policy(bytes).is_some_and(|policy| policy.encode() == bytes)
}

fn decode_test_policy(bytes: &[u8]) -> Option<TestPolicy> {
    fn array<const N: usize>(d: &mut minicbor::Decoder<'_>) -> Option<[u8; N]> {
        d.bytes().ok()?.try_into().ok()
    }

    let mut d = minicbor::Decoder::new(bytes);
    let entries = d.map().ok()??;
    let mut version = None;
    let mut pota = None;
    let mut sata = None;
    let mut sapota = None;
    let mut backup_id = None;
    let mut backup_thumbprint = None;
    let mut flags = None;
    let mut info = None;
    let mut data = None;
    for _ in 0..entries {
        match d.u64().ok()? {
            k if k == PolicyKey::Version as u64 => version = Some(d.u64().ok()?),
            k if k == PolicyKey::PotaSpkiThumbprint as u64 => pota = Some(array(&mut d)?),
            k if k == PolicyKey::SataSpkiThumbprint as u64 => sata = Some(array(&mut d)?),
            k if k == PolicyKey::SapotaSpkiThumbprint as u64 => sapota = Some(array(&mut d)?),
            k if k == PolicyKey::BackupPartId as u64 => backup_id = Some(array(&mut d)?),
            k if k == PolicyKey::BackupPartSpkiThumbprint as u64 => {
                backup_thumbprint = Some(array(&mut d)?)
            }
            k if k == PolicyKey::Flags as u64 => flags = Some(d.u64().ok()?),
            k if k == PolicyKey::Info as u64 => info = Some(d.bytes().ok()?.to_vec()),
            k if k == PolicyKey::DataSpkiThumbprint as u64 => data = Some(array(&mut d)?),
            _ => return None,
        }
    }

    let version = version.filter(|v| *v == u64::from(POLICY_VERSION))?;
    let flags = flags.filter(|f| *f <= u64::from(PolicyFlags::KNOWN_MASK))?;
    if info
        .as_ref()
        .is_some_and(|i| i.is_empty() || i.len() > POLICY_INFO_MAX_LEN)
    {
        return None;
    }
    let backup_part = match (backup_id, backup_thumbprint) {
        (Some(id), Some(spki_thumbprint)) => Some(TestBackupPart {
            id,
            spki_thumbprint,
        }),
        (None, None) => None,
        _ => return None,
    };
    Some(TestPolicy {
        version,
        pota_spki_thumbprint: pota?,
        sata_spki_thumbprint: sata?,
        sapota_spki_thumbprint: sapota,
        backup_part,
        flags,
        info,
        data_spki_thumbprint: data,
    })
}

/// Drive `PartInit` → `PartFinal` so partition-local masking keys are available.
pub fn finalize_partition(ctx: &TestCtx, session: &SessionHandshake) {
    let pota = CaKey::generate();
    let policy = known_good_part_policy(pota.spki_thumbprint());
    let init = ctx
        .part_init(session, &mach_seed(), &policy)
        .expect("PartInit should succeed");
    let chain = make_pta_chain(&pota, &pta_pub_from_csr(&init.pta_csr));
    ctx.part_final(session, &policy, &[], &chain.der_items())
        .expect("PartFinal should succeed");
}

pub fn add_evidence_item(oob_items: &mut Vec<Vec<u8>>, der: &[u8]) -> CertDescriptor {
    let index = u8::try_from(oob_items.len()).expect("evidence count fits descriptor index");
    let length = u16::try_from(der.len()).expect("evidence item length fits descriptor");
    oob_items.push(der.to_vec());
    CertDescriptor {
        index,
        length: length.into(),
    }
}

/// Initialize a partition and security domain so security-domain masking is available.
pub fn create_test_security_domain(ctx: &TestCtx, session: &SessionHandshake) {
    let _ = create_test_security_domain_with_policy(ctx, session);
}

/// Retained trust anchor and policy for commands that authenticate DARC imports.
pub struct SecurityDomainFixture {
    pub pota: CaKey,
    pub policy: Vec<u8>,
}

pub fn sha384(bytes: &[u8]) -> [u8; 48] {
    let mut digest = [0; 48];
    HashAlgo::sha384()
        .hash(bytes, Some(&mut digest))
        .expect("SHA384");
    digest
}

pub fn darc_key_id(key: &impl EccKeyOp) -> [u8; 48] {
    let (x, y) = key.coord_vec().expect("public coordinates");
    let public =
        EccPublicKey::from_coordinates(tsra_crypto::EccCurve::P384, &x, &y).expect("public key");
    sha384(&tsra_crypto::ExportableKey::to_vec(&public).expect("canonical DER SPKI"))
}

/// Independently seal a TMK and directly sign the complete DARC envelope.
pub fn seal_darc_transfer(
    recipient: &EccPublicKey,
    sender: &EccPrivateKey,
    tmk: &[u8; TMK_LEN],
) -> [u8; SEALED_TMK_LEN] {
    let source = darc_key_id(sender);
    let destination = darc_key_id(recipient);
    let header = [
        b"TSRA-XFER\x01\x01\x00\x11\x00\x02\x00\x02".as_slice(),
        &source,
        &destination,
    ]
    .concat();
    let sealed = seal_vec(
        &HpkeSealConfig::base(HpkeSuite::DHKemP384Sha384AesGcm256, recipient, &header, &[]),
        tmk,
    )
    .expect("seal TMK");
    let (x, y) = sealed.enc.coord_vec().expect("encapsulated coordinates");
    let payload = [header, vec![4], x, y, sealed.ct].concat();
    let protected = b"\xa1\x01\x38\x22";
    let external_aad: &[u8; 32] = b"TSRA-Darc-v1\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
    let mut input = minicbor::Encoder::new(Vec::new());
    input
        .array(4)
        .expect("Sig_structure")
        .str("Signature1")
        .expect("context")
        .bytes(protected)
        .expect("protected")
        .bytes(external_aad)
        .expect("AAD")
        .bytes(&payload)
        .expect("payload");
    let mut signature = [0; RAW_PUB_LEN];
    EcdsaAlgo::new(HashAlgo::sha384())
        .sign(sender, &input.into_writer(), Some(&mut signature))
        .expect("sign DARC report");
    let mut report = minicbor::Encoder::new(vec![0xd2]);
    report
        .array(4)
        .expect("COSE")
        .bytes(protected)
        .expect("protected")
        .map(0)
        .expect("unprotected")
        .bytes(&payload)
        .expect("payload")
        .bytes(&signature)
        .expect("signature");
    report
        .into_writer()
        .try_into()
        .expect("signed DARC envelope length")
}

/// Import a host-known TMK through the POTA-authenticated DARC transfer flow.
///
/// The fixture must belong to this initialized security domain. Keeping the
/// plaintext TMK on the host enables independent KWP output checks.
pub fn import_darc_tmk(
    ctx: &TestCtx,
    session_id: u16,
    fixture: &SecurityDomainFixture,
    tmk: &[u8; tsra_ddi_tbor_types::TMK_LEN],
) -> [u8; tsra_ddi_tbor_types::MASKED_TMK_LEN] {
    let kex = ctx
        .tbor(&TborDarcKexKeyGenReq {
            session_id,
            scope: KEY_SCOPE_LOCAL,
        })
        .expect("DarcKexKeyGen");
    let mut recipient_be = kex.pub_key;
    dev_rev_in_place(&mut recipient_be[..COORD_LEN]);
    dev_rev_in_place(&mut recipient_be[COORD_LEN..]);
    let recipient = EccPublicKey::from_hsm_bytes(&recipient_be).expect("recipient public key");
    let sender = EccPrivateKey::from_curve(tsra_crypto::EccCurve::P384).expect("sender key");
    let (x, y) = sender.coord_vec().expect("sender public coordinates");
    let mut sender_pub = [0; RAW_PUB_LEN];
    sender_pub[..COORD_LEN].copy_from_slice(&x);
    sender_pub[COORD_LEN..].copy_from_slice(&y);
    let chain = make_chain(&fixture.pota, &sender_pub);
    let sealed_tmk = seal_darc_transfer(&recipient, &sender, tmk);
    let mut evidence = Vec::new();
    let remote_cert_chain = chain
        .der_items()
        .iter()
        .map(|der| add_evidence_item(&mut evidence, der))
        .collect();
    let oob = evidence.iter().map(Vec::as_slice).collect::<Vec<_>>();
    ctx.tbor_oob(
        &TborDarcTmkImportReq {
            session_id,
            masked_kex_key: kex.masked_key,
            policy: fixture.policy.clone(),
            sealed_tmk,
            remote_cert_chain,
        },
        &oob,
    )
    .expect("import known TMK")
    .masked_tmk
    .try_into()
    .expect("TMK envelope length")
}

/// Initialize the security domain and retain its exact policy and POTA signer.
pub fn create_test_security_domain_with_policy(
    ctx: &TestCtx,
    session: &SessionHandshake,
) -> SecurityDomainFixture {
    create_test_security_domain_with_custom_policy(ctx, session, |_| {})
}

/// Initialize the security domain with command-specific policy claims bound
/// before `PartInit`, retaining the exact policy and its POTA signer.
///
/// The callback must preserve the required POTA, SATA, and backup identity
/// claims. Existing callers retain the default policy through the wrapper.
pub fn create_test_security_domain_with_custom_policy(
    ctx: &TestCtx,
    session: &SessionHandshake,
    configure: impl FnOnce(&mut TestPolicy),
) -> SecurityDomainFixture {
    let info = ctx
        .tbor(&TborPartInfoReq::new())
        .expect("PartInfo should succeed");
    let pid_pub: [u8; RAW_PUB_LEN] = info
        .pid_pub_key
        .as_slice()
        .try_into()
        .expect("PartInfo PID public key should have the expected length");
    let pota = CaKey::generate();
    let sata = CaKey::generate();
    let mut policy = backup_test_policy(&pota, &sata, &info.pid, &pid_pub);
    configure(&mut policy);
    let policy = policy.encode();

    let init = ctx
        .part_init(session, &mach_seed(), &policy)
        .expect("PartInit should succeed");
    let pta_chain = make_pta_chain(&pota, &pta_pub_from_csr(&init.pta_csr));
    ctx.part_final(session, &policy, &[], &pta_chain.der_items())
        .expect("PartFinal should succeed");

    let sealing_key = ctx
        .tbor(&TborSdSealingKeyGenReq {
            session_id: session.session_id,
            scope: KEY_SCOPE_LOCAL,
        })
        .expect("local SD sealing-key generation should succeed");
    let report = ctx
        .tbor(&TborKeyReportReq {
            session_id: session.session_id,
            masked_key: sealing_key.masked_key.to_vec(),
            report_data: [0u8; KEY_REPORT_DATA_LEN],
            auth_envelope: Vec::new(),
        })
        .expect("sealing-key report generation should succeed");

    let mut receiver_pub = sealing_key.pub_key;
    dev_rev_in_place(&mut receiver_pub[..COORD_LEN]);
    dev_rev_in_place(&mut receiver_pub[COORD_LEN..]);
    let receiver = make_chain(&sata, &receiver_pub);
    let mfgr = make_chain(&CaKey::generate(), &pid_pub);
    let owner = make_chain(&CaKey::generate(), &pid_pub);
    let partition_owner = make_chain(&sata, &pid_pub);
    let mut oob_items = Vec::new();
    let receiver_chain = vec![
        add_evidence_item(&mut oob_items, &receiver.root_der),
        add_evidence_item(&mut oob_items, &receiver.leaf_der),
    ];
    let mfgr_chain = vec![
        add_evidence_item(&mut oob_items, &mfgr.root_der),
        add_evidence_item(&mut oob_items, &mfgr.leaf_der),
    ];
    let owner_chain = vec![
        add_evidence_item(&mut oob_items, &owner.root_der),
        add_evidence_item(&mut oob_items, &owner.leaf_der),
    ];
    let partition_owner_chain = vec![
        add_evidence_item(&mut oob_items, &partition_owner.root_der),
        add_evidence_item(&mut oob_items, &partition_owner.leaf_der),
    ];
    let report_descriptor = add_evidence_item(&mut oob_items, &report.report);
    let oob = oob_items.iter().map(Vec::as_slice).collect::<Vec<_>>();

    let req = TborSdCreateRemoteBackupReq {
        session_id: session.session_id,
        receiver_cert_chain: receiver_chain,
        receiver_mfgr_cert_chain: mfgr_chain,
        receiver_owner_cert_chain: owner_chain,
        receiver_part_owner_cert_chain: partition_owner_chain,
        receiver_report: ReportDescriptor {
            index: report_descriptor.index,
            length: report_descriptor.length,
        },
        policy: policy.clone(),
    };
    ctx.tbor_oob(&req, &oob)
        .expect("test security-domain creation should succeed");
    SecurityDomainFixture { pota, policy }
}

/// Exercise key scopes that cannot be used by the backup fixtures' custom partition.
pub fn exercise_non_partition_key_scope(
    ctx: &TestCtx,
    session: &SessionHandshake,
    scope: KeyScope,
) {
    let req = TborSdSealingKeyGenReq {
        session_id: session.session_id,
        scope: scope.to_tbor(),
    };
    match scope {
        KeyScope::SecurityDomain => {
            create_test_security_domain(ctx, session);
            ctx.tbor(&req)
                .expect("security-domain-scoped sealing-key generation should succeed");
        }
        KeyScope::Unspecified | KeyScope::Session | KeyScope::Internal => {
            finalize_partition(ctx, session);
            ctx.expect_fw_reject(&req, TborStatus::UnsupportedKeyScope);
        }
        KeyScope::Ephemeral | KeyScope::Local => {
            unreachable!("partition scopes are exercised by the backup fixture");
        }
    }
}

#[derive(Arbitrary, Debug)]
pub enum HmacKeyType {
    HmacSha256,
    HmacSha384,
    HmacSha512,
    VarHmac256(u8),
    VarHmac384(u8),
    VarHmac512(u8),
}

#[derive(Arbitrary, Debug)]
#[allow(dead_code)]
pub enum RsaKeySize {
    Rsa2k = 256,
    Rsa3k = 384,
    Rsa4k = 512,
}

#[allow(dead_code)]
// 70FCF730-B876-4238-B835-8010CE8A3F76
pub(crate) const TEST_CRED_ID: [u8; 16] = [
    0x70, 0xFC, 0xF7, 0x30, 0xB8, 0x76, 0x42, 0x38, 0xB8, 0x35, 0x80, 0x10, 0xCE, 0x8A, 0x3F, 0x76,
];

#[allow(dead_code)]
// DB3DC77F-C22E-4300-80D4-1B31B6F04800
pub(crate) const TEST_CRED_PIN: [u8; 16] = [
    0xDB, 0x3D, 0xC7, 0x7F, 0xC2, 0x2E, 0x43, 0x00, 0x80, 0xD4, 0x1B, 0x31, 0xB6, 0xF0, 0x48, 0x00,
];

#[allow(dead_code)]
pub(crate) const TEST_ECC_384_PRIVATE_KEY: [u8; 185] = [
    0x30, 0x81, 0xb6, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x81, 0x9e, 0x30, 0x81, 0x9b, 0x02, 0x01,
    0x01, 0x04, 0x30, 0xce, 0xbc, 0xbb, 0x90, 0x3d, 0x9a, 0x1d, 0x46, 0xd9, 0x59, 0x15, 0x16, 0xf9,
    0x7d, 0xbe, 0x6f, 0xf6, 0x44, 0xa3, 0x2d, 0xa4, 0x7b, 0x73, 0xfb, 0x6e, 0xad, 0xa5, 0x09, 0x9a,
    0x83, 0x2a, 0x67, 0x07, 0xd2, 0x25, 0xd3, 0x8e, 0x67, 0x52, 0xcd, 0x09, 0x90, 0xa8, 0x31, 0x06,
    0x66, 0xc0, 0xe4, 0xa1, 0x64, 0x03, 0x62, 0x00, 0x04, 0xe4, 0x20, 0x9a, 0xd7, 0x07, 0xa4, 0x88,
    0x1a, 0xff, 0xf0, 0x12, 0x61, 0x92, 0xc7, 0x9d, 0x83, 0x77, 0x49, 0x21, 0xcc, 0x5d, 0xf3, 0xb9,
    0x21, 0xc4, 0x3d, 0xae, 0xaa, 0x58, 0xb8, 0x34, 0x2b, 0x38, 0x3c, 0xda, 0xb2, 0x88, 0xf0, 0xe4,
    0xb9, 0x56, 0x14, 0x11, 0x15, 0x75, 0xba, 0xbb, 0x23, 0x7c, 0x67, 0xf7, 0xd1, 0x97, 0x63, 0xc7,
    0xb8, 0x56, 0xd3, 0x22, 0xb2, 0xba, 0xba, 0x1a, 0xc6, 0xb4, 0xea, 0x0d, 0xad, 0xa2, 0x56, 0x29,
    0xd5, 0xca, 0x0f, 0x4a, 0x4e, 0xee, 0x17, 0xb0, 0xb2, 0xf4, 0xb1, 0x58, 0xba, 0xae, 0xa1, 0x58,
    0x9c, 0x10, 0x07, 0xf7, 0x0e, 0xc7, 0x62, 0x42, 0xe0,
];

pub(crate) const TEST_POTA_ECC_PRIVATE_KEY: [u8; 185] = [
    0x30, 0x81, 0xb6, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x81, 0x9e, 0x30, 0x81, 0x9b, 0x02, 0x01,
    0x01, 0x04, 0x30, 0x17, 0xe9, 0x1c, 0xac, 0xf7, 0xb7, 0x21, 0xd7, 0x75, 0x20, 0x02, 0x07, 0xbc,
    0xaa, 0x94, 0x2c, 0xe3, 0xb5, 0x5b, 0x78, 0x13, 0xcc, 0x8b, 0xde, 0x87, 0x65, 0x6b, 0xe1, 0x7b,
    0xc2, 0xa8, 0xcc, 0x89, 0x33, 0x4e, 0xcd, 0xaa, 0x9d, 0x1d, 0x09, 0xf1, 0xc7, 0x01, 0x1b, 0x64,
    0xeb, 0x78, 0x5b, 0xa1, 0x64, 0x03, 0x62, 0x00, 0x04, 0x1f, 0x42, 0x0d, 0x73, 0xeb, 0xf0, 0x67,
    0xc2, 0xf9, 0x77, 0xbd, 0x51, 0xab, 0xfb, 0xe1, 0xf6, 0x53, 0x19, 0xb7, 0x57, 0xe0, 0xa9, 0x20,
    0xce, 0x4f, 0x21, 0xbb, 0xd4, 0xa7, 0x84, 0x1c, 0x93, 0x45, 0xf1, 0xea, 0xd9, 0x5f, 0xe5, 0x90,
    0xab, 0x57, 0xe1, 0xea, 0xfc, 0xd2, 0x06, 0xef, 0x21, 0xa2, 0xad, 0x10, 0xd3, 0x17, 0x6e, 0x99,
    0xc8, 0x22, 0x26, 0x23, 0x08, 0x57, 0xa7, 0x56, 0x08, 0x45, 0xe3, 0xda, 0x12, 0xc7, 0xdc, 0x3a,
    0xee, 0x01, 0xfc, 0x37, 0xab, 0x1c, 0x8d, 0xc6, 0xd0, 0x64, 0x7a, 0x7d, 0xc2, 0x67, 0xfc, 0x02,
    0x7d, 0x8d, 0xa3, 0xc8, 0x01, 0x4b, 0xa4, 0x0d, 0x98,
];

pub(crate) const TEST_POTA_ECC_PUB_KEY: [u8; 120] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00, 0x04, 0x1f, 0x42, 0x0d, 0x73, 0xeb, 0xf0, 0x67, 0xc2,
    0xf9, 0x77, 0xbd, 0x51, 0xab, 0xfb, 0xe1, 0xf6, 0x53, 0x19, 0xb7, 0x57, 0xe0, 0xa9, 0x20, 0xce,
    0x4f, 0x21, 0xbb, 0xd4, 0xa7, 0x84, 0x1c, 0x93, 0x45, 0xf1, 0xea, 0xd9, 0x5f, 0xe5, 0x90, 0xab,
    0x57, 0xe1, 0xea, 0xfc, 0xd2, 0x06, 0xef, 0x21, 0xa2, 0xad, 0x10, 0xd3, 0x17, 0x6e, 0x99, 0xc8,
    0x22, 0x26, 0x23, 0x08, 0x57, 0xa7, 0x56, 0x08, 0x45, 0xe3, 0xda, 0x12, 0xc7, 0xdc, 0x3a, 0xee,
    0x01, 0xfc, 0x37, 0xab, 0x1c, 0x8d, 0xc6, 0xd0, 0x64, 0x7a, 0x7d, 0xc2, 0x67, 0xfc, 0x02, 0x7d,
    0x8d, 0xa3, 0xc8, 0x01, 0x4b, 0xa4, 0x0d, 0x98,
];

macro_rules! debug_println {
    ($($arg:tt)*) => {
        write_to_log(&format!($($arg)*));
    };
}

#[allow(unused_imports)]
pub(crate) use debug_println;

/// Get the configured log file path; logging is disabled when it is unset or empty.
fn get_log_file_path() -> Option<PathBuf> {
    env::var_os("MCR_FUZZ_LOG")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

/// Write output to the log file.
pub(crate) fn write_to_log(content: &str) {
    let Some(log_path) = get_log_file_path() else {
        return;
    };
    // Create parent directory if it doesn't exist
    if let Some(parent) = log_path.parent() {
        let _ = create_dir_all(parent);
    }
    // Append to log file
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(file, "{}", content);
    }
}

pub fn debug_print_request<T: Debug>(
    target: &str,
    invocation: usize,
    iteration: usize,
    request: &T,
) {
    debug_print_request_with_meta(target, invocation, iteration, request, None);
}

pub fn debug_print_request_with_meta<T: Debug>(
    target: &str,
    invocation: usize,
    iteration: usize,
    request: &T,
    meta: Option<&str>,
) {
    let separator =
        "================================================================================";
    write_to_log(separator);
    write_to_log(&format!("Fuzz target: {}", target));
    write_to_log(&format!("Invocation : {}", invocation));
    write_to_log(&format!("Iteration  : {}", iteration));
    write_to_log(&format!("\nRequest:\n{:?}", request));
    if let Some(meta_info) = meta {
        write_to_log(&format!("\n{}", meta_info));
    }
    write_to_log(separator);
    write_to_log("");
}

/// Log fuzz input control flags to both stderr and the log file.
#[allow(dead_code)]
pub fn debug_print_control_flags(flags_str: &str) {
    write_to_log(flags_str);
}

macro_rules! debug_exec {
    ($dev:expr, $cookie:expr, $invocation:expr, $iteration:expr, $cmdreq:expr) => {{
        let target = format!("{:?}", $cmdreq.hdr.op);
        debug_print_request(&target, $invocation, $iteration, &$cmdreq);
    }};
}

#[allow(dead_code)]
pub fn helper_init_bk3(
    dev: &<DdiTest as Ddi>::Dev,
    bk3: Vec<u8>,
) -> Result<DdiInitBk3CmdResp, DdiError> {
    let req = DdiInitBk3CmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::InitBk3,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiInitBk3Req {
            bk3: MborByteArray::from_slice(&bk3).expect("failed to create byte array"),
        },
        ext: None,
    };
    let mut cookie = None;
    dev.exec_op_mbor(&req, &mut cookie)
}

#[allow(dead_code)]
pub fn helper_common_get_establish_cred_encryption_key_no_unwrap(
    dev: &mut <DdiTest as Ddi>::Dev,
) -> Result<DdiGetEstablishCredEncryptionKeyCmdResp, DdiError> {
    let req = DdiGetEstablishCredEncryptionKeyCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::GetEstablishCredEncryptionKey,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiGetEstablishCredEncryptionKeyReq {},
        ext: None,
    };

    let mut cookie = None;

    dev.exec_op_mbor(&req, &mut cookie)
}

pub fn helper_common_get_establish_cred_encryption_key(
    dev: &mut <DdiTest as Ddi>::Dev,
) -> DdiGetEstablishCredEncryptionKeyCmdResp {
    let resp = helper_common_get_establish_cred_encryption_key_no_unwrap(dev);
    assert!(resp.is_ok(), "resp {:?}", resp);
    resp.unwrap()
}

#[allow(dead_code)]
pub fn helper_common_establish_credential_no_unwrap(
    dev: &mut <DdiTest as Ddi>::Dev,
    id: [u8; 16],
    pin: [u8; 16],
) -> Result<(), DdiError> {
    // Get establish credential encryption key
    let resp = helper_common_get_establish_cred_encryption_key_no_unwrap(dev)?;

    // Establish credential
    let nonce = resp.data.nonce;
    let param_encryption_key = DeviceCredKey::new(&resp.data.pub_key, nonce).unwrap();
    let (establish_cred_encryption_key, ddi_public_key) = param_encryption_key
        .create_credential_key_from_der(&TEST_ECC_384_PRIVATE_KEY)
        .unwrap();
    let ddi_encrypted_credential = establish_cred_encryption_key
        .encrypt_establish_credential(id, pin, nonce)
        .unwrap();

    let masked_bk3 = helper_get_or_init_bk3(dev);

    let get_cert_chain_info = tsra_ddi_mbor_test_helpers::helper_get_cert_chain_info(dev)?;
    // Get last cert
    let cert_resp = tsra_ddi_mbor_test_helpers::helper_get_certificate(
        dev,
        get_cert_chain_info.data.num_certs - 1,
    )
    .unwrap();
    let cert = cert_resp.data.certificate.as_slice();
    let cert = X509Certificate::from_der(cert).map_err(|_| DdiError::InvalidParameter)?;
    let cert_pub_key_der = cert
        .get_public_key_der()
        .map_err(|_| DdiError::InvalidParameter)?;
    let cert_pub_key_obj = tsra_crypto::DerEccPublicKey::from_der(&cert_pub_key_der)
        .map_err(|_| DdiError::InvalidParameter)?;
    let mut cert_pub_uncomp = vec![0x04u8];
    cert_pub_uncomp.extend_from_slice(cert_pub_key_obj.x());
    cert_pub_uncomp.extend_from_slice(cert_pub_key_obj.y());
    let hash_algo = HashAlgo::sha384();
    let mut ecdsa_algo = EcdsaAlgo::new(hash_algo);
    let pota_priv_key = tsra_crypto::EccPrivateKey::from_bytes(&TEST_POTA_ECC_PRIVATE_KEY)
        .map_err(|_| DdiError::InvalidParameter)?;
    let signature = Signer::sign_vec(&mut ecdsa_algo, &pota_priv_key, &cert_pub_uncomp)
        .map_err(|_| DdiError::InvalidParameter)?;

    let req = DdiEstablishCredentialCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::EstablishCredential,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiEstablishCredentialReq {
            encrypted_credential: ddi_encrypted_credential,
            pub_key: ddi_public_key,
            masked_bk3,
            bmk: MborByteArray::from_slice(&[]).expect("Failed to create empty BMK"),
            masked_unwrapping_key: MborByteArray::from_slice(&[])
                .expect("Failed to create empty masked unwrapping key"),
            pota_sig: MborByteArray::from_slice(&signature).expect("Failed to create signed PID"),
            pota_pub_key: DdiDerPublicKey {
                der: MborByteArray::from_slice(&TEST_POTA_ECC_PUB_KEY)
                    .expect("Failed to create MborByteArray from TPM ECC public key"),
                key_kind: DdiKeyType::Ecc384Public,
            },
        },
        ext: None,
    };
    let mut cookie = None;
    let _ = dev.exec_op_mbor(&req, &mut cookie)?;

    Ok(())
}

#[allow(dead_code)]
pub fn helper_common_establish_credential(
    dev: &mut <DdiTest as Ddi>::Dev,
    id: [u8; 16],
    pin: [u8; 16],
) {
    // Get establish credential encryption key
    let resp = helper_common_get_establish_cred_encryption_key(dev);

    // Establish credential
    let nonce = resp.data.nonce;
    let param_encryption_key = DeviceCredKey::new(&resp.data.pub_key, nonce).unwrap();
    let (establish_cred_encryption_key, ddi_public_key) = param_encryption_key
        .create_credential_key_from_der(&TEST_ECC_384_PRIVATE_KEY)
        .unwrap();
    let ddi_encrypted_credential = establish_cred_encryption_key
        .encrypt_establish_credential(id, pin, nonce)
        .unwrap();

    let mut bk3 = vec![0u8; 48];
    tsra_crypto::Rng::rand_bytes(&mut bk3).unwrap();
    let masked_bk3 = helper_get_or_init_bk3(dev);

    let get_cert_chain_info = tsra_ddi_mbor_test_helpers::helper_get_cert_chain_info(dev).unwrap();
    // Get last cert
    let cert_resp = tsra_ddi_mbor_test_helpers::helper_get_certificate(
        dev,
        get_cert_chain_info.data.num_certs - 1,
    )
    .unwrap();
    let cert = cert_resp.data.certificate.as_slice();
    let cert = X509Certificate::from_der(cert).unwrap();
    let cert_pub_key_der = cert.get_public_key_der().unwrap();
    let cert_pub_key_obj = tsra_crypto::DerEccPublicKey::from_der(&cert_pub_key_der).unwrap();
    let mut cert_pub_uncomp = vec![0x04u8];
    cert_pub_uncomp.extend_from_slice(cert_pub_key_obj.x());
    cert_pub_uncomp.extend_from_slice(cert_pub_key_obj.y());
    let hash_algo = HashAlgo::sha384();
    let mut ecdsa_algo = EcdsaAlgo::new(hash_algo);
    let pota_priv_key = tsra_crypto::EccPrivateKey::from_bytes(&TEST_POTA_ECC_PRIVATE_KEY).unwrap();
    let sig_len = Signer::sign(&mut ecdsa_algo, &pota_priv_key, &cert_pub_uncomp, None).unwrap();
    let mut signature = vec![0u8; sig_len];
    let _ = Signer::sign(
        &mut ecdsa_algo,
        &pota_priv_key,
        &cert_pub_uncomp,
        Some(&mut signature),
    )
    .unwrap();

    let req = DdiEstablishCredentialCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::EstablishCredential,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiEstablishCredentialReq {
            encrypted_credential: ddi_encrypted_credential,
            pub_key: ddi_public_key,
            masked_bk3,
            bmk: MborByteArray::from_slice(&[]).expect("Failed to create empty BMK"),
            masked_unwrapping_key: MborByteArray::from_slice(&[])
                .expect("Failed to create empty masked unwrapping key"),
            pota_sig: MborByteArray::from_slice(&signature).expect("Failed to create signed PID"),
            pota_pub_key: DdiDerPublicKey {
                der: MborByteArray::from_slice(&TEST_POTA_ECC_PUB_KEY)
                    .expect("Failed to create MborByteArray from TPM ECC public key"),
                key_kind: DdiKeyType::Ecc384Public,
            },
        },
        ext: None,
    };
    let mut cookie = None;
    let resp = dev.exec_op_mbor(&req, &mut cookie);
    assert!(resp.is_ok(), "resp {:?}", resp);
    resp.unwrap();
}

#[allow(unused)]
pub fn encrypt_userid_pin_for_establish_cred(
    dev: &<DdiTest as Ddi>::Dev,
    id: [u8; 16],
    pin: [u8; 16],
) -> (DdiEncryptedEstablishCredential, DdiDerPublicKey) {
    let req = DdiGetEstablishCredEncryptionKeyCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::GetEstablishCredEncryptionKey,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiGetEstablishCredEncryptionKeyReq {},
        ext: None,
    };

    let mut cookie = None;

    let resp = dev.exec_op_mbor(&req, &mut cookie).unwrap();
    let nonce = resp.data.nonce;
    let param_encryption_key = DeviceCredKey::new(&resp.data.pub_key, nonce).unwrap();
    let (establish_cred_encryption_key, ddi_public_key) = param_encryption_key
        .create_credential_key_from_der(&TEST_ECC_384_PRIVATE_KEY)
        .unwrap();
    let ddi_encrypted_credential = establish_cred_encryption_key
        .encrypt_establish_credential(id, pin, nonce)
        .unwrap();

    (ddi_encrypted_credential, ddi_public_key)
}

#[allow(unused)]
pub fn encrypt_userid_pin_for_open_session(
    dev: &<DdiTest as Ddi>::Dev,
    id: [u8; 16],
    pin: [u8; 16],
) -> (DdiEncryptedSessionCredential, DdiDerPublicKey) {
    let req = DdiGetSessionEncryptionKeyCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::GetSessionEncryptionKey,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiGetSessionEncryptionKeyReq {},
        ext: None,
    };

    let mut cookie = None;

    let resp = dev.exec_op_mbor(&req, &mut cookie).unwrap();
    let nonce = resp.data.nonce;
    let param_encryption_key = DeviceCredKey::new(&resp.data.pub_key, nonce).unwrap();
    let (establish_cred_encryption_key, ddi_public_key) = param_encryption_key
        .create_credential_key_from_der(&TEST_ECC_384_PRIVATE_KEY)
        .unwrap();
    let seed = [2; 48];
    let ddi_encrypted_credential = establish_cred_encryption_key
        .encrypt_session_credential(id, pin, seed, nonce)
        .unwrap();

    (ddi_encrypted_credential, ddi_public_key)
}

#[allow(dead_code)]
pub fn cleanup(ddi: &DdiTest, path: &str, _credentials: Option<([u8; 16], [u8; 16])>) {
    let cleanup_dev = ddi.open_dev(path).unwrap();

    let resp = cleanup_dev.erase();

    assert!(resp.is_ok(), "resp {:?}", resp);
}

pub fn cleanup_with_session(cleanup_dev: &<DdiTest as Ddi>::Dev, session_id: Option<u16>) {
    if let Some(sess_id) = session_id {
        let req = DdiCloseSessionCmdReq {
            hdr: DdiReqHdr {
                op: DdiOp::CloseSession,
                sess_id: Some(sess_id),
                rev: Some(DdiApiRev { major: 1, minor: 0 }),
            },
            data: DdiCloseSessionReq {},
            ext: None,
        };
        let mut cookie = None;
        let resp = cleanup_dev.exec_op_mbor(&req, &mut cookie);

        assert!(resp.is_ok(), "resp {:?}", resp);
    }

    let resp = cleanup_dev.erase();

    assert!(resp.is_ok(), "resp {:?}", resp);
}

#[derive(Arbitrary, Debug)]
pub enum TestAppOps {
    OpenSession([u8; 16], [u8; 16]),
    CloseSession(u16),
}

#[derive(Arbitrary, Debug)]
pub enum TestDdiReqs {
    GetApiRev,
    GetDeviceInfo,
    OpenSession,
    CloseSession,
    DeleteKey,
    OpenKey,
    AttestKey,
    GetCertChainInfo,
    GetCertificate,
    RsaModExp,
    RsaUnwrap,
    GetUnwrappingKey,
    EccGenerateKeyPair,
    EccSign,
    AesGenerateKey,
    AesEncryptDecrypt,
    EcdhKeyExchange,
    HkdfDerive,
    KbkdfCounterHmacDerive,
    ChangePin,
    EstablishCredential,
    GetEstablishCredEncryptionKey,
    GetPrivKey,
    GetRngGenerate,
    GetSessionEncryptionKey,
    Hmac,
}

impl From<u32> for TestDdiReqs {
    fn from(value: u32) -> Self {
        // Modulo the input value down to the number of available options:
        let number_of_options: u32 = 26;
        let idx: u32 = value % number_of_options;

        // Match the index to one of the available options and return it:
        match idx {
            0 => TestDdiReqs::GetApiRev,
            1 => TestDdiReqs::GetDeviceInfo,
            2 => TestDdiReqs::OpenSession,
            3 => TestDdiReqs::CloseSession,
            4 => TestDdiReqs::DeleteKey,
            5 => TestDdiReqs::OpenKey,
            6 => TestDdiReqs::AttestKey,
            7 => TestDdiReqs::GetCertChainInfo,
            8 => TestDdiReqs::GetCertificate,
            9 => TestDdiReqs::RsaModExp,
            10 => TestDdiReqs::RsaUnwrap,
            11 => TestDdiReqs::GetUnwrappingKey,
            12 => TestDdiReqs::EccGenerateKeyPair,
            13 => TestDdiReqs::EccSign,
            14 => TestDdiReqs::AesGenerateKey,
            15 => TestDdiReqs::AesEncryptDecrypt,
            16 => TestDdiReqs::EcdhKeyExchange,
            17 => TestDdiReqs::HkdfDerive,
            18 => TestDdiReqs::KbkdfCounterHmacDerive,
            19 => TestDdiReqs::ChangePin,
            20 => TestDdiReqs::EstablishCredential,
            21 => TestDdiReqs::GetEstablishCredEncryptionKey,
            22 => TestDdiReqs::GetPrivKey,
            23 => TestDdiReqs::GetRngGenerate,
            24 => TestDdiReqs::GetSessionEncryptionKey,
            25 => TestDdiReqs::Hmac,
            _ => panic!("Invalid value for TestDdiReqs enum"),
        }
    }
}

/// Generates a random list of `TestDdiReqs` of the specified length, using the
/// provided seed for deterministic randomness.
#[allow(dead_code)]
pub fn generate_random_testddireqs_list(number_of_reqs: usize, seed: u64) -> Vec<TestDdiReqs> {
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    (0..number_of_reqs)
        .map(|_| TestDdiReqs::from(rng.next_u32()))
        .collect()
}

#[derive(Arbitrary, Debug, Clone)]
pub enum TestDdiReqData {
    GetApiRev,
    GetDeviceInfo,
    OpenSession,
    CloseSession,
    DeleteKey,
    OpenKey,
    AttestKey,
    GetCertChainInfo,
    GetCertificate,
    RsaModExp,
    RsaUnwrap,
    GetUnwrappingKey,
    EccGenerateKeyPair,
    EccSign,
    AesGenerateKey,
    AesEncryptDecrypt,
    EcdhKeyExchange,
    HkdfDerive,
    KbkdfCounterHmacDerive,
}

impl From<u32> for TestDdiReqData {
    fn from(value: u32) -> Self {
        // convert the integer to an in-range index, to allow us to
        // deterministically-randomly select one of the enum values
        let number_of_options: u32 = 19;
        let idx: u32 = value % number_of_options;

        // match the index and return
        match idx {
            0 => TestDdiReqData::GetApiRev,
            1 => TestDdiReqData::GetDeviceInfo,
            2 => TestDdiReqData::OpenSession,
            3 => TestDdiReqData::CloseSession,
            4 => TestDdiReqData::DeleteKey,
            5 => TestDdiReqData::OpenKey,
            6 => TestDdiReqData::AttestKey,
            7 => TestDdiReqData::GetCertChainInfo,
            8 => TestDdiReqData::GetCertificate,
            9 => TestDdiReqData::RsaModExp,
            10 => TestDdiReqData::RsaUnwrap,
            11 => TestDdiReqData::GetUnwrappingKey,
            12 => TestDdiReqData::EccGenerateKeyPair,
            13 => TestDdiReqData::EccSign,
            14 => TestDdiReqData::AesGenerateKey,
            15 => TestDdiReqData::AesEncryptDecrypt,
            16 => TestDdiReqData::EcdhKeyExchange,
            17 => TestDdiReqData::HkdfDerive,
            18 => TestDdiReqData::KbkdfCounterHmacDerive,
            _ => panic!("Invalid value for TestDdiReqData enum"),
        }
    }
}

/// A helper macro used in the below function to assist with generating a
/// randomly-chosen and randomly-filled DDI request object.
macro_rules! get_rand_ddi_request_helper {
    ($type:ident, $rng:expr, $hdr:expr) => {{
        // create a buffer that matches the size of the object and fill it
        // up with bytes from the RNG
        let buf_size = std::mem::size_of::<$type>();
        let mut buf = vec![0u8; buf_size];
        $rng.fill_bytes(buf.as_mut_slice());

        // `MborByteArray::arbitrary` bounds logical lengths to capacity.
        // Derive the object via `Arbitrary`. If we received an error while
        // attempting to convert the object from arbitrary bytes into a struct,
        // return early
        let mut unstructured = Unstructured::new(buf.as_slice());
        let arbitrary_result = unstructured.arbitrary();
        if arbitrary_result.is_err() {
            return Err(String::from(
                "Failed to convert arbitrary data to DDI request object.",
            ));
        }
        let obj: $type = arbitrary_result.unwrap();

        // encode the object, and the header and store it in a buffer
        // Include the request's array capacity plus room for MBOR/header overhead.
        let mut result = vec![0u8; buf_size + 1024];
        let encode_result = DdiEncoder::encode_parts($hdr, obj, result.as_mut_slice(), true);

        // if encoding succeeded, cut the result buffer down to size and
        // return an `Ok`
        if let Ok(result_len) = encode_result {
            result.truncate(result_len);
            return Ok(result);
        }

        // otherwise, return the encoding error
        Err(String::from(
            "Failed to encode random DDI request object and header.",
        ))
    }};
}

/// Helper function that accepts a `DdiReqHdr` and pairs it with a
/// randomly-selected and randomly-filled DDI request data structure. They are
/// encoded together using `DdiEncoder::encode_parts()`, and the resulting bytes
/// are returned in a vector.
///
/// The `seed` parameter is used to generate a random DDI request data structure
/// deterministically.
#[allow(dead_code)]
pub fn get_rand_ddi_request(hdr: DdiReqHdr, seed: u64) -> Result<Vec<u8>, String> {
    // initialize a RNG using the provided seed
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);

    // use the RNG to decide which kind of DDI request data to initialize
    let data_type = TestDdiReqData::from(rng.next_u32());
    match data_type {
        TestDdiReqData::GetApiRev => get_rand_ddi_request_helper!(DdiGetApiRevReq, rng, hdr),
        TestDdiReqData::GetDeviceInfo => {
            get_rand_ddi_request_helper!(DdiGetDeviceInfoReq, rng, hdr)
        }
        TestDdiReqData::OpenSession => get_rand_ddi_request_helper!(DdiOpenSessionReq, rng, hdr),
        TestDdiReqData::CloseSession => get_rand_ddi_request_helper!(DdiCloseSessionReq, rng, hdr),
        TestDdiReqData::DeleteKey => get_rand_ddi_request_helper!(DdiDeleteKeyReq, rng, hdr),
        TestDdiReqData::OpenKey => get_rand_ddi_request_helper!(DdiOpenKeyReq, rng, hdr),
        TestDdiReqData::AttestKey => get_rand_ddi_request_helper!(DdiAttestKeyReq, rng, hdr),
        TestDdiReqData::GetCertChainInfo => {
            get_rand_ddi_request_helper!(DdiGetCertChainInfoReq, rng, hdr)
        }
        TestDdiReqData::GetCertificate => {
            get_rand_ddi_request_helper!(DdiGetCertificateReq, rng, hdr)
        }
        TestDdiReqData::RsaModExp => get_rand_ddi_request_helper!(DdiRsaModExpReq, rng, hdr),
        TestDdiReqData::RsaUnwrap => get_rand_ddi_request_helper!(DdiRsaUnwrapReq, rng, hdr),
        TestDdiReqData::GetUnwrappingKey => {
            get_rand_ddi_request_helper!(DdiGetUnwrappingKeyReq, rng, hdr)
        }
        TestDdiReqData::EccGenerateKeyPair => {
            get_rand_ddi_request_helper!(DdiEccGenerateKeyPairReq, rng, hdr)
        }
        TestDdiReqData::EccSign => get_rand_ddi_request_helper!(DdiEccSignReq, rng, hdr),
        TestDdiReqData::AesGenerateKey => {
            get_rand_ddi_request_helper!(DdiAesGenerateKeyReq, rng, hdr)
        }
        TestDdiReqData::AesEncryptDecrypt => {
            get_rand_ddi_request_helper!(DdiAesEncryptDecryptReq, rng, hdr)
        }
        TestDdiReqData::EcdhKeyExchange => {
            get_rand_ddi_request_helper!(DdiEcdhKeyExchangeReq, rng, hdr)
        }
        TestDdiReqData::HkdfDerive => get_rand_ddi_request_helper!(DdiHkdfDeriveReq, rng, hdr),
        TestDdiReqData::KbkdfCounterHmacDerive => {
            get_rand_ddi_request_helper!(DdiKbkdfCounterHmacDeriveReq, rng, hdr)
        }
    }
}

// After establish credentials,
// we attempt to execute an arbitrary number of random app ops with random parameters
#[allow(dead_code)]
pub fn fuzz_app_ops(ops: Vec<TestAppOps>) {
    let ddi = DdiTest::default();
    let dev_infos = ddi.dev_info_list();
    if dev_infos.is_empty() {
        panic!("No devices found");
    }
    let mut dev = ddi.open_dev(&dev_infos[0].path).unwrap();

    cleanup(&ddi, &dev_infos[0].path, None);

    let mut file_handles: Vec<Option<<DdiTest as Ddi>::Dev>> = Vec::new();

    helper_common_establish_credential(&mut dev, TEST_CRED_ID, TEST_CRED_PIN);

    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(&dev, TEST_CRED_ID, TEST_CRED_PIN);

    let req = DdiOpenSessionCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::OpenSession,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiOpenSessionReq {
            encrypted_credential,
            pub_key,
        },
        ext: None,
    };
    let mut cookie = None;
    let resp = dev.exec_op_mbor(&req, &mut cookie);
    let sess_id = resp.unwrap().hdr.sess_id.unwrap();

    for op in ops {
        match op {
            TestAppOps::OpenSession(id, pin) => {
                let file_handle = ddi.open_dev(&dev_infos[0].path).unwrap();

                let (encrypted_credential, pub_key) =
                    encrypt_userid_pin_for_open_session(&file_handle, id, pin);

                let req = DdiOpenSessionCmdReq {
                    hdr: DdiReqHdr {
                        op: DdiOp::OpenSession,
                        sess_id: None,
                        rev: Some(DdiApiRev { major: 1, minor: 0 }),
                    },
                    data: DdiOpenSessionReq {
                        encrypted_credential,
                        pub_key,
                    },
                    ext: None,
                };
                // Only IOCTL limits each handle to one session. Socket connections
                // allow multiple sessions, and this submission would consume the
                // nonce needed by the secondary connection's request.
                if !tsra_ddi::sock_selected() {
                    let mut cookie = None;
                    let resp = dev.exec_op_mbor(&req, &mut cookie);

                    assert!(resp.is_err(), "resp {:?}", resp);

                    assert!(matches!(
                        resp.unwrap_err(),
                        DdiError::DdiStatus(DdiStatus::FileHandleSessionLimitReached)
                    ));
                }
                let mut cookie = None;
                let _resp = file_handle.exec_op_mbor(&req, &mut cookie);
                file_handles.push(Some(file_handle));
            }
            TestAppOps::CloseSession(sess_id) => {
                if let Some(file_handle) = file_handles.pop() {
                    let file_handle = file_handle.unwrap();
                    let req = DdiCloseSessionCmdReq {
                        hdr: DdiReqHdr {
                            op: DdiOp::CloseSession,
                            sess_id: Some(sess_id),
                            rev: Some(DdiApiRev { major: 1, minor: 0 }),
                        },
                        data: DdiCloseSessionReq {},
                        ext: None,
                    };
                    let mut cookie = None;
                    let _resp = file_handle.exec_op_mbor(&req, &mut cookie);
                }
            }
        }
    }
    cleanup_with_session(&dev, Some(sess_id));
}

/// A helper macro used in the below function to assist with generating a
/// randomized DDI command request.
macro_rules! get_rand_ddi_request_cmd {
    ($type:ident, $rng:expr) => {{
        // create a buffer that matches the size of the object and fill it
        // up with bytes from the RNG
        let buf_size = std::mem::size_of::<$type>();
        let mut buf = vec![0u8; buf_size];
        $rng.fill_bytes(buf.as_mut_slice());

        // `MborByteArray::arbitrary` bounds logical lengths to capacity.
        // Derive the object via `Arbitrary`; if the bytes fail to parse into a
        // valid object (i.e.  `arbitrary()` fails), return `None` using the
        // `.ok()` method to convert from a `Result` to an `Option`
        let mut unstructured = Unstructured::new(buf.as_slice());
        let result: Option<$type> = unstructured.arbitrary().ok();
        result
    }};
}

// Helper function to open a session with credentials
#[allow(dead_code)]
pub fn helper_common_open_session(dev: &mut <DdiTest as Ddi>::Dev) -> Result<u16, DdiError> {
    let (encrypted_credential, pub_key) =
        encrypt_userid_pin_for_open_session(dev, TEST_CRED_ID, TEST_CRED_PIN);

    let req = DdiOpenSessionCmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::OpenSession,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiOpenSessionReq {
            encrypted_credential,
            pub_key,
        },
        ext: None,
    };

    let mut cookie = None;
    let resp = dev.exec_op_mbor(&req, &mut cookie)?;
    resp.hdr.sess_id.ok_or_else(|| DdiError::InvalidParameter)
}

pub(crate) fn check_fuzz_cmd_result<T>(result: Result<T, DdiError>) {
    if let Err(err @ (DdiError::DriverError(_) | DdiError::DdiError(2) | DdiError::IoError(_))) =
        result
    {
        panic!("Crash Detected: {err:?}");
    }
}

// After opening  session with credential and encrypted pins, we attempt to
// execute an arbitrary number of ops of random types with random params
#[allow(dead_code)]
pub fn fuzz_cmd_reqs(
    reqs: Vec<TestDdiReqs>,
    rand_seed: u64,
    use_valid_header: bool,
    invocation: usize,
) {
    let ddi = DdiTest::default();
    let dev_infos = ddi.dev_info_list();
    if dev_infos.is_empty() {
        panic!("No devices found");
    }
    let mut dev = ddi.open_dev(&dev_infos[0].path).unwrap();
    cleanup(&ddi, &dev_infos[0].path, None);

    helper_common_establish_credential(&mut dev, TEST_CRED_ID, TEST_CRED_PIN);

    let mut sess_id = match helper_common_open_session(&mut dev) {
        Ok(id) => id,
        Err(_) => {
            cleanup_with_session(&dev, None);
            return;
        }
    };

    let mut header = DdiReqHdr {
        op: DdiOp::GetApiRev,
        sess_id: Some(sess_id),
        rev: Some(DdiApiRev { major: 1, minor: 0 }),
    };
    // create a RNG object to assist with generating command requests filled
    // with random bytes
    let mut rng = rand::rngs::StdRng::seed_from_u64(rand_seed);

    // For each of the request enum types in the provided list, use the
    // `get_rand_ddi_request_cmd!()` macro to generate the corresponding DDI
    // command request object. (This macro uses the `Arbitrary` trait to derive
    // the command request struct from a randomized buffer, which results in a
    // command request object with all fields initialized to random bytes.)
    //
    // It's possible that `get_rand_ddi_request_cmd!()` will return `None` if
    // the bytes generated by the RNG could not be parsed via `arbitrary()`.
    // Because of this, we must check for `Some()` in each match code block
    // below.
    let total_reqs = reqs.len();
    for (iteration, req_enum) in reqs.into_iter().enumerate() {
        let iteration = iteration + 1;
        debug_println!(
            "\n--------------------------------------------------------------------------------"
        );
        debug_println!("Iteration {} / {}", iteration, total_reqs);
        debug_println!("Target chosen: {:?}", req_enum);
        debug_println!(
            "--------------------------------------------------------------------------------"
        );
        header.sess_id = Some(sess_id);
        let mut close_sess_flag = false;
        let mut cookie = None;
        match req_enum {
            TestDdiReqs::GetApiRev => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiGetApiRevCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::GetApiRev;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetDeviceInfo => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiGetDeviceInfoCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::GetDeviceInfo;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::OpenSession => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiOpenSessionCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::OpenSession;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::CloseSession => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiCloseSessionCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::CloseSession;
                        cmdreq.hdr = header;
                        close_sess_flag = true;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::DeleteKey => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiDeleteKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::DeleteKey;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::OpenKey => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiOpenKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::OpenKey;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::AttestKey => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiAttestKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::AttestKey;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetCertChainInfo => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiGetCertChainInfoCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::GetCertChainInfo;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetCertificate => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiGetCertificateCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::GetCertificate;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::RsaModExp => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiRsaModExpCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::RsaModExp;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::RsaUnwrap => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiRsaUnwrapCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::RsaUnwrap;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetUnwrappingKey => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiGetUnwrappingKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::GetUnwrappingKey;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::EccGenerateKeyPair => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiEccGenerateKeyPairCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::EccGenerateKeyPair;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::EccSign => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiEccSignCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::EccSign;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::AesGenerateKey => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiAesGenerateKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::AesGenerateKey;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::AesEncryptDecrypt => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiAesEncryptDecryptCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::AesEncryptDecrypt;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::EcdhKeyExchange => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiEcdhKeyExchangeCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::EcdhKeyExchange;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::HkdfDerive => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiHkdfDeriveCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::HkdfDerive;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::KbkdfCounterHmacDerive => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiKbkdfCounterHmacDeriveCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::KbkdfCounterHmacDerive;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::ChangePin => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiChangePinCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::ChangePin;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::EstablishCredential => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiEstablishCredentialCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::EstablishCredential;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetEstablishCredEncryptionKey => {
                let cmdreq_result =
                    get_rand_ddi_request_cmd!(DdiGetEstablishCredEncryptionKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::GetEstablishCredEncryptionKey;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetPrivKey => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiGetPrivKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DDI_OP_TEST_ACTION;
                        cmdreq.hdr = header;
                        cmdreq.data.action = DdiTestAction::GetPrivKey;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetRngGenerate => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiGetRngCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DDI_OP_TEST_ACTION;
                        cmdreq.hdr = header;
                        cmdreq.data.action = DdiTestAction::GetRng;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::GetSessionEncryptionKey => {
                let cmdreq_result =
                    get_rand_ddi_request_cmd!(DdiGetSessionEncryptionKeyCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::GetSessionEncryptionKey;
                        header.sess_id = None;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
            TestDdiReqs::Hmac => {
                let cmdreq_result = get_rand_ddi_request_cmd!(DdiHmacCmdReq, rng);
                if let Some(mut cmdreq) = cmdreq_result {
                    if use_valid_header {
                        header.op = DdiOp::Hmac;
                        cmdreq.hdr = header;
                    }
                    check_fuzz_cmd_result(dev.exec_op_mbor(&cmdreq, &mut cookie));
                    debug_exec!(dev, &mut cookie, invocation, iteration, cmdreq);
                } else {
                    debug_println!(
                        "Failed to generate DDI request for {:?} at iteration {}",
                        req_enum,
                        iteration
                    );
                }
            }
        };
        if close_sess_flag {
            //We reopen the session to allow the targets to be fuzzed
            //(if we have any targets queued in the vector "reqs: Vec<TestDdiReqs>" after "CloseSession".
            // and also to allow the method "cleanup_with_session" to function smoothly after each fuzz iteration
            sess_id = match helper_common_open_session(&mut dev) {
                Ok(id) => id,
                Err(_) => {
                    cleanup_with_session(&dev, None);
                    return;
                }
            };
            header.sess_id = Some(sess_id);
        }
    }
    cleanup_with_session(&dev, Some(sess_id));
}

pub(crate) fn helper_get_sealed_bk3(
    dev: &mut <DdiTest as Ddi>::Dev,
) -> DdiResult<DdiGetSealedBk3CmdResp> {
    let req = DdiGetSealedBk3CmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::GetSealedBk3,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiGetSealedBk3Req {},
        ext: None,
    };

    let mut cookie = None;
    dev.exec_op_mbor(&req, &mut cookie)
}

pub(crate) fn helper_set_sealed_bk3(
    dev: &mut <DdiTest as Ddi>::Dev,
    sealed_bk3: Vec<u8>,
) -> DdiResult<DdiSetSealedBk3CmdResp> {
    let req = DdiSetSealedBk3CmdReq {
        hdr: DdiReqHdr {
            op: DdiOp::SetSealedBk3,
            sess_id: None,
            rev: Some(DdiApiRev { major: 1, minor: 0 }),
        },
        data: DdiSetSealedBk3Req {
            sealed_bk3: MborByteArray::from_slice(&sealed_bk3)
                .expect("failed to create byte array"),
        },
        ext: None,
    };

    let mut cookie = None;
    dev.exec_op_mbor(&req, &mut cookie)
}

pub(crate) fn helper_get_or_init_bk3(dev: &mut <DdiTest as Ddi>::Dev) -> MborByteArray<1024> {
    let mut bk3 = vec![0u8; 48];
    rand::rng().fill(&mut bk3[..]);

    // first check if sealed bk3 is already set. Assuming sealed bk3 = masked bk3
    let resp = helper_get_sealed_bk3(dev);
    if let Ok(result) = resp {
        return result.data.sealed_bk3;
    }

    // if set bk3 is not set, then set it
    let result = helper_init_bk3(dev, bk3);
    assert!(result.is_ok(), "result {:?}", result);
    let masked_bk3 = result.unwrap().data.masked_bk3;

    let result = helper_set_sealed_bk3(dev, masked_bk3.as_slice().to_vec());
    assert!(result.is_ok(), "result {:?}", result);

    masked_bk3
}

#[allow(dead_code)]
pub fn import_rsa_key(
    dev: &<DdiTest as Ddi>::Dev,
    session_id: u16,
    key_usage: DdiKeyUsage,
    key_availability: DdiKeyAvailability,
    rev: Option<DdiApiRev>,
    key_length: u16,
) -> Option<u16> {
    let unwrapping_resp = helper_get_unwrapping_key(dev, Some(session_id), rev).ok()?;
    let unwrap_key_id = unwrapping_resp.data.key_id;
    let unwrap_pub_key_der =
        unwrapping_resp.data.pub_key.der.data()[..unwrapping_resp.data.pub_key.der.len()].to_vec();

    let private_key = RsaPrivateKey::generate(key_length as usize).ok()?;
    let private_key_der = private_key.to_vec().ok()?;
    let wrapped_blob = wrap_data(&unwrap_pub_key_der, private_key_der.as_slice())?;

    let key_props = helper_key_properties(key_usage, key_availability);
    let resp = helper_rsa_unwrap(
        dev,
        Some(session_id),
        rev,
        unwrap_key_id,
        MborByteArray::from_slice(&wrapped_blob).expect("failed to create byte array"),
        DdiKeyClass::Rsa,
        DdiRsaCryptoPadding::Oaep,
        DdiHashAlgorithm::Sha256,
        key_props,
    )
    .ok()?;

    Some(resp.data.key_id)
}

#[allow(dead_code)]
pub fn helper_create_hmac_key(
    dev: &<DdiTest as Ddi>::Dev,
    sess_id: u16,
    rev: Option<DdiApiRev>,
    key_availability: DdiKeyAvailability,
    key_curve: DdiEccCurve,
    hmac_key_type: HmacKeyType,
    hash_algorithm: DdiHashAlgorithm,
) -> Result<u16, DdiError> {
    // 1) Create Secret key (ECDH)
    let secret_key_id = create_secret_key(dev, sess_id, rev, key_curve, key_availability)?;

    // 2) HKDF derive HMAC key from secret key
    let key_props = helper_key_properties(DdiKeyUsage::SignVerify, key_availability);

    // Select the HMAC key type based on the specified type
    let (hmac_key_type_ddi, normalized_key_length) = match hmac_key_type {
        HmacKeyType::HmacSha256 => (DdiKeyType::HmacSha256, None),
        HmacKeyType::HmacSha384 => (DdiKeyType::HmacSha384, None),
        HmacKeyType::HmacSha512 => (DdiKeyType::HmacSha512, None),
        HmacKeyType::VarHmac256(len) => {
            let key_len = ((len as usize) % 33) + 32;
            (DdiKeyType::VarHmac256, Some(key_len as u8))
        }
        HmacKeyType::VarHmac384(len) => {
            let key_len = ((len as usize) % 81) + 48;
            (DdiKeyType::VarHmac384, Some(key_len as u8))
        }
        HmacKeyType::VarHmac512(len) => {
            let key_len = ((len as usize) % 65) + 64;
            (DdiKeyType::VarHmac512, Some(key_len as u8))
        }
    };

    let resp = helper_hkdf_derive(
        dev,
        Some(sess_id),
        rev,
        secret_key_id,
        hash_algorithm, // Use the provided hash algorithm
        None,
        None,
        hmac_key_type_ddi, // Use the mapped HMAC key type
        key_props,
        normalized_key_length, // Pass the normalized key length for variable-length HMAC keys
    );

    let hmac_key_id = match resp {
        Ok(resp) => resp.data.key_id,
        Err(err) => {
            let _ = helper_delete_key(dev, Some(sess_id), rev, secret_key_id);
            return Err(err);
        }
    };
    // Cleanup of intermediate secret key
    let _ = helper_delete_key(dev, Some(sess_id), rev, secret_key_id);

    Ok(hmac_key_id)
}

#[allow(dead_code)]
pub fn create_secret_key(
    dev: &<DdiTest as Ddi>::Dev,
    sess_id: u16,
    rev: Option<DdiApiRev>,
    key_curve: DdiEccCurve,
    key_availability: DdiKeyAvailability,
) -> Result<u16, DdiError> {
    let (priv_key_id1, _, _, _, pub_key2, pub_key2_len) =
        helper_create_ecc_key_pairs(dev, Some(sess_id), rev, key_curve);

    // Match the secret key type to the curve
    let secret_key_type = match key_curve {
        DdiEccCurve::P256 => DdiKeyType::Secret256,
        DdiEccCurve::P384 => DdiKeyType::Secret384,
        DdiEccCurve::P521 => DdiKeyType::Secret521,
        _ => return Err(DdiError::InvalidParameter),
    };

    let key_props = helper_key_properties(DdiKeyUsage::Derive, key_availability);

    let resp = helper_ecdh_key_exchange(
        dev,
        Some(sess_id),
        Some(DdiApiRev { major: 1, minor: 0 }),
        priv_key_id1,
        MborByteArray::new(pub_key2, pub_key2_len).expect("failed to create byte array"),
        secret_key_type,
        key_props,
    );

    assert!(resp.is_ok(), "resp {:?}", resp);
    let resp = resp.unwrap();
    let resp = resp.data;
    assert_ne!(resp.key_id, 0);
    let secret_key_id = resp.key_id;

    Ok(secret_key_id)
}

#[allow(dead_code)]
pub fn wrap_data(wrapping_pub_key_der: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let wrapping_pub_key = RsaPublicKey::from_bytes(wrapping_pub_key_der).ok()?;
    let mut rsa_aes_wrap = RsaAesKeyWrap::new(HashAlgo::sha256(), 32);
    let wrapped_len = rsa_aes_wrap.encrypt(&wrapping_pub_key, data, None).ok()?;
    let mut wrapped = vec![0u8; wrapped_len];
    let actual_len = rsa_aes_wrap
        .encrypt(&wrapping_pub_key, data, Some(&mut wrapped))
        .ok()?;
    wrapped.truncate(actual_len);
    Some(wrapped)
}
