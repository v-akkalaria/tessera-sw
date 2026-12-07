// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![no_main]

#[path = "../../common.rs"]
mod common;

use std::cell::RefCell;
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::Duration;

use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::*;
use tsra_cred_encrypt::DeviceCredKey;
use tsra_crypto::*;
use tsra_ddi_mbor_codec::*;
use tsra_ddi_mbor_test_helpers::helper_key_properties;
use tsra_ddi_mbor_types::*;
use tsra_ddi_sock_proto::bulk::*;
use tsra_ddi_sock_proto::cmd::*;
use tsra_ddi_sock_proto::*;
use x509::*;

struct Connection {
    stream: TcpStream,
    session_id: u16,
    short_app_id: u8,
    gcm_key: u32,
    xts_keys: [u32; 2],
}

fn exchange(stream: &mut TcpStream, request: Request) -> Response {
    request.write_to(stream).expect("submit firmware request");
    let response = Response::read_from(stream).expect("firmware must return a response");
    assert_eq!(response.status, 0, "firmware execution failed");
    response
}

fn header(op: DdiOp, sess_id: Option<u16>) -> DdiReqHdr {
    DdiReqHdr {
        op,
        sess_id,
        rev: Some(DdiApiRev { major: 1, minor: 0 }),
    }
}

fn mbor<T: DdiOpReq>(stream: &mut TcpStream, request: &T) -> T::OpResp {
    let mut payload = vec![0; tsra_ddi_sock_proto::MAX_DMA_BUFFER as usize];
    let mut encoder = MborEncoder::new(&mut payload, true);
    request
        .mbor_encode(&mut encoder)
        .expect("encode setup request");
    let len = encoder.position();
    payload.truncate(len);
    let session_id = request.get_session_id();
    let control = SessionControlKind::from(request.get_opcode());
    let response = exchange(
        stream,
        Request {
            sqe: SqeBuilder::new()
                .cmd(CmdDword::new().with_op(OP_MBOR))
                .buf_lens(len as u32, tsra_ddi_sock_proto::MAX_DMA_BUFFER)
                .session_flags(
                    SessionFlags::new()
                        .with_ctrl(control.into())
                        .with_id_valid(session_id.is_some()),
                )
                .session_id(session_id.unwrap_or_default())
                .build()
                .to_vec(),
            payload,
            oob_items: Vec::new(),
            tail: Vec::new(),
        },
    );
    let hdr: DdiRespHdr = DdiDecoder::new(&response.payload, true)
        .decode_hdr()
        .expect("decode setup response header");
    assert_eq!(hdr.status, DdiStatus::Success, "setup request failed");
    T::OpResp::mbor_decode(&mut MborDecoder::new(&response.payload, true))
        .expect("decode setup response")
}

impl Connection {
    fn new(mut stream: TcpStream) -> Self {
        let encryption = mbor(
            &mut stream,
            &DdiGetEstablishCredEncryptionKeyCmdReq {
                hdr: header(DdiOp::GetEstablishCredEncryptionKey, None),
                data: DdiGetEstablishCredEncryptionKeyReq {},
                ext: None,
            },
        );
        let (credential_key, pub_key) =
            DeviceCredKey::new(&encryption.data.pub_key, encryption.data.nonce)
                .expect("credential encryption key")
                .create_credential_key_from_der(&common::TEST_ECC_384_PRIVATE_KEY)
                .expect("host credential key");
        let encrypted_credential = credential_key
            .encrypt_establish_credential(
                common::TEST_CRED_ID,
                common::TEST_CRED_PIN,
                encryption.data.nonce,
            )
            .expect("encrypt credentials");
        let mut bk3 = [0; 48];
        Rng::rand_bytes(&mut bk3).expect("generate BK3");
        let bk3 = mbor(
            &mut stream,
            &DdiInitBk3CmdReq {
                hdr: header(DdiOp::InitBk3, None),
                data: DdiInitBk3Req {
                    bk3: MborByteArray::from_slice(&bk3).expect("BK3 bytes"),
                },
                ext: None,
            },
        );
        let chain = mbor(
            &mut stream,
            &DdiGetCertChainInfoCmdReq {
                hdr: header(DdiOp::GetCertChainInfo, None),
                data: DdiGetCertChainInfoReq { slot_id: 0 },
                ext: None,
            },
        );
        let cert = mbor(
            &mut stream,
            &DdiGetCertificateCmdReq {
                hdr: header(DdiOp::GetCertificate, None),
                data: DdiGetCertificateReq {
                    slot_id: 0,
                    cert_id: chain.data.num_certs - 1,
                },
                ext: None,
            },
        );
        let cert = X509Certificate::from_der(cert.data.certificate.as_slice())
            .expect("device certificate");
        let public_key =
            DerEccPublicKey::from_der(&cert.get_public_key_der().expect("certificate public key"))
                .expect("decode certificate key");
        let mut uncompressed = vec![0x04];
        uncompressed.extend_from_slice(public_key.x());
        uncompressed.extend_from_slice(public_key.y());
        let signature = Signer::sign_vec(
            &mut EcdsaAlgo::new(HashAlgo::sha384()),
            &EccPrivateKey::from_bytes(&common::TEST_POTA_ECC_PRIVATE_KEY).expect("test POTA key"),
            &uncompressed,
        )
        .expect("sign device identity");
        mbor(
            &mut stream,
            &DdiEstablishCredentialCmdReq {
                hdr: header(DdiOp::EstablishCredential, None),
                data: DdiEstablishCredentialReq {
                    encrypted_credential,
                    pub_key,
                    masked_bk3: bk3.data.masked_bk3,
                    bmk: MborByteArray::from_slice(&[]).expect("empty BMK"),
                    masked_unwrapping_key: MborByteArray::from_slice(&[])
                        .expect("empty unwrapping key"),
                    pota_sig: MborByteArray::from_slice(&signature).expect("POTA signature"),
                    pota_pub_key: DdiDerPublicKey {
                        der: MborByteArray::from_slice(&common::TEST_POTA_ECC_PUB_KEY)
                            .expect("POTA public key"),
                        key_kind: DdiKeyType::Ecc384Public,
                    },
                },
                ext: None,
            },
        );
        let encryption = mbor(
            &mut stream,
            &DdiGetSessionEncryptionKeyCmdReq {
                hdr: header(DdiOp::GetSessionEncryptionKey, None),
                data: DdiGetSessionEncryptionKeyReq {},
                ext: None,
            },
        );
        let (credential_key, pub_key) =
            DeviceCredKey::new(&encryption.data.pub_key, encryption.data.nonce)
                .expect("session encryption key")
                .create_credential_key_from_der(&common::TEST_ECC_384_PRIVATE_KEY)
                .expect("host session key");
        let session = mbor(
            &mut stream,
            &DdiOpenSessionCmdReq {
                hdr: header(DdiOp::OpenSession, None),
                data: DdiOpenSessionReq {
                    encrypted_credential: credential_key
                        .encrypt_session_credential(
                            common::TEST_CRED_ID,
                            common::TEST_CRED_PIN,
                            [2; 48],
                            encryption.data.nonce,
                        )
                        .expect("encrypt session credentials"),
                    pub_key,
                },
                ext: None,
            },
        );
        assert_eq!(session.hdr.sess_id, Some(session.data.sess_id));
        let mut generate = |key_size| {
            let key = mbor(
                &mut stream,
                &DdiAesGenerateKeyCmdReq {
                    hdr: header(DdiOp::AesGenerateKey, Some(session.data.sess_id)),
                    data: DdiAesGenerateKeyReq {
                        key_size,
                        key_tag: None,
                        key_properties: helper_key_properties(
                            DdiKeyUsage::EncryptDecrypt,
                            DdiKeyAvailability::App,
                        )
                        .try_into()
                        .expect("bulk key properties"),
                    },
                    ext: None,
                },
            );
            u32::from(key.data.bulk_key_id.expect("generated bulk key ID"))
        };
        let gcm_key = generate(DdiAesKeySize::AesGcmBulk256Unapproved);
        let xts_keys = [
            generate(DdiAesKeySize::AesXtsBulk256),
            generate(DdiAesKeySize::AesXtsBulk256),
        ];
        Self {
            stream,
            session_id: session.data.sess_id,
            short_app_id: session.data.short_app_id,
            gcm_key,
            xts_keys,
        }
    }
}

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    xts: bool,
    decrypt: bool,
    session_id: u16,
    short_app_id: u8,
    key_id1: u32,
    key_id2: u32,
    data_unit: u8,
    tweak: [u8; 16],
    iv: [u8; 12],
    tag: [u8; 16],
    aad_len: u32,
    aligned_aad_len: u32,
    source: Vec<u8>,
    destination_len: u16,
}

fuzz_target!(|input: FuzzInput| {
    if input.source.len() > tsra_ddi_sock_proto::MAX_DMA_BUFFER as usize
        || u32::from(input.destination_len) > tsra_ddi_sock_proto::MAX_DMA_BUFFER
    {
        return;
    }
    let params = if input.xts {
        BulkParams::Xts(XtsParams {
            dul: match input.data_unit % 4 {
                0 => XtsDul::Full,
                1 => XtsDul::B512,
                2 => XtsDul::B4096,
                _ => XtsDul::B8192,
            },
            key_id1: input.key_id1,
            key_id2: input.key_id2,
            tweak: input.tweak,
        })
    } else {
        BulkParams::Gcm(GcmParams {
            key_id: input.key_id1,
            aad_len: input.aad_len,
            aligned_aad_len: input.aligned_aad_len,
            tag: input.tag,
            iv: input.iv,
            tail: None,
        })
    };
    let sqe = BulkSqe {
        dir: if input.decrypt {
            BulkDir::Decrypt
        } else {
            BulkDir::Encrypt
        },
        cid: 0,
        session_id: input.session_id,
        short_app_id: input.short_app_id,
        src_len: input.source.len() as u32,
        src_addr: 0,
        dst_len: u32::from(input.destination_len),
        dst_addr: 0,
        params,
    };

    // The server re-homes buffer addresses before dispatching to firmware.
    // Reuse the connection: per-input connects exhaust ephemeral ports in TIME_WAIT.
    thread_local! {
        static CONNECTION: RefCell<Connection> = {
            static ENDPOINT: OnceLock<std::net::SocketAddr> = OnceLock::new();
            let endpoint = ENDPOINT.get_or_init(|| {
                ddi_sock_server::spawn_loopback().expect("start isolated firmware server")
            });
            let stream = TcpStream::connect(endpoint).expect("connect to firmware server");
            stream
                .set_read_timeout(Some(Duration::from_secs(35)))
                .expect("set response timeout");
            RefCell::new(Connection::new(stream))
        };
    }
    CONNECTION.with_borrow_mut(|connection| {
        let stream = &mut connection.stream;
        Request {
            sqe: sqe.encode().to_vec(),
            payload: input.source.clone(),
            oob_items: Vec::new(),
            tail: Vec::new(),
        }
        .write_to(stream)
        .expect("submit bulk request");
        let response = Response::read_from(stream).expect("firmware must return a response");
        assert_ne!(response.status, 2, "firmware execution failed");

        let mut source = input.source;
        source.truncate(16384);
        let block_len = BLOCK_LEN as usize;
        source.resize(
            source.len().max(block_len).div_ceil(block_len) * block_len,
            0,
        );
        let mut valid = BulkSqe {
            dir: BulkDir::Encrypt,
            session_id: connection.session_id,
            short_app_id: connection.short_app_id,
            src_len: source.len() as u32,
            dst_len: source.len() as u32,
            params: if input.xts {
                BulkParams::Xts(XtsParams {
                    dul: XtsDul::Full,
                    key_id1: connection.xts_keys[0],
                    key_id2: connection.xts_keys[1],
                    tweak: input.tweak,
                })
            } else {
                BulkParams::Gcm(GcmParams {
                    key_id: connection.gcm_key,
                    aad_len: 0,
                    aligned_aad_len: 0,
                    tag: [0; 16],
                    iv: input.iv,
                    tail: None,
                })
            },
            ..sqe
        };
        let encrypted = exchange(
            stream,
            Request {
                sqe: valid.encode().to_vec(),
                payload: source.clone(),
                oob_items: Vec::new(),
                tail: Vec::new(),
            },
        );
        let cqe = BulkCqe::decode(&encrypted.cqe.try_into().expect("bulk CQE"));
        assert!(cqe.is_success(), "valid AES encryption failed: {cqe:?}");
        assert_eq!(
            cqe.data_len as usize,
            source.len(),
            "AES encryption output length"
        );
        assert_eq!(encrypted.payload.len(), source.len());
        valid.dir = BulkDir::Decrypt;
        if let BulkParams::Gcm(params) = &mut valid.params {
            params.tag = cqe.tag;
            params.iv = cqe.iv;
        }
        let decrypted = exchange(
            stream,
            Request {
                sqe: valid.encode().to_vec(),
                payload: encrypted.payload,
                oob_items: Vec::new(),
                tail: Vec::new(),
            },
        );
        let cqe = BulkCqe::decode(&decrypted.cqe.try_into().expect("bulk CQE"));
        assert!(cqe.is_success(), "valid AES decryption failed: {cqe:?}");
        assert_eq!(
            cqe.data_len as usize,
            source.len(),
            "AES decryption output length"
        );
        assert_eq!(decrypted.payload, source, "AES round trip");
    });
});
