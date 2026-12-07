// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![no_main]

#[path = "../../common.rs"]
mod common;
use std::cell::RefCell;
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::Duration;

use arbitrary::Arbitrary;
use libfuzzer_sys::*;
use rand::Rng;
use rand::SeedableRng;
use tsra_cred_encrypt::DeviceCredKey;
use tsra_crypto::*;
use tsra_ddi_mbor_codec::*;
use tsra_ddi_mbor_types::*;
use tsra_ddi_sock_proto::cmd::*;
use tsra_ddi_sock_proto::*;
use x509::*;

use crate::common::get_rand_ddi_request;

fn header(op: DdiOp, sess_id: Option<u16>) -> DdiReqHdr {
    DdiReqHdr {
        op,
        sess_id,
        rev: Some(DdiApiRev { major: 1, minor: 0 }),
    }
}

fn submit(stream: &mut TcpStream, data: Vec<u8>, session: SessionInfoRequest) -> Response {
    let sqe = SqeBuilder::new()
        .cmd(CmdDword::new().with_op(OP_MBOR))
        .buf_lens(data.len() as u32, MAX_DMA_BUFFER)
        .session_flags(
            SessionFlags::new()
                .with_ctrl(session.session_control_kind.into())
                .with_id_valid(session.session_id.is_some()),
        )
        .session_id(session.session_id.unwrap_or_default())
        .build();
    Request {
        sqe: sqe.to_vec(),
        payload: data,
        oob_items: Vec::new(),
        tail: Vec::new(),
    }
    .write_to(stream)
    .expect("submit firmware request");
    let response = Response::read_from(stream).expect("firmware must return a response");
    assert_ne!(response.status, 2, "firmware execution failed");
    response
}

fn mbor<T: DdiOpReq>(stream: &mut TcpStream, request: &T) -> T::OpResp {
    let mut payload = vec![0; MAX_DMA_BUFFER as usize];
    let mut encoder = MborEncoder::new(&mut payload, true);
    request
        .mbor_encode(&mut encoder)
        .expect("encode setup request");
    let len = encoder.position();
    payload.truncate(len);
    let response = submit(
        stream,
        payload,
        SessionInfoRequest {
            session_control_kind: request.get_opcode().into(),
            session_id: request.get_session_id(),
        },
    );
    assert_eq!(response.status, 0, "setup transport failed");
    let hdr: DdiRespHdr = DdiDecoder::new(&response.payload, true)
        .decode_hdr()
        .expect("decode setup response header");
    assert_eq!(hdr.status, DdiStatus::Success, "setup request failed");
    T::OpResp::mbor_decode(&mut MborDecoder::new(&response.payload, true))
        .expect("decode setup response")
}

fn establish_credential(stream: &mut TcpStream) {
    let encryption = mbor(
        stream,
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
    tsra_crypto::Rng::rand_bytes(&mut bk3).expect("generate BK3");
    let bk3 = mbor(
        stream,
        &DdiInitBk3CmdReq {
            hdr: header(DdiOp::InitBk3, None),
            data: DdiInitBk3Req {
                bk3: MborByteArray::from_slice(&bk3).expect("BK3 bytes"),
            },
            ext: None,
        },
    );
    let chain = mbor(
        stream,
        &DdiGetCertChainInfoCmdReq {
            hdr: header(DdiOp::GetCertChainInfo, None),
            data: DdiGetCertChainInfoReq { slot_id: 0 },
            ext: None,
        },
    );
    let cert = mbor(
        stream,
        &DdiGetCertificateCmdReq {
            hdr: header(DdiOp::GetCertificate, None),
            data: DdiGetCertificateReq {
                slot_id: 0,
                cert_id: chain.data.num_certs - 1,
            },
            ext: None,
        },
    );
    let cert =
        X509Certificate::from_der(cert.data.certificate.as_slice()).expect("device certificate");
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
        stream,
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
    // A successful cryptographic command guards against silently fuzzing only
    // ownership/header rejection paths.
    let session_id = open_session(stream);
    mbor(
        stream,
        &DdiGetUnwrappingKeyCmdReq {
            hdr: header(DdiOp::GetUnwrappingKey, Some(session_id)),
            data: DdiGetUnwrappingKeyReq {},
            ext: None,
        },
    );
    close_session(stream, session_id);
}

fn close_session(stream: &mut TcpStream, session_id: u16) {
    mbor(
        stream,
        &DdiCloseSessionCmdReq {
            hdr: header(DdiOp::CloseSession, Some(session_id)),
            data: DdiCloseSessionReq {},
            ext: None,
        },
    );
}

fn open_session(stream: &mut TcpStream) -> u16 {
    let encryption = mbor(
        stream,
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
        stream,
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
    session.data.sess_id
}

fn authenticated_request(seed: u64, session_id: u16) -> Option<Vec<u8>> {
    // Mirror the generator's seeded body selection so opcode and body agree.
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    let op = match common::TestDdiReqData::from(rng.next_u32()) {
        common::TestDdiReqData::DeleteKey => DdiOp::DeleteKey,
        common::TestDdiReqData::OpenKey => DdiOp::OpenKey,
        common::TestDdiReqData::AttestKey => DdiOp::AttestKey,
        common::TestDdiReqData::RsaModExp => DdiOp::RsaModExp,
        common::TestDdiReqData::RsaUnwrap => DdiOp::RsaUnwrap,
        common::TestDdiReqData::GetUnwrappingKey => DdiOp::GetUnwrappingKey,
        common::TestDdiReqData::EccGenerateKeyPair => DdiOp::EccGenerateKeyPair,
        common::TestDdiReqData::EccSign => DdiOp::EccSign,
        common::TestDdiReqData::AesGenerateKey => DdiOp::AesGenerateKey,
        common::TestDdiReqData::AesEncryptDecrypt => DdiOp::AesEncryptDecrypt,
        common::TestDdiReqData::EcdhKeyExchange => DdiOp::EcdhKeyExchange,
        common::TestDdiReqData::HkdfDerive => DdiOp::HkdfDerive,
        common::TestDdiReqData::KbkdfCounterHmacDerive => DdiOp::KbkdfCounterHmacDerive,
        // Keep lifecycle commands out of the authenticated fuzz path.
        _ => return None,
    };
    get_rand_ddi_request(header(op, Some(session_id)), seed).ok()
}

/// A struct containing several fields to adjust the manner in which this fuzz
/// target executes.
#[derive(Debug, Arbitrary, Clone)]
struct FuzzInput {
    /// Randomized session info data to pass into `Dispatcher::dispatch()`.
    session_info_request: SessionInfoRequest,

    /// Random bytes that are passed into `Dispatcher::dispatch()` if
    /// `use_rand_data` is set to `true`.
    rand_data: Vec<u8>,

    /// If set to `true`, the fuzzing target will feed `rand_data` directly into
    /// `Dispatcher::dispatch()`. If set to `false`, the below fields will be
    /// used to construct a valid, random header and DDI request object that is
    /// fed into `Dispatcher::dispatch()`.
    use_rand_data: bool,

    /// A seed with which a random DDI request object will be generated.
    ///
    /// If `use_rand_data` is set to `false`, this will instead be used to
    /// generate a valid, but random, DDI request object to pass into
    /// `decode_hdr()`. By using an actual DDI requets object instead of a fully
    /// random buffer (`rand_data`), we make it easier for the fuzzer to explore
    /// the "valid header" execution space, which could allow the fuzzer to
    /// discover more dbehavior deeper within the API/DDI code.
    ///
    /// This also allows us to fuzz MBOR encoding, since we'll be encoding a
    /// randomly-generated header & request object before passing it to
    /// `decode_hdr()`.
    request_seed: u64,

    /// A DDI request header, to be used along with `request_seed`.
    request_header: DdiReqHdr,
}

fuzz_target!(|input: FuzzInput| -> Corpus {
    let data = if input.use_rand_data {
        Some(input.rand_data)
    } else {
        get_rand_ddi_request(input.request_header, input.request_seed).ok()
    };
    let data = data.filter(|data| data.len() <= MAX_DMA_BUFFER as usize);

    // The former simulator dispatcher is now reached at the firmware SQE boundary.
    // Reuse the connection: per-input connects exhaust ephemeral ports in TIME_WAIT.
    thread_local! {
        static STREAM: RefCell<TcpStream> = {
            static ENDPOINT: OnceLock<std::net::SocketAddr> = OnceLock::new();
            let endpoint = ENDPOINT.get_or_init(|| {
                ddi_sock_server::spawn_loopback().expect("start isolated firmware server")
            });
            let stream = TcpStream::connect(endpoint).expect("connect to firmware server");
            stream
                .set_read_timeout(Some(Duration::from_secs(35)))
                .expect("set response timeout");
            RefCell::new(stream)
        };
    }
    STREAM.with_borrow_mut(|stream| {
        // Closing sessions leaves App-scoped keys behind; factory reset also
        // clears state changed by the previous raw request without reconnecting.
        RequestFrame::FactoryReset
            .write_to(stream)
            .expect("reset firmware partition");
        assert!(
            matches!(
                ResponseFrame::read_from(stream).expect("firmware reset response"),
                ResponseFrame::Reset { status: 0 }
            ),
            "firmware partition reset failed"
        );
        establish_credential(stream);
        let session_id = open_session(stream);
        if let Some(payload) = authenticated_request(input.request_seed, session_id) {
            let response = submit(
                stream,
                payload,
                SessionInfoRequest {
                    session_control_kind: SessionControlKind::InSession,
                    session_id: Some(session_id),
                },
            );
            assert_eq!(response.status, 0, "authenticated transport failed");
        }
        close_session(stream, session_id);
        if let Some(data) = data {
            submit(stream, data, input.session_info_request);
        }
    });
    Corpus::Keep
});
