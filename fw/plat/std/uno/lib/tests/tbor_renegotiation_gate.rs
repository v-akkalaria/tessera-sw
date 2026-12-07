// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

// Drives the real Uno IO pipeline (`Hsm::handle_io`, with a real
// `StdHsmPal`) to check that a session marked `NeedsRenegotiation` by a
// live migration is rejected with `SessionNeedsRenegotiation` *before*
// any stale-session check (API-revision cross-check, CU auth-binding
// validation) can misreport `UnsupportedRevision` or
// `SessionAuthFailure` instead.
//
// A live migration (`StdHsmPal::part_migrate_internal`) marks every
// surviving session `NeedsRenegotiation` without wiping its slot, so the
// session's captured API revision and auth binding still reflect
// pre-migration state. If the renegotiation guard were missing, or
// placed after those checks, a stale session would misreport
// `UnsupportedRevision` or `SessionAuthFailure` instead of
// `SessionNeedsRenegotiation`.
//
// Note on which guard actually fires: on the Uno platform, every sealed
// TBOR SQE (`InSession` or `Close`) is intercepted by
// `tsra_fw_hsm_io::sealed::sealed_open`'s own, *unconditional*
// `NeedsRenegotiation` check — run during transport decryption, before
// the request is even parsed for its opcode — which has no
// `SESSION_CLOSE` exemption. This means `ddi::tbor::dispatch`'s own
// `is_renego` guard (with its `SESSION_CLOSE` exemption) can only ever
// be reached here if `sealed_open` lets the request through, which does
// not happen for a `NeedsRenegotiation` session on this platform. So this
// test exercises the pipeline's overall, externally observable
// precedence (both gates agree on non-close ops), not `dispatch`'s own
// code path in isolation, and it also pins down the current
// `SESSION_CLOSE` behavior: closing a `NeedsRenegotiation` session is
// *not* currently exempt end-to-end on Uno, because `sealed_open` runs
// first and rejects it regardless of opcode. That gap is tracked
// separately and intentionally left alone here to avoid mixing an
// unrelated `sealed_open` behavior change into this regression test.

use tsra_crypto::*;
use tsra_fw_ddi_tbor_types as types;
use tsra_fw_hsm_core::Hsm;
use tsra_fw_hsm_io::sealed::SessionTransportBinding;
use tsra_fw_hsm_io::CmdDword;
use tsra_fw_hsm_io::Cqe;
use tsra_fw_hsm_io::HostStatus;
use tsra_fw_hsm_io::SessionFlags;
use tsra_fw_hsm_io::SqeBuilder;
use tsra_fw_hsm_io::CQE_DWORDS;
use tsra_fw_hsm_io::OP_TBOR;
use tsra_fw_hsm_io::SQE_DWORDS;
use tsra_fw_hsm_pal_std_uno::HsmIoRequest;
use tsra_fw_hsm_pal_std_uno::HsmPartId;
use tsra_fw_hsm_pal_std_uno::StdHsmPal;
use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmApiRevision;
use tsra_fw_hsm_pal_traits::HsmIoController;
use tsra_fw_hsm_pal_traits::HsmSessCtrl;
use tsra_fw_hsm_pal_traits::HsmSessId;
use tsra_fw_hsm_pal_traits::HsmSessionManager;
use tsra_fw_hsm_pal_traits::HsmSessionRole;
use tsra_fw_hsm_pal_traits::HsmSessionState;
use tsra_fw_hsm_pal_traits::APP_ID_LEN;
use tsra_fw_hsm_pal_traits::SESSION_AUTH_BINDING_LEN;
use tsra_fw_hsm_pal_traits::SESSION_TRANSPORT_IV_LEN;
use tsra_fw_hsm_pal_traits::SESSION_TRANSPORT_KEY_LEN;
use tsra_fw_hsm_pal_traits::SESSION_TRANSPORT_SALT_LEN;
use tsra_fw_hsm_pal_traits::SESSION_TRANSPORT_SECRET_LEN;

/// Core's crate-private `SessionCtrl::InSession` session-control value.
const SESSION_CTRL_IN_SESSION: u8 = 3;

/// Core's crate-private `SessionCtrl::Close` session-control value.
const SESSION_CTRL_CLOSE: u8 = 2;

/// VM→HSM transport key of every session this test installs.
const H2M_KEY: [u8; SESSION_TRANSPORT_KEY_LEN] = [0x11; SESSION_TRANSPORT_KEY_LEN];

/// VM→HSM nonce salt of every session this test installs.
const H2M_SALT: [u8; SESSION_TRANSPORT_SALT_LEN] = [0x5a; SESSION_TRANSPORT_SALT_LEN];

#[repr(align(4096))]
struct HostPage([u8; 4096]);

/// Installs an Active session with transport key/salt [`H2M_KEY`]/[`H2M_SALT`]
/// and the given `role`/`api_rev`, authenticated against the partition's
/// *current* PSK for `role`. Mirrors `key_report_credentials.rs`'s
/// `install_session`, but lets the caller pick the selected API revision —
/// used to construct a session whose captured revision is stale relative
/// to the only header value this PAL's `validate_api_rev` accepts, (1, 1).
async fn install_session(
    pal: &StdHsmPal,
    io: &<StdHsmPal as tsra_fw_hsm_pal_traits::HsmIoTypes>::Io,
    role: HsmSessionRole,
    api_rev: HsmApiRevision,
) -> HsmSessId {
    let blank = pal.dma_alloc(io, 1).expect("handshake state");
    let id = pal
        .session_create_pending(io, role, blank)
        .await
        .expect("pending session");
    let key = |fill: u8, len: usize| {
        let buf = pal.dma_alloc(io, len).expect("session key");
        buf.fill(fill);
        &*buf
    };
    let h2m = pal
        .dma_alloc(io, SESSION_TRANSPORT_SECRET_LEN)
        .expect("h2m");
    let (h2m_key, h2m_salt) = h2m.split_at_mut(SESSION_TRANSPORT_KEY_LEN);
    h2m_key.copy_from_slice(&H2M_KEY);
    h2m_salt.copy_from_slice(&H2M_SALT);
    let psk = tsra_fw_hsm_core::part_state::part_psk(
        pal,
        io,
        u8::from(role == HsmSessionRole::CryptoUser),
    )
    .expect("current partition credential");
    let binding = pal
        .dma_alloc(io, SESSION_AUTH_BINDING_LEN)
        .expect("binding");
    binding[..4].copy_from_slice(&u32::from(role == HsmSessionRole::CryptoUser).to_le_bytes());
    binding[4..4 + APP_ID_LEN].copy_from_slice(&psk[..APP_ID_LEN]);
    HashAlgo::sha384()
        .hash(psk, Some(&mut binding[4 + APP_ID_LEN..]))
        .expect("credential digest");
    pal.session_promote(
        io,
        id,
        &[0; 8],
        api_rev,
        key(0x22, 32),
        key(0x33, 32),
        binding,
        h2m,
        key(0x44, SESSION_TRANSPORT_SECRET_LEN),
    )
    .await
    .expect("promote session");
    id
}

/// Seals `msg` into `out` as an Uno transport frame bound to `ctrl`
/// (`ct ‖ iv ‖ tag`, block-padded, request-bound AAD, `iv = salt ‖ seq`),
/// returning the frame length.
fn seal_frame(
    msg: &[u8],
    session: HsmSessId,
    ctrl: HsmSessCtrl,
    seq: u64,
    out: &mut [u8],
) -> usize {
    let pt_len = (msg.len() + 1).next_multiple_of(16);
    let mut pt = vec![0u8; pt_len];
    pt[..msg.len()].copy_from_slice(msg);
    pt[pt_len - 1] = (pt_len - 1 - msg.len()) as u8;
    let mut iv = [0u8; SESSION_TRANSPORT_IV_LEN];
    iv[..SESSION_TRANSPORT_SALT_LEN].copy_from_slice(&H2M_SALT);
    iv[SESSION_TRANSPORT_SALT_LEN..].copy_from_slice(&seq.to_be_bytes());
    let key = AesKey::from_bytes(&H2M_KEY).expect("transport key");
    let aad = SessionTransportBinding::uno(u16::from(session), ctrl, iv)
        .expect("request binding")
        .aad(false);
    let mut algo = AesGcmAlgo::for_encrypt(&iv, Some(&aad)).expect("gcm");
    algo.encrypt(&key, &pt, Some(&mut out[..pt_len]))
        .expect("seal");
    out[pt_len..pt_len + iv.len()].copy_from_slice(&iv);
    let tag = algo.tag();
    out[pt_len + iv.len()..pt_len + iv.len() + tag.len()].copy_from_slice(tag);
    pt_len + iv.len() + tag.len()
}

/// Submits a sealed in-session (or close) TBOR frame and returns the raw
/// CQE completion status.
///
/// This intentionally does *not* decrypt/parse a response body: every
/// status this test asserts on (success, or `SessionNeedsRenegotiation`)
/// is fully determined by the CQE status alone — see the module doc
/// comment for why `SessionNeedsRenegotiation` always arrives as a raw
/// CQE status here, never as a sealed TBOR response body.
async fn submit(
    hsm: &Hsm<StdHsmPal>,
    tx: &async_channel::Sender<HsmIoRequest>,
    session: HsmSessId,
    ctrl: HsmSessCtrl,
    request_len: usize,
    request: &HostPage,
) -> u16 {
    let wire_ctrl = match ctrl {
        HsmSessCtrl::Close => SESSION_CTRL_CLOSE,
        HsmSessCtrl::InSession => SESSION_CTRL_IN_SESSION,
        _ => unreachable!("test only submits Close/InSession frames"),
    };
    let mut response = HostPage([0xA5; 4096]);
    let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
    tx.send(HsmIoRequest::cmd(
        HsmPartId::from(0u8),
        0,
        0,
        SqeBuilder::new()
            .cmd(CmdDword::new().with_op(OP_TBOR))
            .buf_lens(request_len as u32, 4096)
            .src_prp1(request.0.as_ptr() as u64)
            .dst_prp1(response.0.as_mut_ptr() as u64)
            .session_flags(SessionFlags::new().with_ctrl(wire_ctrl).with_id_valid(true))
            .session_id(u16::from(session))
            .build(),
        reply_tx,
    ))
    .await
    .expect("TBOR IO");
    let io = hsm.pal().poll_io().await.expect("poll TBOR IO");
    hsm.handle_io(io).await;
    let mut raw = reply_rx.await.expect("TBOR completion");
    let cqe = Cqe::try_from(&mut raw[..CQE_DWORDS]).expect("CQE");
    cqe.status()
}

/// Builds a minimal (trivially empty) sealed `KeyReport` request for
/// `session`, suitable for exercising dispatch's pre-handler gating —
/// the body fields are never reached when the gate rejects the request.
fn key_report_request(session: HsmSessId, seq: u64, out: &mut HostPage) -> usize {
    let mut msg = [0u8; 256];
    let msg_len = types::TborKeyReportReq::encode(&mut msg, (1, 1))
        .expect("encode")
        .session_id(u16::from(session).into())
        .expect("session id")
        .masked_key(&[])
        .expect("masked key")
        .report_data(&[0; types::KEY_REPORT_DATA_LEN])
        .expect("report data")
        .auth_envelope(&[])
        .expect("auth envelope")
        .finish()
        .len();
    seal_frame(
        &msg[..msg_len],
        session,
        HsmSessCtrl::InSession,
        seq,
        &mut out.0,
    )
}

#[test]
fn renego_guard_precedes_stale_checks() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime")
                .block_on(check_renego_guard_precedence());
        })
        .expect("test thread")
        .join()
        .expect("test result");
}

async fn check_renego_guard_precedence() {
    let (tx, rx) = async_channel::bounded(1);
    let hsm = Hsm::new(StdHsmPal::new(rx, tokio::runtime::Handle::current()));
    hsm.pal()
        .part_alloc_internal(0, 1)
        .await
        .expect("partition");
    hsm.pal().part_enable_internal(0).await.expect("enable");
    let (reply_tx, _) = tokio::sync::oneshot::channel();
    tx.send(HsmIoRequest::cmd(
        HsmPartId::from(0u8),
        0,
        0,
        [0; SQE_DWORDS],
        reply_tx,
    ))
    .await
    .expect("control IO");
    let control_io = hsm.pal().poll_io().await.expect("control IO");

    // This PAL's `validate_api_rev` only ever accepts a (1, 1) request
    // header, so a genuinely stale *selected* revision can't arise from
    // the real handshake protocol here. Installing the session with a
    // deliberately different stored revision ((1, 0), still within the
    // PAL's advertised min/max) exercises the dispatch ordering directly:
    // if the renego guard didn't run first, the (1, 1) header below would
    // mismatch the stored (1, 0) and dispatch would report
    // `UnsupportedRevision` instead.
    let co_session = install_session(
        hsm.pal(),
        &control_io,
        HsmSessionRole::CryptoOfficer,
        HsmApiRevision::new(1, 0),
    )
    .await;

    // The CU session is installed against the partition's current
    // (default) PSK, then its bound credential is rotated via a real
    // `PskChange` so its captured auth binding reflects the *new*,
    // non-default PSK digest — matching production state right before a
    // migration.
    let cu_session = install_session(
        hsm.pal(),
        &control_io,
        HsmSessionRole::CryptoUser,
        HsmApiRevision::new(1, 1),
    )
    .await;
    {
        let aad = types::build_psk_change_aad(u16::from(cu_session));
        let key = AesKey::from_bytes(&[0x22; 32]).expect("parameter key");
        let alg = aead_envelope::AeadAlg::AesGcm256;
        let mut envelope = [0; types::PSK_CHANGE_ENVELOPE_LEN];
        aead_envelope::seal(
            alg,
            &key,
            &vec![0x66; alg.iv_len()],
            &aad,
            &[0xC9; 32],
            Some(&mut envelope),
        )
        .expect("PSK envelope");
        let mut msg = [0; 512];
        let msg_len = types::TborPskChangeReq::encode(&mut msg, (1, 1))
            .expect("encode")
            .session_id(u16::from(cu_session).into())
            .expect("session id")
            .psk_envelope(&envelope)
            .expect("PSK envelope")
            .finish()
            .len();
        let mut request = HostPage([0; 4096]);
        let request_len = seal_frame(
            &msg[..msg_len],
            cu_session,
            HsmSessCtrl::InSession,
            0,
            &mut request.0,
        );
        let status = submit(
            &hsm,
            &tx,
            cu_session,
            HsmSessCtrl::InSession,
            request_len,
            &request,
        )
        .await;
        assert_eq!(status, 0, "PSK rotation must succeed before migration");
    }

    // A live migration marks every surviving session `NeedsRenegotiation`
    // and resets the partition's PSKs to their defaults — so the CU
    // session's just-rotated binding no longer matches the (now default)
    // current credential.
    hsm.pal()
        .part_migrate_internal(0)
        .await
        .expect("live migration");
    assert!(
        matches!(
            hsm.pal().session_state(&control_io, co_session),
            HsmSessionState::NeedsRenegotiation
        ),
        "CO session must survive migration as NeedsRenegotiation"
    );
    assert!(
        matches!(
            hsm.pal().session_state(&control_io, cu_session),
            HsmSessionState::NeedsRenegotiation
        ),
        "CU session must survive migration as NeedsRenegotiation"
    );

    // Both in-session requests use header (1, 1) — the only value this
    // PAL's global `validate_api_rev` accepts at all.
    let mut request = HostPage([0; 4096]);
    let request_len = key_report_request(co_session, 0, &mut request);
    let status = submit(
        &hsm,
        &tx,
        co_session,
        HsmSessCtrl::InSession,
        request_len,
        &request,
    )
    .await;
    assert_eq!(
        status,
        HostStatus::SESSION_NEEDS_RENEGOTIATION,
        "renego guard must take precedence over the stale API-revision cross-check"
    );

    let mut request = HostPage([0; 4096]);
    let request_len = key_report_request(cu_session, 0, &mut request);
    let status = submit(
        &hsm,
        &tx,
        cu_session,
        HsmSessCtrl::InSession,
        request_len,
        &request,
    )
    .await;
    assert_eq!(
        status,
        HostStatus::SESSION_NEEDS_RENEGOTIATION,
        "renego guard must take precedence over the CU auth-binding validation"
    );

    // `SESSION_CLOSE` on a `NeedsRenegotiation` session: this is where
    // `ddi::tbor::dispatch`'s guard *would* exempt the request, but on
    // Uno `sealed_open`'s earlier, opcode-unaware transport-layer check
    // (see the module doc comment) rejects it first, the same as any
    // other in-session op. This assertion pins down that *current*,
    // end-to-end behavior so a change to either gate shows up here; it
    // is not a statement that this is the desired final behavior.
    let mut msg = [0u8; 64];
    let msg_len = types::TborSessionCloseReq::encode(&mut msg, (1, 1))
        .expect("encode")
        .session_id(u16::from(co_session).into())
        .expect("session id")
        .finish()
        .len();
    let mut request = HostPage([0; 4096]);
    let request_len = seal_frame(
        &msg[..msg_len],
        co_session,
        HsmSessCtrl::Close,
        0,
        &mut request.0,
    );
    let status = submit(
        &hsm,
        &tx,
        co_session,
        HsmSessCtrl::Close,
        request_len,
        &request,
    )
    .await;
    assert_eq!(
        status,
        HostStatus::SESSION_NEEDS_RENEGOTIATION,
        "SESSION_CLOSE on a NeedsRenegotiation session is currently rejected end-to-end \
         on Uno by sealed_open's opcode-unaware transport check, not by dispatch's own \
         (exempting) guard; see the module doc comment"
    );
    assert!(
        matches!(
            hsm.pal().session_state(&control_io, co_session),
            HsmSessionState::NeedsRenegotiation
        ),
        "the rejected SessionClose must not have torn the slot down"
    );

    hsm.pal()
        .session_destroy(&control_io, co_session)
        .await
        .expect("destroy CO session");
    hsm.pal()
        .session_destroy(&control_io, cu_session)
        .await
        .expect("destroy CU session");
    hsm.pal()
        .drop_io(control_io)
        .await
        .expect("drop control IO");
}
