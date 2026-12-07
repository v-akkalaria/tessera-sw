// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! [`HsmSessionManager`] for the Uno PAL.
//!
//! Mirrors the standard PAL's session model: a committed session is
//! stored as a vault key (`Session` for MBOR, `SessionEx` for promoted
//! TBOR sessions); a logical session slot in the partition's persistent
//! [`SessionStore`] maps to that vault key's physical [`HsmKeyId`].
//!
//! In-flight TBOR handshake (Pending) state is **also** held in the key
//! vault — `session_create_pending` stores the opaque handshake blob as
//! a session-scoped [`HsmVaultKeyKind::SessionExPending`] key, and
//! `session_promote` replaces it with the committed
//! [`HsmVaultKeyKind::SessionEx`] key. The session store's `pending_mask`
//! (the Uno `session_meta` region) tracks in-flight handshakes;
//! Pending eviction within a role's slot range is lowest-index-first.
//!
//! The vault-touching methods are `async` (the Uno vault drives GDMA);
//! the read-only probes (`session_pending_state`, `session_param_key`)
//! are synchronous.

use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmApiRevision;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmSessId;
use tsra_fw_hsm_pal_traits::HsmSessionManager;
use tsra_fw_hsm_pal_traits::HsmSessionRole;
use tsra_fw_hsm_pal_traits::HsmSessionState;
use tsra_fw_hsm_pal_traits::HsmSessionTransportDir;
use tsra_fw_hsm_pal_traits::HsmSessionTransportKey;
use tsra_fw_hsm_pal_traits::HsmVault;
use tsra_fw_hsm_pal_traits::HsmVaultKeyAttrs;
use tsra_fw_hsm_pal_traits::HsmVaultKeyKind;
use tsra_fw_hsm_pal_traits::SESSION_AUTH_BINDING_LEN;
use tsra_fw_hsm_pal_traits::SESSION_MASKING_KEY_LEN;
use tsra_fw_hsm_pal_traits::SESSION_PARAM_KEY_LEN;
use tsra_fw_hsm_pal_traits::SESSION_PENDING_BLOB_MAX;
use tsra_fw_hsm_pal_traits::SESSION_TRANSPORT_KEY_LEN;
use tsra_fw_hsm_pal_traits::SESSION_TRANSPORT_SALT_LEN;
use tsra_fw_hsm_pal_traits::SESSION_TRANSPORT_SECRET_LEN;
use tsra_fw_single_cell::SingleCell;
use tsra_fw_uno_drivers_part_store::NUM_PARTITIONS;
use tsra_fw_uno_drivers_part_store::PartStore;
use tsra_fw_uno_drivers_session_store::MAX_SESSIONS;
use tsra_fw_uno_drivers_session_store::SessionStore;

use crate::UnoHsmIo;
use crate::UnoHsmPal;

/// API-revision portion of the session blob (bytes).
const SESSION_API_REV_SIZE: usize = 8;

/// Masking-key portion of a **legacy MBOR `Session`** blob: AES-CBC-256
/// (32) + HMAC-SHA-384 (48) = 80 bytes (the `key_masking::cbc` key).
const SESSION_MASKING_KEY_SIZE: usize = 80;

/// `Session`-kind blob: `[api_rev(8) || masking_key(80)]` = 88 bytes.
const SESSION_BLOB_SIZE: usize = SESSION_API_REV_SIZE + SESSION_MASKING_KEY_SIZE;

/// Offset of `param_key`, after the format tag and selected API revision.
const SESSION_EX_PARAM_OFF: usize = SESSION_API_REV_SIZE + 4;
/// Offset of `masking_key` in a `SessionEx` blob.
const SESSION_EX_MASKING_OFF: usize = SESSION_EX_PARAM_OFF + SESSION_PARAM_KEY_LEN;
/// Offset of `auth_binding` in a `SessionEx` blob.
const SESSION_EX_AUTH_OFF: usize = SESSION_EX_MASKING_OFF + SESSION_MASKING_KEY_LEN;
/// Offset of the `h2m ‖ m2h` transport secrets in a `SessionEx` blob.
const SESSION_EX_KEYS_OFF: usize = SESSION_EX_AUTH_OFF + SESSION_AUTH_BINDING_LEN;

/// `SessionEx` blob: `internal_format_tag(8) ‖ selected_api_rev(4) ‖
/// param_key(32) ‖ masking_key(32) ‖ auth_binding(68) ‖ h2m(36) ‖ m2h(36)`
/// = 216 bytes. The SessionEx
/// masking key is the 32 B AES-256-GCM `key_masking::aead` key
/// ([`SESSION_MASKING_KEY_LEN`]), not the legacy 80 B cbc key.
const SESSION_EX_BLOB_SIZE: usize = SESSION_EX_KEYS_OFF + 2 * SESSION_TRANSPORT_SECRET_LEN;

/// Bits of an HSM→VM sequence number taken by the per-session message
/// count; the partition's transport epoch fills the top 16 bits.
const M2H_COUNT_BITS: u32 = 48;

/// Per-slot HSM→VM message counts. Volatile (DTCM): a warm reset that
/// keeps the sessions restarts them, and the partition's transport epoch,
/// bumped on that boot, keeps the resulting sequence numbers fresh.
static M2H_COUNTS: [[SingleCell<u64>; MAX_SESSIONS]; NUM_PARTITIONS] =
    [const { [const { SingleCell::new(0) }; MAX_SESSIONS] }; NUM_PARTITIONS];

/// The message-count cell of slot `id` in partition `pid`.
fn m2h_count(pid: u8, id: HsmSessId) -> HsmResult<&'static SingleCell<u64>> {
    M2H_COUNTS
        .get(usize::from(pid))
        .and_then(|slots| slots.get(usize::from(u16::from(id))))
        .ok_or(HsmError::SessionNotFound)
}

/// The nonce salt of transport key `key`: the first bytes of every nonce it
/// takes, drawn afresh by each session's handshake.
pub(crate) fn transport_salt(key: &HsmSessionTransportKey<'_>) -> [u8; SESSION_TRANSPORT_SALT_LEN] {
    let mut salt = [0; SESSION_TRANSPORT_SALT_LEN];
    salt.copy_from_slice(&key.nonce(0)[..SESSION_TRANSPORT_SALT_LEN]);
    salt
}

/// The rest of [`UnoHsmPal::check_opened_under`], once the vault has changed
/// since `io`'s session was last found: fails if `io` opened its request
/// under slot `id` and the H2m salt in `blob`, at `keys_off` with its key, is
/// not the one it found then; otherwise keeps the vault's generation for it.
#[cold]
#[inline(never)]
fn recheck_salt(io: &UnoHsmIo, id: HsmSessId, blob: &[u8], keys_off: usize) -> HsmResult<()> {
    let Some(opened) = crate::io::opened_under(io) else {
        return Ok(());
    };
    if opened.id != Some(id) {
        return Ok(());
    }
    let at = keys_off + SESSION_TRANSPORT_KEY_LEN;
    let now = blob
        .get(at..at + SESSION_TRANSPORT_SALT_LEN)
        .and_then(|s| <[u8; SESSION_TRANSPORT_SALT_LEN]>::try_from(s).ok());
    if now != Some(opened.salt) {
        return Err(HsmError::SessionNotFound);
    }
    crate::io::set_opened(io, id, opened.salt);
    Ok(())
}

impl UnoHsmPal {
    /// Fails if `io` opened its sealed request under slot `id` and the
    /// session now in it, whose `blob` holds its `h2m ‖ m2h` transport
    /// secrets at `keys_off`, is another one: a request authenticated under
    /// one session must not act on a session that has since taken its slot.
    /// Each handshake draws its own H2m salt, which tells the two apart; the
    /// salt is read again only once the vault has changed, as it must for a
    /// session to leave or take a slot.
    ///
    /// The accessors that act on a session check it. The HSM→VM sequence
    /// number is drawn only straight after its key, without yielding, and a
    /// Pending session is pinned by the partition lock from its request's
    /// open through its promotion.
    #[inline(always)]
    fn check_opened_under(
        &self,
        io: &UnoHsmIo,
        id: HsmSessId,
        blob: &[u8],
        keys_off: usize,
    ) -> HsmResult<()> {
        if crate::io::opened_unchanged(io) {
            return Ok(());
        }
        recheck_salt(io, id, blob, keys_off)
    }

    /// [`check_opened_under`](Self::check_opened_under) slot `id`'s session
    /// as it is now, for the accessors that do not otherwise read its blob.
    fn check_slot_opened_under(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<()> {
        if crate::io::opened_unchanged(io)
            || crate::io::opened_under(io).is_none_or(|opened| opened.id != Some(id))
        {
            return Ok(());
        }
        self.session_transport_key(io, id, HsmSessionTransportDir::H2m)
            .map(|_| ())
    }
}

impl HsmSessionManager for UnoHsmPal {
    async fn session_reopen_pending(
        &self,
        io: &UnoHsmIo,
        id: HsmSessId,
        state: &HsmDmaBuf,
    ) -> HsmResult<()> {
        let counter = m2h_count(u8::from(io.pid()), id)?;
        let mut table = SessionStore::partition(io.pid())?;
        table.validate_reopen_pending(id)?;
        let replaced = if matches!(table.state(id), HsmSessionState::Pending) {
            Some(table.pending_phys(id)?)
        } else {
            None
        };
        let physical_id = crate::vault::vault(io)
            .create(
                self,
                io,
                u8::from(io.pid()),
                state,
                HsmVaultKeyKind::SessionExPending,
                None,
                HsmVaultKeyAttrs::new().with_internal(true),
            )
            .await?;
        if let Err(err) = table.reopen_pending(id, physical_id) {
            crate::vault::vault(io)
                .delete(self, io, physical_id)
                .await?;
            return Err(err);
        }
        if let Some(old) = replaced {
            if let Err(err) = crate::vault::vault(io).delete(self, io, old).await {
                table.reopen_pending(id, old)?;
                crate::vault::vault(io)
                    .delete(self, io, physical_id)
                    .await?;
                return Err(err);
            }
        }
        counter.with(|c| *c = 0);
        Ok(())
    }

    fn session_recovery_binding(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<&[u8]> {
        SessionStore::partition(io.pid())?.recovery_binding(id)
    }

    fn session_set_recovery_binding(
        &self,
        io: &UnoHsmIo,
        id: HsmSessId,
        binding: &[u8],
    ) -> HsmResult<()> {
        SessionStore::partition(io.pid())?.set_recovery_binding(id, binding)
    }

    fn session_psk_changed(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<bool> {
        self.check_slot_opened_under(io, id)?;
        SessionStore::partition(io.pid())?.psk_changed(id)
    }

    fn session_set_auth_binding(
        &self,
        io: &UnoHsmIo,
        id: HsmSessId,
        binding: &HsmDmaBuf,
        changed: bool,
    ) -> HsmResult<()> {
        let mut table = SessionStore::partition(io.pid())?;
        if binding.len() != SESSION_AUTH_BINDING_LEN
            || !matches!(table.state(id), HsmSessionState::Active)
        {
            return Err(HsmError::InvalidArg);
        }
        let kid = table.physical_id(id)?;
        let mut vault = crate::vault::vault(io);
        let blob = vault.key(kid)?;
        if blob.len() != SESSION_EX_BLOB_SIZE {
            return Err(HsmError::InvalidPermissions);
        }
        self.check_opened_under(io, id, blob, SESSION_EX_KEYS_OFF)?;
        vault.update(kid, SESSION_EX_AUTH_OFF, binding)?;
        table.set_psk_changed(id, changed)
    }
    fn session_limit_reached(&self, io: &UnoHsmIo) -> bool {
        let Ok(table) = SessionStore::partition(io.pid()) else {
            return true;
        };
        table.limit_reached()
    }

    async fn session_create(
        &self,
        io: &UnoHsmIo,
        api_rev: &[u8],
        masking_key: &HsmDmaBuf,
        id: Option<HsmSessId>,
    ) -> HsmResult<HsmSessId> {
        if api_rev.len() != SESSION_API_REV_SIZE || masking_key.len() != SESSION_MASKING_KEY_SIZE {
            return Err(HsmError::InvalidArg);
        }
        // Held until the slot is (re)created, so on re-key no bulk key can be
        // registered for the old session between its key teardown and the
        // recreation.
        let _guard = self.fp_bulk_lock.lock().await;

        let table = SessionStore::partition(io.pid())?;

        // On re-key, only a slot awaiting renegotiation may be recreated:
        // `mark_all_needs_renego` already dropped its physical-id
        // indirection (the caller deleted the backing vault keys), so there
        // is nothing to tear down and `recreate` below simply installs the
        // fresh mapping. Reject every other state up front, before touching
        // any vault state: `recreate` refuses a non-renegotiating slot
        // anyway, and tearing down a live session's keys first would leave
        // its slot pointing at a deleted key, so a later close/flush could
        // never free it (leaking the slot). Mirrors the std PAL and the
        // reference firmware's `recreate_session`.
        if let Some(reopen_id) = id {
            table.validate_recreation(reopen_id)?;
        }

        // Build the 88-byte session blob in a DMA buffer:
        // [api_rev(8) || masking_key(80)].
        let blob = self.dma_alloc(io, SESSION_BLOB_SIZE)?;
        blob[..SESSION_API_REV_SIZE].copy_from_slice(api_rev);
        blob[SESSION_API_REV_SIZE..].copy_from_slice(masking_key);

        // Store as an internal session key; IO teardown scrubs the scratch copy.
        let attrs = HsmVaultKeyAttrs::new().with_internal(true);
        let created = {
            let mut v = crate::vault::vault(io);
            v.create(
                self,
                io,
                u8::from(io.pid()),
                blob,
                HsmVaultKeyKind::Session,
                None,
                attrs,
            )
            .await
        };
        let physical_id = created?;

        // Allocate (or re-map, on re-key) the logical session slot.
        let result = {
            let mut store = table;
            match id {
                None => store.create(physical_id),
                Some(reopen_id) => store.recreate(reopen_id, physical_id),
            }
        };

        // If the slot allocation fails, remove the just-stored vault key so
        // it does not leak.
        match result {
            Ok(sess_id) => Ok(sess_id),
            Err(e) => {
                let mut v = crate::vault::vault(io);
                let _ = v.delete(self, io, physical_id).await;
                Err(e)
            }
        }
    }

    async fn session_destroy(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<()> {
        // Hold the bulk-key lock until the slot is freed so a concurrent
        // bulk-key create for this session either finishes first (and is
        // deleted below) or observes the session as gone.
        let _guard = self.fp_bulk_lock.lock().await;
        self.check_slot_opened_under(io, id)?;

        let mut table = SessionStore::partition(io.pid())?;

        // A renegotiating slot has no live vault state: the partition reset
        // that flagged it (disable — e.g. the `CC.EN` clear an NVMe
        // Level-2 abort or firmware-crash recovery drives) already deleted
        // every session-blob key and dropped the physical-id indirection, so
        // resolving it would yield a stale id and the vault deletes below
        // would fail the close. Free the logical slot directly and report
        // success, mirroring the reference firmware's `CloseSessionCmd`
        // short-circuit on `needs_renegotiation`.
        if matches!(table.state(id), HsmSessionState::NeedsRenegotiation) {
            table.delete(id)?;
            return Ok(());
        }

        // Resolve the physical vault key id before any async work (drops the
        // session-store borrow before the awaits).
        let physical_id = table.physical_id(id)?;

        // Delete every session-scoped key bound to this logical session
        // (including any fast-path engine cleanup), then the session key
        // itself.
        crate::vault::delete_session_keys(self, io, id).await?;
        crate::vault::vault(io)
            .delete(self, io, physical_id)
            .await?;

        // Free the logical session slot.
        table.delete(id)?;
        Ok(())
    }

    /// Roll back a failed post-migration re-key (`ReopenSession`).
    ///
    /// Deletes the fresh masking-key vault entry that
    /// [`session_create`](Self::session_create) installed, then restores
    /// the slot to [`NeedsRenegotiation`](HsmSessionState::NeedsRenegotiation)
    /// (clearing its physical mapping), so neither the vault nor the slot
    /// leaks and the host can retry the reopen. Mirrors the reference
    /// firmware's `rollback_open_session` reopen branch.
    async fn session_rollback_reopen(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<()> {
        // Hold the bulk-key lock for the same reason as `session_destroy`.
        let _guard = self.fp_bulk_lock.lock().await;

        let mut table = SessionStore::partition(io.pid())?;

        // Resolve the physical vault key id the failed reopen installed
        // before the vault await; delete it, then restore the slot's
        // renegotiation state (zeroing its physical mapping).
        let physical_id = match table.state(id) {
            HsmSessionState::Pending => Some(table.pending_phys(id)?),
            HsmSessionState::Active => Some(table.physical_id(id)?),
            HsmSessionState::NeedsRenegotiation => None,
            _ => return Err(HsmError::SessionNotFound),
        };
        if let Some(physical_id) = physical_id {
            crate::vault::vault(io)
                .delete(self, io, physical_id)
                .await?;
        }
        table.rollback_recreation(id)?;
        Ok(())
    }

    fn session_state(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmSessionState {
        let Ok(table) = SessionStore::partition(io.pid()) else {
            return HsmSessionState::Invalid;
        };
        table.state(id)
    }

    async fn session_create_pending(
        &self,
        io: &UnoHsmIo,
        role: HsmSessionRole,
        handshake_state: &HsmDmaBuf,
    ) -> HsmResult<HsmSessId> {
        if handshake_state.is_empty() || handshake_state.len() > SESSION_PENDING_BLOB_MAX {
            return Err(HsmError::InvalidArg);
        }

        // Stash the opaque handshake blob as a session-scoped vault key.
        // The caller already owns it in a DMA buffer, so it is handed to
        // the vault directly — no intermediate copy.
        let attrs = HsmVaultKeyAttrs::new().with_internal(true);
        let physical_id = {
            let mut v = crate::vault::vault(io);
            v.create(
                self,
                io,
                u8::from(io.pid()),
                handshake_state,
                HsmVaultKeyKind::SessionExPending,
                None,
                attrs,
            )
            .await?
        };

        // Reserve the logical Pending slot; on eviction, delete the
        // abandoned handshake key. If slot reservation fails, remove the
        // just-stored key so it does not leak.
        let mut store = SessionStore::partition(io.pid())?;
        match store.create_pending(role, physical_id) {
            Ok((sess_id, evicted)) => {
                // Fresh transport keys: restart the message count.
                m2h_count(u8::from(io.pid()), sess_id)?.with(|c| *c = 0);
                if let Some(old) = evicted {
                    let mut v = crate::vault::vault(io);
                    let _ = v.delete(self, io, old).await;
                }
                Ok(sess_id)
            }
            Err(e) => {
                let mut v = crate::vault::vault(io);
                let _ = v.delete(self, io, physical_id).await;
                Err(e)
            }
        }
    }

    fn session_pending_state(
        &self,
        io: &UnoHsmIo,
        id: HsmSessId,
        out: Option<&mut HsmDmaBuf>,
    ) -> HsmResult<usize> {
        let table = SessionStore::partition(io.pid())?;
        let physical_id = table.pending_phys(id)?;
        let blob = self.vault_key(io, physical_id)?;
        let len = blob.len();
        match out {
            None => Ok(len),
            Some(buf) => {
                if buf.len() < len {
                    return Err(HsmError::InvalidArg);
                }
                buf[..len].copy_from_slice(blob);
                Ok(len)
            }
        }
    }

    fn session_api_revision(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<HsmApiRevision> {
        let table = SessionStore::partition(io.pid())?;
        let revision = match table.state(id) {
            HsmSessionState::Pending => {
                self.check_slot_opened_under(io, id)?;
                self.vault_key(io, table.pending_phys(id)?)?
                    .get(..4)
                    .ok_or(HsmError::InvalidArg)?
            }
            HsmSessionState::Active => {
                let blob = Self::session_key_static(io, table.physical_id(id)?)?;
                if blob.len() != SESSION_EX_BLOB_SIZE {
                    return Err(HsmError::InvalidPermissions);
                }
                self.check_opened_under(io, id, blob, SESSION_EX_KEYS_OFF)?;
                &blob[SESSION_API_REV_SIZE..SESSION_EX_PARAM_OFF]
            }
            _ => return Err(HsmError::SessionNotFound),
        };
        Ok(HsmApiRevision::new(
            u16::from_le_bytes([revision[0], revision[1]]),
            u16::from_le_bytes([revision[2], revision[3]]),
        ))
    }

    async fn session_promote(
        &self,
        io: &UnoHsmIo,
        id: HsmSessId,
        api_rev: &[u8],
        selected_api_rev: HsmApiRevision,
        param_key: &HsmDmaBuf,
        masking_key: &HsmDmaBuf,
        auth_binding: &HsmDmaBuf,
        h2m_secret: &HsmDmaBuf,
        m2h_secret: &HsmDmaBuf,
    ) -> HsmResult<()> {
        if api_rev.len() != SESSION_API_REV_SIZE
            || param_key.len() != SESSION_PARAM_KEY_LEN
            || masking_key.len() != SESSION_MASKING_KEY_LEN
            || auth_binding.len() != SESSION_AUTH_BINDING_LEN
            || h2m_secret.len() != SESSION_TRANSPORT_SECRET_LEN
            || m2h_secret.len() != SESSION_TRANSPORT_SECRET_LEN
        {
            return Err(HsmError::InvalidArg);
        }

        // Confirm the slot is Pending before doing any work.
        let mut store = SessionStore::partition(io.pid())?;
        if !matches!(store.state(id), HsmSessionState::Pending) {
            return Err(HsmError::SessionNotPending);
        }

        let blob = self.dma_alloc(io, SESSION_EX_BLOB_SIZE)?;
        let (head, keys) = blob.split_at_mut(SESSION_EX_KEYS_OFF);
        head[..SESSION_API_REV_SIZE].copy_from_slice(api_rev);
        head[SESSION_API_REV_SIZE..SESSION_API_REV_SIZE + 2]
            .copy_from_slice(&selected_api_rev.major.to_le_bytes());
        head[SESSION_API_REV_SIZE + 2..SESSION_EX_PARAM_OFF]
            .copy_from_slice(&selected_api_rev.minor.to_le_bytes());
        head[SESSION_EX_PARAM_OFF..SESSION_EX_MASKING_OFF].copy_from_slice(param_key);
        head[SESSION_EX_MASKING_OFF..SESSION_EX_AUTH_OFF].copy_from_slice(masking_key);
        head[SESSION_EX_AUTH_OFF..].copy_from_slice(auth_binding);
        let (h2m, m2h) = keys.split_at_mut(SESSION_TRANSPORT_SECRET_LEN);
        h2m.copy_from_slice(h2m_secret);
        m2h.copy_from_slice(m2h_secret);

        let attrs = HsmVaultKeyAttrs::new().with_internal(true);
        let physical_id = {
            let mut v = crate::vault::vault(io);
            v.create(
                self,
                io,
                u8::from(io.pid()),
                blob,
                HsmVaultKeyKind::SessionEx,
                None,
                attrs,
            )
            .await?
        };

        // Bind the slot to the committed SessionEx key. `promote` returns
        // the now-obsolete SessionExPending handshake key, which must be
        // deleted once SessionEx is established. Rollback of a
        // partially-applied promote is deferred to a future undo-log
        // framework.
        let old_pending = store.promote(id, physical_id)?;
        crate::vault::vault(io)
            .delete(self, io, old_pending)
            .await?;
        Ok(())
    }

    fn session_param_key(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<&HsmDmaBuf> {
        let table = SessionStore::partition(io.pid())?;
        let physical_id = table.physical_id(id)?;
        // The param_key is the 32-byte field following the 8-byte api_rev
        // in the committed SessionEx blob.
        let blob = self.vault_key(io, physical_id)?;
        // A committed SessionEx blob is always long enough to carry the
        // param_key; a short blob indicates vault corruption, not a caller
        // error — surface it as `InternalError` (matches the trait contract
        // and the std PAL).
        if blob.len() != SESSION_EX_BLOB_SIZE {
            return Err(HsmError::InvalidPermissions);
        }
        self.check_opened_under(io, id, blob, SESSION_EX_KEYS_OFF)?;
        Ok(blob
            .split_at(SESSION_EX_PARAM_OFF)
            .1
            .split_at(SESSION_PARAM_KEY_LEN)
            .0)
    }

    fn session_masking_key(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<&HsmDmaBuf> {
        let table = SessionStore::partition(io.pid())?;
        let physical_id = table.physical_id(id)?;
        let blob = Self::session_key_static(io, physical_id)?;
        self.check_opened_under(io, id, blob, SESSION_EX_KEYS_OFF)?;
        // The masking key follows `api_rev` in a legacy MBOR `Session`
        // blob (80 B `aes32 ‖ hmac48` cbc key), or `api_rev ‖ param_key`
        // in a `SessionEx` blob (32 B AES-256-GCM aead key); pick the
        // offset *and length* from the blob length so both schedules
        // work.  A blob of any other length indicates vault corruption, not a
        // caller error — surface it as `InternalError` (matches the trait
        // contract and the std PAL).
        let (offset, size) = match blob.len() {
            SESSION_BLOB_SIZE => (SESSION_API_REV_SIZE, SESSION_MASKING_KEY_SIZE),
            SESSION_EX_BLOB_SIZE => (SESSION_EX_MASKING_OFF, SESSION_MASKING_KEY_LEN),
            _ => return Err(HsmError::InternalError),
        };
        Ok(blob.split_at(offset).1.split_at(size).0)
    }

    fn session_auth_binding(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<&HsmDmaBuf> {
        let table = SessionStore::partition(io.pid())?;
        let blob = self.vault_key(io, table.physical_id(id)?)?;
        if blob.len() != SESSION_EX_BLOB_SIZE {
            return Err(HsmError::InvalidPermissions);
        }
        self.check_opened_under(io, id, blob, SESSION_EX_KEYS_OFF)?;
        Ok(blob
            .split_at(SESSION_EX_AUTH_OFF)
            .1
            .split_at(SESSION_AUTH_BINDING_LEN)
            .0)
    }

    /// Borrows a directional transport key and salt: from the tail of a
    /// Pending slot's `SessionExPending` handshake blob, or from an Active
    /// session's `SessionEx` blob.
    fn session_transport_key(
        &self,
        io: &UnoHsmIo,
        id: HsmSessId,
        dir: HsmSessionTransportDir,
    ) -> HsmResult<HsmSessionTransportKey<'_>> {
        let table = SessionStore::partition(io.pid())?;
        let (blob, keys_off) = match table.state(id) {
            HsmSessionState::Pending => {
                let blob = self.vault_key(io, table.pending_phys(id)?)?;
                let off = blob
                    .len()
                    .checked_sub(2 * SESSION_TRANSPORT_SECRET_LEN)
                    .ok_or(HsmError::InvalidPermissions)?;
                (blob, off)
            }
            HsmSessionState::Active => {
                let blob = Self::session_key_static(io, table.physical_id(id)?)?;
                if blob.len() != SESSION_EX_BLOB_SIZE {
                    return Err(HsmError::InvalidPermissions);
                }
                (blob, SESSION_EX_KEYS_OFF)
            }
            _ => return Err(HsmError::SessionNotFound),
        };
        self.check_opened_under(io, id, blob, keys_off)?;
        let offset = match dir {
            HsmSessionTransportDir::H2m => keys_off,
            HsmSessionTransportDir::M2h => keys_off + SESSION_TRANSPORT_SECRET_LEN,
        };
        HsmSessionTransportKey::new(
            blob.split_at(offset)
                .1
                .split_at(SESSION_TRANSPORT_SECRET_LEN)
                .0,
        )
    }

    /// `epoch(16) ‖ count(48)`: the partition's transport epoch and the
    /// slot's message count, which fails rather than wrapping.
    fn session_transport_next_seq(&self, io: &UnoHsmIo, id: HsmSessId) -> HsmResult<u64> {
        let table = SessionStore::partition(io.pid())?;
        if !matches!(
            table.state(id),
            HsmSessionState::Pending | HsmSessionState::Active
        ) {
            return Err(HsmError::SessionNotFound);
        }
        let epoch = PartStore::partition(io.pid())?
            .transport_epoch()
            .ok_or(HsmError::SessionTransportError)?;
        let count = m2h_count(u8::from(io.pid()), id)?.with(|c| {
            let count = *c;
            if count >> M2H_COUNT_BITS != 0 {
                return Err(HsmError::SessionTransportError);
            }
            *c = count + 1;
            Ok(count)
        })?;
        Ok(u64::from(epoch) << M2H_COUNT_BITS | count)
    }
}
