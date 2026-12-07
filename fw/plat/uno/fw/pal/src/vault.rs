// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! [`HsmVault`] implementation for the Uno PAL.
//!
//! Key material lives in the GSRAM key-vault region. The platform-agnostic
//! allocator and key logic live in the [`KeyVault`] crate; the GSRAM table
//! layout and access live in the
//! [`VaultStorage`](tsra_fw_uno_drivers_vault::VaultStorage) driver. This
//! module just wires the async [`HsmVault`] trait methods to a per-call
//! [`KeyVault`] over that storage, using the PAL's own GDMA controller for
//! large-key copy/zeroize.
//!
//! All state is in GSRAM, so a [`KeyVault`] is constructed per call over a
//! lightweight [`VaultStorage`](tsra_fw_uno_drivers_vault::VaultStorage)
//! handle that carries only the calling partition's resource mask.  The
//! fast-path bulk-key slot bitmap is in GSRAM too
//! ([`FpSlotMap`](tsra_fw_uno_drivers_vault::FpSlotMap)); the only
//! PAL-resident state is the lock that serializes bulk-key registration
//! against teardown.
//!
//! [`HsmVault::vault_key_create`] runs the pairwise consistency test of the
//! partition's unwrapping key when `EstablishCredential` restores it from its
//! masked backup (see [`crate::unwrapping_key`]).
//!
//! Bulk (AES-GCM / XTS) keys are created through
//! [`HsmBulkCrypto`](tsra_fw_hsm_pal_traits::HsmBulkCrypto) (see
//! [`crate::bulk`]); [`HsmVault::vault_key_create`] refuses bulk kinds.
//! Where their material lives depends on the build:
//!
//! - **default** — the HSM core runs bulk crypto itself, so a bulk key is
//!   an ordinary vault entry holding its AES-256 material.
//! - **`bulk_crypto`** — the fast-path cores run the firmware that hosts
//!   the bulk-crypto engine; the key is registered with that engine over
//!   IPC and the vault keeps only its 2-byte handle.  The engine paths
//!   below exist only in this build: the PQC fast-path firmware never
//!   answers bulk-key messages.
//!
//! Following the reference firmware, the SDK `meta` (key label) is not
//! stored (see the [`KeyVault`] crate docs).

#![allow(unsafe_code)]

use core::cell::Cell;

use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmIo;
use tsra_fw_hsm_pal_traits::HsmKeyId;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmSessId;
use tsra_fw_hsm_pal_traits::HsmSessionManager;
use tsra_fw_hsm_pal_traits::HsmSessionState;
use tsra_fw_hsm_pal_traits::HsmVault;
use tsra_fw_hsm_pal_traits::HsmVaultKeyAttrs;
use tsra_fw_hsm_pal_traits::HsmVaultKeyKind;
use tsra_fw_hsm_pal_traits::HsmVaultPct;
use tsra_fw_uno_drivers_part_store::PartStore;
use tsra_fw_uno_drivers_vault::VaultStorage;
use tsra_fw_uno_key_vault::KeyVault;
use tsra_fw_uno_reg_soc::io_gsram::IO_SQ_COUNT;
use zerocopy::FromBytes;
use zerocopy::IntoBytes;
use zeroize::Zeroizing;

use crate::UnoHsmIo;
use crate::UnoHsmPal;

#[inline]
pub(crate) fn vault(io: &UnoHsmIo) -> KeyVault<VaultStorage> {
    // Out-of-range partitions own no tables (empty mask → no storage).
    let res_mask = PartStore::partition(io.pid()).map_or(0, |p| p.res_mask());
    KeyVault::new(VaultStorage::new(res_mask))
}

/// A [`vault`] view for reaching key `key_id` alone: of the partition's
/// resource mask it reads only the word covering the key's table, as the
/// part store sits in GSRAM, read uncached.
fn vault_for_key(io: &UnoHsmIo, key_id: HsmKeyId) -> KeyVault<VaultStorage> {
    let word = KeyVault::<VaultStorage>::key_table(key_id) / 32;
    let bits = PartStore::partition(io.pid()).map_or(0, |p| p.res_mask_word(word));
    KeyVault::new(VaultStorage::with_mask_word(word, bits))
}

/// Where a lookup found a key's blob, with the vault generation it was
/// found at and the session the key is bound to, if any.
#[derive(Clone, Copy)]
struct KeyLocation {
    key_id: HsmKeyId,
    generation: u32,
    session: Option<u16>,
    blob: &'static HsmDmaBuf,
}

/// Per host IO slot, where its IO found its session's key (see
/// [`session_key_static`](UnoHsmPal::session_key_static)); cleared when the
/// slot takes a new IO, so only an IO's own lookups share it. A static
/// rather than a field of the PAL, so the compiler sees that a lookup
/// writes nothing else.
struct SessionKeys([Cell<Option<KeyLocation>>; IO_SQ_COUNT as usize]);

// SAFETY: single-core firmware with cooperative scheduling; only the
// executor's tasks and run loop use it (no interrupt handler does), and no
// reference into it outlives a lookup.
unsafe impl Sync for SessionKeys {}

static SESSION_KEYS: SessionKeys = SessionKeys([const { Cell::new(None) }; IO_SQ_COUNT as usize]);

/// Forgets where host IO slot `index`'s last IO found its session's key.
#[inline(always)]
pub(crate) fn forget_session_key(index: usize) {
    if let Some(cell) = SESSION_KEYS.0.get(index) {
        cell.set(None);
    }
}

/// Whether the IO's partition owns the table of key `key_id`, as
/// [`vault_for_key`] would find it.
#[inline(always)]
fn owns_key_table(io: &UnoHsmIo, key_id: HsmKeyId) -> bool {
    let table = KeyVault::<VaultStorage>::key_table(key_id);
    let bits = PartStore::partition(io.pid()).map_or(0, |p| p.res_mask_word(table / 32));
    VaultStorage::owns_table(table, bits)
}

/// Build a `'static` [`HsmDmaBuf`] over a key's blob location in GSRAM.
///
/// `(table, off, len)` must come from `KeyVault::key_location` or
/// `key_location_present`, which validate that the range lies inside that
/// table's blob region.  The region is `'static` GSRAM, so the reference
/// outlives the transient [`KeyVault`] the location was read from.
#[inline]
fn blob_ref(table: usize, off: usize, len: usize) -> &'static HsmDmaBuf {
    let addr = VaultStorage::blob_addr(table) + off;
    // SAFETY: the caller's `key_location{,_present}` validated that
    // `addr..addr+len` lies within that table's 'static GSRAM blob region.
    unsafe { HsmDmaBuf::from_raw(core::slice::from_raw_parts(addr as *const u8, len)) }
}

/// A bulk key's material, for a bulk IO.
///
/// Checks that `bulk_id` names a live key of one of the `accept` kinds and, for
/// a session-bound key, that `session_id` (from the bulk submission entry)
/// is the session it is bound to.
///
/// # Errors
/// - [`HsmError::KeyNotFound`] — no such key.
/// - [`HsmError::InvalidKeyType`] — wrong kind.
/// - [`HsmError::SessionNotFound`] — session mismatch.
#[cfg(not(feature = "bulk_crypto"))]
pub(crate) fn bulk_vault_key(
    io: &UnoHsmIo,
    bulk_id: u32,
    session_id: u16,
    accept: &[HsmVaultKeyKind],
) -> HsmResult<(&'static HsmDmaBuf, HsmVaultKeyKind)> {
    let key_id = HsmKeyId::from(u16::try_from(bulk_id).map_err(|_| HsmError::KeyNotFound)?);
    let v = vault(io);
    let kind = v.key_kind(key_id)?;
    if !accept.contains(&kind) {
        return Err(HsmError::InvalidKeyType);
    }
    if v.key_session(key_id)?
        .is_some_and(|bound| bound != session_id)
    {
        return Err(HsmError::SessionNotFound);
    }
    let (table, off, len) = v.key_location(key_id)?;
    Ok((blob_ref(table, off, len), kind))
}

impl UnoHsmPal {
    /// Reject cross-session access to a `Session`-scoped key with
    /// [`HsmError::KeyNotFound`]; partition-scoped keys are unaffected.
    fn enforce_session_key_isolation(&self, io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<()> {
        Self::check_key_session(io, vault(io).key_session(key_id)?)
    }

    /// [`vault_key`](HsmVault::vault_key), as a `'static` view.
    #[inline]
    pub(crate) fn vault_key_static(
        io: &UnoHsmIo,
        key_id: HsmKeyId,
    ) -> HsmResult<&'static HsmDmaBuf> {
        Self::locate_key(io, key_id).map(|found| found.blob)
    }

    /// [`vault_key_static`](Self::vault_key_static) for the key of the
    /// session of the IO in host IO slot `io.index()`.
    ///
    /// The key's entry sits in GSRAM, read uncached, and a sealed IO looks
    /// up its session's key three times (to open its request, check its API
    /// revision, and seal its response). So the slot keeps where the IO's
    /// first lookup found the key, and a later lookup takes it from there
    /// while the vault is unwritten since, checking again that the IO's
    /// partition owns the key's table and may use a key bound to a session,
    /// as reading the entry would. Only the IO's own lookups share it, so it
    /// saves as much however many partitions and sessions there are. That
    /// check is inlined; the lookup that reads the entry is not.
    #[inline(always)]
    pub(crate) fn session_key_static(
        io: &UnoHsmIo,
        key_id: HsmKeyId,
    ) -> HsmResult<&'static HsmDmaBuf> {
        let Some(cell) = SESSION_KEYS.0.get(usize::from(io.index())) else {
            return Self::vault_key_static(io, key_id);
        };
        if let Some(found) = cell.get()
            && found.key_id == key_id
            && found.generation == VaultStorage::generation()
            && owns_key_table(io, key_id)
        {
            Self::check_key_session(io, found.session)?;
            return Ok(found.blob);
        }
        let found = Self::locate_key(io, key_id)?;
        cell.set(Some(found));
        Ok(found.blob)
    }

    /// Reads key `key_id`'s entry: where its blob is at the vault's current
    /// generation, once the IO may use the key.
    #[inline(never)]
    fn locate_key(io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<KeyLocation> {
        let generation = VaultStorage::generation();
        // One vault view and one entry read serve both the isolation check
        // and the location.
        let ((table, off, len), session) =
            vault_for_key(io, key_id).key_location_and_session(key_id)?;
        Self::check_key_session(io, session)?;
        Ok(KeyLocation {
            key_id,
            generation,
            session,
            blob: blob_ref(table, off, len),
        })
    }

    /// The isolation check of
    /// [`enforce_session_key_isolation`](Self::enforce_session_key_isolation)
    /// on a key's already-read session binding.
    #[inline(always)]
    fn check_key_session(io: &UnoHsmIo, bound: Option<u16>) -> HsmResult<()> {
        let Some(bound) = bound else {
            return Ok(());
        };
        if io.sqe().session_id() == Some(bound) {
            Ok(())
        } else {
            Err(HsmError::KeyNotFound)
        }
    }
}

impl HsmVault for UnoHsmPal {
    async fn vault_key_create(
        &self,
        io: &UnoHsmIo,
        key: &HsmDmaBuf,
        kind: HsmVaultKeyKind,
        session_id: Option<HsmSessId>,
        attrs: HsmVaultKeyAttrs,
        pct: HsmVaultPct,
    ) -> HsmResult<HsmKeyId> {
        // Bulk keys are created through `HsmBulkCrypto::bulk_key_create`.
        if is_bulk_kind(kind) {
            return Err(HsmError::InvalidKeyType);
        }
        // The partition's unwrapping key, restored from its masked backup or
        // installed by the `RawKeyImport` test hook, gets its pairwise
        // consistency test before it's stored. A key that fails sends the
        // module to the FIPS error state.
        let unwrapping = crate::unwrapping_key::is_unwrapping_key(kind, attrs);
        if unwrapping != (pct == HsmVaultPct::UnwrappingKey) || (unwrapping && session_id.is_some())
        {
            return Err(HsmError::InvalidArg);
        }
        if pct == HsmVaultPct::UnwrappingKey && !self.unwrapping_key_pct(io, key).await? {
            tsra_fw_uno_fault::enter_error_state(HsmError::PctValidationUnwrappingKeyFailed);
        }
        let app_id = u8::from(io.pid());
        let session = session_id.map(u16::from);
        let mut v = vault(io);
        v.create(self, io, app_id, key, kind, session, attrs).await
    }

    // Without `bulk_crypto` the engine path below is compiled out; see the
    // early return.
    #[cfg_attr(not(feature = "bulk_crypto"), allow(unreachable_code))]
    async fn vault_key_delete(&self, io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<()> {
        // Serialized against bulk-key creation and session teardown (see
        // `UnoHsmPal::fp_bulk_lock`).
        let _guard = self.fp_bulk_lock.lock().await;

        // Disabled-aware classification: the undo-log commit deletes a
        // soft-deleted (disabled) key, which the live-entry lookups hide.
        let entry = vault(io).key_entry(key_id)?;

        // Non-bulk keys live entirely in the vault; delete directly.
        if !is_bulk_kind(entry.kind()) {
            return vault(io).delete(self, io, key_id).await;
        }

        // Without `bulk_crypto` a bulk key is an ordinary vault entry
        // holding its material; there is no engine to release it from.
        #[cfg(not(feature = "bulk_crypto"))]
        return vault(io).delete(self, io, key_id).await;

        // Bulk keys are mirrored in the fast-path engine and keep only their
        // 2-byte handle in the vault.
        let session = entry.session().then(|| entry.session_or_tag());
        let (table, off, len) = vault(io).key_location_present(key_id)?;
        let bytes: &[u8] = blob_ref(table, off, len);
        let bulk_id = u16::from_le_bytes(bytes.try_into().map_err(|_| HsmError::InternalError)?);
        let fp_id = AesBulk256KeyId::from_bits(bulk_id);

        // Hide the key while the engine delete is in flight.  An already
        // disabled entry (undo-log commit) stays as it is: only re-enable on
        // failure if this call disabled it, so the undo log keeps owning that
        // state.
        let disabled_here = vault(io).disable(key_id).is_ok();

        if let Err(e) =
            fp_bulk_delete(self, io, bulk_id, session.unwrap_or(0), session.is_some()).await
        {
            if disabled_here {
                let _ = vault(io).enable(key_id);
            }
            return Err(e);
        }

        // The engine key is destroyed, so the entry must never be usable
        // again: delete it (a disabled entry is still deletable), then
        // release the slot.  The entry holds only the 2-byte handle, below
        // the vault's GDMA threshold, so the delete is a CPU zeroize that
        // fails only on corrupted entry metadata.  In that case the entry
        // stays disabled and the slot stays reserved — a terminal state that
        // blocks both reuse of the dead handle and slot aliasing until the
        // partition is reset.
        vault(io).delete(self, io, key_id).await?;
        fp_slot_free(fp_id.vault_id(), fp_id.key_index());
        Ok(())
    }

    fn vault_key_disable(&self, io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<()> {
        let mut v = vault(io);
        v.disable(key_id)
    }

    fn vault_key_enable(&self, io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<()> {
        let mut v = vault(io);
        v.enable(key_id)
    }

    async fn vault_key_delete_by_session(
        &self,
        io: &UnoHsmIo,
        session_id: HsmSessId,
    ) -> HsmResult<()> {
        let _guard = self.fp_bulk_lock.lock().await;
        delete_session_keys(self, io, session_id).await
    }

    async fn vault_clear(&self, io: &UnoHsmIo) -> HsmResult<()> {
        // Partition reset (`part_migrate` for Migrate / NSSR, `part_free` for
        // SetResource(0)).  The engine-side keys are removed by the engine
        // itself: the admin core sends it a PFN disable for the function
        // (drained of HSM IO), whose teardown zeroes every bulk key the
        // function owns (as in the reference firmware, which also only resets
        // the slot bitmap on reset).  Clear the vault first, then free the
        // slot bitmap so the bits stay reserved across the vault await.
        // Holding `fp_bulk_lock` keeps any bulk-key create from interleaving.
        let _guard = self.fp_bulk_lock.lock().await;
        let res_mask = PartStore::partition(io.pid()).map_or(0, |p| p.res_mask());
        vault(io).clear(self, io).await?;
        fp_slots_free_mask(res_mask);
        Ok(())
    }

    fn vault_key(&self, io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<&HsmDmaBuf> {
        Self::vault_key_static(io, key_id)
    }

    fn vault_key_len(&self, _io: &UnoHsmIo, kind: HsmVaultKeyKind) -> HsmResult<u16> {
        KeyVault::<VaultStorage>::key_len(kind)
    }

    fn vault_key_kind(&self, io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<HsmVaultKeyKind> {
        self.enforce_session_key_isolation(io, key_id)?;
        vault(io).key_kind(key_id)
    }

    fn vault_key_attrs(&self, io: &UnoHsmIo, key_id: HsmKeyId) -> HsmResult<HsmVaultKeyAttrs> {
        self.enforce_session_key_isolation(io, key_id)?;
        vault(io).key_attrs(key_id)
    }
}

/// Delete every key bound to `session_id`, including its bulk keys in the
/// fast-path engine.  The caller must hold [`UnoHsmPal::fp_bulk_lock`] so no
/// bulk key for the session is registered between the pre-pass, the engine
/// delete and the vault delete.
///
/// The engine delete is sent only with `bulk_crypto`: the PQC fast-path
/// firmware never replies to it, which would hang every session close.
pub(crate) async fn delete_session_keys(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    session_id: HsmSessId,
) -> HsmResult<()> {
    // Validate and collect the session's bulk slots first, so a corrupt entry
    // fails before any engine or vault state changes.  DeleteSessionOnly then
    // drops the session's bulk keys from the engine in one message (it
    // succeeds with nothing to match, so a retry is safe).  A slot is freed
    // only once its vault entry is gone: a freed slot could otherwise be
    // reallocated while a still-present entry references it (aliasing).
    let sess = u16::from(session_id);
    let to_free = session_bulk_slots(io, sess)?;
    #[cfg(feature = "bulk_crypto")]
    fp_delete_session_only(pal, io, sess).await?;
    if let Err(e) = vault(io).delete_by_session(pal, io, sess).await {
        // Partial eviction: release the slots whose entries are already gone
        // (a retry's pre-pass no longer sees them) and keep the rest reserved.
        // If the re-walk fails, keep every slot reserved.
        let remaining = session_bulk_slots(io, sess).unwrap_or(to_free);
        let mut gone = to_free;
        for (g, r) in gone.iter_mut().zip(remaining.iter()) {
            *g &= !*r;
        }
        fp_slots_free_bits(&gone);
        return Err(e);
    }
    fp_slots_free_bits(&to_free);
    Ok(())
}

/// Collect the FP slots (one bitmap byte per table) referenced by the bulk
/// keys bound to `session`, live or disabled.  A malformed stored handle is
/// [`HsmError::InternalError`].
///
/// Without `bulk_crypto` bulk keys hold no FP slot, so the set is empty.
fn session_bulk_slots(io: &UnoHsmIo, session: u16) -> HsmResult<[u8; NUM_FP_TABLES]> {
    let mut slots = [0u8; NUM_FP_TABLES];
    if !cfg!(feature = "bulk_crypto") {
        return Ok(slots);
    }
    vault(io).for_each_session_key(session, |_key_id, kind, blob| {
        if is_bulk_kind(kind) {
            let bytes: &[u8] = blob;
            if bytes.len() != core::mem::size_of::<u16>() {
                return Err(HsmError::InternalError);
            }
            let id = AesBulk256KeyId::from_bits(u16::from_le_bytes([bytes[0], bytes[1]]));
            let (vid, kidx) = (usize::from(id.vault_id()), id.key_index());
            if vid >= slots.len() || kidx >= FP_MAX_SLOTS_PER_PART {
                return Err(HsmError::InternalError);
            }
            slots[vid] |= 1 << kidx;
        }
        Ok(())
    })?;
    Ok(slots)
}

// ---------------------------------------------------------------------------
// Fast-path (FP) bulk-key IPC helpers
// ---------------------------------------------------------------------------

use tsra_fw_uno_drivers_vault::FP_SLOT_TABLES;
use tsra_fw_uno_drivers_vault::FpSlotMap;

use crate::ipc::AesBulk256KeyId;
use crate::ipc::AesBulkKeyType;
use crate::ipc::AesKeyFlag;
use crate::ipc::IPC_MESSAGE_LENGTH;
use crate::ipc::IpcMessage;
use crate::ipc::IpcMessageDecoder;
use crate::ipc::IpcMessageHeader;
use crate::ipc::IpcMessageKeyUpdate;
use crate::ipc::IpcMessageStatusCode;
use crate::ipc::IpcMessageType;
use crate::ipc::KeyUpdateAction;
use crate::ipc::KeyUpdateInfo;
use crate::pal::IpcChannel;

/// AES-256 bulk key length in bytes.
pub(crate) const FP_BULK_KEY_LEN: usize = 32;

/// FP application id reported to the fast-path engine.  The firmware
/// reports `short_app_id = 0` to the host, so the engine `app_id` is 0.
const FP_APP_ID: u8 = 0;

/// True for the AES bulk (GCM / XTS) vault kinds.
pub(crate) fn is_bulk_kind(kind: HsmVaultKeyKind) -> bool {
    matches!(
        kind,
        HsmVaultKeyKind::AesGcmBulk256
            | HsmVaultKeyKind::AesGcmBulk256Unapproved
            | HsmVaultKeyKind::AesXtsBulk256
    )
}

/// Rejects a bulk-key create bound to a session that is not established.
///
/// The caller must hold [`UnoHsmPal::fp_bulk_lock`], so session teardown
/// (which holds it while scrubbing the session's keys) cannot run between
/// this check and the vault insert and leave a key bound to a freed session.
pub(crate) fn check_bulk_session(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    session_id: Option<HsmSessId>,
) -> HsmResult<()> {
    if session_id.is_some_and(|sid| {
        matches!(
            pal.session_state(io, sid),
            HsmSessionState::Pending | HsmSessionState::Invalid
        )
    }) {
        return Err(HsmError::SessionNotFound);
    }
    Ok(())
}

/// Maximum FP bulk-key slots per resource-group table (FP addresses a key
/// within a table by a 0..=6 sub-index).
const FP_MAX_SLOTS_PER_PART: u8 = 7;

/// Number of global FP key-vault tables (resource groups), ids `0..=64`.
const NUM_FP_TABLES: usize = FP_SLOT_TABLES;

// Per-table FP bulk-key slot occupancy bitmap ([`FpSlotMap`], bit `i` set =
// slot `i` in use).  Tables are global and each is owned by at most one
// partition; a partition may own several (its `res_mask`), so a bulk key is
// placed in a free slot of one of the calling partition's owned tables — the
// same table-based scheme the HSM key vault uses, giving `7 × owned`
// capacity rather than a single table's 7 slots.  The FP engine addresses
// bulk keys by `(vault_id = table, key_index = slot)`.  The map is in GSRAM
// beside the vault holding those handles, so both survive warm and
// fw-update resets together (reference `cdma_key_vault_meta_data`).

/// Validate the IO's private partition ID as the PCIe function number the
/// fast-path engine matches against.
///
/// The FP engine scopes a bulk key by PCIe function; the host's GCM SQE
/// carries that same PCIe function.  Partition ids already use the dense
/// PcieFunction numbering (PF `64`, VF `0..=63`), so a valid id passes
/// through unchanged; an id naming no PCIe function is rejected.
fn part_id_to_pcie_fn(part_id: u8) -> HsmResult<u8> {
    crate::pal::pfn_to_axi_id(part_id)
        .map(|_| part_id)
        .ok_or(HsmError::InvalidArg)
}

/// Allocate a free FP bulk-key slot from one of the partition's owned
/// resource-group tables (`res_mask` bit `t` set = table `t` is owned).
///
/// Returns `(vault_id, key_index)` — the owning table id and the assigned
/// 0..=6 slot — mirroring the HSM key vault's table-based allocation so
/// bulk-key capacity scales with the partition's owned tables.
#[cfg_attr(not(feature = "bulk_crypto"), allow(dead_code))]
fn fp_slot_alloc(res_mask: u128) -> HsmResult<(u8, u8)> {
    FpSlotMap::with(|slots| {
        for (table, used) in slots.iter_mut().enumerate().take(NUM_FP_TABLES) {
            if res_mask & (1u128 << table) == 0 {
                continue; // table not owned by this partition
            }
            for bit in 0..FP_MAX_SLOTS_PER_PART {
                if *used & (1 << bit) == 0 {
                    *used |= 1 << bit;
                    return Ok((table as u8, bit));
                }
            }
        }
        Err(HsmError::NotEnoughSpace)
    })
}

/// Release a previously allocated FP bulk-key slot in table `vault_id`.
fn fp_slot_free(vault_id: u8, key_index: u8) {
    FpSlotMap::with(|slots| {
        let idx = usize::from(vault_id);
        if idx < slots.len() && key_index < FP_MAX_SLOTS_PER_PART {
            slots[idx] &= !(1 << key_index);
        }
    });
}

/// Clear the slot bits set in `bits` (one bitmap byte per table).  Used to
/// release a batch of slots after their vault entries have been removed.
fn fp_slots_free_bits(bits: &[u8; NUM_FP_TABLES]) {
    FpSlotMap::with(|slots| {
        for (used, clear) in slots.iter_mut().zip(bits.iter()) {
            *used &= !*clear;
        }
    });
}

/// Free every FP bulk-key slot in the tables owned by `res_mask`.  Only for
/// partition reset, where the engine's own function teardown removes the
/// keys (see `vault_clear`).
fn fp_slots_free_mask(res_mask: u128) {
    FpSlotMap::with(|slots| {
        for (table, used) in slots.iter_mut().enumerate().take(NUM_FP_TABLES) {
            if res_mask & (1u128 << table) != 0 {
                *used = 0;
            }
        }
    });
}

/// Register a bulk key with the fast-path engine and record its 2-byte
/// handle in the vault.
///
/// The engine consumes AES-GCM / XTS bulk keys; the vault keeps only the
/// handle.  `session_id` is the vault binding — `Some` for a session-scoped
/// key (its id is the engine's create/delete match value), `None` for a
/// partition (app) key (which uses `0`).  If the vault write fails after the
/// engine create, the engine key is released so no slot leaks.
///
/// Runs under [`UnoHsmPal::fp_bulk_lock`], and a session-scoped key is
/// rejected with [`HsmError::SessionNotFound`] once its session has been
/// torn down, so session teardown never misses a registration.
#[cfg_attr(not(feature = "bulk_crypto"), allow(dead_code))]
pub(crate) async fn fp_bulk_create(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    key: &HsmDmaBuf,
    kind: HsmVaultKeyKind,
    session_id: Option<HsmSessId>,
    attrs: HsmVaultKeyAttrs,
) -> HsmResult<HsmKeyId> {
    let key_bytes: &[u8] = key;
    if key_bytes.len() != FP_BULK_KEY_LEN {
        return Err(HsmError::InvalidArg);
    }
    let key_type = match kind {
        HsmVaultKeyKind::AesGcmBulk256 => AesBulkKeyType::Gcm,
        HsmVaultKeyKind::AesGcmBulk256Unapproved => AesBulkKeyType::GcmUnapproved,
        HsmVaultKeyKind::AesXtsBulk256 => AesBulkKeyType::Xts,
        _ => return Err(HsmError::InvalidKeyType),
    };

    let _guard = pal.fp_bulk_lock.lock().await;
    check_bulk_session(pal, io, session_id)?;

    // The engine scopes a bulk key by PCIe function, which `io.pid()` carries.
    let pcie_fn = part_id_to_pcie_fn(u8::from(io.pid()))?;
    // Place the key in a free slot of one of the partition's owned tables;
    // `(vault_id, key_index)` addresses it in the engine.
    let res_mask = PartStore::partition(io.pid()).map_or(0, |p| p.res_mask());
    let (vault_id, key_index) = fp_slot_alloc(res_mask)?;

    // The session id the key is scoped to is also the engine's create/delete
    // match value; app keys are unscoped and use 0.
    let session_only = session_id.is_some();
    let fp_session_id = session_id.map(u16::from).unwrap_or(0);

    let mut info = Zeroizing::new(KeyUpdateInfo {
        key_index,
        resource_id: vault_id,
        pfn: pcie_fn,
        action: KeyUpdateAction::Create.0,
        session_id: fp_session_id,
        app_id: FP_APP_ID,
        flag: AesKeyFlag::new()
            .with_session_only(session_only)
            .with_key_type(key_type)
            .into_bits(),
        key_data: [0u8; FP_BULK_KEY_LEN],
    });
    info.key_data.copy_from_slice(key_bytes);
    // `info` is scrubbed on drop, on every exit from this future.
    let sent = fp_send_key_update(pal, &info).await;
    // On failure the backend may already own the key; keep the slot reserved
    // (don't free it) so a later create can't alias it — reclaimed on
    // partition reset. The reservation is in GSRAM, so it also holds across
    // a warm / fw-update reset.
    sent?;

    let bulk_id = AesBulk256KeyId::new()
        .with_key_index(key_index)
        .with_vault_id(vault_id)
        .into_bits();

    // The engine key now exists.  Any later failure (handle alloc or vault
    // create) must roll it back so its slot doesn't leak with no vault entry
    // pointing at it.
    let result = async {
        let id_bytes = pal.dma_alloc(io, core::mem::size_of::<u16>())?;
        id_bytes.copy_from_slice(&bulk_id.to_le_bytes());
        let app_id = u8::from(io.pid());
        vault(io)
            .create(
                pal,
                io,
                app_id,
                id_bytes,
                kind,
                session_id.map(u16::from),
                attrs,
            )
            .await
    }
    .await;
    match result {
        Ok(handle) => Ok(handle),
        Err(e) => {
            // Only release the slot if the backend delete confirms the key is
            // gone; otherwise keep it reserved so a live handle can't collide.
            if fp_bulk_delete(pal, io, bulk_id, fp_session_id, session_only)
                .await
                .is_ok()
            {
                fp_slot_free(vault_id, key_index);
            }
            Err(e)
        }
    }
}

/// Delete a single bulk key from the fast-path engine.  The caller frees
/// the HSM-side slot bit after its own vault mutation completes.
///
/// `fp_session_id` / `session_only` must match the create values (the engine
/// matches create against delete); callers read them from the vault entry.
async fn fp_bulk_delete(
    pal: &UnoHsmPal,
    io: &UnoHsmIo,
    bulk_id: u16,
    fp_session_id: u16,
    session_only: bool,
) -> HsmResult<()> {
    let id = AesBulk256KeyId::from_bits(bulk_id);
    let pcie_fn = part_id_to_pcie_fn(u8::from(io.pid()))?;
    let info = KeyUpdateInfo {
        key_index: id.key_index(),
        resource_id: id.vault_id(),
        pfn: pcie_fn,
        action: KeyUpdateAction::Delete.0,
        session_id: fp_session_id,
        app_id: FP_APP_ID,
        flag: AesKeyFlag::new()
            .with_session_only(session_only)
            .into_bits(),
        key_data: [0u8; FP_BULK_KEY_LEN],
    };
    fp_send_key_update(pal, &info).await
}

/// Clear all of session `session_id`'s session-scoped bulk keys from the
/// fast-path engine in a single message — the engine iterates its table and
/// matches by session id + app id, mirroring the reference firmware's
/// close-session path.
#[cfg_attr(not(feature = "bulk_crypto"), allow(dead_code))]
async fn fp_delete_session_only(pal: &UnoHsmPal, io: &UnoHsmIo, session_id: u16) -> HsmResult<()> {
    let pcie_fn = part_id_to_pcie_fn(u8::from(io.pid()))?;
    let info = KeyUpdateInfo {
        key_index: 0,
        resource_id: 0,
        pfn: pcie_fn,
        action: KeyUpdateAction::DeleteSessionOnly.0,
        session_id,
        app_id: FP_APP_ID,
        flag: AesKeyFlag::new().with_session_only(true).into_bits(),
        key_data: [0u8; FP_BULK_KEY_LEN],
    };
    fp_send_key_update(pal, &info).await
}

/// Send an `AesKeyUpdate` message to the bulk-crypto backend over the
/// HSM↔backend IPC channel and await the response, mapping a non-`Success`
/// reply to an error.
///
/// `info` is borrowed so the caller keeps the only owned copy (and scrubs it);
/// the request is built in place in a [`Zeroizing`] buffer, and the response
/// buffer is [`Zeroizing`] too, so any raw key material they hold is scrubbed
/// on every exit from this future, including a mid-send drop.
///
/// The shared PSRAM ring slots are not scrubbed here: the engine owns them
/// and zeroizes `key_data` in the IPC payload after consuming it, before its
/// ack, so the
/// echoed reply carries no key bytes either.
async fn fp_send_key_update(pal: &UnoHsmPal, info: &KeyUpdateInfo) -> HsmResult<()> {
    // Build the request in place so the key bytes are written only into this
    // scrubbed-on-drop buffer, never into a typed temporary that is moved.
    let mut request = Zeroizing::new(IpcMessage {
        data: [0u32; IPC_MESSAGE_LENGTH],
    });
    let msg = IpcMessageKeyUpdate::mut_from_bytes(request.as_mut_bytes())
        .map_err(|_| HsmError::InternalError)?;
    msg.header = IpcMessageHeader::new()
        .with_msg_op(IpcMessageKeyUpdate::OP as u32)
        .with_length(IpcMessageKeyUpdate::LEN as u32);
    msg.info.as_mut_bytes().copy_from_slice(info.as_bytes());

    // The reply may echo request payload bytes, so it is scrubbed on drop too.
    let mut resp = Zeroizing::new(IpcMessage {
        data: [0u32; IPC_MESSAGE_LENGTH],
    });
    pal.ipc
        .send(IpcChannel::FpMessage as u8, &request.data, &mut resp.data)
        .await;

    let header = IpcMessageDecoder::decode_header(&resp).map_err(|_| HsmError::InternalError)?;
    // A genuine FP reply sets the response bit; a spurious wake that left
    // the RX ring empty would leave `resp` zeroed (response=false), which
    // must not be mistaken for a `Success` (0) status.
    if !header.response() {
        return Err(HsmError::InternalError);
    }
    // FP echoes the request opcode; a mismatch means stale RX data, not our ack.
    if header.msg_op() != IpcMessageKeyUpdate::OP as u32 {
        return Err(HsmError::InternalError);
    }
    if header.status() != IpcMessageStatusCode::Success as u32 {
        return Err(HsmError::InternalError);
    }
    Ok(())
}

impl UnoHsmPal {
    #[cfg(feature = "fips_validation_hooks")]
    pub(crate) fn vault_key_session_binding(
        &self,
        io: &UnoHsmIo,
        key_id: HsmKeyId,
    ) -> HsmResult<Option<u16>> {
        vault(io).key_session_binding(key_id)
    }
}
