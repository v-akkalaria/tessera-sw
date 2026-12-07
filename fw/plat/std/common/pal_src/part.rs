// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Partition management for the standard (host-native) PAL.
//!
//! Implements the [`HsmPartitionManager`] trait from
//! `tsra_fw_hsm_pal_traits` for [`StdHsmPal`] and provides sideband
//! partition allocation/deallocation via [`PartCommand`].
//!
//! ## Architecture
//!
//! The partition table lives on the Embassy thread inside [`StdHsmPal`],
//! stored in an [`UnsafeCell`] to allow the `&self` trait methods to
//! return borrowed slices tied to the PAL's lifetime. This is safe
//! because the Embassy executor is single-threaded — no concurrent
//! access is possible.
//!
//! Sideband commands ([`PartCommand::Alloc`] / [`PartCommand::Free`])
//! arrive from the user-facing `StdHsm` via an `async_channel` and
//! are processed by a dedicated Embassy task. These commands mutate
//! the partition table through [`part_alloc_internal`] and
//! [`part_free_internal`], which obtain `&mut` access through the
//! `UnsafeCell`. Because Embassy tasks only interleave at `.await`
//! points and the trait read methods are synchronous, no aliasing
//! violations can occur.
//!
//! ## Partition lifecycle
//!
//! ```text
//! Unallocated ──part_alloc──► Allocated ──part_enable──► Enabled
//!                                                          │
//!                                               PartInit   │   part_disable ⇄ part_enable
//!                                                          ▼   toggles Enabled ⇄ Disabled
//!                                                     Initializing
//!                                                          │
//!                                               PartFinal  │
//!                                                          ▼
//!                                                     Initialized
//! ```
//!
//! `part_free` returns a partition in any allocated state to
//! `Unallocated`.  `Enabled`, `Initializing`, and `Initialized` all serve
//! DDI traffic; `Unallocated`, `Allocated`, and `Disabled` do not.
//!
//! ## Resource allocation
//!
//! Each partition is assigned a **resource bitmask** (`u128`) where each
//! set bit represents one vault table (resource).  There are 65 total
//! resources (bits 0..64).  A global bitmask on [`PartitionTable`]
//! tracks which resources are already allocated across all partitions
//! to prevent double-allocation.  `popcount(res_mask)` gives the
//! partition's table count (= what [`part_res_count`] returns).
//!
//! [`part_alloc_internal`]: StdHsmPal::part_alloc_internal
//! [`part_free_internal`]: StdHsmPal::part_free_internal

use tsra_crypto::*;
use tsra_fw_hsm_pal_traits::POLICY_HASH_LEN;
use zeroize::Zeroizing;

use super::*;
use crate::cert::MAX_CERT_DER_LEN;
use crate::drivers::ecc::EccForm;
use crate::drivers::session::SessionTable;
use crate::drivers::vault::KeyVault;
use crate::StdHsmPal;

/// Total number of partitions supported by the HSM.
pub const NUM_PARTITIONS: usize = 65;

/// Opaque partition-table index for the standard PAL.
///
/// Transparent over `u8`, with checked construction from `u16`.
/// Partition operations validate the index against the platform's partition count.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HsmPartId(u8);

impl From<u8> for HsmPartId {
    #[inline]
    fn from(v: u8) -> Self {
        Self(v)
    }
}

impl From<HsmPartId> for u8 {
    #[inline]
    fn from(id: HsmPartId) -> Self {
        id.0
    }
}

impl TryFrom<u16> for HsmPartId {
    type Error = core::num::TryFromIntError;

    #[inline]
    fn try_from(v: u16) -> Result<Self, Self::Error> {
        u8::try_from(v).map(Self)
    }
}

/// Maximum total resources across all partitions.
pub const MAX_RESOURCES: u8 = 65;

/// Length of the per-partition random nonce in bytes.
const NONCE_LEN: usize = 32;

/// Maximum size of the sealed BK3 blob in bytes.
const SEALED_BK3_SIZE: usize = 512;

/// Length of a partition's random identity blob in bytes.
const PART_ID_LEN: usize = 16;

/// Size of a single P-384 coordinate (x or y) in bytes.
const P384_COORD_SIZE: usize = 48;

/// Size of the raw public key (x ∥ y) in bytes.
pub(crate) const P384_PUB_KEY_LEN: usize = P384_COORD_SIZE * 2;

/// Length of the per-partition VM launch GUID in bytes.
///
/// Matches the prior reference firmware's `VmLaunchGuid` size
/// (16 bytes).
const VM_LAUNCH_GUID_LEN: usize = 16;

/// Hardcoded std PAL VM launch GUID returned by
/// [`HsmPartitionManager::part_vm_launch_guid`].
///
/// Real hardware reads this from the platform's launch-context table;
/// the emulator returns a fixed value so tests are deterministic.
const STD_VM_LAUNCH_GUID: [u8; VM_LAUNCH_GUID_LEN] = [
    0x53, 0x74, 0x64, 0x56, 0x4d, 0x4c, 0x61, 0x75, 0x6e, 0x63, 0x68, 0x47, 0x75, 0x69, 0x64, 0x00,
];

/// A single partition's state and cryptographic material.
///
/// Each partition entry holds all per-partition data in fixed-size
/// inline buffers.  This avoids heap allocations, simplifies the
/// lifetime model for borrowed trait returns, and mirrors the
/// fixed-slot storage model used by the hardware HSM.
///
/// ## Memory layout
///
/// | Field | Size | Description |
/// |-------|------|-------------|
/// | `state` | 1 B | Lifecycle state (`Disabled` / `Uninitialized`) |
/// | `gen` | 4 B | Incarnation counter (bumped on alloc / free) |
/// | `res_mask` | 16 B | Resource bitmask (each bit = one vault table) |
/// | `id` | 16 B | Random identity blob |
/// | `id_key_id` | vault handle | Identity private key; public point derived on demand |
/// | `id_priv` | 48 B | Kept identity private key, re-imported after disable |
/// | `leaf_cert` | 2 KB | Cached DER-encoded partition leaf certificate |
/// | `session_table` | 2 B | Bitmask session allocator |
///
/// ## Generation counter
///
/// `gen` increments on every `part_alloc_internal` and
/// `part_free_internal` call, and is exposed via
/// [`HsmPartPropId::PART_GEN`] so callers can detect when a partition has been
/// freed and reallocated underneath them.
///
/// ## Zeroization
///
/// When a partition is freed via [`part_free_internal`], all
/// cryptographic material (`id`, vault keys,
/// `leaf_cert`) is explicitly zeroed before the state transitions
/// back to `Disabled`.
///
/// [`part_free_internal`]: StdHsmPal::part_free_internal
pub(crate) struct PartitionEntry {
    /// Current lifecycle state.
    pub(crate) state: HsmPartState,

    /// Partition incarnation counter.  Bumped on every alloc and free.
    pub(crate) gen: u32,

    /// Resource bitmask — each set bit corresponds to one vault table
    /// assigned to this partition.  `count_ones()` gives the table count.
    res_mask: u128,

    /// 16-byte random identity blob, generated on allocation.
    id: [u8; PART_ID_LEN],

    /// Vault key ID for the partition's identity ECC-384 private key.
    pub(crate) id_key_id: Option<HsmKeyId>,

    /// The identity private key, standing in for the partition-store slot
    /// that holds it on Uno: kept across disable, which wipes the vault, so
    /// the next enable re-imports the same identity.  Zeroized when dropped,
    /// on NSSR and free.
    id_priv: Option<Zeroizing<Vec<u8>>>,

    /// Cached DER-encoded partition leaf certificate (lazily generated).
    pub(crate) leaf_cert: [u8; MAX_CERT_DER_LEN],

    /// Length of valid data in `leaf_cert` (0 = not yet generated).
    pub(crate) leaf_cert_len: usize,

    /// Per-partition session table for tracking allocated sessions.
    pub(crate) session_table: SessionTable,

    /// Per-partition key vault — number of tables determined by
    /// `res_mask.count_ones()` at allocation time.
    pub(crate) vault: KeyVault,

    /// Vault key ID for the establish-credential encryption ECC-384 key.
    /// `None` before enable or after one-time clear.
    establish_cred_key_id: Option<HsmKeyId>,

    /// Raw establish-credential encryption public key, stored as
    /// little-endian `x ∥ y` (the DDI wire format).  This key is
    /// wire-only — it is returned verbatim by
    /// `GetEstablishCredEncryptionKey` and never consumed internally,
    /// so it is kept in wire (LE) form rather than the big-endian form
    /// used for internally-consumed keys (e.g. the identity key).
    establish_cred_pub_key: [u8; P384_PUB_KEY_LEN],

    /// Vault key ID for the session encryption ECC-384 key.
    /// `None` before enable.
    session_enc_key_id: Option<HsmKeyId>,

    /// Raw session-encryption public key, stored as little-endian
    /// `x ∥ y` (the DDI wire format).  Wire-only — returned verbatim by
    /// `GetSessionEncryptionKey` and never consumed internally.
    session_enc_pub_key: [u8; P384_PUB_KEY_LEN],

    /// 32-byte random nonce, generated on enable and refreshable.
    nonce: [u8; NONCE_LEN],

    /// Sealed BK3 blob — up to 512 bytes of opaque data.
    sealed_bk3: [u8; SEALED_BK3_SIZE],

    /// Length of valid data in `sealed_bk3` (0 = not yet stored).
    sealed_bk3_len: u32,

    /// `Masked_BK_BOOT` — `BK_BOOT` enveloped with a platform-derived
    /// `BKx` masking key.
    ///
    /// Generated at allocation. The raw `BK_BOOT` is recovered on demand by
    /// unmasking this blob. Preserved across disable/enable and NSSR; cleared
    /// on free.
    masked_bk_boot: [u8; MASKED_BK_BOOT_LEN],

    /// Length of valid data in `masked_bk_boot` (0 = not yet
    /// populated).
    ///
    /// Reset to 0 on free, not on NSSR.
    masked_bk_boot_len: u32,

    /// VM launch GUID, set during partition enable.
    ///
    /// On the std PAL this is a fixed constant
    /// ([`STD_VM_LAUNCH_GUID`]); on real hardware it is sourced from
    /// the platform. Preserved across NSSR; zeroed on disable and free.
    vm_launch_guid: [u8; VM_LAUNCH_GUID_LEN],

    /// BK3 initialization state for the current partition incarnation.
    ///
    /// Set through `BK3_INITIALIZED` and preserved across NSSR. Cleared on
    /// disable or free; authoritative one-shot gate for init.
    bk3_initialized: bool,

    /// Volatile secure-BK3 provisioning ID/PIN; never a login credential.
    bk3_prov_credential: [u8; 32],
    bk3_prov_credential_set: bool,

    /// BK3 provisioning classification.  Preserved across NSSR; reset on
    /// disable or free.
    fips_provisioning_status: HsmFipsProvStatus,
    /// Simulated firmware status, false outside explicit unit-test setup.
    firmware_fips_approved: bool,

    /// Security-domain initialization state for the current partition
    /// incarnation.
    ///
    /// `false` on every enable; set to `true` by a successful
    /// `part_mark_sd_initialized`.  Acts as the authoritative one-shot
    /// gate for `SdCreateRemoteBackup`.
    sd_initialized: bool,

    /// User credential blob (`id ‖ pin`, 16 + 16 = 32 bytes).  Zeroed
    /// until set via the `CREDENTIAL` property.
    credential: [u8; 32],

    /// Whether the user credential has been set for this incarnation.
    credential_set: bool,

    /// BK3 session key (48 bytes), derived during EstablishCredential.
    bk3_session: [u8; 48],

    /// Whether `bk3_session` has been populated.
    bk3_session_set: bool,

    /// Vault key ID of the partition masking key (MK).
    mk_key_id: Option<HsmKeyId>,

    /// Vault key ID of the partition unwrapping key.
    unwrapping_key_id: Option<HsmKeyId>,

    /// The unwrapping key's private material, standing in for the slot the
    /// SP publishes it in on hardware: generated once per allocation and
    /// kept across disable and NSSR, which wipe the vault, so the partition
    /// re-imports the same key.  Zeroized when dropped, on free.
    unwrapping_key_bk: Option<Zeroizing<Vec<u8>>>,

    /// Crypto Officer PSK.  `None` while the well-known default
    /// applies; set to `Some` once `part_psk_set(psk_id=0, ..)` is
    /// invoked.
    psk_co: Option<[u8; PSK_LEN]>,

    /// Crypto User PSK.  `None` while the well-known default applies;
    /// set to `Some` once `part_psk_set(psk_id=1, ..)` is invoked.
    psk_cu: Option<[u8; PSK_LEN]>,

    /// Vault key ID of the Partition Trust Anchor private key.
    pta_key_id: Option<HsmKeyId>,

    /// Vault key ID of the Partition Unique Machine Secret (UMS),
    /// bound by `PartInit`.  `None` until the one-shot
    /// [`HsmPartitionManager::part_set_ums_key`] succeeds; cleared on
    /// `part_disable`.
    ups_key_id: Option<HsmKeyId>,

    /// Vault key ID of the partition-local key masking key
    /// (`PartLocalMK`), bound by `PartFinal`.
    local_mk_key_id: Option<HsmKeyId>,

    /// Vault key ID of the partition ephemeral key masking key
    /// (`EphemeralMK`), bound by `PartFinal`.
    ephemeral_mk_key_id: Option<HsmKeyId>,

    /// Vault key ID of the security-domain key masking key (`SDMK`),
    /// bound by `SdCreateRemoteBackup`.
    sd_mk_key_id: Option<HsmKeyId>,

    /// Raw partition policy bytes bound by PartInit.
    policy_hash: Option<[u8; POLICY_HASH_LEN]>,
}

impl Default for PartitionEntry {
    fn default() -> Self {
        Self {
            state: HsmPartState::Unallocated,
            gen: 0,
            res_mask: 0,
            id: [0u8; PART_ID_LEN],
            id_key_id: None,
            id_priv: None,
            leaf_cert: [0u8; MAX_CERT_DER_LEN],
            leaf_cert_len: 0,
            session_table: SessionTable::new(),
            vault: KeyVault::new(0),
            establish_cred_key_id: None,
            establish_cred_pub_key: [0u8; P384_PUB_KEY_LEN],
            session_enc_key_id: None,
            session_enc_pub_key: [0u8; P384_PUB_KEY_LEN],
            nonce: [0u8; NONCE_LEN],
            sealed_bk3: [0u8; SEALED_BK3_SIZE],
            sealed_bk3_len: 0,
            masked_bk_boot: [0u8; MASKED_BK_BOOT_LEN],
            masked_bk_boot_len: 0,
            vm_launch_guid: [0u8; VM_LAUNCH_GUID_LEN],
            bk3_initialized: false,
            bk3_prov_credential: [0u8; 32],
            bk3_prov_credential_set: false,
            fips_provisioning_status: HsmFipsProvStatus::NotApproved,
            firmware_fips_approved: false,
            sd_initialized: false,
            credential: [0u8; 32],
            credential_set: false,
            bk3_session: [0u8; 48],
            bk3_session_set: false,
            mk_key_id: None,
            unwrapping_key_id: None,
            unwrapping_key_bk: None,
            psk_co: None,
            psk_cu: None,
            pta_key_id: None,
            ups_key_id: None,
            local_mk_key_id: None,
            ephemeral_mk_key_id: None,
            sd_mk_key_id: None,
            policy_hash: None,
        }
    }
}

/// Table of all partition entries.
///
/// Stored in an [`UnsafeCell`] on [`StdHsmPal`] so that `&self` trait
/// methods can return borrowed slices into the entries.  The table is
/// heap-allocated (boxed) because `NUM_PARTITIONS × sizeof(PartitionEntry)`
/// exceeds 155 KB — too large for the stack during construction and
/// moves.
///
/// # Thread safety
///
/// Not `Sync` — the [`UnsafeCell`] wrapper on `StdHsmPal` prevents
/// sharing across threads.  All access occurs on the single-threaded
/// Embassy executor.
pub(crate) struct PartitionTable {
    /// Fixed array of partition entries indexed by `pid`.
    ///
    /// Boxed to avoid 155KB+ on the stack during construction and moves.
    pub(crate) entries: Box<[PartitionEntry; NUM_PARTITIONS]>,

    /// Global resource bitmask — union of all partitions' `res_mask` values.
    ///
    /// Used to detect double-allocation: a new partition's `res_mask` must
    /// not overlap with this value (`res_mask & global_res_mask == 0`).
    global_res_mask: u128,
}

impl Default for PartitionTable {
    fn default() -> Self {
        // Build entries directly on the heap, avoiding a large stack temporary.
        let entries: Vec<_> = (0..NUM_PARTITIONS)
            .map(|_| PartitionEntry::default())
            .collect();
        Self {
            entries: entries
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("collected exactly NUM_PARTITIONS entries")),
            global_res_mask: 0,
        }
    }
}

/// A sideband command sent from `StdHsm` to the Embassy thread for
/// partition allocation or deallocation.
///
/// Each command carries a oneshot reply channel so the caller can
/// `await` the result.
///
pub enum PartCommand {
    /// Allocate a partition: generate a random ID and ECC-384 key pair,
    /// assign resources, and transition from `Disabled` to `Uninitialized`.
    Alloc {
        /// Partition index (must be < [`NUM_PARTITIONS`]).
        pid: u8,
        /// Resource bitmask — each set bit assigns one vault table to
        /// this partition.  Must not overlap with any already-allocated
        /// resource (checked against [`PartitionTable::global_res_mask`]).
        res_mask: u128,
        /// Oneshot channel for the allocation result.
        reply: tokio::sync::oneshot::Sender<HsmResult<()>>,
    },

    /// Free a partition: zeroize all cryptographic material, release
    /// resources, and transition to `Unallocated`.
    Free {
        pid: u8,
        reply: tokio::sync::oneshot::Sender<HsmResult<()>>,
    },

    /// Enable a partition: create internal ECC-384 key pairs and nonce.
    /// Transitions `Allocated | Disabled → Enabled`.
    Enable {
        pid: u8,
        reply: tokio::sync::oneshot::Sender<HsmResult<()>>,
    },

    /// Migrate a partition in place (NSSR); see
    /// [`StdHsmPal::part_migrate_internal`].
    Migrate {
        pid: u8,
        reply: tokio::sync::oneshot::Sender<HsmResult<()>>,
    },

    /// Disable a partition: clear internal keys, nonce, vault, sessions.
    /// Transitions `Enabled → Disabled`.
    Disable {
        pid: u8,
        reply: tokio::sync::oneshot::Sender<HsmResult<()>>,
    },
}

// ---------------------------------------------------------------------------
// HsmPartitionManager trait implementation (read-only, called by core)
// ---------------------------------------------------------------------------

impl HsmPartitionManager for StdHsmPal {
    // ─── Property API ──────────────────────────────────────────────────
    //
    // Forwarding shims to the inherent `prop_*` implementations on
    // [`StdHsmPal`] declared in [`crate::part_prop`].  All validation,
    // lifecycle gating, and dispatch into [`PartitionEntry`] lives in
    // that module; the methods below exist solely to attach the
    // implementation to the trait.

    fn part_prop_get_u8(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<u8> {
        self.prop_get_u8(io, id)
    }

    fn part_prop_set_u8(&self, io: &StdHsmIo, id: HsmPartPropId, value: u8) -> HsmResult<()> {
        self.prop_set_u8(io, id, value)
    }

    fn part_prop_get_u16(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<u16> {
        // The partition's RSA-2048 unwrapping key is provisioned lazily
        // the first time its id is read.  Real PKA hardware generates it
        // in the background from partition init (reporting
        // `PendingKeyGeneration` until ready); the emulator generates it
        // synchronously here so that only a GetUnwrappingKey request pays
        // the (expensive) keygen cost, never partition enable.
        if id == HsmPartPropId::RSA_UNWRAPPING_KEY_ID {
            self.provision_unwrapping_key(io.pid())?;
        }
        self.prop_get_u16(io, id)
    }

    fn part_prop_set_u16(&self, io: &StdHsmIo, id: HsmPartPropId, value: u16) -> HsmResult<()> {
        self.prop_set_u16(io, id, value)
    }

    fn part_prop_get_u32(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<u32> {
        self.prop_get_u32(io, id)
    }

    fn part_prop_set_u32(&self, io: &StdHsmIo, id: HsmPartPropId, value: u32) -> HsmResult<()> {
        self.prop_set_u32(io, id, value)
    }

    fn part_prop_get_bool(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<bool> {
        self.prop_get_bool(io, id)
    }

    fn part_prop_set_bool(&self, io: &StdHsmIo, id: HsmPartPropId, value: bool) -> HsmResult<()> {
        self.prop_set_bool(io, id, value)
    }

    fn part_prop_get_bytes<'a>(
        &'a self,
        io: &StdHsmIo,
        id: HsmPartPropId,
    ) -> HsmResult<&'a HsmDmaBuf> {
        self.prop_get_bytes(io, id)
    }

    fn part_prop_set_bytes(
        &self,
        io: &StdHsmIo,
        id: HsmPartPropId,
        data: &HsmDmaBuf,
    ) -> HsmResult<()> {
        self.prop_set_bytes(io, id, data)
    }

    fn part_prop_clear(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<()> {
        self.prop_clear(io, id)
    }
}

// ---------------------------------------------------------------------------
// Shared partition access helpers (used by vault.rs, session.rs, etc.)
// ---------------------------------------------------------------------------

impl StdHsmPal {
    #[cfg(test)]
    pub(crate) fn test_set_firmware_fips_approved(&self, pid: HsmPartId, approved: bool) {
        self.table_mut().entries[usize::from(u8::from(pid))].firmware_fips_approved = approved;
    }

    /// Borrow the `PartitionTable` through the `UnsafeCell`.  Safe
    /// because the std PAL runs on a single-threaded Embassy executor
    /// (see the module-level architecture note).
    #[allow(clippy::mut_from_ref)]
    #[inline]
    fn table_mut(&self) -> &mut PartitionTable {
        unsafe { &mut *self.part_table.get() }
    }

    #[inline]
    fn table(&self) -> &PartitionTable {
        unsafe { &*self.part_table.get() }
    }

    /// Validate `pid` and return its array index, or `InvalidArg`.
    #[inline]
    fn part_idx(pid: HsmPartId) -> HsmResult<usize> {
        let idx = usize::from(u8::from(pid));
        if idx >= NUM_PARTITIONS {
            return Err(HsmError::InvalidArg);
        }
        Ok(idx)
    }

    /// Borrow a partition whose state passes `accept`.
    fn part_if(
        &self,
        pid: HsmPartId,
        accept: impl FnOnce(HsmPartState) -> bool,
    ) -> HsmResult<&PartitionEntry> {
        let idx = Self::part_idx(pid)?;
        let entry = &self.table().entries[idx];
        if !accept(entry.state) {
            return Err(HsmError::InvalidArg);
        }
        Ok(entry)
    }

    /// Mutable counterpart to [`Self::part_if`].
    #[allow(clippy::mut_from_ref)]
    fn part_if_mut(
        &self,
        pid: HsmPartId,
        accept: impl FnOnce(HsmPartState) -> bool,
    ) -> HsmResult<&mut PartitionEntry> {
        let idx = Self::part_idx(pid)?;
        let entry = &mut self.table_mut().entries[idx];
        if !accept(entry.state) {
            return Err(HsmError::InvalidArg);
        }
        Ok(entry)
    }

    /// Borrow a partition entry that is not Unallocated.
    pub(crate) fn active_part(&self, pid: HsmPartId) -> HsmResult<&PartitionEntry> {
        self.part_if(pid, |s| s != HsmPartState::Unallocated)
    }

    /// Borrow a partition entry that is not Unallocated (mutable).
    #[allow(clippy::mut_from_ref)]
    pub(crate) fn active_part_mut(&self, pid: HsmPartId) -> HsmResult<&mut PartitionEntry> {
        self.part_if_mut(pid, |s| s != HsmPartState::Unallocated)
    }

    /// Provision the partition's RSA-2048 unwrapping key on demand,
    /// generating it if it does not yet exist (emulator only).
    ///
    /// Real PKA hardware generates this key in the background from
    /// partition init and reports [`HsmError::PendingKeyGeneration`]
    /// until it is ready.  The emulator instead generates it lazily and
    /// synchronously the first time the
    /// [`RSA_UNWRAPPING_KEY_ID`](HsmPartPropId::RSA_UNWRAPPING_KEY_ID)
    /// property is read, so only a GetUnwrappingKey request pays the
    /// keygen cost (never partition enable).  The whole routine is
    /// `await`-free, so on the single-threaded executor it runs
    /// atomically — concurrent reads cannot race to generate two keys.
    ///
    /// Only the private key is persisted (as HSM byte format — raw
    /// components, the std PAL's vault representation; real firmware stores
    /// its own raw key material); the public key is derived from it on
    /// demand (matching the reference firmware).  The key is generated once
    /// per allocation and kept in `unwrapping_key_bk`, as the SP keeps the
    /// key it publishes, so a vault wiped by disable or NSSR re-imports it.
    fn provision_unwrapping_key(&self, pid: HsmPartId) -> HsmResult<()> {
        let entry = self.active_part(pid)?;
        if entry.unwrapping_key_id.is_some() {
            return Ok(());
        }

        let priv_buf = match entry.unwrapping_key_bk.clone() {
            Some(published) => published,
            None => {
                let pk = RsaPrivateKey::generate(256).map_err(|_| HsmError::RsaGenerateError)?;
                let mut buf = Zeroizing::new(vec![0u8; pk.hsm_bytes_len()]);
                pk.to_hsm_bytes(&mut buf[..])
                    .map_err(|_| HsmError::RsaToDerError)?;
                buf
            }
        };
        let stored =
            RsaPrivateKey::from_hsm_bytes(&priv_buf[..]).map_err(|_| HsmError::InvalidArg)?;
        let passed = crate::drivers::rsa::unwrapping_key_pct(&stored)?;
        #[cfg(test)]
        let passed = passed && !self.rsa_pct_fail.get();
        if !passed {
            return Err(HsmError::PctValidationUnwrappingKeyFailed);
        }

        let attrs = HsmVaultKeyAttrs::new()
            .with_internal(true)
            .with_local(true)
            .with_unwrap(true);
        let entry = self.active_part_mut(pid)?;
        let kid = entry
            .vault
            .create(&priv_buf[..], HsmVaultKeyKind::Rsa2kPrivate, None, attrs)?;
        entry.unwrapping_key_id = Some(kid);
        entry.unwrapping_key_bk.get_or_insert(priv_buf);
        Ok(())
    }

    /// Borrow a partition that is actively serving host traffic.
    ///
    /// "Serving" means [`HsmPartState::Enabled`] or
    /// [`HsmPartState::Initializing`] — i.e. the partition is bound to a
    /// caller's incarnation and may legitimately expose per-incarnation
    /// secrets (PSK).  Stricter than [`Self::active_part`] (which
    /// permits Allocated and Disabled too) so that PSK reads cannot
    /// leak across the allocate/enable boundary.
    fn serving_part(&self, pid: HsmPartId) -> HsmResult<&PartitionEntry> {
        self.part_if(pid, |s| {
            matches!(
                s,
                HsmPartState::Enabled | HsmPartState::Initializing | HsmPartState::Initialized
            )
        })
    }

    /// Mutable counterpart to [`Self::serving_part`].
    #[allow(clippy::mut_from_ref)]
    fn serving_part_mut(&self, pid: HsmPartId) -> HsmResult<&mut PartitionEntry> {
        self.part_if_mut(pid, |s| {
            matches!(
                s,
                HsmPartState::Enabled | HsmPartState::Initializing | HsmPartState::Initialized
            )
        })
    }
}

// ---------------------------------------------------------------------------
// Internal partition lifecycle (called by part_cmd_task on Embassy thread)
// ---------------------------------------------------------------------------

impl StdHsmPal {
    /// Allocate a partition: generate identity and ECC-384 key pair.
    ///
    /// Transitions `Unallocated → Allocated`.
    pub async fn part_alloc_internal(&self, pid: u8, res_mask: u128) -> HsmResult<()> {
        let table = self.table_mut();
        let idx = pid as usize;
        if idx >= NUM_PARTITIONS {
            return Err(HsmError::InvalidArg);
        }
        if table.entries[idx].state != HsmPartState::Unallocated {
            return Err(HsmError::InvalidArg);
        }

        // Validate before mutating anything.
        let valid_bits: u128 = (1u128 << MAX_RESOURCES) - 1;
        if res_mask & !valid_bits != 0 {
            return Err(HsmError::InvalidArg);
        }
        if res_mask & table.global_res_mask != 0 {
            return Err(HsmError::NotEnoughSpace);
        }

        // Generate identity outside the table borrow — no partial state on failure.
        let mut id = [0u8; PART_ID_LEN];
        Rng::rand_bytes(&mut id).map_err(|_| HsmError::InternalError)?;

        // Reserve resources + create vault so keygen has somewhere to store.
        let entry = &mut table.entries[idx];
        // Bump the partition incarnation counter so callers tracking it
        // observe the partition was freed/reallocated.
        entry.gen = entry.gen.wrapping_add(1);
        entry.res_mask = res_mask;
        entry.vault = KeyVault::new(res_mask.count_ones() as usize);
        table.global_res_mask |= res_mask;

        // Generate identity ECC P-384 key pair.
        let id_attrs = HsmVaultKeyAttrs::new()
            .with_internal(true)
            .with_local(true)
            .with_sign(true);
        let mut id_pub = [0u8; P384_PUB_KEY_LEN];
        let id_result = self
            .create_internal_ecc384_key(
                idx as u8,
                HsmVaultKeyKind::Ecc384Private,
                id_attrs,
                HsmEccPct::SignVerify,
                EccForm::BE,
                &mut id_pub,
            )
            .await;

        // Commit or rollback.
        let table = self.table_mut();
        let entry = &mut table.entries[idx];
        match id_result {
            Ok(id_kid) => {
                entry.id = id;
                entry.id_key_id = Some(id_kid);
            }
            Err(e) => {
                // Rollback: release resources.
                table.global_res_mask &= !res_mask;
                entry.res_mask = 0;
                entry.vault = KeyVault::new(0);
                return Err(e);
            }
        }

        // Create `Masked_BK_BOOT` once at allocation (stable across
        // enable/disable; cleared on free).  The raw BK_BOOT is never
        // stored — only this masked form.
        if let Err(e) = self.provision_masked_bk_boot(idx as u8).await {
            let table = self.table_mut();
            let entry = &mut table.entries[idx];
            table.global_res_mask &= !res_mask;
            entry.res_mask = 0;
            entry.vault = KeyVault::new(0);
            entry.id_key_id = None;
            entry.id_priv = None;
            return Err(e);
        }

        self.table_mut().entries[idx].state = HsmPartState::Allocated;
        Ok(())
    }

    /// Creates the partition's `Masked_BK_BOOT` at allocation.
    ///
    /// Generates a fresh random `BK_BOOT`, envelopes it under the
    /// partition's `BKx`, and persists only the masked form.  Runs the
    /// io-based masking primitive over a transient admin IO backed by a
    /// borrowed buffer-pool slot.
    async fn provision_masked_bk_boot(&self, pid: u8) -> HsmResult<()> {
        let slot = self.iic.pool().alloc().await;
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let io = StdHsmIo::admin(HsmPartId::from(pid), slot, tx);

        let (buf, len) = match tsra_fw_core_crypto_key_derive::mask_bk_boot(self, &io).await {
            Ok(masked) => {
                let len = masked.len();
                if len > MASKED_BK_BOOT_LEN {
                    self.iic.pool().free(slot);
                    return Err(HsmError::InternalError);
                }
                let mut buf = [0u8; MASKED_BK_BOOT_LEN];
                buf[..len].copy_from_slice(masked);
                (buf, len)
            }
            Err(e) => {
                self.iic.pool().free(slot);
                return Err(e);
            }
        };
        self.iic.pool().free(slot);

        let table = self.table_mut();
        let entry = &mut table.entries[pid as usize];
        entry.masked_bk_boot[..len].copy_from_slice(&buf[..len]);
        entry.masked_bk_boot_len = len as u32;
        Ok(())
    }

    /// Enable a partition: create internal ECC-384 key pairs and nonce.
    ///
    /// Transitions `Allocated | Disabled → Enabled`. BK3's one-shot
    /// initialization is left as it is, as on the Uno PAL: a fresh or
    /// disabled partition has it unset, and a failed migration keeps it with
    /// the sealed BK3.
    pub async fn part_enable_internal(&self, pid: u8) -> HsmResult<()> {
        let table = self.table_mut();
        let idx = pid as usize;
        if idx >= NUM_PARTITIONS {
            return Err(HsmError::InvalidArg);
        }
        let state = table.entries[idx].state;
        if state != HsmPartState::Allocated && state != HsmPartState::Disabled {
            return Err(HsmError::InvalidArg);
        }
        self.provision_enabled_keys(pid).await?;

        let entry = &mut self.table_mut().entries[idx];
        entry.vm_launch_guid = STD_VM_LAUNCH_GUID;
        entry.sd_initialized = false;

        entry.state = HsmPartState::Enabled;
        Ok(())
    }

    /// Generate partition `pid`'s enable-time key material: its identity
    /// key, if a reset wiped it (re-imported when kept), the
    /// establish-credential and session-encryption ECC-384 key pairs, and a
    /// fresh nonce.
    async fn provision_enabled_keys(&self, pid: u8) -> HsmResult<()> {
        let table = self.table_mut();
        let idx = pid as usize;
        let attrs = HsmVaultKeyAttrs::new()
            .with_internal(true)
            .with_local(true)
            .with_derive(true);

        // If the vault copy of the identity key is gone (a prior disable or
        // NSSR wiped the vault), restore it before any other key: re-import
        // the kept key, as the Uno PAL does, so disable/enable keeps the
        // partition identity; generate a new one only when none is kept
        // (NSSR clears it).
        if table.entries[idx].id_key_id.is_none() {
            let id_attrs = HsmVaultKeyAttrs::new()
                .with_internal(true)
                .with_local(true)
                .with_sign(true);
            let entry = &mut table.entries[idx];
            let id_kid = if let Some(id_priv) = &entry.id_priv {
                entry
                    .vault
                    .create(id_priv, HsmVaultKeyKind::Ecc384Private, None, id_attrs)?
            } else {
                let mut id_pub = [0u8; P384_PUB_KEY_LEN];
                self.create_internal_ecc384_key(
                    pid,
                    HsmVaultKeyKind::Ecc384Private,
                    id_attrs,
                    HsmEccPct::SignVerify,
                    EccForm::BE,
                    &mut id_pub,
                )
                .await?
            };
            let table = self.table_mut();
            let entry = &mut table.entries[idx];
            entry.id_key_id = Some(id_kid);
            // Rebuild the leaf certificate against the restored identity key.
            entry.leaf_cert[..entry.leaf_cert_len].fill(0);
            entry.leaf_cert_len = 0;
        }

        // Generate establish-credential encryption ECC-384 key pair.
        // Wire-only key: exported in little-endian DDI wire order.
        let mut ec_pub = [0u8; P384_PUB_KEY_LEN];
        let ec_kid = self
            .create_internal_ecc384_key(
                pid,
                HsmVaultKeyKind::EstablishCred,
                attrs,
                HsmEccPct::KeyAgreement,
                EccForm::of::<StdHsmPal>(),
                &mut ec_pub,
            )
            .await?;

        let table = self.table_mut();
        let entry = &mut table.entries[idx];
        entry.establish_cred_key_id = Some(ec_kid);
        entry.establish_cred_pub_key = ec_pub;

        // Generate session encryption ECC-384 key pair.
        // Wire-only key: exported in little-endian DDI wire order.
        let mut se_pub = [0u8; P384_PUB_KEY_LEN];
        let se_result = self
            .create_internal_ecc384_key(
                pid,
                HsmVaultKeyKind::SessionEncryption,
                attrs,
                HsmEccPct::KeyAgreement,
                EccForm::of::<StdHsmPal>(),
                &mut se_pub,
            )
            .await;

        let table = self.table_mut();
        let entry = &mut table.entries[idx];
        match se_result {
            Ok(se_kid) => {
                entry.session_enc_key_id = Some(se_kid);
                entry.session_enc_pub_key = se_pub;
            }
            Err(e) => {
                let _ = entry.vault.delete(ec_kid);
                entry.establish_cred_key_id = None;
                entry.establish_cred_pub_key.fill(0);
                return Err(e);
            }
        }

        // Generate 32-byte random nonce.
        if Rng::rand_bytes(&mut entry.nonce).is_err() {
            // Rollback both keys.
            for kid in [
                entry.establish_cred_key_id.take(),
                entry.session_enc_key_id.take(),
            ]
            .into_iter()
            .flatten()
            {
                let _ = entry.vault.delete(kid);
            }
            entry.establish_cred_pub_key.fill(0);
            entry.session_enc_pub_key.fill(0);
            return Err(HsmError::InternalError);
        }

        Ok(())
    }

    /// Migrate partition `pid` in place (NSSR): on one device, what a live
    /// migration does from a source device to a target. Mirrors the
    /// reference firmware's `state.migrate()` and the Uno PAL's
    /// `part_migrate`.
    ///
    /// Keeps the migrated state (sealed BK3 and its initialization flag,
    /// `Masked_BK_BOOT`, VM launch GUID) and the established session slots,
    /// marked for renegotiation; drops pending handshakes. Wipes the vault,
    /// the per-tenant state and `PartInit`'s provisioning (see
    /// [`clear_tenant_state`](Self::clear_tenant_state)), which returns the
    /// PSKs to their defaults, then regenerates the partition identity and
    /// the enable-time keys, leaving the partition `Enabled`. The partition
    /// is `Disabled` until then, so a failure leaves it not serving; a later
    /// NSSR retries the migration, and an enable restores it too. An
    /// unallocated partition is left as it is.
    pub async fn part_migrate_internal(&self, pid: u8) -> HsmResult<()> {
        let idx = pid as usize;
        if idx >= NUM_PARTITIONS {
            return Err(HsmError::InvalidArg);
        }
        let entry = &mut self.table_mut().entries[idx];
        if entry.state == HsmPartState::Unallocated {
            return Ok(());
        }
        entry.state = HsmPartState::Disabled;
        let mut session_table = core::mem::take(&mut entry.session_table);
        let survivors = session_table.backup();
        Self::clear_tenant_state(entry);
        session_table.restore(survivors);
        entry.session_table = session_table;
        // A fresh identity, as on the Uno PAL: a new id blob here, and a new
        // identity key below (the kept one is dropped so it is not restored).
        entry.id_priv = None;
        Rng::rand_bytes(&mut entry.id).map_err(|_| HsmError::InternalError)?;
        self.provision_enabled_keys(pid).await?;
        self.table_mut().entries[idx].state = HsmPartState::Enabled;
        Ok(())
    }

    /// Disable a partition: clear internal keys, nonce, vault, sessions.
    ///
    /// Transitions `Enabled → Disabled`.
    pub fn part_disable_internal(&self, pid: u8) -> HsmResult<()> {
        let table = self.table_mut();
        let idx = pid as usize;
        if idx >= NUM_PARTITIONS {
            return Err(HsmError::InvalidArg);
        }
        if !matches!(
            table.entries[idx].state,
            HsmPartState::Enabled | HsmPartState::Initializing | HsmPartState::Initialized
        ) {
            return Err(HsmError::InvalidArg);
        }

        // Preserve any live sessions across the disable as
        // NeedsRenegotiation so a subsequent ReopenSession can re-key
        // them (mirrors the reference firmware's `disable`, which does
        // `restore(backup())`).  The snapshot must be taken *before*
        // `clear_enabled_state` wipes the session table and vault.
        let entry = &mut table.entries[idx];
        let mut session_table = core::mem::take(&mut entry.session_table);
        let session_backup = session_table.backup();
        Self::clear_enabled_state(entry);
        session_table.restore(session_backup);
        entry.session_table = session_table;
        entry.state = HsmPartState::Disabled;
        Ok(())
    }

    /// Free a partition: zeroize all material and release resources.
    ///
    /// Accepts `Allocated | Enabled | Disabled → Unallocated`. Clears the
    /// enabled state first in every state, as the Uno PAL does: a failed
    /// migration leaves a `Disabled` partition holding its sealed BK3 and
    /// session reservations.
    pub fn part_free_internal(&self, pid: u8) -> HsmResult<()> {
        let table = self.table_mut();
        let idx = pid as usize;
        if idx >= NUM_PARTITIONS {
            return Err(HsmError::InvalidArg);
        }
        if table.entries[idx].state == HsmPartState::Unallocated {
            return Err(HsmError::InvalidArg);
        }

        let entry = &mut table.entries[idx];

        // Bump the partition incarnation counter so callers tracking it
        // observe the partition was freed.
        entry.gen = entry.gen.wrapping_add(1);

        // Clear internal keys/nonce/vault/sessions and the migrated state.
        Self::clear_enabled_state(entry);

        // Zeroize identity material.
        entry.id.fill(0);
        entry.id_priv = None;
        if let Some(kid) = entry.id_key_id.take() {
            let _ = entry.vault.delete(kid);
        }
        entry.leaf_cert[..entry.leaf_cert_len].fill(0);
        entry.leaf_cert_len = 0;

        // `Masked_BK_BOOT` is created at allocation and persists across
        // enable/disable; it is cleared only here, on free.
        entry.masked_bk_boot[..entry.masked_bk_boot_len as usize].fill(0);
        entry.masked_bk_boot_len = 0;

        // The published unwrapping key likewise lives until free; dropping it
        // zeroizes it.
        entry.unwrapping_key_bk = None;

        // Release resources.
        table.global_res_mask &= !entry.res_mask;
        entry.res_mask = 0;
        entry.vault = KeyVault::new(0);
        entry.state = HsmPartState::Unallocated;

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /// Generate an ECC P-384 key pair, store it in the vault, and write
    /// the raw public key coordinates (x ∥ y) into `pub_key_out`.
    ///
    /// The stored vault blob depends on `kind`: the `EstablishCred` and
    /// `SessionEncryption` keys are stored as `pub(96) ‖ priv(48)` (144 B,
    /// matching the Uno PAL and the reference on-storage layout, so ECDH
    /// derivation can split off the public half); every other kind stores
    /// the bare raw HSM-format private scalar `d` (48 B for P-384).
    ///
    /// `form` selects the public-key layout (the conversion is the
    /// driver's responsibility): [`EccForm::BE`] yields exact-width
    /// big-endian coordinates for internally-consumed keys (cert
    /// generation / POTA hashing); the PAL operand form yields the DDI
    /// wire form for wire-only keys.
    ///
    /// Bypasses [`HsmEcc::ecc_gen_keypair`] (which now requires an
    /// `HsmIo` and a scoped allocator) and drives the
    /// [`StdEcc`](crate::drivers::ecc::StdEcc) driver directly — this
    /// helper runs from the partition lifecycle task where neither
    /// an IO context nor a scoped allocator exists.
    ///
    /// Returns the vault key ID.
    async fn create_internal_ecc384_key(
        &self,
        pid: u8,
        kind: HsmVaultKeyKind,
        attrs: HsmVaultKeyAttrs,
        pct: HsmEccPct,
        form: EccForm,
        pub_key_out: &mut [u8; P384_PUB_KEY_LEN],
    ) -> HsmResult<HsmKeyId> {
        // Generate the keypair; the driver owns the public-key byte
        // order, so this layer stays free of byte-shuffling boilerplate.
        let (pk, pub_key) = self.ecc.gen_keypair(EccCurve::P384).await?;
        self.ecc.pub_coords(&pub_key, form, pub_key_out).await?;

        // Export the private key as raw HSM scalar bytes (48 B for P-384).
        // `Zeroizing` scrubs the transient heap copy on drop once the vault
        // owns its own copy.
        let priv_len = pk.hsm_bytes_len();
        let mut priv_buf = Zeroizing::new(vec![0u8; priv_len]);
        pk.to_hsm_bytes(&mut priv_buf[..priv_len])
            .map_err(|_| HsmError::EccExportError)?;
        if !matches!(pct, HsmEccPct::None) {
            let error = match kind {
                HsmVaultKeyKind::EstablishCred => HsmError::PctValidationEstablishCredEncKeyFailed,
                HsmVaultKeyKind::SessionEncryption => HsmError::PctValidationSessionEncKeyFailed,
                _ => HsmError::PartitionIdKeyGenerationPctFailed,
            };
            let vault_key = EccPrivateKey::from_hsm_bytes(&priv_buf).map_err(|_| error)?;
            let output_public =
                Self::ecc_public_from_wire(EccCurve::P384, pub_key_out, form).map_err(|_| error)?;
            if !self.ecc_pair_pct(&vault_key, &output_public, pct).await? {
                return Err(error);
            }
        }

        // The establish-credential and session-encryption keys are stored as
        // `pub(P384_PUB_KEY_LEN) ‖ priv(priv_len)` (144 B) — matching the Uno
        // PAL's `build_enable_key_blob` and the reference on-storage layout so
        // ECDH can split off the public half; every other kind stores the bare
        // private scalar.
        let key_blob = match kind {
            HsmVaultKeyKind::EstablishCred | HsmVaultKeyKind::SessionEncryption => {
                let mut blob = Zeroizing::new(Vec::with_capacity(P384_PUB_KEY_LEN + priv_len));
                blob.extend_from_slice(&pub_key_out[..P384_PUB_KEY_LEN]);
                blob.extend_from_slice(&priv_buf[..priv_len]);
                blob
            }
            _ => priv_buf,
        };

        let table = self.table_mut();
        let entry = &mut table.entries[pid as usize];
        let kid = entry.vault.create(&key_blob, kind, None, attrs)?;
        // Keep the identity key so a later enable can re-import it.
        if matches!(kind, HsmVaultKeyKind::Ecc384Private) {
            entry.id_priv = Some(key_blob);
        }
        Ok(kid)
    }

    /// Clear all state associated with an enabled partition: its per-tenant
    /// state and `PartInit`'s provisioning (see
    /// [`clear_tenant_state`](Self::clear_tenant_state)) and its migrated
    /// state (sealed BK3, VM launch GUID, BK3 init state and BK3 provisioning
    /// classification).  Does NOT change the state field.
    ///
    /// This is the clearing site shared by `part_disable_internal` and
    /// `part_free_internal`; it mirrors the prior reference firmware's
    /// `clear_partition_info` grouping so that `sealed_bk3`,
    /// `vm_launch_guid`, and BK3 init state and classification are all
    /// zeroized together whenever the partition's enabled lifecycle ends.
    fn clear_enabled_state(entry: &mut PartitionEntry) {
        Self::clear_tenant_state(entry);

        // Variable-length opaque blobs — zeroize only the valid
        // prefix to keep `clear_enabled_state` proportional to
        // touched bytes.
        entry.sealed_bk3[..entry.sealed_bk3_len as usize].fill(0);
        entry.sealed_bk3_len = 0;

        // Boot-key + BK3-incarnation state — mirrors the prior
        // reference firmware's `clear_partition_info` zeroize
        // grouping.
        entry.vm_launch_guid.fill(0);
        entry.bk3_initialized = false;
        entry.fips_provisioning_status = HsmFipsProvStatus::NotApproved;
    }

    /// Clear the per-tenant state of a partition, which a live migration
    /// does not carry: its vault and the key handles into it, identity key
    /// and certificate, enable-time public keys, nonce, sessions,
    /// credential, BK3 session key and security-domain initialization; and
    /// `PartInit`'s policy hash, so the partition is provisioned afresh; and
    /// return its PSKs to their defaults.  Leaves the migrated state and the
    /// state field.
    fn clear_tenant_state(entry: &mut PartitionEntry) {
        // Vault-backed keys whose ids live in this entry.  `id_key_id`
        // is taken (rather than vault-deleted) so `provision_enabled_keys`
        // knows to restore the identity key (from `id_priv`, kept here);
        // the vault itself is cleared wholesale below.
        drop_key(&mut entry.vault, &mut entry.establish_cred_key_id);
        drop_key(&mut entry.vault, &mut entry.session_enc_key_id);
        drop_key(&mut entry.vault, &mut entry.mk_key_id);
        drop_key(&mut entry.vault, &mut entry.unwrapping_key_id);
        drop_key(&mut entry.vault, &mut entry.pta_key_id);
        drop_key(&mut entry.vault, &mut entry.ups_key_id);
        drop_key(&mut entry.vault, &mut entry.local_mk_key_id);
        drop_key(&mut entry.vault, &mut entry.ephemeral_mk_key_id);
        drop_key(&mut entry.vault, &mut entry.sd_mk_key_id);
        entry.id_key_id = None;

        // Public-key mirrors and other non-secret fixed buffers.
        entry.establish_cred_pub_key.fill(0);
        entry.session_enc_pub_key.fill(0);
        entry.nonce.fill(0);
        entry.leaf_cert[..entry.leaf_cert_len].fill(0);
        entry.leaf_cert_len = 0;

        // Drop the vault and per-partition session table.
        entry.vault.clear();
        entry.session_table = SessionTable::new();

        // Volatile secure-BK3 provisioning ID/PIN.
        entry.bk3_prov_credential.fill(0);
        entry.bk3_prov_credential_set = false;

        // The security domain's masking key went with the vault.
        entry.sd_initialized = false;

        // Caller-presented secrets and per-session derived material.
        entry.credential.fill(0);
        entry.credential_set = false;
        entry.bk3_session.fill(0);
        entry.bk3_session_set = false;

        // Rotated PSK material: the PSKs return to their defaults.
        drop_secret(&mut entry.psk_co);
        drop_secret(&mut entry.psk_cu);

        // `PartInit`'s write-once policy hash (the PTA key went with the
        // vault above).
        drop_secret(&mut entry.policy_hash);
    }
}

/// Drop a vault-backed key if present and best-effort delete its backing
/// slot.  Vault errors are ignored: the slot is about to be overwritten or
/// released wholesale.
fn drop_key(vault: &mut KeyVault, kid: &mut Option<HsmKeyId>) {
    if let Some(k) = kid.take() {
        let _ = vault.delete(k);
    }
}

/// Zeroize an `Option<[u8; N]>` payload in place before dropping the
/// `Some`, so the bytes that live inside the entry struct are overwritten
/// (not just the discriminant — `Option<[u8; N]>` has no niche, so payload
/// storage is stable).
fn drop_secret<const N: usize>(slot: &mut Option<[u8; N]>) {
    if let Some(buf) = slot.as_mut() {
        buf.fill(0);
    }
    *slot = None;
}

// ═════════════════════════════════════════════════════════════════════════
// Property-API routing layer (formerly part_prop.rs)
// ═════════════════════════════════════════════════════════════════════════

// ─── Validation helpers ──────────────────────────────────────────────────

/// Resolve the meta for an id and validate that the expected
/// wire-kind matches the one declared by the property.
fn validate_meta(id: HsmPartPropId, expected: ExpectedKind) -> HsmResult<HsmPartPropMeta> {
    let meta = id.meta().ok_or(HsmError::InvalidArg)?;
    if !expected.matches(meta.kind) {
        return Err(HsmError::InvalidArg);
    }
    Ok(meta)
}

fn validate_set(
    id: HsmPartPropId,
    expected: ExpectedKind,
    bytes_len: Option<usize>,
) -> HsmResult<HsmPartPropMeta> {
    let meta = validate_meta(id, expected)?;
    if meta.access != HsmPartPropAccess::Rw {
        return Err(HsmError::InvalidArg);
    }
    if let Some(n) = bytes_len {
        match meta.kind {
            HsmPartPropKind::FixedBytes { len } if n == usize::from(len) => {}
            HsmPartPropKind::VarBytes { max } if n <= usize::from(max) => {}
            _ => return Err(HsmError::InvalidArg),
        }
    }
    Ok(meta)
}

fn validate_clear(id: HsmPartPropId) -> HsmResult<HsmPartPropMeta> {
    let meta = id.meta().ok_or(HsmError::InvalidArg)?;
    if meta.access != HsmPartPropAccess::Rw {
        return Err(HsmError::InvalidArg);
    }
    if meta.default != HsmPartPropDefault::AbsentUntilSet {
        return Err(HsmError::InvalidArg);
    }
    Ok(meta)
}

/// Caller-side expectation of the wire-kind for a typed accessor.
#[derive(Clone, Copy)]
enum ExpectedKind {
    U8,
    U16,
    U32,
    Bool,
    Bytes,
}

impl ExpectedKind {
    fn matches(self, kind: HsmPartPropKind) -> bool {
        matches!(
            (self, kind),
            (ExpectedKind::U8, HsmPartPropKind::U8)
                | (ExpectedKind::U16, HsmPartPropKind::U16)
                | (ExpectedKind::U32, HsmPartPropKind::U32)
                | (ExpectedKind::Bool, HsmPartPropKind::Bool)
                | (
                    ExpectedKind::Bytes,
                    HsmPartPropKind::FixedBytes { .. } | HsmPartPropKind::VarBytes { .. }
                )
        )
    }
}

// ─── std PAL constants mirrored by RO props ──────────────────────────────

// ─── HsmDmaBuf branding ─────────────────────────────────────────────────────

/// Brand a borrowed byte slice from the partition table as a
/// `&HsmDmaBuf`.  Safe on the std PAL because the partition table is
/// host-heap-resident; no real DMA constraints apply.
#[inline(always)]
fn dma(buf: &[u8]) -> &HsmDmaBuf {
    // SAFETY: std PAL has no DMA-region constraint.
    unsafe { HsmDmaBuf::from_raw(buf) }
}

// ─── PartitionEntry property dispatch ────────────────────────────────────

impl PartitionEntry {
    /// Translate `id` to the matching scalar field on this entry.
    /// All values are widened to `u32` for a uniform return type;
    /// the trait wrapper narrows back to the requested kind.
    fn prop_get_scalar(&self, id: HsmPartPropId) -> HsmResult<u32> {
        match id {
            HsmPartPropId::PART_STATE => Ok(u32::from(self.state as u8)),
            HsmPartPropId::PART_GEN => Ok(self.gen),
            HsmPartPropId::PART_RES_COUNT => Ok(self.res_mask.count_ones()),
            HsmPartPropId::BK3_INITIALIZED => Ok(u32::from(self.bk3_initialized)),
            HsmPartPropId::SD_INITIALIZED => Ok(u32::from(self.sd_initialized)),
            HsmPartPropId::FIRMWARE_FIPS_APPROVED => Ok(u32::from(self.firmware_fips_approved)),
            HsmPartPropId::FIPS_APPROVED => Ok(u32::from(
                self.firmware_fips_approved
                    && self.fips_provisioning_status == HsmFipsProvStatus::SecureApproved,
            )),
            HsmPartPropId::BK3_PROVISIONING_STATUS => {
                Ok(u32::from(self.fips_provisioning_status as u8))
            }
            HsmPartPropId::PART_ID_ECC_KEY_ID => key_id_to_u32(self.id_key_id),
            HsmPartPropId::MK_KEY_ID => key_id_to_u32(self.mk_key_id),
            HsmPartPropId::UPS_KEY_ID => key_id_to_u32(self.ups_key_id),
            HsmPartPropId::PTA_KEY_ID => key_id_to_u32(self.pta_key_id),
            HsmPartPropId::RSA_UNWRAPPING_KEY_ID => key_id_to_u32(self.unwrapping_key_id),
            HsmPartPropId::SESSION_ENC_KEY_ID => key_id_to_u32(self.session_enc_key_id),
            HsmPartPropId::ESTABLISH_CRED_KEY_ID => key_id_to_u32(self.establish_cred_key_id),
            HsmPartPropId::LOCAL_MK_KEY_ID => key_id_to_u32(self.local_mk_key_id),
            HsmPartPropId::EPHEMERAL_MK_KEY_ID => key_id_to_u32(self.ephemeral_mk_key_id),
            HsmPartPropId::SD_MK_KEY_ID => key_id_to_u32(self.sd_mk_key_id),
            _ => Err(HsmError::InvalidArg),
        }
    }

    /// Write a scalar property; `value` is in the property's native
    /// width, already validated by the trait wrapper.
    fn prop_set_scalar(&mut self, id: HsmPartPropId, value: u32) -> HsmResult<()> {
        match id {
            HsmPartPropId::PART_STATE => {
                // Raw mechanism: write the discriminant directly. Transition
                // validation + the `PartInit` provisioning gate are upper-layer
                // policy (`part_state::part_set_state`); the undo log restores
                // prior states through this raw path.
                self.state = HsmPartState::from_u8(value as u8).ok_or(HsmError::InvalidArg)?;
                Ok(())
            }
            HsmPartPropId::MK_KEY_ID => {
                self.mk_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::UPS_KEY_ID => {
                // Raw mechanism; write-once is upper-layer policy
                // (`part_state::part_set_ups_key_id`).
                self.ups_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::PTA_KEY_ID => {
                // Raw mechanism; write-once is upper-layer policy
                // (`part_state::part_set_pta_key_id`).
                self.pta_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::SESSION_ENC_KEY_ID => {
                self.session_enc_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::LOCAL_MK_KEY_ID => {
                self.local_mk_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::EPHEMERAL_MK_KEY_ID => {
                self.ephemeral_mk_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::SD_MK_KEY_ID => {
                self.sd_mk_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::ESTABLISH_CRED_KEY_ID => {
                self.establish_cred_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::RSA_UNWRAPPING_KEY_ID => {
                // Settable for EstablishCredential's post-migration re-import.
                self.unwrapping_key_id = Some(HsmKeyId::from(value as u16));
                Ok(())
            }
            HsmPartPropId::BK3_INITIALIZED => {
                // One-shot gate: false→true is the only legal
                // transition.  Re-asserting true returns
                // Bk3AlreadyInitialized; clearing back to false is
                // rejected (reset happens PAL-internally on free /
                // NSSR).
                let want = value != 0;
                if !want {
                    return Err(HsmError::InvalidArg);
                }
                if self.bk3_initialized {
                    return Err(HsmError::Bk3AlreadyInitialized);
                }
                self.bk3_initialized = true;
                Ok(())
            }
            HsmPartPropId::SD_INITIALIZED => {
                // One-shot claim: a redundant `true` fails the race and
                // returns SdAlreadyInitialized.  `false` is permitted so
                // the TBOR undo log can roll the claim back on a failed
                // command; PAL-internal reset also clears it on free /
                // NSSR.
                let want = value != 0;
                if want && self.sd_initialized {
                    return Err(HsmError::SdAlreadyInitialized);
                }
                self.sd_initialized = want;
                Ok(())
            }
            HsmPartPropId::BK3_PROVISIONING_STATUS => {
                // Classification only; reset happens PAL-internally.
                let status = match HsmFipsProvStatus::from_u8(value as u8) {
                    Some(
                        status @ (HsmFipsProvStatus::SecureApproved
                        | HsmFipsProvStatus::LegacyUnapproved),
                    ) => status,
                    _ => return Err(HsmError::InvalidArg),
                };
                self.fips_provisioning_status = status;
                Ok(())
            }
            // GEN/SVN/RES_COUNT/PART_ID_ECC_KEY_ID are Ro
            // — rejected by validate_set.  Non-scalar ids — rejected
            // by the kind check.
            _ => Err(HsmError::InvalidArg),
        }
    }

    /// Borrow the bytes of a present byte property, or
    /// `Err(PartPropNotFound)` if the slot is absent.
    fn prop_get_bytes(&self, id: HsmPartPropId) -> HsmResult<&[u8]> {
        match id {
            HsmPartPropId::PART_ID => Ok(&self.id),
            HsmPartPropId::PSK_CO => Ok(self
                .psk_co
                .as_ref()
                .map(|a| a.as_slice())
                .unwrap_or(DEFAULT_PSK_CO.as_slice())),
            HsmPartPropId::PSK_CU => Ok(self
                .psk_cu
                .as_ref()
                .map(|a| a.as_slice())
                .unwrap_or(DEFAULT_PSK_CU.as_slice())),
            HsmPartPropId::CREDENTIAL => {
                if !self.credential_set {
                    return Err(HsmError::PartPropNotFound);
                }
                // CREDENTIAL is 32 B: id (16) ‖ pin (16) — returned as
                // the full blob.  Consumers in `fw/core/lib` (e.g.
                // `part_verify_credential`) compare both halves in
                // constant time.
                Ok(&self.credential)
            }
            HsmPartPropId::BK3_PROV_CREDENTIAL => {
                if !self.bk3_prov_credential_set {
                    return Err(HsmError::PartPropNotFound);
                }
                Ok(&self.bk3_prov_credential)
            }
            HsmPartPropId::NONCE => Ok(&self.nonce),
            HsmPartPropId::SEALED_BK3 => {
                let n = self.sealed_bk3_len as usize;
                if n == 0 {
                    return Err(HsmError::PartPropNotFound);
                }
                Ok(&self.sealed_bk3[..n])
            }
            HsmPartPropId::MASKED_BK_BOOT => {
                let n = self.masked_bk_boot_len as usize;
                if n == 0 {
                    return Err(HsmError::PartPropNotFound);
                }
                Ok(&self.masked_bk_boot[..n])
            }
            HsmPartPropId::VM_LAUNCH_GUID => Ok(&self.vm_launch_guid),
            HsmPartPropId::SESSION_ENC_ECC_PUB_KEY => Ok(&self.session_enc_pub_key),
            // All-zero coordinates (not a P-384 point) mark a cleared key.
            HsmPartPropId::ESTABLISH_CRED_ECC_PUB_KEY => {
                if self.establish_cred_pub_key.iter().all(|&b| b == 0) {
                    return Err(HsmError::PartPropNotFound);
                }
                Ok(&self.establish_cred_pub_key)
            }
            HsmPartPropId::BK3_SESSION => {
                if !self.bk3_session_set {
                    return Err(HsmError::PartPropNotFound);
                }
                Ok(&self.bk3_session)
            }
            HsmPartPropId::POLICY_HASH => self
                .policy_hash
                .as_ref()
                .map(|a| a.as_slice())
                .ok_or(HsmError::PartPropNotFound),
            _ => Err(HsmError::InvalidArg),
        }
    }

    /// Write a byte property; `data` length already validated.
    fn prop_set_bytes(&mut self, id: HsmPartPropId, data: &[u8]) -> HsmResult<()> {
        match id {
            HsmPartPropId::BK3_PROV_CREDENTIAL => {
                if self.bk3_prov_credential_set {
                    return Err(HsmError::Bk3PinAlreadySet);
                }
                if data[..16] == [0; 16] || data[16..] == [0; 16] {
                    return Err(HsmError::InvalidAppCredentials);
                }
                self.bk3_prov_credential.fill(0);
                self.bk3_prov_credential.copy_from_slice(data);
                self.bk3_prov_credential_set = true;
                Ok(())
            }
            HsmPartPropId::PSK_CO => {
                if let Some(prev) = self.psk_co.as_mut() {
                    prev.fill(0);
                }
                let mut buf = [0u8; PSK_LEN];
                buf.copy_from_slice(data);
                self.psk_co = Some(buf);
                Ok(())
            }
            HsmPartPropId::PSK_CU => {
                if let Some(prev) = self.psk_cu.as_mut() {
                    prev.fill(0);
                }
                let mut buf = [0u8; PSK_LEN];
                buf.copy_from_slice(data);
                self.psk_cu = Some(buf);
                Ok(())
            }
            HsmPartPropId::CREDENTIAL => {
                // Write-once per credential lifecycle: production
                // re-set is rejected with `VaultAppLimitReached`,
                // matching the reference firmware's
                // `verify_cred_is_not_set` invariant.  Internal reset
                // (partition free / NSSR) goes through `prop_clear` /
                // direct field zeroing, not this path.
                if self.credential_set {
                    return Err(HsmError::VaultAppLimitReached);
                }
                // Reject all-zero id or pin halves — that value is the
                // sentinel `verify_user_cred_is_set` uses for "unset",
                // so accepting it would corrupt the lifecycle.
                if data[..16] == [0u8; 16] || data[16..32] == [0u8; 16] {
                    return Err(HsmError::InvalidAppCredentials);
                }
                self.credential.fill(0);
                self.credential.copy_from_slice(&data[..32]);
                self.credential_set = true;
                Ok(())
            }
            HsmPartPropId::SEALED_BK3 => {
                // Write-once per power cycle: a second SetSealedBk3
                // without an intervening clear (free / NSSR /
                // explicit `prop_clear`) returns `SealedBk3AlreadySet`
                // to preserve the wire-visible legacy behaviour.
                if self.sealed_bk3_len != 0 {
                    return Err(HsmError::SealedBk3AlreadySet);
                }
                self.sealed_bk3.fill(0);
                self.sealed_bk3[..data.len()].copy_from_slice(data);
                self.sealed_bk3_len = data.len() as u32;
                Ok(())
            }
            HsmPartPropId::MASKED_BK_BOOT => {
                self.masked_bk_boot.fill(0);
                self.masked_bk_boot[..data.len()].copy_from_slice(data);
                self.masked_bk_boot_len = data.len() as u32;
                Ok(())
            }
            HsmPartPropId::POLICY_HASH => {
                if self.policy_hash.is_some() {
                    return Err(HsmError::InvalidArg);
                }
                let mut buf = [0u8; POLICY_HASH_LEN];
                buf.copy_from_slice(data);
                self.policy_hash = Some(buf);
                Ok(())
            }
            HsmPartPropId::BK3_SESSION => {
                self.bk3_session.fill(0);
                self.bk3_session.copy_from_slice(data);
                self.bk3_session_set = true;
                Ok(())
            }
            HsmPartPropId::NONCE => {
                self.nonce.copy_from_slice(data);
                Ok(())
            }
            HsmPartPropId::ESTABLISH_CRED_ECC_PUB_KEY => {
                self.establish_cred_pub_key.copy_from_slice(data);
                Ok(())
            }
            // ID/VM_LAUNCH_GUID are Ro —
            // rejected by validate_set.  Others are non-byte kinds.
            _ => Err(HsmError::InvalidArg),
        }
    }

    /// Reset a property to its absent state.  Only `AbsentUntilSet`
    /// props reach here (enforced by validate_clear).
    fn prop_clear(&mut self, id: HsmPartPropId) -> HsmResult<()> {
        match id {
            HsmPartPropId::BK3_PROV_CREDENTIAL => {
                self.bk3_prov_credential.fill(0);
                self.bk3_prov_credential_set = false;
                Ok(())
            }
            HsmPartPropId::ESTABLISH_CRED_ECC_PUB_KEY => {
                self.establish_cred_pub_key.fill(0);
                Ok(())
            }
            // Scalar Rw + Abs.
            HsmPartPropId::MK_KEY_ID => {
                self.mk_key_id = None;
                Ok(())
            }
            HsmPartPropId::UPS_KEY_ID => {
                self.ups_key_id = None;
                Ok(())
            }
            HsmPartPropId::PTA_KEY_ID => {
                self.pta_key_id = None;
                Ok(())
            }
            HsmPartPropId::SESSION_ENC_KEY_ID => {
                self.session_enc_key_id = None;
                Ok(())
            }
            HsmPartPropId::LOCAL_MK_KEY_ID => {
                self.local_mk_key_id = None;
                Ok(())
            }
            HsmPartPropId::EPHEMERAL_MK_KEY_ID => {
                self.ephemeral_mk_key_id = None;
                Ok(())
            }
            HsmPartPropId::SD_MK_KEY_ID => {
                self.sd_mk_key_id = None;
                Ok(())
            }
            HsmPartPropId::ESTABLISH_CRED_KEY_ID => {
                self.establish_cred_key_id = None;
                Ok(())
            }
            // Byte Rw + Abs.
            HsmPartPropId::PSK_CO => {
                if let Some(prev) = self.psk_co.as_mut() {
                    prev.fill(0);
                }
                self.psk_co = None;
                Ok(())
            }
            HsmPartPropId::PSK_CU => {
                if let Some(prev) = self.psk_cu.as_mut() {
                    prev.fill(0);
                }
                self.psk_cu = None;
                Ok(())
            }
            HsmPartPropId::CREDENTIAL => {
                self.credential.fill(0);
                self.credential_set = false;
                Ok(())
            }
            HsmPartPropId::SEALED_BK3 => {
                self.sealed_bk3.fill(0);
                self.sealed_bk3_len = 0;
                Ok(())
            }
            HsmPartPropId::MASKED_BK_BOOT => {
                self.masked_bk_boot.fill(0);
                self.masked_bk_boot_len = 0;
                Ok(())
            }
            HsmPartPropId::POLICY_HASH => {
                self.policy_hash = None;
                Ok(())
            }
            HsmPartPropId::BK3_SESSION => {
                self.bk3_session.fill(0);
                self.bk3_session_set = false;
                Ok(())
            }
            _ => Err(HsmError::InvalidArg),
        }
    }
}

fn key_id_to_u32(opt: Option<HsmKeyId>) -> HsmResult<u32> {
    opt.map(|k| u32::from(u16::from(k)))
        .ok_or(HsmError::PartPropNotFound)
}

// ─── StdHsmPal inherent property impls ───────────────────────────────────

impl StdHsmPal {
    /// Borrow `&PartitionEntry` for the calling partition with the
    /// lifecycle gate appropriate for reading the property.
    ///
    /// - STATE: any state (including Unallocated) — direct array access.
    /// - sensitive: Enabled | Initializing (via `serving_part`).
    /// - other:    Allocated | Initializing | Enabled | Disabled
    ///   (via `active_part`).
    fn prop_borrow_get(
        &self,
        io: &StdHsmIo,
        id: HsmPartPropId,
        meta: &HsmPartPropMeta,
    ) -> HsmResult<&PartitionEntry> {
        if id == HsmPartPropId::PART_STATE {
            let idx = Self::part_idx(io.pid())?;
            return Ok(&self.table().entries[idx]);
        }
        if meta.sensitive {
            self.serving_part(io.pid())
        } else {
            self.active_part(io.pid())
        }
    }

    /// Mutable counterpart of [`Self::prop_borrow_get`].  Writes use
    /// the same gating but always need at least Allocated.
    #[allow(clippy::mut_from_ref)]
    fn prop_borrow_set(
        &self,
        io: &StdHsmIo,
        id: HsmPartPropId,
        meta: &HsmPartPropMeta,
    ) -> HsmResult<&mut PartitionEntry> {
        if id == HsmPartPropId::PART_STATE {
            let idx = Self::part_idx(io.pid())?;
            return Ok(&mut self.table_mut().entries[idx]);
        }
        if meta.sensitive {
            self.serving_part_mut(io.pid())
        } else {
            self.active_part_mut(io.pid())
        }
    }

    pub(crate) fn prop_get_u8(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<u8> {
        let meta = validate_meta(id, ExpectedKind::U8)?;
        let entry = self.prop_borrow_get(io, id, &meta)?;
        Ok(entry.prop_get_scalar(id)? as u8)
    }

    pub(crate) fn prop_set_u8(&self, io: &StdHsmIo, id: HsmPartPropId, value: u8) -> HsmResult<()> {
        let meta = validate_set(id, ExpectedKind::U8, None)?;
        let entry = self.prop_borrow_set(io, id, &meta)?;
        entry.prop_set_scalar(id, u32::from(value))
    }

    pub(crate) fn prop_get_u16(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<u16> {
        let meta = validate_meta(id, ExpectedKind::U16)?;
        let entry = self.prop_borrow_get(io, id, &meta)?;
        Ok(entry.prop_get_scalar(id)? as u16)
    }

    pub(crate) fn prop_set_u16(
        &self,
        io: &StdHsmIo,
        id: HsmPartPropId,
        value: u16,
    ) -> HsmResult<()> {
        let meta = validate_set(id, ExpectedKind::U16, None)?;
        let entry = self.prop_borrow_set(io, id, &meta)?;
        entry.prop_set_scalar(id, u32::from(value))
    }

    pub(crate) fn prop_get_u32(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<u32> {
        let meta = validate_meta(id, ExpectedKind::U32)?;
        let entry = self.prop_borrow_get(io, id, &meta)?;
        entry.prop_get_scalar(id)
    }

    pub(crate) fn prop_set_u32(
        &self,
        io: &StdHsmIo,
        id: HsmPartPropId,
        value: u32,
    ) -> HsmResult<()> {
        let meta = validate_set(id, ExpectedKind::U32, None)?;
        let entry = self.prop_borrow_set(io, id, &meta)?;
        entry.prop_set_scalar(id, value)
    }

    pub(crate) fn prop_get_bool(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<bool> {
        let meta = validate_meta(id, ExpectedKind::Bool)?;
        let entry = self.prop_borrow_get(io, id, &meta)?;
        Ok(entry.prop_get_scalar(id)? != 0)
    }

    pub(crate) fn prop_set_bool(
        &self,
        io: &StdHsmIo,
        id: HsmPartPropId,
        value: bool,
    ) -> HsmResult<()> {
        let meta = validate_set(id, ExpectedKind::Bool, None)?;
        let entry = self.prop_borrow_set(io, id, &meta)?;
        entry.prop_set_scalar(id, u32::from(value))
    }

    pub(crate) fn prop_get_bytes<'a>(
        &'a self,
        io: &StdHsmIo,
        id: HsmPartPropId,
    ) -> HsmResult<&'a HsmDmaBuf> {
        let meta = validate_meta(id, ExpectedKind::Bytes)?;
        let entry = self.prop_borrow_get(io, id, &meta)?;
        let bytes = entry.prop_get_bytes(id)?;
        if let HsmPartPropKind::FixedBytes { len } = meta.kind {
            if bytes.len() != usize::from(len) {
                return Err(HsmError::InternalError);
            }
        }
        Ok(dma(bytes))
    }

    pub(crate) fn prop_set_bytes(
        &self,
        io: &StdHsmIo,
        id: HsmPartPropId,
        data: &HsmDmaBuf,
    ) -> HsmResult<()> {
        let meta = validate_set(id, ExpectedKind::Bytes, Some(data.len()))?;
        let entry = self.prop_borrow_set(io, id, &meta)?;
        entry.prop_set_bytes(id, data)
    }

    pub(crate) fn prop_clear(&self, io: &StdHsmIo, id: HsmPartPropId) -> HsmResult<()> {
        let meta = validate_clear(id)?;
        let entry = self.prop_borrow_set(io, id, &meta)?;
        entry.prop_clear(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_approval_requires_firmware_and_secure_provisioning() {
        let pal = StdHsmPal::default();
        pal.table_mut().entries[0].state = HsmPartState::Enabled;
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let io = StdHsmIo::admin(HsmPartId::from(0u8), 0, tx);
        for firmware in [false, true] {
            pal.test_set_firmware_fips_approved(io.pid(), firmware);
            for status in [
                HsmFipsProvStatus::NotApproved,
                HsmFipsProvStatus::SecureApproved,
                HsmFipsProvStatus::LegacyUnapproved,
            ] {
                pal.table_mut().entries[0].fips_provisioning_status = status;
                assert_eq!(
                    pal.part_prop_get_bool(&io, HsmPartPropId::FIPS_APPROVED),
                    Ok(firmware && status == HsmFipsProvStatus::SecureApproved)
                );
            }
        }
        assert_eq!(
            pal.part_prop_set_bool(&io, HsmPartPropId::FIPS_APPROVED, true),
            Err(HsmError::InvalidArg)
        );
        assert_eq!(
            pal.part_prop_set_bool(&io, HsmPartPropId::FIRMWARE_FIPS_APPROVED, true),
            Err(HsmError::InvalidArg)
        );
    }

    #[tokio::test]
    async fn lazy_unwrapping_key_pct_failure_does_not_publish_key() {
        let (_tx, rx) = async_channel::bounded(1);
        let pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        pal.part_alloc_internal(1, 1)
            .await
            .expect("allocate partition");
        let pid = HsmPartId::from(1u8);
        pal.rsa_pct_fail.set(true);
        assert_eq!(
            pal.provision_unwrapping_key(pid),
            Err(HsmError::PctValidationUnwrappingKeyFailed)
        );
        assert!(pal
            .active_part(pid)
            .expect("partition")
            .unwrapping_key_id
            .is_none());
        pal.rsa_pct_fail.set(false);
        pal.provision_unwrapping_key(pid).expect("PCT passed");
        assert!(pal
            .active_part(pid)
            .expect("partition")
            .unwrapping_key_id
            .is_some());
    }

    #[tokio::test]
    async fn unwrapping_key_survives_migration_and_is_dropped_on_free() {
        let (_tx, rx) = async_channel::bounded(1);
        let pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        pal.part_alloc_internal(1, 1)
            .await
            .expect("allocate partition");
        let pid = HsmPartId::from(1u8);
        pal.provision_unwrapping_key(pid).expect("generate");
        let published = pal.active_part(pid).unwrap().unwrapping_key_bk.clone();
        assert!(published.is_some());

        pal.part_migrate_internal(1).await.expect("migrate");
        assert!(pal.active_part(pid).unwrap().unwrapping_key_id.is_none());
        pal.provision_unwrapping_key(pid).expect("re-import");
        let entry = pal.active_part(pid).unwrap();
        let kid = entry.unwrapping_key_id.expect("imported");
        assert_eq!(
            entry.vault.key(kid).unwrap(),
            published.as_ref().unwrap().as_slice()
        );

        pal.part_free_internal(1).unwrap();
        assert!(pal.table().entries[1].unwrapping_key_bk.is_none());
    }

    #[tokio::test]
    async fn failed_migration_leaves_partition_disabled_until_retried() {
        let (_tx, rx) = async_channel::bounded(1);
        let pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        pal.part_alloc_internal(1, 1)
            .await
            .expect("allocate partition");
        pal.part_enable_internal(1).await.expect("enable");
        pal.table_mut().entries[1].state = HsmPartState::Initialized;

        pal.ecc_pct_fail.set(true);
        assert!(pal.part_migrate_internal(1).await.is_err());
        assert_eq!(pal.table().entries[1].state, HsmPartState::Disabled);

        pal.ecc_pct_fail.set(false);
        pal.part_migrate_internal(1)
            .await
            .expect("retried migration");
        let entry = &pal.table().entries[1];
        assert_eq!(entry.state, HsmPartState::Enabled);
        assert!(entry.id_key_id.is_some());
    }

    #[tokio::test]
    async fn failed_migration_keeps_migrated_state_until_enable_or_free() {
        let (_tx, rx) = async_channel::bounded(1);
        let pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        pal.part_alloc_internal(1, 1)
            .await
            .expect("allocate partition");
        pal.part_enable_internal(1).await.expect("enable");
        let entry = &mut pal.table_mut().entries[1];
        entry.sealed_bk3[..4].copy_from_slice(&[1, 2, 3, 4]);
        entry.sealed_bk3_len = 4;
        entry.bk3_initialized = true;
        let session = entry
            .session_table
            .create(HsmKeyId::from(1))
            .expect("session");

        // An enable completes the failed migration, keeping BK3's one-shot
        // initialization with the sealed BK3.
        pal.ecc_pct_fail.set(true);
        assert!(pal.part_migrate_internal(1).await.is_err());
        pal.ecc_pct_fail.set(false);
        pal.part_enable_internal(1).await.expect("enable");
        let entry = &pal.table().entries[1];
        assert!(entry.bk3_initialized);
        assert_eq!(entry.sealed_bk3_len, 4);
        assert!(matches!(
            entry.session_table.state(session),
            HsmSessionState::NeedsRenegotiation
        ));

        // A free leaves none of it to the next allocation.
        pal.ecc_pct_fail.set(true);
        assert!(pal.part_migrate_internal(1).await.is_err());
        pal.ecc_pct_fail.set(false);
        pal.part_free_internal(1).expect("free");
        pal.part_alloc_internal(1, 1)
            .await
            .expect("reallocate partition");
        let entry = &pal.table().entries[1];
        assert!(!entry.bk3_initialized);
        assert_eq!(entry.sealed_bk3_len, 0);
        assert!(matches!(
            entry.session_table.state(session),
            HsmSessionState::Invalid
        ));
    }

    #[tokio::test]
    async fn internal_key_pct_failure_reports_key_kind() {
        let (_tx, rx) = async_channel::bounded(1);
        let pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        pal.ecc_pct_fail.set(true);
        for (kind, error) in [
            (
                HsmVaultKeyKind::Ecc384Private,
                HsmError::PartitionIdKeyGenerationPctFailed,
            ),
            (
                HsmVaultKeyKind::EstablishCred,
                HsmError::PctValidationEstablishCredEncKeyFailed,
            ),
            (
                HsmVaultKeyKind::SessionEncryption,
                HsmError::PctValidationSessionEncKeyFailed,
            ),
        ] {
            let mut public = [0u8; P384_PUB_KEY_LEN];
            let pct = if kind == HsmVaultKeyKind::Ecc384Private {
                HsmEccPct::SignVerify
            } else {
                HsmEccPct::KeyAgreement
            };
            assert_eq!(
                pal.create_internal_ecc384_key(
                    0,
                    kind,
                    HsmVaultKeyAttrs::new(),
                    pct,
                    EccForm::of::<StdHsmPal>(),
                    &mut public,
                )
                .await
                .unwrap_err(),
                error
            );
        }
    }

    #[test]
    fn bk3_provisioning_status_accepts_only_secure_or_legacy() {
        let id = HsmPartPropId::BK3_PROVISIONING_STATUS;
        let mut entry = fresh_entry();
        for invalid in [0, 3] {
            assert!(matches!(
                entry.prop_set_scalar(id, invalid),
                Err(HsmError::InvalidArg)
            ));
        }
        assert_eq!(entry.prop_get_scalar(id).unwrap(), 0);
        for status in [1, 2] {
            entry.prop_set_scalar(id, status).unwrap();
            assert_eq!(entry.prop_get_scalar(id).unwrap(), status);
        }
    }

    #[test]
    fn bk3_pin_is_separate_write_once_and_zeroized_on_clear() {
        let mut entry = fresh_entry();
        let id = HsmPartPropId::BK3_PROV_CREDENTIAL;
        assert!(matches!(
            entry.prop_get_bytes(id),
            Err(HsmError::PartPropNotFound)
        ));
        entry.prop_set_bytes(id, &[0x62; 32]).unwrap();
        assert!(!entry.credential_set);
        assert!(matches!(
            entry.prop_set_bytes(id, &[0x63; 32]),
            Err(HsmError::Bk3PinAlreadySet)
        ));
        entry.prop_clear(id).unwrap();
        assert_eq!(entry.bk3_prov_credential, [0; 32]);
        assert!(matches!(
            entry.prop_set_bytes(id, &[0; 32]),
            Err(HsmError::InvalidAppCredentials)
        ));
        entry.prop_set_bytes(id, &[0x64; 32]).unwrap();
        StdHsmPal::clear_enabled_state(&mut entry);
        assert_eq!(entry.bk3_prov_credential, [0; 32]);
        assert!(!entry.bk3_prov_credential_set);
        assert_eq!(
            entry.fips_provisioning_status,
            HsmFipsProvStatus::NotApproved
        );
    }

    #[tokio::test]
    async fn bk3_provisioning_survives_nssr_but_not_disable() -> HsmResult<()> {
        let (_tx, rx) = async_channel::bounded(1);
        let pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        {
            let entry = &mut pal.table_mut().entries[0];
            entry.state = HsmPartState::Allocated;
            entry.res_mask = 1;
            entry.vault = KeyVault::new(1);
        }
        pal.part_enable_internal(0).await?;

        let boot = [0x71; 80];
        let sealed = [0x72; 64];
        // Include fresh, unsealed, sealed and explicitly cleared BK3 states.
        for (initialized, status, has_boot, has_sealed) in [
            (false, HsmFipsProvStatus::NotApproved, true, false),
            (true, HsmFipsProvStatus::NotApproved, true, true),
            (true, HsmFipsProvStatus::LegacyUnapproved, true, false),
            (true, HsmFipsProvStatus::SecureApproved, true, false),
            (true, HsmFipsProvStatus::LegacyUnapproved, true, true),
            (true, HsmFipsProvStatus::SecureApproved, true, true),
            (false, HsmFipsProvStatus::NotApproved, false, false),
        ] {
            {
                let entry = &mut pal.table_mut().entries[0];
                entry.masked_bk_boot.fill(0);
                entry.masked_bk_boot_len = if has_boot {
                    entry.masked_bk_boot[..boot.len()].copy_from_slice(&boot);
                    boot.len() as u32
                } else {
                    0
                };
                entry.sealed_bk3.fill(0);
                entry.sealed_bk3_len = if has_sealed {
                    entry.sealed_bk3[..sealed.len()].copy_from_slice(&sealed);
                    sealed.len() as u32
                } else {
                    0
                };
                entry.bk3_initialized = initialized;
                entry.fips_provisioning_status = status;
                entry.vm_launch_guid = [0x73; VM_LAUNCH_GUID_LEN];
            }

            for _ in 0..2 {
                let (old_nonce, old_public_key) = {
                    let entry = &mut pal.table_mut().entries[0];
                    entry.credential = [0x74; 32];
                    entry.credential_set = true;
                    entry.bk3_prov_credential = [0x75; 32];
                    entry.bk3_prov_credential_set = true;
                    entry.bk3_session = [0x76; 48];
                    entry.bk3_session_set = true;
                    (entry.nonce, entry.establish_cred_pub_key)
                };

                pal.part_migrate_internal(0).await?;
                let entry = &pal.table().entries[0];
                assert_eq!(entry.state, HsmPartState::Enabled);
                assert_eq!(entry.credential, [0; 32]);
                assert!(!entry.credential_set);
                assert_eq!(entry.bk3_prov_credential, [0; 32]);
                assert!(!entry.bk3_prov_credential_set);
                assert_eq!(entry.bk3_session, [0; 48]);
                assert!(!entry.bk3_session_set);
                assert_eq!(
                    entry.masked_bk_boot_len as usize,
                    if has_boot { boot.len() } else { 0 }
                );
                assert_eq!(
                    entry.sealed_bk3_len as usize,
                    if has_sealed { sealed.len() } else { 0 }
                );
                assert_eq!(
                    &entry.masked_bk_boot[..entry.masked_bk_boot_len as usize],
                    if has_boot { &boot[..] } else { &[] }
                );
                assert_eq!(
                    &entry.sealed_bk3[..entry.sealed_bk3_len as usize],
                    if has_sealed { &sealed[..] } else { &[] }
                );
                assert_eq!(entry.bk3_initialized, initialized);
                assert_eq!(entry.fips_provisioning_status, status);
                assert_eq!(entry.vm_launch_guid, [0x73; VM_LAUNCH_GUID_LEN]);
                assert_ne!(entry.nonce, old_nonce);
                assert_ne!(entry.establish_cred_pub_key, old_public_key);
            }
        }

        // Disable revokes the migrated BK3 state but keeps Masked_BK_BOOT.
        {
            let entry = &mut pal.table_mut().entries[0];
            entry.masked_bk_boot[..boot.len()].copy_from_slice(&boot);
            entry.masked_bk_boot_len = boot.len() as u32;
            entry.sealed_bk3[..sealed.len()].copy_from_slice(&sealed);
            entry.sealed_bk3_len = sealed.len() as u32;
            entry.bk3_initialized = true;
            entry.fips_provisioning_status = HsmFipsProvStatus::SecureApproved;
        }
        pal.part_disable_internal(0)?;
        let entry = &pal.table().entries[0];
        assert_eq!(entry.state, HsmPartState::Disabled);
        assert_eq!(entry.masked_bk_boot_len as usize, boot.len());
        assert_eq!(entry.sealed_bk3_len, 0);
        assert!(!entry.bk3_initialized);
        assert_eq!(
            entry.fips_provisioning_status,
            HsmFipsProvStatus::NotApproved
        );
        assert_eq!(entry.vm_launch_guid, [0; VM_LAUNCH_GUID_LEN]);
        Ok(())
    }

    #[test]
    fn bk3_free_wipes_provisioning_even_after_disable() -> HsmResult<()> {
        for state in [
            HsmPartState::Allocated,
            HsmPartState::Enabled,
            HsmPartState::Disabled,
        ] {
            let pal = StdHsmPal::default();
            {
                let entry = &mut pal.table_mut().entries[0];
                entry.state = state;
                entry.res_mask = 1;
                entry.masked_bk_boot[..80].fill(0x71);
                entry.masked_bk_boot_len = 80;
                entry.sealed_bk3[..64].fill(0x72);
                entry.sealed_bk3_len = 64;
                entry.bk3_initialized = true;
                entry.fips_provisioning_status = HsmFipsProvStatus::SecureApproved;
                entry.vm_launch_guid = [0x73; VM_LAUNCH_GUID_LEN];
            }
            pal.part_free_internal(0)?;
            let entry = &pal.table().entries[0];
            assert_eq!(entry.state, HsmPartState::Unallocated);
            assert_eq!(entry.masked_bk_boot, [0; MASKED_BK_BOOT_LEN]);
            assert_eq!(entry.masked_bk_boot_len, 0);
            assert_eq!(entry.sealed_bk3, [0; SEALED_BK3_SIZE]);
            assert_eq!(entry.sealed_bk3_len, 0);
            assert!(!entry.bk3_initialized);
            assert_eq!(
                entry.fips_provisioning_status,
                HsmFipsProvStatus::NotApproved
            );
            assert_eq!(entry.vm_launch_guid, [0; VM_LAUNCH_GUID_LEN]);
        }
        Ok(())
    }

    #[test]
    fn partition_table_initialization_fits_small_stack() {
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(|| drop(PartitionTable::default()))
            .expect("spawn small-stack thread")
            .join()
            .expect("construct partition table without overflowing the stack");
    }

    #[test]
    fn partition_index_rejects_wide_ids_without_aliasing() {
        assert_eq!(StdHsmPal::part_idx(HsmPartId::from(64u8)), Ok(64));
        for id in [65u8, u8::MAX] {
            assert_eq!(
                StdHsmPal::part_idx(HsmPartId::from(id)),
                Err(HsmError::InvalidArg)
            );
        }
        for id in [256u16, 257, 320, u16::MAX] {
            assert!(HsmPartId::try_from(id).is_err());
        }
    }

    fn fresh_entry() -> PartitionEntry {
        PartitionEntry::default()
    }

    #[test]
    fn validate_meta_rejects_unknown_id() {
        let bad = HsmPartPropId::from(0xFFFFu16);
        assert!(matches!(
            validate_meta(bad, ExpectedKind::U8),
            Err(HsmError::InvalidArg)
        ));
    }

    #[test]
    fn validate_meta_rejects_kind_mismatch() {
        // STATE is U8; asking via U32 must fail.
        assert!(matches!(
            validate_meta(HsmPartPropId::PART_STATE, ExpectedKind::U32),
            Err(HsmError::InvalidArg)
        ));
    }

    #[test]
    fn validate_set_rejects_ro_props() {
        // GEN is Ro.
        assert!(matches!(
            validate_set(HsmPartPropId::PART_GEN, ExpectedKind::U32, None),
            Err(HsmError::InvalidArg)
        ));
    }

    #[test]
    fn validate_set_rejects_bad_bytes_len() {
        // POLICY is FixedBytes{POLICY_HASH_LEN}; wrong len rejected.
        assert!(matches!(
            validate_set(
                HsmPartPropId::POLICY_HASH,
                ExpectedKind::Bytes,
                Some(POLICY_HASH_LEN + 1)
            ),
            Err(HsmError::InvalidArg)
        ));
        // SEALED_BK3 is VarBytes{SEALED_BK3_MAX_LEN}; over max rejected.
        assert!(matches!(
            validate_set(
                HsmPartPropId::SEALED_BK3,
                ExpectedKind::Bytes,
                Some(usize::from(SEALED_BK3_MAX_LEN) + 1)
            ),
            Err(HsmError::InvalidArg)
        ));
        // SEALED_BK3 accepts <= max (including zero).
        assert!(validate_set(HsmPartPropId::SEALED_BK3, ExpectedKind::Bytes, Some(0)).is_ok());
    }

    #[test]
    fn validate_clear_rejects_required_present() {
        // NONCE is Required + Ro.
        assert!(matches!(
            validate_clear(HsmPartPropId::NONCE),
            Err(HsmError::InvalidArg)
        ));
        // PSK_CO is Required + Rw; clear still rejected.
        assert!(matches!(
            validate_clear(HsmPartPropId::PSK_CO),
            Err(HsmError::InvalidArg)
        ));
    }

    #[test]
    fn scalar_round_trip_mk_key_id() {
        let mut e = fresh_entry();
        // Absent until set.
        assert!(matches!(
            e.prop_get_scalar(HsmPartPropId::MK_KEY_ID),
            Err(HsmError::PartPropNotFound)
        ));
        e.prop_set_scalar(HsmPartPropId::MK_KEY_ID, 0x4242).unwrap();
        assert_eq!(
            e.prop_get_scalar(HsmPartPropId::MK_KEY_ID).unwrap(),
            0x4242u32
        );
        e.prop_clear(HsmPartPropId::MK_KEY_ID).unwrap();
        assert!(matches!(
            e.prop_get_scalar(HsmPartPropId::MK_KEY_ID),
            Err(HsmError::PartPropNotFound)
        ));
    }

    #[test]
    fn scalar_state_round_trip() {
        let mut e = fresh_entry();
        assert_eq!(e.prop_get_scalar(HsmPartPropId::PART_STATE).unwrap(), 0); // Unallocated
                                                                              // The generic prop setter is a raw mechanism: any valid state byte
                                                                              // is written directly (transition policy lives in
                                                                              // `part_state::part_set_state`, exercised by the PartInit emu tests).
        e.prop_set_scalar(HsmPartPropId::PART_STATE, HsmPartState::Enabled as u32)
            .unwrap();
        assert_eq!(
            e.prop_get_scalar(HsmPartPropId::PART_STATE).unwrap(),
            HsmPartState::Enabled as u32
        );
        // An invalid state byte is still rejected.
        assert!(matches!(
            e.prop_set_scalar(HsmPartPropId::PART_STATE, 250),
            Err(HsmError::InvalidArg)
        ));
    }

    #[test]
    fn scalar_state_set_is_raw_no_transition_gate() {
        let mut e = fresh_entry();
        e.state = HsmPartState::Enabled;
        // Raw mechanism: `Enabled → Initializing` is accepted WITHOUT the
        // four provisioning fields — the gate moved to the upper-layer
        // `part_state::part_set_state` (covered by the PartInit emu tests).
        e.prop_set_scalar(HsmPartPropId::PART_STATE, HsmPartState::Initializing as u32)
            .unwrap();
        assert_eq!(
            e.prop_get_scalar(HsmPartPropId::PART_STATE).unwrap(),
            HsmPartState::Initializing as u32
        );
    }

    #[test]
    fn scalar_state_arbitrary_transitions_accepted_raw() {
        let mut e = fresh_entry();
        e.state = HsmPartState::Enabled;
        // The raw setter accepts any valid state (transition policy is
        // enforced above the PAL); the undo log relies on this to restore a
        // prior state on rollback.
        e.prop_set_scalar(HsmPartPropId::PART_STATE, HsmPartState::Disabled as u32)
            .unwrap();
        assert_eq!(
            e.prop_get_scalar(HsmPartPropId::PART_STATE).unwrap(),
            HsmPartState::Disabled as u32
        );
        e.prop_set_scalar(HsmPartPropId::PART_STATE, HsmPartState::Allocated as u32)
            .unwrap();
    }

    #[test]
    fn bytes_round_trip_policy() {
        let mut e = fresh_entry();
        assert!(matches!(
            e.prop_get_bytes(HsmPartPropId::POLICY_HASH),
            Err(HsmError::PartPropNotFound)
        ));
        let payload = [0xABu8; POLICY_HASH_LEN];
        e.prop_set_bytes(HsmPartPropId::POLICY_HASH, &payload)
            .unwrap();
        assert_eq!(
            e.prop_get_bytes(HsmPartPropId::POLICY_HASH).unwrap(),
            &payload[..]
        );
        e.prop_clear(HsmPartPropId::POLICY_HASH).unwrap();
        assert!(matches!(
            e.prop_get_bytes(HsmPartPropId::POLICY_HASH),
            Err(HsmError::PartPropNotFound)
        ));
    }

    #[test]
    fn bytes_round_trip_sealed_bk3_var() {
        let mut e = fresh_entry();
        let payload = [0x12u8; 40];
        e.prop_set_bytes(HsmPartPropId::SEALED_BK3, &payload)
            .unwrap();
        assert_eq!(
            e.prop_get_bytes(HsmPartPropId::SEALED_BK3).unwrap(),
            &payload[..]
        );
        e.prop_clear(HsmPartPropId::SEALED_BK3).unwrap();
        assert!(matches!(
            e.prop_get_bytes(HsmPartPropId::SEALED_BK3),
            Err(HsmError::PartPropNotFound)
        ));
    }

    #[test]
    fn sensitive_set_zeroizes_prior() {
        let mut e = fresh_entry();
        // Prime CREDENTIAL with payload A, clear, then set payload B,
        // confirming the entire id/pin region is rewritten cleanly.
        // `prop_set_bytes` is now write-once, so reuse requires an
        // explicit `prop_clear` between sets.
        let payload_a = [0xAAu8; 32];
        let mut payload_b = [0u8; 32];
        for (i, b) in payload_b.iter_mut().enumerate() {
            *b = (i as u8) | 0x80;
        }
        e.prop_set_bytes(HsmPartPropId::CREDENTIAL, &payload_a)
            .unwrap();
        e.prop_clear(HsmPartPropId::CREDENTIAL).unwrap();
        e.prop_set_bytes(HsmPartPropId::CREDENTIAL, &payload_b)
            .unwrap();
        let stored = e.prop_get_bytes(HsmPartPropId::CREDENTIAL).unwrap();
        assert_eq!(stored, &payload_b[..]);
        // Clear zeroes the full 32 B blob.
        e.prop_clear(HsmPartPropId::CREDENTIAL).unwrap();
        assert!(matches!(
            e.prop_get_bytes(HsmPartPropId::CREDENTIAL),
            Err(HsmError::PartPropNotFound)
        ));
        assert_eq!(&e.credential[..], &[0u8; 32]);
    }

    #[test]
    fn credential_prop_set_is_write_once() {
        let mut e = fresh_entry();
        let payload = [0x5Au8; 32];
        e.prop_set_bytes(HsmPartPropId::CREDENTIAL, &payload)
            .unwrap();
        // Second set without an intervening clear is rejected.
        assert!(matches!(
            e.prop_set_bytes(HsmPartPropId::CREDENTIAL, &payload),
            Err(HsmError::VaultAppLimitReached)
        ));
    }

    #[test]
    fn credential_prop_set_rejects_zero_halves() {
        let mut e = fresh_entry();
        // Zero id half.
        let mut payload = [0u8; 32];
        payload[16..].copy_from_slice(&[0x33u8; 16]);
        assert!(matches!(
            e.prop_set_bytes(HsmPartPropId::CREDENTIAL, &payload),
            Err(HsmError::InvalidAppCredentials)
        ));
        // Zero pin half.
        let mut payload = [0u8; 32];
        payload[..16].copy_from_slice(&[0x33u8; 16]);
        assert!(matches!(
            e.prop_set_bytes(HsmPartPropId::CREDENTIAL, &payload),
            Err(HsmError::InvalidAppCredentials)
        ));
        // Both zero.
        assert!(matches!(
            e.prop_set_bytes(HsmPartPropId::CREDENTIAL, &[0u8; 32]),
            Err(HsmError::InvalidAppCredentials)
        ));
    }

    #[test]
    fn psk_get_returns_default_when_absent() {
        let e = fresh_entry();
        assert_eq!(
            e.prop_get_bytes(HsmPartPropId::PSK_CO).unwrap(),
            DEFAULT_PSK_CO.as_slice()
        );
        assert_eq!(
            e.prop_get_bytes(HsmPartPropId::PSK_CU).unwrap(),
            DEFAULT_PSK_CU.as_slice()
        );
    }

    #[tokio::test]
    async fn psks_reset_on_migration_and_disable_and_clear_on_free() {
        let (_tx, rx) = async_channel::bounded(1);
        let mut pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        let entry = &mut pal.part_table.get_mut().entries[0];
        entry.state = HsmPartState::Allocated;
        entry.res_mask = 1;
        entry.vault = KeyVault::new(1);
        pal.part_enable_internal(0).await.unwrap();

        for round in 0..2u8 {
            let entry = &mut pal.table_mut().entries[0];
            entry
                .prop_set_bytes(HsmPartPropId::PSK_CO, &[0xA1 + round; PSK_LEN])
                .unwrap();
            entry
                .prop_set_bytes(HsmPartPropId::PSK_CU, &[0xB1 + round; PSK_LEN])
                .unwrap();

            // The PSKs are not migrated, and a disable drops them too: an NSSR
            // or a disable and re-enable returns them to their defaults, as on
            // the Uno PAL.
            if round == 0 {
                pal.part_migrate_internal(0).await.unwrap();
            } else {
                pal.part_disable_internal(0).unwrap();
                pal.part_enable_internal(0).await.unwrap();
            }
            let entry = &pal.table().entries[0];
            assert_eq!(entry.state, HsmPartState::Enabled);
            assert_eq!(
                entry.prop_get_bytes(HsmPartPropId::PSK_CO).unwrap(),
                DEFAULT_PSK_CO.as_slice()
            );
            assert_eq!(
                entry.prop_get_bytes(HsmPartPropId::PSK_CU).unwrap(),
                DEFAULT_PSK_CU.as_slice()
            );
        }

        let entry = &mut pal.table_mut().entries[0];
        entry
            .prop_set_bytes(HsmPartPropId::PSK_CO, &[0xA3; PSK_LEN])
            .unwrap();
        entry
            .prop_set_bytes(HsmPartPropId::PSK_CU, &[0xB3; PSK_LEN])
            .unwrap();
        pal.part_free_internal(0).unwrap();
        let entry = &pal.table().entries[0];
        assert_eq!(entry.state, HsmPartState::Unallocated);
        assert!(entry.psk_co.is_none());
        assert!(entry.psk_cu.is_none());
    }

    #[tokio::test]
    async fn migration_keeps_migrated_state_and_renews_tenant_state() {
        let (_tx, rx) = async_channel::bounded(1);
        let mut pal = StdHsmPal::new(rx, tokio::runtime::Handle::current());
        let entry = &mut pal.part_table.get_mut().entries[0];
        entry.state = HsmPartState::Allocated;
        entry.res_mask = 1;
        entry.vault = KeyVault::new(1);
        pal.part_enable_internal(0).await.unwrap();

        let entry = &mut pal.table_mut().entries[0];
        entry.sealed_bk3[..4].copy_from_slice(&[1, 2, 3, 4]);
        entry.sealed_bk3_len = 4;
        entry.bk3_initialized = true;
        entry.sd_initialized = true;
        entry.policy_hash = Some([0x5A; POLICY_HASH_LEN]);
        entry
            .prop_set_bytes(HsmPartPropId::CREDENTIAL, &[0x5A; 32])
            .unwrap();
        let (id, ec_pub, nonce) = (entry.id, entry.establish_cred_pub_key, entry.nonce);

        pal.part_migrate_internal(0).await.unwrap();

        let entry = &pal.table().entries[0];
        assert_eq!(entry.state, HsmPartState::Enabled);
        // The migrated state is kept.
        assert_eq!(
            &entry.sealed_bk3[..entry.sealed_bk3_len as usize],
            &[1, 2, 3, 4]
        );
        assert!(entry.bk3_initialized);
        assert_eq!(entry.vm_launch_guid, STD_VM_LAUNCH_GUID);
        // The per-tenant state and `PartInit`'s provisioning are not: a fresh
        // identity, keys and nonce, and no policy hash.
        assert!(entry.policy_hash.is_none());
        assert!(!entry.credential_set);
        assert!(!entry.sd_initialized);
        assert_ne!(entry.id, id);
        assert!(entry.id_key_id.is_some());
        assert_ne!(entry.establish_cred_pub_key, ec_pub);
        assert_ne!(entry.nonce, nonce);
    }

    // ── Phase A new-id coverage ────────────────────────────────────

    #[test]
    fn bk3_initialized_one_shot_transition() {
        let mut e = fresh_entry();
        // Reads via scalar widening (Bool maps to 0/1 in prop_get_scalar).
        assert_eq!(
            e.prop_get_scalar(HsmPartPropId::BK3_INITIALIZED).unwrap(),
            0
        );
        // First true write succeeds.
        e.prop_set_scalar(HsmPartPropId::BK3_INITIALIZED, 1)
            .unwrap();
        assert_eq!(
            e.prop_get_scalar(HsmPartPropId::BK3_INITIALIZED).unwrap(),
            1
        );
        assert!(e.bk3_initialized);
        // Re-asserting true returns Bk3AlreadyInitialized.
        assert!(matches!(
            e.prop_set_scalar(HsmPartPropId::BK3_INITIALIZED, 1),
            Err(HsmError::Bk3AlreadyInitialized)
        ));
        // Clearing back to false is rejected.
        assert!(matches!(
            e.prop_set_scalar(HsmPartPropId::BK3_INITIALIZED, 0),
            Err(HsmError::InvalidArg)
        ));
    }

    #[test]
    fn sd_initialized_one_shot_claim_and_undo_clear() {
        let mut e = fresh_entry();
        assert_eq!(e.prop_get_scalar(HsmPartPropId::SD_INITIALIZED).unwrap(), 0);
        // First true write (the atomic claim) succeeds.
        e.prop_set_scalar(HsmPartPropId::SD_INITIALIZED, 1).unwrap();
        assert!(e.sd_initialized);
        // Re-asserting true fails the one-shot race.
        assert!(matches!(
            e.prop_set_scalar(HsmPartPropId::SD_INITIALIZED, 1),
            Err(HsmError::SdAlreadyInitialized)
        ));
        // Unlike BK3, clearing to false IS permitted so the TBOR undo log
        // can roll the claim back on a failed command.
        e.prop_set_scalar(HsmPartPropId::SD_INITIALIZED, 0).unwrap();
        assert!(!e.sd_initialized);
        // After a rollback the claim can be re-made.
        e.prop_set_scalar(HsmPartPropId::SD_INITIALIZED, 1).unwrap();
        assert!(e.sd_initialized);
    }

    #[test]
    fn bk3_initialized_accepts_bool_writes() {
        // The trait-level Bool setter (validate_set with ExpectedKind::Bool)
        // is now accepted because BK3_INITIALIZED is Rw.
        assert!(validate_set(HsmPartPropId::BK3_INITIALIZED, ExpectedKind::Bool, None).is_ok());
        // U8-kind requests are rejected by the kind mismatch.
        assert!(matches!(
            validate_set(HsmPartPropId::BK3_INITIALIZED, ExpectedKind::U8, None),
            Err(HsmError::InvalidArg)
        ));
    }

    #[test]
    fn session_enc_pub_key_returns_field() {
        let mut e = fresh_entry();
        e.session_enc_pub_key[1] = 0x5A;
        let got = e
            .prop_get_bytes(HsmPartPropId::SESSION_ENC_ECC_PUB_KEY)
            .unwrap();
        assert_eq!(got.len(), 96);
        assert_eq!(got[1], 0x5A);
    }

    #[test]
    fn establish_cred_pub_key_returns_field() {
        let mut e = fresh_entry();
        e.establish_cred_pub_key[95] = 0x77;
        let got = e
            .prop_get_bytes(HsmPartPropId::ESTABLISH_CRED_ECC_PUB_KEY)
            .unwrap();
        assert_eq!(got.len(), 96);
        assert_eq!(got[95], 0x77);
    }

    #[test]
    fn establish_cred_pub_key_set_and_clear_follow_absent_until_set() {
        let id = HsmPartPropId::ESTABLISH_CRED_ECC_PUB_KEY;
        let mut e = fresh_entry();
        assert!(matches!(
            e.prop_get_bytes(id),
            Err(HsmError::PartPropNotFound)
        ));
        let key: Vec<u8> = (1..=96u8).collect();
        e.prop_set_bytes(id, &key).unwrap();
        assert_eq!(e.prop_get_bytes(id).unwrap(), key.as_slice());
        for _ in 0..2 {
            validate_clear(id).unwrap();
            e.prop_clear(id).unwrap();
            assert_eq!(e.establish_cred_pub_key, [0; 96]);
            assert!(matches!(
                e.prop_get_bytes(id),
                Err(HsmError::PartPropNotFound)
            ));
        }
    }

    #[test]
    fn bk3_session_round_trip_and_zeroize() {
        let mut e = fresh_entry();
        assert!(matches!(
            e.prop_get_bytes(HsmPartPropId::BK3_SESSION),
            Err(HsmError::PartPropNotFound)
        ));
        let payload = [0x9Eu8; 48];
        e.prop_set_bytes(HsmPartPropId::BK3_SESSION, &payload)
            .unwrap();
        assert_eq!(
            e.prop_get_bytes(HsmPartPropId::BK3_SESSION).unwrap(),
            &payload[..]
        );
        e.prop_clear(HsmPartPropId::BK3_SESSION).unwrap();
        assert!(matches!(
            e.prop_get_bytes(HsmPartPropId::BK3_SESSION),
            Err(HsmError::PartPropNotFound)
        ));
        // Clear must zeroize the backing field.
        assert_eq!(&e.bk3_session[..], &[0u8; 48]);
    }

    #[test]
    fn bk3_session_marked_sensitive_in_catalogue() {
        let meta = HsmPartPropId::BK3_SESSION.meta().unwrap();
        assert!(meta.sensitive);
    }
}
