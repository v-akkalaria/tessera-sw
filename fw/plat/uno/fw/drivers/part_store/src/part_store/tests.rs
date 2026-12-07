// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host unit tests for the GSRAM-backed partition store.
//!
//! These run on the host target (`--target x86_64-unknown-linux-gnu`). The
//! fixed GSRAM slot is backed by a heap allocation under `cfg(test)` via
//! [`super::store_base`], so every [`Partition`] handle addresses real memory
//! rather than the on-target MMIO region.

use super::*;

#[test]
fn clear_bk3_wipes_material_and_preserves_unrelated_partition_state() -> HsmResult<()> {
    let p = Partition(59);
    p.reset();
    p.set_state(HsmPartState::Enabled);
    p.set_masked_bk_boot(buf(&[0x71; MASKED_BK_BOOT_DATA_LEN]))?;
    p.set_sealed_bk3(buf(&[0x72; SEALED_BK3_DATA_LEN]))?;
    p.set_bk3_session(buf(&[0x73; 48]))?;
    p.set_bk3_initialized(true);
    p.set_fips_status(HsmFipsProvStatus::SecureApproved);
    p.set_credential(buf(&[0x74; 32]))?;
    p.set_nonce(buf(&[0x75; 32]))?;
    p.set_mk_key_id(Some(HsmKeyId::from(0x1234)));
    p.set_vm_launch_guid(&[0x76; 16]);
    for _ in 0..2 {
        p.clear_bk3_info();
        assert_eq!(p.fips_status(), HsmFipsProvStatus::NotApproved);
        assert!(!p.bk3_initialized());
        assert!(p.masked_bk_boot().is_empty());
        assert!(p.sealed_bk3().is_empty());
        assert!(!p.bk3_session_valid());
        assert_eq!(p.slot().masked_bk_boot.data, [0; MASKED_BK_BOOT_DATA_LEN]);
        assert_eq!(p.slot().sealed_bk3.data, [0; SEALED_BK3_DATA_LEN]);
        assert_eq!(p.slot().bk3_session_key.key, [0; BK3_KEY_LEN]);
        assert_eq!(p.state()?, HsmPartState::Enabled);
        assert!(p.credential_valid());
        assert_eq!(p.slot().credential, [0x74; 32]);
        assert_eq!(p.slot().nonce, [0x75; 32]);
        assert_eq!(p.mk_key_id(), Some(HsmKeyId::from(0x1234)));
        assert_eq!(p.slot().vm_launch_guid, [0x76; 16]);
    }
    Ok(())
}

#[test]
fn migrated_bk3_is_initialized_without_uno_flag() -> HsmResult<()> {
    let p = Partition(58);
    for status in [
        HsmFipsProvStatus::NotApproved,
        HsmFipsProvStatus::SecureApproved,
        HsmFipsProvStatus::LegacyUnapproved,
    ] {
        p.reset();
        p.set_masked_bk_boot(buf(&[0x71; 80]))?;
        assert!(
            !p.bk3_initialized(),
            "allocation-time boot is not provisioning"
        );
        // Simulate Admin's shared-prefix restore, including a pre-1.1 source
        // that carries a sealed blob but no provisioning classification.
        if status == HsmFipsProvStatus::NotApproved {
            p.set_sealed_bk3(buf(&[0x72; 64]))?;
        }
        p.set_fips_status(status);
        assert_eq!(p.slot().valid_flags & FLAG_BK3_INITIALIZED, 0);
        assert!(p.bk3_initialized());
        p.clear_state(PartResetKind::Migrate);
        assert!(p.bk3_initialized());
        assert_eq!(p.fips_status(), status);
        p.clear_state(PartResetKind::Disable);
        assert!(!p.bk3_initialized());
    }
    Ok(())
}

#[test]
fn bk3_schema_upgrade_preserves_version_one_partition() {
    let mut p = Partition(60);
    p.reset();
    p.set_masked_bk_boot(buf(&[0x51; 80])).unwrap();
    p.set_sealed_bk3(buf(&[0x52; 64])).unwrap();
    p.set_ec_key_id(Some(HsmKeyId::from(0x1234)));
    p.set_bk3_initialized(true);
    // Recreate the old four-byte lifecycle word at the exact former offset.
    let slot = p.slot_mut();
    slot.version = 1;
    slot.fips_status = HsmPartState::Enabled as u8;
    slot.state = [0; 3];
    p.upgrade_bk3_schema();
    assert_eq!(p.state().unwrap(), HsmPartState::Enabled);
    assert_eq!(p.fips_status(), HsmFipsProvStatus::NotApproved);
    assert!(p.bk3_initialized());
    assert_eq!(p.ec_key_id(), Some(HsmKeyId::from(0x1234)));
    assert_eq!(&p.masked_bk_boot()[..], &[0x51; 80]);
    assert_eq!(&p.sealed_bk3()[..], &[0x52; 64]);
    // Re-entering the boot upgrade must not revoke an already classified key.
    p.set_fips_status(HsmFipsProvStatus::SecureApproved);
    p.upgrade_bk3_schema();
    assert_eq!(p.fips_status(), HsmFipsProvStatus::SecureApproved);
}

#[test]
fn bk3_schema_upgrade_resumes_after_state_is_copied() {
    let mut p = Partition(57);
    let enabled = HsmPartState::Enabled;
    let identity_key = Some(HsmKeyId::from(0x1234));
    for (state, old_byte, res_mask, key_id) in [
        (enabled, enabled as u8, 1, identity_key),
        (enabled, 0, 1, identity_key),
        (HsmPartState::Unallocated, 0, 0, None),
    ] {
        p.reset();
        p.set_res_mask(res_mask);
        p.set_id_key_id(key_id);
        // Resume after the copy, both before and after the old byte was
        // cleared. A genuinely free v1 slot has both bytes zero.
        let slot = p.slot_mut();
        slot.version = 1;
        slot.fips_status = old_byte;
        slot.state = [state as u8, 0, 0];

        p.upgrade_bk3_schema();

        assert_eq!(p.slot().version, STORE_VERSION);
        assert_eq!(p.state(), Ok(state));
        assert_eq!(p.fips_status(), HsmFipsProvStatus::NotApproved);
        assert_eq!(p.res_mask(), res_mask);
        assert_eq!(p.id_key_id(), key_id);
    }
}

#[test]
fn bk3_status_survives_migrate_and_is_revoked_on_disable() {
    let mut p = Partition(61);
    p.reset();
    p.set_masked_bk_boot(buf(&[0x53; 80])).unwrap();
    p.set_bk3_initialized(true);
    p.set_fips_status(HsmFipsProvStatus::SecureApproved);
    p.clear_state(PartResetKind::Migrate);
    assert_eq!(p.fips_status(), HsmFipsProvStatus::SecureApproved);
    assert!(p.bk3_initialized());
    p.clear_state(PartResetKind::Disable);
    assert_eq!(p.fips_status(), HsmFipsProvStatus::NotApproved);
    assert!(!p.bk3_initialized());
    p.slot_mut().fips_status = u8::MAX;
    assert_eq!(p.fips_status(), HsmFipsProvStatus::NotApproved);
}

#[test]
fn partition_lookup_rejects_wide_ids_without_aliasing() {
    assert!(PartStore::partition(HsmPartId::from(64u8)).is_ok());
    for id in [65u8, u8::MAX] {
        assert!(matches!(
            PartStore::partition(HsmPartId::from(id)),
            Err(HsmError::InvalidArg)
        ));
    }
    for id in [256u16, 257, 320, u16::MAX] {
        assert!(HsmPartId::try_from(id).is_err());
    }
}

/// Views a fixed-length test pattern as a `&HsmDmaBuf` for the setters.
fn buf(bytes: &[u8]) -> &HsmDmaBuf {
    // SAFETY: `HsmDmaBuf::from_raw` requires `bytes` to lie in a DMA-addressable
    // region. That requirement is vacuous in these host unit tests: there is
    // no DMA engine off-target, and the branded buffer is only ever consumed
    // by CPU-side `copy_from_slice` into the partition store, never handed to
    // hardware. `bytes` outlives the returned borrow and `HsmDmaBuf` is a `[u8]`
    // newtype, so the reference cast is layout-compatible.
    unsafe { HsmDmaBuf::from_raw(bytes) }
}

/// A test pattern with a different value in every byte (`start`,
/// `start + 1`, ...), so a reversed, swapped or offset copy fails the
/// comparison that a repeated-byte pattern would pass. `const`, so each
/// pattern is built at compile time.
const fn pattern<const N: usize>(start: u8) -> [u8; N] {
    let mut bytes = [0u8; N];
    let mut i = 0;
    while i < N {
        bytes[i] = start.wrapping_add(i as u8);
        i += 1;
    }
    bytes
}

#[test]
fn disable_zeroizes_psks_and_default_baking_restores_bootstrap() {
    let p = Partition(14);
    p.reset();
    p.bake_default_psks();
    let guid: [u8; GUID_LEN] = const { pattern(0x40) };
    p.set_vm_launch_guid(&guid);

    for round in 0..2u8 {
        let psk_co = [0xA1 + round; PSK_LEN];
        let psk_cu = [0xB1 + round; PSK_LEN];
        p.set_psk_co(buf(&psk_co)).unwrap();
        p.set_psk_cu(buf(&psk_cu)).unwrap();
        assert_eq!(&p.psk_co()[..], &psk_co);
        assert_eq!(&p.psk_cu()[..], &psk_cu);

        p.clear_state(PartResetKind::Disable);
        assert_eq!(&p.psk_co()[..], &[0u8; PSK_LEN]);
        assert_eq!(&p.psk_cu()[..], &[0u8; PSK_LEN]);
        // As in the reference `disable()`, the VM launch GUID is kept; only a
        // free clears it.
        assert_eq!(
            &p.vm_launch_guid()[..],
            &guid,
            "Disable must keep the VM launch GUID"
        );

        p.bake_default_psks();
        assert_eq!(&p.psk_co()[..], &DEFAULT_PSK_CO);
        assert_eq!(&p.psk_cu()[..], &DEFAULT_PSK_CU);

        p.set_psk_co(buf(&psk_co)).unwrap();
        assert_eq!(&p.psk_co()[..], &psk_co);
        assert_eq!(&p.psk_cu()[..], &DEFAULT_PSK_CU);
        p.set_psk_cu(buf(&psk_cu)).unwrap();
        assert_eq!(&p.psk_co()[..], &psk_co);
        assert_eq!(&p.psk_cu()[..], &psk_cu);
    }

    p.reset();
    assert_eq!(&p.psk_co()[..], &[0u8; PSK_LEN]);
    assert_eq!(&p.psk_cu()[..], &[0u8; PSK_LEN]);
    p.bake_default_psks();
    assert_eq!(&p.psk_co()[..], &DEFAULT_PSK_CO);
    assert_eq!(&p.psk_cu()[..], &DEFAULT_PSK_CU);
}

/// `clear_state(Migrate)` must wipe per-tenant runtime state and `PartInit`'s
/// provisioning while keeping the partition's migrated state intact. This is
/// the regression guard for that split.
///
/// This helper leaves the persistent session table untouched. The Uno PAL
/// preserves established reservations on disable and NSSR/migrate, and
/// releases all slots on free.
#[test]
fn preserves_provisioning_and_clears_tenant_state() {
    // A child module may address the parent module's private slot constructor
    // directly; `store_base()` backs it with real memory under `cfg(test)`.
    let pid = 7usize;

    // Rotated PSKs — returned to their defaults by a migrate.
    let psk_co = [0x11u8; PSK_LEN];
    let psk_cu = [0x22u8; PSK_LEN];
    // Migrated state — must survive a migrate.
    let guid = [0x33u8; GUID_LEN];
    // `PartInit` provisioning — must be cleared by a migrate.
    let policy_hash = [0x44u8; POLICY_HASH_LEN];

    // Per-tenant state — must be cleared by a migrate.
    let nonce = [0x55u8; NONCE_LEN];
    let cred = [0x66u8; CREDENTIAL_LEN];
    let bk3 = [0x77u8; BK3_KEY_LEN];

    // Seed both sets of fields.
    {
        let p = Partition(pid);
        p.set_psk_co(buf(&psk_co)).unwrap();
        p.set_psk_cu(buf(&psk_cu)).unwrap();
        p.set_vm_launch_guid(&guid);
        p.set_bk3_initialized(true);
        p.set_policy_hash(buf(&policy_hash)).unwrap();

        p.set_nonce(buf(&nonce)).unwrap();
        p.set_credential(buf(&cred)).unwrap();
        p.set_bk3_session(buf(&bk3)).unwrap();
        p.set_ec_key_id(Some(HsmKeyId::from(0x0102u16)));
        p.set_se_key_id(Some(HsmKeyId::from(0x0304u16)));
        p.set_mk_key_id(Some(HsmKeyId::from(0x0506u16)));
        p.set_ups_key_id(Some(HsmKeyId::from(0x0708u16)));
        p.set_pta_key_id(Some(HsmKeyId::from(0x090au16)));
        p.set_local_mk_key_id(Some(HsmKeyId::from(0x0d0eu16)));
        p.set_ephemeral_mk_key_id(Some(HsmKeyId::from(0x0f10u16)));
        p.set_unwrapping_key_id(Some(HsmKeyId::from(0x0b0cu16)));
        p.set_pin_policy(PinPolicy {
            state: PinPolicyState::Lockout,
            delay_factor: 5,
            allowed_attempts: 3,
            lockout_time: [9u8; 8],
        });
    }
    {
        let mut p = Partition(pid);
        p.session_table_mut().fill(0xAB);
        p.session_meta_mut().fill(0xCD);
    }

    // Act.
    Partition(pid).clear_state(PartResetKind::Migrate);

    let p = Partition(pid);

    // The PSKs are not migrated: each role rotates its PSK again.
    assert_eq!(
        &p.psk_co()[..],
        &DEFAULT_PSK_CO,
        "psk_co must reset to its default"
    );
    assert_eq!(
        &p.psk_cu()[..],
        &DEFAULT_PSK_CU,
        "psk_cu must reset to its default"
    );

    // Migrated state preserved.
    assert_eq!(
        &p.vm_launch_guid()[..],
        &guid[..],
        "vm_launch_guid must survive migrate"
    );
    assert!(p.bk3_initialized(), "bk3_initialized must survive migrate");

    // `PartInit` provisioning cleared.
    assert!(!p.policy_hash_valid(), "policy hash must be cleared");
    assert_eq!(
        &p.policy_hash()[..],
        &[0u8; POLICY_HASH_LEN][..],
        "policy hash bytes must be zeroed"
    );

    // Per-tenant state cleared.
    assert_eq!(
        &p.nonce()[..],
        &[0u8; NONCE_LEN][..],
        "nonce must be cleared"
    );
    assert!(!p.credential_valid(), "credential must be cleared");
    assert!(!p.bk3_session_valid(), "bk3 session key must be cleared");
    assert!(p.ec_key_id().is_none(), "ec key handle must be cleared");
    assert!(p.se_key_id().is_none(), "se key handle must be cleared");
    assert!(p.mk_key_id().is_none(), "mk key handle must be cleared");
    assert!(p.ups_key_id().is_none(), "ups key handle must be cleared");
    assert!(p.pta_key_id().is_none(), "pta key handle must be cleared");
    assert!(
        p.unwrapping_key_id().is_none(),
        "unwrapping key handle must be cleared"
    );
    assert!(
        p.local_mk_key_id().is_none(),
        "local mk key handle must be cleared"
    );
    assert!(
        p.ephemeral_mk_key_id().is_none(),
        "ephemeral mk key handle must be cleared"
    );
    assert_eq!(
        p.session_table(),
        &[0xABu8; SESSION_TABLE_LEN],
        "session table must be left untouched: the caller preserves established \
         reservations on disable and NSSR/migrate, and releases all slots on free"
    );
    assert_eq!(p.session_meta(), &[0u8; 2], "session meta must be cleared");

    let policy = p.pin_policy();
    assert_eq!(
        policy.state,
        PinPolicyState::Ready,
        "pin policy must reset to default"
    );
    assert_eq!(policy.delay_factor, 0, "pin policy delay_factor must reset");
    assert_eq!(
        policy.allowed_attempts, 0,
        "pin policy allowed_attempts must reset"
    );
    assert_eq!(
        policy.lockout_time, [0u8; 8],
        "pin policy lockout_time must reset"
    );
}

/// `clear_identity` must zero the 16-byte id and private key, clear
/// `partition_id_valid`, drop the identity key handle, and zero reserved
/// identity bytes.
///
/// The NSSR migrate path relies on this to erase the stale `id_key_id` before
/// re-provisioning a fresh identity, so this guards that the identity fields
/// don't linger and dangle at a deleted vault key.
#[test]
fn clear_identity_zeros_id_handle_and_reserved_bytes() {
    let pid = 9usize;

    let id: [u8; ID_LEN] = const { pattern(0x10) };
    let priv_key: [u8; ID_PRIV_LEN] = const { pattern(0x80) };

    {
        let mut p = Partition(pid);
        p.set_id(buf(&id)).unwrap();
        p.set_id_priv_key(buf(&priv_key)).unwrap();
        p.set_id_valid(true);
        p.set_id_key_id(Some(HsmKeyId::from(0x1234u16)));
        p.slot_mut()
            .partition_identifier
            .reserved_pub_key
            .fill(0xA5);
    }

    // Precondition: identity is present.
    {
        let p = Partition(pid);
        assert!(p.id_key_id().is_some(), "id key handle must be seeded");
        assert!(p.id_valid(), "identity must be marked valid");
        assert_eq!(&p.id()[..], &id[..], "id must be seeded");
        assert_eq!(
            &p.id_priv_key()[..],
            &priv_key[..],
            "private key must be seeded"
        );
    }

    // Act.
    Partition(pid).clear_identity();

    let p = Partition(pid);
    assert!(p.id_key_id().is_none(), "id key handle must be cleared");
    assert!(!p.id_valid(), "identity valid flag must be cleared");
    assert_eq!(&p.id()[..], &[0u8; ID_LEN][..], "id must be zeroed");
    assert_eq!(
        &p.id_priv_key()[..],
        &[0u8; ID_PRIV_LEN][..],
        "private key must be zeroed"
    );
    assert_eq!(
        &p.slot().partition_identifier.reserved_pub_key[..],
        &[0u8; ID_PUB_LEN][..],
        "reserved identity bytes must be zeroed"
    );
}

/// Dropping only the identity key handle (Disable) must keep the stored
/// identity so the next Enable can re-import the same key.
#[test]
fn dropping_id_key_handle_keeps_stored_identity() {
    let pid = 16usize;
    let id: [u8; ID_LEN] = const { pattern(0x20) };
    let priv_key: [u8; ID_PRIV_LEN] = const { pattern(0xB0) };

    {
        let p = Partition(pid);
        p.set_id(buf(&id)).unwrap();
        p.set_id_priv_key(buf(&priv_key)).unwrap();
        p.set_id_valid(true);
        p.set_id_key_id(Some(HsmKeyId::from(0x0102u16)));
    }

    Partition(pid).set_id_key_id(None);

    let p = Partition(pid);
    assert!(p.id_key_id().is_none(), "id key handle must be cleared");
    assert!(p.id_valid(), "stored identity must stay valid");
    assert_eq!(&p.id()[..], &id[..], "id must be kept");
    assert_eq!(
        &p.id_priv_key()[..],
        &priv_key[..],
        "private key must be kept"
    );
    assert_eq!(
        p.set_id_priv_key(buf(&[0u8; ID_PRIV_LEN - 1])),
        Err(HsmError::InvalidArg),
        "short private key must be rejected"
    );
}

#[test]
fn sealed_bk3_raw_setter_overwrites_and_bounds_length() {
    let p = Partition(10);
    let sealed = [0xA5u8; SEALED_BK3_DATA_LEN];
    let replacement = [0x5Au8; 16];
    let oversized = [0u8; SEALED_BK3_DATA_LEN + 1];

    p.set_sealed_bk3(buf(&[])).unwrap();
    p.set_sealed_bk3(buf(&sealed)).unwrap();
    assert_eq!(&p.sealed_bk3()[..], &sealed);

    // The low-level setter is a raw store: write-once enforcement now lives in
    // the PAL property layer, so repeated writes overwrite rather than
    // returning `SealedBk3AlreadySet`.
    p.set_sealed_bk3(buf(&replacement)).unwrap();
    assert_eq!(&p.sealed_bk3()[..], &replacement);

    // Oversized blobs are still rejected, leaving the prior value intact.
    assert_eq!(p.set_sealed_bk3(buf(&oversized)), Err(HsmError::InvalidArg));
    assert_eq!(&p.sealed_bk3()[..], &replacement);

    p.clear_sealed_bk3();
    assert!(p.sealed_bk3().is_empty());
    p.set_sealed_bk3(buf(&sealed)).unwrap();
    assert_eq!(&p.sealed_bk3()[..], &sealed);
}

#[test]
fn sealed_bk3_survives_migrate_and_clears_on_disable() {
    let p = Partition(11);
    let sealed = [0xA5u8; 64];
    let replacement = [0x5Au8; 16];

    p.set_sealed_bk3(buf(&sealed)).unwrap();

    // Sealed BK3 is write-once provisioning material: preserved across a
    // migrate (NSSR) alongside the rest of the provisioning state.
    p.clear_state(PartResetKind::Migrate);
    assert_eq!(&p.sealed_bk3()[..], &sealed);

    // The driver setter overwrites (write-once enforcement is in the PAL).
    p.set_sealed_bk3(buf(&replacement)).unwrap();
    assert_eq!(&p.sealed_bk3()[..], &replacement);

    // A `Disable` reset deallocates the slot, wiping the sealed blob.
    p.clear_state(PartResetKind::Disable);
    assert!(p.sealed_bk3().is_empty());
}

/// Gate-1 re-arm (consumed by the SP on every warm / fw-update boot) must set
/// `unwrapping_key_required` for every partition that still owns resources
/// (`res_mask != 0`) and leave resource-free partitions untouched, so an
/// un-provisioned slot is not made to demand a key it never had.
#[test]
fn rearm_sets_gate1_only_for_resourced_partitions() {
    let resourced = Partition(61);
    let empty = Partition(62);
    resourced.set_res_mask(0x1);
    resourced.set_unwrapping_key_required(false);
    empty.set_res_mask(0);
    empty.set_unwrapping_key_required(false);

    PartStore::rearm_unwrapping_key_required();

    assert!(resourced.unwrapping_key_required());
    assert!(!empty.unwrapping_key_required());
}

/// Warm boots advance the transport epoch, which survives everything but
/// a power-on `reset`, and report exhaustion once it saturates.
#[test]
fn transport_epoch_bumps_and_saturates() {
    let mut p = Partition(60);
    p.reset();
    assert_eq!(p.transport_epoch(), Some(0));
    PartStore::bump_transport_epochs();
    assert_eq!(p.transport_epoch(), Some(1));
    p.clear_state(PartResetKind::Disable);
    assert_eq!(p.transport_epoch(), Some(1));

    p.slot_mut().transport_epoch = (u16::MAX - 1).to_le_bytes();
    assert_eq!(p.transport_epoch(), Some(u16::MAX - 1));
    PartStore::bump_transport_epochs();
    assert_eq!(p.transport_epoch(), None);
    PartStore::bump_transport_epochs();
    assert_eq!(p.transport_epoch(), None);

    p.reset();
    assert_eq!(p.transport_epoch(), Some(0));
}

/// The unwrapping-key slot's validity byte decodes to its three states, and
/// any other byte decodes to `None`, which callers treat as not importable.
#[test]
fn unwrapping_key_slot_decodes_validity_byte() {
    assert_eq!(UnwrappingKeySlot::Empty as u8, 0);
    assert_eq!(UnwrappingKeySlot::PendingPct as u8, 1);
    assert_eq!(UnwrappingKeySlot::PctPassed as u8, 2);
    for byte in [3u8, 0x7F, 0xFF] {
        assert_eq!(UnwrappingKeySlot::try_from(byte), Err(byte));
    }

    let pid = 12usize;
    let mut p = Partition(pid);
    p.slot_mut().unwrapping_key_bk_valid = UnwrappingKeySlot::PendingPct as u8;
    assert_eq!(
        Partition(pid).unwrapping_key_slot(),
        Some(UnwrappingKeySlot::PendingPct)
    );
    Partition(pid).mark_unwrapping_key_pct_passed();
    assert_eq!(
        Partition(pid).unwrapping_key_slot(),
        Some(UnwrappingKeySlot::PctPassed)
    );
    Partition(pid).discard_unwrapping_key();
    assert_eq!(
        Partition(pid).unwrapping_key_slot(),
        Some(UnwrappingKeySlot::Empty)
    );
    p.slot_mut().unwrapping_key_bk_valid = 7;
    assert_eq!(Partition(pid).unwrapping_key_slot(), None);
}

/// Neither reset kind of `clear_state` may touch the SP-published unwrapping
/// key slot: the key belongs to the allocation and is re-imported after a
/// disable or NSSR. Only `clear_unwrapping_key` (partition free) wipes it.
#[test]
fn clear_state_preserves_unwrapping_key_slot() {
    let mut p = Partition(13);
    p.set_unwrapping_key_required(true);
    {
        let slot = p.slot_mut();
        slot.unwrapping_key_bk = [0x3Cu8; UNWRAPPING_KEY_BK_LEN];
        slot.unwrapping_key_bk_valid = UnwrappingKeySlot::PctPassed as u8;
    }

    for kind in [PartResetKind::Disable, PartResetKind::Migrate] {
        p.clear_state(kind);
        assert!(p.unwrapping_key_required());
        assert_eq!(p.unwrapping_key_slot(), Some(UnwrappingKeySlot::PctPassed));
        assert!(p.unwrapping_key_bk().iter().all(|&b| b == 0x3C));
        assert_eq!(p.unwrapping_key_id(), None);
    }

    p.clear_unwrapping_key();
    assert!(!p.unwrapping_key_required());
    assert_eq!(p.unwrapping_key_slot(), Some(UnwrappingKeySlot::Empty));
    assert!(p.unwrapping_key_bk().iter().all(|&b| b == 0));
}

/// The DTCM shadow of the small fields serves repeated reads, but every
/// setter's write shows up in the next read.
#[test]
fn shadowed_fields_follow_writes() {
    let pid = 15usize;
    let cred = [0x66u8; CREDENTIAL_LEN];

    Partition(pid).reset();
    Partition(pid).set_state(HsmPartState::Initialized);
    Partition(pid).set_generation(7);
    Partition(pid).set_res_mask(0x0123_4567_89ab_cdef_0011_2233_4455_6677);
    Partition(pid).set_mk_key_id(Some(HsmKeyId::from(0x0102u16)));
    Partition(pid).set_sd_mk_key_id(Some(HsmKeyId::from(0x0304u16)));

    // Twice each: once loading the shadow, once from it.
    for _ in 0..2 {
        let p = Partition(pid);
        assert_eq!(p.state().unwrap(), HsmPartState::Initialized);
        assert_eq!(p.generation(), 7);
        assert_eq!(p.res_mask(), 0x0123_4567_89ab_cdef_0011_2233_4455_6677);
        assert_eq!(p.mk_key_id(), Some(HsmKeyId::from(0x0102u16)));
        assert_eq!(p.sd_mk_key_id(), Some(HsmKeyId::from(0x0304u16)));
        assert_eq!(p.local_mk_key_id(), None);
        assert!(!p.credential_valid());
    }

    Partition(pid).set_state(HsmPartState::Enabled);
    assert_eq!(Partition(pid).state().unwrap(), HsmPartState::Enabled);
    Partition(pid).set_fips_status(HsmFipsProvStatus::SecureApproved);
    assert_eq!(Partition(pid).state().unwrap(), HsmPartState::Enabled);
    assert!(Partition(pid).bk3_initialized());
    Partition(pid).set_fips_status(HsmFipsProvStatus::NotApproved);
    assert_eq!(Partition(pid).state().unwrap(), HsmPartState::Enabled);
    assert!(!Partition(pid).bk3_initialized());
    Partition(pid).set_bk3_initialized(true);
    assert!(Partition(pid).bk3_initialized());
    Partition(pid).set_bk3_initialized(false);
    assert!(!Partition(pid).bk3_initialized());
    Partition(pid).bump_generation();
    assert_eq!(Partition(pid).generation(), 8);
    Partition(pid).set_res_mask(1);
    assert_eq!(Partition(pid).res_mask(), 1);
    Partition(pid).set_mk_key_id(None);
    assert_eq!(Partition(pid).mk_key_id(), None);
    Partition(pid).set_local_mk_key_id(Some(HsmKeyId::from(0x0506u16)));
    assert_eq!(
        Partition(pid).local_mk_key_id(),
        Some(HsmKeyId::from(0x0506u16))
    );
    Partition(pid).set_credential(buf(&cred)).unwrap();
    assert!(Partition(pid).credential_valid());
    Partition(pid).set_sd_initialized(true);
    assert!(Partition(pid).sd_initialized());
    Partition(pid).set_sd_initialized(false);
    assert!(!Partition(pid).sd_initialized());
}
