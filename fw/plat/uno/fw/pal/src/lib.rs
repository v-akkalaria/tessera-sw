// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Uno HSM Platform Abstraction Layer.
//!
//! Implements all [`tsra_fw_hsm_pal_traits`] traits for the Uno
//! Cortex-M7 SoC, bridging the platform-agnostic HSM core to the
//! Uno hardware peripherals.
//!
//! # Module layout
//!
//! | Module   | Trait                  | Status         |
//! |----------|------------------------|----------------|
//! | `pal`    | [`HsmPal`]             | Implemented    |
//! | `io`     | [`HsmIoController`]    | Implemented    |
//! | `gdma`   | [`HsmGdmaController`]  | Implemented    |
//! | `part`   | [`HsmPartitionManager`]| Stub (Enabled) |
//! | `session`| [`HsmSessionManager`]  | Stub           |
//! | `vault`  | [`HsmVault`]           | Stub           |
//! | `cert`   | [`HsmCertStore`]       | Stub           |
//! | `crypto` | [`HsmCrypto`] et al.   | Stub           |
//! | `lock`   | [`HsmPartitionLock`]   | Stub (no-op)   |
//!
//! # Data flow
//!
//! ```text
//! Host ──► IIC (SQE into IO_SQ) ──► poll_io ──► HSM core
//!                                                    │
//!                                               GDMA (in-DMA)
//!                                               DDI dispatch
//!                                               GDMA (out-DMA)
//!                                                    │
//!                                               OIC (CQE from IO_CQ) ──► Host
//! ```

#![no_std]

#[allow(unsafe_code)]
mod alloc;
mod asn1;
mod bulk;
mod cert;
mod crypto;
#[allow(unsafe_code)]
mod dev_id_cblob;
#[allow(unsafe_code)]
mod fips;
#[allow(unsafe_code)]
mod gdma;
#[allow(unsafe_code)]
mod gsram_alias;
#[allow(unsafe_code)]
mod io;
mod ipc;
mod lock;
#[allow(unsafe_code)]
mod pal;
mod part;
mod pct;
mod seed;
mod self_test;
mod session;
/// Test-only DDI commands, reached through the `HsmCustomDispatch` hook.
/// `TestCapabilities` is answered in every build; the test actions only
/// with their features.
mod test_hooks;
mod unwrapping_key;
mod vault;

pub use io::*;
pub use ipc::*;
pub use pal::*;
pub use tsra_fw_hsm_pal_traits::HsmAlloc;
/// Re-export of the PAL trait types consumed by uno-PAL users.
///
/// Lets downstream crates (test harness, integration tests, sample
/// firmware) depend solely on `tsra_fw_uno_pal` without taking an
/// additional path-dep into `tsra_fw_hsm_pal_traits`.
pub use tsra_fw_hsm_pal_traits::HsmDmaBuf;
pub use tsra_fw_hsm_pal_traits::HsmIo;
pub use tsra_fw_hsm_pal_traits::HsmPal;
