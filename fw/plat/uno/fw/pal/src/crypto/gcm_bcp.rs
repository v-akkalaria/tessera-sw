// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AES-256-GCM for the Uno PAL on the BCP (CDMA) bulk crypto engine, used
//! by the default build. With `bulk_crypto` the FP firmware owns the
//! engine, and the PAL's AES-GCM is the software `gcm` module instead.
//!
//! The caller supplies `[padded_AAD | text]` buffers, the AAD zero-padded
//! to a multiple of [`GCM_AAD_PAD`] bytes per the scheme in
//! `tsra_fw_core_crypto_gcm_buf`, which makes the region's GHASH blocks
//! those of the standard AAD up to a leading all-zero block (which GHASH
//! ignores).
//!
//! ## Tag correction
//!
//! The engine only processes whole blocks and its length block counts the
//! padded AAD, so the PAL hands it the text rounded up to whole blocks,
//! zero-padded, and corrects the tag in software. With `L` the standard
//! length block, `L'` the engine's (padded AAD and rounded text lengths)
//! and `H = E_K(0¹²⁸)`:
//!
//! * **Decrypt**: the zero-padded final block is exactly the block GHASH
//!   takes, so only the length block differs. The engine is given the tag
//!   it should compute, `T' = T ⊕ (L ⊕ L')·H`, and authenticates the
//!   message itself.
//! * **Encrypt**: the engine also encrypts the padding, leaving keystream
//!   `D` (zero within the text) in the final ciphertext block, so
//!   `T = T' ⊕ D·H² ⊕ (L ⊕ L')·H`.
//!
//! When `L = L'` (AAD a multiple of 32 bytes, text of whole blocks) the
//! engine's tag is the tag and nothing else runs; otherwise `H` takes one
//! block on the HSM AES engine. With no text at all there is nothing for
//! the engine, so the tag is computed in software (GMAC).
//!
//! The engine runs on the caller's buffers when they hold whole blocks and
//! are aligned for it. Otherwise the message goes through an aligned,
//! zero-padded scratch buffer instead.
//!
//! The tag corrections and GMAC use the software [`Ghash`].

use tsra_fw_hsm_pal_traits::HsmAlloc;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_hsm_pal_traits::HsmScopedAlloc;
use tsra_fw_uno_drivers_aes::AesMode;
use tsra_fw_uno_drivers_aes::AesOp;
use tsra_fw_uno_drivers_bcp::BCP_ADDR_ALIGN;
use tsra_fw_uno_drivers_bcp::BCP_KEY_LEN;
use tsra_fw_uno_drivers_bcp::BCP_MAX_SRC_LEN;
use tsra_fw_uno_drivers_bcp::BcpData;
use tsra_fw_uno_drivers_bcp::BcpError;
use tsra_fw_uno_drivers_bcp::GcmCompletion;
use tsra_fw_uno_drivers_bcp::GcmOp;
use tsra_fw_uno_drivers_bcp::GcmRequest;

use super::aes::AES_BLOCK_SIZE;
use super::ghash::Ghash;
use crate::UnoHsmIo;
use crate::UnoHsmPal;

// =============================================================================
// Constants
// =============================================================================

/// GCM IV length in bytes (96 bits).
pub const GCM_IV_LEN: usize = 12;

/// GCM authentication tag length in bytes (128 bits).
pub const GCM_TAG_LEN: usize = 16;

/// AAD-padding granularity.  The padded AAD region is always a multiple
/// of this many bytes, matching the convention in `gcm_buf`.
const GCM_AAD_PAD: usize = 32;

type Block = [u8; AES_BLOCK_SIZE];

/// A tag as [`UnoHsmPal::gcm_run`] returns it. Word-aligned, so that it is
/// carried through the futures a word at a time: a bare [`Block`] in an
/// [`HsmResult`] sits at offset 1, where it is moved a byte at a time.
#[derive(Clone, Copy)]
#[repr(C, align(4))]
struct Tag(Block);

// =============================================================================
// Helpers
// =============================================================================

/// Compute the padded AAD length (a multiple of [`GCM_AAD_PAD`]).
///
/// Returns 0 when `aad_len` is 0 (no AAD region at all).
fn padded_aad_len(aad_len: usize) -> usize {
    aad_len.next_multiple_of(GCM_AAD_PAD)
}

/// GCM length block `[8·aad_len]₆₄ ‖ [8·text_len]₆₄`.
pub(super) fn len_block(aad_len: usize, text_len: usize) -> Block {
    let mut b = [0u8; AES_BLOCK_SIZE];
    b[..8].copy_from_slice(&(aad_len as u64 * 8).to_be_bytes());
    b[8..].copy_from_slice(&(text_len as u64 * 8).to_be_bytes());
    b
}

/// Copy a block with one burst when it is word-aligned: a tag inside a
/// masked blob or a frame's trailer sits in DMA memory, which the CPU reads
/// uncached, where a burst costs about one load's latency and a load per
/// word four.
fn read_block(b: &Block) -> Block {
    if b.as_ptr().align_offset(4) != 0 {
        return *b;
    }
    let words: [u32; 4];
    #[cfg(target_arch = "arm")]
    {
        let (w0, w1, w2, w3): (u32, u32, u32, u32);
        // SAFETY: `b` is sixteen readable bytes at a 4-aligned address; the
        // registers ascend, so they take its words in memory order.
        unsafe {
            core::arch::asm!(
                "ldm {s}, {{r2, r3, r4, r5}}",
                s = in(reg) b.as_ptr(),
                out("r2") w0,
                out("r3") w1,
                out("r4") w2,
                out("r5") w3,
                options(nostack, preserves_flags, readonly),
            );
        }
        words = [w0, w1, w2, w3];
    }
    #[cfg(not(target_arch = "arm"))]
    {
        words = core::array::from_fn(|i| {
            // SAFETY: word `i < 4` of `b`, at a 4-aligned address.
            unsafe { b.as_ptr().cast::<u32>().add(i).read() }
        });
    }
    let mut out = [0u8; AES_BLOCK_SIZE];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *o = w.to_ne_bytes();
    }
    out
}

pub(super) fn xor(a: &Block, b: &Block) -> Block {
    core::array::from_fn(|i| a[i] ^ b[i])
}

/// Constant-time comparison of two blocks, a word at a time.
#[inline]
pub(super) fn constant_time_eq(a: &Block, b: &Block) -> bool {
    let (a, _) = a.as_chunks::<4>();
    let (b, _) = b.as_chunks::<4>();
    let diff = a.iter().zip(b).fold(0u32, |diff, (x, y)| {
        diff | (u32::from_ne_bytes(*x) ^ u32::from_ne_bytes(*y))
    });
    // Opaque to the optimizer, which would otherwise turn the fold into
    // compares that stop at the first differing word.
    core::hint::black_box(diff) == 0
}

fn ghash(h: &Block) -> HsmResult<Ghash> {
    Ghash::new(h).ok_or(HsmError::AesGcmInvalidBufferSize)
}

/// A `len`-byte buffer aligned for the engine, from the scope's DMA heap.
fn engine_buf<S: HsmScopedAlloc>(scope: &S, len: usize) -> HsmResult<&mut HsmDmaBuf> {
    let raw = scope.dma_alloc(len + BCP_ADDR_ALIGN - 1)?;
    let off = raw.as_ptr().align_offset(BCP_ADDR_ALIGN);
    Ok(&mut raw[off..off + len])
}

fn is_aligned(buf: &HsmDmaBuf) -> bool {
    buf.as_ptr().align_offset(BCP_ADDR_ALIGN) == 0
}

/// GCM direction; a decrypt carries the tag to check.
#[derive(Clone, Copy)]
enum Dir<'a> {
    Encrypt,
    Decrypt(&'a Block),
}

/// The caller's `[padded_AAD | text]` input and output.
enum Bufs<'a> {
    /// Read `src`, write `dst` (the same length).
    Copy {
        src: &'a HsmDmaBuf,
        dst: &'a mut HsmDmaBuf,
    },
    /// Transform in place.
    InPlace(&'a mut HsmDmaBuf),
}

impl Bufs<'_> {
    fn src(&self) -> &HsmDmaBuf {
        match self {
            Self::Copy { src, .. } => src,
            Self::InPlace(buf) => buf,
        }
    }

    fn dst(&mut self) -> &mut HsmDmaBuf {
        match self {
            Self::Copy { dst, .. } => dst,
            Self::InPlace(buf) => buf,
        }
    }

    fn aligned(&self) -> bool {
        match self {
            Self::Copy { src, dst } => is_aligned(src) && is_aligned(dst),
            Self::InPlace(buf) => is_aligned(buf),
        }
    }

    /// Hand the first `n` bytes to the engine as they are.
    #[inline(always)]
    fn engine_data(&mut self, n: usize) -> BcpData<'_> {
        match self {
            Self::Copy { src, dst } => BcpData::Copy {
                src: &src[..n],
                dst: &mut dst[..n],
            },
            Self::InPlace(buf) => BcpData::InPlace(&mut buf[..n]),
        }
    }
}

// =============================================================================
// AES-GCM implementation on UnoHsmPal
// =============================================================================

impl UnoHsmPal {
    /// `H = E_K(0¹²⁸)` on the HSM AES engine.
    async fn hash_subkey<S: HsmScopedAlloc>(&self, key: &HsmDmaBuf, scope: &S) -> HsmResult<Block> {
        let zero = scope.dma_alloc_zeroed(AES_BLOCK_SIZE)?;
        let out = scope.dma_alloc(AES_BLOCK_SIZE)?;
        self.aes_run(AesMode::Ecb, AesOp::Encrypt, key, None, zero, out)
            .await?;
        let mut h = [0u8; AES_BLOCK_SIZE];
        h.copy_from_slice(out);
        Ok(h)
    }

    /// AES-256-GCM over `bufs`; returns the tag of an encrypt. A decrypt
    /// that fails authentication wipes its output text and returns
    /// [`HsmError::AesGcmDecryptTagDoesNotMatch`].
    async fn gcm_run(
        &self,
        io: &UnoHsmIo,
        key: &HsmDmaBuf,
        iv: &HsmDmaBuf,
        aad_len: usize,
        dir: Dir<'_>,
        mut bufs: Bufs<'_>,
    ) -> HsmResult<Tag> {
        if key.len() != BCP_KEY_LEN {
            return Err(HsmError::InvalidArg);
        }
        let iv: &[u8] = iv;
        let iv: &[u8; GCM_IV_LEN] = iv.try_into().map_err(|_| HsmError::InvalidArg)?;
        let len = bufs.src().len();
        let pad = padded_aad_len(aad_len);
        let text_len = len
            .checked_sub(pad)
            .ok_or(HsmError::AesGcmInvalidBufferSize)?;
        if text_len == 0 {
            return self.gmac(io, key, iv, aad_len, dir, bufs).await;
        }
        let rounded = text_len.next_multiple_of(AES_BLOCK_SIZE);
        let tail = text_len % AES_BLOCK_SIZE;
        if pad + rounded > BCP_MAX_SRC_LEN {
            return Err(HsmError::InvalidArg);
        }
        // The engine's length block counts the padded AAD and the rounded
        // text; GCM's counts what was given. The tag needs correcting by
        // their difference when they differ.
        let fix = pad != aad_len || rounded != text_len;

        // Whole blocks, no length-block fix and buffers the engine can use as
        // they are (most masked keys): one engine command, with no scratch,
        // no hash subkey and no tag correction.
        if !fix && bufs.aligned() {
            // Word-aligned, so the driver reads it into the command with one
            // burst rather than a byte at a time.
            let engine_tag = Tag(match dir {
                Dir::Decrypt(t) => read_block(t),
                Dir::Encrypt => [0; AES_BLOCK_SIZE],
            });
            let done = self
                .bcp
                .gcm(GcmRequest {
                    op: match dir {
                        Dir::Encrypt => GcmOp::Encrypt,
                        Dir::Decrypt(_) => GcmOp::Decrypt,
                    },
                    key,
                    iv,
                    aad_len: pad,
                    unpadded_aad_len: aad_len,
                    tag: &engine_tag.0,
                    data: bufs.engine_data(len),
                })
                .await;
            let result = verdict(dir, &engine_tag.0, done);
            if result.is_err() {
                bufs.dst()[pad..len].fill(0);
            }
            return result;
        }

        let len_fix = xor(&len_block(aad_len, text_len), &len_block(pad, rounded));
        self.alloc_scoped_async(io, async |scope| {
            let h = if fix {
                Some(self.hash_subkey(key, scope).await?)
            } else {
                None
            };

            // The tag the engine checks a decrypt against.
            let engine_tag = Tag(match (dir, &h) {
                (Dir::Decrypt(t), Some(h)) => {
                    let mut g = ghash(h)?;
                    g.update(&len_fix);
                    xor(t, &g.finish())
                }
                (Dir::Decrypt(t), None) => *t,
                (Dir::Encrypt, _) => [0; AES_BLOCK_SIZE],
            });
            let req = |data| GcmRequest {
                op: match dir {
                    Dir::Encrypt => GcmOp::Encrypt,
                    Dir::Decrypt(_) => GcmOp::Decrypt,
                },
                key,
                iv,
                aad_len: pad,
                unpadded_aad_len: aad_len,
                tag: &engine_tag.0,
                data,
            };

            // `pad_ks`: the keystream the engine leaves in the final block
            // past the text (encrypt only).
            let mut pad_ks = [0u8; AES_BLOCK_SIZE];
            let result = if tail == 0 && bufs.aligned() {
                // Whole blocks: the engine runs on the caller's buffers.
                let done = self.bcp.gcm(req(bufs.engine_data(len))).await;
                let result = verdict(dir, &engine_tag.0, done);
                if result.is_err() {
                    bufs.dst()[pad..len].fill(0);
                }
                result
            } else {
                // A partial final block, zero-padded to a whole one, or a
                // misaligned buffer: run on an aligned scratch copy.
                let work = engine_buf(scope, pad + rounded)?;
                work[..len].copy_from_slice(bufs.src());
                work[len..].fill(0);
                let done = self.bcp.gcm(req(BcpData::InPlace(work))).await;
                let result = verdict(dir, &engine_tag.0, done);
                if result.is_ok() {
                    if tail != 0 {
                        pad_ks[tail..].copy_from_slice(&work[len..]);
                    }
                    bufs.dst()[..len].copy_from_slice(&work[..len]);
                }
                result
            };
            let engine_tag = result?;

            match (dir, h) {
                (Dir::Encrypt, Some(h)) => {
                    // T = T' ⊕ D·H² ⊕ (L ⊕ L')·H.
                    let mut g = ghash(&h)?;
                    if tail != 0 {
                        g.update(&pad_ks);
                    }
                    g.update(&len_fix);
                    Ok(Tag(xor(&engine_tag.0, &g.finish())))
                }
                _ => Ok(engine_tag),
            }
        })
        .await
    }

    /// GCM with no text: the tag is `GHASH(AAD, L) ⊕ E_K(J₀)`, computed in
    /// software with `H` and `E_K(J₀)` from one HSM AES command.
    async fn gmac(
        &self,
        io: &UnoHsmIo,
        key: &HsmDmaBuf,
        iv: &[u8; GCM_IV_LEN],
        aad_len: usize,
        dir: Dir<'_>,
        mut bufs: Bufs<'_>,
    ) -> HsmResult<Tag> {
        self.alloc_scoped_async(io, async |scope| {
            // [0¹²⁸ | J₀] → [H | E_K(J₀)].
            let blocks = scope.dma_alloc_zeroed(2 * AES_BLOCK_SIZE)?;
            blocks[AES_BLOCK_SIZE..AES_BLOCK_SIZE + GCM_IV_LEN].copy_from_slice(iv);
            blocks[2 * AES_BLOCK_SIZE - 1] = 1;
            let out = scope.dma_alloc(2 * AES_BLOCK_SIZE)?;
            self.aes_run(AesMode::Ecb, AesOp::Encrypt, key, None, blocks, out)
                .await?;
            let (h, ek_j0) = out.split_at(AES_BLOCK_SIZE);
            let mut g = Ghash::new(h).ok_or(HsmError::AesGcmInvalidBufferSize)?;
            // The padded region's blocks are the AAD's, after a possible
            // leading zero block that leaves GHASH unchanged.
            g.update(bufs.src());
            g.update(&len_block(aad_len, 0));
            let mut ek = [0u8; AES_BLOCK_SIZE];
            ek.copy_from_slice(ek_j0);
            let tag = xor(&g.finish(), &ek);
            ek.fill(0);

            if let Dir::Decrypt(expected) = dir
                && !constant_time_eq(&tag, expected)
            {
                return Err(HsmError::AesGcmDecryptTagDoesNotMatch);
            }
            if let Bufs::Copy { src, dst } = &mut bufs {
                dst.copy_from_slice(src);
            }
            Ok(Tag(tag))
        })
        .await
    }

    // ── Public GCM entry points ─────────────────────────────────────

    /// AES-256-GCM encrypt from `plaintext` into `ciphertext`, both
    /// `[padded_AAD | text]`; the padded AAD is copied through.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn gcm_encrypt_impl(
        &self,
        io: &UnoHsmIo,
        key: &HsmDmaBuf,
        iv: &HsmDmaBuf,
        aad_len: usize,
        plaintext: &HsmDmaBuf,
        ciphertext: &mut HsmDmaBuf,
        tag: &mut HsmDmaBuf,
    ) -> HsmResult<()> {
        if tag.len() != GCM_TAG_LEN || ciphertext.len() < plaintext.len() {
            return Err(HsmError::InvalidArg);
        }
        let dst = &mut ciphertext[..plaintext.len()];
        let bufs = Bufs::Copy {
            src: plaintext,
            dst,
        };
        let t = self
            .gcm_run(io, key, iv, aad_len, Dir::Encrypt, bufs)
            .await?;
        tag.copy_from_slice(&t.0);
        Ok(())
    }

    /// AES-256-GCM encrypt in place over `[padded_AAD | text]`.
    pub(super) async fn gcm_encrypt_in_place_impl(
        &self,
        io: &UnoHsmIo,
        key: &HsmDmaBuf,
        iv: &HsmDmaBuf,
        aad_len: usize,
        data: &mut HsmDmaBuf,
        tag: &mut HsmDmaBuf,
    ) -> HsmResult<()> {
        if tag.len() != GCM_TAG_LEN {
            return Err(HsmError::InvalidArg);
        }
        let t = self
            .gcm_run(io, key, iv, aad_len, Dir::Encrypt, Bufs::InPlace(data))
            .await?;
        tag.copy_from_slice(&t.0);
        Ok(())
    }

    /// AES-256-GCM decrypt from `ciphertext` into `plaintext`, both
    /// `[padded_AAD | text]`. On a tag mismatch the plaintext text is
    /// wiped.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn gcm_decrypt_impl(
        &self,
        io: &UnoHsmIo,
        key: &HsmDmaBuf,
        iv: &HsmDmaBuf,
        aad_len: usize,
        tag: &HsmDmaBuf,
        ciphertext: &HsmDmaBuf,
        plaintext: &mut HsmDmaBuf,
    ) -> HsmResult<()> {
        let tag: &[u8] = tag;
        let tag: &Block = tag.try_into().map_err(|_| HsmError::InvalidArg)?;
        if plaintext.len() < ciphertext.len() {
            return Err(HsmError::InvalidArg);
        }
        let dst = &mut plaintext[..ciphertext.len()];
        let bufs = Bufs::Copy {
            src: ciphertext,
            dst,
        };
        self.gcm_run(io, key, iv, aad_len, Dir::Decrypt(tag), bufs)
            .await
            .map(|_| ())
    }

    /// AES-256-GCM decrypt in place over `[padded_AAD | text]`. On a tag
    /// mismatch the text is wiped.
    pub(super) async fn gcm_decrypt_in_place_impl(
        &self,
        io: &UnoHsmIo,
        key: &HsmDmaBuf,
        iv: &HsmDmaBuf,
        aad_len: usize,
        tag: &HsmDmaBuf,
        data: &mut HsmDmaBuf,
    ) -> HsmResult<()> {
        let tag: &[u8] = tag;
        let tag: &Block = tag.try_into().map_err(|_| HsmError::InvalidArg)?;
        self.gcm_run(io, key, iv, aad_len, Dir::Decrypt(tag), Bufs::InPlace(data))
            .await
            .map(|_| ())
    }
}

impl UnoHsmPal {
    /// Starts AES-256-GCM over `data`, `[AAD(32) | text]` with whole blocks
    /// of text, in place, as a detached BCP command: an encrypt, or with
    /// `tag` a decrypt to check against it. The run loop collects its
    /// completion with `cookie`, for [`detached_gcm_verdict`] to judge; until
    /// then the engine reads and writes `data`.
    ///
    /// # Safety
    ///
    /// As for [`BcpDriver::gcm_detached`]: once the command has started, the
    /// caller must keep the memory `data` describes valid, and let nothing
    /// else read, write or reuse it, until the run loop takes the command's
    /// completion. One that fails has started nothing.
    ///
    /// [`BcpDriver::gcm_detached`]: tsra_fw_uno_drivers_bcp::BcpDriver::gcm_detached
    pub(crate) unsafe fn gcm_start_detached(
        &self,
        key: &[u8],
        iv: &[u8; GCM_IV_LEN],
        tag: Option<&Block>,
        data: BcpData<'_>,
        cookie: u16,
    ) -> HsmResult<()> {
        let req = GcmRequest {
            op: if tag.is_some() {
                GcmOp::Decrypt
            } else {
                GcmOp::Encrypt
            },
            key,
            iv,
            aad_len: GCM_AAD_PAD,
            unpadded_aad_len: GCM_AAD_PAD,
            tag: tag.unwrap_or(&[0; AES_BLOCK_SIZE]),
            data,
        };
        // SAFETY: the caller upholds `gcm_detached`'s contract, which is this
        // function's.
        unsafe { self.bcp.gcm_detached(req, cookie) }
    }
}

/// The verdict on the completion of a command
/// [`UnoHsmPal::gcm_start_detached`] started: the tag of an encrypt, or, for
/// a decrypt of a message whose tag is `tag`, that tag if the message
/// authenticated.
pub(crate) fn detached_gcm_verdict(
    tag: Option<&Block>,
    done: HsmResult<GcmCompletion>,
) -> HsmResult<Block> {
    let dir = match tag {
        Some(tag) => Dir::Decrypt(tag),
        None => Dir::Encrypt,
    };
    verdict(dir, tag.unwrap_or(&[0; AES_BLOCK_SIZE]), done).map(|t| t.0)
}

/// Interpret an engine completion: the engine's tag for an encrypt, or the
/// verdict on a decrypt.
#[inline]
fn verdict(dir: Dir<'_>, engine_tag: &Block, done: HsmResult<GcmCompletion>) -> HsmResult<Tag> {
    let done = done?;
    match dir {
        Dir::Encrypt if done.ok() => Ok(Tag(done.tag)),
        Dir::Decrypt(_) if done.ok() && constant_time_eq(&done.tag, engine_tag) => {
            Ok(Tag(done.tag))
        }
        Dir::Decrypt(_) if done.ok() || done.tag_mismatch_only() => {
            Err(HsmError::AesGcmDecryptTagDoesNotMatch)
        }
        _ => Err(BcpError::CMD_ERROR),
    }
}
