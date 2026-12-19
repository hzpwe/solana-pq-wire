#![no_std]
//! Pure-Rust lossless wire codec, epoch pubkey interning, and post-verify witness pruning
//! for Solana post-quantum (FIPS-204 ML-DSA-44 and FN-DSA-512 / Falcon-512) transactions.
//!
//! Designed to run directly alongside AVX-512 batch signature verifiers
//! (`hzpwe/mldsa-avx512` and `hzpwe/falcon512-avx512`) so 4-core Solana validators
//! don't choke on Turbine/gossip bandwidth or hot-state RAM.

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

use alloc::vec::Vec;

pub mod error;
pub mod falcon;
pub mod intern;
pub mod mldsa;
pub mod prune;
pub mod sim;

pub use error::WireError;
pub use falcon::{
    decode_falcon512_sig, encode_falcon512_sig, FALCON512_PK_BYTES, FALCON512_SIG_BYTES,
};
pub use intern::{EpochKeyTable, KeyKind, INTERNED_PK_WIRE_BYTES};
pub use mldsa::{
    decode_mldsa44_sig, encode_mldsa44_sig, validate_canonical_h, MLDSA44_PK_BYTES,
    MLDSA44_SIG_BYTES,
};
pub use prune::{prune_witness, HotStateTracker, PrunedWitness};
pub use sim::{
    effective_interned_auth_bytes, simulate_validator, SimReport, DEFAULT_TX_MSG_BYTES,
    ED25519_AUTH_BYTES, SOLANA_SHRED_MTU,
};

const FLAG_INTERNED: u8 = 0x04;
const RESERVED_MASK: u8 = 0xF8;

/// Decoded post-quantum authentication payload recovered from a `PqWireFrame`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAuth {
    /// Post-quantum signature scheme.
    pub kind: KeyKind,
    /// Whether the public key was resolved via a 4-byte Epoch Key-ID (`true`) or sent inline.
    pub was_interned: bool,
    /// Exact raw public key bytes (1,312 B for ML-DSA-44 or 897 B for Falcon-512).
    pub pk: Vec<u8>,
    /// Exact raw signature bytes (2,420 B for ML-DSA-44 or 666 B for Falcon-512).
    pub sig: Vec<u8>,
}

/// Encodes a post-quantum `(pk, sig)` authentication pair into a single canonical `solana-pq-wire` frame.
///
/// Header byte layout:
/// - Bits `0..2`: `KeyKind` (`0 = ML-DSA-44`, `1 = Falcon-512`)
/// - Bit `2`: `1` if `u32` Epoch Key-ID follows (cache hit), `0` if inline full pubkey follows (first sight)
/// - Bits `3..8`: reserved (must be `0`)
///
/// Wire overhead on cache hit is **5 bytes** for the header + Key-ID instead of 1,312 B / 897 B.
pub fn encode_frame(
    table: &mut EpochKeyTable,
    kind: KeyKind,
    pk: &[u8],
    sig: &[u8],
) -> Result<Vec<u8>, WireError> {
    let expected_pk = kind.pk_len();
    if pk.len() != expected_pk {
        return Err(WireError::InvalidPubkeyLength {
            expected: expected_pk,
            actual: pk.len(),
        });
    }
    let expected_sig = kind.sig_len();
    if sig.len() != expected_sig {
        return Err(WireError::InvalidSignatureLength {
            expected: expected_sig,
            actual: sig.len(),
        });
    }

    let encoded_sig = match kind {
        KeyKind::MlDsa44 => {
            let arr: &[u8; MLDSA44_SIG_BYTES] = sig.try_into().expect("checked length");
            encode_mldsa44_sig(arr)?
        }
        KeyKind::Falcon512 => {
            let arr: &[u8; FALCON512_SIG_BYTES] = sig.try_into().expect("checked length");
            encode_falcon512_sig(arr)
        }
    };

    if let Some(id) = table.lookup_id(kind, pk)? {
        let mut out = Vec::with_capacity(5 + encoded_sig.len());
        out.push((kind as u8) | FLAG_INTERNED);
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&encoded_sig);
        Ok(out)
    } else {
        // Best-effort register for future transactions in this epoch.
        let _ = table.intern(kind, pk);
        let mut out = Vec::with_capacity(1 + expected_pk + encoded_sig.len());
        out.push(kind as u8);
        out.extend_from_slice(pk);
        out.extend_from_slice(&encoded_sig);
        Ok(out)
    }
}

/// Decodes a `solana-pq-wire` frame back into exact bit-for-bit FIPS-204 / FN-DSA-512 bytes.
///
/// Rejects malformed headers, unknown Key-IDs, truncated frames, non-canonical hints, and
/// trailing garbage bytes with `Err(WireError)` and zero panics.
pub fn decode_frame(table: &EpochKeyTable, frame: &[u8]) -> Result<DecodedAuth, WireError> {
    let (&hdr, rest) = frame.split_first().ok_or(WireError::TruncatedFrame)?;
    if hdr & RESERVED_MASK != 0 {
        return Err(WireError::InvalidHeader(hdr));
    }
    let kind = KeyKind::from_bits(hdr & 0x03)?;
    let was_interned = (hdr & FLAG_INTERNED) != 0;

    let (pk, sig_enc) = if was_interned {
        if rest.len() < 4 {
            return Err(WireError::TruncatedFrame);
        }
        let id = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let pk_slice = table.get_by_id(kind, id)?;
        (pk_slice.to_vec(), &rest[4..])
    } else {
        let pk_len = kind.pk_len();
        if rest.len() < pk_len {
            return Err(WireError::TruncatedFrame);
        }
        (rest[..pk_len].to_vec(), &rest[pk_len..])
    };

    let sig = match kind {
        KeyKind::MlDsa44 => decode_mldsa44_sig(sig_enc)?.to_vec(),
        KeyKind::Falcon512 => decode_falcon512_sig(sig_enc)?.to_vec(),
    };

    Ok(DecodedAuth {
        kind,
        was_interned,
        pk,
        sig,
    })
}

/// Convenience helper: decodes a wire frame, runs caller-supplied signature verification
/// (e.g., `mldsa-avx512` or `falcon512-avx512`), and immediately prunes the 2–4 KB witness
/// down to a 32-byte (or 64-byte) hot-state handle.
pub fn decode_verify_and_prune<F>(
    table: &EpochKeyTable,
    frame: &[u8],
    keep_commitment: bool,
    tracker: Option<&mut HotStateTracker>,
    verify_fn: F,
) -> Result<Option<PrunedWitness>, WireError>
where
    F: FnOnce(KeyKind, &[u8], &[u8]) -> bool,
{
    let decoded = decode_frame(table, frame)?;
    if !verify_fn(decoded.kind, &decoded.pk, &decoded.sig) {
        return Ok(None);
    }
    let pruned = prune_witness(&decoded.pk, &decoded.sig, keep_commitment);
    if let Some(t) = tracker {
        t.record(decoded.pk.len(), decoded.sig.len(), &pruned);
    }
    Ok(Some(pruned))
}
