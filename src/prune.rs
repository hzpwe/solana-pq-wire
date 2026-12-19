/// Compact hot-state record retained in validator RAM after post-quantum signature
/// verification succeeds.
///
/// Replaces the full 3,732 B (ML-DSA-44) or 1,563 B (Falcon-512) public key + signature
/// witness with a 32-byte `BLAKE3(pk)` account handle (plus an optional 32-byte
/// `BLAKE3(sig)` archival commitment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrunedWitness {
    /// 32-byte `BLAKE3(pk)` signer address handle retained in hot AccountsDB / RAM.
    pub pubkey_hash: [u8; 32],
    /// Optional 32-byte `BLAKE3(sig)` witness commitment for archival / light-client proofs.
    pub witness_commitment: Option<[u8; 32]>,
}

impl PrunedWitness {
    /// Exact hot-state footprint in bytes (`32 B` without commitment, `64 B` with commitment).
    #[inline]
    pub const fn hot_bytes(&self) -> usize {
        if self.witness_commitment.is_some() {
            64
        } else {
            32
        }
    }
}

/// Prunes a verified post-quantum `(pk, sig)` witness down to a 32-byte (or 64-byte) handle.
pub fn prune_witness(pk: &[u8], sig: &[u8], keep_commitment: bool) -> PrunedWitness {
    let pubkey_hash = *blake3::hash(pk).as_bytes();
    let witness_commitment = if keep_commitment {
        Some(*blake3::hash(sig).as_bytes())
    } else {
        None
    };
    PrunedWitness {
        pubkey_hash,
        witness_commitment,
    }
}

/// Accounting tracker measuring validator hot-state RAM saved by post-verify witness pruning.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HotStateTracker {
    verified_txs: u64,
    raw_witness_bytes: u64,
    retained_hot_bytes: u64,
}

impl HotStateTracker {
    /// Creates an empty tracker.
    pub const fn new() -> Self {
        Self {
            verified_txs: 0,
            raw_witness_bytes: 0,
            retained_hot_bytes: 0,
        }
    }

    /// Records one verified post-quantum transaction whose raw witness was pruned.
    pub fn record(&mut self, raw_pk_len: usize, raw_sig_len: usize, pruned: &PrunedWitness) {
        self.verified_txs += 1;
        self.raw_witness_bytes += (raw_pk_len + raw_sig_len) as u64;
        self.retained_hot_bytes += pruned.hot_bytes() as u64;
    }

    /// Total verified transactions recorded.
    #[inline]
    pub const fn verified_txs(&self) -> u64 {
        self.verified_txs
    }

    /// Total raw `pk + sig` bytes that would have been held in hot RAM without pruning.
    #[inline]
    pub const fn raw_witness_bytes(&self) -> u64 {
        self.raw_witness_bytes
    }

    /// Total hot-state bytes actually retained after pruning.
    #[inline]
    pub const fn retained_hot_bytes(&self) -> u64 {
        self.retained_hot_bytes
    }

    /// Percentage reduction in hot-state RAM (`0.0..=100.0`).
    pub fn ram_reduction_pct(&self) -> f64 {
        if self.raw_witness_bytes == 0 {
            return 0.0;
        }
        let saved = self.raw_witness_bytes.saturating_sub(self.retained_hot_bytes) as f64;
        (saved / self.raw_witness_bytes as f64) * 100.0
    }
}
