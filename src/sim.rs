/// Solana UDP data-shred payload MTU in bytes (IPv6 1,280 B min MTU minus 48 B headers).
pub const SOLANA_SHRED_MTU: usize = 1232;
/// Typical 1-signer Solana transaction message payload size in bytes.
pub const DEFAULT_TX_MSG_BYTES: usize = 256;
/// Ed25519 baseline authentication footprint (32 B pubkey + 64 B signature).
pub const ED25519_AUTH_BYTES: f64 = 96.0;

/// Deterministic bandwidth, shred-packing, and hot-state RAM report for a 4-core Solana validator.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SimReport {
    /// Average authentication bytes on the wire per signer.
    pub auth_bytes: f64,
    /// Total wire bytes per 1-signer transaction (`msg_bytes + auth_bytes`).
    pub tx_bytes: f64,
    /// Number of 1,232-byte Solana shreds required for a single transaction.
    pub shreds_per_tx: usize,
    /// Packed data shreds required for 1,000 transactions.
    pub packed_shreds_per_1k: usize,
    /// Raw data-shred ingress bandwidth at 1,000 TPS (Mbps).
    pub data_mbps_1k: f64,
    /// Turbine ingress bandwidth with 2× FEC coding overhead at 1,000 TPS (Mbps).
    pub fec2x_mbps_1k: f64,
    /// Turbine ingress bandwidth with 2× FEC coding overhead at 3,000 TPS (Mbps).
    pub fec2x_mbps_3k: f64,
    /// Hot validator state RAM required per 1,000,000 verified transactions (MiB).
    pub hot_ram_1m_mib: f64,
}

/// Computes effective average authentication bytes per signer given an epoch cache hit rate.
///
/// - On cache hit: `5 B` interned key reference (`0x01 | u32 KeyId`) + `wire_sig_bytes`.
/// - On cache miss: `1 B` inline tag + `raw_pk_bytes` + `wire_sig_bytes`.
#[inline]
pub fn effective_interned_auth_bytes(
    raw_pk_bytes: usize,
    wire_sig_bytes: f64,
    repeat_signer_rate: f64,
) -> f64 {
    let hit = 5.0 + wire_sig_bytes;
    let miss = 1.0 + raw_pk_bytes as f64 + wire_sig_bytes;
    repeat_signer_rate * hit + (1.0 - repeat_signer_rate) * miss
}

/// Evaluates shred count, Turbine/gossip ingress bandwidth, and 1M-tx hot-state RAM.
pub fn simulate_validator(auth_bytes: f64, msg_bytes: usize, hot_state_bytes: f64) -> SimReport {
    let tx_bytes = msg_bytes as f64 + auth_bytes;
    let mtu = SOLANA_SHRED_MTU as f64;
    let shreds_per_tx = ((tx_bytes + mtu - 1e-9) / mtu) as usize;
    let shreds_per_tx = if (shreds_per_tx as f64) * mtu < tx_bytes {
        shreds_per_tx + 1
    } else {
        shreds_per_tx.max(1)
    };
    let packed_raw = (tx_bytes * 1000.0) / mtu;
    let mut packed_shreds_per_1k = packed_raw as usize;
    if (packed_shreds_per_1k as f64) < packed_raw {
        packed_shreds_per_1k += 1;
    }

    let data_mbps_1k = (tx_bytes * 1000.0 * 8.0) / 1_000_000.0;
    let fec2x_mbps_1k = data_mbps_1k * 2.0;
    let fec2x_mbps_3k = fec2x_mbps_1k * 3.0;
    let hot_ram_1m_mib = (hot_state_bytes * 1_000_000.0) / (1024.0 * 1024.0);

    SimReport {
        auth_bytes,
        tx_bytes,
        shreds_per_tx,
        packed_shreds_per_1k,
        data_mbps_1k,
        fec2x_mbps_1k,
        fec2x_mbps_3k,
        hot_ram_1m_mib,
    }
}
