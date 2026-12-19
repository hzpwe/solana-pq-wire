use alloc::vec::Vec;

use crate::error::WireError;

/// FN-DSA-512 (Falcon-512) public key size in bytes.
pub const FALCON512_PK_BYTES: usize = 897;
/// FN-DSA-512 (Falcon-512) fixed wire signature size in bytes (1 B header + 40 B nonce + 625 B s2).
pub const FALCON512_SIG_BYTES: usize = 666;
/// Fixed non-compressible prefix (1-byte header + 40-byte nonce).
pub const FALCON512_MIN_PREFIX: usize = 41;

/// Losslessly encodes a 666-byte FN-DSA-512 (Falcon-512) signature by stripping trailing
/// zero padding bytes from its fixed-size Golomb-compressed `s2` tail.
///
/// Format: `[u16_le active_len (41..=666) | sig[0..active_len]]`.
pub fn encode_falcon512_sig(sig: &[u8; FALCON512_SIG_BYTES]) -> Vec<u8> {
    let mut end = FALCON512_SIG_BYTES;
    while end > FALCON512_MIN_PREFIX && sig[end - 1] == 0 {
        end -= 1;
    }
    let mut out = Vec::with_capacity(2 + end);
    out.extend_from_slice(&(end as u16).to_le_bytes());
    out.extend_from_slice(&sig[..end]);
    out
}

/// Losslessly decodes a wire-encoded Falcon-512 signature back into its exact 666 bytes.
///
/// Enforces canonical minimal zero-stripping (rejects non-minimal encodings, out-of-range
/// length headers, truncated frames, and trailing garbage).
pub fn decode_falcon512_sig(enc: &[u8]) -> Result<[u8; FALCON512_SIG_BYTES], WireError> {
    if enc.len() < 2 {
        return Err(WireError::TruncatedFrame);
    }
    let active_len = u16::from_le_bytes([enc[0], enc[1]]);
    let active = active_len as usize;
    if !(FALCON512_MIN_PREFIX..=FALCON512_SIG_BYTES).contains(&active) {
        return Err(WireError::NonCanonicalFalconLength(active_len));
    }
    let expected_total = 2 + active;
    if enc.len() < expected_total {
        return Err(WireError::TruncatedFrame);
    }
    if enc.len() > expected_total {
        return Err(WireError::TrailingBytes);
    }
    // Enforce canonical minimal stripping: if active > 41, the final byte must be non-zero.
    if active > FALCON512_MIN_PREFIX && enc[expected_total - 1] == 0 {
        return Err(WireError::NonCanonicalFalconLength(active_len));
    }
    let mut sig = [0u8; FALCON512_SIG_BYTES];
    sig[..active].copy_from_slice(&enc[2..expected_total]);
    Ok(sig)
}
