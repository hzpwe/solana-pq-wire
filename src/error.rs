use core::fmt;

/// Errors returned by `solana-pq-wire` encoding, decoding, and interning operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Wire frame header has an unknown scheme tag or non-zero reserved bits.
    InvalidHeader(u8),
    /// Input buffer ended before the complete frame could be read.
    TruncatedFrame,
    /// Input buffer contained unconsumed trailing bytes or non-zero padding bits.
    TrailingBytes,
    /// ML-DSA-44 hint vector `h` violated FIPS-204 canonical ordering, bounds, or zero-padding rules.
    NonCanonicalHint,
    /// Referenced `u32` Epoch Key-ID was not found in the local `EpochKeyTable`.
    UnknownKeyId(u32),
    /// Signature slice length did not match the expected scheme size.
    InvalidSignatureLength { expected: usize, actual: usize },
    /// Public key slice length did not match the expected scheme size.
    InvalidPubkeyLength { expected: usize, actual: usize },
    /// `EpochKeyTable` reached its configured capacity cap.
    TableFull { capacity: usize },
    /// Output buffer was too small for the requested operation.
    BufferTooSmall { needed: usize, available: usize },
    /// Falcon-512 encoded signature length header was outside the canonical range.
    NonCanonicalFalconLength(u16),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeader(b) => write!(f, "invalid wire frame header byte: 0x{b:02x}"),
            Self::TruncatedFrame => write!(f, "truncated wire frame"),
            Self::TrailingBytes => write!(f, "trailing bytes or non-zero bit padding in wire frame"),
            Self::NonCanonicalHint => write!(f, "non-canonical ML-DSA-44 hint vector"),
            Self::UnknownKeyId(id) => write!(f, "unknown epoch key id: {id}"),
            Self::InvalidSignatureLength { expected, actual } => {
                write!(f, "invalid signature length: expected {expected} B, got {actual} B")
            }
            Self::InvalidPubkeyLength { expected, actual } => {
                write!(f, "invalid pubkey length: expected {expected} B, got {actual} B")
            }
            Self::TableFull { capacity } => {
                write!(f, "epoch key table full (capacity {capacity})")
            }
            Self::BufferTooSmall { needed, available } => {
                write!(f, "output buffer too small: need {needed} B, have {available} B")
            }
            Self::NonCanonicalFalconLength(len) => {
                write!(f, "non-canonical Falcon-512 active length: {len}")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for WireError {}
