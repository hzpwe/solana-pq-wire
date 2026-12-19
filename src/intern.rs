use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::error::WireError;
use crate::falcon::FALCON512_PK_BYTES;
use crate::mldsa::MLDSA44_PK_BYTES;

/// Wire tag byte indicating an inline full public key follows.
pub const PK_TAG_INLINE: u8 = 0x00;
/// Wire tag byte indicating a 4-byte little-endian `u32` Epoch Key-ID follows.
pub const PK_TAG_INTERNED: u8 = 0x01;
/// Total wire size of an interned public key reference (`1 B tag + 4 B u32 Key-ID`).
pub const INTERNED_PK_WIRE_BYTES: usize = 5;

/// Post-quantum signature scheme identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum KeyKind {
    /// FIPS-204 ML-DSA-44 (1,312 B public key, 2,420 B signature).
    MlDsa44 = 0,
    /// FN-DSA-512 / Falcon-512 (897 B public key, 666 B signature).
    Falcon512 = 1,
}

impl KeyKind {
    /// Expected raw public key length in bytes.
    #[inline]
    pub const fn pk_len(self) -> usize {
        match self {
            Self::MlDsa44 => MLDSA44_PK_BYTES,
            Self::Falcon512 => FALCON512_PK_BYTES,
        }
    }

    /// Expected raw signature length in bytes.
    #[inline]
    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa44 => crate::mldsa::MLDSA44_SIG_BYTES,
            Self::Falcon512 => crate::falcon::FALCON512_SIG_BYTES,
        }
    }

    #[inline]
    pub(crate) const fn from_bits(bits: u8) -> Result<Self, WireError> {
        match bits {
            0 => Ok(Self::MlDsa44),
            1 => Ok(Self::Falcon512),
            other => Err(WireError::InvalidHeader(other)),
        }
    }
}

#[derive(Debug, Clone)]
struct InternedEntry {
    kind: KeyKind,
    pk: Vec<u8>,
}

/// Bounded per-epoch public key interning table.
///
/// Maps active ML-DSA-44 (1,312 B) and Falcon-512 (897 B) public keys to compact
/// 4-byte `u32` Epoch Key-IDs. Deduplication uses deterministic `BLAKE3(kind || pk)`
/// hashes so every validator in an epoch derives identical lookups, and decoding by
/// Key-ID is O(1) via direct vector indexing.
#[derive(Debug, Clone)]
pub struct EpochKeyTable {
    epoch: u64,
    max_entries: usize,
    entries: Vec<InternedEntry>,
    index: BTreeMap<[u8; 32], u32>,
    stored_pk_bytes: usize,
}

impl EpochKeyTable {
    /// Creates a new epoch table with a strict maximum entry cap (for 4-core validator RAM budgets).
    pub fn new(epoch: u64, max_entries: usize) -> Self {
        Self {
            epoch,
            max_entries,
            entries: Vec::new(),
            index: BTreeMap::new(),
            stored_pk_bytes: 0,
        }
    }

    /// Epoch number this table is scoped to.
    #[inline]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Number of interned public keys currently stored.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no public keys have been interned yet.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Maximum number of entries allowed in this table.
    #[inline]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Approximate heap memory consumed by stored public keys and index metadata (in bytes).
    pub fn memory_bytes(&self) -> usize {
        self.stored_pk_bytes
            + self.entries.len() * core::mem::size_of::<InternedEntry>()
            + self.index.len() * (32 + 4 + 24)
    }

    /// Deterministic BLAKE3 digest keying the interning map.
    fn key_digest(kind: KeyKind, pk: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[kind as u8]);
        hasher.update(pk);
        *hasher.finalize().as_bytes()
    }

    /// Looks up an existing `u32` Epoch Key-ID without mutating the table.
    pub fn lookup_id(&self, kind: KeyKind, pk: &[u8]) -> Result<Option<u32>, WireError> {
        let expected = kind.pk_len();
        if pk.len() != expected {
            return Err(WireError::InvalidPubkeyLength {
                expected,
                actual: pk.len(),
            });
        }
        let digest = Self::key_digest(kind, pk);
        Ok(self.index.get(&digest).copied())
    }

    /// Inserts a public key into the epoch table (or returns its existing Key-ID).
    ///
    /// Returns `(key_id, was_already_present)`.
    pub fn intern(&mut self, kind: KeyKind, pk: &[u8]) -> Result<(u32, bool), WireError> {
        let expected = kind.pk_len();
        if pk.len() != expected {
            return Err(WireError::InvalidPubkeyLength {
                expected,
                actual: pk.len(),
            });
        }
        let digest = Self::key_digest(kind, pk);
        if let Some(&id) = self.index.get(&digest) {
            return Ok((id, true));
        }
        if self.entries.len() >= self.max_entries || self.entries.len() >= u32::MAX as usize {
            return Err(WireError::TableFull {
                capacity: self.max_entries,
            });
        }
        let id = self.entries.len() as u32;
        self.stored_pk_bytes += pk.len();
        self.entries.push(InternedEntry {
            kind,
            pk: pk.to_vec(),
        });
        self.index.insert(digest, id);
        Ok((id, false))
    }

    /// O(1) lookup of a public key slice by its `u32` Epoch Key-ID.
    pub fn get_by_id(&self, kind: KeyKind, id: u32) -> Result<&[u8], WireError> {
        let entry = self
            .entries
            .get(id as usize)
            .ok_or(WireError::UnknownKeyId(id))?;
        if entry.kind != kind {
            return Err(WireError::UnknownKeyId(id));
        }
        Ok(&entry.pk)
    }

    /// Encodes a public key reference for the wire:
    /// - If already present in the epoch table: `[0x01 | u32_le KeyId]` (**5 bytes**).
    /// - On first sight: inserts into the table (if capacity allows) and emits `[0x00 | full_pk]`.
    pub fn encode_pubkey(&mut self, kind: KeyKind, pk: &[u8]) -> Result<Vec<u8>, WireError> {
        let expected = kind.pk_len();
        if pk.len() != expected {
            return Err(WireError::InvalidPubkeyLength {
                expected,
                actual: pk.len(),
            });
        }
        if let Some(id) = self.lookup_id(kind, pk)? {
            let mut out = Vec::with_capacity(INTERNED_PK_WIRE_BYTES);
            out.push(PK_TAG_INTERNED);
            out.extend_from_slice(&id.to_le_bytes());
            return Ok(out);
        }
        // Best-effort insert for subsequent transactions in the same epoch.
        let _ = self.intern(kind, pk);
        let mut out = Vec::with_capacity(1 + expected);
        out.push(PK_TAG_INLINE);
        out.extend_from_slice(pk);
        Ok(out)
    }

    /// Decodes a standalone wire-encoded public key (`0x01 | KeyId` or `0x00 | full_pk`).
    pub fn decode_pubkey<'a>(&'a self, kind: KeyKind, wire: &'a [u8]) -> Result<&'a [u8], WireError> {
        let (&tag, rest) = wire.split_first().ok_or(WireError::TruncatedFrame)?;
        match tag {
            PK_TAG_INTERNED => {
                if rest.len() < 4 {
                    return Err(WireError::TruncatedFrame);
                }
                if rest.len() > 4 {
                    return Err(WireError::TrailingBytes);
                }
                let id = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                self.get_by_id(kind, id)
            }
            PK_TAG_INLINE => {
                let expected = kind.pk_len();
                if rest.len() < expected {
                    return Err(WireError::TruncatedFrame);
                }
                if rest.len() > expected {
                    return Err(WireError::TrailingBytes);
                }
                Ok(rest)
            }
            other => Err(WireError::InvalidHeader(other)),
        }
    }
}
