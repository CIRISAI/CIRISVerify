//! The chunk manifest of a public file, version 1 (CC 2.6.1.4 "The manifest of
//! a chunked file"; CC 3.1.3.4): the chunks of a file in order, each by its
//! SHA-256 and its length, and the sum of the lengths.
//!
//! ```text
//! {"chunks":[{"sha":"<64 lowercase hex>","size":<uint>},…],"total_size":<uint>,"v":1}
//! ```
//!
//! It is JSON in the canonical form of RFC 8785, and the SHA-256 of those bytes
//! is its address. One file cut the same way has one manifest, so [`decode`]
//! reads the canonical bytes alone: another order, a space or a second spelling
//! would be a second address for the same chunks.
//!
//! Version 4, for a file whose chunks are sealed under a stream's keys, is the
//! store's and is not read here.
//!
//! Pure: no clock, no randomness, no I/O.

use core::fmt::Write as _;

#[allow(unused_imports)]
use crate::prelude::*;

use sha2::{Digest as _, Sha256};

/// The version this module reads and writes.
pub const VERSION: u64 = 1;

/// The chunk length a public file is cut at: 512 KiB. The last chunk is what is
/// left. It is the cut of a signer; [`decode`] does not ask for it.
pub const CHUNK_LEN: usize = 512 * 1024;

/// The longest manifest [`decode`] reads, checked before parsing: 8 MiB, as
/// the tree blob's.
pub const MAX_LEN: usize = 8 << 20;

/// One chunk, by its address and its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    /// SHA-256 of the chunk's bytes.
    pub sha256: [u8; 32],
    /// The chunk's length in bytes, never 0.
    pub size: u32,
}

/// A chunk manifest, version 1: at least one chunk, none empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkManifest {
    chunks: Vec<Chunk>,
    total_size: u64,
}

/// Why bytes are no version 1 chunk manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChunkManifestError {
    /// Longer than [`MAX_LEN`].
    Oversize,
    /// Not JSON of the members above, or not their types.
    Malformed,
    /// `v` is another version.
    Version(u64),
    /// No chunk is listed.
    NoChunks,
    /// A chunk of length 0.
    EmptyChunk,
    /// `total_size` is not the sum of the chunks' sizes.
    TotalSize,
    /// The same content in another spelling than RFC 8785's.
    NotCanonical,
}

impl core::fmt::Display for ChunkManifestError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Oversize => f.write_str("the chunk manifest is over its bound"),
            Self::Malformed => f.write_str("not a chunk manifest"),
            Self::Version(v) => write!(f, "chunk manifest version {v}, not 1"),
            Self::NoChunks => f.write_str("the chunk manifest lists no chunk"),
            Self::EmptyChunk => f.write_str("the chunk manifest lists an empty chunk"),
            Self::TotalSize => {
                f.write_str("the chunk manifest's total_size is not the sum of its chunks")
            },
            Self::NotCanonical => f.write_str("the chunk manifest is not in its canonical form"),
        }
    }
}

impl core::error::Error for ChunkManifestError {}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    chunks: Vec<WireChunk>,
    total_size: u64,
    v: u64,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WireChunk {
    sha: String,
    size: u32,
}

/// Only the version, so that another one is named as such and not as malformed.
#[derive(serde::Deserialize)]
struct WireVersion {
    v: u64,
}

impl ChunkManifest {
    /// The manifest of `chunks`, in the file's order.
    ///
    /// # Errors
    /// No chunk, or an empty one.
    pub fn new(chunks: Vec<Chunk>) -> Result<Self, ChunkManifestError> {
        if chunks.is_empty() {
            return Err(ChunkManifestError::NoChunks);
        }
        if chunks.iter().any(|c| c.size == 0) {
            return Err(ChunkManifestError::EmptyChunk);
        }
        // At most 2^32 bytes each, and fewer than 2^32 chunks fit in memory.
        let total_size = chunks.iter().map(|c| u64::from(c.size)).sum();
        Ok(Self { chunks, total_size })
    }

    /// The chunks in the file's order.
    #[must_use]
    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    /// The file's length: the sum of the chunks' sizes.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    /// The canonical bytes. The members are ASCII and the numbers integers, so
    /// RFC 8785 asks for ascending names and no space.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::with_capacity(self.chunks.len() * 92 + 48);
        out.push_str("{\"chunks\":[");
        for (i, c) in self.chunks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            // Writing to a String does not fail.
            let _ = write!(
                out,
                "{{\"sha\":\"{}\",\"size\":{}}}",
                hex::encode(c.sha256),
                c.size
            );
        }
        let _ = write!(
            out,
            "],\"total_size\":{},\"v\":{VERSION}}}",
            self.total_size
        );
        out.into_bytes()
    }

    /// The manifest's address: SHA-256 of [`encode`](Self::encode).
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

/// Read a chunk manifest from its canonical bytes.
///
/// # Errors
/// [`ChunkManifestError`], the first that applies in the order it declares
/// them.
pub fn decode(bytes: &[u8]) -> Result<ChunkManifest, ChunkManifestError> {
    if bytes.len() > MAX_LEN {
        return Err(ChunkManifestError::Oversize);
    }
    let wire: Wire = serde_json::from_slice(bytes).map_err(|_| {
        match serde_json::from_slice::<WireVersion>(bytes) {
            Ok(WireVersion { v }) if v != VERSION => ChunkManifestError::Version(v),
            _ => ChunkManifestError::Malformed,
        }
    })?;
    if wire.v != VERSION {
        return Err(ChunkManifestError::Version(wire.v));
    }
    let chunks = wire
        .chunks
        .iter()
        .map(|c| {
            let mut sha256 = [0u8; 32];
            hex::decode_to_slice(&c.sha, &mut sha256).map_err(|_| ChunkManifestError::Malformed)?;
            Ok(Chunk {
                sha256,
                size: c.size,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let manifest = ChunkManifest::new(chunks)?;
    if manifest.total_size != wire.total_size {
        return Err(ChunkManifestError::TotalSize);
    }
    // One spelling, one address: upper-case hex, another order of members or a
    // repeated one ends here.
    if manifest.encode() != bytes {
        return Err(ChunkManifestError::NotCanonical);
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(n: u8, size: u32) -> Chunk {
        Chunk {
            sha256: [n; 32],
            size,
        }
    }

    #[test]
    fn the_bytes_are_the_stores() {
        let m = ChunkManifest::new(vec![chunk(0xab, 524_288), chunk(0x01, 7)]).unwrap();
        let expected = format!(
            "{{\"chunks\":[{{\"sha\":\"{}\",\"size\":524288}},{{\"sha\":\"{}\",\"size\":7}}],\
             \"total_size\":524295,\"v\":1}}",
            "ab".repeat(32),
            "01".repeat(32)
        );
        assert_eq!(m.encode(), expected.as_bytes());
        assert_eq!(m.digest(), <[u8; 32]>::from(Sha256::digest(&expected)));
        assert_eq!(decode(expected.as_bytes()).unwrap(), m);
        // And it is what this crate's RFC 8785 encoder writes.
        let value: serde_json::Value = serde_json::from_str(&expected).unwrap();
        assert_eq!(serde_json::to_vec(&value).unwrap(), expected.as_bytes());
    }

    #[test]
    fn each_refusal_by_name() {
        let sha = "ab".repeat(32);
        let one = |s: &str| {
            s.replace("SHA", &sha)
                .replace("UP", &sha.to_uppercase())
                .into_bytes()
        };
        let refused = |s: &str| decode(&one(s)).unwrap_err();
        use ChunkManifestError as E;
        assert_eq!(decode(&vec![b' '; MAX_LEN + 1]), Err(E::Oversize));
        assert_eq!(refused("[]"), E::Malformed);
        assert_eq!(
            refused(r#"{"chunks":[{"sha":"abcd","size":3}],"total_size":3,"v":1}"#),
            E::Malformed
        );
        assert_eq!(
            refused(r#"{"chunks":[{"sha":"SHA","size":-3}],"total_size":3,"v":1}"#),
            E::Malformed
        );
        // A member outside the list, at either level.
        assert_eq!(
            refused(r#"{"chunks":[{"seq":0,"sha":"SHA","size":3}],"total_size":3,"v":1}"#),
            E::Malformed
        );
        assert_eq!(
            refused(r#"{"chunks":[{"sha":"SHA","size":3}],"stream_id":"s","total_size":3,"v":1}"#),
            E::Malformed
        );
        // Version 4 is named as version 4, not as malformed.
        assert_eq!(
            refused(r#"{"chunk_keys":"stream_epoch","chunks":[],"total_size":0,"v":4}"#),
            E::Version(4)
        );
        assert_eq!(
            refused(r#"{"chunks":[],"total_size":0,"v":1}"#),
            E::NoChunks
        );
        assert_eq!(
            refused(r#"{"chunks":[{"sha":"SHA","size":0}],"total_size":0,"v":1}"#),
            E::EmptyChunk
        );
        assert_eq!(
            refused(r#"{"chunks":[{"sha":"SHA","size":3}],"total_size":4,"v":1}"#),
            E::TotalSize
        );
        for spelling in [
            r#"{"v":1,"chunks":[{"sha":"SHA","size":3}],"total_size":3}"#,
            r#"{"chunks":[{"size":3,"sha":"SHA"}],"total_size":3,"v":1}"#,
            r#"{"chunks":[{"sha":"UP","size":3}],"total_size":3,"v":1}"#,
            r#"{"chunks": [{"sha":"SHA","size":3}],"total_size":3,"v":1}"#,
        ] {
            assert_eq!(refused(spelling), E::NotCanonical, "{spelling}");
        }
    }
}
