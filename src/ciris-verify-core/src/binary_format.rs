//! Binary-format-aware hashing primitives (CIRISVerify#19).
//!
//! The CIRIS federation produces and verifies binaries across multiple
//! platforms (Linux ELF, Windows PE, iOS/macOS Mach-O). For
//! code-signing-stable hashes on Mach-O, we hash the `__TEXT` segment
//! from the page-aligned post-load-commands boundary to end-of-segment,
//! NOT the whole file — the code-signing step modifies load commands
//! (adds `LC_CODE_SIGNATURE`, shifts offsets) but never touches the
//! actual code sections inside `__TEXT`.
//!
//! Three sites consume this algorithm, all through this module:
//!
//! - `ciris-verify-core::registry::compute_self_hash` — runtime L2 self-verify
//! - `release.yml::macho_text_hash` — CI release-time Python algorithm
//! - `ciris-manifest-tool::manifest::compute_file_hash` — sign-time
//!   manifest generator
//!
//! so sign-time and runtime compute byte-equal hashes on the same Mach-O
//! binary.

use goblin::mach::Mach;

/// Extract the hashable code region from a Mach-O `__TEXT` segment.
///
/// Returns `Some((file_offset, size))` of the code-only portion of
/// `__TEXT`, skipping the Mach-O header and load commands. Code signing
/// modifies fields in the load commands (e.g. `LC_CODE_SIGNATURE`) but
/// never touches the actual code sections (`__text`, `__stubs`,
/// `__stub_helper`). By starting after `header + sizeofcmds`, page-
/// aligned to 4096 bytes (which is always zero-padded for signing
/// stability), we get a hash that's identical before and after `codesign`.
///
/// Returns `None` if:
/// - The bytes don't parse as Mach-O (caller should fall back to
///   whole-file hash for ELF / PE / other formats).
/// - The Mach-O doesn't contain a `__TEXT` segment, or that segment ends
///   outside the file (malformed binary).
/// - The file holds several architectures (a universal binary). No CIRIS
///   release ships one: the region of one architecture would say nothing of
///   the one that runs.
///
/// # Page-alignment rationale
///
/// `codesign` appends an `LC_CODE_SIGNATURE` load command (16 bytes)
/// AFTER initial codesign, changing `sizeofcmds`. The bytes between
/// `cmds_end` and `page_aligned` are zero-padded in both signed and
/// unsigned binaries, so starting the hash at `max(page_aligned,
/// seg_start)` produces an identical leading-byte set regardless of
/// signing state. The `__TEXT` segment itself is page-aligned in any
/// linker-produced Mach-O, so `page_aligned` is typically equal to or
/// less than `seg_start`.
#[must_use]
pub fn macho_text_code_region(data: &[u8]) -> Option<(usize, usize)> {
    match Mach::parse(data) {
        // `canonical_binary_hash` slices with this: it lies in the file.
        Ok(Mach::Binary(macho)) => macho_text_code_from_parsed(&macho).filter(|&(offset, size)| {
            offset
                .checked_add(size)
                .is_some_and(|end| end <= data.len())
        }),
        Ok(Mach::Fat(fat)) => {
            tracing::info!(
                "macho_text_code_region: universal binary with {} architectures; the whole file is hashed",
                fat.narches
            );
            None
        },
        Err(e) => {
            // Not a Mach-O. Caller falls back to whole-file hash.
            tracing::debug!("macho_text_code_region: not a Mach-O ({})", e);
            None
        },
    }
}

fn macho_text_code_from_parsed(macho: &goblin::mach::MachO) -> Option<(usize, usize)> {
    let header_size: usize = if macho.is_64 { 32 } else { 28 };
    let cmds_end = header_size.checked_add(macho.header.sizeofcmds as usize)?;
    let page_aligned = cmds_end.checked_add(0xFFF)? & !0xFFF;

    for seg in &macho.segments {
        let name = seg.name().unwrap_or("");
        if name == "__TEXT" {
            let seg_start = usize::try_from(seg.fileoff).ok()?;
            let seg_end = seg_start.checked_add(usize::try_from(seg.filesize).ok()?)?;
            let hash_start = page_aligned.max(seg_start);
            let hash_size = seg_end.saturating_sub(hash_start);
            tracing::info!(
                "macho_text_code_region: __TEXT=0x{:x}..0x{:x}, cmds_end=0x{:x}, page_aligned=0x{:x}, hashing 0x{:x}..0x{:x} ({} bytes)",
                seg_start, seg_end, cmds_end, page_aligned, hash_start, seg_end, hash_size
            );
            return Some((hash_start, hash_size));
        }
    }
    tracing::warn!("macho_text_code_region: no __TEXT segment found");
    None
}

/// Compute the canonical `binary_hash` for a binary's bytes.
///
/// Federation-wide single source of truth: sign-time (manifest tool)
/// and runtime (`compute_self_hash`) call this function with the same
/// bytes and get identical output.
///
/// Algorithm:
/// - **Mach-O** of one architecture (iOS / macOS `.dylib`):
///   `sha256(__TEXT page-aligned code region)`. Stable across `codesign`.
/// - **Everything else** (ELF, PE, a universal Mach-O, a malformed one):
///   `sha256(whole file)`.
///
/// Returns the raw 32-byte SHA-256 digest (caller adds the `"sha256:"`
/// prefix if desired). Lossless: any binary can be hashed.
#[must_use]
pub fn canonical_binary_hash(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    if let Some((offset, size)) = macho_text_code_region(data) {
        hasher.update(&data[offset..offset + size]);
    } else {
        hasher.update(data);
    }
    let hash = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Non-Mach-O data → falls through to None.
    #[test]
    fn elf_bytes_return_none() {
        // ELF magic: 0x7F 'E' 'L' 'F'
        let mut elf = vec![0x7F, 0x45, 0x4C, 0x46];
        elf.extend_from_slice(&[0u8; 60]); // pad to a non-trivial buffer
        assert!(macho_text_code_region(&elf).is_none());
    }

    #[test]
    fn pe_bytes_return_none() {
        // PE magic: "MZ" at offset 0
        let mut pe = vec![0x4D, 0x5A];
        pe.extend_from_slice(&[0u8; 62]);
        assert!(macho_text_code_region(&pe).is_none());
    }

    #[test]
    fn random_bytes_return_none() {
        let junk = vec![0xAB; 1024];
        assert!(macho_text_code_region(&junk).is_none());
    }

    #[test]
    fn empty_bytes_return_none() {
        assert!(macho_text_code_region(&[]).is_none());
    }

    /// A 64-bit Mach-O with one `__TEXT` segment that says it is `said` bytes
    /// long, in a file of `len` bytes.
    fn macho(said: u64, len: usize) -> Vec<u8> {
        let mut m = Vec::new();
        // magic, arm64, subtype, MH_DYLIB, one command of 72 bytes, flags, reserved
        for word in [0xfeed_facf_u32, 0x0100_000c, 0, 6, 1, 72, 0, 0] {
            m.extend(word.to_le_bytes());
        }
        // LC_SEGMENT_64
        m.extend([0x19_u32, 72].iter().flat_map(|w| w.to_le_bytes()));
        m.extend(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
        // vmaddr, vmsize, fileoff, filesize
        m.extend([0, said, 0, said].iter().flat_map(|w| w.to_le_bytes()));
        // maxprot, initprot, no sections, flags
        m.extend([5_u32, 5, 0, 0].iter().flat_map(|w| w.to_le_bytes()));
        m.resize(len, 0xC3);
        m
    }

    /// The code region alone is hashed, so what `codesign` rewrites in the
    /// load commands does not count.
    #[test]
    fn a_mach_o_is_hashed_by_its_code() {
        use sha2::{Digest, Sha256};
        let file = macho(0x2000, 0x2800);
        assert_eq!(macho_text_code_region(&file), Some((0x1000, 0x1000)));
        let code: [u8; 32] = Sha256::digest([0xC3; 0x1000]).into();
        assert_eq!(canonical_binary_hash(&file), code);
    }

    /// A segment that leaves the file, and a file of several architectures,
    /// have no code region: the whole file is hashed.
    #[test]
    fn a_mach_o_without_one_code_region_is_hashed_whole() {
        use sha2::{Digest, Sha256};
        let mut universal = Vec::new();
        // one slice at 0x1000, of arm64
        for word in [0xcafe_babe_u32, 1, 0x0100_000c, 0, 0x1000, 0x2800, 12] {
            universal.extend(word.to_be_bytes());
        }
        universal.resize(0x1000, 0);
        universal.extend(macho(0x2000, 0x2800));
        for file in [macho(0x2801, 0x2800), macho(u64::MAX, 0x2800), universal] {
            assert_eq!(macho_text_code_region(&file), None);
            let whole: [u8; 32] = Sha256::digest(&file).into();
            assert_eq!(canonical_binary_hash(&file), whole);
        }
    }

    /// `canonical_binary_hash` on ELF/PE/random bytes equals
    /// `sha256(whole bytes)` — proves ELF/PE regression-free.
    #[test]
    fn canonical_binary_hash_equals_whole_file_for_non_macho() {
        use sha2::{Digest, Sha256};
        let elf_bytes = {
            let mut v = vec![0x7F, 0x45, 0x4C, 0x46];
            v.extend_from_slice(&[0xAA; 100]);
            v
        };
        let mut expected = Sha256::new();
        expected.update(&elf_bytes);
        let expected_bytes: [u8; 32] = expected.finalize().into();
        assert_eq!(canonical_binary_hash(&elf_bytes), expected_bytes);
    }
}
