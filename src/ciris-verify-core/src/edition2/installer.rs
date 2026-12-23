//! A pipeline's installer row, `agent_files:installer:{platform}`, and the bytes
//! it names (CC 3.1.2.1, "An installer"; CIRISConstitution rc24).
//!
//! The row says that one file installs the builds it names. Its payload is a
//! build approval's: it carries no descriptor, and its project and version are
//! read from the `ciris-file-manifest/1` blob it cites. It differs from an
//! approval in four ways:
//!
//! - its scope token is [`SCOPE_ATTEST_INSTALLER`];
//! - its blob lists exactly one file, the installer, and the blob's `target` is
//!   the row's platform;
//! - `evidence_refs` holds two digests in this order, the blob's and the
//!   installer's own: the SHA-256 the blob lists or, where the installer is
//!   chunked, its chunk manifest's ([`super::chunk_manifest`]);
//! - `refs.also.cites` names the manifest row of each build inside.
//!
//! A later installer of the same project and platform is a `supersedes`, and
//! its signer MUST name the earlier row. The size the blob's one entry states is
//! the declared size of the installer's bytes (CC 5.3.2.11).
//!
//! # What is decided here and what is not
//!
//! [`read_installer_row`] reads one signed row. [`check_installer_blob`] holds
//! the blob against it and says which file it is. [`check_chunk_manifest`] holds
//! a chunk manifest against both, and [`FileCheck`] the joined bytes. **Whether
//! the row stands is not answered here:** that is a function of the grants,
//! answers and ends a store holds, and the Kernel's to give. Bytes that are not
//! the file change nothing in that answer: the row still stands, and the bytes
//! are no installer.
//!
//! Pure: no clock, no randomness, no I/O.

#[allow(unused_imports)]
use crate::prelude::*;

use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;

use super::build_standing::{
    agent_files_claim, from_family, payload_invalid, pipeline_row, Part, Reading, StandingRefusal,
    AGENT_FILES_FAMILY,
};
use super::chunk_manifest::{self, ChunkManifest, ChunkManifestError};
use super::family::{verify_row_in_family, VendoredFamilyModel};
use super::file_manifest;
use super::{Digest32, KeyDirectory, VerifiedRow};

/// The family an installer row attests, as CC 4.5.5's scope check names it: the
/// stem and its kind.
pub const INSTALLER_ATTEST_FAMILY: &str = "agent_files:installer";

/// The installer row's scope token.
pub const SCOPE_ATTEST_INSTALLER: &str = "infra:attest:agent_files:installer";

/// An installer row that reads Valid under its family and its own shape.
///
/// Read alone it names its blob only by digest. The project, the version and
/// the file are [`check_installer_blob`]'s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerRow {
    /// The verified statement.
    pub row: VerifiedRow,
    /// The earlier installer row this one supersedes (`refs.target` of a
    /// `supersedes`).
    pub superseding: Option<Digest32>,
    /// The dimension's `{platform}`.
    pub platform: String,
    /// The tree blob's digest, the first of `evidence_refs`.
    pub manifest_hash: Digest32,
    /// The installer's own digest, the second: the file's SHA-256 or its chunk
    /// manifest's. Never equal to the first.
    pub installer_digest: Digest32,
    /// `refs.head`.
    pub head: Digest32,
    /// `refs.also.stands_on`: the owner's acceptance of the grant. `None`: the
    /// row stands on none.
    pub stands_on: Option<Digest32>,
    /// `refs.also.cites`: the manifest row of each build inside, at least one.
    pub cites: Vec<Digest32>,
}

impl InstallerRow {
    /// The row id.
    #[must_use]
    pub fn row_id(&self) -> &Digest32 {
        &self.row.row_id
    }

    /// The signer's identity reference (`author` = `iss` = `sub`).
    #[must_use]
    pub fn pipeline(&self) -> &str {
        &self.row.iss
    }
}

/// How the row names the installer's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallerBytes {
    /// By the file's own SHA-256: the installer is one blob.
    Whole,
    /// By this digest, which is not the file's: a chunk manifest's. The row
    /// alone cannot show that it is one; [`check_chunk_manifest`] does, with the
    /// manifest's bytes.
    Chunked(Digest32),
}

/// The one file an installer row is about, read from the blob it cites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallerFile {
    /// The blob's project.
    pub project: String,
    /// The blob's version.
    pub version: String,
    /// The blob's target, equal to the row's platform.
    pub platform: String,
    /// The blob's digest.
    pub manifest_hash: Digest32,
    /// The file's name, as the blob lists it.
    pub path: String,
    /// The file's length in bytes.
    pub size: u64,
    /// The file's SHA-256.
    pub sha256: Digest32,
    /// How the row names the file's bytes.
    pub bytes: InstallerBytes,
}

/// Read one installer row statement (module docs) under `keys`, which holds the
/// pipeline's key record: a `scores` row, or the `supersedes` of a later
/// installer, of family `agent_files:{kind}:{platform_or_target}`, authored by
/// the pipeline (`author` = `iss` = CWT `sub`), dimension exactly
/// `agent_files:installer:{platform}:v1`, `cohort_scope` `federation`,
/// `evidence_refs` of exactly two different digests, `refs.head`, and
/// `refs.also.cites` naming at least one row (either of these two missing its
/// shape is `edition2_payload_invalid`). No descriptor, no `score`, no
/// `subject_key_ids`.
pub fn read_installer_row(statement: &[u8], keys: &dyn KeyDirectory) -> Reading<InstallerRow> {
    match from_family(
        Part::BuildRow,
        verify_row_in_family(statement, keys, &VendoredFamilyModel),
    ) {
        Reading::Valid(row) => installer_shape(row).into(),
        Reading::Waiting(w) => Reading::Waiting(w),
        Reading::Refused(r) => Reading::Refused(r),
    }
}

fn installer_shape(row: VerifiedRow) -> Result<InstallerRow, StandingRefusal> {
    pipeline_row(&row, AGENT_FILES_FAMILY)?;
    let c = agent_files_claim(&row, INSTALLER_ATTEST_FAMILY)?;
    let (manifest_hash, installer_digest) = match c.evidence_refs[..] {
        [blob, own] if blob != own => (blob, own),
        _ => return Err(payload_invalid("evidence_refs")),
    };
    Ok(InstallerRow {
        row,
        superseding: c.superseding,
        platform: c.target,
        manifest_hash,
        installer_digest,
        head: c.head,
        stands_on: c.stands_on,
        cites: c.cites,
    })
}

/// Hold the tree blob against the installer row that cites it.
///
/// # Errors
/// - [`StandingRefusal::DescriptorMismatch`]
///   (`build_manifest_descriptor_mismatch`), naming what differs: the blob's
///   digest is not the first of `evidence_refs`, it lists several files
///   (`files`), or its target is not the row's platform (`target`).
/// - [`StandingRefusal::FileBlob`]: the blob fails its own format, the codec's
///   token; a blob that lists no file is `file_manifest_empty_files`.
pub fn check_installer_blob(
    row: &InstallerRow,
    blob: &[u8],
) -> Result<InstallerFile, StandingRefusal> {
    let mismatch = |member| StandingRefusal::DescriptorMismatch { member };
    let digest: Digest32 = Sha256::digest(blob).into();
    if !same(&row.manifest_hash, &digest) {
        return Err(mismatch("evidence_refs"));
    }
    let tree = file_manifest::decode(blob).map_err(StandingRefusal::FileBlob)?;
    let [file] = &tree.files[..] else {
        return Err(mismatch("files"));
    };
    if tree.target != row.platform {
        return Err(mismatch("target"));
    }
    Ok(InstallerFile {
        path: file.path.clone(),
        size: file.size,
        sha256: file.sha256,
        bytes: if same(&row.installer_digest, &file.sha256) {
            InstallerBytes::Whole
        } else {
            InstallerBytes::Chunked(row.installer_digest)
        },
        project: tree.project,
        version: tree.version,
        platform: tree.target,
        manifest_hash: digest,
    })
}

/// Why a chunk manifest is not this installer's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChunksRefusal {
    /// The row names the file by its own SHA-256 and no chunk manifest.
    NotChunked,
    /// The manifest's digest is not the one the row cites.
    Digest,
    /// The bytes are no chunk manifest.
    Manifest(ChunkManifestError),
    /// The chunks do not add up to the size the tree blob lists.
    Size,
}

impl ChunksRefusal {
    /// The refusal of the bytes, as CC 3.1.2.1 names it. The row still stands.
    #[must_use]
    pub fn token(self) -> &'static str {
        "build_manifest_descriptor_mismatch"
    }
}

impl core::fmt::Display for ChunksRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotChunked => f.write_str("the row names no chunk manifest"),
            Self::Digest => f.write_str("the row does not cite this chunk manifest"),
            Self::Manifest(e) => write!(f, "{e}"),
            Self::Size => f.write_str("the chunks do not add up to the size the file list states"),
        }
    }
}

impl core::error::Error for ChunksRefusal {}

/// Hold a chunk manifest's bytes against the installer that names it.
///
/// It says that these are the chunks the row names and that their lengths add
/// up. That the joined chunks are the file is [`FileCheck`]'s, over the bytes.
///
/// # Errors
/// [`ChunksRefusal`].
pub fn check_chunk_manifest(
    file: &InstallerFile,
    manifest: &[u8],
) -> Result<ChunkManifest, ChunksRefusal> {
    let InstallerBytes::Chunked(cited) = file.bytes else {
        return Err(ChunksRefusal::NotChunked);
    };
    let digest: Digest32 = Sha256::digest(manifest).into();
    if !same(&digest, &cited) {
        return Err(ChunksRefusal::Digest);
    }
    let manifest = chunk_manifest::decode(manifest).map_err(ChunksRefusal::Manifest)?;
    if manifest.total_size() != file.size {
        return Err(ChunksRefusal::Size);
    }
    Ok(manifest)
}

/// Whether bytes, given piece by piece in the file's order, are the installer
/// the tree blob lists. A node that joins the chunks MUST ask this before it
/// serves the file or runs it (CC 3.1.2.1).
#[derive(Clone)]
pub struct FileCheck {
    size: u64,
    sha256: Digest32,
    read: u64,
    hash: Sha256,
}

impl FileCheck {
    /// A check for `file`, with nothing read.
    #[must_use]
    pub fn new(file: &InstallerFile) -> Self {
        Self {
            size: file.size,
            sha256: file.sha256,
            read: 0,
            hash: Sha256::new(),
        }
    }

    /// Read the next piece. `false` once more bytes were given than the file
    /// has: nothing after that makes it the file.
    pub fn update(&mut self, piece: &[u8]) -> bool {
        self.read = self
            .read
            .saturating_add(u64::try_from(piece.len()).unwrap_or(u64::MAX));
        if self.read > self.size {
            return false;
        }
        self.hash.update(piece);
        true
    }

    /// Whether the bytes read are the file: its length and its SHA-256.
    #[must_use]
    pub fn finish(self) -> bool {
        self.read == self.size && same(&self.hash.finalize().into(), &self.sha256)
    }
}

fn same(a: &Digest32, b: &Digest32) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edition2::chunk_manifest::Chunk;

    fn file(bytes: InstallerBytes, content: &[u8]) -> InstallerFile {
        InstallerFile {
            project: "ciris-agent".into(),
            version: "3.1.1".into(),
            platform: "linux-x86_64".into(),
            manifest_hash: [1; 32],
            path: "installer.bin".into(),
            size: content.len() as u64,
            sha256: Sha256::digest(content).into(),
            bytes,
        }
    }

    #[test]
    fn chunks_are_held_against_the_row_and_the_size() {
        let content = b"0123456789";
        let cut = |n: usize| {
            ChunkManifest::new(
                content
                    .chunks(n)
                    .map(|c| Chunk {
                        sha256: Sha256::digest(c).into(),
                        size: u32::try_from(c.len()).unwrap(),
                    })
                    .collect(),
            )
            .unwrap()
        };
        let m = cut(4);
        let chunked = file(InstallerBytes::Chunked(m.digest()), content);
        assert_eq!(check_chunk_manifest(&chunked, &m.encode()), Ok(m.clone()));
        // The same file cut otherwise is another manifest.
        assert_eq!(
            check_chunk_manifest(&chunked, &cut(5).encode()),
            Err(ChunksRefusal::Digest)
        );
        assert_eq!(
            check_chunk_manifest(&file(InstallerBytes::Whole, content), &m.encode()),
            Err(ChunksRefusal::NotChunked)
        );
        let longer = file(InstallerBytes::Chunked(m.digest()), b"0123456789a");
        assert_eq!(
            check_chunk_manifest(&longer, &m.encode()),
            Err(ChunksRefusal::Size)
        );
        // A digest that is no chunk manifest's shows once the bytes are there.
        let other = file(
            InstallerBytes::Chunked(Sha256::digest(b"another file").into()),
            content,
        );
        assert_eq!(
            check_chunk_manifest(&other, b"another file"),
            Err(ChunksRefusal::Manifest(ChunkManifestError::Malformed))
        );
    }

    #[test]
    fn joined_bytes_are_the_file_or_not() {
        let f = file(InstallerBytes::Whole, b"0123456789");
        let read = |pieces: &[&[u8]]| {
            let mut check = FileCheck::new(&f);
            pieces.iter().all(|p| check.update(p)) && check.finish()
        };
        assert!(read(&[b"0123", b"4567", b"89"]));
        assert!(read(&[b"", b"0123456789", b""]));
        assert!(!read(&[b"0123", b"89", b"4567"]), "another order");
        assert!(!read(&[b"0123", b"4567"]), "too short");
        assert!(!read(&[b"0123456789", b"0"]), "too long");
        assert!(!read(&[b"0123456788"]), "one byte differs");
    }
}
