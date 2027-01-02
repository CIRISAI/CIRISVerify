//! Whether the files under a directory are the files a
//! `ciris-file-manifest/1` blob lists ([`super::file_manifest`]): the tree's
//! part of CC 3.1.2.1, "What a node's claim over a tree covers"
//! (CIRISConstitution rc24, 7eb55b21):
//!
//! > A node's `attestation:agent_integrity` holds only where every listed
//! > file is present with the listed size and digest, and no unlisted file
//! > stands under a directory the list occupies. A file the runtime would
//! > load in place of a listed file counts as unlisted, wherever it stands.
//! > A node that has not checked for such files MUST NOT make the claim, and
//! > it MAY report what it measured.
//!
//! [`check_file_tree`] compares and reports; it decides nothing else. It does
//! not say the manifest's row stands (that verdict is read elsewhere and
//! handed to the caller with the decoded blob). It reads no network, no
//! clock and no registry. It takes no rule from its caller beyond where the
//! tree is and whether that directory is the tree's alone ([`TreeWalk`]).
//!
//! # What is compared
//!
//! **Listed files.** Each entry of `files` names a path under the root. What
//! stands there is, in this order:
//!
//! - *missing*: nothing stands at the path, or a directory on the way to it
//!   is absent;
//! - *not a file*: the path, or a directory on the way to it, is a symbolic
//!   link or another kind of entry. The pipeline's walk refuses a link ("a
//!   link is not a file with bytes of its own"), so a link on disk is not the
//!   file the build installed, whatever it points at;
//! - *mismatched*: a regular file of another length (decided before any byte
//!   is read) or of other bytes (SHA-256, compared in constant time);
//! - *unreadable*: the entry could not be read;
//! - *matched*.
//!
//! **Unlisted entries.** The walk reports every file, link or other entry
//! that the blob does not list, of any type: an import system loads
//! extension libraries, compiled files and new sub-packages as readily as
//! source files. Directories themselves are not entries; an empty directory
//! carries no bytes. There are no exemptions by name or by extension, and
//! the blob carries none.
//!
//! **Cache files.** One kind of unlisted file is counted apart
//! ([`FileTreeReading::unlisted_cache_files`]): a regular file whose name
//! ends in `.pyc` and whose directory is named `__pycache__`. An interpreter
//! writes these on the device after install, and loads one in place of its
//! source when the file's header matches the source's time and size, without
//! comparing content. Such a file is unlisted as any other is, and the tree
//! is not equal while one stands (CC 3.1.2.1, above). It is counted apart
//! only so that a reading tells what an interpreter leaves on every install
//! from anything else. The class is by name alone: a cache the interpreter
//! wrote and one planted to be loaded in place of a source look the same
//! here, and neither is read. A cache file the blob lists is a listed file.
//!
//! # The verdict
//!
//! - [`TreeVerdict::NotEqual`]: at least one listed file is missing, not a
//!   file or mismatched, or at least one unlisted entry was found, a cache
//!   file included. A refutation stands whatever else could not be read.
//! - [`TreeVerdict::NotChecked`]: nothing refutes, and the comparison is not
//!   complete; [`FileTreeReading::not_checked`] names why. Never a pass.
//! - [`TreeVerdict::Equal`]: every listed file matched, and every directory
//!   the list occupies was walked and holds no unlisted entry.
//!
//! **What `Equal` does not say.** This reads under the root only. A file
//! elsewhere that the runtime would load in place of a listed file (a cache
//! directory the runtime was pointed at, an earlier entry of its search
//! path) is not read here, and a cache written after the call is not seen.
//! CC's claim needs both: a node makes it only where this reading is `Equal`
//! and the node has itself checked that its runtime loads no such file.
//!
//! The reading is of the moment of the call: a file changed afterwards is not
//! seen. What was looked at is what was read: on Unix the entry is opened
//! without following a link and without waiting for a writer, its kind and
//! length are the opened file's, and no more than one byte past the listed
//! length is read. So an entry swapped for a link, a pipe or a growing file
//! while the tree is read is none of them read as the listed file, and none
//! holds the call up. A directory on the way swapped in that moment is not
//! seen: whoever can write the tree can also change it once it was read.
//!
//! # Names
//!
//! A listed path is compared with the names a directory holds byte for byte.
//! On a file system that folds case or normalises names, a file stored under
//! another spelling of a listed name is opened by the listed spelling and
//! also met by the walk under its stored one, where it is unlisted. A name
//! that is not UTF-8 cannot be a listed path; it is reported with the
//! replacement character.
//!
//! `std` tier: reads the file system.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::file_manifest::{path_is_relative, FileEntry, FileManifest};

/// The most paths one class of a reading carries
/// ([`Found::paths`]); its count is always exact.
pub const MAX_REPORTED_PATHS: usize = 256;

/// The name of an interpreter's cache directory.
const CACHE_DIR: &str = "__pycache__";
/// The suffix of a cached file in it.
const CACHE_SUFFIX: &str = ".pyc";

/// Which entries the walk for unlisted entries covers: a fact about where the
/// tree is installed, echoed in the reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TreeWalk {
    /// The root holds this tree and nothing else: every entry under it is
    /// walked.
    WholeRoot,
    /// The root is shared with other trees (a `site-packages` directory):
    /// only the top-level directories the list names are walked, each whole
    /// and each taken to hold this tree alone. The root's own entries beyond
    /// the list are not looked at
    /// ([`FileTreeReading::root_entries_not_walked`]). Where the list names a
    /// file at the root's own level, the root is itself a directory the list
    /// occupies and was not walked: the reading is then
    /// [`NotCheckedReason::OccupiedRootNotWalked`] at best.
    ListedDirectories,
}

impl TreeWalk {
    /// `whole_root` or `listed_directories`.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::WholeRoot => "whole_root",
            Self::ListedDirectories => "listed_directories",
        }
    }
}

/// The comparison's answer (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TreeVerdict {
    /// Every listed file matched, and every directory the list occupies was
    /// walked and holds no unlisted entry.
    Equal,
    /// A listed file is missing, not a file or mismatched, or an unlisted
    /// entry was found, a cache file included.
    NotEqual,
    /// Nothing refutes and the comparison is not complete. Never a pass.
    NotChecked,
}

impl TreeVerdict {
    /// `equal`, `not_equal` or `not_checked`.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Equal => "equal",
            Self::NotEqual => "not_equal",
            Self::NotChecked => "not_checked",
        }
    }
}

/// Why a comparison is [`TreeVerdict::NotChecked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NotCheckedReason {
    /// The root is not a directory, or cannot be read as one.
    RootNotADirectory,
    /// The manifest is not one [`super::file_manifest::decode`] returns: no
    /// entry, a path that is not relative, or a path twice. Nothing on disk
    /// is read.
    ManifestMalformed,
    /// A listed file or a directory of the walk could not be read
    /// ([`FileTreeReading::unreadable`]).
    Unreadable,
    /// The list names a file at the root's own level and the walk was
    /// [`TreeWalk::ListedDirectories`]: the root is a directory the list
    /// occupies, and its other entries were not looked at.
    OccupiedRootNotWalked,
}

impl NotCheckedReason {
    /// `root_not_a_directory`, `manifest_malformed`, `unreadable` or
    /// `occupied_root_not_walked`.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::RootNotADirectory => "root_not_a_directory",
            Self::ManifestMalformed => "manifest_malformed",
            Self::Unreadable => "unreadable",
            Self::OccupiedRootNotWalked => "occupied_root_not_walked",
        }
    }
}

/// One class of a reading: how many, and which.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    /// How many entries are in the class. Exact.
    pub count: u64,
    /// Their paths under the root, `/` separated, in ascending byte order:
    /// all of them up to [`MAX_REPORTED_PATHS`], else the first that many.
    pub paths: Vec<String>,
}

/// What [`check_file_tree`] measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileTreeReading {
    /// The answer (module docs).
    pub verdict: TreeVerdict,
    /// Why, when the verdict is [`TreeVerdict::NotChecked`].
    pub not_checked: Option<NotCheckedReason>,
    /// The blob's `project`.
    pub project: String,
    /// The blob's `version`.
    pub version: String,
    /// The blob's `target`. Not compared with the running platform: the
    /// caller chose the blob.
    pub target: String,
    /// The walk asked for.
    pub walk: TreeWalk,
    /// The root's own entries beyond the list were not looked at
    /// ([`TreeWalk::ListedDirectories`]).
    pub root_entries_not_walked: bool,
    /// Entries of `files`.
    pub listed: u64,
    /// Listed files whose length and bytes are the blob's.
    pub matched: u64,
    /// Listed files of another length or other bytes.
    pub mismatched: Found,
    /// Listed files with nothing at their path.
    pub missing: Found,
    /// Listed paths that hold, or are reached through, a symbolic link or
    /// another kind of entry.
    pub not_files: Found,
    /// Files, links and other entries the blob does not list, cache files
    /// apart.
    pub unlisted: Found,
    /// Listed files and walked directories that could not be read.
    pub unreadable: Found,
    /// Unlisted `.pyc` files in `__pycache__` directories: unlisted as any
    /// other file is, counted apart and not read (module docs).
    pub unlisted_cache_files: u64,
}

impl FileTreeReading {
    /// `equal`, `not_equal` or `not_checked:{reason}`.
    #[must_use]
    pub fn token(&self) -> String {
        match (self.verdict, self.not_checked) {
            (TreeVerdict::NotChecked, Some(r)) => format!("not_checked:{}", r.token()),
            (v, _) => v.token().to_owned(),
        }
    }

    fn empty(m: &FileManifest, walk: TreeWalk) -> Self {
        Self {
            verdict: TreeVerdict::NotChecked,
            not_checked: None,
            project: m.project.clone(),
            version: m.version.clone(),
            target: m.target.clone(),
            walk,
            root_entries_not_walked: walk == TreeWalk::ListedDirectories,
            listed: m.files.len() as u64,
            matched: 0,
            mismatched: Found::default(),
            missing: Found::default(),
            not_files: Found::default(),
            unlisted: Found::default(),
            unreadable: Found::default(),
            unlisted_cache_files: 0,
        }
    }

    fn unchecked(mut self, why: NotCheckedReason) -> Self {
        self.verdict = TreeVerdict::NotChecked;
        self.not_checked = Some(why);
        self
    }
}

/// One line: the verdict, then each class that is not empty.
impl fmt::Display for FileTreeReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.verdict, self.not_checked) {
            (TreeVerdict::NotChecked, Some(NotCheckedReason::RootNotADirectory)) => {
                return f.write_str("not checked: the root is not a directory");
            },
            (TreeVerdict::NotChecked, Some(NotCheckedReason::ManifestMalformed)) => {
                return f.write_str("not checked: the manifest is malformed");
            },
            (TreeVerdict::Equal, _) => f.write_str("equal")?,
            (TreeVerdict::NotEqual, _) => f.write_str("not equal")?,
            (TreeVerdict::NotChecked, _) => f.write_str("not checked")?,
        }
        write!(
            f,
            ": {} of {} listed files match",
            self.matched, self.listed
        )?;
        for (n, what) in [
            (self.mismatched.count, "mismatched"),
            (self.missing.count, "missing"),
            (self.not_files.count, "not files"),
            (self.unlisted.count, "unlisted"),
            (self.unreadable.count, "unreadable"),
        ] {
            if n > 0 {
                write!(f, "; {n} {what}")?;
            }
        }
        if self.unlisted_cache_files > 0 {
            write!(f, "; unlisted cache files: {}", self.unlisted_cache_files)?;
        }
        if self.not_checked == Some(NotCheckedReason::OccupiedRootNotWalked) {
            f.write_str("; the list names a file beside directories that were not walked")?;
        }
        Ok(())
    }
}

/// A class being gathered: an exact count and the least
/// [`MAX_REPORTED_PATHS`] paths.
#[derive(Default)]
struct Gather {
    count: u64,
    paths: BTreeSet<String>,
}

impl Gather {
    fn add(&mut self, path: &str) {
        self.count += 1;
        self.paths.insert(path.to_owned());
        if self.paths.len() > MAX_REPORTED_PATHS {
            self.paths.pop_last();
        }
    }

    fn done(self) -> Found {
        Found {
            count: self.count,
            paths: self.paths.into_iter().collect(),
        }
    }
}

/// What stands at a listed path.
enum Listed {
    Matched,
    Mismatched,
    Missing,
    NotFile,
    Unreadable,
}

/// What stands at one step of a path, read without following a link.
enum Step {
    Dir,
    File(u64),
    Absent,
    Other,
    Unreadable,
}

fn step(path: &Path) -> Step {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            let t = m.file_type();
            if t.is_symlink() {
                Step::Other
            } else if t.is_dir() {
                Step::Dir
            } else if t.is_file() {
                Step::File(m.len())
            } else {
                Step::Other
            }
        },
        Err(e) => match e.kind() {
            // A name the platform cannot hold names no file.
            io::ErrorKind::NotFound | io::ErrorKind::InvalidInput => Step::Absent,
            // A step that is a file, not a directory, on the way to a path.
            io::ErrorKind::NotADirectory => Step::Other,
            _ => Step::Unreadable,
        },
    }
}

/// Whether `seg` names exactly one entry of a directory on this platform: a
/// drive prefix, a separator the platform adds, or a NUL inside it does not.
fn segment_is_one_name(seg: &str) -> bool {
    if seg.contains('\0') {
        return false;
    }
    let mut c = Path::new(seg).components();
    matches!(
        (c.next(), c.next()),
        (Some(Component::Normal(n)), None) if n == OsStr::new(seg)
    )
}

/// Open `path` to read it: on Unix without following a link at its end, and
/// without waiting where a pipe stands there.
fn open_entry(path: &Path) -> io::Result<fs::File> {
    let mut how = fs::OpenOptions::new();
    how.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        how.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    how.open(path)
}

/// The listed file at `path`, opened once: everything said of it is of the
/// file that was opened.
fn check_opened(path: &Path, entry: &FileEntry, buf: &mut [u8]) -> Listed {
    let read = open_entry(path).and_then(|f| {
        let m = f.metadata()?;
        if !m.is_file() {
            return Ok(Listed::NotFile);
        }
        if m.len() != entry.size {
            return Ok(Listed::Mismatched);
        }
        // One byte more than listed tells a file that grew from one that did
        // not, and bounds the read.
        let (digest, n) = hash(f.take(entry.size.saturating_add(1)), buf)?;
        Ok(
            if n == entry.size && bool::from(digest.ct_eq(&entry.sha256)) {
                Listed::Matched
            } else {
                Listed::Mismatched
            },
        )
    });
    read.unwrap_or_else(|e| match e.kind() {
        io::ErrorKind::NotFound => Listed::Missing,
        // A link put there since it was looked at (`O_NOFOLLOW`).
        _ if matches!(step(path), Step::Other | Step::Dir) => Listed::NotFile,
        _ => Listed::Unreadable,
    })
}

/// SHA-256 of what `f` gives and how many bytes were read.
fn hash(mut f: impl Read, buf: &mut [u8]) -> io::Result<([u8; 32], u64)> {
    let mut h = Sha256::new();
    let mut n: u64 = 0;
    loop {
        let got = match f.read(buf) {
            Ok(0) => break,
            Ok(g) => g,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..got]);
        n += got as u64;
    }
    Ok((h.finalize().into(), n))
}

fn check_listed(root: &Path, entry: &FileEntry, buf: &mut [u8]) -> Listed {
    let mut path = root.to_path_buf();
    let mut segs = entry.path.split('/').peekable();
    while let Some(seg) = segs.next() {
        if !segment_is_one_name(seg) {
            return Listed::Missing;
        }
        path.push(seg);
        let last = segs.peek().is_none();
        match (step(&path), last) {
            (Step::Dir, false) => {},
            // Another length refutes the entry whether or not it can be read.
            (Step::File(len), true) if len != entry.size => return Listed::Mismatched,
            (Step::File(_), true) => return check_opened(&path, entry, buf),
            (Step::Absent, _) => return Listed::Missing,
            (Step::Unreadable, _) => return Listed::Unreadable,
            // A directory where the file is listed, a file where a directory
            // is, a link, or another kind of entry.
            (Step::Dir, true) | (Step::File(_), false) | (Step::Other, _) => {
                return Listed::NotFile;
            },
        }
    }
    Listed::Missing
}

/// A directory still to walk: its path, its path under the root, and whether
/// that path is the stored one byte for byte (false below a name that is not
/// UTF-8, where nothing is a listed path).
struct Pending {
    dir: PathBuf,
    rel: String,
    exact: bool,
}

fn walk(
    starts: Vec<Pending>,
    listed: &BTreeSet<&str>,
    unlisted: &mut Gather,
    unreadable: &mut Gather,
    caches: &mut u64,
) {
    let mut stack = starts;
    while let Some(Pending { dir, rel, exact }) = stack.pop() {
        let shown = if rel.is_empty() { "." } else { rel.as_str() };
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                unreadable.add(shown);
                continue;
            },
        };
        let in_cache_dir = rel.rsplit('/').next() == Some(CACHE_DIR);
        for entry in entries {
            let Ok(entry) = entry else {
                unreadable.add(shown);
                continue;
            };
            let name_os = entry.file_name();
            let (name, name_exact) = match name_os.to_str() {
                Some(s) => (s.to_owned(), true),
                None => (name_os.to_string_lossy().into_owned(), false),
            };
            let child_rel = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let child_exact = exact && name_exact;
            // `DirEntry::file_type` does not follow a link.
            let Ok(kind) = entry.file_type() else {
                unreadable.add(&child_rel);
                continue;
            };
            if kind.is_dir() {
                stack.push(Pending {
                    dir: entry.path(),
                    rel: child_rel,
                    exact: child_exact,
                });
                continue;
            }
            if child_exact && listed.contains(child_rel.as_str()) {
                // Read as a listed path, whatever stands there.
                continue;
            }
            if kind.is_file() && in_cache_dir && name.ends_with(CACHE_SUFFIX) {
                *caches += 1;
                continue;
            }
            unlisted.add(&child_rel);
        }
    }
}

/// Compare the files under `root` with the files `manifest` lists (module
/// docs): each listed file by its length and its SHA-256, then a walk for
/// entries the blob does not list, over the whole root or over the top-level
/// directories the list names (`walk`).
///
/// `root` is the directory the pipeline's walk was rooted at, as installed:
/// a listed path `a/b` is the file `root/a/b`. `root` itself may be reached
/// through a link; nothing below it may.
///
/// The manifest is taken as given. Whether its row stands is not read here,
/// and a reading of [`TreeVerdict::Equal`] against a manifest that does not
/// stand says only that the files are the ones that manifest lists. Nor does
/// `Equal` alone carry CC's claim (module docs, "What `Equal` does not
/// say").
#[must_use]
pub fn check_file_tree(
    manifest: &FileManifest,
    root: &Path,
    walk_over: TreeWalk,
) -> FileTreeReading {
    let reading = FileTreeReading::empty(manifest, walk_over);

    let mut listed: BTreeSet<&str> = BTreeSet::new();
    let well_formed = !manifest.files.is_empty()
        && manifest
            .files
            .iter()
            .all(|f| path_is_relative(&f.path) && listed.insert(f.path.as_str()));
    if !well_formed {
        return reading.unchecked(NotCheckedReason::ManifestMalformed);
    }
    if !fs::metadata(root).is_ok_and(|m| m.is_dir()) {
        return reading.unchecked(NotCheckedReason::RootNotADirectory);
    }

    let mut matched: u64 = 0;
    let mut mismatched = Gather::default();
    let mut missing = Gather::default();
    let mut not_files = Gather::default();
    let mut unlisted = Gather::default();
    let mut unreadable = Gather::default();
    let mut caches: u64 = 0;

    let mut buf = vec![0u8; 1 << 16];
    for entry in &manifest.files {
        match check_listed(root, entry, &mut buf) {
            Listed::Matched => matched += 1,
            Listed::Mismatched => mismatched.add(&entry.path),
            Listed::Missing => missing.add(&entry.path),
            Listed::NotFile => not_files.add(&entry.path),
            Listed::Unreadable => unreadable.add(&entry.path),
        }
    }

    let starts: Vec<Pending> = match walk_over {
        TreeWalk::WholeRoot => vec![Pending {
            dir: root.to_path_buf(),
            rel: String::new(),
            exact: true,
        }],
        TreeWalk::ListedDirectories => {
            let tops: BTreeSet<&str> = listed
                .iter()
                .filter_map(|p| p.split_once('/').map(|(top, _)| top))
                .filter(|top| segment_is_one_name(top))
                .collect();
            tops.into_iter()
                .map(|top| (top, root.join(top)))
                // A top-level directory that is absent, a link or a file is
                // already told by the listed files under it.
                .filter(|(_, dir)| matches!(step(dir), Step::Dir))
                .map(|(top, dir)| Pending {
                    dir,
                    rel: top.to_owned(),
                    exact: true,
                })
                .collect()
        },
    };
    walk(starts, &listed, &mut unlisted, &mut unreadable, &mut caches);

    // The root is a directory the list occupies where a listed path has no
    // directory of its own.
    let root_occupied_not_walked =
        walk_over == TreeWalk::ListedDirectories && listed.iter().any(|p| !p.contains('/'));
    let refuted = mismatched.count + missing.count + not_files.count + unlisted.count + caches > 0;
    let (verdict, not_checked) = if refuted {
        (TreeVerdict::NotEqual, None)
    } else if unreadable.count > 0 {
        (TreeVerdict::NotChecked, Some(NotCheckedReason::Unreadable))
    } else if root_occupied_not_walked {
        (
            TreeVerdict::NotChecked,
            Some(NotCheckedReason::OccupiedRootNotWalked),
        )
    } else {
        (TreeVerdict::Equal, None)
    };

    FileTreeReading {
        verdict,
        not_checked,
        matched,
        mismatched: mismatched.done(),
        missing: missing.done(),
        not_files: not_files.done(),
        unlisted: unlisted.done(),
        unreadable: unreadable.done(),
        unlisted_cache_files: caches,
        ..reading
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    fn entry(path: &str, bytes: &[u8]) -> FileEntry {
        FileEntry {
            path: path.to_owned(),
            size: bytes.len() as u64,
            sha256: Sha256::digest(bytes).into(),
        }
    }

    /// A manifest of `files` and the same files written under a new root.
    fn tree(files: &[(&str, &[u8])]) -> (tempfile::TempDir, FileManifest) {
        let dir = tempfile::tempdir().unwrap();
        for (p, b) in files {
            write(dir.path(), p, b);
        }
        (dir, manifest(files))
    }

    fn manifest(files: &[(&str, &[u8])]) -> FileManifest {
        FileManifest::new(
            "ciris-server",
            "0.7.7",
            "x86_64-unknown-linux-gnu",
            "ciris-build-sign/25.2.0",
            files.iter().map(|(p, b)| entry(p, b)).collect(),
        )
        .unwrap()
    }

    const PKG: [(&str, &[u8]); 3] = [
        ("pkg/__init__.py", b"import pkg.core\n"),
        ("pkg/core.py", b"def f():\n    return 1\n"),
        ("pkg/_native.abi3.so", b"\x7fELF not really"),
    ];

    fn paths(f: &Found) -> Vec<&str> {
        f.paths.iter().map(String::as_str).collect()
    }

    #[test]
    fn equal_tree() {
        let (dir, m) = tree(&PKG);
        for walk in [TreeWalk::WholeRoot, TreeWalk::ListedDirectories] {
            let r = check_file_tree(&m, dir.path(), walk);
            assert_eq!(r.verdict, TreeVerdict::Equal, "{r}");
            assert_eq!(r.token(), "equal");
            assert_eq!((r.listed, r.matched), (3, 3));
            assert_eq!(r.not_checked, None);
            assert_eq!(r.unlisted_cache_files, 0);
            assert_eq!(r.walk, walk);
            assert_eq!(
                r.root_entries_not_walked,
                walk == TreeWalk::ListedDirectories
            );
            assert_eq!(
                (r.project.as_str(), r.version.as_str(), r.target.as_str()),
                ("ciris-server", "0.7.7", "x86_64-unknown-linux-gnu")
            );
        }
    }

    #[test]
    fn other_bytes_of_the_same_length_mismatch() {
        let (dir, m) = tree(&PKG);
        write(dir.path(), "pkg/core.py", b"def f():\n    return 2\n");
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(r.matched, 2);
        assert_eq!(r.mismatched.count, 1);
        assert_eq!(paths(&r.mismatched), ["pkg/core.py"]);
        assert_eq!(r.missing.count + r.unlisted.count + r.not_files.count, 0);
    }

    #[test]
    fn another_length_mismatches() {
        let (dir, m) = tree(&PKG);
        write(dir.path(), "pkg/core.py", b"def f():\n    return 1\n\n");
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(paths(&r.mismatched), ["pkg/core.py"]);
    }

    #[test]
    fn a_missing_file_counts_against_the_tree() {
        let (dir, m) = tree(&PKG);
        fs::remove_file(dir.path().join("pkg/core.py")).unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(paths(&r.missing), ["pkg/core.py"]);
        assert_eq!(r.matched, 2);
        assert_eq!(r.mismatched.count, 0);
    }

    #[test]
    fn a_missing_directory_makes_its_files_missing() {
        let (dir, m) = tree(&PKG);
        fs::remove_dir_all(dir.path().join("pkg")).unwrap();
        for walk in [TreeWalk::WholeRoot, TreeWalk::ListedDirectories] {
            let r = check_file_tree(&m, dir.path(), walk);
            assert_eq!(r.verdict, TreeVerdict::NotEqual);
            assert_eq!(r.missing.count, 3);
            assert_eq!(r.matched, 0);
        }
    }

    #[test]
    fn an_unlisted_file_of_any_type_is_found() {
        for extra in [
            "pkg/added.py",
            "pkg/added.so",
            "pkg/added.pyc",
            "pkg/data.bin",
            "pkg/sub/__init__.py",
            "pkg/.hidden",
        ] {
            let (dir, m) = tree(&PKG);
            write(dir.path(), extra, b"x");
            for walk in [TreeWalk::WholeRoot, TreeWalk::ListedDirectories] {
                let r = check_file_tree(&m, dir.path(), walk);
                assert_eq!(r.verdict, TreeVerdict::NotEqual, "{extra}");
                assert_eq!(paths(&r.unlisted), [extra]);
                assert_eq!(r.matched, 3);
            }
        }
    }

    #[test]
    fn an_empty_directory_is_no_entry() {
        let (dir, m) = tree(&PKG);
        fs::create_dir_all(dir.path().join("pkg/empty/deeper")).unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::Equal);
    }

    #[test]
    fn a_cache_file_is_unlisted_and_counted_apart() {
        let (dir, m) = tree(&PKG);
        write(dir.path(), "pkg/__pycache__/core.cpython-312.pyc", b"cache");
        write(
            dir.path(),
            "pkg/__pycache__/__init__.cpython-312.pyc",
            b"cache",
        );
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(r.unlisted_cache_files, 2);
        assert_eq!(r.unlisted.count, 0);
        assert_eq!(r.matched, 3);
        assert_eq!(
            r.to_string(),
            "not equal: 3 of 3 listed files match; unlisted cache files: 2"
        );
    }

    #[test]
    fn only_a_pyc_directly_in_a_cache_directory_is_a_cache() {
        for (extra, cache) in [
            ("pkg/__pycache__/core.cpython-312.pyc", true),
            ("pkg/__pycache__/evil.so", false),
            ("pkg/__pycache__/evil.py", false),
            ("pkg/__pycache__/sub/x.pyc", false),
            ("pkg/core.pyc", false),
            ("pkg/x__pycache__/a.pyc", false),
            ("__pycache__/top.pyc", true),
        ] {
            let (dir, m) = tree(&PKG);
            write(dir.path(), extra, b"x");
            let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
            assert_eq!(r.verdict, TreeVerdict::NotEqual, "{extra}");
            if cache {
                assert_eq!(r.unlisted_cache_files, 1, "{extra}");
                assert_eq!(r.unlisted.count, 0, "{extra}");
            } else {
                assert_eq!(paths(&r.unlisted), [extra]);
                assert_eq!(r.unlisted_cache_files, 0, "{extra}");
            }
        }
    }

    #[test]
    fn a_listed_cache_file_is_compared_as_any_listed_file() {
        let files: [(&str, &[u8]); 2] = [
            ("pkg/a.py", b"a"),
            ("pkg/__pycache__/a.cpython-312.pyc", b"shipped"),
        ];
        let (dir, m) = tree(&files);
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!((r.verdict, r.matched), (TreeVerdict::Equal, 2));
        assert_eq!(r.unlisted_cache_files, 0);
        write(dir.path(), "pkg/__pycache__/a.cpython-312.pyc", b"swapped");
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(paths(&r.mismatched), ["pkg/__pycache__/a.cpython-312.pyc"]);
    }

    #[test]
    fn a_shared_root_is_walked_only_under_the_listed_directories() {
        let files: [(&str, &[u8]); 2] = [("pkg/__init__.py", b"a"), ("pkg.libs/libz.so.1", b"b")];
        let (dir, m) = tree(&files);
        // Other packages' files beside the tree.
        write(dir.path(), "other/__init__.py", b"o");
        write(dir.path(), "other-1.0.dist-info/RECORD", b"r");
        write(dir.path(), "easy.pth", b"import x");
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!((r.verdict, r.matched), (TreeVerdict::Equal, 2));
        assert!(r.root_entries_not_walked);
        assert_eq!(r.to_string(), "equal: 2 of 2 listed files match");

        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(
            paths(&r.unlisted),
            [
                "easy.pth",
                "other-1.0.dist-info/RECORD",
                "other/__init__.py"
            ]
        );
        assert!(!r.root_entries_not_walked);

        // Inside a listed directory the shared-root walk still finds it.
        write(dir.path(), "pkg.libs/added.so", b"x");
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!(paths(&r.unlisted), ["pkg.libs/added.so"]);
    }

    /// A file listed at the root's own level makes the root a directory the
    /// list occupies; a shared-root walk does not look at the root's other
    /// entries, so it cannot answer `equal`.
    #[test]
    fn a_file_listed_at_the_root_needs_the_root_walked() {
        let files: [(&str, &[u8]); 2] = [("pkg/__init__.py", b"a"), ("single.py", b"c")];
        let (dir, m) = tree(&files);
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!(r.verdict, TreeVerdict::NotChecked);
        assert_eq!(r.token(), "not_checked:occupied_root_not_walked");
        assert_eq!(r.matched, 2);
        assert_eq!(
            r.to_string(),
            "not checked: 2 of 2 listed files match; \
             the list names a file beside directories that were not walked"
        );
        // Walked whole, the same tree is equal, and a file beside it is seen.
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::Equal);
        write(dir.path(), "shadow.py", b"x");
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(paths(&r.unlisted), ["shadow.py"]);
        // A refutation is told even where the root was not walked.
        fs::remove_file(dir.path().join("single.py")).unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(paths(&r.missing), ["single.py"]);
    }

    #[test]
    fn a_directory_where_a_file_is_listed_is_not_a_file() {
        let (dir, m) = tree(&PKG);
        fs::remove_file(dir.path().join("pkg/core.py")).unwrap();
        write(dir.path(), "pkg/core.py/inner.py", b"x");
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(paths(&r.not_files), ["pkg/core.py"]);
        assert_eq!(paths(&r.unlisted), ["pkg/core.py/inner.py"]);
    }

    #[test]
    fn a_file_where_a_directory_is_listed_is_not_a_file() {
        let (dir, m) = tree(&PKG);
        fs::remove_dir_all(dir.path().join("pkg")).unwrap();
        fs::write(dir.path().join("pkg"), b"a file").unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(r.not_files.count, 3);
        // The file `pkg` itself is an entry the blob does not list.
        assert_eq!(paths(&r.unlisted), ["pkg"]);
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!(r.not_files.count, 3);
        assert_eq!(r.unlisted.count, 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_a_file_even_to_the_same_bytes() {
        use std::os::unix::fs::symlink;
        let (dir, m) = tree(&PKG);
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "core.py", PKG[1].1);
        fs::remove_file(dir.path().join("pkg/core.py")).unwrap();
        symlink(
            outside.path().join("core.py"),
            dir.path().join("pkg/core.py"),
        )
        .unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(paths(&r.not_files), ["pkg/core.py"]);
        assert_eq!(r.unlisted.count, 0, "a listed path is not also unlisted");
        assert_eq!(r.matched, 2);
    }

    /// What is put in a file's place after it was looked at: each is judged
    /// by what was opened, and a pipe with no writer does not hold the call.
    #[cfg(unix)]
    #[test]
    fn an_entry_swapped_before_it_is_opened_is_judged_by_what_was_opened() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let listed = entry("f", b"listed");
        let mut buf = vec![0u8; 16];
        let mut at = |name: &str| check_opened(&dir.path().join(name), &listed, &mut buf);
        write(dir.path(), "same", b"listed");
        write(dir.path(), "other", b"LISTED");
        write(dir.path(), "longer", b"listed and more than the list says");
        symlink(dir.path().join("same"), dir.path().join("link")).unwrap();
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        assert!(matches!(at("same"), Listed::Matched));
        assert!(matches!(at("other"), Listed::Mismatched));
        assert!(matches!(at("longer"), Listed::Mismatched));
        assert!(matches!(at("link"), Listed::NotFile));
        assert!(matches!(at("pipe"), Listed::NotFile));
        assert!(matches!(at("."), Listed::NotFile));
        assert!(matches!(at("gone"), Listed::Missing));
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_directory_on_the_way_is_not_followed() {
        use std::os::unix::fs::symlink;
        let (real, m) = tree(&PKG);
        let dir = tempfile::tempdir().unwrap();
        symlink(real.path().join("pkg"), dir.path().join("pkg")).unwrap();
        for walk in [TreeWalk::WholeRoot, TreeWalk::ListedDirectories] {
            let r = check_file_tree(&m, dir.path(), walk);
            assert_eq!(r.verdict, TreeVerdict::NotEqual);
            assert_eq!(r.not_files.count, 3);
            assert_eq!(r.matched, 0);
        }
        // The link `pkg` is itself an unlisted entry of a whole-root walk.
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(paths(&r.unlisted), ["pkg"]);
    }

    #[cfg(unix)]
    #[test]
    fn an_unlisted_link_is_found_and_not_followed() {
        use std::os::unix::fs::symlink;
        let (dir, m) = tree(&PKG);
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "deep/file.py", b"x");
        symlink(outside.path(), dir.path().join("pkg/linked")).unwrap();
        // A link that loops back to the root.
        symlink(dir.path(), dir.path().join("pkg/loop")).unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(paths(&r.unlisted), ["pkg/linked", "pkg/loop"]);
    }

    #[cfg(unix)]
    #[test]
    fn the_root_itself_may_be_reached_through_a_link() {
        use std::os::unix::fs::symlink;
        let (real, m) = tree(&PKG);
        let dir = tempfile::tempdir().unwrap();
        symlink(real.path(), dir.path().join("lib64")).unwrap();
        let r = check_file_tree(&m, &dir.path().join("lib64"), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::Equal);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_file_is_not_checked_and_a_refutation_stands_beside_it() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, m) = tree(&PKG);
        let p = dir.path().join("pkg/core.py");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::File::open(&p).is_ok() {
            // Running as a user that permissions do not stop.
            return;
        }
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotChecked);
        assert_eq!(r.not_checked, Some(NotCheckedReason::Unreadable));
        assert_eq!(r.token(), "not_checked:unreadable");
        assert_eq!(paths(&r.unreadable), ["pkg/core.py"]);
        assert_eq!(r.matched, 2);

        write(dir.path(), "pkg/added.py", b"x");
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(r.not_checked, None);
        assert_eq!(r.unreadable.count, 1);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_is_not_checked() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, m) = tree(&PKG);
        let sub = dir.path().join("pkg/sub");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&sub).is_ok() {
            return;
        }
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotChecked);
        assert_eq!(paths(&r.unreadable), ["pkg/sub"]);
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_name_that_is_not_utf8_is_unlisted_and_never_a_listed_path() {
        use std::os::unix::ffi::OsStrExt;
        // The listed path spells the replacement character the walk shows a
        // broken name with; the broken name must not be taken for it.
        let files: [(&str, &[u8]); 2] = [("pkg/a.py", b"a"), ("pkg/b\u{fffd}/x.py", b"x")];
        let (dir, m) = tree(&files);
        let broken = dir.path().join("pkg").join(OsStr::from_bytes(b"b\xff"));
        fs::create_dir(&broken).unwrap();
        fs::write(broken.join("x.py"), b"x").unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual);
        assert_eq!(r.matched, 2);
        assert_eq!(paths(&r.unlisted), ["pkg/b\u{fffd}/x.py"]);
    }

    #[test]
    fn a_root_that_is_not_a_directory_is_not_checked() {
        let (dir, m) = tree(&PKG);
        for root in [dir.path().join("absent"), dir.path().join("pkg/core.py")] {
            let r = check_file_tree(&m, &root, TreeWalk::WholeRoot);
            assert_eq!(r.verdict, TreeVerdict::NotChecked);
            assert_eq!(r.token(), "not_checked:root_not_a_directory");
            assert_eq!((r.listed, r.matched), (3, 0));
            assert_eq!(r.to_string(), "not checked: the root is not a directory");
        }
    }

    #[test]
    fn a_manifest_decode_would_refuse_is_not_checked() {
        let outer = tempfile::tempdir().unwrap();
        write(outer.path(), "secret", b"s");
        let root = outer.path().join("root");
        fs::create_dir(&root).unwrap();
        let base = manifest(&PKG);
        let secret = entry("../secret", b"s");
        let twice = vec![entry("a", b"a"), entry("a", b"a")];
        for files in [
            vec![],
            vec![secret],
            vec![entry("/etc/hostname", b"")],
            vec![entry("a//b", b"")],
            vec![entry("a/./b", b"")],
            twice,
        ] {
            let m = FileManifest {
                files,
                ..base.clone()
            };
            let r = check_file_tree(&m, &root, TreeWalk::WholeRoot);
            assert_eq!(r.token(), "not_checked:manifest_malformed");
            assert_eq!(r.matched, 0);
        }
    }

    #[test]
    fn a_file_longer_than_the_read_buffer_is_hashed_whole() {
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let files: [(&str, &[u8]); 1] = [("pkg/big.bin", &big)];
        let (dir, m) = tree(&files);
        assert_eq!(
            check_file_tree(&m, dir.path(), TreeWalk::WholeRoot).verdict,
            TreeVerdict::Equal
        );
        let mut other = big.clone();
        *other.last_mut().unwrap() ^= 1;
        write(dir.path(), "pkg/big.bin", &other);
        assert_eq!(
            check_file_tree(&m, dir.path(), TreeWalk::WholeRoot).verdict,
            TreeVerdict::NotEqual
        );
    }

    #[test]
    fn an_empty_listed_file_matches_an_empty_file() {
        let files: [(&str, &[u8]); 1] = [("pkg/py.typed", b"")];
        let (dir, m) = tree(&files);
        assert_eq!(
            check_file_tree(&m, dir.path(), TreeWalk::WholeRoot).verdict,
            TreeVerdict::Equal
        );
    }

    #[test]
    fn counts_are_exact_and_paths_are_the_least() {
        let (dir, m) = tree(&PKG);
        let n = MAX_REPORTED_PATHS + 44;
        for i in 0..n {
            write(dir.path(), &format!("pkg/x{i:04}.py"), b"x");
        }
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.unlisted.count, n as u64);
        assert_eq!(r.unlisted.paths.len(), MAX_REPORTED_PATHS);
        assert_eq!(r.unlisted.paths[0], "pkg/x0000.py");
        assert_eq!(
            r.unlisted.paths[MAX_REPORTED_PATHS - 1],
            format!("pkg/x{:04}.py", MAX_REPORTED_PATHS - 1)
        );
        assert!(r.unlisted.paths.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn a_segment_that_is_not_one_name_names_no_file() {
        assert!(segment_is_one_name("core.py"));
        assert!(segment_is_one_name("a b"));
        assert!(!segment_is_one_name("a\0b"));
        #[cfg(windows)]
        {
            assert!(!segment_is_one_name("C:"));
            assert!(!segment_is_one_name("a\\b"));
        }
        let (dir, _) = tree(&PKG);
        let m = FileManifest {
            files: vec![entry("pkg/a\0b", b"x")],
            ..manifest(&PKG)
        };
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        assert_eq!(paths(&r.missing), ["pkg/a\0b"]);
    }

    #[test]
    fn the_reading_as_json() {
        let (dir, m) = tree(&PKG);
        write(dir.path(), "pkg/added.py", b"x");
        write(dir.path(), "pkg/__pycache__/core.cpython-312.pyc", b"c");
        let r = check_file_tree(&m, dir.path(), TreeWalk::ListedDirectories);
        let j = serde_json::to_value(&r).unwrap();
        assert_eq!(
            j,
            serde_json::json!({
                "verdict": "not_equal",
                "not_checked": null,
                "project": "ciris-server",
                "version": "0.7.7",
                "target": "x86_64-unknown-linux-gnu",
                "walk": "listed_directories",
                "root_entries_not_walked": true,
                "listed": 3,
                "matched": 3,
                "mismatched": {"count": 0, "paths": []},
                "missing": {"count": 0, "paths": []},
                "not_files": {"count": 0, "paths": []},
                "unlisted": {"count": 1, "paths": ["pkg/added.py"]},
                "unreadable": {"count": 0, "paths": []},
                "unlisted_cache_files": 1,
            })
        );
        let back: FileTreeReading = serde_json::from_value(j).unwrap();
        assert_eq!(back, r);
        assert_eq!(
            r.to_string(),
            "not equal: 3 of 3 listed files match; 1 unlisted; unlisted cache files: 1"
        );
    }
}
