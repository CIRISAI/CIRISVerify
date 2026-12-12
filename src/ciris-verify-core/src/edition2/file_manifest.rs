//! The file-tree manifest blob, `ciris-file-manifest/1` (CC 3.1.2.1, "The
//! file-tree manifest", CIRISConstitution rc24; its CDDL
//! `tests/vectors/edition2/file_manifest/file_manifest_v1.cddl`).
//!
//! One blob per (project, version, target) lists each file a build installs
//! by its path, its size and its SHA-256. A `provenance:file_manifest:{target}`
//! row cites it by digest in `evidence_refs[]` and describes it in `tree`
//! ([`super::build_standing::read_file_manifest_row`]). The blob is **not** a
//! signed object: no `typ`, no key, no signature. It is the deterministic
//! encoding of CC 2.6.1.2 ([`crate::cde`]), no floats, and it states no
//! instant.
//!
//! ```text
//! { "format": "ciris-file-manifest/1", "project": tstr, "version": tstr, "target": tstr,
//!   "tool": tstr, "files": [+ { "path": tstr, "size": uint, "sha256": bstr .size 32 }] }
//! ```
//!
//! `project`, `version`, `target` and `tool` are read as the build manifest's
//! are ([`super::build_manifest`]): the same bounds, compared byte for byte
//! with the citing row. A path is a relative POSIX path: it does not start
//! with `/`, and no segment is empty, `.` or `..`. The entries stand in
//! ascending byte order of their paths, and no path stands twice.
//!
//! # The order of the checks
//!
//! CC's table of refusals does not order them. [`decode`] answers the first
//! it meets, in this order: the length (before decoding); the deterministic
//! encoding and floats ([`crate::cde`] refuses a float where it meets one); a
//! map; `format` (absent or another value, read before any other member); a
//! member outside the closed list; a required member absent; each top-level
//! member's type and bound; `files` empty; then each entry in turn (a member
//! outside its list, a member absent, a member off its type, a path not
//! relative); then a path standing twice anywhere; then the order.
//!
//! Pure: no clock, no randomness, no I/O.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::cde::{self, CdeError, Value};

use super::build_manifest::{MAX_DESCRIPTOR_LEN, MAX_TARGET_LEN, MAX_TOOL_LEN};

/// The `format` member's one value.
pub const FORMAT: &str = "ciris-file-manifest/1";
/// `file_manifest_max_bytes` (CC `constants.tsv`, 8 MiB): the largest blob
/// [`decode`] reads, checked before decoding.
pub const MAX_BLOB_LEN: usize = 8 << 20;

/// The blob's members, closed and all required.
pub const MEMBERS: [&str; 6] = ["format", "project", "version", "target", "tool", "files"];
/// The members of one entry of `files`, closed and all required.
pub const ENTRY_MEMBERS: [&str; 3] = ["path", "size", "sha256"];

/// One file of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// The relative POSIX path, as encoded.
    pub path: String,
    /// The file's length in bytes.
    pub size: u64,
    /// SHA-256 of the file's bytes.
    pub sha256: [u8; 32],
}

/// A decoded `ciris-file-manifest/1` blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileManifest {
    /// The project, `[a-z0-9-]`, 1..=64 bytes.
    pub project: String,
    /// The version, 1..=64 bytes, compared byte for byte.
    pub version: String,
    /// The target, printable ASCII, 1..=64 bytes.
    pub target: String,
    /// The generator and its version, and nothing about the run.
    pub tool: String,
    /// The entries, in ascending byte order of their paths.
    pub files: Vec<FileEntry>,
}

/// Why a blob is refused: one variant per line of CC 3.1.2.1's table, each
/// [`token`](FileBlobError::token) the CC string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileBlobError {
    /// `file_manifest_oversize`: longer than [`MAX_BLOB_LEN`]; refused before
    /// decoding.
    Oversize,
    /// `file_manifest_not_deterministic`: not the deterministic encoding of
    /// one item (CC 2.6.1.2).
    NotDeterministic(CdeError),
    /// `file_manifest_float`: a floating-point value.
    Float,
    /// `file_manifest_not_a_map`: the top level is not a map.
    NotAMap,
    /// `file_manifest_wrong_format`: `format` is absent or is not [`FORMAT`].
    WrongFormat,
    /// `file_manifest_unknown_member`: a member outside the closed list.
    UnknownMember {
        /// `blob` or `entry`.
        within: &'static str,
    },
    /// `file_manifest_missing_member`: a required member is absent.
    MissingMember {
        /// The member.
        member: &'static str,
    },
    /// `file_manifest_malformed`: a member off its type or its bound.
    Malformed {
        /// The member.
        member: &'static str,
    },
    /// `file_manifest_empty_files`: `files` has no entry.
    EmptyFiles,
    /// `file_manifest_duplicate_path`: one path stands in two entries.
    DuplicatePath,
    /// `file_manifest_path_not_relative`: a path starts with `/`, or a
    /// segment is empty, `.` or `..`.
    PathNotRelative,
    /// `file_manifest_unsorted`: an entry's path is greater in byte order
    /// than the next entry's.
    Unsorted,
}

impl FileBlobError {
    /// The stable refusal token, as CC 3.1.2.1 names it.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::Oversize => "file_manifest_oversize",
            Self::NotDeterministic(_) => "file_manifest_not_deterministic",
            Self::Float => "file_manifest_float",
            Self::NotAMap => "file_manifest_not_a_map",
            Self::WrongFormat => "file_manifest_wrong_format",
            Self::UnknownMember { .. } => "file_manifest_unknown_member",
            Self::MissingMember { .. } => "file_manifest_missing_member",
            Self::Malformed { .. } => "file_manifest_malformed",
            Self::EmptyFiles => "file_manifest_empty_files",
            Self::DuplicatePath => "file_manifest_duplicate_path",
            Self::PathNotRelative => "file_manifest_path_not_relative",
            Self::Unsorted => "file_manifest_unsorted",
        }
    }

    /// The member or place the refusal names, where it names one.
    #[must_use]
    pub fn detail(self) -> Option<&'static str> {
        match self {
            Self::UnknownMember { within } => Some(within),
            Self::MissingMember { member } | Self::Malformed { member } => Some(member),
            _ => None,
        }
    }
}

impl core::fmt::Display for FileBlobError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.detail() {
            Some(d) => write!(f, "{}: {d}", self.token()),
            None => f.write_str(self.token()),
        }
    }
}

/// Whether `path` is a relative POSIX path: it does not start with `/`, and
/// none of its `/`-separated segments is empty, `.` or `..`. The empty path
/// is one empty segment.
#[must_use]
pub fn path_is_relative(path: &str) -> bool {
    !path.starts_with('/')
        && path
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

fn check_project(s: &str) -> bool {
    (1..=MAX_DESCRIPTOR_LEN).contains(&s.len())
        && s.bytes()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn check_len(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
}

fn check_target(s: &str) -> bool {
    check_len(s, MAX_TARGET_LEN) && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn check_files(files: &[FileEntry]) -> Result<(), FileBlobError> {
    if files.is_empty() {
        return Err(FileBlobError::EmptyFiles);
    }
    if files.iter().any(|f| !path_is_relative(&f.path)) {
        return Err(FileBlobError::PathNotRelative);
    }
    let mut paths: Vec<&[u8]> = files.iter().map(|f| f.path.as_bytes()).collect();
    paths.sort_unstable();
    if paths.windows(2).any(|w| w[0] == w[1]) {
        return Err(FileBlobError::DuplicatePath);
    }
    if files
        .windows(2)
        .any(|w| w[0].path.as_bytes() > w[1].path.as_bytes())
    {
        return Err(FileBlobError::Unsorted);
    }
    Ok(())
}

impl FileManifest {
    /// Assemble a blob: sorts `files` into the byte order of their paths and
    /// checks every member as [`decode`] checks it.
    ///
    /// # Errors
    ///
    /// The [`FileBlobError`] [`decode`] would refuse the result with
    /// (a path twice: [`FileBlobError::DuplicatePath`]).
    pub fn new(
        project: &str,
        version: &str,
        target: &str,
        tool: &str,
        mut files: Vec<FileEntry>,
    ) -> Result<Self, FileBlobError> {
        files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        let m = Self {
            project: project.to_owned(),
            version: version.to_owned(),
            target: target.to_owned(),
            tool: tool.to_owned(),
            files,
        };
        m.check_members()?;
        Ok(m)
    }

    fn check_members(&self) -> Result<(), FileBlobError> {
        let bad = |member| Err(FileBlobError::Malformed { member });
        if !check_project(&self.project) {
            return bad("project");
        }
        if !check_len(&self.version, MAX_DESCRIPTOR_LEN) {
            return bad("version");
        }
        if !check_target(&self.target) {
            return bad("target");
        }
        if !check_len(&self.tool, MAX_TOOL_LEN) {
            return bad("tool");
        }
        check_files(&self.files)
    }

    fn to_value(&self) -> Value {
        let files = self
            .files
            .iter()
            .map(|f| {
                Value::Map(vec![
                    (text("path"), text(&f.path)),
                    (text("size"), Value::Uint(f.size)),
                    (text("sha256"), Value::Bytes(f.sha256.to_vec())),
                ])
            })
            .collect();
        Value::Map(vec![
            (text("format"), text(FORMAT)),
            (text("project"), text(&self.project)),
            (text("version"), text(&self.version)),
            (text("target"), text(&self.target)),
            (text("tool"), text(&self.tool)),
            (text("files"), Value::Array(files)),
        ])
    }
}

/// The blob's deterministic encoding. Refuses what [`decode`] would refuse,
/// so a producer cannot emit a blob a reader turns away.
///
/// # Errors
///
/// A member off its rule, or a result over [`MAX_BLOB_LEN`].
pub fn encode(m: &FileManifest) -> Result<Vec<u8>, FileBlobError> {
    m.check_members()?;
    let bytes = cde::encode(&m.to_value());
    if bytes.len() > MAX_BLOB_LEN {
        return Err(FileBlobError::Oversize);
    }
    Ok(bytes)
}

fn get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn closed(
    map: &[(Value, Value)],
    members: &[&str],
    within: &'static str,
) -> Result<(), FileBlobError> {
    if map
        .iter()
        .any(|(k, _)| !k.as_text().is_some_and(|k| members.contains(&k)))
    {
        return Err(FileBlobError::UnknownMember { within });
    }
    Ok(())
}

fn read_entry(v: &Value) -> Result<FileEntry, FileBlobError> {
    let e = v
        .as_map()
        .ok_or(FileBlobError::Malformed { member: "files" })?;
    closed(e, &ENTRY_MEMBERS, "entry")?;
    for member in ENTRY_MEMBERS {
        if get(e, member).is_none() {
            return Err(FileBlobError::MissingMember { member });
        }
    }
    let bad = |member| FileBlobError::Malformed { member };
    let path = get(e, "path").and_then(Value::as_text).ok_or(bad("path"))?;
    let size = match get(e, "size") {
        Some(Value::Uint(n)) => *n,
        _ => return Err(bad("size")),
    };
    let sha256: [u8; 32] = get(e, "sha256")
        .and_then(Value::as_bytes)
        .and_then(|b| b.try_into().ok())
        .ok_or(bad("sha256"))?;
    if !path_is_relative(path) {
        return Err(FileBlobError::PathNotRelative);
    }
    Ok(FileEntry {
        path: path.to_owned(),
        size,
        sha256,
    })
}

/// Read a blob strictly, in the order of the module docs.
///
/// # Errors
///
/// The first [`FileBlobError`] met.
pub fn decode(bytes: &[u8]) -> Result<FileManifest, FileBlobError> {
    if bytes.len() > MAX_BLOB_LEN {
        return Err(FileBlobError::Oversize);
    }
    let v = cde::decode(bytes).map_err(|e| match e {
        CdeError::Float => FileBlobError::Float,
        e => FileBlobError::NotDeterministic(e),
    })?;
    let map = v.as_map().ok_or(FileBlobError::NotAMap)?;
    // `format` first: absent or another value is the wrong format.
    if get(map, "format").and_then(Value::as_text) != Some(FORMAT) {
        return Err(FileBlobError::WrongFormat);
    }
    closed(map, &MEMBERS, "blob")?;
    for member in MEMBERS {
        if get(map, member).is_none() {
            return Err(FileBlobError::MissingMember { member });
        }
    }
    let req_text = |member: &'static str| {
        get(map, member)
            .and_then(Value::as_text)
            .ok_or(FileBlobError::Malformed { member })
    };
    let project = req_text("project")?;
    let version = req_text("version")?;
    let target = req_text("target")?;
    let tool = req_text("tool")?;
    let bad = |member| Err(FileBlobError::Malformed { member });
    if !check_project(project) {
        return bad("project");
    }
    if !check_len(version, MAX_DESCRIPTOR_LEN) {
        return bad("version");
    }
    if !check_target(target) {
        return bad("target");
    }
    if !check_len(tool, MAX_TOOL_LEN) {
        return bad("tool");
    }
    let entries = get(map, "files")
        .and_then(Value::as_array)
        .ok_or(FileBlobError::Malformed { member: "files" })?;
    if entries.is_empty() {
        return Err(FileBlobError::EmptyFiles);
    }
    let files = entries
        .iter()
        .map(read_entry)
        .collect::<Result<Vec<_>, _>>()?;
    check_files(&files)?;
    Ok(FileManifest {
        project: project.to_owned(),
        version: version.to_owned(),
        target: target.to_owned(),
        tool: tool.to_owned(),
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, n: u8) -> FileEntry {
        FileEntry {
            path: path.to_owned(),
            size: u64::from(n),
            sha256: [n; 32],
        }
    }

    fn blob(files: Vec<FileEntry>) -> FileManifest {
        FileManifest::new(
            "ciris-agent",
            "2.9.0",
            "python3-any",
            "ciris-build-sign/23.16.0",
            files,
        )
        .unwrap()
    }

    #[test]
    fn round_trip_sorted_by_path_bytes() {
        let m = blob(vec![entry("b.py", 2), entry("a/z.py", 1), entry("B.py", 3)]);
        let paths: Vec<_> = m.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["B.py", "a/z.py", "b.py"]);
        let bytes = encode(&m).unwrap();
        assert_eq!(decode(&bytes).unwrap(), m);
    }

    #[test]
    fn relative_paths() {
        for p in ["a", "a/b", "a.b/c..d", ".hidden", "a/.x", "..a"] {
            assert!(path_is_relative(p), "{p}");
        }
        for p in ["", "/a", "a//b", "a/", "./a", "a/./b", "../a", "a/..", "."] {
            assert!(!path_is_relative(p), "{p}");
        }
    }

    #[test]
    fn producer_refuses_what_reader_refuses() {
        let r = FileManifest::new("ciris-agent", "1", "t", "x", vec![]);
        assert_eq!(r, Err(FileBlobError::EmptyFiles));
        let r = FileManifest::new(
            "ciris-agent",
            "1",
            "t",
            "x",
            vec![entry("a", 1), entry("a", 2)],
        );
        assert_eq!(r, Err(FileBlobError::DuplicatePath));
        let r = FileManifest::new("ciris-agent", "1", "t", "x", vec![entry("/a", 1)]);
        assert_eq!(r, Err(FileBlobError::PathNotRelative));
    }

    #[test]
    fn oversize_refused_before_decoding() {
        assert_eq!(
            decode(&vec![0xff; MAX_BLOB_LEN + 1]),
            Err(FileBlobError::Oversize)
        );
    }
}
