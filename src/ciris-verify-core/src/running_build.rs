//! Whether the module this code runs from is the build a
//! `ciris-binary-manifest/1` blob describes ([`crate::edition2::build_manifest`],
//! CC 3.1.2.1; FSD-008 §4.5).
//!
//! [`check_running_build`] compares; it decides nothing else. It does not say
//! the manifest's row stands (that verdict is read elsewhere and handed to the
//! caller with the decoded blob), and it reads no network, no clock and no
//! registry.
//!
//! # Which module
//!
//! The one whose code contains this crate, found by address and not by name
//! ([`crate::registry::self_module_path`]): verify's own library or
//! executable, or a host library that folds verify in. Where the file behind
//! it cannot be found (an Android library mapped straight out of its package,
//! a file replaced or removed since it was loaded), no other file is hashed
//! in its place.
//!
//! # What is compared
//!
//! - **The file.** [`crate::binary_format::canonical_binary_hash`] of the
//!   module's file against the blob's `binary_hash`: the whole file, or the
//!   page-aligned `__TEXT` region of a Mach-O file.
//! - **The code in memory.** Each function of the blob's table by the SHA-256
//!   of its bytes as they are mapped, at the table's offset from the base the
//!   blob is defined over (the codec's module docs). A read is made only
//!   inside the module's own mapped image: on ELF the executable segment that
//!   holds this code, on Windows committed readable pages of the module, on
//!   macOS the image. An entry that reaches outside it is a mismatch and is
//!   not read. Where the bounds are not known nothing is read.
//!
//! Which function differs is not told (FSD-001, "Integrity Check Opacity");
//! the reading carries counts.
//!
//! # The verdict
//!
//! - [`BuildVerdict::NotEqual`]: the file or a function differs. A refutation
//!   stands whatever else could not be read.
//! - [`BuildVerdict::NotChecked`]: nothing refutes, and one of the two was not
//!   compared; its [`Compared::NotChecked`] names why. Never a pass.
//! - [`BuildVerdict::Equal`]: both match.
//!
//! On iOS neither half can refute. Signing for distribution moves code, so the
//! table's offsets do not describe the installed image and the code in memory
//! is not compared. The store signs the file again and encrypts its `__TEXT`,
//! so a file that differs is `not_checked` there and never `mismatched`: the
//! difference is the platform's own and says nothing of a change.
//!
//! The blob's `target` is echoed beside [`crate::registry::current_target`]
//! and compared with nothing: the caller chose the blob, and a blob of another
//! target names other bytes.
//!
//! A module that has been altered can alter this answer too. The reading is
//! evidence for the party that holds the module, never proof to another.

use std::fmt;
use std::path::PathBuf;
use std::sync::{PoisonError, RwLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::edition2::build_manifest::{self, BinaryManifest, FunctionLeaf};

/// The comparison's answer (module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BuildVerdict {
    /// The file and every function match.
    Equal,
    /// The file or a function differs.
    NotEqual,
    /// Nothing refutes and the comparison is not complete. Never a pass.
    NotChecked,
}

impl BuildVerdict {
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

/// Why one of the two comparisons was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NotCheckedReason {
    /// No file of its own was found behind the module.
    ModuleFileNotFound,
    /// The module's file was replaced or removed since it was loaded: the
    /// file at its path is not the one running.
    ModuleFileReplaced,
    /// The module's file could not be read.
    ModuleFileUnreadable,
    /// The file differs, on a platform that rewrites every installed file
    /// (iOS: the store signs and encrypts it).
    ModuleFileRewrittenByPlatform,
    /// The blob carries the function table's root and not the table.
    FunctionTableNotCarried,
    /// The module's mapped code, or its bounds, could not be found.
    CodeNotFound,
    /// The module's code is mapped without read permission.
    CodeNotReadable,
    /// The platform moves code after the build (iOS).
    CodeMovedByPlatform,
}

impl NotCheckedReason {
    /// The reason in snake case, as serialized.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::ModuleFileNotFound => "module_file_not_found",
            Self::ModuleFileReplaced => "module_file_replaced",
            Self::ModuleFileUnreadable => "module_file_unreadable",
            Self::ModuleFileRewrittenByPlatform => "module_file_rewritten_by_platform",
            Self::FunctionTableNotCarried => "function_table_not_carried",
            Self::CodeNotFound => "code_not_found",
            Self::CodeNotReadable => "code_not_readable",
            Self::CodeMovedByPlatform => "code_moved_by_platform",
        }
    }
}

/// One comparison's outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Compared {
    /// It matches the blob.
    Matched,
    /// It differs from the blob.
    Mismatched,
    /// It was not compared.
    NotChecked(NotCheckedReason),
}

impl Compared {
    /// `matched`, `mismatched` or `not_checked:{reason}`.
    #[must_use]
    pub fn token(self) -> String {
        match self {
            Self::Matched => "matched".to_owned(),
            Self::Mismatched => "mismatched".to_owned(),
            Self::NotChecked(r) => format!("not_checked:{}", r.token()),
        }
    }
}

/// What [`check_running_build`] measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RunningBuildReading {
    /// The answer (module docs).
    pub verdict: BuildVerdict,
    /// The module's file against the blob's `binary_hash`.
    pub file: Compared,
    /// The module's code in memory against the blob's function table.
    pub code: Compared,
    /// The blob's `project`.
    pub project: String,
    /// The blob's `version`.
    pub version: String,
    /// The blob's `target`.
    pub target: String,
    /// The target this code was built for.
    pub running_target: String,
    /// The module's file, where found.
    pub module_path: Option<String>,
    /// The module is a host that folds verify in, by its file's name
    /// ([`crate::registry::is_embedded_in_host`]). `None` where the file was
    /// not found.
    pub embedded_in_host: Option<bool>,
    /// The measured hash of the module's file, lowercase hex.
    pub measured_hash: Option<String>,
    /// The blob's `binary_hash`, lowercase hex.
    pub expected_hash: String,
    /// Functions in the blob's table; `None` where it carries only the root.
    pub functions_listed: Option<u64>,
    /// Functions whose bytes in memory are the table's.
    pub functions_matched: u64,
}

impl RunningBuildReading {
    /// `equal`, `not_equal`, or `not_checked:{reason}` with the file's reason
    /// before the code's.
    #[must_use]
    pub fn token(&self) -> String {
        match (self.verdict, self.file, self.code) {
            (BuildVerdict::NotChecked, Compared::NotChecked(r), _)
            | (BuildVerdict::NotChecked, _, Compared::NotChecked(r)) => {
                format!("not_checked:{}", r.token())
            },
            (v, _, _) => v.token().to_owned(),
        }
    }
}

/// One line: the verdict, then the file and the code.
impl fmt::Display for RunningBuildReading {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.verdict {
            BuildVerdict::Equal => "equal",
            BuildVerdict::NotEqual => "not equal",
            BuildVerdict::NotChecked => "not checked",
        })?;
        write!(
            f,
            ": file {}; code {}",
            self.file.token(),
            self.code.token()
        )?;
        if let (Some(n), Compared::Matched | Compared::Mismatched) =
            (self.functions_listed, self.code)
        {
            write!(f, " ({} of {n} functions match)", self.functions_matched)?;
        }
        Ok(())
    }
}

fn verdict_of(file: Compared, code: Compared) -> BuildVerdict {
    match (file, code) {
        (Compared::Mismatched, _) | (_, Compared::Mismatched) => BuildVerdict::NotEqual,
        (Compared::Matched, Compared::Matched) => BuildVerdict::Equal,
        _ => BuildVerdict::NotChecked,
    }
}

/// Compare the module this code runs from with `manifest` (module docs).
///
/// Reads the module's file once and hashes it, so a call takes as long as
/// reading a file of that size: call it off an async worker.
///
/// The manifest is taken as given. A reading of [`BuildVerdict::Equal`]
/// against a manifest whose row does not stand says only that the running
/// module is the one that manifest describes.
#[must_use]
pub fn check_running_build(manifest: &BinaryManifest) -> RunningBuildReading {
    compare(manifest, &Measured::now())
}

/// A build manifest the host holds for the module it runs, and what the
/// host's store read of its row. Level 1 is decided from it
/// ([`HostBuild::read`]).
///
/// Verify compares and does not read the row: whether a build manifest
/// stands is the Kernel's verdict, handed on by the host's store. So a
/// reading made from it rests on the host for that half, as every reading a
/// node makes of itself rests on the node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBuild {
    /// The `ciris-binary-manifest/1` blob, hex.
    pub manifest: String,
    /// The manifest's row stands.
    pub stands: bool,
    /// The standing in the store's words (`stands`, `waiting:…`,
    /// `refused:…`), for the report where it does not stand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standing: Option<String>,
    /// The manifest's row id, for the report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_id: Option<String>,
}

/// What [`HostBuild::read`] found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HostBuildReading {
    /// The row stands, as the host said.
    pub stands: bool,
    /// The standing in the store's words, as the host gave it.
    pub standing: Option<String>,
    /// The manifest's row id, as the host gave it.
    pub row_id: Option<String>,
    /// The running module against the manifest. `None` where the manifest
    /// did not decode ([`Self::refused`]).
    pub running: Option<RunningBuildReading>,
    /// Why the manifest did not decode: `not_hex`, or the codec's token.
    pub refused: Option<String>,
}

impl HostBuildReading {
    /// The row stands and the module's file is the manifest's.
    #[must_use]
    pub fn binary_valid(&self) -> bool {
        self.stands
            && self
                .running
                .as_ref()
                .is_some_and(|r| r.file == Compared::Matched)
    }

    /// The row stands and every function in memory is the manifest's.
    #[must_use]
    pub fn functions_valid(&self) -> bool {
        self.stands
            && self
                .running
                .as_ref()
                .is_some_and(|r| r.code == Compared::Matched)
    }

    /// Why this is not a pass; `None` where it is one.
    #[must_use]
    pub fn error(&self) -> Option<String> {
        if let Some(why) = &self.refused {
            return Some(format!("host_build: manifest refused: {why}"));
        }
        let mut said = Vec::new();
        if !self.stands {
            said.push(match self.standing.as_deref() {
                Some(s) if s != "stands" => format!("the manifest's row does not stand ({s})"),
                _ => "the manifest's row does not stand".to_owned(),
            });
        }
        if let Some(r) = &self.running {
            if r.verdict != BuildVerdict::Equal {
                said.push(format!("the running module is {r}"));
            }
        }
        (!said.is_empty()).then(|| format!("host_build: {}", said.join("; ")))
    }
}

impl HostBuild {
    /// Decode the manifest and compare the running module with it
    /// ([`check_running_build`]). The comparison is made whether or not the
    /// row stands, so the report tells both.
    #[must_use]
    pub fn read(&self) -> HostBuildReading {
        let manifest = hex::decode(&self.manifest)
            .map_err(|_| "not_hex".to_owned())
            .and_then(|b| build_manifest::decode(&b).map_err(|e| e.token().to_owned()));
        let (running, refused) = match manifest {
            Ok(m) => (Some(check_running_build(&m)), None),
            Err(why) => (None, Some(why)),
        };
        HostBuildReading {
            stands: self.stands,
            standing: self.standing.clone(),
            row_id: self.row_id.clone(),
            running,
            refused,
        }
    }
}

static HELD: RwLock<Option<HostBuild>> = RwLock::new(None);

/// Give this process the host's build manifest, or take it back (`None`).
/// Every later attestation in the process reads Level 1 from it, unless its
/// request carries one of its own. A host calls it when it has read the
/// manifest's standing and again whenever that changes.
pub fn set_host_build(build: Option<HostBuild>) {
    *HELD.write().unwrap_or_else(PoisonError::into_inner) = build;
}

/// What [`set_host_build`] last gave this process.
#[must_use]
pub fn host_build() -> Option<HostBuild> {
    HELD.read().unwrap_or_else(PoisonError::into_inner).clone()
}

/// What the running module is, before any manifest is read.
struct Measured {
    module: Result<PathBuf, NotCheckedReason>,
    file_hash: Result<[u8; 32], NotCheckedReason>,
    code: Result<Code, NotCheckedReason>,
}

impl Measured {
    fn now() -> Self {
        let module = own_module();
        let file_hash = module.as_ref().map_err(|r| *r).and_then(|path| {
            std::fs::read(path)
                .map(|bytes| crate::binary_format::canonical_binary_hash(&bytes))
                .map_err(|_| NotCheckedReason::ModuleFileUnreadable)
        });
        Self {
            module,
            file_hash,
            code: own_code(),
        }
    }
}

/// What a file of other bytes says on this platform (module docs).
const FILE_DIFFERS: Compared = file_differs(cfg!(target_os = "ios"));

const fn file_differs(platform_rewrites_files: bool) -> Compared {
    if platform_rewrites_files {
        Compared::NotChecked(NotCheckedReason::ModuleFileRewrittenByPlatform)
    } else {
        Compared::Mismatched
    }
}

fn compare(manifest: &BinaryManifest, m: &Measured) -> RunningBuildReading {
    let file = match &m.file_hash {
        Ok(h) if bool::from(h.ct_eq(&manifest.binary_hash)) => Compared::Matched,
        Ok(_) => FILE_DIFFERS,
        Err(why) => Compared::NotChecked(*why),
    };
    let (code, functions_matched) = match (&manifest.functions, &m.code) {
        (None, _) => (
            Compared::NotChecked(NotCheckedReason::FunctionTableNotCarried),
            0,
        ),
        (Some(_), Err(why)) => (Compared::NotChecked(*why), 0),
        (Some(table), Ok(code)) => compare_functions(table, code),
    };
    let module = m.module.as_deref().ok();
    RunningBuildReading {
        verdict: verdict_of(file, code),
        file,
        code,
        project: manifest.project.clone(),
        version: manifest.version.clone(),
        target: manifest.target.clone(),
        running_target: crate::registry::current_target().to_owned(),
        module_path: module.map(|p| p.display().to_string()),
        embedded_in_host: module.map(crate::registry::is_embedded_in_host),
        measured_hash: m.file_hash.as_ref().ok().map(hex::encode),
        expected_hash: hex::encode(manifest.binary_hash),
        functions_listed: manifest.functions.as_ref().map(|t| t.len() as u64),
        functions_matched,
    }
}

/// Mapped code that may be read: `len` bytes from `base`.
struct Code {
    base: usize,
    len: usize,
}

impl Code {
    /// The `size` bytes at `offset`, where they lie inside the bounds and are
    /// readable.
    fn bytes(&self, offset: u64, size: u64) -> Option<&[u8]> {
        let (offset, size) = (usize::try_from(offset).ok()?, usize::try_from(size).ok()?);
        if size == 0 || offset.checked_add(size)? > self.len {
            return None;
        }
        let at = self.base.checked_add(offset)?;
        #[cfg(target_os = "windows")]
        if !crate::security::function_integrity::windows_range_readable(at, size) {
            return None;
        }
        // SAFETY: `[base, base + len)` is mapped readable for the life of the
        // module this code runs from (`own_code`), and `[at, at + size)` lies
        // inside it.
        Some(unsafe { std::slice::from_raw_parts(at as *const u8, size) })
    }
}

/// Every entry is read, whatever an earlier one gave. An empty table compares
/// nothing and is no match.
fn compare_functions(table: &[FunctionLeaf], code: &Code) -> (Compared, u64) {
    let mut matched: u64 = 0;
    for f in table {
        if let Some(b) = code.bytes(f.offset, f.size) {
            let d: [u8; 32] = Sha256::digest(b).into();
            matched += u64::from(bool::from(d.ct_eq(&f.hash)));
        }
    }
    if !table.is_empty() && matched == table.len() as u64 {
        (Compared::Matched, matched)
    } else {
        (Compared::Mismatched, matched)
    }
}

/// The file behind this module. On Linux and Android a mapping whose file is
/// gone from its path is told apart, since the name then leads to another
/// file or to none.
fn own_module() -> Result<PathBuf, NotCheckedReason> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
        let addr = crate::security::function_integrity::self_code_address();
        if mapping_is_deleted(&maps, addr) {
            return Err(NotCheckedReason::ModuleFileReplaced);
        }
    }
    crate::registry::self_module_path().ok_or(NotCheckedReason::ModuleFileNotFound)
}

/// Whether the mapping that holds `addr` is of a file the kernel marks as
/// removed from its path.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn mapping_is_deleted(maps: &str, addr: usize) -> bool {
    maps.lines().any(|line| {
        let Some((start, end)) = line
            .split_whitespace()
            .next()
            .and_then(|r| r.split_once('-'))
        else {
            return false;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            return false;
        };
        (start..end).contains(&addr) && line.trim_end().ends_with(" (deleted)")
    })
}

/// The executable segment that holds this code, from its first byte: the base
/// an ELF blob's offsets count from (`st_value - p_vaddr`).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn own_code() -> Result<Code, NotCheckedReason> {
    // `p_flags` of the ELF format; `libc` has no names for them on Android.
    const PF_X: u32 = 1;
    const PF_R: u32 = 4;

    struct Search {
        addr: usize,
        found: Option<Result<Code, NotCheckedReason>>,
    }

    unsafe extern "C" fn visit(
        info: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        data: *mut libc::c_void,
    ) -> libc::c_int {
        // SAFETY: `data` is the `Search` passed below, alive and not aliased
        // for the call; `info` is the loader's, valid for the callback.
        let (search, info) = unsafe { (&mut *data.cast::<Search>(), &*info) };
        if info.dlpi_phdr.is_null() {
            return 0;
        }
        // SAFETY: the loader gives `dlpi_phnum` headers at `dlpi_phdr`.
        let headers =
            unsafe { std::slice::from_raw_parts(info.dlpi_phdr, usize::from(info.dlpi_phnum)) };
        for h in headers {
            if h.p_type != libc::PT_LOAD || h.p_flags & PF_X == 0 {
                continue;
            }
            // Only the bytes that come from the file: the rest of a segment
            // is zero fill, which no function is.
            let base = (info.dlpi_addr as usize).wrapping_add(h.p_vaddr as usize);
            let len = h.p_filesz.min(h.p_memsz) as usize;
            if search.addr >= base && search.addr - base < len {
                search.found = Some(if h.p_flags & PF_R == 0 {
                    Err(NotCheckedReason::CodeNotReadable)
                } else {
                    Ok(Code { base, len })
                });
                return 1;
            }
        }
        0
    }

    let mut search = Search {
        addr: crate::security::function_integrity::self_code_address(),
        found: None,
    };
    // SAFETY: `visit` has the callback's signature, and `search` outlives the
    // call.
    unsafe {
        libc::dl_iterate_phdr(Some(visit), std::ptr::from_mut(&mut search).cast());
    }
    search.found.unwrap_or(Err(NotCheckedReason::CodeNotFound))
}

/// The module's image from its base: a PE blob's offsets are RVAs. Each read
/// is probed page by page ([`Code::bytes`]).
#[cfg(target_os = "windows")]
fn own_code() -> Result<Code, NotCheckedReason> {
    match crate::security::function_integrity::get_code_base_windows() {
        Some(m) if m.base != 0 && m.image_size > 0 => Ok(Code {
            base: m.base,
            len: m.image_size,
        }),
        _ => Err(NotCheckedReason::CodeNotFound),
    }
}

/// The image from its Mach-O header: a Mach-O blob's offsets count from
/// `__TEXT`, which begins there.
#[cfg(target_os = "macos")]
fn own_code() -> Result<Code, NotCheckedReason> {
    use crate::security::function_integrity::{get_code_base_macos, self_code_address};
    let addr = self_code_address();
    match get_code_base_macos() {
        // The lookup may fall back to a name: only the image that holds this
        // code is read.
        Some(m) if m.base != 0 && addr >= m.base && addr - m.base < m.image_size => Ok(Code {
            base: m.base,
            len: m.image_size,
        }),
        _ => Err(NotCheckedReason::CodeNotFound),
    }
}

#[cfg(target_os = "ios")]
fn own_code() -> Result<Code, NotCheckedReason> {
    Err(NotCheckedReason::CodeMovedByPlatform)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios"
)))]
fn own_code() -> Result<Code, NotCheckedReason> {
    Err(NotCheckedReason::CodeNotFound)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A manifest of this test binary listing one function: 16 bytes of this
    /// crate's own code.
    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    pub(crate) fn blob_of_this_module() -> Vec<u8> {
        let now = Measured::now();
        let code = now
            .code
            .as_ref()
            .unwrap_or_else(|r| panic!("{}", r.token()));
        let addr = crate::security::function_integrity::self_code_address();
        let offset = (addr - code.base) as u64;
        let hash = Sha256::digest(code.bytes(offset, 16).unwrap()).into();
        let m = manifest(
            now.file_hash.unwrap_or_else(|r| panic!("{}", r.token())),
            Some(vec![leaf("self", offset, 16, hash)]),
        );
        build_manifest::encode(&m).unwrap()
    }

    fn leaf(name: &str, offset: u64, size: u64, hash: [u8; 32]) -> FunctionLeaf {
        FunctionLeaf {
            name: name.to_owned(),
            offset,
            size,
            hash,
        }
    }

    fn manifest(binary_hash: [u8; 32], table: Option<Vec<FunctionLeaf>>) -> BinaryManifest {
        let inline = table.is_some();
        BinaryManifest::new(
            "ciris-server",
            "0.7.7",
            "x86_64-unknown-linux-gnu",
            binary_hash,
            table.unwrap_or_else(|| vec![leaf("f", 0, 1, [0; 32])]),
            inline,
            "ciris-manifest-tool/25.2.0",
        )
        .unwrap()
    }

    #[test]
    fn a_refutation_outranks_a_gap_and_a_gap_is_never_a_pass() {
        use Compared::{Matched, Mismatched};
        let gap = Compared::NotChecked(NotCheckedReason::CodeNotFound);
        for (file, code, want) in [
            (Matched, Matched, BuildVerdict::Equal),
            (Matched, Mismatched, BuildVerdict::NotEqual),
            (Mismatched, Matched, BuildVerdict::NotEqual),
            (Mismatched, Mismatched, BuildVerdict::NotEqual),
            (Mismatched, gap, BuildVerdict::NotEqual),
            (gap, Mismatched, BuildVerdict::NotEqual),
            (Matched, gap, BuildVerdict::NotChecked),
            (gap, Matched, BuildVerdict::NotChecked),
            (gap, gap, BuildVerdict::NotChecked),
        ] {
            assert_eq!(verdict_of(file, code), want, "{file:?} {code:?}");
        }
    }

    /// Where the platform rewrites installed files a difference is no
    /// refutation, and no pass either.
    #[test]
    fn a_file_the_platform_rewrites_is_not_checked() {
        assert_eq!(file_differs(false), Compared::Mismatched);
        let gap = file_differs(true);
        assert_eq!(gap.token(), "not_checked:module_file_rewritten_by_platform");
        let moved = Compared::NotChecked(NotCheckedReason::CodeMovedByPlatform);
        assert_eq!(verdict_of(gap, moved), BuildVerdict::NotChecked);
    }

    #[test]
    fn a_removed_file_is_told_from_the_mapping_that_holds_the_address() {
        let maps = "\
1000-2000 r--p 00000000 fd:01 9 /opt/a b/_native.abi3.so (deleted)
2000-5000 r-xp 00001000 fd:01 9 /opt/a b/_native.abi3.so (deleted)
8000-9000 r-xp 00000000 fd:01 7 /usr/lib/libc.so.6
a000-b000 r-xp 00000000 00:00 0
c000-d000 r-xp 00000000 fd:01 8 /opt/(deleted)/lib.so
";
        for (addr, want) in [
            (0x2000, true),
            (0x4fff, true),
            (0x5000, false),
            (0x8000, false),
            (0xa000, false),
            (0xc000, false),
            (0x0, false),
        ] {
            assert_eq!(mapping_is_deleted(maps, addr), want, "{addr:x}");
        }
    }

    #[test]
    fn nothing_is_read_outside_the_bounds() {
        let held = [7u8; 64];
        let code = Code {
            base: held.as_ptr() as usize,
            len: held.len(),
        };
        assert_eq!(code.bytes(0, 64), Some(&held[..]));
        assert_eq!(code.bytes(63, 1), Some(&held[..1]));
        for (offset, size) in [
            (0, 65),
            (64, 1),
            (63, 2),
            (0, 0),
            (u64::MAX, 1),
            (1, u64::MAX),
            (u64::MAX, u64::MAX),
        ] {
            assert_eq!(code.bytes(offset, size), None, "{offset} {size}");
        }
    }

    #[test]
    fn every_function_must_match_and_an_empty_table_is_no_match() {
        let held: Vec<u8> = (0..64).collect();
        let code = Code {
            base: held.as_ptr() as usize,
            len: held.len(),
        };
        let h = |r: std::ops::Range<usize>| <[u8; 32]>::from(Sha256::digest(&held[r]));
        let good = vec![leaf("a", 0, 16, h(0..16)), leaf("b", 16, 48, h(16..64))];
        assert_eq!(compare_functions(&good, &code), (Compared::Matched, 2));
        let mut other = good.clone();
        other[0].hash[31] ^= 1;
        assert_eq!(compare_functions(&other, &code), (Compared::Mismatched, 1));
        let mut outside = good;
        outside[1].size = 49;
        assert_eq!(
            compare_functions(&outside, &code),
            (Compared::Mismatched, 1)
        );
        assert_eq!(compare_functions(&[], &code), (Compared::Mismatched, 0));
    }

    #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
    #[test]
    fn this_code_against_a_blob_of_itself() {
        let addr = crate::security::function_integrity::self_code_address();
        let now = Measured::now();
        let code = now
            .code
            .as_ref()
            .unwrap_or_else(|r| panic!("{}", r.token()));
        assert!(addr >= code.base && addr - code.base < code.len);
        let offset = (addr - code.base) as u64;
        let bytes = code.bytes(offset, 16).unwrap();
        let f = leaf("self", offset, 16, Sha256::digest(bytes).into());

        let path = now
            .module
            .clone()
            .unwrap_or_else(|r| panic!("{}", r.token()));
        let hash = now.file_hash.unwrap_or_else(|r| panic!("{}", r.token()));

        let r = compare(&manifest(hash, Some(vec![f.clone()])), &now);
        assert_eq!(r.verdict, BuildVerdict::Equal, "{r}");
        assert_eq!(r.token(), "equal");
        assert_eq!((r.functions_listed, r.functions_matched), (Some(1), 1));
        assert_eq!(r.measured_hash, Some(hex::encode(hash)));
        assert_eq!(r.module_path, Some(path.display().to_string()));
        assert_eq!(r.embedded_in_host, Some(true), "a test binary is a host");
        assert_eq!(r.running_target, crate::registry::current_target());
        assert_eq!(
            r.to_string(),
            "equal: file matched; code matched (1 of 1 functions match)"
        );

        // Another file.
        let mut other = hash;
        other[0] ^= 1;
        let r = compare(&manifest(other, Some(vec![f.clone()])), &now);
        assert_eq!(r.verdict, BuildVerdict::NotEqual);
        assert_eq!((r.file, r.code), (Compared::Mismatched, Compared::Matched));

        // Another function, and one past the mapped code.
        let mut g = f.clone();
        g.name = "other".to_owned();
        g.hash[0] ^= 1;
        let far = leaf("far", u64::MAX - 8, 4, [0; 32]);
        let r = compare(&manifest(hash, Some(vec![f, far, g])), &now);
        assert_eq!(r.verdict, BuildVerdict::NotEqual);
        assert_eq!((r.file, r.code), (Compared::Matched, Compared::Mismatched));
        assert_eq!((r.functions_listed, r.functions_matched), (Some(3), 1));

        // The root alone: the file matches and the code was not compared.
        let r = compare(&manifest(hash, None), &now);
        assert_eq!(r.verdict, BuildVerdict::NotChecked);
        assert_eq!(r.token(), "not_checked:function_table_not_carried");
        assert_eq!(r.functions_listed, None);
        assert_eq!(
            r.to_string(),
            "not checked: file matched; code not_checked:function_table_not_carried"
        );
    }

    #[test]
    fn the_reading_as_json() {
        let r = RunningBuildReading {
            verdict: BuildVerdict::NotChecked,
            file: Compared::NotChecked(NotCheckedReason::ModuleFileNotFound),
            code: Compared::Matched,
            project: "ciris-server".into(),
            version: "0.7.7".into(),
            target: "t".into(),
            running_target: "t".into(),
            module_path: None,
            embedded_in_host: None,
            measured_hash: None,
            expected_hash: "ab".repeat(32),
            functions_listed: Some(2),
            functions_matched: 2,
        };
        assert_eq!(r.token(), "not_checked:module_file_not_found");
        let j = serde_json::to_value(&r).unwrap();
        assert_eq!(
            j,
            serde_json::json!({
                "verdict": "not_checked",
                "file": {"not_checked": "module_file_not_found"},
                "code": "matched",
                "project": "ciris-server",
                "version": "0.7.7",
                "target": "t",
                "running_target": "t",
                "module_path": null,
                "embedded_in_host": null,
                "measured_hash": null,
                "expected_hash": "ab".repeat(32),
                "functions_listed": 2,
                "functions_matched": 2,
            })
        );
        assert_eq!(serde_json::from_value::<RunningBuildReading>(j).unwrap(), r);
    }
}
