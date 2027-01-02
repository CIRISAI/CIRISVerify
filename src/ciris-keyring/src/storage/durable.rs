//! The durable store of FSD-009 §5.2, shared by every file-backed tier.
//!
//! A write returns only when the new bytes are on stable storage:
//!
//! 1. write a new file beside the old one and flush it to stable storage;
//! 2. rename it over the old one;
//! 3. flush the directory.
//!
//! After a stop, the file holds the old bytes whole or the new bytes whole.
//!
//! "Flush" is `fsync` on Linux, Android and the other Unix systems,
//! `fcntl(F_FULLFSYNC)` on macOS and iOS, and `FlushFileBuffers` on Windows,
//! where the rename is `MoveFileExW` with `MOVEFILE_WRITE_THROUGH` and step 3
//! is that write-through rename.
//!
//! A storage whose flush calls are refused does not keep the promise, and
//! [`probe`] finds it: it runs the same steps on a file of its own. A medium
//! that answers a flush without making the bytes stable (a volatile write
//! cache that ignores the flush, `tmpfs`, a filesystem layer that drops
//! `fsync`) is not found by the probe.
//!
//! The tiers' `store` is unchanged. This module is reached through
//! `SecureBlobStorage::store_durable` and `check_durable`, and by the import of
//! the signing key on Apple systems.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The suffix of the file a durable write makes beside the file it replaces.
pub(crate) const TEMP_SUFFIX: &str = ".tmp";

/// The prefix of [`probe`]'s own file.
pub(crate) const PROBE_PREFIX: &str = ".ciris-durable-probe-";

/// The file a durable write of `path` writes first: `path` with
/// [`TEMP_SUFFIX`] after its file name, in the same directory.
pub(crate) fn temp_path(path: &Path) -> io::Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a path with no file name"))?;
    let mut temp = name.to_os_string();
    temp.push(TEMP_SUFFIX);
    Ok(path.with_file_name(temp))
}

/// The directory `path` is in.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// How a write stopped short.
enum Halt {
    /// An error: the temporary file is removed before the write returns.
    Failed(io::Error),
    /// A stop injected by a test: the disk is left as the stop left it.
    #[cfg(test)]
    Stopped(io::Error),
}

impl Halt {
    fn into_io(self) -> io::Error {
        match self {
            Self::Failed(e) => e,
            #[cfg(test)]
            Self::Stopped(e) => e,
        }
    }
}

/// Write `data` to `path` durably (FSD-009 §5.2). When this returns `Ok`, the
/// new bytes are on stable storage and no temporary file is left; when it
/// returns an error, the temporary file is gone and `path` holds the old bytes
/// whole, or (when only the directory flush failed) the new bytes whole, not
/// yet known to be stable.
pub(crate) fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let temp = temp_path(path)?;
    match write_steps(&temp, path, parent_dir(path), data) {
        Ok(()) => Ok(()),
        Err(halt) => {
            if matches!(halt, Halt::Failed(_)) {
                let _ = std::fs::remove_file(&temp);
            }
            Err(halt.into_io())
        },
    }
}

/// The file a private write of `path` writes first: the name of `path`, this
/// process's id, a count of its own and [`TEMP_SUFFIX`], in the same
/// directory. No two writers share one, in one process or in several: with a
/// shared name, one writer truncated the other's file and the second rename
/// found none.
fn private_temp_path(path: &Path) -> io::Result<PathBuf> {
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "a path with no file name"))?;
    let mut temp = name.to_os_string();
    temp.push(format!(
        ".{}-{}",
        std::process::id(),
        WRITES.fetch_add(1, Ordering::Relaxed)
    ));
    temp.push(TEMP_SUFFIX);
    Ok(path.with_file_name(temp))
}

/// What [`create_private`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Created {
    /// The file is this call's bytes.
    New,
    /// A file of that name was there first. Its bytes stand, and this call's
    /// are written nowhere.
    Existing,
}

/// Create a secret file that only its owner can read, where no file of that
/// name exists. Of several creators of one path, in one process or in
/// several, one creates the file and the others find it: a key is minted
/// once, and no creator is left holding a key the file does not.
///
/// The bytes go to a file of this call's own beside `path` (mode 0600 on
/// Unix) and are published by a hard link, which the system refuses where
/// `path` exists. So the file appears whole or not at all, and is never
/// replaced.
///
/// Where the system makes no hard links (a filesystem without them, or a
/// policy that refuses them, as for an Android app's files) the file is
/// renamed into place. Creators in one process take turns, so there too
/// nothing is replaced; two processes that create one path in the same
/// instant on such a system can still both read [`Created::New`].
///
/// # Errors
/// The I/O error of the step that failed. The call's own file is removed.
pub(crate) fn create_private(path: &Path, data: &[u8]) -> io::Result<Created> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if path.symlink_metadata().is_ok() {
        return Ok(Created::Existing);
    }
    let temp = private_temp_path(path)?;
    let steps = || -> io::Result<Created> {
        let mut file = create_temp(&temp)?;
        file.write_all(data)?;
        let _ = flush(&file);
        drop(file);
        match std::fs::hard_link(&temp, path) {
            Ok(()) => Ok(Created::New),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(Created::Existing),
            Err(_) if path.symlink_metadata().is_ok() => Ok(Created::Existing),
            Err(_) => rename_private(&temp, path).map(|()| Created::New),
        }
    };
    let out = steps();
    let _ = std::fs::remove_file(&temp);
    out
}

/// The suffix of the file a [`mint_turn`] locks.
pub(crate) const MINT_SUFFIX: &str = ".mint";

/// A turn at minting one secret, held from the look that finds it absent
/// until it is stored. Dropping it ends the turn.
pub(crate) struct MintTurn {
    _process: std::sync::MutexGuard<'static, ()>,
    _file: Option<File>,
}

/// Take a turn at minting the secret `name` kept under `dir`. Of several
/// minters of one secret, in one process or in several, one finds it absent
/// and mints it, and the others, each taking its turn after, find it stored:
/// a secret is minted once, and no caller is left holding one the store does
/// not. A caller looks for the secret again once it holds the turn.
///
/// The turn is an exclusive lock on a file of its own in `dir`,
/// `.{name}.mint` (mode 0600 on Unix), held until the turn is dropped. The
/// file is left in place: removing it would let a waiter and a newcomer each
/// lock a different file of that name. The lock orders the callers of this
/// function, which is every minter of that secret in this crate; it stops no
/// other program. Minters in one process also take turns, so where the
/// system has no file locks they are still ordered, and two processes there
/// are not.
///
/// # Errors
/// The I/O error of making `dir`, of opening the file, or of a lock the
/// system refused for a reason other than having none.
pub(crate) fn mint_turn(dir: &Path, name: &str) -> io::Result<MintTurn> {
    static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let process = TURN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    std::fs::create_dir_all(dir)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(dir.join(format!(".{name}{MINT_SUFFIX}")))?;
    let file = match file.lock() {
        Ok(()) => Some(file),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => None,
        Err(e) => return Err(e),
    };
    Ok(MintTurn {
        _process: process,
        _file: file,
    })
}

/// Write a secret file that only its owner can read, by a temporary file and
/// a rename, without the promise of [`write`]. It replaces a file of that
/// name: a caller that mints a key uses [`create_private`].
///
/// The temporary file is this call's own and is created with mode 0600 on
/// Unix, so the bytes are at no moment readable by another user, and the
/// rename leaves either the old file or the new one. Writers of one path at
/// once each succeed, and the file holds one writer's bytes whole. The file is flushed
/// where the system allows it; a refused flush is not an error here (callers
/// that need the bytes stable use [`write`]).
///
/// # Errors
/// The I/O error of the step that failed. The temporary file is removed.
pub(crate) fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let temp = private_temp_path(path)?;
    let steps = || -> io::Result<()> {
        let mut file = create_temp(&temp)?;
        file.write_all(data)?;
        let _ = flush(&file);
        drop(file);
        rename_private(&temp, path)
    };
    steps().inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

/// [`write_private`], and into the file that is there where no other can take
/// its place: a file mounted into a container on its own, which the system
/// renames nothing over, or one in a directory this process may not write to.
///
/// Written in place, the file is not whole for a moment, and keeps its mode
/// and its owner. So this is for a file of a few bytes, and only after the
/// rename was refused for the place's sake. A full disk is no such reason: the
/// bytes that are there stay.
///
/// # Errors
/// That of [`write_private`], where the file cannot be written in place either.
pub(crate) fn replace_private(path: &Path, data: &[u8]) -> io::Result<()> {
    write_private(path, data).or_else(|refused| {
        let for_the_place = matches!(
            refused.kind(),
            io::ErrorKind::ResourceBusy
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::ReadOnlyFilesystem
        );
        if !for_the_place || !std::fs::metadata(path).is_ok_and(|m| m.is_file()) {
            return Err(refused);
        }
        let Ok(mut file) = OpenOptions::new().write(true).open(path) else {
            return Err(refused);
        };
        file.write_all(data)?;
        file.set_len(data.len() as u64)?;
        let _ = flush(&file);
        Ok(())
    })
}

/// Rename `from` over `to` for a private write, which promises no flush.
///
/// On Windows a rename is refused for an instant though nothing is wrong
/// with either file: onto a name that another writer is replacing ("access
/// is denied"), or while another program, a virus scanner for one, has one of
/// the two files open ("the file is in use", "a lock is held"). It is tried
/// again until two seconds have passed since the first try, by the clock and
/// not by a count of tries (a try costs some ten milliseconds on a busy
/// machine), so writers of one path take their turn and none fails for the
/// other's sake. A refusal that lasts is returned.
fn rename_private(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        const WAIT: std::time::Duration = std::time::Duration::from_secs(2);
        /// `ERROR_SHARING_VIOLATION` and `ERROR_LOCK_VIOLATION`, which have
        /// no [`io::ErrorKind`] of their own.
        const IN_USE: [i32; 2] = [32, 33];
        let passes = |e: &io::Error| {
            e.kind() == io::ErrorKind::PermissionDenied
                || e.raw_os_error().is_some_and(|code| IN_USE.contains(&code))
        };
        let first_try = std::time::Instant::now();
        loop {
            match std::fs::rename(from, to) {
                Err(e) if passes(&e) && first_try.elapsed() < WAIT => {
                    std::thread::sleep(std::time::Duration::from_millis(2));
                },
                other => return other,
            }
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

fn write_steps(temp: &Path, path: &Path, dir: &Path, data: &[u8]) -> Result<(), Halt> {
    fault::point(fault::Point::Create, None)?;
    let mut file = create_temp(temp).map_err(Halt::Failed)?;
    fault::point(fault::Point::Write, Some((&mut file, data)))?;
    file.write_all(data).map_err(Halt::Failed)?;
    fault::point(fault::Point::FlushFile, None)?;
    flush(&file).map_err(Halt::Failed)?;
    drop(file);
    fault::point(fault::Point::Rename, None)?;
    rename(temp, path).map_err(Halt::Failed)?;
    fault::point(fault::Point::FlushDir, None)?;
    flush_dir(dir).map_err(Halt::Failed)?;
    Ok(())
}

/// Create (or truncate) the temporary file, readable by its owner alone on
/// Unix.
fn create_temp(temp: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(temp)
}

/// Flush a file to stable storage: `fcntl(F_FULLFSYNC)` on macOS and iOS.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn flush(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `fcntl` on a descriptor this `File` owns and keeps open for the
    // length of the call; F_FULLFSYNC takes no argument.
    let r = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
    if r == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Flush a file to stable storage: `fsync` on Linux, Android and the other
/// Unix systems, `FlushFileBuffers` on Windows (`File::sync_all` is each).
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn flush(file: &File) -> io::Result<()> {
    file.sync_all()
}

/// Rename `from` over `to`.
#[cfg(not(windows))]
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    std::fs::rename(from, to)
}

/// Rename `from` over `to` with `MoveFileExW(MOVEFILE_REPLACE_EXISTING |
/// MOVEFILE_WRITE_THROUGH)`: the call returns when the move is flushed.
#[cfg(windows)]
fn rename(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use winapi::um::winbase::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
    let (from, to) = (wide(from), wide(to));
    // SAFETY: two NUL-terminated UTF-16 strings that outlive the call.
    let ok = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Flush a directory, so the names in it (a rename, a new file, a removal) are
/// on stable storage.
#[cfg(unix)]
pub(crate) fn flush_dir(dir: &Path) -> io::Result<()> {
    #[cfg(all(test, feature = "link"))]
    fault::dir_flushed(dir);
    let d = File::open(dir)?;
    flush(&d)
}

/// On Windows the rename is write-through, which is the directory's flush
/// (FSD-009 §5.2). A removal, and a new directory's entry in its parent, are
/// not flushed: [`FLUSHES_DIRECTORIES`] is `false` there, and the slot reports
/// it.
#[cfg(windows)]
pub(crate) fn flush_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// No flush is known on this system, so nothing here keeps the promise.
#[cfg(not(any(unix, windows)))]
pub(crate) fn flush_dir(_dir: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no directory flush on this system",
    ))
}

/// Whether [`flush_dir`] flushes a directory's entries: on Unix. On Windows
/// it stands in for the write-through rename alone, so a removal or a new
/// directory is not flushed; elsewhere it refuses.
#[cfg(feature = "link")]
pub(crate) const FLUSHES_DIRECTORIES: bool = cfg!(unix);

/// Flush `dir` after files in it were removed, so the removal is on stable
/// storage. The slot's removal calls this, and a test can refuse it
/// ([`fault::Point::RemovalFlush`]).
#[cfg(feature = "link")]
pub(crate) fn flush_removal(dir: &Path) -> io::Result<()> {
    fault::point(fault::Point::RemovalFlush, None).map_err(Halt::into_io)?;
    flush_dir(dir)
}

/// Flush a file that is already written, if it is there: a tier's master key
/// or seal file, which a durable blob is useless without. Absent, it is not
/// this storage's to keep (the master came from the caller), and nothing is
/// done. The directory entry is flushed by the blob write that follows, which
/// is in the same directory.
pub(crate) fn flush_existing(path: &Path) -> io::Result<()> {
    // `FlushFileBuffers` needs write access; fsync and F_FULLFSYNC do not.
    let opened = if cfg!(windows) {
        OpenOptions::new().write(true).open(path)
    } else {
        File::open(path)
    };
    match opened {
        Ok(file) => flush(&file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Whether durable writes keep their promise in `dir`: a file of the probe's
/// own is written by [`write`], read back, removed and the directory flushed.
/// Any step refused is an error. No file is left.
pub(crate) fn probe(dir: &Path) -> io::Result<()> {
    static PROBES: AtomicU64 = AtomicU64::new(0);
    const BYTES: &[u8] = b"ciris durable probe";
    let path = dir.join(format!(
        "{PROBE_PREFIX}{}-{}",
        std::process::id(),
        PROBES.fetch_add(1, Ordering::Relaxed)
    ));
    let written = write(&path, BYTES);
    let back = written.and_then(|()| std::fs::read(&path));
    let removed = std::fs::remove_file(&path);
    let back = back?;
    if let Err(e) = removed {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e);
        }
    }
    flush_dir(dir)?;
    if back != BYTES {
        return Err(io::Error::other("the probe read back other bytes"));
    }
    Ok(())
}

/// Fault injection for the slot's tests: a stop or a failure at one point of
/// a durable write. Nothing outside `cfg(test)`.
pub(crate) mod fault {
    use super::Halt;
    #[cfg(not(test))]
    use std::fs::File;

    /// The points of a durable write, in order, and the directory's flush
    /// after a removal.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Point {
        /// Before the temporary file is created.
        Create,
        /// While the temporary file is written: a stop leaves half the bytes.
        Write,
        /// Written, before its flush.
        FlushFile,
        /// Flushed, before the rename.
        Rename,
        /// Renamed, before the directory's flush.
        FlushDir,
        /// Not a point of a write: files were removed, before the directory's
        /// flush ([`super::flush_removal`]).
        #[cfg(feature = "link")]
        RemovalFlush,
    }

    #[cfg(not(test))]
    #[inline]
    pub(super) fn point(_at: Point, _file: Option<(&mut File, &[u8])>) -> Result<(), Halt> {
        Ok(())
    }

    #[cfg(test)]
    pub(crate) use armed::*;

    #[cfg(test)]
    mod armed {
        use super::{Halt, Point};
        use std::cell::Cell;
        use std::fs::File;
        use std::io::{self, Write};

        /// What happens at the point.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Kind {
            /// The process stops: the write returns and leaves the disk as
            /// it is at that point.
            Stop,
            /// An I/O error: the write cleans up and returns it.
            Fail,
        }

        #[derive(Clone, Copy)]
        struct Plan {
            at: Point,
            kind: Kind,
            /// Writes that pass the point before it fires.
            skip: u32,
            /// Fires at every write after that, not once.
            every: bool,
        }

        thread_local! {
            static PLAN: Cell<Option<Plan>> = const { Cell::new(None) };
        }

        /// Fire `kind` at `at` in the next durable write on this thread that
        /// reaches it.
        pub(crate) fn arm(at: Point, kind: Kind) {
            PLAN.with(|p| {
                p.set(Some(Plan {
                    at,
                    kind,
                    skip: 0,
                    every: false,
                }))
            });
        }

        /// Fire `kind` at `at` in the durable write on this thread that
        /// reaches it after `skip` others have passed it.
        #[cfg(feature = "link")]
        pub(crate) fn arm_after(skip: u32, at: Point, kind: Kind) {
            PLAN.with(|p| {
                p.set(Some(Plan {
                    at,
                    kind,
                    skip,
                    every: false,
                }))
            });
        }

        /// Fire `kind` at `at` in every durable write on this thread.
        #[cfg(feature = "link")]
        pub(crate) fn arm_every(at: Point, kind: Kind) {
            PLAN.with(|p| {
                p.set(Some(Plan {
                    at,
                    kind,
                    skip: 0,
                    every: true,
                }))
            });
        }

        /// Clear the plan.
        pub(crate) fn disarm() {
            PLAN.with(|p| p.set(None));
        }

        #[cfg(all(unix, feature = "link"))]
        thread_local! {
            static FLUSHED: std::cell::RefCell<Option<Vec<std::path::PathBuf>>> =
                const { std::cell::RefCell::new(None) };
        }

        /// Record each directory `flush_dir` flushes on this thread, until
        /// [`flushed_dirs`].
        #[cfg(all(unix, feature = "link"))]
        pub(crate) fn record_dir_flushes() {
            FLUSHED.with(|f| *f.borrow_mut() = Some(Vec::new()));
        }

        /// The directories flushed on this thread since
        /// [`record_dir_flushes`], in order. Recording stops.
        #[cfg(all(unix, feature = "link"))]
        pub(crate) fn flushed_dirs() -> Vec<std::path::PathBuf> {
            FLUSHED.with(|f| f.borrow_mut().take().unwrap_or_default())
        }

        #[cfg(all(unix, feature = "link"))]
        pub(in crate::storage::durable) fn dir_flushed(dir: &std::path::Path) {
            FLUSHED.with(|f| {
                if let Some(v) = f.borrow_mut().as_mut() {
                    v.push(dir.to_path_buf());
                }
            });
        }

        pub(in crate::storage::durable) fn point(
            at: Point,
            file: Option<(&mut File, &[u8])>,
        ) -> Result<(), Halt> {
            let Some(mut plan) = PLAN.with(Cell::get) else {
                return Ok(());
            };
            if plan.at != at {
                return Ok(());
            }
            if plan.skip > 0 {
                plan.skip -= 1;
                PLAN.with(|p| p.set(Some(plan)));
                return Ok(());
            }
            if !plan.every {
                disarm();
            }
            let e = io::Error::other(format!("injected {:?} at {at:?}", plan.kind));
            match plan.kind {
                Kind::Fail => Err(Halt::Failed(e)),
                Kind::Stop => {
                    if let Some((f, data)) = file {
                        let half = data.len() / 2;
                        let _ = f.write_all(&data[..half]);
                    }
                    Err(Halt::Stopped(e))
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names in `dir` that end as a temporary file does.
    fn temporary_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(TEMP_SUFFIX))
            .collect()
    }

    /// A private file is created once: a second creator finds it and
    /// replaces nothing.
    #[test]
    fn a_private_file_is_created_once_and_never_replaced() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("a.key");
        assert_eq!(create_private(&path, b"first").unwrap(), Created::New);
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(create_private(&path, b"second").unwrap(), Created::Existing);
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert_eq!(temporary_files(dir.path()), Vec::<String>::new());
    }

    /// Of several threads that create one path at once, one creates the file
    /// and the others find it: the file holds that one's bytes.
    #[test]
    fn of_several_threads_one_creates_the_file() {
        const CALLERS: u8 = 16;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("a.key");
        let start = std::sync::Barrier::new(usize::from(CALLERS));
        let outcomes: Vec<(u8, Created)> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..CALLERS)
                .map(|i| {
                    let (path, start) = (&path, &start);
                    s.spawn(move || {
                        start.wait();
                        (i, create_private(path, &[i; 32]).unwrap())
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let new: Vec<u8> = outcomes
            .iter()
            .filter(|(_, c)| *c == Created::New)
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(new.len(), 1, "exactly one creator: {outcomes:?}");
        assert_eq!(std::fs::read(&path).unwrap(), [new[0]; 32]);
        assert_eq!(temporary_files(dir.path()), Vec::<String>::new());
    }

    /// Writers of one path do not share a temporary file: each write lands
    /// whole, none fails, and none is left behind. With a shared name one
    /// writer truncated the other's file and the second rename found none.
    #[test]
    fn writers_of_one_path_each_write_whole() {
        const WRITERS: u8 = 12;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("a.blob");
        let start = std::sync::Barrier::new(usize::from(WRITERS));
        std::thread::scope(|s| {
            for i in 0..WRITERS {
                let (path, start) = (&path, &start);
                s.spawn(move || {
                    start.wait();
                    for _ in 0..25 {
                        write_private(path, &[i; 4096]).unwrap();
                        let seen = match std::fs::read(path) {
                            Ok(seen) => seen,
                            // Windows can refuse to open a name in the
                            // instant it is replaced; the write is what
                            // this test is about.
                            #[cfg(windows)]
                            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
                            Err(e) => panic!("read: {e}"),
                        };
                        assert_eq!(seen.len(), 4096, "a reader sees a whole file");
                        assert!(seen.iter().all(|b| *b == seen[0]), "of one writer");
                    }
                });
            }
        });
        assert_eq!(temporary_files(dir.path()), Vec::<String>::new());
    }

    /// A private write that cannot land fails with the system's error, leaves
    /// no temporary file, and leaves what is under the name as it was. On
    /// Windows this goes through every retry of the rename.
    #[test]
    fn a_private_write_that_cannot_land_leaves_no_temporary_file() {
        let dir = tempfile::TempDir::new().unwrap();
        // A name that cannot be replaced by a file: a directory that is not empty.
        let path = dir.path().join("a.blob");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("kept"), b"kept").unwrap();

        assert!(write_private(&path, b"new").is_err());
        assert_eq!(temporary_files(dir.path()), Vec::<String>::new());
        assert_eq!(std::fs::read(path.join("kept")).unwrap(), b"kept");
    }

    /// The name of the environment variable that turns
    /// [`a_child_creates_the_file_it_is_told_to`] into a creator.
    const CHILD_PATH: &str = "CIRIS_DURABLE_TEST_CHILD_PATH";

    /// A creator in a process of its own, for
    /// [`of_several_processes_one_creates_the_file`]: it waits for the file
    /// `<path>.go`, creates `path` with bytes of its own and prints what it
    /// found. Run on its own it does nothing.
    #[test]
    fn a_child_creates_the_file_it_is_told_to() {
        let Some(path) = std::env::var_os(CHILD_PATH) else {
            return;
        };
        let path = PathBuf::from(path);
        let mut go = path.clone().into_os_string();
        go.push(".go");
        let go = PathBuf::from(go);
        let waited = std::time::Instant::now();
        while !go.exists() {
            assert!(waited.elapsed().as_secs() < 30, "no start signal");
            std::thread::yield_now();
        }
        let mine = [u8::try_from(std::process::id() % 251).unwrap(); 32];
        let found = match create_private(&path, &mine).unwrap() {
            Created::New => "new",
            Created::Existing => "existing",
        };
        println!("CHILD {found} {}", mine[0]);
    }

    /// Of several processes that create one path at once, one creates the
    /// file and the others find it: two programs that start on a fresh home
    /// in the same instant end with one key.
    #[test]
    fn of_several_processes_one_creates_the_file() {
        const CHILDREN: usize = 6;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("a.key");
        let children: Vec<_> = (0..CHILDREN)
            .map(|_| {
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "storage::durable::tests::a_child_creates_the_file_it_is_told_to",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(CHILD_PATH, &path)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        // Let every child reach its wait, then start them together.
        std::thread::sleep(std::time::Duration::from_millis(1500));
        let mut go = path.clone().into_os_string();
        go.push(".go");
        std::fs::write(PathBuf::from(go), b"").unwrap();

        let mut new = vec![];
        let mut existing = 0;
        for child in children {
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success(), "a child failed");
            let text = String::from_utf8_lossy(&out.stdout);
            let line = text
                .lines()
                .find_map(|l| l.split("CHILD ").nth(1))
                .unwrap_or_else(|| panic!("a child said nothing: {text}"));
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (Some("new"), Some(b)) => new.push(b.parse::<u8>().unwrap()),
                (Some("existing"), Some(_)) => existing += 1,
                other => panic!("a child said {other:?}"),
            }
        }
        assert_eq!(new.len(), 1, "exactly one process creates the file");
        assert_eq!(existing, CHILDREN - 1);
        assert_eq!(std::fs::read(&path).unwrap(), [new[0]; 32]);
        assert_eq!(temporary_files(dir.path()), Vec::<String>::new());
    }

    /// Minters of one secret take turns: each looks for the file once it
    /// holds the turn, so of several threads one writes it. The turn's own
    /// file is left in place, readable by its owner alone.
    #[test]
    fn minters_of_one_secret_take_turns() {
        const CALLERS: u8 = 16;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("a.seed");
        let start = std::sync::Barrier::new(usize::from(CALLERS));
        let minted: Vec<bool> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..CALLERS)
                .map(|i| {
                    let (dir, path, start) = (dir.path(), &path, &start);
                    s.spawn(move || {
                        start.wait();
                        let _turn = mint_turn(dir, "a.seed").unwrap();
                        if path.exists() {
                            return false;
                        }
                        // A window in which a second minter would look too.
                        std::thread::yield_now();
                        std::fs::write(path, [i; 32]).unwrap();
                        true
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(minted.iter().filter(|m| **m).count(), 1, "{minted:?}");
        let lock = dir.path().join(format!(".a.seed{MINT_SUFFIX}"));
        assert!(lock.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&lock).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A turn is exclusive while it is held and free once it is dropped: a
    /// second lock on the turn's file is refused, then taken.
    #[test]
    fn a_turn_keeps_another_handle_out_until_it_is_dropped() {
        let dir = tempfile::TempDir::new().unwrap();
        let turn = mint_turn(dir.path(), "a.seed").unwrap();
        let other = OpenOptions::new()
            .write(true)
            .open(dir.path().join(format!(".a.seed{MINT_SUFFIX}")))
            .unwrap();
        if turn._file.is_some() {
            assert!(matches!(
                other.try_lock(),
                Err(std::fs::TryLockError::WouldBlock)
            ));
        }
        drop(turn);
        other.try_lock().unwrap();
    }

    #[test]
    fn a_write_leaves_the_new_bytes_and_no_temporary_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("a.blob");
        write(&path, b"old").unwrap();
        write(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert!(!temp_path(&path).unwrap().exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    /// A stop at each point leaves the old bytes whole or the new bytes whole;
    /// a failure at each point leaves no temporary file.
    #[test]
    fn a_stop_or_a_failure_at_each_point() {
        use fault::{Kind, Point};
        for at in [
            Point::Create,
            Point::Write,
            Point::FlushFile,
            Point::Rename,
            Point::FlushDir,
        ] {
            for kind in [Kind::Stop, Kind::Fail] {
                let dir = tempfile::TempDir::new().unwrap();
                let path = dir.path().join("a.blob");
                write(&path, b"the old bytes").unwrap();
                fault::arm(at, kind);
                assert!(
                    write(&path, b"the new bytes, longer").is_err(),
                    "{at:?} {kind:?}"
                );
                fault::disarm();
                let now = std::fs::read(&path).unwrap();
                if at == Point::FlushDir {
                    assert_eq!(now, b"the new bytes, longer", "{at:?} {kind:?}");
                } else {
                    assert_eq!(now, b"the old bytes", "{at:?} {kind:?}");
                }
                if kind == Kind::Fail {
                    assert!(!temp_path(&path).unwrap().exists(), "{at:?}");
                }
            }
        }
    }

    #[test]
    fn the_probe_passes_here_and_leaves_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        probe(dir.path()).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn the_probe_fails_where_a_flush_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        fault::arm(fault::Point::FlushDir, fault::Kind::Fail);
        assert!(probe(dir.path()).is_err());
        fault::disarm();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[cfg(feature = "link")]
    #[test]
    fn a_flush_after_a_removal_can_be_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        flush_removal(dir.path()).unwrap();
        fault::arm(fault::Point::RemovalFlush, fault::Kind::Fail);
        assert!(flush_removal(dir.path()).is_err());
        // Armed once: the next flush goes through.
        flush_removal(dir.path()).unwrap();
        // A write passes no removal point.
        fault::arm(fault::Point::RemovalFlush, fault::Kind::Fail);
        write(&dir.path().join("a.blob"), b"x").unwrap();
        fault::disarm();
    }

    #[test]
    fn flushing_a_file_that_is_not_there_does_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        flush_existing(&dir.path().join("absent")).unwrap();
        std::fs::write(dir.path().join("present"), b"x").unwrap();
        flush_existing(&dir.path().join("present")).unwrap();
    }
}
