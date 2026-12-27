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

/// Write a secret file that only its owner can read, by a temporary file and
/// a rename, without the promise of [`write`].
///
/// The temporary file is created with mode 0600 on Unix, so the bytes are at
/// no moment readable by another user, and the rename leaves either the old
/// file or the new one. The file is flushed where the system allows it; a
/// refused flush is not an error here (callers that need the bytes stable use
/// [`write`]).
///
/// # Errors
/// The I/O error of the step that failed. The temporary file is removed.
pub(crate) fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let temp = temp_path(path)?;
    let steps = || -> io::Result<()> {
        let mut file = create_temp(&temp)?;
        file.write_all(data)?;
        let _ = flush(&file);
        drop(file);
        rename(&temp, path)
    };
    steps().inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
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
