//! Whether a debugger is attached to this process, and whether a tool that
//! rewrites a running program is in it or beside it.
//!
//! The checks find common tools used as they come. Somebody who controls the
//! machine can hide from every check that runs in the process, so a `false`
//! here shows nothing.
//!
//! | | debugger | tools |
//! |---|---|---|
//! | Linux, Android | the kernel names a tracer (`TracerPid`) | files mapped into this process; a Frida server running, listening or installed; Xposed installed (Android) |
//! | macOS, iOS | the kernel marks the process traced (`P_TRACED`) | libraries loaded into this process; a Frida server listening |
//! | Windows | `IsDebuggerPresent`, `CheckRemoteDebuggerPresent` | a Frida server listening |

/// Whether the system says that a debugger is attached to this process.
pub fn is_debugger_attached() -> bool {
    debugger_attached()
}

/// Whether Frida, Xposed, Substrate or Substitute is in this process or ready
/// beside it.
pub fn detect_hooks() -> bool {
    loaded_files().iter().any(|f| is_hooking_tool(f)) || frida_server() || xposed_installed()
}

/// Whether the file at `path`, by its name, is one a hooking tool brings into a
/// process.
///
/// The name has to begin with the tool's: every process has files with short
/// words somewhere in their paths, and an install directory can have any name.
fn is_hooking_tool(path: &str) -> bool {
    const TOOLS: [&str; 5] = [
        "frida",
        "xposed",
        "substrate",
        "cydiasubstrate",
        "substitute",
    ];
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let name = name.to_ascii_lowercase();
    // A library that was never on disk: `/memfd:frida-agent-64.so (deleted)`.
    let name = name.strip_prefix("memfd:").unwrap_or(&name);
    let name = name.strip_prefix("lib").unwrap_or(name);
    TOOLS.iter().any(|tool| name.starts_with(tool))
}

/// Whether a Frida server answers on its usual port, or runs or is installed
/// where that can be seen.
fn frida_server() -> bool {
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;

    let usual = SocketAddr::from((Ipv4Addr::LOCALHOST, 27042));
    TcpStream::connect_timeout(&usual, Duration::from_millis(50)).is_ok()
        || frida_runs()
        || cfg!(target_os = "android")
            && std::path::Path::new("/data/local/tmp/frida-server").exists()
}

fn xposed_installed() -> bool {
    cfg!(target_os = "android")
        && [
            "/system/framework/XposedBridge.jar",
            "/system/xposed.prop",
            "/data/data/de.robv.android.xposed.installer",
            "/data/data/org.meowcat.edxposed.manager",
            "/data/data/io.github.lsposed.manager",
        ]
        .iter()
        .any(|p| std::path::Path::new(p).exists())
}

// ---------------------------------------------------------------------------
// Linux, Android
// ---------------------------------------------------------------------------

/// Read from `/proc` and not asked with `PTRACE_TRACEME`, which changes the
/// process and hangs test runners that fork.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn debugger_attached() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|status| tracer(&status).is_some())
}

/// The process that traces this one, from the text of `/proc/self/status`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tracer(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("TracerPid:"))
        .and_then(|pid| pid.trim().parse().ok())
        .filter(|pid| *pid != 0)
}

/// Every file mapped into this process.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn loaded_files() -> Vec<String> {
    // A path may hold bytes that are no text.
    let maps = std::fs::read("/proc/self/maps").unwrap_or_default();
    mapped_files(&String::from_utf8_lossy(&maps))
}

/// The paths in the text of `/proc/self/maps`. A mapping of no file has none.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn mapped_files(maps: &str) -> Vec<String> {
    let mut files: Vec<String> = maps
        .lines()
        .filter_map(|line| line.find('/').map(|at| line[at..].to_owned()))
        .collect();
    files.sort_unstable();
    files.dedup();
    files
}

/// Whether a program named `frida…` runs, among those this user can see.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn frida_runs() -> bool {
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return false;
    };
    processes.flatten().any(|process| {
        // The program, then its arguments, each ended by a zero byte.
        std::fs::read(process.path().join("cmdline")).is_ok_and(|line| {
            let program = line.split(|b| *b == 0).next().unwrap_or_default();
            let name = program.rsplit(|b| *b == b'/').next().unwrap_or_default();
            name.starts_with(b"frida")
        })
    })
}

// ---------------------------------------------------------------------------
// macOS, iOS
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn debugger_attached() -> bool {
    // <sys/proc.h>
    const P_TRACED: i32 = 0x0000_0800;
    process_flags().is_some_and(|flags| flags & P_TRACED != 0)
}

/// `p_flag` of this process, as `sysctl(KERN_PROC_PID)` gives it.
///
/// `struct kinfo_proc` begins with `struct extern_proc`, whose fields up to the
/// process id are, on arm64 and x86-64:
///
/// | offset | field |
/// |---|---|
/// | 0 | `p_un`, two pointers or the start time |
/// | 16 | `p_vmspace` |
/// | 24 | `p_sigacts` |
/// | 32 | `p_flag` |
/// | 36 | `p_stat` |
/// | 40 | `p_pid` |
///
/// The process id is read too: where it is not ours, the layout is another and
/// nothing is said.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn process_flags() -> Option<i32> {
    const SIZE: usize = 648;
    const P_FLAG: usize = 32;
    const P_PID: usize = 40;

    let mut buf = [0u8; SIZE];
    let mut size: libc::size_t = SIZE;
    // SAFETY: `getpid` takes nothing. `sysctl` reads four integers from `mib`
    // and writes at most `size` bytes to `buf`, which has that many.
    let (pid, result) = unsafe {
        let pid = libc::getpid();
        let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
        let result = libc::sysctl(
            mib.as_mut_ptr(),
            4,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        );
        (pid, result)
    };
    let int = |at: usize| {
        buf[..size.min(SIZE)]
            .get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(i32::from_ne_bytes)
    };
    (result == 0 && int(P_PID) == Some(pid))
        .then(|| int(P_FLAG))
        .flatten()
}

/// Every library loaded into this process.
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn loaded_files() -> Vec<String> {
    // SAFETY: an index past the last image gives a null name, and a name stays
    // valid while its image is loaded; it is copied at once.
    unsafe {
        (0..libc::_dyld_image_count())
            .map(|i| libc::_dyld_get_image_name(i))
            .filter(|name| !name.is_null())
            .map(|name| {
                std::ffi::CStr::from_ptr(name)
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Windows
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn debugger_attached() -> bool {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CheckRemoteDebuggerPresent, IsDebuggerPresent,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    let mut present = 0;
    // SAFETY: the pseudo-handle of this process, and a place for the answer.
    unsafe {
        IsDebuggerPresent() != 0
            || (CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut present) != 0 && present != 0)
    }
}

// ---------------------------------------------------------------------------
// Where nothing can be asked
// ---------------------------------------------------------------------------

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "windows"
)))]
fn debugger_attached() -> bool {
    false
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
fn loaded_files() -> Vec<String> {
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn frida_runs() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hooking_tool_is_told_by_the_name_of_its_file() {
        for tool in [
            "/data/local/tmp/re.frida.server/frida-agent-64.so",
            "/memfd:frida-agent-64.so (deleted)",
            "/data/app/x/lib/arm64/libfrida-gadget.so",
            "/system/framework/XposedBridge.jar",
            "/usr/lib/libsubstrate.dylib",
            "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
            "/usr/lib/libsubstitute.0.dylib",
            r"C:\tools\frida-agent.dll",
        ] {
            assert!(is_hooking_tool(tool), "{tool}");
        }
        for ordinary in [
            // Python's `dbm`.
            "/usr/lib/x86_64-linux-gnu/libgdbm.so.6.0.0",
            "/srv/app/lib/validators/_speedups.so",
            "/data/app/~~kR2IdA9xQ==/ai.ciris.mobile-Zr2frida==/base.apk",
            "/opt/server2/libciris_verify_ffi.so",
            "/opt/frida-notes/app/_native.abi3.so",
            "/usr/lib/libciris_substrate.so",
            "",
        ] {
            assert!(!is_hooking_tool(ordinary), "{ordinary}");
        }
    }

    #[test]
    fn this_process_is_neither_traced_nor_hooked() {
        assert!(!is_debugger_attached());
        assert!(!loaded_files().iter().any(|f| is_hooking_tool(f)));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn the_kernels_text_is_read() {
        assert_eq!(tracer("Name:\tx\nTracerPid:\t0\nUid:\t1\n"), None);
        assert_eq!(tracer("Name:\tx\nTracerPid:\t4711\nUid:\t1\n"), Some(4711));
        assert_eq!(tracer("Name:\tx\n"), None);

        let maps = "7f0000000000-7f0000001000 r-xp 00000000 08:01 42     /usr/lib/a b.so\n\
                    7f0000001000-7f0000002000 rw-p 00000000 00:00 0\n\
                    7f0000002000-7f0000003000 r-xp 00001000 08:01 42     /usr/lib/a b.so\n\
                    7f0000003000-7f0000004000 rw-p 00000000 00:00 0      [stack]\n";
        assert_eq!(mapped_files(maps), ["/usr/lib/a b.so"]);
        assert!(!loaded_files().is_empty());
    }

    /// The layout `process_flags` reads is the system's: its process id is ours.
    #[test]
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn the_process_flags_are_found() {
        assert!(process_flags().is_some());
        assert!(!loaded_files().is_empty());
    }
}
