//! Where this crate's own code lies in memory.
//!
//! Both checks of the running code read through here: the function manifest
//! the registry serves ([`super::function_integrity::verify_functions`]) and a
//! `ciris-binary-manifest/1` blob (`crate::running_build`). The module is found
//! by address and never by a file's name, so a host that folds verify in is
//! found as verify's own library is (CIRISVerify#210, CIRISServer#232).
//!
//! [`Code::bytes`] is the only read. It gives bytes inside the bounds the
//! loader reports and nothing else. Where the bounds are not known there is no
//! [`Code`], so there is nothing to read from.

/// An address inside this crate's code. `#[inline(never)]` so the function has
/// a body of its own in whichever module verify is linked into: the standalone
/// `libciris_verify_ffi`, the `ciris-verify` executable, or a host extension
/// that folds verify in statically (CIRISVerify#210, CIRISServer#232). Every
/// platform's code-base lookup resolves the loaded module containing it.
#[inline(never)]
pub(crate) fn self_code_address() -> usize {
    self_code_address as *const () as usize
}

/// Why there is no [`Code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeUnread {
    /// The module, or how far its code reaches, was not found.
    NotFound,
    /// The code is mapped without read permission.
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    NotReadable,
}

/// Mapped code that may be read: `len` bytes from `base`.
#[derive(Debug)]
pub(crate) struct Code {
    base: usize,
    len: usize,
}

impl Code {
    /// Where the code begins: what a manifest's offsets count from.
    pub(crate) fn base(&self) -> usize {
        self.base
    }

    /// How many bytes of it there are.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// `held` as if it were mapped code.
    #[cfg(test)]
    pub(crate) fn of(held: &[u8]) -> Self {
        Self {
            base: held.as_ptr() as usize,
            len: held.len(),
        }
    }

    /// The `size` bytes at `offset`, where they lie inside the bounds and are
    /// readable.
    pub(crate) fn bytes(&self, offset: u64, size: u64) -> Option<&[u8]> {
        let (offset, size) = (usize::try_from(offset).ok()?, usize::try_from(size).ok()?);
        if size == 0 || offset.checked_add(size)? > self.len {
            return None;
        }
        let at = self.base.checked_add(offset)?;
        #[cfg(target_os = "windows")]
        if !range_readable(at, size) {
            return None;
        }
        // SAFETY: `[base, base + len)` is mapped readable for the life of the
        // module this code runs from (`own_code`), and `[at, at + size)` lies
        // inside it.
        Some(unsafe { std::slice::from_raw_parts(at as *const u8, size) })
    }
}

/// The executable segment that holds this code, from its first byte: the base
/// an ELF blob's offsets count from (`st_value - p_vaddr`).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn own_code() -> Result<Code, CodeUnread> {
    // `p_flags` of the ELF format; `libc` has no names for them on Android.
    const PF_X: u32 = 1;
    const PF_R: u32 = 4;

    struct Search {
        addr: usize,
        found: Option<Result<Code, CodeUnread>>,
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
                    Err(CodeUnread::NotReadable)
                } else {
                    Ok(Code { base, len })
                });
                return 1;
            }
        }
        0
    }

    let mut search = Search {
        addr: self_code_address(),
        found: None,
    };
    // SAFETY: `visit` has the callback's signature, and `search` outlives the
    // call.
    unsafe {
        libc::dl_iterate_phdr(Some(visit), std::ptr::from_mut(&mut search).cast());
    }
    search.found.unwrap_or(Err(CodeUnread::NotFound))
}

/// The `__TEXT` segment of the image that holds this code. It begins at the
/// image's Mach-O header, which is what a Mach-O manifest's offsets count from.
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn own_code() -> Result<Code, CodeUnread> {
    let addr = self_code_address();
    // SAFETY: `Dl_info` is plain data for which all zeroes is a value.
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid out-pointer; the loader only compares `addr`.
    let found = unsafe { libc::dladdr(addr as *const libc::c_void, &mut info) };
    if found == 0 || info.dli_fbase.is_null() {
        return Err(CodeUnread::NotFound);
    }
    let base = info.dli_fbase as usize;
    // SAFETY: `dli_fbase` is the mapped header of a loaded image, and its load
    // commands follow it.
    match unsafe { text_segment_size(info.dli_fbase) } {
        Some(len) if addr >= base && addr - base < len => Ok(Code { base, len }),
        _ => Err(CodeUnread::NotFound),
    }
}

/// How many bytes the `__TEXT` segment of the 64-bit Mach-O image at `header`
/// spans in memory.
///
/// # Safety
///
/// `header` is the header of a loaded image, followed by its load commands.
#[cfg(any(target_os = "macos", target_os = "ios"))]
unsafe fn text_segment_size(header: *const libc::c_void) -> Option<usize> {
    /// `mach_header_64` of `<mach-o/loader.h>`.
    #[repr(C)]
    #[allow(dead_code)]
    struct MachHeader64 {
        magic: u32,
        cputype: i32,
        cpusubtype: i32,
        filetype: u32,
        ncmds: u32,
        sizeofcmds: u32,
        flags: u32,
        reserved: u32,
    }
    /// The beginning of `segment_command_64` of `<mach-o/loader.h>`.
    #[repr(C)]
    #[allow(dead_code)]
    struct SegmentCommand64 {
        cmd: u32,
        cmdsize: u32,
        segname: [u8; 16],
        vmaddr: u64,
        vmsize: u64,
    }
    const LC_SEGMENT_64: u32 = 0x19;
    const MH_MAGIC_64: u32 = 0xfeed_facf;

    // SAFETY: the caller's.
    let head = unsafe { std::ptr::read_unaligned(header.cast::<MachHeader64>()) };
    if head.magic != MH_MAGIC_64 {
        return None;
    }
    let commands = header
        .cast::<u8>()
        .wrapping_add(std::mem::size_of::<MachHeader64>());
    let end = head.sizeofcmds as usize;
    let mut at = 0usize;
    for _ in 0..head.ncmds {
        if at.checked_add(8)? > end {
            return None;
        }
        let command = commands.wrapping_add(at).cast::<u32>();
        // SAFETY: the eight bytes lie inside the load commands.
        let (cmd, size) = unsafe {
            (
                std::ptr::read_unaligned(command),
                std::ptr::read_unaligned(command.wrapping_add(1)) as usize,
            )
        };
        if size < 8 || at.checked_add(size)? > end {
            return None;
        }
        if cmd == LC_SEGMENT_64 && size >= std::mem::size_of::<SegmentCommand64>() {
            // SAFETY: the command's `size` bytes lie inside the load commands.
            let segment = unsafe { std::ptr::read_unaligned(command.cast::<SegmentCommand64>()) };
            if segment.segname == *b"__TEXT\0\0\0\0\0\0\0\0\0\0" {
                return usize::try_from(segment.vmsize).ok();
            }
        }
        at += size;
    }
    None
}

/// The module that holds this code, from its base: a PE manifest's offsets are
/// RVAs. Not every page of it is readable, so [`Code::bytes`] asks for each
/// read.
#[cfg(target_os = "windows")]
pub(crate) fn own_code() -> Result<Code, CodeUnread> {
    use std::ptr;

    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x00000004;
    const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x00000002;

    #[repr(C)]
    struct ModuleInfo {
        lp_base_of_dll: *mut std::ffi::c_void,
        size_of_image: u32,
        entry_point: *mut std::ffi::c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleExW(
            dw_flags: u32,
            lp_module_name: *const u16,
            ph_module: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
    }

    #[link(name = "psapi")]
    extern "system" {
        fn GetModuleInformation(
            h_process: *mut std::ffi::c_void,
            h_module: *mut std::ffi::c_void,
            lpmodinfo: *mut ModuleInfo,
            cb: u32,
        ) -> i32;
    }

    // SAFETY: the address is one of this module's; the out-pointers are valid
    // for the calls, and the module this code runs from stays loaded.
    unsafe {
        let mut handle: *mut std::ffi::c_void = ptr::null_mut();
        let found = GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            self_code_address() as *const u16,
            &mut handle,
        );
        if found == 0 || handle.is_null() {
            return Err(CodeUnread::NotFound);
        }
        let mut info = ModuleInfo {
            lp_base_of_dll: ptr::null_mut(),
            size_of_image: 0,
            entry_point: ptr::null_mut(),
        };
        let got = GetModuleInformation(
            GetCurrentProcess(),
            handle,
            &mut info,
            std::mem::size_of::<ModuleInfo>() as u32,
        );
        if got == 0 || info.lp_base_of_dll.is_null() || info.size_of_image == 0 {
            return Err(CodeUnread::NotFound);
        }
        Ok(Code {
            base: info.lp_base_of_dll as usize,
            len: info.size_of_image as usize,
        })
    }
}

/// Probe a memory range with `VirtualQuery` to confirm every page is committed
/// and readable. Returns false if any page in the range is uncommitted, guarded,
/// or has no read access. Used as a defense-in-depth crash guard before a raw
/// pointer read; complements the image-bounds check.
#[cfg(target_os = "windows")]
fn range_readable(addr: usize, len: usize) -> bool {
    use std::mem;

    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_GUARD: u32 = 0x100;
    const MEM_COMMIT: u32 = 0x1000;
    const READABLE_MASK: u32 = 0x02 // PAGE_READONLY
        | 0x04   // PAGE_READWRITE
        | 0x20   // PAGE_EXECUTE_READ
        | 0x40   // PAGE_EXECUTE_READWRITE
        | 0x08   // PAGE_WRITECOPY
        | 0x80; // PAGE_EXECUTE_WRITECOPY

    #[repr(C)]
    struct MemoryBasicInformation {
        base_address: *mut std::ffi::c_void,
        allocation_base: *mut std::ffi::c_void,
        allocation_protect: u32,
        partition_id: u16,
        _pad: u16,
        region_size: usize,
        state: u32,
        protect: u32,
        type_: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualQuery(
            lp_address: *const std::ffi::c_void,
            lp_buffer: *mut MemoryBasicInformation,
            dw_length: usize,
        ) -> usize;
    }

    if len == 0 || addr == 0 {
        return false;
    }
    let end = match addr.checked_add(len) {
        Some(e) => e,
        None => return false,
    };

    let mut cursor = addr;
    while cursor < end {
        let mut mbi: MemoryBasicInformation = unsafe { mem::zeroed() };
        let ret = unsafe {
            VirtualQuery(
                cursor as *const std::ffi::c_void,
                &mut mbi,
                mem::size_of::<MemoryBasicInformation>(),
            )
        };
        if ret == 0 {
            return false;
        }
        if mbi.state != MEM_COMMIT
            || (mbi.protect & PAGE_NOACCESS) != 0
            || (mbi.protect & PAGE_GUARD) != 0
            || (mbi.protect & READABLE_MASK) == 0
        {
            return false;
        }
        let region_base = mbi.base_address as usize;
        let region_end = match region_base.checked_add(mbi.region_size) {
            Some(e) => e,
            None => return false,
        };
        if region_end <= cursor {
            return false;
        }
        cursor = region_end;
        // Defensive: bound iterations if VirtualQuery ever wraps.
        if cursor == 0 {
            return false;
        }
    }
    true
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "windows",
    target_os = "macos",
    target_os = "ios"
)))]
pub(crate) fn own_code() -> Result<Code, CodeUnread> {
    Err(CodeUnread::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_code_found_is_the_code_that_runs() {
        let code = own_code().expect("this module's code");
        let addr = self_code_address();
        assert!(
            addr >= code.base && addr - code.base < code.len,
            "0x{addr:x} not in 0x{:x}+0x{:x}",
            code.base,
            code.len
        );
        // The last byte of a readable segment can be read, and no byte past it.
        #[cfg(not(target_os = "windows"))]
        assert!(code.bytes(code.len as u64 - 1, 1).is_some());
        assert!(code.bytes(code.len as u64, 1).is_none());
    }

    #[test]
    fn nothing_is_read_outside_the_bounds() {
        let held = [7u8; 64];
        let code = Code::of(&held);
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

    #[cfg(target_os = "windows")]
    #[test]
    fn only_committed_readable_pages_are_read() {
        let buf = [0u8; 64];
        assert!(range_readable(buf.as_ptr() as usize, buf.len()));
        for (addr, len) in [
            (0, 16),
            (0x1000, 0),
            // Reserved and not committed in any normal process.
            (0x0001_0000, 16),
            (usize::MAX - 4, 16),
        ] {
            assert!(!range_readable(addr, len), "0x{addr:x}+{len}");
        }
    }
}
