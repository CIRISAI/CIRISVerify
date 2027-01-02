//! ELF binary parsing for Linux and Android.

use goblin::elf::sym::{Sym, STT_FUNC};
use goblin::elf::Elf;
use goblin::strtab::Strtab;

use super::{Code, ParseError, ParsedBinary};

/// Parse an ELF binary and extract function information.
pub fn parse_elf(
    data: &[u8],
    elf: &Elf,
    filter_prefix: Option<&str>,
) -> Result<ParsedBinary, ParseError> {
    // Find the .text section
    let text_section = elf
        .section_headers
        .iter()
        .find(|sh| {
            elf.shdr_strtab
                .get_at(sh.sh_name)
                .is_some_and(|name| name == ".text")
        })
        .ok_or(ParseError::NoCodeSection)?;

    let code_section_vaddr = text_section.sh_addr;

    // Find the executable LOAD segment that contains .text
    // This is what the runtime linker maps, and what /proc/self/maps shows
    // We need offsets relative to this segment's base, not .text section
    let exec_segment_vaddr = elf
        .program_headers
        .iter()
        .find(|ph| {
            ph.p_type == goblin::elf::program_header::PT_LOAD
                && (ph.p_flags & goblin::elf::program_header::PF_X) != 0
                && code_section_vaddr >= ph.p_vaddr
                && code_section_vaddr - ph.p_vaddr < ph.p_memsz
        })
        .map_or(code_section_vaddr, |ph| ph.p_vaddr); // Fallback to section vaddr if not found

    let code = Code::new(
        data,
        text_section.sh_offset,
        code_section_vaddr,
        text_section.sh_size,
        exec_segment_vaddr,
    )?;

    tracing::info!(
        "parse_elf: .text section vaddr=0x{:x}, exec segment vaddr=0x{:x}, delta=0x{:x}",
        code_section_vaddr,
        exec_segment_vaddr,
        code_section_vaddr - exec_segment_vaddr
    );

    // The name of a function this file defines, where the filter takes it.
    let named = |sym: &Sym, names: &Strtab<'_>| {
        if sym.st_type() != STT_FUNC
            || sym.st_shndx == goblin::elf::section_header::SHN_UNDEF as usize
        {
            return None;
        }
        names
            .get_at(sym.st_name)
            .filter(|name| !name.is_empty() && name.starts_with(filter_prefix.unwrap_or("")))
            .map(str::to_owned)
    };

    // A function's offset counts from the executable segment: the runtime adds
    // it to where that segment is mapped (the r-xp region of /proc/self/maps).
    let mut functions = Vec::new();
    for sym in &elf.syms {
        if let Some(name) = named(&sym, &elf.strtab) {
            functions.extend(code.function(&name, sym.st_value, sym.st_size));
        }
    }
    // A shared library names its exports here too; one already found is not
    // counted again.
    for sym in &elf.dynsyms {
        if let Some(name) = named(&sym, &elf.dynstrtab) {
            if !functions.iter().any(|f| f.name == name) {
                functions.extend(code.function(&name, sym.st_value, sym.st_size));
            }
        }
    }

    Ok(code.parsed(data, functions))
}

/// Detect the target triple from an ELF binary.
pub fn detect_elf_target(elf: &Elf) -> String {
    use goblin::elf::header::{EM_386, EM_AARCH64, EM_ARM, EM_X86_64};

    let arch = match elf.header.e_machine {
        EM_X86_64 => "x86_64",
        EM_386 => "i686",
        EM_AARCH64 => "aarch64",
        EM_ARM => "arm",
        _ => "unknown",
    };

    // Detect OS from ELF OS/ABI
    // TODO: Check for Android by looking for specific sections or notes
    // For now, assume Linux for all ELF binaries
    let os = "unknown-linux-gnu";

    format!("{arch}-{os}")
}
