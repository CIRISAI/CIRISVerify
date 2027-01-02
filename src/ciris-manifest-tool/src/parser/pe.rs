//! PE binary parsing for Windows.

use goblin::pe::PE;

use super::{Code, ParseError, ParsedBinary};

// PE machine type constants
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;

/// Parse a PE binary and extract function information.
pub fn parse_pe(
    data: &[u8],
    pe: &PE,
    filter_prefix: Option<&str>,
) -> Result<ParsedBinary, ParseError> {
    // Find the .text section
    let text_section = pe
        .sections
        .iter()
        .find(|s| {
            let name = String::from_utf8_lossy(&s.name);
            name.trim_matches('\0') == ".text"
        })
        .ok_or(ParseError::NoCodeSection)?;

    // For PE, the "segment" base is the image base (where GetModuleHandle returns)
    let image_base = pe.image_base as u64;
    let section_rva = u64::from(text_section.virtual_address);
    let code = Code::new(
        data,
        u64::from(text_section.pointer_to_raw_data),
        image_base
            .checked_add(section_rva)
            .ok_or(ParseError::CodeOutsideBinary("its addresses wrap"))?,
        u64::from(text_section.size_of_raw_data),
        image_base,
    )?;

    // Extract functions from export table
    let mut functions = Vec::new();

    for export in &pe.exports {
        let Some(name) = export.name else {
            continue;
        };

        // Apply filter if specified
        if let Some(prefix) = filter_prefix {
            if !name.starts_with(prefix) {
                continue;
            }
        }

        // Get the RVA (Relative Virtual Address - already relative to image base)
        let rva = export.rva;
        if rva == 0 {
            continue;
        }
        // What the file holds of a section is padded: the code ends where the
        // section does in memory.
        let rva = rva as u64;
        if rva < section_rva || rva - section_rva >= u64::from(text_section.virtual_size) {
            continue;
        }
        // An export says no size: a function runs to the next one.
        let addr = image_base.saturating_add(rva);
        functions.extend(code.function(name, addr, 0));
    }

    Ok(code.parsed_by_gaps(data, functions))
}

/// Detect the target triple from a PE binary.
pub fn detect_pe_target(pe: &PE) -> String {
    let arch = match pe.header.coff_header.machine {
        IMAGE_FILE_MACHINE_AMD64 => "x86_64",
        IMAGE_FILE_MACHINE_I386 => "i686",
        IMAGE_FILE_MACHINE_ARM64 => "aarch64",
        _ => "unknown",
    };

    format!("{arch}-pc-windows-msvc")
}
