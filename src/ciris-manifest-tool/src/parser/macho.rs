//! Mach-O binary parsing for macOS and iOS.

use goblin::mach::{Mach, MachO};

use super::{Code, ParseError, ParsedBinary};

/// Parse a Mach-O binary and extract function information.
pub fn parse_macho(
    data: &[u8],
    mach: &Mach,
    filter_prefix: Option<&str>,
) -> Result<ParsedBinary, ParseError> {
    parse_single_macho(data, one_architecture(mach)?, filter_prefix)
}

/// The binary, where the file holds one architecture. The first of several
/// would describe a build that another machine does not run.
const fn one_architecture<'a, 'b>(mach: &'a Mach<'b>) -> Result<&'a MachO<'b>, ParseError> {
    match mach {
        Mach::Binary(macho) => Ok(macho),
        Mach::Fat(fat) => Err(ParseError::Universal(fat.narches)),
    }
}

fn parse_single_macho(
    data: &[u8],
    macho: &MachO,
    filter_prefix: Option<&str>,
) -> Result<ParsedBinary, ParseError> {
    // Find the __TEXT,__text section and __TEXT segment
    let mut code_section_offset = 0u64;
    let mut code_section_size = 0u64;
    let mut code_section_vaddr = 0u64;
    let mut exec_segment_vaddr = None;

    for segment in &macho.segments {
        let segname = segment.name().unwrap_or("");
        if segname == "__TEXT" {
            // Store segment vmaddr - this is what dyld loads.
            // vmaddr=0 is valid for position-independent dylibs.
            exec_segment_vaddr = Some(segment.vmaddr);
            for (section, _) in segment.sections()? {
                let sectname = section.name().unwrap_or("");
                if sectname == "__text" {
                    code_section_offset = u64::from(section.offset);
                    code_section_size = section.size;
                    code_section_vaddr = section.addr;
                    break;
                }
            }
        }
    }

    let code = Code::new(
        data,
        code_section_offset,
        code_section_vaddr,
        code_section_size,
        // Without a __TEXT segment, the section itself is the base.
        exec_segment_vaddr.unwrap_or(code_section_vaddr),
    )?;

    // Extract functions from symbol table
    let mut functions = Vec::new();

    if let Some(ref symbols) = macho.symbols {
        for sym_result in symbols {
            let Ok((name, nlist)) = sym_result else {
                continue;
            };

            // Skip undefined and debug symbols
            if nlist.is_undefined() || nlist.is_stab() {
                continue;
            }

            // Check if it's in the __TEXT segment
            if nlist.n_sect == 0 {
                continue;
            }

            // Get the name (strip leading underscore common in Mach-O)
            let clean_name = name.strip_prefix('_').unwrap_or(name);

            // Apply filter if specified
            if let Some(prefix) = filter_prefix {
                if !clean_name.starts_with(prefix) {
                    continue;
                }
            }

            // An nlist entry says no size: a function runs to the next one.
            functions.extend(code.function(clean_name, nlist.n_value, 0));
        }
    }

    Ok(code.parsed_by_gaps(data, functions))
}

/// Detect the target triple from a Mach-O binary.
pub fn detect_macho_target(mach: &Mach) -> Result<String, ParseError> {
    use goblin::mach::cputype::{CPU_TYPE_ARM64, CPU_TYPE_X86_64};

    let cputype = one_architecture(mach)?.header.cputype();
    let arch = match cputype {
        CPU_TYPE_X86_64 => "x86_64",
        CPU_TYPE_ARM64 => "aarch64",
        _ => "unknown",
    };

    // Can't easily distinguish macOS vs iOS from the binary alone
    // The CI should provide this via --target flag
    Ok(format!("{arch}-apple-darwin"))
}
