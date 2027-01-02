//! Binary parsing for function extraction.
//!
//! Supports ELF (Linux/Android), Mach-O (macOS/iOS), and PE (Windows) formats.
//! Uses the `goblin` crate for cross-platform parsing.

mod elf;
mod macho;
mod pe;

use std::path::Path;

use thiserror::Error;

/// Information about a function extracted from a binary.
#[derive(Debug, Clone)]
pub struct FunctionInfo {
    /// Function name (may be mangled).
    pub name: String,
    /// Offset from the start of the code section.
    pub offset: u64,
    /// Size in bytes.
    pub size: u64,
}

/// Error during binary parsing.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ParseError {
    #[error("Failed to read file: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Failed to parse binary: {0}")]
    GoblinError(#[from] goblin::error::Error),

    #[error("Unsupported binary format")]
    UnsupportedFormat,

    #[error("No code section found")]
    NoCodeSection,

    /// A universal ("fat") file. One manifest describes one build, so each
    /// architecture is described from its own file.
    #[error("a universal file ({0} architectures); give the file of one (`lipo -thin`)")]
    Universal(usize),

    /// The header's addresses cannot be those of a binary.
    #[error("the code section does not fit: {0}")]
    CodeOutsideBinary(&'static str),

    /// The symbol table names a function whose bytes the file does not have.
    #[error("function {0} lies outside the file")]
    FunctionOutsideFile(String),
}

/// Where a binary's code section lies, in the file and in memory.
///
/// Built by [`Code::new`] alone, which holds every sum below it in range: a
/// release build does not check overflow, and a header may say anything.
#[derive(Clone, Copy)]
struct Code {
    /// Where the section starts in the file.
    file_offset: u64,
    /// Where it starts in memory.
    vaddr: u64,
    /// How much of it the file holds.
    size: u64,
    /// The base a function's offset is counted from: the executable segment,
    /// `__TEXT` or the image base.
    base: u64,
}

impl Code {
    fn new(
        data: &[u8],
        file_offset: u64,
        vaddr: u64,
        size: u64,
        base: u64,
    ) -> Result<Self, ParseError> {
        let fault = |why| Err(ParseError::CodeOutsideBinary(why));
        if size == 0 {
            return Err(ParseError::NoCodeSection);
        }
        if base > vaddr {
            return fault("it starts before its segment");
        }
        if vaddr.checked_add(size).is_none() {
            return fault("its addresses wrap");
        }
        match file_offset.checked_add(size) {
            Some(end) if end <= data.len() as u64 => {},
            _ => return fault("the file ends before it"),
        }
        Ok(Self {
            file_offset,
            vaddr,
            size,
            base,
        })
    }

    /// The function at `addr`, where that is in the section.
    fn function(&self, name: &str, addr: u64, size: u64) -> Option<FunctionInfo> {
        (addr >= self.vaddr && addr - self.vaddr < self.size).then(|| FunctionInfo {
            name: name.to_string(),
            offset: addr - self.base,
            size,
        })
    }

    /// The parsed binary, its functions in the order they lie in.
    fn parsed(self, data: &[u8], mut functions: Vec<FunctionInfo>) -> ParsedBinary {
        functions.sort_by_key(|f| f.offset);
        ParsedBinary {
            data: data.to_vec(),
            functions,
            code_section_offset: self.file_offset,
            code_section_vaddr: self.vaddr,
            exec_segment_vaddr: self.base,
        }
    }

    /// [`Code::parsed`] for a format whose symbols say no size: a function runs
    /// to the next one, and the last to the section's end.
    fn parsed_by_gaps(self, data: &[u8], functions: Vec<FunctionInfo>) -> ParsedBinary {
        let mut parsed = self.parsed(data, functions);
        let mut end = self.vaddr - self.base + self.size;
        for f in parsed.functions.iter_mut().rev() {
            f.size = end - f.offset;
            end = f.offset;
        }
        parsed
    }
}

/// Result of parsing a binary.
pub struct ParsedBinary {
    /// Raw binary data.
    pub data: Vec<u8>,
    /// Functions found in the binary.
    pub functions: Vec<FunctionInfo>,
    /// Offset of the code section in the file.
    pub code_section_offset: u64,
    /// Virtual address base of the code section.
    pub code_section_vaddr: u64,
    /// Virtual address base of the executable segment (for runtime offset calculation).
    /// Function offsets are relative to this address.
    pub exec_segment_vaddr: u64,
}

impl ParsedBinary {
    /// The bytes of a function in the file.
    ///
    /// Its offset counts from the segment it is mapped with, and the file is
    /// addressed from its section: the two bases differ by
    /// `code_section_vaddr - exec_segment_vaddr`.
    ///
    /// # Errors
    ///
    /// [`ParseError::FunctionOutsideFile`]: a manifest over the functions that
    /// are left would cover less than the symbol table names.
    pub fn function_bytes(&self, func: &FunctionInfo) -> Result<&[u8], ParseError> {
        let range = || {
            let before = self
                .code_section_vaddr
                .checked_sub(self.exec_segment_vaddr)?;
            let in_section = func.offset.checked_sub(before)?;
            let start = self.code_section_offset.checked_add(in_section)?;
            let end = start.checked_add(func.size)?;
            self.data
                .get(usize::try_from(start).ok()?..usize::try_from(end).ok()?)
        };
        range().ok_or_else(|| ParseError::FunctionOutsideFile(func.name.clone()))
    }
}

/// Parse a binary file and extract function information.
///
/// # Arguments
///
/// * `path` - Path to the binary file
/// * `filter_prefix` - Optional prefix to filter function names (e.g., "`ciris_verify`_")
///
/// # Returns
///
/// Parsed binary with function information.
pub fn parse_binary(path: &Path, filter_prefix: Option<&str>) -> Result<ParsedBinary, ParseError> {
    let data = std::fs::read(path)?;
    parse_bytes(&data, filter_prefix)
}

/// [`parse_binary`] over bytes already read, so a caller that also hashes the
/// file hashes the same bytes it parsed.
pub fn parse_bytes(data: &[u8], filter_prefix: Option<&str>) -> Result<ParsedBinary, ParseError> {
    match goblin::Object::parse(data)? {
        goblin::Object::Elf(elf) => elf::parse_elf(data, &elf, filter_prefix),
        goblin::Object::Mach(mach) => macho::parse_macho(data, &mach, filter_prefix),
        goblin::Object::PE(pe) => pe::parse_pe(data, &pe, filter_prefix),
        _ => Err(ParseError::UnsupportedFormat),
    }
}

/// Detect the target triple from a binary file.
pub fn detect_target(path: &Path) -> Result<String, ParseError> {
    let data = std::fs::read(path)?;

    match goblin::Object::parse(&data)? {
        goblin::Object::Elf(elf) => Ok(elf::detect_elf_target(&elf)),
        goblin::Object::Mach(mach) => macho::detect_macho_target(&mach),
        goblin::Object::PE(pe) => Ok(pe::detect_pe_target(&pe)),
        _ => Err(ParseError::UnsupportedFormat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: [u8; 64] = [7; 64];

    /// A section of 32 bytes at 16 in the file and at 0x1010 in memory, in a
    /// segment mapped at 0x1000.
    fn code() -> Code {
        Code::new(&FILE, 16, 0x1010, 32, 0x1000).unwrap()
    }

    #[test]
    fn a_section_that_cannot_be_is_refused() {
        let why = |offset, vaddr, size, base| {
            Code::new(&FILE, offset, vaddr, size, base)
                .err()
                .map(|e| e.to_string())
        };
        assert_eq!(why(16, 0x1010, 48, 0x1000), None);
        for (offset, vaddr, size, base, said) in [
            (16, 0x1010, 0, 0x1000, "No code section found"),
            (16, 0x1010, 32, 0x1011, "before its segment"),
            (16, u64::MAX - 8, 32, 0, "wrap"),
            (16, 0x1010, 49, 0x1000, "file ends before it"),
            (u64::MAX - 8, 0x1010, 32, 0x1000, "file ends before it"),
        ] {
            let e = why(offset, vaddr, size, base).expect(said);
            assert!(e.contains(said), "{e}");
        }
    }

    #[test]
    fn a_function_is_in_the_section_and_its_bytes_in_the_file() {
        let code = code();
        assert!(code.function("before", 0x100f, 1).is_none());
        assert!(code.function("after", 0x1030, 1).is_none());
        let found = vec![
            code.function("last", 0x102f, 1).unwrap(),
            code.function("first", 0x1010, 4).unwrap(),
            code.function("huge", 0x1020, u64::MAX).unwrap(),
            code.function("long", 0x1020, 33).unwrap(),
        ];
        let parsed = code.parsed(&FILE, found);
        let sizes = parsed.functions.iter().map(|f| {
            let bytes = parsed.function_bytes(f).map(<[u8]>::len).ok();
            (f.name.as_str(), f.offset, bytes)
        });
        assert_eq!(
            sizes.collect::<Vec<_>>(),
            [
                ("first", 0x10, Some(4)),
                ("huge", 0x20, None),
                ("long", 0x20, None),
                ("last", 0x2f, Some(1)),
            ]
        );
    }

    #[test]
    fn a_function_without_a_size_runs_to_the_next() {
        let code = code();
        let at = |name, addr| code.function(name, addr, 0).unwrap();
        let parsed = code.parsed_by_gaps(&FILE, vec![at("b", 0x1018), at("a", 0x1010)]);
        let said = parsed.functions.iter().map(|f| (f.name.as_str(), f.size));
        assert_eq!(said.collect::<Vec<_>>(), [("a", 8), ("b", 24)]);
    }

    /// Two builds in one file: neither is the build of one target.
    #[test]
    fn a_universal_file_is_refused() {
        let mut fat = Vec::new();
        for word in [0xcafe_babe_u32, 2] {
            fat.extend(word.to_be_bytes());
        }
        for (cpu, offset) in [(0x0100_000c_u32, 0x1000_u32), (0x0100_0007, 0x2000)] {
            for word in [cpu, 0, offset, 0x1000, 12] {
                fat.extend(word.to_be_bytes());
            }
        }
        fat.resize(0x3000, 0);
        assert!(matches!(
            parse_bytes(&fat, None),
            Err(ParseError::Universal(2))
        ));
    }
}
