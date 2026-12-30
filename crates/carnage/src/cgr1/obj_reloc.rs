//! Pure zero-I/O, zero-dep ELF64 / Mach-O 64 / `ar` object relocation extractor & Rust demangler.
//!
//! Extracts conservative reverse reference edges (`target_sym -> caller_sym`) from code, data
//! (vtables, static tables, `TestDescAndFn`), and init sections (`.init_array`, `__mod_init_func`).
//! Any unsupported/LTO/malformed object returns `Incomplete` so callers fail closed.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::cgr1::wire::{
    NODE_FLAG_COLLAPSED_SECTION, NODE_FLAG_INIT_ROOT, NODE_FLAG_VTABLE_DATA,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjRelocGraph {
    /// Forward/reverse symbol map: `callee_raw_sym -> set of caller_raw_sym`.
    pub reverse_edges: BTreeMap<String, BTreeSet<String>>,
    /// Every defined symbol in the object (`raw_sym -> node_flags`).
    pub defined_symbols: BTreeMap<String, u32>,
    /// True if any code section held multiple symbols without strict isolation (collapsed).
    pub had_shared_section: bool,
}

impl ObjRelocGraph {
    pub fn merge(&mut self, other: ObjRelocGraph) {
        self.had_shared_section |= other.had_shared_section;
        for (sym, flags) in other.defined_symbols {
            *self.defined_symbols.entry(sym).or_insert(0) |= flags;
        }
        for (callee, callers) in other.reverse_edges {
            self.reverse_edges.entry(callee).or_default().extend(callers);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjParseOutcome {
    Complete(ObjRelocGraph),
    Incomplete(String),
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_i32_le(b: &[u8], off: usize) -> Option<i32> {
    read_u32_le(b, off).map(|v| v as i32)
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_cstr(table: &[u8], off: usize) -> String {
    if off >= table.len() {
        return String::new();
    }
    let slice = &table[off..];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

fn read_fixed_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn is_init_section(name: &str) -> bool {
    name.starts_with(".init_array")
        || name.starts_with(".ctors")
        || name.starts_with(".preinit_array")
        || name == "__mod_init_func"
        || name == "__mod_init_func_vec"
}

fn is_ignorable_debug_section(name: &str) -> bool {
    name.starts_with(".debug")
        || name.starts_with(".eh_frame")
        || name.starts_with(".rela.eh_frame")
        || name.starts_with(".rela.debug")
        || name.starts_with("__debug")
        || name == "__eh_frame"
        || name == "__compact_unwind"
        || name == ".comment"
        || name == ".note"
        || name.starts_with(".note.")
}

fn is_data_section(name: &str) -> bool {
    name.starts_with(".data")
        || name.starts_with(".rodata")
        || name.starts_with(".bss")
        || name == "__const"
        || name == "__data"
        || name == "__literal8"
        || name == "__literal16"
}

/// Parses a single `.o` object (ELF64 LE or Mach-O 64 LE) or Unix `ar` archive (`.rlib`).
pub fn parse_object_or_archive(bytes: &[u8]) -> ObjParseOutcome {
    if bytes.len() < 8 {
        return ObjParseOutcome::Incomplete("object file too short".into());
    }
    // Reject LLVM bitcode / LTO wrappers explicitly so we fail closed.
    if bytes.starts_with(b"BC\xc0\xde") || read_u32_le(bytes, 0) == Some(0x0B17_C0DE) {
        return ObjParseOutcome::Incomplete("LLVM bitcode / LTO object not supported".into());
    }
    if bytes.starts_with(b"!<arch>\n") {
        return parse_archive_relocs(bytes);
    }
    if bytes.starts_with(b"\x7fELF") {
        return parse_elf64_le(bytes);
    }
    if read_u32_le(bytes, 0) == Some(0xFEED_FACF) {
        return parse_macho64_le(bytes);
    }
    ObjParseOutcome::Incomplete("unrecognized object magic".into())
}

/// Parses every `.o` member inside a Unix/BSD/GNU `ar` archive (`.rlib`).
pub fn parse_archive_relocs(bytes: &[u8]) -> ObjParseOutcome {
    if !bytes.starts_with(b"!<arch>\n") {
        return ObjParseOutcome::Incomplete("not an ar archive".into());
    }
    let mut combined = ObjRelocGraph::default();
    let mut pos = 8usize;
    let mut gnu_long_names: &[u8] = &[];
    let mut saw_object = false;

    while pos + 60 <= bytes.len() {
        if pos % 2 == 1 {
            pos += 1;
            if pos + 60 > bytes.len() {
                break;
            }
        }
        let hdr = &bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return ObjParseOutcome::Incomplete("corrupt ar member header".into());
        }
        let raw_name = std::str::from_utf8(&hdr[0..16]).unwrap_or("").trim();
        let size_str = std::str::from_utf8(&hdr[48..58]).unwrap_or("").trim();
        let Ok(size) = size_str.parse::<usize>() else {
            return ObjParseOutcome::Incomplete("invalid ar member size".into());
        };
        let data_start = pos + 60;
        let Some(data_end) = data_start.checked_add(size) else {
            return ObjParseOutcome::Incomplete("ar member size overflow".into());
        };
        if data_end > bytes.len() {
            return ObjParseOutcome::Incomplete("truncated ar member".into());
        }
        let mut member = &bytes[data_start..data_end];
        let name = if let Some(bsd_len) = raw_name.strip_prefix("#1/") {
            let n = bsd_len.parse::<usize>().unwrap_or(0);
            if n > member.len() {
                return ObjParseOutcome::Incomplete("truncated BSD ar filename".into());
            }
            let nm = read_fixed_cstr(&member[..n]);
            member = &member[n..];
            nm
        } else if raw_name == "//" {
            gnu_long_names = member;
            pos = data_end;
            continue;
        } else if let Some(off_s) = raw_name.strip_prefix('/') {
            if let Ok(off) = off_s.parse::<usize>() {
                let slice = gnu_long_names.get(off..).unwrap_or(&[]);
                let end = slice
                    .iter()
                    .position(|&c| c == b'/' || c == b'\n' || c == 0)
                    .unwrap_or(slice.len());
                String::from_utf8_lossy(&slice[..end]).into_owned()
            } else {
                String::new()
            }
        } else {
            raw_name.trim_end_matches('/').to_string()
        };

        pos = data_end;
        if name.is_empty()
            || name == "/"
            || name == "__.SYMDEF"
            || name == "__.SYMDEF SORTED"
            || name == "lib.rmeta"
            || !name.ends_with(".o")
        {
            continue;
        }
        saw_object = true;
        match parse_object_or_archive(member) {
            ObjParseOutcome::Complete(g) => combined.merge(g),
            ObjParseOutcome::Incomplete(reason) => {
                return ObjParseOutcome::Incomplete(format!("archive member `{name}`: {reason}"));
            }
        }
    }
    if !saw_object {
        return ObjParseOutcome::Incomplete("ar archive contained zero .o members".into());
    }
    ObjParseOutcome::Complete(combined)
}

#[derive(Clone)]
struct ElfSec {
    name: String,
    sh_type: u32,
    sh_flags: u64,
    sh_offset: usize,
    sh_size: usize,
    sh_link: usize,
    sh_info: usize,
    sh_entsize: usize,
}

fn parse_elf64_le(bytes: &[u8]) -> ObjParseOutcome {
    if bytes.len() < 64 || bytes[4] != 2 || bytes[5] != 1 {
        return ObjParseOutcome::Incomplete("unsupported ELF class/endianness".into());
    }
    let e_type = read_u16_le(bytes, 16).unwrap_or(0);
    if e_type != 1 {
        return ObjParseOutcome::Incomplete(format!("ELF is not relocatable ET_REL (type={e_type})"));
    }
    let e_shoff = read_u64_le(bytes, 40).unwrap_or(0) as usize;
    let e_shentsize = read_u16_le(bytes, 58).unwrap_or(0) as usize;
    let e_shnum = read_u16_le(bytes, 60).unwrap_or(0) as usize;
    let e_shstrndx = read_u16_le(bytes, 62).unwrap_or(0) as usize;
    if e_shentsize < 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return ObjParseOutcome::Incomplete("invalid ELF section header table".into());
    }
    let mut raw_secs = Vec::new();
    for i in 0..e_shnum {
        let off = match e_shoff.checked_add(i * e_shentsize) {
            Some(o) if o + 64 <= bytes.len() => o,
            _ => return ObjParseOutcome::Incomplete("ELF section header out of bounds".into()),
        };
        raw_secs.push((
            read_u32_le(bytes, off).unwrap_or(0) as usize,
            read_u32_le(bytes, off + 4).unwrap_or(0),
            read_u64_le(bytes, off + 8).unwrap_or(0),
            read_u64_le(bytes, off + 24).unwrap_or(0) as usize,
            read_u64_le(bytes, off + 32).unwrap_or(0) as usize,
            read_u32_le(bytes, off + 40).unwrap_or(0) as usize,
            read_u32_le(bytes, off + 44).unwrap_or(0) as usize,
            read_u64_le(bytes, off + 56).unwrap_or(0) as usize,
        ));
    }
    let (_, _, _, shstr_off, shstr_sz, _, _, _) = raw_secs[e_shstrndx];
    let Some(shstr) = bytes.get(shstr_off..shstr_off.saturating_add(shstr_sz)) else {
        return ObjParseOutcome::Incomplete("ELF shstrtab out of bounds".into());
    };
    let secs: Vec<ElfSec> = raw_secs
        .into_iter()
        .map(|(nm, sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_info, sh_entsize)| ElfSec {
            name: read_cstr(shstr, nm),
            sh_type,
            sh_flags,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_entsize,
        })
        .collect();

    let Some(sym_sec) = secs.iter().find(|s| s.sh_type == 2) else {
        return ObjParseOutcome::Incomplete("ELF missing SHT_SYMTAB".into());
    };
    let Some(str_sec) = secs.get(sym_sec.sh_link) else {
        return ObjParseOutcome::Incomplete("ELF symtab sh_link invalid".into());
    };
    let Some(strtab) = bytes.get(str_sec.sh_offset..str_sec.sh_offset.saturating_add(str_sec.sh_size)) else {
        return ObjParseOutcome::Incomplete("ELF strtab out of bounds".into());
    };

    let (syms, sec_syms, mut graph) = match decode_elf_symbols(bytes, sym_sec, strtab, &secs) {
        Ok(v) => v,
        Err(incomplete) => return incomplete,
    };
    if let Err(incomplete) = apply_elf_relocs(bytes, &secs, &syms, &sec_syms, &mut graph) {
        return incomplete;
    }
    ObjParseOutcome::Complete(graph)
}

#[derive(Clone)]
struct ElfSym {
    name: String,
    st_type: u8,
    st_shndx: usize,
}

type SecSymMap = BTreeMap<usize, Vec<(u64, String)>>;

fn elf_section_tag(prefix: &str, name: &str) -> String {
    let mut s = String::with_capacity(prefix.len() + name.len());
    s.push_str(prefix);
    s.push_str(name);
    s
}

fn is_elf_non_function_marker(name: &str, st_info: u8, is_exec: bool) -> bool {
    let bind = st_info >> 4;
    let st_type = st_info & 0x0f;
    if bind != 0 || st_type != 0 {
        return false;
    }
    // ARM/AArch64 ELF ABI mapping symbols (`$x`, `$d`, `$a`, `$t`, `$x.0`, `$d.1`, ...) mark
    // instruction vs data spans inside every section and are never callable functions.
    if matches!(name, "$x" | "$d" | "$a" | "$t")
        || name.starts_with("$x.")
        || name.starts_with("$d.")
        || name.starts_with("$a.")
        || name.starts_with("$t.")
    {
        return true;
    }
    // Local assembler basic-block labels (`.LBB0_1`, `.Ltmp0`, ...) inside executable sections
    // belong to their enclosing function and must not trigger shared-section collapse.
    is_exec && name.starts_with(".L")
}

fn decode_elf_symbols(
    bytes: &[u8],
    sym_sec: &ElfSec,
    strtab: &[u8],
    secs: &[ElfSec],
) -> Result<(Vec<ElfSym>, SecSymMap, ObjRelocGraph), ObjParseOutcome> {
    let entsz = sym_sec.sh_entsize.max(24);
    let count = sym_sec.sh_size / entsz;
    let mut syms = Vec::new();
    let mut sec_syms: BTreeMap<usize, Vec<(u64, String)>> = BTreeMap::new();
    let mut graph = ObjRelocGraph::default();

    for i in 0..count {
        let off = sym_sec.sh_offset + i * entsz;
        if off + 24 > bytes.len() {
            return Err(ObjParseOutcome::Incomplete("ELF sym entry out of bounds".into()));
        }
        let st_name = read_u32_le(bytes, off).unwrap_or(0) as usize;
        let st_info = bytes[off + 4];
        let st_type = st_info & 0x0f;
        let st_shndx = read_u16_le(bytes, off + 6).unwrap_or(0) as usize;
        let st_value = read_u64_le(bytes, off + 8).unwrap_or(0);
        let name = if st_type == 3 && st_shndx < secs.len() {
            elf_section_tag("$sec:", &secs[st_shndx].name)
        } else {
            read_cstr(strtab, st_name)
        };
        if st_shndx > 0 && st_shndx < secs.len() && !name.is_empty() && st_type != 3 && st_type != 4 {
            let sec = &secs[st_shndx];
            let sname = &sec.name;
            let is_exec = (sec.sh_flags & 0x4) != 0;
            if !is_ignorable_debug_section(sname) && !is_elf_non_function_marker(&name, st_info, is_exec) {
                let mut flags = 0u32;
                if is_data_section(sname) {
                    flags |= NODE_FLAG_VTABLE_DATA;
                }
                *graph.defined_symbols.entry(name.clone()).or_insert(0) |= flags;
                sec_syms.entry(st_shndx).or_default().push((st_value, name.clone()));
            }
        }
        syms.push(ElfSym {
            name,
            st_type,
            st_shndx,
        });
    }

    for (&shndx, list) in &mut sec_syms {
        list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let sec = &secs[shndx];
        let is_exec = (sec.sh_flags & 0x4) != 0;
        if is_exec && list.len() > 1 {
            graph.had_shared_section = true;
            let collapsed = elf_section_tag("$collapsed_sec:", &sec.name);
            *graph.defined_symbols.entry(collapsed.clone()).or_insert(0) |=
                NODE_FLAG_COLLAPSED_SECTION;
            for (_, nm) in list.iter() {
                *graph.defined_symbols.entry(nm.clone()).or_insert(0) |=
                    NODE_FLAG_COLLAPSED_SECTION;
                graph
                    .reverse_edges
                    .entry(nm.clone())
                    .or_default()
                    .insert(collapsed.clone());
                graph
                    .reverse_edges
                    .entry(collapsed.clone())
                    .or_default()
                    .insert(nm.clone());
            }
        }
    }
    Ok((syms, sec_syms, graph))
}

fn find_owner_in_sorted(list: &[(u64, String)], offset: u64) -> Option<&str> {
    if list.is_empty() {
        return None;
    }
    let idx = list.partition_point(|(addr, _)| *addr <= offset);
    if idx == 0 {
        Some(list[0].1.as_str())
    } else {
        Some(list[idx - 1].1.as_str())
    }
}

fn apply_elf_relocs(
    bytes: &[u8],
    secs: &[ElfSec],
    syms: &[ElfSym],
    sec_syms: &BTreeMap<usize, Vec<(u64, String)>>,
    graph: &mut ObjRelocGraph,
) -> Result<(), ObjParseOutcome> {
    for rsec in secs {
        let is_rela = rsec.sh_type == 4;
        let is_rel = rsec.sh_type == 9;
        if !is_rela && !is_rel {
            continue;
        }
        let target_shndx = rsec.sh_info;
        let Some(src_sec) = secs.get(target_shndx) else {
            continue;
        };
        if is_ignorable_debug_section(&src_sec.name) {
            continue;
        }
        let entsz = rsec.sh_entsize.max(if is_rela { 24 } else { 16 });
        let count = rsec.sh_size / entsz;
        let is_init = is_init_section(&src_sec.name);

        for i in 0..count {
            let off = rsec.sh_offset + i * entsz;
            if off + (if is_rela { 24 } else { 16 }) > bytes.len() {
                return Err(ObjParseOutcome::Incomplete("ELF reloc out of bounds".into()));
            }
            let r_offset = read_u64_le(bytes, off).unwrap_or(0);
            let r_info = read_u64_le(bytes, off + 8).unwrap_or(0);
            let r_addend = if is_rela {
                read_u64_le(bytes, off + 16).unwrap_or(0) as i64
            } else {
                0
            };
            let sym_idx = (r_info >> 32) as usize;
            let r_type = (r_info & 0xFFFF_FFFF) as u32;
            let Some(tsym) = syms.get(sym_idx) else {
                continue;
            };
            // Resolve ELF targets. For STT_SECTION relocations with PC-relative types (x86_64
            // PC32=2, PLT32=4, GOTPCREL=9, GOTPCRELX=41, REX_GOTPCRELX=42) or negative addends,
            // conservatively include both `add` and `add + 4` owners so PC-bias never misses an
            // adjacent data/function-pointer symbol.
            let mut callees: Vec<String> = Vec::new();
            if tsym.st_type == 3 && tsym.st_shndx < secs.len() {
                let is_pcrel = matches!(r_type, 2 | 4 | 9 | 41 | 42) || r_addend < 0;
                let base_add = u64::try_from(r_addend.max(0)).unwrap_or(0);
                if let Some(list) = sec_syms.get(&tsym.st_shndx) {
                    if let Some(c) = find_owner_in_sorted(list, base_add) {
                        callees.push(c.to_string());
                    }
                    if is_pcrel {
                        let adj = u64::try_from((r_addend + 4).max(0)).unwrap_or(0);
                        if let Some(c2) = find_owner_in_sorted(list, adj)
                            && !callees.iter().any(|x| x == c2)
                        {
                            callees.push(c2.to_string());
                        }
                    }
                }
                if callees.is_empty() {
                    callees.push(elf_section_tag("$sec:", &secs[tsym.st_shndx].name));
                }
            } else if !tsym.name.is_empty() {
                callees.push(tsym.name.clone());
            } else {
                continue;
            }

            if is_init {
                for callee in callees {
                    *graph.defined_symbols.entry(callee).or_insert(0) |= NODE_FLAG_INIT_ROOT;
                }
                continue;
            }
            let caller = sec_syms
                .get(&target_shndx)
                .and_then(|list| find_owner_in_sorted(list, r_offset))
                .map(str::to_string)
                .unwrap_or_else(|| elf_section_tag("$sec:", &src_sec.name));
            for callee in callees {
                if caller != callee {
                    graph.reverse_edges.entry(callee).or_default().insert(caller.clone());
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone)]
struct MachoSec {
    segname: String,
    sectname: String,
    addr: u64,
    reloff: usize,
    nreloc: usize,
}

fn macho_section_tag(seg: &str, sect: &str) -> String {
    let mut s = String::with_capacity(6 + seg.len() + sect.len());
    s.push_str("$sec:");
    s.push_str(seg);
    s.push(',');
    s.push_str(sect);
    s
}

struct MachoHeaders {
    secs: Vec<MachoSec>,
    symoff: usize,
    nsyms: usize,
    stroff: usize,
    strsize: usize,
}

fn parse_macho_load_cmds(bytes: &[u8], ncmds: usize) -> Result<MachoHeaders, ObjParseOutcome> {
    let mut pos = 32usize;
    let mut secs = Vec::new();
    let (mut symoff, mut nsyms, mut stroff, mut strsize) = (0, 0, 0, 0);
    for _ in 0..ncmds {
        if pos + 8 > bytes.len() {
            return Err(ObjParseOutcome::Incomplete("Mach-O load command truncated".into()));
        }
        let cmd = read_u32_le(bytes, pos).unwrap_or(0);
        let cmdsize = read_u32_le(bytes, pos + 4).unwrap_or(0) as usize;
        if cmdsize < 8 || pos + cmdsize > bytes.len() {
            return Err(ObjParseOutcome::Incomplete("Mach-O load command size invalid".into()));
        }
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = read_u32_le(bytes, pos + 64).unwrap_or(0) as usize;
            let mut spos = pos + 72;
            for _ in 0..nsects {
                if spos + 80 > pos + cmdsize {
                    return Err(ObjParseOutcome::Incomplete("Mach-O section64 truncated".into()));
                }
                secs.push(MachoSec {
                    sectname: read_fixed_cstr(&bytes[spos..spos + 16]),
                    segname: read_fixed_cstr(&bytes[spos + 16..spos + 32]),
                    addr: read_u64_le(bytes, spos + 32).unwrap_or(0),
                    reloff: read_u32_le(bytes, spos + 56).unwrap_or(0) as usize,
                    nreloc: read_u32_le(bytes, spos + 60).unwrap_or(0) as usize,
                });
                spos += 80;
            }
        } else if cmd == 0x2 && cmdsize >= 24 {
            symoff = read_u32_le(bytes, pos + 8).unwrap_or(0) as usize;
            nsyms = read_u32_le(bytes, pos + 12).unwrap_or(0) as usize;
            stroff = read_u32_le(bytes, pos + 16).unwrap_or(0) as usize;
            strsize = read_u32_le(bytes, pos + 20).unwrap_or(0) as usize;
        }
        pos += cmdsize;
    }
    Ok(MachoHeaders { secs, symoff, nsyms, stroff, strsize })
}

fn apply_macho_relocs(
    bytes: &[u8],
    secs: &[MachoSec],
    syms: &[String],
    sec_syms: &SecSymMap,
    graph: &mut ObjRelocGraph,
) -> Result<(), ObjParseOutcome> {
    for (idx, sec) in secs.iter().enumerate() {
        let sec_ord = idx + 1;
        if is_ignorable_debug_section(&sec.sectname) || sec.nreloc == 0 {
            continue;
        }
        let is_init = is_init_section(&sec.sectname);
        for r in 0..sec.nreloc {
            let roff = sec.reloff + r * 8;
            if roff + 8 > bytes.len() {
                return Err(ObjParseOutcome::Incomplete("Mach-O relocation out of bounds".into()));
            }
            let r_addr = read_i32_le(bytes, roff).unwrap_or(0);
            if r_addr < 0 {
                continue;
            }
            let r_info = read_u32_le(bytes, roff + 4).unwrap_or(0);
            let symnum = (r_info & 0x00FF_FFFF) as usize;
            let r_extern = ((r_info >> 27) & 1) == 1;
            let abs_addr = sec.addr.saturating_add(r_addr as u64);
            let caller = sec_syms
                .get(&sec_ord)
                .and_then(|list| find_owner_in_sorted(list, abs_addr))
                .map(str::to_string)
                .unwrap_or_else(|| macho_section_tag(&sec.segname, &sec.sectname));
            if r_extern {
                let Some(callee) = syms.get(symnum).filter(|s| !s.is_empty()).cloned() else {
                    continue;
                };
                if is_init {
                    *graph.defined_symbols.entry(callee).or_insert(0) |= NODE_FLAG_INIT_ROOT;
                } else if caller != callee {
                    graph.reverse_edges.entry(callee).or_default().insert(caller);
                }
            } else if symnum > 0 && symnum <= secs.len() {
                // Mach-O local section-ordinal relocation: conservatively link caller to the
                // section tag AND every defined symbol in that target section so static `fn()`
                // tables and anonymous data sections never drop reverse edges.
                let target_sec = &secs[symnum - 1];
                let sec_tag = macho_section_tag(&target_sec.segname, &target_sec.sectname);
                if is_init {
                    *graph.defined_symbols.entry(sec_tag.clone()).or_insert(0) |= NODE_FLAG_INIT_ROOT;
                } else if caller != sec_tag {
                    graph.reverse_edges.entry(sec_tag.clone()).or_default().insert(caller.clone());
                }
                if let Some(target_syms) = sec_syms.get(&symnum) {
                    for (_, tsym) in target_syms {
                        if is_init {
                            *graph.defined_symbols.entry(tsym.clone()).or_insert(0) |= NODE_FLAG_INIT_ROOT;
                        } else if caller != *tsym {
                            graph.reverse_edges.entry(tsym.clone()).or_default().insert(caller.clone());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn parse_macho64_le(bytes: &[u8]) -> ObjParseOutcome {
    if bytes.len() < 32 {
        return ObjParseOutcome::Incomplete("Mach-O header truncated".into());
    }
    let filetype = read_u32_le(bytes, 12).unwrap_or(0);
    if filetype != 1 {
        return ObjParseOutcome::Incomplete(format!("Mach-O is not MH_OBJECT (filetype={filetype})"));
    }
    let ncmds = read_u32_le(bytes, 16).unwrap_or(0) as usize;
    let hdr = match parse_macho_load_cmds(bytes, ncmds) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let Some(strtab) = bytes.get(hdr.stroff..hdr.stroff.saturating_add(hdr.strsize)) else {
        return ObjParseOutcome::Incomplete("Mach-O strtab out of bounds".into());
    };
    let mut syms: Vec<String> = Vec::new();
    let mut sec_syms: SecSymMap = BTreeMap::new();
    let mut graph = ObjRelocGraph::default();

    for i in 0..hdr.nsyms {
        let off = hdr.symoff + i * 16;
        if off + 16 > bytes.len() {
            return ObjParseOutcome::Incomplete("Mach-O nlist64 out of bounds".into());
        }
        let n_strx = read_u32_le(bytes, off).unwrap_or(0) as usize;
        let n_type = bytes[off + 4];
        let n_sect = bytes[off + 5] as usize;
        let n_value = read_u64_le(bytes, off + 8).unwrap_or(0);
        let name = read_cstr(strtab, n_strx);
        if (n_type & 0xE0) == 0 && (n_type & 0x0E) == 0x0E && n_sect > 0 && n_sect <= hdr.secs.len() && !name.is_empty() {
            let s = &hdr.secs[n_sect - 1];
            if !is_ignorable_debug_section(&s.sectname) {
                let mut flags = 0u32;
                if is_data_section(&s.sectname) {
                    flags |= NODE_FLAG_VTABLE_DATA;
                }
                *graph.defined_symbols.entry(name.clone()).or_insert(0) |= flags;
                sec_syms.entry(n_sect).or_default().push((n_value, name.clone()));
            }
        }
        syms.push(name);
    }
    for list in sec_syms.values_mut() {
        list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    }
    if let Err(e) = apply_macho_relocs(bytes, &hdr.secs, &syms, &sec_syms, &mut graph) {
        return e;
    }
    ObjParseOutcome::Complete(graph)
}

/// Demangles Rust legacy (`_ZN...E`) and v0 (`_R...`) symbol names into canonical `::`-separated
/// path segments (stripping leading Mach-O `_` and hash disambiguators) for matching concrete
/// AST function paths.
pub fn demangle_rust_path(raw: &str) -> Option<String> {
    let s = raw.strip_prefix("__").unwrap_or_else(|| raw.strip_prefix('_').unwrap_or(raw));
    if let Some(rest) = s.strip_prefix("ZN") {
        return demangle_legacy(rest);
    }
    if let Some(rest) = s.strip_prefix('R') {
        return demangle_v0_path(rest);
    }
    None
}

fn demangle_legacy(mut rest: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    while !rest.is_empty() && !rest.starts_with('E') {
        let digits_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_end == 0 {
            break;
        }
        let len: usize = rest[..digits_end].parse().ok()?;
        rest = &rest[digits_end..];
        if len > rest.len() || !rest.is_char_boundary(len) {
            return None;
        }
        let seg = &rest[..len];
        rest = &rest[len..];
        parts.push(unescape_legacy_seg(seg));
    }
    if parts.last().is_some_and(|p| p.len() == 17 && p.starts_with('h') && p[1..].bytes().all(|b| b.is_ascii_hexdigit())) {
        parts.pop();
    }
    if parts.is_empty() { None } else { Some(parts.join("::")) }
}

fn unescape_legacy_seg(seg: &str) -> String {
    let s = seg.strip_prefix("_$").map_or(seg, |_| seg);
    s.replace("$LT$", "<")
        .replace("$GT$", ">")
        .replace("$RF$", "&")
        .replace("$LP$", "(")
        .replace("$RP$", ")")
        .replace("$C$", ",")
        .replace("$SP$", "@")
        .replace("$u20$", " ")
        .replace("..", "::")
}

fn demangle_v0_path(rest: &str) -> Option<String> {
    // Parse Rust v0 identifier segments (`<len>[_]<ident>`), properly skipping base-62
    // disambiguators (`s<base62>_`, e.g. `Cs7_3foo4leaf` -> `foo::leaf`).
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut segs: Vec<String> = Vec::new();
    while i < bytes.len() {
        // Skip v0 base-62 disambiguator `s<base62>_` (follows `C`, `N`, `X`, `M`, etc.)
        if bytes[i] == b's'
            && i > 0
            && matches!(bytes[i - 1], b'C' | b'v' | b't' | b'k' | b'c' | b'X' | b'M' | b'S')
        {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'_' {
                i = j + 1;
                continue;
            }
        }
        // Skip backreferences `B<base62>_`
        if bytes[i] == b'B' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'_' {
                i = j + 1;
                continue;
            }
        }
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let Ok(len) = rest[start..i].parse::<usize>() else {
                break;
            };
            if i < bytes.len() && bytes[i] == b'_' {
                i += 1;
            }
            if let Some(end) = i.checked_add(len)
                && len > 0
                && end <= bytes.len()
                && rest.is_char_boundary(i)
                && rest.is_char_boundary(end)
            {
                let ident = &rest[i..end];
                if ident.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
                    segs.push(ident.to_string());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    if segs.is_empty() { None } else { Some(segs.join("::")) }
}
