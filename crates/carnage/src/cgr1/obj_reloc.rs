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

fn is_local_asm_label(name: &str) -> bool {
    name.starts_with("ltmp")
        || name.starts_with("Ltmp")
        || name.starts_with(".L")
        || name.starts_with("l_anon.")
        || name.starts_with("L_anon.")
        || name.starts_with("lCPI")
        || name.starts_with("LCPI")
}

fn scope_local_asm_label(obj_tag: u64, name: String) -> String {
    if is_local_asm_label(&name) {
        format!("$local:{obj_tag:016x}:{name}")
    } else {
        name
    }
}

fn quick_obj_tag(bytes: &[u8]) -> u64 {
    let h = blake3::hash(bytes);
    let b = h.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn is_init_or_fini_section_name(name: &str) -> bool {
    name.starts_with(".init_array")
        || name.starts_with(".fini_array")
        || name.starts_with(".ctors")
        || name.starts_with(".dtors")
        || name.starts_with(".preinit_array")
        || name == "__mod_init_func"
        || name == "__mod_init_func_vec"
        || name == "__mod_term_func"
        || name == "__mod_term_func_vec"
}

fn is_ignorable_debug_section(name: &str) -> bool {
    name.starts_with(".debug")
        || name.starts_with(".eh_frame")
        || name.starts_with(".rela.eh_frame")
        || name.starts_with(".rela.debug")
        || name.starts_with(".gcc_except_table")
        || name.starts_with(".rela.gcc_except_table")
        || name.starts_with(".ARM.exidx")
        || name.starts_with(".ARM.extab")
        || name == "__eh_frame"
        || name == "__compact_unwind"
        || name == "__gcc_except_tab"
        || name == "__unwind_info"
        || name == ".comment"
        || name == ".note"
        || name.starts_with(".note.")
        || name == ".llvm_addrsig"
        || name == ".group"
}

fn is_data_section(name: &str) -> bool {
    name == ".data"
        || name.starts_with(".data.")
        || name == ".rodata"
        || name.starts_with(".rodata.")
        || name == ".bss"
        || name.starts_with(".bss.")
        || name == ".tdata"
        || name.starts_with(".tdata.")
        || name == ".tbss"
        || name.starts_with(".tbss.")
        || name == ".ldata"
        || name.starts_with(".ldata.")
        || name == ".lrodata"
        || name.starts_with(".lrodata.")
        || name == ".lbss"
        || name.starts_with(".lbss.")
        || name == ".got"
        || name.starts_with(".got.")
        || name == "__const"
        || name == "__data"
        || name == "__bss"
        || name == "__common"
        || name == "__cstring"
        || name == "__ustring"
        || name == "__literal4"
        || name == "__literal8"
        || name == "__literal16"
        || name == "__got"
        || name == "__thread_vars"
        || name == "__thread_data"
        || name == "__thread_bss"
        || name == "__thread_ptr"
        || name == "__la_symbol_ptr"
        || name == "__nl_symbol_ptr"
}

fn is_standard_elf_section(name: &str) -> bool {
    name == ".text"
        || name.starts_with(".text.")
        || name.starts_with(".gnu.linkonce.t.")
        || name == ".ltext"
        || name.starts_with(".ltext.")
        || name == ".plt"
        || name.starts_with(".plt.")
        || is_data_section(name)
}

fn is_elf_custom_or_init_section(sec: &ElfSec) -> bool {
    // SHT_INIT_ARRAY=14, SHT_FINI_ARRAY=15, SHT_PREINIT_ARRAY=16
    if matches!(sec.sh_type, 14..=16) || is_init_or_fini_section_name(&sec.name) {
        return true;
    }
    // Any SHF_ALLOC (0x2) non-debug section outside the standard compiler allowlist
    // (e.g. `#[link_section = "hooks"]`, `linkme`, `inventory`) is a custom runtime root.
    (sec.sh_flags & 0x2) != 0
        && !is_ignorable_debug_section(&sec.name)
        && !is_standard_elf_section(&sec.name)
}

fn is_ignorable_macho_section(seg: &str, sect: &str) -> bool {
    seg == "__DWARF"
        || (seg == "__LD" && sect == "__compact_unwind")
        || is_ignorable_debug_section(sect)
}

fn is_standard_macho_section(seg: &str, sect: &str) -> bool {
    matches!(
        (seg, sect),
        ("__TEXT", "__text" | "__stubs" | "__stub_helper" | "__const" | "__cstring" | "__ustring" | "__literal4" | "__literal8" | "__literal16")
            | ("__DATA_CONST", "__const" | "__got")
            | ("__DATA", "__const" | "__data" | "__bss" | "__common" | "__thread_vars" | "__thread_data" | "__thread_bss" | "__thread_ptr" | "__la_symbol_ptr" | "__nl_symbol_ptr")
    )
}

fn is_macho_custom_or_init_section(sec: &MachoSec) -> bool {
    // S_MOD_INIT_FUNC_POINTERS=0x9, S_MOD_TERM_FUNC_POINTERS=0xA, S_INIT_FUNC_OFFSETS=0x16
    let sec_type = sec.flags & 0xFF;
    if matches!(sec_type, 0x9 | 0xA | 0x16) || is_init_or_fini_section_name(&sec.sectname) {
        return true;
    }
    !is_ignorable_macho_section(&sec.segname, &sec.sectname)
        && !is_standard_macho_section(&sec.segname, &sec.sectname)
}

/// True for externally visible unmangled C / FFI / allocator / panic-handler entry points
/// (`#[no_mangle]`, `#[export_name]`, `#[global_allocator]` `__rg_*`/`__rust_alloc*` including
/// Rust v0-mangled `__rustc::__rust_alloc*` shims, `rust_begin_unwind`) that external code, C
/// archives, or runtime hooks may invoke without a Rust call relocation.
fn is_exported_unmangled_entry(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if let Some(demangled) = demangle_rust_path(name) {
        return is_rust_allocator_or_panic_hook(&demangled);
    }
    let bare = name.strip_prefix('_').unwrap_or(name);
    if matches!(
        bare,
        "main"
            | "rust_eh_personality"
            | "__rust_probestack"
            | "_rust_probestack"
            | "rust_probestack"
    ) {
        return false;
    }
    if name.starts_with("DW.ref.")
        || name.starts_with("GCC_except_table")
        || name.starts_with(".L")
        || name.starts_with("ltmp")
        || name.starts_with("Ltmp")
        || bare.starts_with("__rust_no_alloc_shim_is_unstable")
        || bare.starts_with("_rust_no_alloc_shim_is_unstable")
        || bare.starts_with("rust_no_alloc_shim_is_unstable")
    {
        return false;
    }
    true
}

fn is_rust_allocator_or_panic_hook(demangled: &str) -> bool {
    let last = demangled.rsplit("::").next().unwrap_or(demangled);
    matches!(
        last,
        "__rust_alloc"
            | "__rust_dealloc"
            | "__rust_realloc"
            | "__rust_alloc_zeroed"
            | "__rust_alloc_error_handler"
            | "__rg_alloc"
            | "__rg_dealloc"
            | "__rg_realloc"
            | "__rg_alloc_zeroed"
            | "__rg_oom"
            | "rust_begin_unwind"
    )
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
    let e_machine = read_u16_le(bytes, 18).unwrap_or(0);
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
    if let Err(incomplete) = apply_elf_relocs(bytes, e_machine, &secs, &syms, &sec_syms, &mut graph) {
        return incomplete;
    }
    ObjParseOutcome::Complete(graph)
}

#[derive(Clone)]
struct ElfSym {
    name: String,
    st_type: u8,
    st_shndx: usize,
    st_value: u64,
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
    let obj_tag = quick_obj_tag(bytes);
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
        let st_bind = st_info >> 4;
        let st_type = st_info & 0x0f;
        let st_shndx = read_u16_le(bytes, off + 6).unwrap_or(0) as usize;
        let st_value = read_u64_le(bytes, off + 8).unwrap_or(0);
        if st_shndx == 0xFFFF {
            return Err(ObjParseOutcome::Incomplete("ELF SHN_XINDEX not supported".into()));
        }
        let raw_name = if st_type == 3 && st_shndx < secs.len() {
            elf_section_tag("$sec:", &secs[st_shndx].name)
        } else {
            read_cstr(strtab, st_name)
        };
        let name = if st_bind == 0 {
            scope_local_asm_label(obj_tag, raw_name)
        } else {
            raw_name
        };
        if st_shndx == 0xFFF2 && !name.is_empty() {
            // SHN_COMMON symbol: treat as runtime root so cross-object tentative definitions widen.
            *graph.defined_symbols.entry(name.clone()).or_insert(0) |= NODE_FLAG_INIT_ROOT;
        } else if st_shndx > 0 && st_shndx < secs.len() && !name.is_empty() && st_type != 3 && st_type != 4 {
            let sec = &secs[st_shndx];
            let sname = &sec.name;
            let is_exec = (sec.sh_flags & 0x4) != 0;
            if !is_ignorable_debug_section(sname) && !is_elf_non_function_marker(&name, st_info, is_exec) {
                let mut flags = 0u32;
                if is_data_section(sname) {
                    flags |= NODE_FLAG_VTABLE_DATA;
                }
                if is_elf_custom_or_init_section(sec)
                    || st_type == 10 // STT_GNU_IFUNC
                    || (matches!(st_bind, 1 | 2) && is_exported_unmangled_entry(&name))
                {
                    flags |= NODE_FLAG_INIT_ROOT;
                }
                *graph.defined_symbols.entry(name.clone()).or_insert(0) |= flags;
                sec_syms.entry(st_shndx).or_default().push((st_value, name.clone()));
            }
        }
        syms.push(ElfSym {
            name,
            st_type,
            st_shndx,
            st_value,
        });
    }

    for (&shndx, list) in &mut sec_syms {
        list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        connect_identical_addr_aliases(list, &mut graph);
        let sec = &secs[shndx];
        let is_exec = (sec.sh_flags & 0x4) != 0;
        let distinct_addrs = count_distinct_addrs(list);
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
        } else if !is_exec && is_data_section(&sec.name) && distinct_addrs > 1 {
            // Normal `rustc` emits `-fdata-sections` (1 symbol per data section); a shared data
            // section (e.g. `global_asm!` `.data` with adjacent slots) is connected via a section
            // hub so cross-object named-symbol addends (`slots + 8 -> second`) preserve reachability.
            let hub = elf_section_tag("$shared_data:", &sec.name);
            *graph.defined_symbols.entry(hub.clone()).or_insert(0) |= NODE_FLAG_VTABLE_DATA;
            for (_, nm) in list.iter() {
                graph.reverse_edges.entry(nm.clone()).or_default().insert(hub.clone());
                graph.reverse_edges.entry(hub.clone()).or_default().insert(nm.clone());
            }
        }
    }
    Ok((syms, sec_syms, graph))
}

fn count_distinct_addrs(list: &[(u64, String)]) -> usize {
    let mut count = 0usize;
    let mut prev: Option<u64> = None;
    for (addr, _) in list {
        if prev != Some(*addr) {
            count += 1;
            prev = Some(*addr);
        }
    }
    count
}

/// Connects every group of symbols sharing an identical section offset bidirectionally so weak
/// aliases, data aliases, and local assembler markers (`ltmp0`) can never shadow each other.
fn connect_identical_addr_aliases(list: &[(u64, String)], graph: &mut ObjRelocGraph) {
    let mut i = 0usize;
    while i < list.len() {
        let addr = list[i].0;
        let mut j = i + 1;
        while j < list.len() && list[j].0 == addr {
            j += 1;
        }
        if j - i > 1 {
            let anchor = &list[i].1;
            for (_, peer) in &list[i + 1..j] {
                if anchor != peer {
                    graph.reverse_edges.entry(anchor.clone()).or_default().insert(peer.clone());
                    graph.reverse_edges.entry(peer.clone()).or_default().insert(anchor.clone());
                }
            }
        }
        i = j;
    }
}

/// Returns ALL symbols sharing the matched start address `<= offset` in `list`.
fn find_owners_in_sorted(list: &[(u64, String)], offset: u64) -> Vec<&str> {
    if list.is_empty() {
        return Vec::new();
    }
    let idx = list.partition_point(|(addr, _)| *addr <= offset);
    let anchor_idx = if idx == 0 { 0 } else { idx - 1 };
    let target_addr = list[anchor_idx].0;
    let mut start = anchor_idx;
    while start > 0 && list[start - 1].0 == target_addr {
        start -= 1;
    }
    let mut end = anchor_idx + 1;
    while end < list.len() && list[end].0 == target_addr {
        end += 1;
    }
    list[start..end].iter().map(|(_, s)| s.as_str()).collect()
}

fn is_elf_standard_zero_addend(e_machine: u16, r_type: u32, r_addend: i64) -> bool {
    if r_addend == 0 {
        return true;
    }
    // x86_64 (EM_X86_64 = 62) PC-relative relocations encode a standard `-4` instruction-end bias.
    e_machine == 62 && r_addend == -4 && matches!(r_type, 2 | 4 | 9 | 41 | 42)
}

fn apply_elf_relocs(
    bytes: &[u8],
    e_machine: u16,
    secs: &[ElfSec],
    syms: &[ElfSym],
    sec_syms: &BTreeMap<usize, Vec<(u64, String)>>,
    graph: &mut ObjRelocGraph,
) -> Result<(), ObjParseOutcome> {
    for rsec in secs {
        if rsec.sh_type == 19 {
            return Err(ObjParseOutcome::Incomplete("ELF SHT_RELR not supported".into()));
        }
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
        let is_init = is_elf_custom_or_init_section(src_sec);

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
            let is_x86_pcrel = e_machine == 62 && matches!(r_type, 2 | 4 | 9 | 41 | 42);
            let mut callees: Vec<String> = Vec::new();
            let push_unique = |out: &mut Vec<String>, sym: &str| {
                if !out.iter().any(|x| x == sym) {
                    out.push(sym.to_string());
                }
            };
            if tsym.st_type == 3 && tsym.st_shndx < secs.len() {
                let is_pcrel = is_x86_pcrel || r_addend < 0;
                let base_add = u64::try_from(r_addend.max(0)).unwrap_or(0);
                if let Some(list) = sec_syms.get(&tsym.st_shndx) {
                    for c in find_owners_in_sorted(list, base_add) {
                        push_unique(&mut callees, c);
                    }
                    if is_pcrel {
                        let adj = u64::try_from((r_addend + 4).max(0)).unwrap_or(0);
                        for c2 in find_owners_in_sorted(list, adj) {
                            push_unique(&mut callees, c2);
                        }
                    }
                }
                if callees.is_empty() {
                    push_unique(&mut callees, &elf_section_tag("$sec:", &secs[tsym.st_shndx].name));
                }
            } else if !tsym.name.is_empty() {
                push_unique(&mut callees, &tsym.name);
                // Named-symbol addends (e.g. `slots + 8` landing on adjacent `second`):
                // resolve effective target offset inside the symbol's defining section too.
                if !is_elf_standard_zero_addend(e_machine, r_type, r_addend)
                    && tsym.st_shndx > 0
                    && tsym.st_shndx < secs.len()
                    && let Some(list) = sec_syms.get(&tsym.st_shndx)
                {
                    let base = tsym.st_value.saturating_add_signed(r_addend);
                    for c in find_owners_in_sorted(list, base) {
                        push_unique(&mut callees, c);
                    }
                    if is_x86_pcrel {
                        let adj = tsym.st_value.saturating_add_signed(r_addend.saturating_add(4));
                        for c2 in find_owners_in_sorted(list, adj) {
                            push_unique(&mut callees, c2);
                        }
                    }
                }
            } else {
                continue;
            }

            if is_init {
                for callee in callees {
                    *graph.defined_symbols.entry(callee).or_insert(0) |= NODE_FLAG_INIT_ROOT;
                }
                continue;
            }
            let callers: Vec<String> = sec_syms
                .get(&target_shndx)
                .map(|list| {
                    find_owners_in_sorted(list, r_offset)
                        .into_iter()
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec![elf_section_tag("$sec:", &src_sec.name)]);
            for callee in callees {
                for caller in &callers {
                    if *caller != callee {
                        graph.reverse_edges.entry(callee.clone()).or_default().insert(caller.clone());
                    }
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
    offset: usize,
    reloff: usize,
    nreloc: usize,
    flags: u32,
}

#[derive(Clone)]
struct MachoSym {
    name: String,
    n_sect: usize,
    n_value: u64,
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
                    offset: read_u32_le(bytes, spos + 48).unwrap_or(0) as usize,
                    reloff: read_u32_le(bytes, spos + 56).unwrap_or(0) as usize,
                    nreloc: read_u32_le(bytes, spos + 60).unwrap_or(0) as usize,
                    flags: read_u32_le(bytes, spos + 64).unwrap_or(0),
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

fn record_macho_edge(
    graph: &mut ObjRelocGraph,
    is_init: bool,
    callers: &[String],
    callee: &str,
) {
    if is_init {
        *graph.defined_symbols.entry(callee.to_string()).or_insert(0) |= NODE_FLAG_INIT_ROOT;
        return;
    }
    for caller in callers {
        if caller != callee {
            graph
                .reverse_edges
                .entry(callee.to_string())
                .or_default()
                .insert(caller.clone());
        }
    }
}

fn apply_macho_section_relocs(
    bytes: &[u8],
    is_arm64: bool,
    sec_ord: usize,
    secs: &[MachoSec],
    syms: &[MachoSym],
    sec_syms: &SecSymMap,
    graph: &mut ObjRelocGraph,
) -> Result<(), ObjParseOutcome> {
    let sec = &secs[sec_ord - 1];
    let is_init = is_macho_custom_or_init_section(sec);
    let mut pending_addend: Option<(i32, i64)> = None;

    for r in 0..sec.nreloc {
        let roff = sec.reloff + r * 8;
        if roff + 8 > bytes.len() {
            return Err(ObjParseOutcome::Incomplete("Mach-O relocation out of bounds".into()));
        }
        let r_addr = read_i32_le(bytes, roff).unwrap_or(0);
        if r_addr < 0 {
            return Err(ObjParseOutcome::Incomplete("Mach-O scattered relocation not supported".into()));
        }
        let r_info = read_u32_le(bytes, roff + 4).unwrap_or(0);
        let symnum = (r_info & 0x00FF_FFFF) as usize;
        let r_length = (r_info >> 25) & 0x3;
        let r_extern = ((r_info >> 27) & 1) == 1;
        let r_type = (r_info >> 28) & 0xF;

        if is_arm64 && !r_extern && r_type == 10 {
            let signed24 = (((symnum as u32) << 8) as i32) >> 8;
            pending_addend = Some((r_addr, signed24 as i64));
            continue;
        }
        let mut addend = match pending_addend.take() {
            Some((prev_addr, val)) if prev_addr == r_addr => val,
            _ => 0,
        };
        // Mach-O 64 UNSIGNED 8-byte data relocations (r_type == 0, r_length == 3) store their
        // addend inline in the 8 bytes of section data at `sec.offset + r_addr`.
        if r_extern && r_type == 0 && r_length == 3 && addend == 0 && sec.offset > 0 {
            let data_off = sec.offset.saturating_add(r_addr as usize);
            if let Some(raw_add) = read_u64_le(bytes, data_off) {
                addend = raw_add as i64;
            }
        }

        let abs_addr = sec.addr.saturating_add(r_addr as u64);
        let callers: Vec<String> = sec_syms
            .get(&sec_ord)
            .map(|list| {
                find_owners_in_sorted(list, abs_addr)
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| vec![macho_section_tag(&sec.segname, &sec.sectname)]);

        if r_extern {
            let Some(tsym) = syms.get(symnum).filter(|s| !s.name.is_empty()) else {
                continue;
            };
            let mut callees = vec![tsym.name.clone()];
            if addend != 0 {
                if tsym.n_sect > 0
                    && tsym.n_sect <= secs.len()
                    && let Some(list) = sec_syms.get(&tsym.n_sect)
                {
                    let target_addr = tsym.n_value.saturating_add_signed(addend);
                    for extra in find_owners_in_sorted(list, target_addr) {
                        if !callees.iter().any(|x| x == extra) {
                            callees.push(extra.to_string());
                        }
                    }
                } else {
                    return Err(ObjParseOutcome::Incomplete(
                        "Mach-O nonzero addend on external symbol".into(),
                    ));
                }
            }
            for callee in &callees {
                record_macho_edge(graph, is_init, &callers, callee);
            }
        } else if symnum > 0 && symnum <= secs.len() {
            let target_sec = &secs[symnum - 1];
            let sec_tag = macho_section_tag(&target_sec.segname, &target_sec.sectname);
            record_macho_edge(graph, is_init, &callers, &sec_tag);
            if let Some(target_syms) = sec_syms.get(&symnum) {
                for (_, tsym) in target_syms {
                    record_macho_edge(graph, is_init, &callers, tsym);
                }
            }
        }
    }
    Ok(())
}

fn apply_macho_relocs(
    bytes: &[u8],
    cputype: u32,
    secs: &[MachoSec],
    syms: &[MachoSym],
    sec_syms: &SecSymMap,
    graph: &mut ObjRelocGraph,
) -> Result<(), ObjParseOutcome> {
    let is_arm64 = cputype == 0x0100_000C;
    for (idx, sec) in secs.iter().enumerate() {
        if is_ignorable_macho_section(&sec.segname, &sec.sectname) || sec.nreloc == 0 {
            continue;
        }
        apply_macho_section_relocs(bytes, is_arm64, idx + 1, secs, syms, sec_syms, graph)?;
    }
    Ok(())
}

fn parse_macho64_le(bytes: &[u8]) -> ObjParseOutcome {
    if bytes.len() < 32 {
        return ObjParseOutcome::Incomplete("Mach-O header truncated".into());
    }
    let cputype = read_u32_le(bytes, 4).unwrap_or(0);
    let filetype = read_u32_le(bytes, 12).unwrap_or(0);
    if filetype != 1 {
        return ObjParseOutcome::Incomplete(format!("Mach-O is not MH_OBJECT (filetype={filetype})"));
    }
    let ncmds = read_u32_le(bytes, 16).unwrap_or(0) as usize;
    let mh_flags = read_u32_le(bytes, 24).unwrap_or(0);
    let has_subsections_via_symbols = (mh_flags & 0x2000) != 0;
    let hdr = match parse_macho_load_cmds(bytes, ncmds) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let Some(strtab) = bytes.get(hdr.stroff..hdr.stroff.saturating_add(hdr.strsize)) else {
        return ObjParseOutcome::Incomplete("Mach-O strtab out of bounds".into());
    };
    let obj_tag = quick_obj_tag(bytes);
    let mut syms: Vec<MachoSym> = Vec::new();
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
        let raw_name = read_cstr(strtab, n_strx);
        let is_stab = (n_type & 0xE0) != 0;
        let sym_kind = n_type & 0x0E;
        let is_ext = (n_type & 0x01) != 0;
        let is_ext_public = is_ext && (n_type & 0x10) == 0;
        let name = if !is_ext {
            scope_local_asm_label(obj_tag, raw_name)
        } else {
            raw_name
        };

        if !is_stab && sym_kind == 0x0A {
            // N_INDR indirect symbol alias: `n_value` is a string-table offset naming the target.
            let target_off = usize::try_from(n_value).unwrap_or(usize::MAX);
            if name.is_empty() || target_off >= strtab.len() {
                return ObjParseOutcome::Incomplete("Mach-O invalid N_INDR alias".into());
            }
            let target = read_cstr(strtab, target_off);
            if target.is_empty() || target == name {
                return ObjParseOutcome::Incomplete("Mach-O empty or cyclic N_INDR alias".into());
            }
            let mut flags = 0u32;
            if is_ext_public && is_exported_unmangled_entry(&name) {
                flags |= NODE_FLAG_INIT_ROOT;
            }
            *graph.defined_symbols.entry(name.clone()).or_insert(0) |= flags;
            graph.reverse_edges.entry(target.clone()).or_default().insert(name.clone());
            graph.reverse_edges.entry(name.clone()).or_default().insert(target);
        } else if !is_stab && sym_kind == 0x0E && n_sect > 0 && n_sect <= hdr.secs.len() && !name.is_empty() {
            let s = &hdr.secs[n_sect - 1];
            if !is_ignorable_macho_section(&s.segname, &s.sectname) {
                let mut flags = 0u32;
                if is_data_section(&s.sectname) {
                    flags |= NODE_FLAG_VTABLE_DATA;
                }
                if is_macho_custom_or_init_section(s)
                    || (is_ext_public && is_exported_unmangled_entry(&name))
                {
                    flags |= NODE_FLAG_INIT_ROOT;
                }
                *graph.defined_symbols.entry(name.clone()).or_insert(0) |= flags;
                sec_syms.entry(n_sect).or_default().push((n_value, name.clone()));
            }
        }
        syms.push(MachoSym { name, n_sect, n_value });
    }
    for (&sec_ord, list) in &mut sec_syms {
        list.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        connect_identical_addr_aliases(list, &mut graph);
        let s = &hdr.secs[sec_ord - 1];
        // S_ATTR_PURE_INSTRUCTIONS (0x8000_0000) | S_ATTR_SOME_INSTRUCTIONS (0x0000_0400)
        let is_exec = (s.flags & 0x8000_0400) != 0 || s.sectname == "__text";
        if is_exec && !has_subsections_via_symbols && count_distinct_addrs(list) > 1 {
            graph.had_shared_section = true;
            let collapsed = macho_section_tag(&s.segname, &s.sectname);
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
    if let Err(e) = apply_macho_relocs(bytes, cputype, &hdr.secs, &syms, &sec_syms, &mut graph) {
        return e;
    }
    ObjParseOutcome::Complete(graph)
}

/// Demangles Rust legacy (`_ZN...E`) and v0 (`_R...`) symbol names into canonical `::`-separated
/// path segments (stripping leading Mach-O `_` and hash disambiguators) for matching concrete
/// AST function paths.
pub fn demangle_rust_path(raw: &str) -> Option<String> {
    // Real Rust symbols ALWAYS carry a leading `_` (ELF `_ZN`/`_R`, Mach-O `__ZN`/`__R`).
    // Requiring a leading `_` plus a valid v0 root tag prevents unmangled C exports like `R2D2`
    // or `_R2D2` from being misclassified as Rust symbols.
    let s = raw.strip_prefix("__").or_else(|| raw.strip_prefix('_'))?;
    if let Some(rest) = s.strip_prefix("ZN") {
        return demangle_legacy(rest);
    }
    if let Some(rest) = s.strip_prefix('R')
        && matches!(
            rest.as_bytes().first(),
            Some(b'C' | b'N' | b'M' | b'X' | b'Y' | b'I' | b'W' | b'V')
        )
    {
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
