//! Floor-proven `fast`/`hot` AST detectors extracted from Apple Silicon and
//! `spacetime` profiling (Claims 03, 07, 25, 28, 29), plus per-rule toggle
//! matching (`enable` / `disable`) for workspace and per-crate overrides.

use std::collections::{BTreeMap, BTreeSet};

use syn::{BinOp, Expr, ExprBinary, ExprLit, ExprMethodCall, ExprPath, Lit, Type, TypeArray};

use super::{CrateMeta, WorkspaceTiers, path_tail};

pub(super) fn is_vendor_simd_arch(ident: &str) -> bool {
    matches!(
        ident,
        "x86" | "x86_64" | "aarch64" | "arm" | "wasm32" | "riscv64"
    )
}

fn is_scalar_arch_intrinsic(name: &str) -> bool {
    matches!(
        name,
        "__cpuid"
            | "__cpuid_count"
            | "CpuidResult"
            | "has_cpuid"
            | "_rdtsc"
            | "__rdtscp"
            | "_xgetbv"
            | "_mm_pause"
            | "_mm_mfence"
            | "_mm_lfence"
            | "_mm_sfence"
            | "_mm_prefetch"
            | "_mm_clflush"
            | "_mm_clflushopt"
            | "_mm_clwb"
            | "_mm_getcsr"
            | "_mm_setcsr"
            | "__yield"
            | "__wfe"
            | "__wfi"
            | "__sev"
            | "__sevl"
            | "__nop"
            | "__isb"
            | "__dsb"
            | "__dmb"
    )
}

pub(super) fn is_vendor_simd_symbol(name: &str) -> bool {
    if is_scalar_arch_intrinsic(name) {
        return false;
    }
    if matches!(
        name,
        "__m64"
            | "__m128"
            | "__m128i"
            | "__m128d"
            | "__m128bh"
            | "__m256"
            | "__m256i"
            | "__m256d"
            | "__m256bh"
            | "__m512"
            | "__m512i"
            | "__m512d"
            | "__m512bh"
            | "v128"
    ) {
        return true;
    }
    if name.starts_with("_mm_")
        || name.starts_with("_mm256_")
        || name.starts_with("_mm512_")
        || name.starts_with("v128_")
        || name.starts_with("i8x16_")
        || name.starts_with("u8x16_")
        || name.starts_with("i16x8_")
        || name.starts_with("u16x8_")
        || name.starts_with("i32x4_")
        || name.starts_with("u32x4_")
        || name.starts_with("i64x2_")
        || name.starts_with("u64x2_")
        || name.starts_with("f32x4_")
        || name.starts_with("f64x2_")
    {
        return true;
    }
    if name.ends_with("_t")
        && (name.starts_with("int")
            || name.starts_with("uint")
            || name.starts_with("float")
            || name.starts_with("poly")
            || name.starts_with("sv"))
        && (name.contains('x') || name.starts_with("sv"))
    {
        return true;
    }
    if name.starts_with('v')
        && matches!(
            name.rsplit_once('_').map(|(_, s)| s),
            Some(
                "s8" | "u8"
                    | "s16"
                    | "u16"
                    | "s32"
                    | "u32"
                    | "s64"
                    | "u64"
                    | "f16"
                    | "f32"
                    | "f64"
                    | "p8"
                    | "p16"
                    | "p64"
                    | "p128"
            )
        )
    {
        return true;
    }
    false
}

pub(super) fn expand_arch_path(
    segs: &[String],
    arch_aliases: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    if segs.len() >= 2 && (segs[0] == "core" || segs[0] == "std") && segs[1] == "arch" {
        return segs[1..].to_vec();
    }
    if let Some(first) = segs.first()
        && let Some(mapped) = arch_aliases.get(first)
    {
        let mut expanded = mapped.clone();
        expanded.extend_from_slice(&segs[1..]);
        return expanded;
    }
    segs.to_vec()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReceiverKind {
    Mpsc,
    NonMpsc,
}

#[derive(Default)]
pub(super) struct UseAliases {
    pub(super) arch: BTreeMap<String, Vec<String>>,
    pub(super) receivers: BTreeMap<String, ReceiverKind>,
    pub(super) mpsc_channel_fns: BTreeSet<String>,
    pub(super) non_mpsc_channel_fns: BTreeSet<String>,
    pub(super) mpsc_modules: BTreeSet<String>,
    pub(super) non_mpsc_modules: BTreeSet<String>,
    pub(super) has_mpsc_glob: bool,
}

pub(super) fn collect_use_metadata(
    tree: &syn::UseTree,
    prefix: &mut Vec<String>,
    aliases: &mut UseAliases,
    record_simd_hits: bool,
    simd_hit: &mut bool,
) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            collect_use_metadata(&p.tree, prefix, aliases, record_simd_hits, simd_hit);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let ident = n.ident.to_string();
            if ident == "self" {
                if let Some(last) = prefix.last().cloned() {
                    record_use_leaf(prefix, &last, aliases, record_simd_hits, simd_hit);
                }
            } else {
                prefix.push(ident.clone());
                record_use_leaf(prefix, &ident, aliases, record_simd_hits, simd_hit);
                prefix.pop();
            }
        }
        syn::UseTree::Rename(r) => {
            let orig = r.ident.to_string();
            let alias = r.rename.to_string();
            if orig == "self" {
                record_use_leaf(prefix, &alias, aliases, record_simd_hits, simd_hit);
            } else {
                prefix.push(orig);
                record_use_leaf(prefix, &alias, aliases, record_simd_hits, simd_hit);
                prefix.pop();
            }
        }
        syn::UseTree::Glob(_) => {
            let expanded = expand_arch_path(prefix, &aliases.arch);
            if record_simd_hits
                && expanded.len() >= 2
                && expanded[0] == "arch"
                && is_vendor_simd_arch(&expanded[1])
            {
                *simd_hit = true;
            }
            if prefix
                .last()
                .is_some_and(|s| s == "mpsc" || aliases.mpsc_modules.contains(s))
            {
                aliases.has_mpsc_glob = true;
            }
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                collect_use_metadata(item, prefix, aliases, record_simd_hits, simd_hit);
            }
        }
    }
}

fn record_use_leaf(
    full_path: &[String],
    local_name: &str,
    aliases: &mut UseAliases,
    record_simd_hits: bool,
    simd_hit: &mut bool,
) {
    let expanded = expand_arch_path(full_path, &aliases.arch);
    if expanded.first().is_some_and(|s| s == "arch") {
        match expanded.len() {
            1 => {
                aliases.arch.insert(local_name.to_string(), vec!["arch".into()]);
            }
            2 if is_vendor_simd_arch(&expanded[1]) => {
                aliases.arch.insert(
                    local_name.to_string(),
                    vec!["arch".into(), expanded[1].clone()],
                );
            }
            n if n >= 3
                && is_vendor_simd_arch(&expanded[1])
                && record_simd_hits
                && is_vendor_simd_symbol(&expanded[2]) =>
            {
                *simd_hit = true;
            }
            _ => {}
        }
    }

    if let Some(last) = full_path.last().map(String::as_str) {
        if last == "mpsc" {
            aliases.mpsc_modules.insert(local_name.to_string());
            aliases.non_mpsc_modules.remove(local_name);
        } else if matches!(
            last,
            "oneshot" | "watch" | "broadcast" | "flume" | "async_channel" | "channel"
        ) {
            aliases.non_mpsc_modules.insert(local_name.to_string());
            aliases.mpsc_modules.remove(local_name);
        }
    }

    if full_path.len() >= 2 {
        let last = full_path[full_path.len() - 1].as_str();
        let parent = full_path[full_path.len() - 2].as_str();
        let parent_is_mpsc = parent == "mpsc" || aliases.mpsc_modules.contains(parent);
        let parent_is_non_mpsc = matches!(
            parent,
            "oneshot" | "watch" | "broadcast" | "flume" | "async_channel" | "channel"
        ) || aliases.non_mpsc_modules.contains(parent);
        if last == "Receiver" || last == "UnboundedReceiver" {
            if parent_is_mpsc {
                aliases
                    .receivers
                    .insert(local_name.to_string(), ReceiverKind::Mpsc);
            } else if parent_is_non_mpsc {
                aliases
                    .receivers
                    .insert(local_name.to_string(), ReceiverKind::NonMpsc);
            }
        }
        if matches!(last, "channel" | "sync_channel" | "unbounded_channel") {
            if parent_is_mpsc {
                aliases.mpsc_channel_fns.insert(local_name.to_string());
                aliases.non_mpsc_channel_fns.remove(local_name);
            } else if parent_is_non_mpsc {
                aliases.non_mpsc_channel_fns.insert(local_name.to_string());
                aliases.mpsc_channel_fns.remove(local_name);
            }
        }
    }
}

pub(super) fn type_is_mpsc_receiver(ty: &Type, aliases: &UseAliases) -> bool {
    match ty {
        Type::Reference(r) => type_is_mpsc_receiver(&r.elem, aliases),
        Type::Paren(p) => type_is_mpsc_receiver(&p.elem, aliases),
        Type::Group(g) => type_is_mpsc_receiver(&g.elem, aliases),
        Type::Path(tp) => {
            let segs: Vec<String> = tp
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            let Some(last) = segs.last() else {
                return false;
            };
            if matches!(last.as_str(), "Option" | "Box")
                && let Some(last_seg) = tp.path.segments.last()
                && let syn::PathArguments::AngleBracketed(ab) = &last_seg.arguments
            {
                return ab.args.iter().any(|arg| {
                    matches!(arg, syn::GenericArgument::Type(inner)
                        if type_is_mpsc_receiver(inner, aliases))
                });
            }
            if segs.len() >= 2 {
                let parent = segs[segs.len() - 2].as_str();
                if matches!(last.as_str(), "Receiver" | "UnboundedReceiver") {
                    if parent == "mpsc" || aliases.mpsc_modules.contains(parent) {
                        return true;
                    }
                    if matches!(
                        parent,
                        "oneshot" | "watch" | "broadcast" | "flume" | "async_channel" | "channel"
                    ) || aliases.non_mpsc_modules.contains(parent)
                    {
                        return false;
                    }
                }
                return false;
            }
            if let Some(kind) = aliases.receivers.get(last) {
                return *kind == ReceiverKind::Mpsc;
            }
            last == "UnboundedReceiver" || (last == "Receiver" && aliases.has_mpsc_glob)
        }
        _ => false,
    }
}

pub(super) fn type_is_mutex_around_mpsc_receiver(ty: &Type, aliases: &UseAliases) -> bool {
    match ty {
        Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| type_is_mutex_around_mpsc_receiver(e, aliases)),
        Type::Reference(r) => type_is_mutex_around_mpsc_receiver(&r.elem, aliases),
        Type::Paren(p) => type_is_mutex_around_mpsc_receiver(&p.elem, aliases),
        Type::Group(g) => type_is_mutex_around_mpsc_receiver(&g.elem, aliases),
        Type::Array(a) => type_is_mutex_around_mpsc_receiver(&a.elem, aliases),
        Type::Slice(s) => type_is_mutex_around_mpsc_receiver(&s.elem, aliases),
        Type::Path(tp) => {
            let Some(last_seg) = tp.path.segments.last() else {
                return false;
            };
            let is_mutex = last_seg.ident == "Mutex";
            if let syn::PathArguments::AngleBracketed(ab) = &last_seg.arguments {
                for arg in &ab.args {
                    if let syn::GenericArgument::Type(inner) = arg {
                        if is_mutex && type_is_mpsc_receiver(inner, aliases) {
                            return true;
                        }
                        if type_is_mutex_around_mpsc_receiver(inner, aliases) {
                            return true;
                        }
                    }
                }
            }
            false
        }
        _ => false,
    }
}

pub(super) fn expr_is_mpsc_channel_call(expr: &Expr, aliases: &UseAliases) -> bool {
    let Expr::Call(call) = expr else {
        return false;
    };
    let Expr::Path(ExprPath { path, .. }) = call.func.as_ref() else {
        return false;
    };
    let segs: Vec<String> = path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    if segs.len() >= 2 {
        let last = segs[segs.len() - 1].as_str();
        let parent = segs[segs.len() - 2].as_str();
        if matches!(last, "channel" | "sync_channel" | "unbounded_channel")
            && (parent == "mpsc" || aliases.mpsc_modules.contains(parent))
        {
            return true;
        }
        return false;
    }
    let Some(tail) = segs.first() else {
        return false;
    };
    if aliases.non_mpsc_channel_fns.contains(tail) {
        return false;
    }
    aliases.mpsc_channel_fns.contains(tail)
        || (tail == "channel" && aliases.has_mpsc_glob)
        || tail == "sync_channel"
        || tail == "unbounded_channel"
}

pub(super) fn expr_uses_mpsc_rx(expr: &Expr, mpsc_rx_vars: &[String]) -> bool {
    match expr {
        Expr::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|id| mpsc_rx_vars.iter().any(|v| id == v)),
        Expr::Paren(p) => expr_uses_mpsc_rx(&p.expr, mpsc_rx_vars),
        Expr::Group(g) => expr_uses_mpsc_rx(&g.expr, mpsc_rx_vars),
        Expr::Call(call) => {
            if let Expr::Path(fp) = call.func.as_ref() {
                let tail = path_tail(&fp.path);
                if matches!(tail.as_str(), "Some" | "Box::new" | "std::boxed::Box::new")
                    && call.args.len() == 1
                {
                    return expr_uses_mpsc_rx(&call.args[0], mpsc_rx_vars);
                }
            }
            false
        }
        _ => false,
    }
}

pub(super) fn is_push_from_le_bytes(node: &ExprMethodCall) -> bool {
    if node.method != "push" || node.args.len() != 1 {
        return false;
    }
    let Expr::Call(call) = &node.args[0] else {
        return false;
    };
    let Expr::Path(ExprPath { path, .. }) = call.func.as_ref() else {
        return false;
    };
    matches!(
        path_tail(path).as_str(),
        "u16::from_le_bytes"
            | "u16::from_be_bytes"
            | "u32::from_le_bytes"
            | "u32::from_be_bytes"
            | "u64::from_le_bytes"
            | "u64::from_be_bytes"
            | "i16::from_le_bytes"
            | "i32::from_le_bytes"
            | "f32::from_le_bytes"
    )
}

pub(super) fn is_chars_unwrap(node: &ExprMethodCall) -> bool {
    if !matches!(node.method.to_string().as_str(), "unwrap" | "expect") {
        return false;
    }
    let Expr::MethodCall(next_call) = node.receiver.as_ref() else {
        return false;
    };
    if next_call.method != "next" {
        return false;
    }
    let Expr::MethodCall(chars_call) = next_call.receiver.as_ref() else {
        return false;
    };
    chars_call.method == "chars"
}

pub(super) fn is_unaligned_atomic_array(node: &TypeArray) -> bool {
    let Type::Path(tp) = node.elem.as_ref() else {
        return false;
    };
    let is_atomic = tp.path.segments.last().is_some_and(|s| {
        matches!(
            s.ident.to_string().as_str(),
            "AtomicUsize"
                | "AtomicIsize"
                | "AtomicU64"
                | "AtomicI64"
                | "AtomicU32"
                | "AtomicI32"
                | "AtomicU16"
                | "AtomicU8"
                | "AtomicBool"
        )
    });
    if !is_atomic {
        return false;
    }
    !matches!(
        &node.len,
        Expr::Lit(ExprLit {
            lit: Lit::Int(i),
            ..
        }) if i.base10_digits() == "1"
    )
}

pub(super) fn is_runtime_div_or_rem(node: &ExprBinary) -> bool {
    matches!(node.op, BinOp::Div(_) | BinOp::Rem(_))
        && !matches!(node.right.as_ref(), Expr::Lit(_))
}

/// Returns true if a toggle string (`"div_in_nested_loop"`, `"hot::div_in_nested_loop"`,
/// `"core::long_fn"`, `"mq::carnage_gate"`, `"monolith"`) matches a ratchet key
/// (`"hot src/lib.rs::f::div_in_nested_loop"`, `"build_config mq::carnage_gate"`, etc.).
pub fn rule_matches_key(toggle: &str, key: &str) -> bool {
    let Some((kind, rest)) = key.split_once(' ') else {
        return toggle == key;
    };
    if toggle == kind || toggle == rest {
        return true;
    }
    let tail = rest.rsplit("::").next().unwrap_or(rest);
    if toggle == tail {
        return true;
    }
    if let Some((t_kind, t_rule)) = toggle.split_once("::") {
        if t_kind == kind && t_rule == tail {
            return true;
        }
        if t_kind == "fast" && kind == "hot" && t_rule == tail {
            return true;
        }
        // Handle rules whose own name contains `::` (e.g. `hw::unbuffered_io_in_loop`).
        if rest.ends_with(&format!("::{toggle}")) {
            return true;
        }
    }
    false
}

/// Returns true if a toggle string matches a `HotFinding::rule` (`"div_in_nested_loop"`
/// or `"hot::div_in_nested_loop"` or `"fast::div_in_nested_loop"`).
pub fn rule_matches_hot(toggle: &str, rule: &str) -> bool {
    if toggle == rule || toggle == "hot" {
        return true;
    }
    toggle
        .strip_prefix("hot::")
        .or_else(|| toggle.strip_prefix("fast::"))
        == Some(rule)
}

const HOT_RULES: &[&str] = &[
    "unaligned_atomic_array",
    "push_from_le_bytes",
    "chars_unwrap_in_loop",
    "div_in_nested_loop",
    "jagged_vec",
    "large_enum_variant",
    "arc_clone_in_loop",
    "vendor_simd",
    "alloc_in_loop",
    "clock_in_loop",
    "index_in_hot_loop",
    "work_under_lock",
    "unpadded_shared_atomic",
    "hw::unbuffered_io_in_loop",
];

const SAFE_RULES: &[&str] = &[
    "long_fn",
    "lock_unwrap",
    "test_sleep",
    "detached_spawn",
    "escape",
    "sans_io_strict",
    "unbounded_channel",
];

const LIVE_RULES: &[&str] = &[
    "sleep_in_loop",
    "spawn_in_loop",
    "blocking_in_async",
    "work_under_lock",
    "await_under_lock",
    "untrusted_capacity",
    "high_cardinality_label",
    "unbounded_channel",
    "mutex_around_mpsc_receiver",
];

/// Returns `true` when `expr` originates from `Command::new(...)` (optionally chained with
/// builder methods like `.arg(...)`, `.env(...)`, `.stdout(...)`) or a tracked local `Command`.
pub(super) fn expr_is_process_command(expr: &Expr, command_vars: &[String]) -> bool {
    let mut cur = expr;
    loop {
        match cur {
            Expr::MethodCall(m) => cur = &m.receiver,
            Expr::Reference(r) => cur = &r.expr,
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Call(call) => {
                let Expr::Path(p) = call.func.as_ref() else {
                    return false;
                };
                let tail = path_tail_short(&p.path);
                return matches!(
                    tail.as_str(),
                    "Command::new"
                        | "process::Command::new"
                        | "std::process::Command::new"
                        | "tokio::process::Command::new"
                );
            }
            Expr::Path(p) => {
                return p
                    .path
                    .get_ident()
                    .is_some_and(|id| command_vars.iter().any(|v| id == v));
            }
            _ => return false,
        }
    }
}

fn path_tail_short(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

pub(super) fn type_is_process_command(ty: &Type) -> bool {
    let mut cur = ty;
    while let Type::Reference(r) = cur {
        cur = &r.elem;
    }
    let Type::Path(tp) = cur else {
        return false;
    };
    matches!(
        path_tail_short(&tp.path).as_str(),
        "Command" | "process::Command" | "std::process::Command" | "tokio::process::Command"
    )
}

/// Returns `true` when `path` is a synchronous OS/thread blocking call that
/// stalls an async executor worker thread.
///
/// Attribution: adapted from `praveenperera/bloodlust` (`no_block`,
/// <https://github.com/praveenperera/bloodlust>) as a zero-annotation static
/// AST check without proc-macros or runtime dependencies.
pub(super) fn is_blocking_in_async_call(path: &str) -> bool {
    matches!(
        path,
        "std::thread::sleep"
            | "thread::sleep"
            | "std::thread::park"
            | "thread::park"
            | "File::open"
            | "File::create"
            | "std::fs::File::open"
            | "std::fs::File::create"
            | "std::net::TcpStream::connect"
            | "TcpStream::connect"
            | "std::net::TcpListener::bind"
            | "TcpListener::bind"
            | "std::net::UdpSocket::bind"
            | "UdpSocket::bind"
            | "std::os::unix::net::UnixStream::connect"
            | "std::os::unix::net::UnixListener::bind"
    ) || path.starts_with("std::fs::")
        || matches!(
            path,
            "fs::read"
                | "fs::read_to_string"
                | "fs::write"
                | "fs::copy"
                | "fs::rename"
                | "fs::remove_file"
                | "fs::remove_dir"
                | "fs::remove_dir_all"
                | "fs::create_dir"
                | "fs::create_dir_all"
                | "fs::metadata"
                | "fs::read_dir"
                | "fs::canonicalize"
        )
}

/// Returns `true` when `path` offloads its closure onto a dedicated blocking
/// thread pool (`spawn_blocking`, `block_in_place`, `thread::spawn`).
pub(super) fn is_blocking_offload_call(path: &str) -> bool {
    path == "spawn_blocking"
        || path.ends_with("::spawn_blocking")
        || path == "block_in_place"
        || path.ends_with("::block_in_place")
        || path == "thread::spawn"
        || path.ends_with("::thread::spawn")
}

fn has_repr_c_attr(attrs: &[syn::Attribute]) -> bool {
    use quote::ToTokens;
    attrs.iter().any(|a| {
        if !a.path().is_ident("repr") {
            return false;
        }
        let s: String = a
            .meta
            .to_token_stream()
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        s.contains("(C)") || s.contains("(C,") || s.contains(",C)") || s.contains(",C,")
    })
}

fn type_is_cache_padded_wrapper(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            let id = seg.ident.to_string();
            matches!(
                id.as_str(),
                "CachePadded" | "CacheLinePadded" | "Padded" | "Aligned" | "Aligned64" | "Aligned128"
            )
        }),
        Type::Group(g) => type_is_cache_padded_wrapper(&g.elem),
        Type::Paren(p) => type_is_cache_padded_wrapper(&p.elem),
        _ => false,
    }
}

fn type_is_explicit_cache_pad(ty: &Type) -> bool {
    if let Type::Array(arr) = ty {
        let elem_bytes = match arr.elem.as_ref() {
            Type::Path(tp) => match tp
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .as_deref()
            {
                Some("u8" | "i8") => 1usize,
                Some("u16" | "i16") => 2,
                Some("u32" | "i32") => 4,
                Some("u64" | "i64" | "usize" | "isize") => 8,
                Some("u128" | "i128") => 16,
                _ => 0,
            },
            _ => 0,
        };
        if elem_bytes > 0
            && let Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Int(n),
                ..
            }) = &arr.len
            && let Ok(count) = n.base10_parse::<usize>()
        {
            return count.saturating_mul(elem_bytes) >= 128;
        }
    }
    false
}

fn type_contains_sync_primitive(ty: &Type) -> bool {
    use quote::ToTokens;
    if type_is_cache_padded_wrapper(ty) {
        return false;
    }
    let s = ty.to_token_stream().to_string();
    s.contains("Atomic") || s.contains("Mutex") || s.contains("RwLock")
}

pub(super) fn struct_has_adjacent_unpadded_sync_fields(node: &syn::ItemStruct) -> bool {
    let repr_c = has_repr_c_attr(&node.attrs);
    let mut sync_count = 0usize;
    let mut seen_sync_since_pad = false;
    let mut has_unseparated_pair = false;
    for f in &node.fields {
        if type_contains_sync_primitive(&f.ty) {
            sync_count += 1;
            if seen_sync_since_pad {
                has_unseparated_pair = true;
            }
            seen_sync_since_pad = true;
        } else if repr_c && type_is_explicit_cache_pad(&f.ty) {
            seen_sync_since_pad = false;
        }
    }
    sync_count >= 2 && has_unseparated_pair
}

const VERIFY_RULES: &[&str] = &[
    "nondet_clock",
    "nondet_rng",
    "nondet_hash_iter",
    "unsorted_read_dir",
    "ignored_proof",
    "missing_property_or_model_test",
    "test_impure",
];

fn toggle_name(t: &str) -> (&str, &str) {
    if let Some((p, r)) = t.split_once("::") {
        (p, r)
    } else {
        ("", t)
    }
}

/// Effective per-crate rule toggles combining `[workspace.metadata.carnage]`
/// and `[package.metadata.carnage]` (`enable` / `disable`).
#[derive(Debug, Clone, Default)]
pub struct EffectiveToggles {
    pub enable: BTreeSet<String>,
    pub disable: BTreeSet<String>,
}

impl EffectiveToggles {
    pub fn for_crate(ws: &WorkspaceTiers, crate_meta: &CrateMeta) -> Self {
        let mut enable = ws.enable.clone();
        enable.extend(crate_meta.enable.iter().cloned());
        let mut disable: BTreeSet<String> = ws
            .disable
            .iter()
            .filter(|r| {
                let (rp, rn) = toggle_name(r);
                !crate_meta.enable.iter().any(|e| {
                    if e == *r {
                        return true;
                    }
                    let (ep, en) = toggle_name(e);
                    rn == en && (rp.is_empty() || ep.is_empty() || rp == ep)
                })
            })
            .cloned()
            .collect();
        disable.extend(crate_meta.disable.iter().cloned());
        Self { enable, disable }
    }

    pub fn is_empty(&self) -> bool {
        self.enable.is_empty() && self.disable.is_empty()
    }

    pub fn activates_hot(&self) -> bool {
        self.enable.iter().any(|t| {
            let (p, r) = toggle_name(t);
            matches!(p, "" | "hot" | "fast") && (HOT_RULES.contains(&r) || HOT_RULES.contains(&t.as_str()))
        })
    }

    pub fn activates_safe(&self) -> bool {
        self.enable.iter().any(|t| {
            let (p, r) = toggle_name(t);
            matches!(p, "" | "safe" | "core") && SAFE_RULES.contains(&r)
        })
    }

    pub fn activates_live(&self) -> bool {
        self.enable.iter().any(|t| {
            let (p, r) = toggle_name(t);
            matches!(p, "" | "live" | "promises") && LIVE_RULES.contains(&r)
        })
    }

    pub fn activates_verify(&self) -> bool {
        self.enable.iter().any(|t| {
            let (p, r) = toggle_name(t);
            matches!(p, "" | "verify" | "proven") && VERIFY_RULES.contains(&r)
        })
    }

    pub fn is_disabled_key(&self, key: &str) -> bool {
        self.disable.iter().any(|t| rule_matches_key(t, key))
    }

    pub fn is_enabled_key(&self, key: &str) -> bool {
        self.enable.iter().any(|t| rule_matches_key(t, key))
    }

    pub fn keep_hot_rule(&self, rule: &str, pack_hot: bool) -> bool {
        let disabled = self.disable.iter().any(|t| rule_matches_hot(t, rule));
        if disabled {
            return false;
        }
        pack_hot || self.enable.iter().any(|t| rule_matches_hot(t, rule))
    }

    pub fn keep_tiered_key(
        &self,
        key: &str,
        pack_safe: bool,
        pack_tcb: bool,
        pack_live: bool,
        pack_verify: bool,
    ) -> bool {
        if self.is_disabled_key(key) {
            return false;
        }
        let kind = key.split_once(' ').map_or(key, |(k, _)| k);
        let from_pack = match kind {
            "tcb" => pack_safe || pack_tcb,
            "core" | "sans_io_strict" | "escape" | "lock_unwrap" | "test_sleep"
            | "detached_spawn" => pack_safe,
            "live" | "unbounded_channel" | "promises" => {
                pack_live || (kind == "unbounded_channel" && pack_safe)
            }
            "verify" | "proven" => {
                if key.ends_with("::unsorted_read_dir") {
                    false
                } else {
                    pack_verify
                }
            }
            // Opt-in ratchets (`enable = ["test_impure" | "os_seam" | "dup_dep"]`) so existing baselines stay green.
            "test_impure" | "os_seam" | "dup_dep" => false,
            _ => true,
        };
        from_pack || self.is_enabled_key(key)
    }
}
