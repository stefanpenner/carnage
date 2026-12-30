//! Pure AST taint, bound, and collection-order helpers for tiered ratchet rules.

use std::collections::BTreeSet;

use syn::{Block, Expr, ExprMethodCall, Type};

pub(super) fn bounded_capacity(
    expr: &Expr,
    bounded_vars: &[String],
    small_int_vars: &[String],
) -> bool {
    use syn::BinOp;
    match expr {
        Expr::Paren(p) => bounded_capacity(&p.expr, bounded_vars, small_int_vars),
        Expr::Group(g) => bounded_capacity(&g.expr, bounded_vars, small_int_vars),
        Expr::Lit(lit) => matches!(lit.lit, syn::Lit::Int(_)),
        Expr::Path(p) => {
            if let Some(id) = p.path.get_ident()
                && bounded_vars.iter().any(|v| id == v)
            {
                return true;
            }
            p.path.segments.last().is_some_and(|seg| {
                let name = seg.ident.to_string();
                name.bytes().any(|b| b.is_ascii_uppercase())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
        }
        Expr::Cast(c) => {
            if bounded_capacity(&c.expr, bounded_vars, small_int_vars) {
                return true;
            }
            if let Expr::Path(p) = c.expr.as_ref()
                && let Some(id) = p.path.get_ident()
            {
                return small_int_vars.iter().any(|v| id == v);
            }
            false
        }
        Expr::Binary(b) => {
            if matches!(b.op, BinOp::Rem(_) | BinOp::BitAnd(_))
                && bounded_capacity(&b.right, bounded_vars, small_int_vars)
            {
                return true;
            }
            matches!(
                b.op,
                BinOp::Add(_)
                    | BinOp::Sub(_)
                    | BinOp::Mul(_)
                    | BinOp::Div(_)
                    | BinOp::Shl(_)
                    | BinOp::Shr(_)
            ) && bounded_capacity(&b.left, bounded_vars, small_int_vars)
                && bounded_capacity(&b.right, bounded_vars, small_int_vars)
        }
        Expr::Call(call) => {
            if let Expr::Path(func) = call.func.as_ref()
                && let Some(seg) = func.path.segments.last()
            {
                return matches!(seg.ident.to_string().as_str(), "size_of" | "align_of");
            }
            false
        }
        Expr::MethodCall(m) => {
            (matches!(m.method.to_string().as_str(), "len" | "capacity") && m.args.is_empty())
                || (m.args.len() == 1
                    && matches!(
                        m.method.to_string().as_str(),
                        "min" | "saturating_sub" | "saturating_div"
                    ))
                || (m.args.len() == 2 && m.method == "clamp")
        }
        _ => false,
    }
}

pub(super) fn is_wire_ident(name: &str) -> bool {
    matches!(
        name,
        "req"
            | "request"
            | "msg"
            | "message"
            | "header"
            | "hdr"
            | "packet"
            | "pkt"
            | "frame"
            | "proto"
            | "payload"
            | "digest"
            | "blob"
            | "wire"
            | "input"
            | "raw"
            | "untrusted"
            | "remote"
            | "args"
            | "cli"
            | "query"
            | "params"
            | "body"
            | "resp"
            | "response"
    )
}

fn is_parse_or_decode_name(name: &str) -> bool {
    matches!(
        name,
        "parse"
            | "from_str"
            | "from_le_bytes"
            | "from_be_bytes"
            | "from_ne_bytes"
            | "try_from"
            | "try_into"
            | "var"
    ) || name.starts_with("read_u32")
        || name.starts_with("read_u64")
        || name.starts_with("read_i32")
        || name.starts_with("read_i64")
        || name.starts_with("get_u32")
        || name.starts_with("get_u64")
        || name.starts_with("get_i32")
        || name.starts_with("get_i64")
        || name.starts_with("decode")
        || name.starts_with("deserialize")
        || name.starts_with("varint")
}

pub(super) fn type_tail_ident(ty: &Type) -> Option<String> {
    let mut cur = ty;
    loop {
        match cur {
            Type::Reference(r) => cur = &r.elem,
            Type::Paren(p) => cur = &p.elem,
            Type::Group(g) => cur = &g.elem,
            Type::Path(tp) => {
                let seg = tp.path.segments.last()?;
                let name = seg.ident.to_string();
                if matches!(
                    name.as_str(),
                    "Option" | "Box" | "Arc" | "Rc" | "Mutex" | "RwLock" | "RefCell"
                ) && let syn::PathArguments::AngleBracketed(ab) = &seg.arguments
                    && let Some(syn::GenericArgument::Type(inner)) = ab.args.first()
                {
                    cur = inner;
                    continue;
                }
                return Some(name);
            }
            _ => return None,
        }
    }
}

pub(super) fn is_small_int_type(ty: &Type) -> bool {
    matches!(
        type_tail_ident(ty).as_deref(),
        Some("u8" | "u16" | "i8" | "bool")
    )
}

pub(super) fn is_wire_int_type(ty: &Type) -> bool {
    matches!(
        type_tail_ident(ty).as_deref(),
        Some("u32" | "u64" | "i32" | "i64" | "u128" | "i128")
    )
}

pub(super) fn is_hash_collection_type(ty: &Type) -> bool {
    matches!(type_tail_ident(ty).as_deref(), Some("HashMap" | "HashSet"))
}

pub(super) fn expr_is_untrusted_capacity(
    expr: &Expr,
    tainted: &[String],
    bounded: &[String],
    small_ints: &[String],
) -> bool {
    if bounded_capacity(expr, bounded, small_ints) {
        return false;
    }
    match expr {
        Expr::Paren(p) => expr_is_untrusted_capacity(&p.expr, tainted, bounded, small_ints),
        Expr::Group(g) => expr_is_untrusted_capacity(&g.expr, tainted, bounded, small_ints),
        Expr::Try(t) => expr_is_untrusted_capacity(&t.expr, tainted, bounded, small_ints),
        Expr::Reference(r) => expr_is_untrusted_capacity(&r.expr, tainted, bounded, small_ints),
        Expr::Unary(u) => expr_is_untrusted_capacity(&u.expr, tainted, bounded, small_ints),
        Expr::Cast(c) => {
            if let Type::Path(tp) = c.ty.as_ref()
                && tp.path.is_ident("usize")
            {
                return !bounded_capacity(&c.expr, bounded, small_ints)
                    && !matches!(c.expr.as_ref(), Expr::Path(p)
                        if p.path.get_ident().is_some_and(|id| small_ints.iter().any(|v| id == v)));
            }
            expr_is_untrusted_capacity(&c.expr, tainted, bounded, small_ints)
        }
        Expr::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|id| tainted.iter().any(|v| id == v)),
        Expr::Field(f) => match f.base.as_ref() {
            Expr::Path(p) => p.path.get_ident().is_some_and(|id| {
                let s = id.to_string();
                is_wire_ident(&s) || tainted.iter().any(|v| v == &s)
            }),
            other => expr_is_untrusted_capacity(other, tainted, bounded, small_ints),
        },
        Expr::Call(call) => {
            if let Expr::Path(func) = call.func.as_ref() {
                let tail = super::path_tail(&func.path);
                if let Some(last) = func.path.segments.last()
                    && is_parse_or_decode_name(&last.ident.to_string())
                {
                    return true;
                }
                if tail.ends_with("env::args") || tail.ends_with("env::var") {
                    return true;
                }
            }
            call.args
                .iter()
                .any(|a| expr_is_untrusted_capacity(a, tainted, bounded, small_ints))
        }
        Expr::MethodCall(m) => {
            if is_parse_or_decode_name(&m.method.to_string()) {
                return true;
            }
            expr_is_untrusted_capacity(&m.receiver, tainted, bounded, small_ints)
                || matches!(m.receiver.as_ref(), Expr::Path(p)
                    if p.path.get_ident().is_some_and(|id| is_wire_ident(&id.to_string())))
        }
        Expr::Binary(b) => {
            expr_is_untrusted_capacity(&b.left, tainted, bounded, small_ints)
                || expr_is_untrusted_capacity(&b.right, tainted, bounded, small_ints)
        }
        _ => false,
    }
}

pub(super) fn upper_bounded_ident(expr: &Expr, want_exiting: bool) -> Option<String> {
    use syn::BinOp;
    let Expr::Binary(b) = expr else { return None };
    let ident = |e: &Expr| match e {
        Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
        Expr::Cast(c) => match c.expr.as_ref() {
            Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
            _ => None,
        },
        _ => None,
    };
    if want_exiting {
        match b.op {
            BinOp::Gt(_) | BinOp::Ge(_) => ident(&b.left),
            BinOp::Lt(_) | BinOp::Le(_) => ident(&b.right),
            _ => None,
        }
    } else {
        match b.op {
            BinOp::Lt(_) | BinOp::Le(_) => ident(&b.left),
            BinOp::Gt(_) | BinOp::Ge(_) => ident(&b.right),
            _ => None,
        }
    }
}

pub(super) fn first_macro_expr(tokens: &proc_macro2::TokenStream) -> Option<Expr> {
    use syn::parse::Parser;
    let parser = syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated;
    parser.parse2(tokens.clone()).ok()?.into_iter().next()
}

pub(super) fn block_exits(block: &Block) -> bool {
    block.stmts.iter().any(|s| match s {
        syn::Stmt::Expr(e, _) => {
            matches!(e, Expr::Return(_) | Expr::Break(_) | Expr::Continue(_))
                || matches!(e, Expr::Macro(m) if m.mac.path.segments.last().is_some_and(|seg| {
                    matches!(seg.ident.to_string().as_str(), "bail" | "panic" | "unreachable")
                }))
        }
        _ => false,
    })
}

pub(super) fn sorted_locals_in_block(block: &Block) -> Vec<String> {
    let mut out = Vec::new();
    for stmt in &block.stmts {
        let syn::Stmt::Expr(Expr::MethodCall(m), _) = stmt else {
            continue;
        };
        if matches!(
            m.method.to_string().as_str(),
            "sort"
                | "sort_unstable"
                | "sort_by"
                | "sort_by_key"
                | "sort_unstable_by"
                | "sort_unstable_by_key"
        ) && let Expr::Path(p) = m.receiver.as_ref()
            && let Some(id) = p.path.get_ident()
        {
            out.push(id.to_string());
        }
    }
    out
}

pub(super) fn is_order_independent_consumer(m: &ExprMethodCall) -> bool {
    let name = m.method.to_string();
    if matches!(
        name.as_str(),
        "count"
            | "any"
            | "all"
            | "sum"
            | "min"
            | "max"
            | "min_by"
            | "min_by_key"
            | "max_by"
            | "max_by_key"
    ) {
        return true;
    }
    if name == "collect"
        && let Some(tf) = &m.turbofish
        && let Some(syn::GenericArgument::Type(ty)) = tf.args.first()
    {
        return matches!(type_tail_ident(ty).as_deref(), Some("BTreeMap" | "BTreeSet"));
    }
    false
}

pub(super) fn expr_initializes_hash_collection(
    expr: &Expr,
    hash_vars: &[String],
    fields: &BTreeSet<String>,
) -> bool {
    match expr {
        Expr::Paren(p) => expr_initializes_hash_collection(&p.expr, hash_vars, fields),
        Expr::Reference(r) => expr_initializes_hash_collection(&r.expr, hash_vars, fields),
        Expr::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|id| hash_vars.iter().any(|v| id == v)),
        Expr::Field(f) => match &f.member {
            syn::Member::Named(id) => fields.contains(&id.to_string()),
            syn::Member::Unnamed(_) => false,
        },
        Expr::Call(call) => {
            if let Expr::Path(func) = call.func.as_ref() {
                let tail = super::path_tail(&func.path);
                let mut parts = tail.rsplit("::");
                let _method = parts.next();
                if matches!(parts.next(), Some("HashMap" | "HashSet")) {
                    return true;
                }
            }
            false
        }
        Expr::MethodCall(m) => {
            if m.method == "collect"
                && let Some(tf) = &m.turbofish
                && let Some(syn::GenericArgument::Type(ty)) = tf.args.first()
            {
                return is_hash_collection_type(ty);
            }
            if matches!(
                m.method.to_string().as_str(),
                "clone" | "lock" | "read" | "write" | "unwrap" | "expect"
            ) {
                return expr_initializes_hash_collection(&m.receiver, hash_vars, fields);
            }
            false
        }
        _ => false,
    }
}

// Follow guard-producing operations only. Returns `Some(true)` for async guards, `Some(false)` for sync guards.
pub(super) fn guard_initializer(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Paren(p) => guard_initializer(&p.expr),
        Expr::Try(t) => guard_initializer(&t.expr),
        Expr::Await(a) => guard_initializer(&a.base).map(|_| true),
        Expr::MethodCall(m) if m.method == "lock" || m.method == "read" || m.method == "write" => {
            let is_stdio = match m.receiver.as_ref() {
                Expr::Call(call) => {
                    matches!(call.func.as_ref(), Expr::Path(func) if func.path.segments.last().is_some_and(|seg| {
                        matches!(seg.ident.to_string().as_str(), "stdin" | "stdout" | "stderr")
                    }))
                }
                Expr::Path(p) => p.path.get_ident().is_some_and(|id| {
                    matches!(id.to_string().as_str(), "stdin" | "stdout" | "stderr")
                }),
                _ => false,
            };
            if is_stdio {
                return None;
            }
            m.args.is_empty().then_some(false)
        }
        Expr::MethodCall(m)
            if m.method == "unwrap" || m.method == "expect" || m.method == "unwrap_or_else" =>
        {
            guard_initializer(&m.receiver)
        }
        _ => None,
    }
}

fn type_has_large_inline_array(ty: &Type) -> bool {
    match ty {
        Type::Array(arr) => {
            if let Expr::Lit(lit) = &arr.len
                && let syn::Lit::Int(int) = &lit.lit
                && let Ok(n) = int.base10_parse::<usize>()
            {
                return n >= 64;
            }
            false
        }
        Type::Tuple(t) => t.elems.iter().any(type_has_large_inline_array),
        Type::Paren(p) => type_has_large_inline_array(&p.elem),
        Type::Group(g) => type_has_large_inline_array(&g.elem),
        _ => false,
    }
}

pub(super) fn has_large_enum_variant(node: &syn::ItemEnum) -> bool {
    let mut has_small = false;
    let mut has_large = false;
    for v in &node.variants {
        let count = v.fields.len();
        let large_inline =
            count >= 8 || v.fields.iter().any(|f| type_has_large_inline_array(&f.ty));
        if large_inline {
            has_large = true;
        } else if count <= 1 {
            has_small = true;
        }
    }
    has_small && has_large
}

struct SpawnFinder(bool);

impl<'ast> syn::visit::Visit<'ast> for SpawnFinder {
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if self.0 {
            return;
        }
        if let Expr::Path(p) = node.func.as_ref()
            && p.path
                .segments
                .last()
                .is_some_and(|s| s.ident == "spawn" || s.ident == "spawn_blocking")
        {
            self.0 = true;
            return;
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.0 {
            return;
        }
        if node.method == "spawn" || node.method == "spawn_blocking" {
            self.0 = true;
            return;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

pub(super) fn is_btree_collection_type(ty: &Type) -> bool {
    matches!(type_tail_ident(ty).as_deref(), Some("BTreeMap" | "BTreeSet"))
}

pub(super) fn expr_initializes_btree_collection(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_initializes_btree_collection(&p.expr),
        Expr::Group(g) => expr_initializes_btree_collection(&g.expr),
        Expr::Call(call) => {
            if let Expr::Path(func) = call.func.as_ref() {
                let tail = super::path_tail(&func.path);
                let mut parts = tail.rsplit("::");
                let _method = parts.next();
                return matches!(parts.next(), Some("BTreeMap" | "BTreeSet"));
            }
            false
        }
        _ => false,
    }
}

pub(super) fn expr_is_read_dir(expr: &Expr, read_dir_vars: &[String]) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_read_dir(&p.expr, read_dir_vars),
        Expr::Group(g) => expr_is_read_dir(&g.expr, read_dir_vars),
        Expr::Try(t) => expr_is_read_dir(&t.expr, read_dir_vars),
        Expr::Reference(r) => expr_is_read_dir(&r.expr, read_dir_vars),
        Expr::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|id| read_dir_vars.iter().any(|v| id == v)),
        Expr::Call(call) => {
            if let Expr::Path(func) = call.func.as_ref() {
                let tail = super::path_tail(&func.path);
                return matches!(
                    tail.as_str(),
                    "read_dir" | "fs::read_dir" | "std::fs::read_dir"
                );
            }
            false
        }
        Expr::MethodCall(m) => {
            if matches!(
                m.method.to_string().as_str(),
                "flatten"
                    | "filter"
                    | "filter_map"
                    | "map"
                    | "map_err"
                    | "unwrap"
                    | "expect"
                    | "ok"
                    | "into_iter"
            ) {
                return expr_is_read_dir(&m.receiver, read_dir_vars);
            }
            false
        }
        _ => false,
    }
}

pub(super) fn pat_single_bound_ident(pat: &syn::Pat) -> Option<String> {
    match pat {
        syn::Pat::Ident(id) => Some(id.ident.to_string()),
        syn::Pat::Type(pt) => pat_single_bound_ident(&pt.pat),
        syn::Pat::TupleStruct(ts) if ts.elems.len() == 1 => {
            pat_single_bound_ident(ts.elems.first()?)
        }
        syn::Pat::Paren(p) => pat_single_bound_ident(&p.pat),
        _ => None,
    }
}

struct ReadDirBodyCheck<'a> {
    sorted_locals: &'a [String],
    btree_vars: &'a [String],
    pushes_to_ordered: bool,
    has_order_dependent_effect: bool,
}

impl<'ast> syn::visit::Visit<'ast> for ReadDirBodyCheck<'_> {
    fn visit_expr_return(&mut self, _: &'ast syn::ExprReturn) {
        self.has_order_dependent_effect = true;
    }
    fn visit_expr_break(&mut self, _: &'ast syn::ExprBreak) {
        self.has_order_dependent_effect = true;
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(p) = node.func.as_ref() {
            let tail = super::path_tail(&p.path);
            if tail.contains("write")
                || tail.contains("copy")
                || tail.contains("rename")
                || tail.contains("symlink")
                || tail.contains("Command::new")
            {
                self.has_order_dependent_effect = true;
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        if matches!(m.as_str(), "push" | "extend")
            && let Expr::Path(p) = node.receiver.as_ref()
            && let Some(id) = p.path.get_ident()
            && self.sorted_locals.iter().any(|s| id == s)
        {
            self.pushes_to_ordered = true;
        }
        if matches!(m.as_str(), "insert" | "entry")
            && let Expr::Path(p) = node.receiver.as_ref()
            && let Some(id) = p.path.get_ident()
            && self.btree_vars.iter().any(|s| id == s)
        {
            self.pushes_to_ordered = true;
        }
        if matches!(
            m.as_str(),
            "write" | "write_all" | "spawn" | "output" | "status"
        ) {
            self.has_order_dependent_effect = true;
        }
        syn::visit::visit_expr_method_call(self, node);
    }
}

pub(super) fn read_dir_loop_collects_order_independently(
    body: &Block,
    sorted_locals: &[String],
    btree_vars: &[String],
) -> bool {
    let mut check = ReadDirBodyCheck {
        sorted_locals,
        btree_vars,
        pushes_to_ordered: false,
        has_order_dependent_effect: false,
    };
    syn::visit::visit_block(&mut check, body);
    check.pushes_to_ordered && !check.has_order_dependent_effect
}

pub(super) fn block_contains_spawn(block: &Block) -> bool {
    use syn::visit::Visit;
    let mut finder = SpawnFinder(false);
    finder.visit_block(block);
    finder.0
}

