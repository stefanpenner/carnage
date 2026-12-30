#![forbid(unsafe_code)]
//! Pure sans-IO Tier 4 (`proven`) auditor for property/model tests and formal artifacts.

use std::collections::BTreeSet;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Attribute, ExprCall, ExprPath, File, ImplItemFn, Item, ItemFn, ItemImpl, ItemMod, Macro, Path,
    TypePath, UseTree,
};

/// Standard workspace directories that may hold TLA+ specifications and configs.
pub const FORMAL_TLA_DIRS: &[&str] = &["formal/tla", "tla", "spec"];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProvenFileScan {
    pub has_property_or_model_test: bool,
    pub ignored_proof_keys: BTreeSet<String>,
}

/// Scans a parsed Rust AST for property/model/formal witnesses and `#[ignore]` proofs.
pub fn scan_proven_rust_file(rel_file: &str, parsed: &File) -> ProvenFileScan {
    let norm = rel_file.replace('\\', "/");
    let mut visitor = ProvenVisitor {
        rel_file: &norm,
        in_test_scope: false,
        in_test_fn_body: false,
        imports: Vec::new(),
        fn_body_has_witness: false,
        scan: ProvenFileScan::default(),
    };
    if !disabled(&parsed.attrs) {
        visitor.collect_imports(&parsed.items);
        visitor.visit_file(parsed);
    }
    visitor.scan
}

/// Audits TLA+ specs, `formal/verify.sh`, `.mq.toml` formal gates, and Lean proof files.
pub fn audit_formal_artifacts(
    tla_stems: &BTreeSet<String>,
    cfg_stems: &BTreeSet<String>,
    verify_sh: Option<&str>,
    lean_files: &[(String, String)],
    mq_toml: Option<&str>,
) -> BTreeSet<String> {
    audit_formal_artifacts_in(
        "formal", tla_stems, cfg_stems, verify_sh, lean_files, mq_toml,
    )
}

pub(crate) fn audit_formal_artifacts_in(
    root: &str,
    tla_stems: &BTreeSet<String>,
    cfg_stems: &BTreeSet<String>,
    verify_sh: Option<&str>,
    lean_files: &[(String, String)],
    mq_toml: Option<&str>,
) -> BTreeSet<String> {
    if tla_stems.is_empty() && cfg_stems.is_empty() && lean_files.is_empty() {
        return BTreeSet::new();
    }

    let mut findings = BTreeSet::new();
    let tla_dir = if root == "formal" { "formal/tla" } else { root };
    let verify_path = format!("{root}/verify.sh");

    findings.extend(
        tla_stems
            .difference(cfg_stems)
            .map(|stem| ["proven ", tla_dir, "/", stem, ".tla::missing_cfg"].concat()),
    );

    if let Some(raw_verify) = verify_sh {
        let referenced = extract_verify_sh_specs(raw_verify, tla_stems, cfg_stems);
        findings.extend(
            referenced
                .difference(tla_stems)
                .map(|spec| ["proven ", &verify_path, "::missing_tla_spec::", spec].concat()),
        );
        findings.extend(
            tla_stems
                .difference(&referenced)
                .map(|stem| ["proven ", &verify_path, "::unrun_tla_spec::", stem].concat()),
        );
    } else if !tla_stems.is_empty() || !lean_files.is_empty() {
        findings.insert(format!("proven {root}::missing_verify_sh"));
    }
    if (verify_sh.is_some() || !tla_stems.is_empty() || !lean_files.is_empty())
        && let Some(raw_mq) = mq_toml
        && !mq_has_formal_verify_gate(raw_mq, &verify_path)
    {
        findings.insert("proven .mq.toml::missing_formal_gate".into());
    }

    for (rel_path, src) in lean_files {
        let norm = rel_path.replace('\\', "/");
        let mut seen = BTreeSet::new();
        let stripped = strip_lean_comments_and_strings(src);
        for word in stripped.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
            if matches!(word, "sorry" | "admit" | "axiom") && seen.insert(word) {
                findings.insert(["proven ", &norm, "::lean_", word].concat());
            }
        }
    }

    findings
}

struct ProvenVisitor<'a> {
    rel_file: &'a str,
    in_test_scope: bool,
    in_test_fn_body: bool,
    imports: Vec<syn::Ident>,
    fn_body_has_witness: bool,
    scan: ProvenFileScan,
}

impl ProvenVisitor<'_> {
    fn collect_imports(&mut self, items: &[Item]) {
        for item in items {
            self.collect_import(item);
        }
    }

    fn collect_import(&mut self, item: &Item) {
        match item {
            Item::Use(u) if !disabled(&u.attrs) => {
                collect_proof_names(&u.tree, None, &mut self.imports)
            }
            Item::ExternCrate(ec) if !disabled(&ec.attrs) && is_proven_crate_ident(&ec.ident) => {
                if let Some((_, alias)) = &ec.rename {
                    self.imports.push(alias.clone());
                }
            }
            _ => {}
        }
    }

    fn references_import(&self, path: &Path) -> bool {
        self.in_test_fn_body
            && path
                .segments
                .first()
                .is_some_and(|s| self.imports.contains(&s.ident))
    }

    fn record_witness(&mut self) {
        self.scan.has_property_or_model_test = true;
        self.fn_body_has_witness = true;
    }

    fn visit_fn_like(
        &mut self,
        attrs: &[Attribute],
        fn_name: &str,
        has_stmts: bool,
        visit_body: &mut dyn FnMut(&mut Self),
    ) {
        let prev_test = self.in_test_scope;
        let prev_fn_body = self.in_test_fn_body;
        let prev_fn_witness = self.fn_body_has_witness;

        let is_proof = attrs.iter().any(is_proof_fn_attr);
        let is_test = attrs.iter().any(is_test_fn_attr);
        let is_ignored = attrs.iter().any(is_ignore_attr);
        if is_proof && has_stmts {
            self.scan.has_property_or_model_test = true;
        }
        self.in_test_scope |= is_test || is_proof || has_cfg_test_attr(attrs);
        self.in_test_fn_body = false;
        self.fn_body_has_witness = false;

        visit_body(self);

        let body_has_witness = self.fn_body_has_witness;
        if is_ignored && (is_proof || (is_test && has_stmts && body_has_witness)) {
            self.scan.ignored_proof_keys.insert(format!(
                "proven {}::{fn_name}::ignored_proof",
                self.rel_file
            ));
        }

        self.in_test_scope = prev_test;
        self.in_test_fn_body = prev_fn_body;
        self.fn_body_has_witness = prev_fn_witness || body_has_witness;
    }
}

fn disabled(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| disabled_cfg(&attr.meta))
}

fn disabled_cfg(meta: &syn::Meta) -> bool {
    let syn::Meta::List(list) = meta else {
        return false;
    };
    if !list.path.is_ident("cfg") {
        return false;
    }
    let mut args = list.tokens.clone().into_iter();
    let Some(TokenTree::Ident(name)) = args.next() else {
        return false;
    };
    name == "false"
        || (name == "any"
            && matches!(args.next(), Some(TokenTree::Group(g))
        if g.delimiter() == Delimiter::Parenthesis && g.stream().is_empty()))
}

// Prune disabled subtrees before any path, attribute or macro can supply a witness.
macro_rules! visit_enabled {
    ($method:ident, $kind:ident, $($variant:ident),+) => {
        fn $method(&mut self, item: &'ast syn::$kind) {
            let attrs = match item {
                $(syn::$kind::$variant(i) => &i.attrs,)+
                _ => return visit::$method(self, item),
            };
            if !disabled(attrs) { visit::$method(self, item); }
        }
    };
}

impl<'ast> Visit<'ast> for ProvenVisitor<'_> {
    visit_enabled!(
        visit_item,
        Item,
        Const,
        Enum,
        ExternCrate,
        Fn,
        ForeignMod,
        Impl,
        Macro,
        Mod,
        Static,
        Struct,
        Trait,
        TraitAlias,
        Type,
        Union,
        Use
    );
    visit_enabled!(visit_impl_item, ImplItem, Const, Fn, Macro, Type);
    visit_enabled!(visit_trait_item, TraitItem, Const, Fn, Macro, Type);
    visit_enabled!(visit_stmt, Stmt, Macro, Local);

    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        let prev_test = self.in_test_scope;
        let prev_imported = std::mem::take(&mut self.imports);
        self.in_test_scope |= has_cfg_test_attr(&item.attrs);
        if let Some((_, items)) = &item.content {
            self.collect_imports(items);
        }
        visit::visit_item_mod(self, item);
        self.in_test_scope = prev_test;
        self.imports = prev_imported;
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let previous_body = self.in_test_fn_body;
        self.in_test_fn_body = self.in_test_scope;
        let base = self.imports.len();
        for stmt in &block.stmts {
            if let syn::Stmt::Item(item) = stmt {
                self.collect_import(item);
            }
        }
        visit::visit_block(self, block);
        self.imports.truncate(base);
        self.in_test_fn_body = previous_body;
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        self.visit_fn_like(
            &item.attrs,
            &item.sig.ident.to_string(),
            !item.block.stmts.is_empty(),
            &mut |this| visit::visit_item_fn(this, item),
        );
    }

    fn visit_impl_item_fn(&mut self, item: &'ast ImplItemFn) {
        self.visit_fn_like(
            &item.attrs,
            &item.sig.ident.to_string(),
            !item.block.stmts.is_empty(),
            &mut |this| visit::visit_impl_item_fn(this, item),
        );
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        let prev = self.in_test_scope;
        self.in_test_scope |= has_cfg_test_attr(&item.attrs);
        if self.in_test_scope
            && let Some((_, trait_path, _)) = &item.trait_
            && is_proven_path(trait_path)
        {
            self.record_witness();
        }
        visit::visit_item_impl(self, item);
        self.in_test_scope = prev;
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if self.in_test_scope
            && let syn::Expr::Path(expr_path) = call.func.as_ref()
            && expr_path
                .path
                .segments
                .last()
                .is_some_and(|s| is_proven_helper_ident(&s.ident))
        {
            self.record_witness();
        }
        visit::visit_expr_call(self, call);
    }

    // Bolero supplies the witness to for_each, leaving check!() empty.
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "for_each"
            && !call.args.is_empty()
            && let syn::Expr::Macro(receiver) = call.receiver.as_ref()
            && (classify_proven_macro(&receiver.mac.path) == Some(ProvenMacroKind::BoleroCheck)
                || self.references_import(&receiver.mac.path))
        {
            self.record_witness();
        }
        if self.in_test_scope && is_proven_helper_ident(&call.method) {
            self.record_witness();
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if let Some(kind) = classify_proven_macro(&mac.path) {
            if !mac.tokens.is_empty() && macro_has_enabled_body(mac.tokens.clone()) {
                self.record_witness();
            }
            if let Some(macro_name) = match kind {
                ProvenMacroKind::Proptest => Some("proptest"),
                ProvenMacroKind::Quickcheck => Some("quickcheck"),
                ProvenMacroKind::BoleroCheck => Some("bolero"),
                ProvenMacroKind::FuzzTarget | ProvenMacroKind::Verus => None,
            } && token_stream_has_ignore_attr(mac.tokens.clone())
            {
                self.scan.ignored_proof_keys.insert(format!(
                    "proven {}::{macro_name}::ignored_proof",
                    self.rel_file
                ));
            }
        } else if self.references_import(&mac.path)
            && !mac.tokens.is_empty()
            && macro_has_enabled_body(mac.tokens.clone())
        {
            self.record_witness();
        }
        visit::visit_macro(self, mac);
    }

    fn visit_expr_path(&mut self, expr: &'ast ExprPath) {
        if self.in_test_scope && (is_proven_path(&expr.path) || self.references_import(&expr.path))
        {
            self.record_witness();
        }
        visit::visit_expr_path(self, expr);
    }

    fn visit_type_path(&mut self, ty: &'ast TypePath) {
        if self.in_test_scope && (is_proven_path(&ty.path) || self.references_import(&ty.path)) {
            self.record_witness();
        }
        visit::visit_type_path(self, ty);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProvenMacroKind {
    Proptest,
    Quickcheck,
    BoleroCheck,
    FuzzTarget,
    Verus,
}

fn classify_proven_macro(path: &Path) -> Option<ProvenMacroKind> {
    let mut rev = path.segments.iter().rev();
    match rev.next()?.ident.to_string().as_str() {
        "proptest" => Some(ProvenMacroKind::Proptest),
        "quickcheck" => Some(ProvenMacroKind::Quickcheck),
        "fuzz_target" => Some(ProvenMacroKind::FuzzTarget),
        "verus" => Some(ProvenMacroKind::Verus),
        "check" if rev.next().is_some_and(|s| s.ident == "bolero") => {
            Some(ProvenMacroKind::BoleroCheck)
        }
        _ => None,
    }
}

fn is_proof_fn_attr(attr: &Attribute) -> bool {
    let mut rev = attr.path().segments.iter().rev();
    rev.next().is_some_and(|last| {
        last.ident == "quickcheck"
            || last.ident == "proptest"
            || last.ident == "no_panic"
            || (last.ident == "proof" && rev.next().is_some_and(|s| s.ident == "kani"))
            || ((last.ident == "sig" || last.ident == "refined_by")
                && rev
                    .next()
                    .is_some_and(|s| s.ident == "flux" || s.ident == "flux_rs"))
    })
}

fn is_test_fn_attr(attr: &Attribute) -> bool {
    attr.path()
        .segments
        .last()
        .is_some_and(|s| s.ident == "test")
}

fn is_ignore_attr(attr: &Attribute) -> bool {
    attr.path()
        .segments
        .last()
        .is_some_and(|s| s.ident == "ignore")
}

fn has_cfg_test_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        let mut found = false;
        if attr.path().is_ident("cfg") {
            let _ = attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("test") {
                    found = true;
                } else if meta.path.is_ident("all") || meta.path.is_ident("any") {
                    let _ = meta.parse_nested_meta(|inner| {
                        found |= inner.path.is_ident("test");
                        Ok(())
                    });
                }
                Ok(())
            });
        }
        found
    })
}

fn is_proven_crate_ident(ident: &syn::Ident) -> bool {
    matches!(
        ident.to_string().as_str(),
        "proptest"
            | "quickcheck"
            | "loom"
            | "stateright"
            | "turmoil"
            | "shuttle"
            | "bolero"
            | "vstd"
            | "flux"
            | "flux_rs"
    )
}

fn is_proven_helper_ident(ident: &syn::Ident) -> bool {
    matches!(
        ident.to_string().as_str(),
        "check_invariants" | "model_check" | "verify_mutant"
    )
}

// Only explicit bindings can establish a reference without name resolution.
fn collect_proof_names(tree: &UseTree, parent: Option<&syn::Ident>, names: &mut Vec<syn::Ident>) {
    match tree {
        UseTree::Path(p) if parent.is_some() || is_proven_crate_ident(&p.ident) => {
            collect_proof_names(&p.tree, Some(&p.ident), names);
        }
        UseTree::Group(g) => {
            for item in &g.items {
                collect_proof_names(item, parent, names);
            }
        }
        UseTree::Name(n) => {
            if let Some(prefix) = parent {
                names.push(if n.ident == "self" { prefix } else { &n.ident }.clone());
            }
        }
        UseTree::Rename(r) if parent.is_some() || is_proven_crate_ident(&r.ident) => {
            names.push(r.rename.clone());
        }
        _ => {}
    }
}

fn is_proven_path(path: &Path) -> bool {
    let segs: Vec<&syn::Ident> = path.segments.iter().map(|s| &s.ident).collect();
    segs.windows(2).any(|p| is_proven_crate_ident(p[0]))
}

// Property macros accept non-Rust parameters (e.g. x in 0..5). Inspect
// top-level function attributes without parsing the parameter syntax.
fn macro_has_enabled_body(tokens: TokenStream) -> bool {
    let mut disabled_fn = false;
    let mut saw_fn = false;
    for token in tokens {
        match token {
            TokenTree::Group(group) if group.delimiter() == Delimiter::Bracket => {
                if let Ok(meta) = syn::parse2::<syn::Meta>(group.stream()) {
                    disabled_fn |= disabled_cfg(&meta);
                }
            }
            TokenTree::Ident(name) if name == "fn" => {
                if !disabled_fn {
                    return true;
                }
                saw_fn = true;
                disabled_fn = false;
            }
            _ => {}
        }
    }
    !saw_fn
}

fn token_stream_has_ignore_attr(tokens: TokenStream) -> bool {
    let items: Vec<TokenTree> = tokens.into_iter().collect();
    for (i, token) in items.iter().enumerate() {
        match token {
            TokenTree::Punct(p) if p.as_char() == '#' => {
                if let Some(TokenTree::Group(g)) = items.get(i + 1)
                    && g.delimiter() == Delimiter::Bracket
                    && matches!(g.stream().into_iter().next(), Some(TokenTree::Ident(id)) if id == "ignore")
                {
                    return true;
                }
            }
            TokenTree::Group(g) if token_stream_has_ignore_attr(g.stream()) => return true,
            _ => {}
        }
    }
    false
}

fn strip_shell_comment(line: &str) -> &str {
    let (mut quote, mut prev, mut chars) = (None, None, line.char_indices());
    while let Some((i, ch)) = chars.next() {
        match quote {
            Some('"') | None if ch == '\\' => {
                chars.next();
                prev = Some('\\');
            }
            Some(q) if ch == q => (quote, prev) = (None, Some(ch)),
            None if matches!(ch, '"' | '\'') => (quote, prev) = (Some(ch), Some(ch)),
            None if ch == '#' && prev.is_none_or(|p| p.is_whitespace() || p == ';') => {
                return &line[..i];
            }
            _ => prev = Some(ch),
        }
    }
    line
}

fn active_shell_lines(raw: &str) -> Vec<String> {
    let (mut out, mut cur) = (Vec::new(), String::new());
    for line in raw.lines() {
        let s = strip_shell_comment(line).trim_end();
        if let Some(prefix) = s.strip_suffix('\\') {
            cur.push_str(prefix);
            cur.push(' ');
        } else {
            cur.push_str(s);
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn clean_shell_token(token: &str) -> &str {
    token.trim_matches(|c| matches!(c, '"' | '\'' | ';' | ')' | '(' | ','))
}

fn valid_tla_stem(stem: &str) -> bool {
    !stem.is_empty()
        && !stem.starts_with('-')
        && !stem.contains(['$', '*', '?', '/', '\\', '{', '}'])
}

fn extract_verify_sh_specs(
    raw: &str,
    tla: &BTreeSet<String>,
    cfg: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut specs = BTreeSet::new();
    let lines = active_shell_lines(raw);
    let mut commands = Vec::new();
    for line in &lines {
        let mut rest = Some(line.as_str());
        while let Some(segment) = rest {
            let (cmd, next) = crate::toml_fields::split_outside_quotes(segment, ';');
            rest = next;
            let cmd = cmd.trim().strip_prefix("do ").unwrap_or(cmd.trim());
            let mut words = cmd.split_whitespace().skip_while(|w| is_env_assignment(w));
            let Some(program) = words.next() else {
                continue;
            };
            if !matches!(
                clean_shell_token(program).rsplit('/').next(),
                Some("echo" | "printf")
            ) {
                commands.push(cmd);
            }
        }
    }
    let variables: BTreeSet<_> = commands
        .iter()
        .flat_map(|line| line.split('$').skip(1))
        .filter_map(|tail| tail.split_once(".tla"))
        .map(|(name, _)| {
            name.strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .unwrap_or(name)
        })
        .collect();
    let mut loops = Vec::new();
    for line in commands {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens.as_slice() {
            ["for", _, "in", items @ ..] => loops.push(
                items
                    .iter()
                    .any(|item| matches!(item.rsplit('/').next(), Some("*.cfg" | "*.tla"))),
            ),
            ["while" | "until" | "for", ..] => loops.push(false),
            ["done", ..] => {
                loops.pop();
            }
            _ if loops.contains(&true)
                && tokens.iter().any(|word| {
                    matches!(
                        clean_shell_token(word).rsplit('/').next(),
                        Some("tlc" | "tlc2.TLC")
                    )
                }) =>
            {
                specs.extend(tla.intersection(cfg).cloned())
            }
            _ => {}
        }
        for token in &tokens {
            if let Some(stem) = clean_shell_token(token)
                .strip_suffix(".tla")
                .map(|s| s.rsplit('/').next().unwrap_or(s))
                && valid_tla_stem(stem)
            {
                specs.insert(stem.to_string());
            }
        }
        for i in 0..tokens.len() {
            let Some(var) = tokens.get(i + 1).copied() else {
                continue;
            };
            if tokens[i] != "for" || tokens.get(i + 2).copied() != Some("in") {
                continue;
            }
            let var_is_spec = matches!(
                var.to_ascii_lowercase().as_str(),
                "spec" | "specs" | "tla" | "model" | "module"
            ) || variables.contains(var);
            if !var_is_spec {
                continue;
            }
            for &raw_item in &tokens[i + 3..] {
                if raw_item == ";" || raw_item == "do" {
                    break;
                }
                let clean = clean_shell_token(raw_item);
                let stem = clean.strip_suffix(".tla").unwrap_or(clean);
                let stem = stem.rsplit('/').next().unwrap_or(stem);
                if valid_tla_stem(stem) && stem != "do" {
                    specs.insert(stem.to_string());
                }
                if raw_item.ends_with(';') {
                    break;
                }
            }
        }
    }
    specs
}

fn is_env_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        let mut c = name.chars();
        c.next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
            && c.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    })
}

fn is_shell_bin(word: &str) -> bool {
    matches!(
        word,
        "sh" | "bash" | "/bin/sh" | "/bin/bash" | "/usr/bin/sh" | "/usr/bin/bash"
    )
}

fn segment_invokes_formal_verify(seg: &str, expected: &str) -> bool {
    let is_formal_verify_path = |word: &str| word.strip_prefix("./").unwrap_or(word) == expected;
    let words: Vec<&str> = seg
        .split_whitespace()
        .map(|word| {
            word.strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| word.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(word)
        })
        .collect();
    if words.is_empty() || words.iter().any(|arg| matches!(*arg, "--help" | "-h")) {
        return false;
    }
    let idx = words.iter().take_while(|w| is_env_assignment(w)).count();
    let rest = &words[idx..];
    let Some(&first) = rest.first() else {
        return false;
    };
    if is_formal_verify_path(first) {
        return true;
    }
    let shell_args = if is_shell_bin(first) {
        &rest[1..]
    } else if matches!(first, "env" | "/usr/bin/env")
        && rest.get(1).copied().is_some_and(is_shell_bin)
    {
        &rest[2..]
    } else {
        return false;
    };
    let mut arg_idx = 0;
    while let Some(&flag) = shell_args.get(arg_idx) {
        if !flag.starts_with('-') || flag == "--" {
            arg_idx += usize::from(flag == "--");
            break;
        }
        // Only accept execution flags. In particular, -n and -o noexec
        // parse a script without running it.
        let flags = &flag[1..];
        let short = flags.strip_suffix('o').unwrap_or(flags);
        if flags.is_empty() || !short.chars().all(|c| matches!(c, 'e' | 'u' | 'x' | 'E')) {
            return false;
        }
        arg_idx += 1;
        if flags.ends_with('o') {
            if !matches!(
                shell_args.get(arg_idx),
                Some(&"pipefail" | &"errexit" | &"nounset")
            ) {
                return false;
            }
            arg_idx += 1;
        }
    }
    shell_args
        .get(arg_idx)
        .copied()
        .is_some_and(is_formal_verify_path)
}

fn mq_has_formal_verify_gate(raw_mq: &str, expected: &str) -> bool {
    for (key, value) in crate::toml_fields::fields(raw_mq, "gates") {
        if matches!(key.as_str(), "name" | "needs" | "paths") {
            continue;
        }
        for cmd in crate::toml_fields::strings(&value) {
            if cmd.contains(['#', '|', ';', '\n']) {
                continue;
            }
            let mut rest = cmd.as_str();
            let mut invokes = false;
            loop {
                let (segment, tail) = crate::toml_fields::split_outside_quotes(rest, '&');
                if segment.trim().is_empty() {
                    break;
                }
                invokes |= segment_invokes_formal_verify(segment, expected);
                if tail.is_none() && invokes {
                    return true;
                }
                let Some(next) = tail.and_then(|t| t.strip_prefix('&')) else {
                    break;
                };
                rest = next;
            }
        }
    }
    false
}

fn strip_lean_comments_and_strings(src: &str) -> String {
    let (mut out, chars) = (
        String::with_capacity(src.len()),
        src.chars().collect::<Vec<_>>(),
    );
    let (len, mut i, mut depth) = (chars.len(), 0, 0usize);
    while i < len {
        match chars.get(i..i + 2) {
            Some(['/', '-']) => {
                if depth == 0 {
                    out.push(' ');
                }
                (depth, i) = (depth + 1, i + 2);
            }
            Some(['-', '/']) if depth > 0 => {
                (depth, i) = (depth - 1, i + 2);
                if depth == 0 {
                    out.push(' ');
                }
            }
            _ if depth > 0 => i += 1,
            Some(['-', '-']) => {
                out.push(' ');
                i += 2;
                while i < len && chars[i] != '\n' {
                    i += 1;
                }
            }
            _ if chars[i] == '"' => {
                out.push(' ');
                i += 1;
                while i < len {
                    if chars[i] == '\\' {
                        i += 2;
                    } else if chars[i] == '"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            _ => {
                out.push(chars[i]);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_src(rel: &str, src: &str) -> ProvenFileScan {
        scan_proven_rust_file(rel, &syn::parse_file(src).expect("valid rust fixture"))
    }

    fn stems(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn disabled_items_cannot_supply_witnesses() {
        for item in [
            "#[kani::proof] fn p() { assert!(true); }",
            "mod m { #[test] fn t() { loom::model(|| {}); } }",
            "proptest! { fn p(x in 0..5) {} }",
            "#[cfg(test)] impl stateright::Model for M {}",
            "fn t() { bolero::check!().for_each(|_| {}); }",
        ] {
            for cfg in ["any()", "false", "test"] {
                let src = format!("#[cfg({cfg})] {item}");
                assert_eq!(
                    scan_src("lib.rs", &src).has_property_or_model_test,
                    cfg == "test",
                    "{src}"
                );
            }
        }
    }

    #[test]
    fn property_macro_ignores_disabled_functions() {
        let off = "#[cfg(any())] fn off(x in 0..5) {}";
        let on = "fn on(y in 0..5) {}";
        for (body, expected) in [(off.to_owned(), false), (format!("{off} {on}"), true)] {
            let src = format!("proptest! {{ {body} }}");
            assert_eq!(
                scan_src("lib.rs", &src).has_property_or_model_test,
                expected
            );
        }
    }

    #[test]
    fn missing_script_preserves_gate_check() {
        for (specs, lean) in [
            (stems(&["M"]), vec![]),
            (stems(&[]), vec![("P.lean".into(), String::new())]),
        ] {
            assert_eq!(
                audit_formal_artifacts(&specs, &specs, None, &lean, Some("[gates]")),
                stems(&[
                    "proven formal::missing_verify_sh",
                    "proven .mq.toml::missing_formal_gate"
                ])
            );
        }
    }

    #[test]
    fn only_executed_globs_cover_paired_specs() {
        let tla = stems(&["One", "Two", "Orphan"]);
        let cfg = stems(&["One", "Two", "Other"]);
        for script in [
            "for cfg in \"$dir\"/*.cfg; do\n java -cp tools.jar tlc2.TLC -config \"$cfg\" \"$model\"\ndone",
            "for f in *.tla; do tlc \"$f\"; done",
        ] {
            assert_eq!(
                audit_formal_artifacts(&tla, &cfg, Some(script), &[], None),
                stems(&[
                    "proven formal/tla/Orphan.tla::missing_cfg",
                    "proven formal/verify.sh::unrun_tla_spec::Orphan"
                ])
            );
        }
    }

    #[test]
    fn printing_specs_does_not_execute_them() {
        let one = stems(&["Model"]);
        for script in [
            "echo Model.tla",
            "printf '%s' Model.tla",
            "for f in *.cfg; do echo tlc \"$f\"; done",
        ] {
            assert_eq!(
                audit_formal_artifacts(&one, &one, Some(script), &[], None),
                stems(&["proven formal/verify.sh::unrun_tla_spec::Model"])
            );
        }
    }

    #[test]
    fn detects_non_empty_property_and_formal_witnesses() {
        for (name, src) in [
            (
                "proptest_macro",
                "proptest! { #[test] fn p(x in 0..10u32) { assert!(x < 10); } }",
            ),
            (
                "quickcheck_macro",
                "quickcheck! { fn p(x: u32) -> bool { x == x } }",
            ),
            (
                "bolero_macro",
                "fn t() { bolero::check!().for_each(|b| { let _ = b; }); }",
            ),
            (
                "kani_proof",
                "#[kani::proof] fn v() { let x = 1; assert!(x == 1); }",
            ),
            (
                "quickcheck_attr",
                "#[quickcheck] fn qc(x: u32) -> bool { x == x }",
            ),
            (
                "proptest_attr",
                "#[proptest] fn pt(x: u32) { assert_eq!(x, x); }",
            ),
            (
                "loom_in_test",
                "#[test] fn c() { loom::model(|| { let _ = 1; }); }",
            ),
            (
                "shuttle_rand",
                "#[cfg(test)] mod t { fn r() { shuttle::check_random(|| {}, 10); } }",
            ),
            (
                "shuttle_pct",
                "#[test] fn p() { shuttle::check_pct(|| {}, 10, 2); }",
            ),
            (
                "bolero_call",
                "#[test] fn f() { bolero::check().for_each(|_| {}); }",
            ),
            (
                "stateright_impl",
                "#[cfg(test)] mod t { struct M; impl stateright::Model for M {} }",
            ),
            (
                "proptest_path",
                "#[test] fn r() { let _ = proptest::proptest; }",
            ),
        ] {
            let scan = scan_src("src/lib.rs", src);
            assert!(
                scan.has_property_or_model_test,
                "expected witness for {name}"
            );
            assert!(
                scan.ignored_proof_keys.is_empty(),
                "unexpected ignore for {name}"
            );
        }
    }

    #[test]
    fn rejects_empty_macros_empty_proofs_and_string_decoys() {
        let src = r##"
            proptest! {}
            quickcheck! { /* comment only */ }
            fn f() { bolero::check!(); }
            #[kani::proof] fn empty_kani() {}
            #[proptest] fn empty_pt() {}
            #[quickcheck] fn empty_qc() {}
            fn decoy() { let _ = r#"#[ignore] #[kani::proof] proptest! { fn x() {} } loom::model()"#; }
            #[test] fn unit() { let _ = "#[ignore] stateright::Model loom::model"; assert_eq!(1, 1); }
        "##;
        let scan = scan_src("src/lib.rs", src);
        assert!(!scan.has_property_or_model_test);
        assert!(scan.ignored_proof_keys.is_empty());
    }

    #[test]
    fn detects_ignored_tests_proofs_and_proptest_body() {
        let manual = "#[test] #[ignore] fn manual_gpu_bench() { assert_eq!(1, 1); }";
        let manual_scan = scan_src("tests/bench_gpu.rs", manual);
        assert!(!manual_scan.has_property_or_model_test);
        assert!(manual_scan.ignored_proof_keys.is_empty());

        let src = r#"
            #[test] #[ignore] fn manual_gpu_bench() { assert_eq!(1, 1); }
            #[kani::proof] #[ignore = "slow"] fn k() { let _ = 1; }
            #[quickcheck] #[ignore] fn q() -> bool { true }
            #[proptest] #[ignore = "todo"] fn p() { let _ = 1; }
            #[test] #[ignore] fn prop() { bolero::check!().for_each(|_| {}); }
            #[test] #[ignore] fn loom_skip() { loom::model(|| {}); }
            #[test] #[ignore] fn inv_skip() { check_invariants(&state); }
            proptest! { #[test] #[ignore = "flaky"] fn mp(x in 0..5u32) { assert!(x < 5); } }
            quickcheck! { #[ignore] fn mq(x: u32) -> bool { x == x } }
        "#;
        let scan = scan_src("crates/core/src/lib.rs", src);
        assert!(scan.has_property_or_model_test);
        assert_eq!(
            scan.ignored_proof_keys,
            stems(&[
                "proven crates/core/src/lib.rs::k::ignored_proof",
                "proven crates/core/src/lib.rs::q::ignored_proof",
                "proven crates/core/src/lib.rs::p::ignored_proof",
                "proven crates/core/src/lib.rs::prop::ignored_proof",
                "proven crates/core/src/lib.rs::loom_skip::ignored_proof",
                "proven crates/core/src/lib.rs::inv_skip::ignored_proof",
                "proven crates/core/src/lib.rs::proptest::ignored_proof",
                "proven crates/core/src/lib.rs::quickcheck::ignored_proof",
            ])
        );
    }

    #[test]
    fn proptest_string_literal_ignore_does_not_false_positive() {
        let src = r##"proptest! { #[test] fn ok(x in 0..5u32) { let s = "#[ignore]"; assert!(!s.is_empty() && x < 5); } }"##;
        let scan = scan_src("src/lib.rs", src);
        assert!(scan.has_property_or_model_test);
        assert!(scan.ignored_proof_keys.is_empty());
    }

    #[test]
    fn audits_tla_cfg_verify_sh_and_mq_toml() {
        let tla = stems(&["MergeQueue", "ClaimLease", "OrphanSpec"]);
        let cfg = stems(&["MergeQueue", "OrphanSpec"]);
        let verify_sh = "#!/usr/bin/env bash\n# Ghost.tla\nfor spec in MergeQueue ClaimLease MissingSpec; do\n  tlc \"formal/tla/${spec}.tla\"\ndone\n";
        let mq_ok = "[gates]\nformal = \"bash -eu formal/verify.sh\"\n";
        assert_eq!(
            audit_formal_artifacts(&tla, &cfg, Some(verify_sh), &[], Some(mq_ok)),
            stems(&[
                "proven formal/tla/ClaimLease.tla::missing_cfg",
                "proven formal/verify.sh::missing_tla_spec::MissingSpec",
                "proven formal/verify.sh::unrun_tla_spec::OrphanSpec",
            ])
        );
        let one = stems(&["Alpha"]);
        let mq_arr = "[[gates]]\nname = \"formal\"\ncmd = \"./formal/verify.sh\"\n";
        assert!(
            audit_formal_artifacts(
                &one,
                &one,
                Some("tlc formal/tla/Alpha.tla\n"),
                &[],
                Some(mq_arr)
            )
            .is_empty()
        );
    }

    #[test]
    fn recognizes_custom_loop_variables_in_both_shell_forms() {
        let script = "for x in Alpha; do tlc $x.tla; done\nfor y in Beta; do tlc ${y}.tla; done";
        assert_eq!(
            extract_verify_sh_specs(script, &stems(&[]), &stems(&[])),
            stems(&["Alpha", "Beta"])
        );
    }

    #[test]
    fn rejects_bypassed_mq_formal_gates() {
        let tla = stems(&["Alpha"]);
        let verify_sh = "tlc formal/tla/Alpha.tla\n";
        for bad_mq in [
            "[gates]\ncheck = \"cargo test\"\n",
            "[gates]\nformal = 'bash spec/verify.sh'",
            "[gates]\nformal = './tla/verify.sh'",
            "[gates]\nformal = \"formal/verify.sh || true\"\n",
            "[gates]\nformal = \"formal/verify.sh; true\"\n",
            "[gates]\nformal = \"formal/verify.sh # bypass\"\n",
            "[gates]\nformal = \"formal/verify.sh --help\"\n",
            "[gates]\nformal = \"formal/verify.sh -h\"\n",
            "[gates]\nformal = \"echo formal/verify.sh\"\n",
            "[gates]\nformal = 'bash -o noexec formal/verify.sh'",
            "[gates]\nformal = 'bash -eo noexec formal/verify.sh'",
            "[gates]\nformal = 'printf formal/verify.sh'",
            r#"[gates]
formal = 'echo "ok && bash formal/verify.sh && true"'"#,
            "[gates]\nformal = \"bash -n formal/verify.sh\"\n",
            "[gates]\nname = \"formal/verify.sh\"\n",
            "[gates]\npaths = [\"formal/verify.sh\"]\n",
        ] {
            let findings = audit_formal_artifacts(&tla, &tla, Some(verify_sh), &[], Some(bad_mq));
            assert!(
                findings.contains("proven .mq.toml::missing_formal_gate"),
                "failed for:\n{bad_mq}"
            );
        }
    }

    #[test]
    fn audits_lean_sorry_admit_axiom_ignoring_comments_and_strings() {
        let clean = "-- sorry admit axiom\n/- sorry /- nested admit -/ axiom -/\n/-- sorry -/\ndef sorry_free := \"sorry admit axiom\"\ndef axiom_count := 0\n";
        let dirty =
            "axiom bad : Prop\ntheorem t1 : True := by sorry\ntheorem t2 : True := by admit\n";
        let files = vec![
            ("formal/lean/Clean.lean".into(), clean.into()),
            ("formal/lean/Dirty.lean".into(), dirty.into()),
        ];
        assert_eq!(
            audit_formal_artifacts(&BTreeSet::new(), &BTreeSet::new(), None, &files, None),
            stems(&[
                "proven formal::missing_verify_sh",
                "proven formal/lean/Dirty.lean::lean_axiom",
                "proven formal/lean/Dirty.lean::lean_sorry",
                "proven formal/lean/Dirty.lean::lean_admit",
            ])
        );
    }

    #[test]
    fn imports_require_a_reference_in_the_test_body() {
        for src in [
            "use loom::model::Builder; #[test] #[ignore] fn t() { assert!(true); }",
            "#[test] fn t() { use loom::model; assert!(true); }",
            "use loom::model::Builder; #[test] fn t() { other::Builder::new(); }",
            "use loom::model::Builder; #[test] fn t() -> Result<(), Builder> { Ok(()) }",
            "#[test] fn t() { { use loom::model; } model(); }",
            "use loom::model::Builder; #[test] fn t() { let _ = \"Builder\"; }",
            "use loom::model::Builder; #[test] fn t() { let _ = 1; } fn prod() { Builder::new(); }",
        ] {
            assert_eq!(scan_src("lib.rs", src), ProvenFileScan::default(), "{src}");
        }
        for src in [
            "use loom::{model::Builder as B}; #[test] fn t() { B::new(); }",
            "#[test] fn t() { use loom::model; model(|| {}); }",
            "use bolero::check; #[test] fn t() { check!().for_each(|_| {}); }",
            "use turmoil::Sim; #[test] fn t() { let _: Option<Sim> = None; }",
        ] {
            assert!(scan_src("lib.rs", src).has_property_or_model_test, "{src}");
        }
    }

    #[test]
    fn detects_imported_loom_builder_turmoil_fuzz_and_custom_helpers() {
        for (name, src) in [
            (
                "loom_imported_builder",
                "use loom::model::Builder; #[test] fn t() { Builder::new().check(|| {}); }",
            ),
            (
                "loom_qualified_builder",
                "#[test] fn t() { loom::model::Builder::new().check(|| {}); }",
            ),
            (
                "loom_fn_scoped_use",
                "#[test] fn t() { use loom::model::Builder; Builder::new().check(|| {}); }",
            ),
            (
                "turmoil_builder_sim",
                "#[test] fn t() { let _ = turmoil::Builder::new().sim(); }",
            ),
            (
                "turmoil_sim_type",
                "#[cfg(test)] mod t { fn s(_: &mut turmoil::Sim<'_>) {} }",
            ),
            (
                "fuzz_target_macro",
                "fuzz_target!(|data: &[u8]| { let _ = data.len(); });",
            ),
            (
                "custom_check_invariants",
                "#[test] fn t() { check_invariants(&state); }",
            ),
            (
                "custom_model_check",
                "#[test] fn t() { harness::model_check(10); }",
            ),
            (
                "custom_verify_mutant_method",
                "#[test] fn t() { runner.verify_mutant(); }",
            ),
        ] {
            let scan = scan_src("tests/verify.rs", src);
            assert!(
                scan.has_property_or_model_test,
                "expected witness for {name}"
            );
        }
    }

    #[test]
    fn plain_unit_test_and_disabled_imports_do_not_trigger() {
        for (name, src) in [
            ("plain_unit", "#[test] fn basic() { assert_eq!(1, 1); }"),
            (
                "disabled_loom_use",
                "#[cfg(false)] use loom::model::Builder; #[test] fn basic() { assert_eq!(1, 1); }",
            ),
            (
                "import_without_tests",
                "use loom::model::Builder; fn prod() { let _ = 1; }",
            ),
            ("empty_fuzz_target", "fuzz_target!();"),
        ] {
            let scan = scan_src("src/lib.rs", src);
            assert!(
                !scan.has_property_or_model_test,
                "unexpected witness for {name}"
            );
        }
    }

    #[test]
    fn pure_rust_repo_with_no_formal_files_returns_empty_audit() {
        let empty = BTreeSet::new();
        assert!(audit_formal_artifacts(&empty, &empty, None, &[], None).is_empty());
        assert!(
            audit_formal_artifacts(
                &empty,
                &empty,
                None,
                &[],
                Some("[gates]\ncheck = \"cargo test\"\n")
            )
            .is_empty()
        );
    }

    #[test]
    fn supports_tla_and_spec_directories_in_formal_gates() {
        let one = stems(&["Alpha"]);
        for (root, script, mq) in [
            (
                "tla",
                "tlc tla/Alpha.tla\n",
                "[gates]\nformal = \"bash -eu tla/verify.sh\"\n",
            ),
            (
                "spec",
                "tlc spec/Alpha.tla\n",
                "[gates]\nformal = \"./spec/verify.sh\"\n",
            ),
        ] {
            assert!(
                audit_formal_artifacts_in(root, &one, &one, Some(script), &[], Some(mq)).is_empty(),
                "unexpected findings for {script} / {mq}"
            );
            let wrong_gate = mq.replace(root, "formal");
            assert_eq!(
                audit_formal_artifacts_in(root, &one, &one, Some(script), &[], Some(&wrong_gate)),
                stems(&["proven .mq.toml::missing_formal_gate"])
            );
        }
    }

    #[test]
    fn recognizes_no_panic_verus_and_flux_witnesses() {
        for (name, src) in [
            ("no_panic", "#[no_panic::no_panic] pub fn add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }"),
            ("verus_macro", "verus! { proof fn lemma() { assert(1 + 1 == 2); } }"),
            ("flux_sig", "#[flux::sig(fn(x: usize{x > 0}) -> usize)] pub fn inc(x: usize) -> usize { x + 1 }"),
            ("flux_rs_sig", "#[flux_rs::sig(fn(x: u32) -> u32)] pub fn id(x: u32) -> u32 { x }"),
        ] {
            let scan = scan_src("src/lib.rs", src);
            assert!(
                scan.has_property_or_model_test,
                "expected witness for {name}"
            );
        }
        assert!(!scan_src("src/lib.rs", "verus!();").has_property_or_model_test);
    }
}
