//! Syntax and resolved dependency checks for trusted crates. No macro expansion or I/O.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use syn::parse::{ParseStream, Parser};
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, Item, Meta, PathArguments, Stmt, Type, UseTree};

macro_rules! inventory {
    ($($metric:ident),+ $(,)?) => {
        #[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct UnsafeInventory {
            $(pub $metric: usize,)+
        }

        impl UnsafeInventory {
            fn emit(&self, file: &str, keys: &mut BTreeSet<String>) {
                $(for idx in 1..=self.$metric {
                    keys.insert(format!("tcb {file}::{}#{idx}", stringify!($metric)));
                })+
            }
        }
    };
}

inventory!(
    unsafe_blocks,
    unsafe_fns,
    unsafe_impls,
    unsafe_traits,
    extern_blocks,
    extern_items,
    unsafe_attrs,
    inline_asm,
    transmutes,
    static_muts,
    macro_defs_with_unsafe,
    unsafe_ops_in_blocks,
);

pub fn audit_tcb_deps(
    name: &str,
    deps: &BTreeSet<String>,
    allowed_deps: Option<&[String]>,
) -> BTreeSet<String> {
    audit_tcb_deps_with_native(name, deps, allowed_deps, &[])
}

pub fn audit_tcb_deps_with_native(
    name: &str,
    deps: &BTreeSet<String>,
    allowed_deps: Option<&[String]>,
    allow_native: &[String],
) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for dep in deps {
        if allowed_deps.is_some_and(|allowed| allowed.contains(dep)) {
            continue;
        }
        if allowed_deps.is_some() {
            keys.insert(format!("tcb {name}::disallowed_dep::{dep}"));
        }
        if !allow_native.contains(dep)
            && (dep.ends_with("-sys")
                || dep.ends_with("-ffi")
                || matches!(dep.as_str(), "libc" | "mach2" | "winapi"))
        {
            keys.insert(format!("tcb {name}::native_dep::{dep}"));
        }
    }
    keys
}

pub fn audit_tcb_file(file: &str, parsed: &syn::File) -> (UnsafeInventory, BTreeSet<String>) {
    let mut audit = Audit {
        file,
        ..Default::default()
    };
    if !test_only(&parsed.attrs) {
        audit.aliases = imports(parsed.items.iter());
        audit.visit_file(parsed);
    }
    audit.inventory.emit(file, &mut audit.keys);
    (audit.inventory, audit.keys)
}

fn requires_test(meta: &Meta) -> bool {
    if meta.path().is_ident("test") {
        return true;
    }
    let Meta::List(list) = meta else { return false };
    let Ok(parts) =
        list.parse_args_with(syn::punctuated::Punctuated::<Meta, syn::token::Comma>::parse_terminated)
    else {
        return false;
    };
    (list.path.is_ident("all") && parts.iter().any(requires_test))
        || (list.path.is_ident("any") && !parts.is_empty() && parts.iter().all(requires_test))
}

fn test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("test")
            || (attr.path().is_ident("cfg")
                && attr.parse_args::<Meta>().is_ok_and(|m| requires_test(&m)))
    })
}

fn mentions_unsafe(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Ident(id) => id == "unsafe",
        TokenTree::Group(group) => mentions_unsafe(group.stream()),
        _ => false,
    })
}

type Aliases = BTreeMap<String, String>;

fn collect_aliases(tree: &UseTree, aliases: &mut Aliases) {
    match tree {
        UseTree::Path(path) => collect_aliases(&path.tree, aliases),
        UseTree::Group(group) => {
            for child in &group.items {
                collect_aliases(child, aliases);
            }
        }
        UseTree::Rename(name) => {
            aliases.insert(name.rename.to_string(), name.ident.to_string());
        }
        _ => {}
    }
}

// Imports have scope throughout their enclosing block, even before the declaration.
fn imports<'a>(items: impl Iterator<Item = &'a Item>) -> Aliases {
    let mut aliases = Aliases::new();
    for item in items {
        if let Item::Use(u) = item
            && !test_only(&u.attrs)
        {
            collect_aliases(&u.tree, &mut aliases);
        }
    }
    aliases
}

fn erased_error(path: &syn::Path) -> bool {
    let mut segments = path.segments.iter().rev();
    let Some(last) = segments.next() else {
        return false;
    };
    if last.ident == "Result" || last.ident == "Error" {
        return segments.next().is_some_and(|s| s.ident == "anyhow");
    }
    if last.ident != "Box" {
        return false;
    }
    let PathArguments::AngleBracketed(args) = &last.arguments else {
        return false;
    };
    let Some(syn::GenericArgument::Type(Type::TraitObject(obj))) = args.args.first() else {
        return false;
    };
    obj.bounds.iter().any(|bound| {
        matches!(bound, syn::TypeParamBound::Trait(t)
        if t.path.segments.last().is_some_and(|s| s.ident == "Error"))
    })
}

#[derive(Default)]
struct Audit<'a> {
    file: &'a str,
    function: String,
    in_unsafe: bool,
    aliases: Aliases,
    inventory: UnsafeInventory,
    keys: BTreeSet<String>,
    operations: BTreeMap<String, usize>,
}

impl Audit<'_> {
    fn site(&self, suffix: &str) -> String {
        if self.function.is_empty() {
            format!("tcb {}::{suffix}", self.file)
        } else {
            format!("tcb {}::{}::{suffix}", self.file, self.function)
        }
    }

    fn operation(&mut self, name: &str) {
        if name == "transmute" {
            self.inventory.transmutes += 1;
        }
        if self.in_unsafe
            && matches!(
                name,
                "from_raw_parts"
                    | "from_raw_parts_mut"
                    | "get_unchecked"
                    | "get_unchecked_mut"
                    | "assume_init"
                    | "unwrap_unchecked"
                    | "transmute"
            )
        {
            self.inventory.unsafe_ops_in_blocks += 1;
            let key = self.site(&format!("unsafe_op::{name}"));
            // A set alone would hide additional calls to the same operation.
            let count = self.operations.entry(key.clone()).or_default();
            *count += 1;
            self.keys.insert(if *count == 1 {
                key
            } else {
                format!("{key}::{count}")
            });
        }
    }
}

// Apply the test boundary before visiting attributes, signatures or nested items.
macro_rules! visit_production {
    ($($method:ident: $ty:ident),+ $(,)?) => {
        $(fn $method(&mut self, node: &'ast syn::$ty) {
            if !test_only(&node.attrs) {
                visit::$method(self, node);
            }
        })+
    };
}

macro_rules! visit_functions {
    ($($method:ident: $ty:ident),+ $(,)?) => {
        $(fn $method(&mut self, node: &'ast syn::$ty) {
            if test_only(&node.attrs) { return; }
            let previous = std::mem::replace(&mut self.function, node.sig.ident.to_string());
            let outer = std::mem::replace(&mut self.in_unsafe, node.sig.unsafety.is_some());
            self.inventory.unsafe_fns += usize::from(self.in_unsafe);
            visit::$method(self, node);
            self.in_unsafe = outer;
            self.function = previous;
        })+
    };
}

impl<'ast> Visit<'ast> for Audit<'_> {
    visit_functions!(visit_item_fn: ItemFn, visit_impl_item_fn: ImplItemFn, visit_trait_item_fn: TraitItemFn);
    visit_production!(
        visit_item_const: ItemConst, visit_item_enum: ItemEnum, visit_item_struct: ItemStruct,
        visit_item_type: ItemType, visit_item_union: ItemUnion, visit_item_trait_alias: ItemTraitAlias,
        visit_item_use: ItemUse, visit_item_extern_crate: ItemExternCrate,
        visit_impl_item_const: ImplItemConst, visit_impl_item_type: ImplItemType,
        visit_impl_item_macro: ImplItemMacro, visit_trait_item_const: TraitItemConst,
        visit_trait_item_type: TraitItemType, visit_trait_item_macro: TraitItemMacro,
        visit_stmt_macro: StmtMacro, visit_expr_macro: ExprMacro, visit_field: Field,
        visit_variant: Variant, visit_local: Local,
    );

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if test_only(&node.attrs) {
            return;
        }
        let aliases = node
            .content
            .as_ref()
            .map(|(_, items)| imports(items.iter()))
            .unwrap_or_default();
        let previous = std::mem::replace(&mut self.aliases, aliases);
        visit::visit_item_mod(self, node);
        self.aliases = previous;
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let local = imports(block.stmts.iter().filter_map(|s| match s {
            Stmt::Item(item) => Some(item),
            _ => None,
        }));
        if local.is_empty() {
            visit::visit_block(self, block);
        } else {
            let outer = self.aliases.clone();
            self.aliases.extend(local);
            visit::visit_block(self, block);
            self.aliases = outer;
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if !test_only(&node.attrs) {
            self.inventory.unsafe_impls += usize::from(node.unsafety.is_some());
            visit::visit_item_impl(self, node);
        }
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if !test_only(&node.attrs) {
            self.inventory.unsafe_traits += usize::from(node.unsafety.is_some());
            visit::visit_item_trait(self, node);
        }
    }

    fn visit_item_foreign_mod(&mut self, node: &'ast syn::ItemForeignMod) {
        if !test_only(&node.attrs) {
            self.inventory.extern_blocks += 1;
            visit::visit_item_foreign_mod(self, node);
        }
    }

    fn visit_foreign_item(&mut self, node: &'ast syn::ForeignItem) {
        use syn::ForeignItem;
        let verbatim_attrs;
        let attrs = match node {
            ForeignItem::Fn(f) => &f.attrs,
            ForeignItem::Static(s) => &s.attrs,
            ForeignItem::Type(t) => &t.attrs,
            ForeignItem::Macro(m) => &m.attrs,
            // syn retains Rust 2024 safe foreign declarations as opaque tokens.
            ForeignItem::Verbatim(tokens) => {
                let parse_attrs = |input: ParseStream<'_>| {
                    let attrs = input.call(Attribute::parse_outer)?;
                    input.parse::<TokenStream>()?;
                    Ok(attrs)
                };
                verbatim_attrs = parse_attrs.parse2(tokens.clone()).unwrap_or_default();
                &verbatim_attrs
            }
            _ => return,
        };
        if !test_only(attrs) {
            self.inventory.extern_items += 1;
            visit::visit_foreign_item(self, node);
        }
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if !test_only(&node.attrs) {
            self.inventory.static_muts +=
                usize::from(matches!(node.mutability, syn::StaticMutability::Mut(_)));
            visit::visit_item_static(self, node);
        }
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        let path = attr.path();
        if path.is_ident("unsafe")
            || path.is_ident("no_mangle")
            || path.is_ident("export_name")
            || path.is_ident("link_section")
            || path.is_ident("naked")
        {
            self.inventory.unsafe_attrs += 1;
        }
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if test_only(&node.attrs) {
            return;
        }
        if node.mac.path.is_ident("macro_rules") && mentions_unsafe(node.mac.tokens.clone()) {
            self.inventory.macro_defs_with_unsafe += 1;
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let Some(last) = mac.path.segments.last() else {
            return;
        };
        let name = last.ident.to_string();
        let alias = self
            .aliases
            .get(&name)
            .filter(|_| mac.path.segments.len() == 1);
        match alias.map_or(name.as_str(), String::as_str) {
            "asm" | "global_asm" | "naked_asm" => self.inventory.inline_asm += 1,
            "include" if mac.parse_body::<syn::LitStr>().is_err() => {
                self.keys
                    .insert(format!("tcb {}::dynamic_include", self.file));
            }
            _ => {}
        }
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        if test_only(&node.attrs) {
            return;
        }
        self.inventory.unsafe_blocks += 1;
        let outer = std::mem::replace(&mut self.in_unsafe, true);
        visit::visit_expr_unsafe(self, node);
        self.in_unsafe = outer;
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if test_only(&node.attrs) {
            return;
        }
        let mut callee = node.func.as_ref();
        while let Expr::Paren(paren) = callee {
            callee = &paren.expr;
        }
        if let Expr::Path(p) = callee
            && let Some(last) = p.path.segments.last()
        {
            let mut name = last.ident.to_string();
            if p.path.segments.len() == 1
                && let Some(alias) = self.aliases.get(&name)
            {
                name.clone_from(alias);
            }
            self.operation(&name);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if !test_only(&node.attrs) {
            self.operation(&node.method.to_string());
            visit::visit_expr_method_call(self, node);
        }
    }

    fn visit_type_path(&mut self, node: &'ast syn::TypePath) {
        if erased_error(&node.path) {
            self.keys.insert(self.site("erased_error"));
        }
        visit::visit_type_path(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules_tiered::parse_crate_meta;

    fn audit(src: &str) -> (UnsafeInventory, BTreeSet<String>) {
        audit_tcb_file("lib.rs", &syn::parse_file(src).expect("fixture"))
    }

    #[test]
    fn second_unsafe_block_adds_a_key() {
        let (_, first) = audit("fn f() { unsafe {} }");
        let (_, second) = audit("fn f() { unsafe {} unsafe {} }");
        assert_eq!(
            second.difference(&first).collect::<Vec<_>>(),
            ["tcb lib.rs::unsafe_blocks#2"]
        );
    }

    #[test]
    fn inventory_counts_structures_and_operations_separately() {
        let (inventory, keys) = audit(
            r#"
            unsafe trait Raw { unsafe fn required(); }
            unsafe impl Raw for X { unsafe fn required() {} }
            unsafe extern "C" { fn a(); static B: u8; #[cfg(test)] fn test_only(); }
            #[unsafe(no_mangle)] #[export_name = "x"] #[link_section = ".text"] #[naked]
            extern "C" fn callback() {}
            static mut FLAG: bool = false;
            global_asm!("");
            macro_rules! raw { () => { { unsafe { unsafe {} } } } }
            fn raw_ops() {
                unsafe {
                    core::arch::asm!("");
                    naked_asm!("");
                    core::slice::from_raw_parts(p, 1);
                    x.get_unchecked(0);
                    std::mem::transmute::<u32, i32>(x);
                }
                x.assume_init();
            }
        "#,
        );
        assert_eq!(
            inventory,
            UnsafeInventory {
                unsafe_blocks: 1,
                unsafe_fns: 2,
                unsafe_impls: 1,
                unsafe_traits: 1,
                extern_blocks: 1,
                extern_items: 2,
                unsafe_attrs: 4,
                inline_asm: 3,
                transmutes: 1,
                static_muts: 1,
                macro_defs_with_unsafe: 1,
                unsafe_ops_in_blocks: 3,
            }
        );
        assert_eq!(keys.len(), 24);
        for metric in [
            "unsafe_blocks",
            "unsafe_fns",
            "unsafe_impls",
            "unsafe_traits",
            "extern_blocks",
            "extern_items",
            "unsafe_attrs",
            "inline_asm",
            "transmutes",
            "static_muts",
            "macro_defs_with_unsafe",
            "unsafe_ops_in_blocks",
        ] {
            assert!(keys.contains(&format!("tcb lib.rs::{metric}#1")));
        }
        for op in ["from_raw_parts", "get_unchecked", "transmute"] {
            assert!(keys.contains(&format!("tcb lib.rs::raw_ops::unsafe_op::{op}")));
        }
    }

    #[test]
    fn rust_2024_foreign_items_and_indirect_syntax() {
        let (inv, _) = audit(
            r#"
            unsafe extern "C" {
                pub safe fn safe_callback();
                unsafe static mut GLOBAL: u8;
                #[cfg(test)] safe fn hidden();
            }
            use core::arch::asm as machine;
            fn f() { unsafe { machine!(""); (std::mem::transmute::<u8, i8>)(1); } }
        "#,
        );
        assert_eq!(inv.extern_items, 2);
        assert_eq!(inv.inline_asm, 1);
        assert_eq!(inv.transmutes, 1);
        assert_eq!(inv.unsafe_ops_in_blocks, 1);
    }

    #[test]
    fn aliases_and_repeated_ops_respect_scope() {
        let (inv, keys) = audit(
            r#"
            impl X {
                unsafe fn f() {
                    cast_bits::<u8,i8>(1);
                    from_raw_parts_mut(p, n);
                    v.get_unchecked_mut(0);
                    v.assume_init().unwrap_unchecked();
                    unsafe { bits(1); bits(2); }
                    use std::mem::{transmute as bits};
                }
            }
            use core::mem::transmute as cast_bits;
            mod unrelated { fn g() { cast_bits(1); } }
            fn safe() { bits(0); }
        "#,
        );
        assert_eq!(inv.transmutes, 3);
        assert_eq!(inv.unsafe_ops_in_blocks, 7);
        assert!(keys.contains("tcb lib.rs::f::unsafe_op::transmute::3"));
    }

    #[test]
    fn excludes_test_items_and_lookalikes() {
        assert_eq!(
            audit(
                r#"
            #[cfg(test)] mod tests { unsafe fn f() { include!(expr); } }
            #[cfg(test)] #[no_mangle] unsafe fn hidden() -> anyhow::Result<()> {}
            #[cfg(test)] unsafe impl X for Y {}
            #[cfg(test)] static mut V: u8 = 1;
            #[cfg(test)] use std::mem::transmute as fake;
            #[cfg(all(test, unix))] extern "C" { fn test(); }
            impl X { #[cfg(test)] unsafe fn hidden() {} }
            trait T { #[cfg(test)] unsafe fn hidden(); }
            #[cfg(test)] macro_rules! hidden { () => { unsafe {} } }
            macro_rules! safe { () => { "unsafe" } }
            extern "C" fn callback() { fake(1); }
            type Pointer = unsafe fn();
            static IMMUTABLE: u8 = 0;
            fn clean() -> Result<Box<Error>, ConcreteError> { include!("ok.rs") }
        "#
            ),
            Default::default()
        );
        assert_eq!(audit("#![cfg(test)] unsafe fn f() {}"), Default::default());
        assert_eq!(
            audit("#[cfg(any(test, unix))] unsafe fn f() {}")
                .0
                .unsafe_fns,
            1
        );
    }

    #[test]
    fn errors_and_includes() {
        let (_, keys) = audit(
            r#"
            fn a(e: anyhow::Error) {}
            fn b() -> anyhow::Result<u8> {}
            trait T { fn c() -> Result<(), Box<dyn Error>>; }
            impl X { fn d() { let e: Box<dyn std::error::Error + Send>; } }
            include!(concat!(env!("OUT_DIR"), "/gen.rs"));
            include!("ok.rs");
        "#,
        );
        assert_eq!(
            keys,
            BTreeSet::from([
                "tcb lib.rs::a::erased_error".into(),
                "tcb lib.rs::b::erased_error".into(),
                "tcb lib.rs::c::erased_error".into(),
                "tcb lib.rs::d::erased_error".into(),
                "tcb lib.rs::dynamic_include".into(),
            ])
        );
    }

    #[test]
    fn native_grants_do_not_enable_or_override_allowed_deps() {
        let meta = parse_crate_meta(
            r#"[package.metadata.carnage]
allow_native = ["libc", "mach2"]"#,
        );
        assert_eq!(meta.allow_native, ["libc", "mach2"]);
        assert_eq!(meta.allowed_deps, None);
        let deps = ["libc", "mach2", "other", "libc-sys"]
            .map(String::from)
            .into();
        let audit = |allowed| audit_tcb_deps_with_native("x", &deps, allowed, &meta.allow_native);
        assert_eq!(
            audit(None),
            BTreeSet::from(["tcb x::native_dep::libc-sys".into()])
        );
        assert!(audit(Some(&[])).contains("tcb x::disallowed_dep::libc"));
    }

    #[test]
    fn native_crate_names_require_exact_grants() {
        let names = ["libc", "mach2", "winapi"];
        let deps = names
            .into_iter()
            .chain(["libcxx", "mach20", "winapi-util"])
            .map(String::from)
            .collect();
        assert_eq!(
            audit_tcb_deps("x", &deps, None),
            names
                .map(|name| format!("tcb x::native_dep::{name}"))
                .into()
        );
        let allowed = names.map(String::from);
        assert_eq!(
            audit_tcb_deps("x", &allowed.iter().cloned().collect(), Some(&allowed[..2])),
            BTreeSet::from([
                "tcb x::disallowed_dep::winapi".into(),
                "tcb x::native_dep::winapi".into(),
            ])
        );
    }

    #[test]
    fn native_dependencies_require_explicit_permission() {
        let deps = BTreeSet::from(["a".into(), "b-sys".into(), "c-ffi".into()]);
        let meta = |s: &str| {
            parse_crate_meta(&format!("[package.metadata.carnage]\ntcb = true\n{s}")).allowed_deps
        };
        assert_eq!(meta(""), None);
        let native = audit_tcb_deps("x", &deps, None);
        assert_eq!(
            native,
            BTreeSet::from([
                "tcb x::native_dep::b-sys".into(),
                "tcb x::native_dep::c-ffi".into()
            ])
        );
        let empty = meta("allowed_deps = []");
        assert_eq!(empty, Some(vec![]));
        let denied = audit_tcb_deps("x", &deps, empty.as_deref());
        assert!(native.is_subset(&denied));
        for dep in &deps {
            assert!(denied.contains(&format!("tcb x::disallowed_dep::{dep}")));
        }
        let allowed = meta("allowed_deps = [\n 'b-sys', # audited\n \"c-ffi\",\n]");
        assert_eq!(
            audit_tcb_deps("x", &deps, allowed.as_deref()),
            BTreeSet::from(["tcb x::disallowed_dep::a".into()])
        );
    }
}
