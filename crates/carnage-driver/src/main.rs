//! Resident nightly `rustc_private` driver for `carnage`.
//!
//! Upstream `rustc` proposal (`-Z svh-interface-only`):
//! To enable linkable Bazel/RBE early cutoff (`carnage_header` Action A `.rmeta` +
//! Action B `.rlib` without `E0460`), `rustc_metadata`'s `crate_hash` query should
//! hash only the interface-visible HIR (excluding concrete non-generic, non-`#[inline]`,
//! non-`const`, non-`async`, non-RPIT function bodies). Both Action A and Action B then
//! emit the identical SVH, allowing downstream crates compiled against stripped `.rmeta`
//! to link cleanly against unstripped `.rlib`.

#![feature(rustc_private)]

#[cfg(carnage_rustc_1_103)]
extern crate rustc_attr_ir;
extern crate rustc_data_structures;
extern crate rustc_driver;
extern crate rustc_hashes;
extern crate rustc_hir;
extern crate rustc_interface;
extern crate rustc_lint;
extern crate rustc_lint_defs;
extern crate rustc_middle;
#[cfg(carnage_rustc_1_103)]
extern crate rustc_serialize;
extern crate rustc_session;
extern crate rustc_span;

mod policy;
mod stub;

use policy::{PolicyRequest, PolicyViolation, audit_def_policy, format_policy_violations};

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(carnage_rustc_1_103)]
use std::sync::OnceLock;
use std::time::Instant;

use rustc_driver::{Callbacks, Compilation};
use rustc_hir::def::DefKind;
use rustc_hir::def_id::{DefId, LocalDefId};
use rustc_interface::interface;
use rustc_middle::ty::{self, TyCtxt, TypeVisitableExt};
use rustc_span::source_map::FileLoader;
use serde::{Deserialize, Serialize};

use stub::StubCache;

#[derive(Debug, Deserialize)]
struct DriverRequest {
    args: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    /// When true, clear inherited process environment before applying `env`
    /// so client-unset variables never leak from the resident driver process.
    #[serde(default)]
    clear_env: bool,
    cwd: PathBuf,
    target_fns: Vec<String>,
    /// Files currently edited (must be read verbatim from disk, never stubbed).
    #[serde(default)]
    edited_files: Vec<PathBuf>,
    /// Enable RAM-cached sibling body stubbing (default true when edited_files is non-empty).
    #[serde(default = "default_true")]
    stub_siblings: bool,
    /// Extract compiler-resolved call graph edges and function signature hashes (default false).
    #[serde(default)]
    query_graph: bool,
    /// Optional interface SVH override in hex (must parse as non-zero u64).
    #[serde(default)]
    svh_hex: Option<String>,
    /// Optional fast `< 0.5 ms` TyCtxt policy check on edited functions.
    #[serde(default)]
    policy: Option<PolicyRequest>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
struct DriverResponse {
    ok: bool,
    elapsed_ms: f64,
    typeck_borrowck_ms: f64,
    checked_defs: usize,
    targeted: bool,
    stubbed: bool,
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    call_edges: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    sig_hashes: BTreeMap<String, String>,
    #[serde(default)]
    dep_info_reported: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    dep_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    env_deps: BTreeMap<String, Option<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    policy_violations: Vec<PolicyViolation>,
}

struct StubbingFileLoader {
    cwd: PathBuf,
    edited_files: BTreeSet<PathBuf>,
    strip_cfg_test: bool,
    cache: StubCache,
}

impl FileLoader for StubbingFileLoader {
    fn file_exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_file(&self, path: &Path) -> io::Result<String> {
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            return fs::read_to_string(path);
        }
        let canon = self.cache.canonicalize_cached(path, &self.cwd);
        if self.edited_files.contains(&canon) {
            return fs::read_to_string(&canon);
        }
        self.cache.get_or_stub(&canon, self.strip_cfg_test)
    }

    fn read_binary_file(&self, path: &Path) -> io::Result<Arc<[u8]>> {
        let bytes = fs::read(path)?;
        Ok(Arc::from(bytes))
    }

    fn current_directory(&self) -> io::Result<PathBuf> {
        env::current_dir()
    }
}

fn def_path_matches_target(def_path: &str, target: &str) -> bool {
    let t = target.strip_prefix("crate::").unwrap_or(target);
    if t.is_empty() {
        return false;
    }
    def_path == t
        || def_path.ends_with(&format!("::{t}"))
        || def_path.starts_with(&format!("{t}::"))
        || def_path.contains(&format!("::{t}::"))
}

fn def_in_edited_files<'tcx>(
    tcx: TyCtxt<'tcx>,
    local_def_id: LocalDefId,
    edited_files: &BTreeSet<PathBuf>,
    cwd: &Path,
    path_cache: &StubCache,
) -> bool {
    if edited_files.is_empty() {
        return true;
    }
    let Some(span) = tcx.untracked().source_span.get(local_def_id) else {
        return false;
    };
    let span = span.source_callsite();
    let sf = tcx.sess.source_map().lookup_source_file(span.lo());
    let rustc_span::FileName::Real(real_name) = &sf.name else {
        return false;
    };
    let Some(local_path) = real_name.local_path() else {
        return false;
    };
    let canon = path_cache.canonicalize_cached(local_path, cwd);
    edited_files.contains(&canon)
}

#[cfg(carnage_rustc_1_103)]
type DriverGenericArgs<'tcx> = ty::GenericArgs<'tcx>;
#[cfg(not(carnage_rustc_1_103))]
type DriverGenericArgs<'tcx> = ty::GenericArgsRef<'tcx>;

pub(crate) fn try_resolve_callee<'tcx>(
    tcx: TyCtxt<'tcx>,
    caller: LocalDefId,
    callee_def_id: DefId,
    args: DriverGenericArgs<'tcx>,
) -> DefId {
    if tcx.dcx().has_errors().is_some()
        || args.has_non_region_infer()
        || args.has_escaping_bound_vars()
        || args.references_error()
    {
        return callee_def_id;
    }
    #[cfg(carnage_rustc_1_103)]
    let typing_env = ty::TypingEnv::post_analysis_no_rigid_aliases(tcx, caller);
    #[cfg(not(carnage_rustc_1_103))]
    let typing_env = ty::TypingEnv::post_analysis(tcx, caller);
    match ty::Instance::try_resolve(tcx, typing_env, callee_def_id, args) {
        Ok(Some(inst)) => inst.def_id(),
        _ => callee_def_id,
    }
}

fn extract_call_graph_and_sigs<'tcx>(
    tcx: TyCtxt<'tcx>,
) -> (Vec<(String, String)>, BTreeMap<String, String>) {
    let mut edges = BTreeSet::new();
    let mut sig_hashes = BTreeMap::new();

    for local_def_id in tcx.hir_body_owners() {
        let def_kind = tcx.def_kind(local_def_id);
        if !matches!(def_kind, DefKind::Fn | DefKind::AssocFn) {
            continue;
        }
        let caller_path = tcx.def_path_str(local_def_id.to_def_id());

        let sig = tcx.fn_sig(local_def_id).instantiate_identity();
        let generics = tcx.generics_of(local_def_id);
        let param_env = tcx.param_env(local_def_id);
        let vis = tcx.visibility(local_def_id);
        let sig_repr = format!("{vis:?}|{sig:?}|{:?}|{param_env:?}", generics.own_params);
        let sig_hash = format!("{:016x}", stub::fnv1a_64(sig_repr.as_bytes()));
        sig_hashes.insert(caller_path.clone(), sig_hash);

        let typeck = tcx.typeck(local_def_id);
        let owner_id = rustc_hir::OwnerId {
            def_id: local_def_id,
        };

        for (_, &ty) in typeck
            .node_types()
            .items()
            .into_sorted_stable_ord_by_key(|(id, _)| id)
        {
            #[cfg(carnage_rustc_1_103)]
            let fn_def = match ty.kind() {
                ty::FnDef(callee_def_id, args) => args
                    .no_bound_vars()
                    .map(|args| (callee_def_id, args)),
                _ => None,
            };
            #[cfg(not(carnage_rustc_1_103))]
            let fn_def = match ty.kind() {
                &ty::FnDef(callee_def_id, args) => Some((callee_def_id, args)),
                _ => None,
            };
            if let Some((callee_def_id, args)) = fn_def {
                let resolved = try_resolve_callee(tcx, local_def_id, callee_def_id, args);
                edges.insert((caller_path.clone(), tcx.def_path_str(resolved)));
            }
        }

        for (local_id, &res) in typeck
            .type_dependent_defs()
            .items()
            .into_sorted_stable_ord_by_key(|(id, _)| id)
        {
            if let Ok((DefKind::Fn | DefKind::AssocFn, callee_def_id)) = res {
                let hir_id = rustc_hir::HirId {
                    owner: owner_id,
                    local_id,
                };
                let resolved = if let Some(args) = typeck.node_args_opt(hir_id) {
                    try_resolve_callee(tcx, local_def_id, callee_def_id, args)
                } else {
                    callee_def_id
                };
                edges.insert((caller_path.clone(), tcx.def_path_str(resolved)));
            }
        }
    }

    (edges.into_iter().collect(), sig_hashes)
}

#[derive(Default)]
struct GraphOutput {
    populated: bool,
    call_edges: Vec<(String, String)>,
    sig_hashes: BTreeMap<String, String>,
}

#[derive(Default)]
struct DepInfoOutput {
    populated: bool,
    dep_files: Vec<PathBuf>,
    env_deps: BTreeMap<String, Option<String>>,
}

fn args_enable_cfg_test(args: &[String]) -> bool {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--test" {
            return true;
        }
        if arg == "--cfg" {
            if let Some(val) = iter.next()
                && val == "test"
            {
                return true;
            }
        } else if let Some(val) = arg.strip_prefix("--cfg=")
            && val == "test"
        {
            return true;
        }
    }
    false
}

struct BodyOnlyCallbacks {
    cwd: PathBuf,
    target_fns: Vec<String>,
    edited_files: BTreeSet<PathBuf>,
    strip_cfg_test: bool,
    path_cache: StubCache,
    stub_cache: Option<StubCache>,
    query_graph: bool,
    svh_override: Option<u64>,
    policy: Option<PolicyRequest>,
    checked_defs: Arc<AtomicUsize>,
    targeted: Arc<AtomicBool>,
    had_errors: Arc<AtomicBool>,
    typeck_us: Arc<AtomicUsize>,
    graph_out: Arc<Mutex<GraphOutput>>,
    dep_out: Arc<Mutex<DepInfoOutput>>,
    policy_out: Arc<Mutex<BTreeSet<PolicyViolation>>>,
}

impl BodyOnlyCallbacks {
    fn populate_dep_info<'tcx>(&self, tcx: TyCtxt<'tcx>) {
        let mut guard = self.dep_out.lock().unwrap();
        if guard.populated {
            return;
        }
        let mut files = BTreeSet::new();
        #[cfg(carnage_rustc_1_103)]
        let file_depinfo = tcx.sess.file_depinfo.borrow();
        #[cfg(not(carnage_rustc_1_103))]
        let file_depinfo = tcx.sess.psess.file_depinfo.borrow();
        for sym in file_depinfo.iter() {
            files.insert(PathBuf::from(sym.as_str()));
        }
        for sf in tcx.sess.source_map().files().iter() {
            if let rustc_span::FileName::Real(real_name) = &sf.name
                && let Some(local_path) = real_name.local_path()
            {
                files.insert(local_path.to_path_buf());
            }
        }
        let mut env_deps = BTreeMap::new();
        #[cfg(carnage_rustc_1_103)]
        let env_depinfo = tcx.sess.env_depinfo.borrow();
        #[cfg(not(carnage_rustc_1_103))]
        let env_depinfo = tcx.sess.psess.env_depinfo.borrow();
        for (key, val) in env_depinfo.iter() {
            env_deps.insert(
                key.as_str().to_string(),
                val.map(|v| v.as_str().to_string()),
            );
        }
        guard.dep_files = files.into_iter().collect();
        guard.env_deps = env_deps;
        guard.populated = true;
    }

    fn populate_graph<'tcx>(&self, tcx: TyCtxt<'tcx>) {
        if !self.query_graph {
            return;
        }
        let mut guard = self.graph_out.lock().unwrap();
        if guard.populated {
            return;
        }
        let (call_edges, sig_hashes) = extract_call_graph_and_sigs(tcx);
        guard.call_edges = call_edges;
        guard.sig_hashes = sig_hashes;
        guard.populated = true;
    }
}

/// Process-global override for `LOCAL_CRATE` SVH when `svh_hex` / `CARNAGE_SVH_HEX` is set.
/// Upstream `rustc` proposal: `-Z svh-interface-only`.
static OVERRIDE_SVH: AtomicU64 = AtomicU64::new(0);

/// Process-global toggle for shallow `hir_crate_items(())` in targeted body-only mode.
/// Only enabled AFTER all requested targets are matched and committed to `Compilation::Stop`,
/// so fail-closed fallbacks (`Compilation::Continue`) and `query_graph` always run the full
/// default `rustc` `hir_crate_items` provider.
#[cfg(carnage_rustc_1_103)]
type HirCrateItemsProvider = fn(TyCtxt<'_>, ()) -> rustc_middle::hir::ModuleItems;
#[cfg(carnage_rustc_1_103)]
static ORIG_HIR_CRATE_ITEMS: OnceLock<HirCrateItemsProvider> = OnceLock::new();
#[cfg(carnage_rustc_1_103)]
type SkippableLintsProvider =
    fn(TyCtxt<'_>, ()) -> rustc_data_structures::unord::UnordSet<rustc_lint_defs::LintId>;
#[cfg(carnage_rustc_1_103)]
static ORIG_SKIPPABLE_LINTS: OnceLock<SkippableLintsProvider> = OnceLock::new();
#[cfg(carnage_rustc_1_103)]
static USE_SHALLOW_HIR_CRATE_ITEMS: AtomicBool = AtomicBool::new(false);

struct SvhRestore;

impl Drop for SvhRestore {
    fn drop(&mut self) {
        OVERRIDE_SVH.store(0, Ordering::SeqCst);
        #[cfg(carnage_rustc_1_103)]
        USE_SHALLOW_HIR_CRATE_ITEMS.store(false, Ordering::SeqCst);
    }
}

#[cfg(carnage_rustc_1_103)]
struct ShallowModuleItemsDecoder<'a> {
    inner: rustc_serialize::opaque::MemDecoder<'a>,
}

#[cfg(carnage_rustc_1_103)]
impl rustc_serialize::Decoder for ShallowModuleItemsDecoder<'_> {
    #[inline]
    fn read_usize(&mut self) -> usize {
        self.inner.read_usize()
    }
    #[inline]
    fn read_u128(&mut self) -> u128 {
        self.inner.read_u128()
    }
    #[inline]
    fn read_u64(&mut self) -> u64 {
        self.inner.read_u64()
    }
    #[inline]
    fn read_u32(&mut self) -> u32 {
        self.inner.read_u32()
    }
    #[inline]
    fn read_u16(&mut self) -> u16 {
        self.inner.read_u16()
    }
    #[inline]
    fn read_u8(&mut self) -> u8 {
        self.inner.read_u8()
    }
    #[inline]
    fn read_isize(&mut self) -> isize {
        self.inner.read_isize()
    }
    #[inline]
    fn read_i128(&mut self) -> i128 {
        self.inner.read_i128()
    }
    #[inline]
    fn read_i64(&mut self) -> i64 {
        self.inner.read_i64()
    }
    #[inline]
    fn read_i32(&mut self) -> i32 {
        self.inner.read_i32()
    }
    #[inline]
    fn read_i16(&mut self) -> i16 {
        self.inner.read_i16()
    }
    #[inline]
    fn read_i8(&mut self) -> i8 {
        self.inner.read_i8()
    }
    #[inline]
    fn read_raw_bytes(&mut self, len: usize) -> &[u8] {
        self.inner.read_raw_bytes(len)
    }
    #[inline]
    fn peek_byte(&self) -> u8 {
        self.inner.peek_byte()
    }
    #[inline]
    fn position(&self) -> usize {
        self.inner.position()
    }
}

#[cfg(carnage_rustc_1_103)]
impl rustc_span::BlobDecoder for ShallowModuleItemsDecoder<'_> {
    fn decode_symbol(&mut self) -> rustc_span::Symbol {
        unreachable!("ModuleItems does not contain Symbol")
    }
    fn decode_byte_symbol(&mut self) -> rustc_span::ByteSymbol {
        unreachable!("ModuleItems does not contain ByteSymbol")
    }
    #[inline]
    fn decode_def_index(&mut self) -> rustc_hir::def_id::DefIndex {
        use rustc_serialize::Decoder;
        rustc_hir::def_id::DefIndex::from_u32(self.inner.read_u32())
    }
    #[inline]
    fn decode_local_def_id(&mut self) -> LocalDefId {
        LocalDefId {
            local_def_index: self.decode_def_index(),
        }
    }
}

#[cfg(carnage_rustc_1_103)]
impl rustc_span::SpanDecoder for ShallowModuleItemsDecoder<'_> {
    fn decode_span(&mut self) -> rustc_span::Span {
        unreachable!("ModuleItems does not contain Span")
    }
    fn decode_expn_id(&mut self) -> rustc_span::ExpnId {
        unreachable!("ModuleItems does not contain ExpnId")
    }
    fn decode_syntax_context(&mut self) -> rustc_span::SyntaxContext {
        unreachable!("ModuleItems does not contain SyntaxContext")
    }
    fn decode_crate_num(&mut self) -> rustc_hir::def_id::CrateNum {
        unreachable!("ModuleItems does not contain CrateNum")
    }
    fn decode_def_id(&mut self) -> DefId {
        unreachable!("ModuleItems does not contain DefId")
    }
    fn decode_attr_id(&mut self) -> rustc_span::AttrId {
        unreachable!("ModuleItems does not contain AttrId")
    }
}

#[cfg(carnage_rustc_1_103)]
fn emit_local_def_slice(
    e: &mut rustc_serialize::opaque::mem_encoder::MemEncoder,
    ids: &[LocalDefId],
) {
    use rustc_serialize::Encoder;
    e.emit_usize(ids.len());
    for id in ids {
        e.emit_u32(id.local_def_index.as_u32());
    }
}

/// Build `ModuleItems` from `definitions_untracked()` + `def_kind()` without triggering
/// `ItemCollector` (`NestedFilter::All`), which would otherwise lower every sibling function
/// body in the crate to HIR.
#[cfg(carnage_rustc_1_103)]
fn build_shallow_module_items(tcx: TyCtxt<'_>) -> rustc_middle::hir::ModuleItems {
    use rustc_hir::def_id::{CRATE_DEF_ID, DefIndex};
    use rustc_serialize::{Decodable, Encoder};

    let num_defs = tcx.definitions_untracked().num_definitions();
    let mut submodules = Vec::with_capacity(64);
    let mut free_items = Vec::with_capacity(num_defs / 4);
    let mut trait_items = Vec::with_capacity(64);
    let mut impl_items = Vec::with_capacity(num_defs / 4);
    let mut foreign_items = Vec::new();
    let mut opaques = Vec::new();
    let mut nested_bodies = Vec::new();

    submodules.push(CRATE_DEF_ID);

    for raw in 1..num_defs {
        let def_id = LocalDefId {
            local_def_index: DefIndex::from_usize(raw),
        };
        let kind = tcx.def_kind(def_id);
        match kind {
            DefKind::Mod => {
                submodules.push(def_id);
                free_items.push(def_id);
            }
            DefKind::Struct
            | DefKind::Union
            | DefKind::Enum
            | DefKind::Trait
            | DefKind::TraitAlias
            | DefKind::Impl { .. }
            | DefKind::GlobalAsm
            | DefKind::Use
            | DefKind::ForeignMod
            | DefKind::ExternCrate
            | DefKind::Const { .. }
            | DefKind::Macro(_) => {
                free_items.push(def_id);
            }
            DefKind::Fn | DefKind::Static { .. } | DefKind::TyAlias => {
                let in_foreign = tcx
                    .opt_local_parent(def_id)
                    .is_some_and(|p| matches!(tcx.def_kind(p), DefKind::ForeignMod));
                if in_foreign {
                    foreign_items.push(def_id);
                } else {
                    free_items.push(def_id);
                }
            }
            DefKind::AssocFn | DefKind::AssocConst { .. } | DefKind::AssocTy => {
                match tcx.opt_local_parent(def_id).map(|p| tcx.def_kind(p)) {
                    Some(DefKind::Trait) => trait_items.push(def_id),
                    Some(DefKind::Impl { .. }) => impl_items.push(def_id),
                    _ => {}
                }
            }
            DefKind::OpaqueTy => {
                opaques.push(def_id);
            }
            DefKind::Closure => {
                nested_bodies.push(def_id);
            }
            _ => {}
        }
    }

    // Encode in exact `ModuleItems` field declaration order (rustc_middle/src/hir/mod.rs):
    // add_root, submodules, free_items, trait_items, impl_items, foreign_items,
    // opaques, body_owners, nested_bodies, eiis, proc_macro_decls.
    let mut enc = rustc_serialize::opaque::mem_encoder::MemEncoder::new();
    enc.emit_bool(true);
    emit_local_def_slice(&mut enc, &submodules);
    emit_local_def_slice(&mut enc, &free_items);
    emit_local_def_slice(&mut enc, &trait_items);
    emit_local_def_slice(&mut enc, &impl_items);
    emit_local_def_slice(&mut enc, &foreign_items);
    emit_local_def_slice(&mut enc, &opaques);
    emit_local_def_slice(&mut enc, &[]); // body_owners (unused in targeted body-only mode)
    emit_local_def_slice(&mut enc, &nested_bodies);
    emit_local_def_slice(&mut enc, &[]); // eiis
    enc.emit_u8(0); // proc_macro_decls = None
    enc.emit_raw_bytes(rustc_serialize::opaque::MAGIC_END_BYTES);
    let bytes = enc.finish();

    let mut dec = ShallowModuleItemsDecoder {
        inner: rustc_serialize::opaque::MemDecoder::new(&bytes, 0)
            .expect("valid MemDecoder buffer"),
    };
    let items = rustc_middle::hir::ModuleItems::decode(&mut dec);
    assert_eq!(
        dec.inner.remaining(),
        0,
        "ModuleItems decode did not consume all encoded bytes"
    );
    items
}

#[cfg(carnage_rustc_1_103)]
fn custom_hir_crate_items(tcx: TyCtxt<'_>, key: ()) -> rustc_middle::hir::ModuleItems {
    if USE_SHALLOW_HIR_CRATE_ITEMS.load(Ordering::SeqCst) {
        build_shallow_module_items(tcx)
    } else {
        let orig = ORIG_HIR_CRATE_ITEMS
            .get()
            .expect("ORIG_HIR_CRATE_ITEMS initialized in override_queries");
        orig(tcx, key)
    }
}

#[cfg(carnage_rustc_1_103)]
fn custom_skippable_lints(
    tcx: TyCtxt<'_>,
    key: (),
) -> rustc_data_structures::unord::UnordSet<rustc_lint_defs::LintId> {
    if USE_SHALLOW_HIR_CRATE_ITEMS.load(Ordering::SeqCst) {
        // Soundness: `skippable_lints` is purely an optimization hint of lints that are
        // `Allow` everywhere in the crate. Returning an empty set is conservatively 100% sound
        // (no lint is skipped on the targeted fn) and avoids lowering all ~13k crate owners
        // just to inspect their lint attributes during `mir_borrowck` -> `region_scope_tree`.
        rustc_data_structures::unord::UnordSet::default()
    } else {
        let orig = ORIG_SKIPPABLE_LINTS
            .get()
            .expect("ORIG_SKIPPABLE_LINTS initialized in override_queries");
        orig(tcx, key)
    }
}

fn override_driver_queries(
    _sess: &rustc_session::Session,
    providers: &mut rustc_middle::util::Providers,
) {
    if OVERRIDE_SVH.load(Ordering::SeqCst) != 0 {
        providers.queries.crate_hash = custom_crate_hash;
    }
    #[cfg(carnage_rustc_1_103)]
    {
        let _ = ORIG_HIR_CRATE_ITEMS.set(providers.queries.hir_crate_items);
        providers.queries.hir_crate_items = custom_hir_crate_items;
        let _ = ORIG_SKIPPABLE_LINTS.set(providers.queries.skippable_lints);
        providers.queries.skippable_lints = custom_skippable_lints;
    }
}

fn parse_svh_hex(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return Err("CARNAGE_SVH_HEX / svh_hex is empty".into());
    }
    let v = u64::from_str_radix(hex, 16)
        .map_err(|e| format!("invalid CARNAGE_SVH_HEX / svh_hex '{trimmed}': {e}"))?;
    if v == 0 {
        return Err("CARNAGE_SVH_HEX / svh_hex must be non-zero".into());
    }
    Ok(v)
}

fn custom_crate_hash(
    _tcx: TyCtxt<'_>,
    _cnum: rustc_middle::query::LocalCrate,
) -> rustc_data_structures::svh::Svh {
    let v = OVERRIDE_SVH.load(Ordering::SeqCst);
    rustc_data_structures::svh::Svh::new(rustc_data_structures::fingerprint::Fingerprint::new(v, v))
}

impl Callbacks for BodyOnlyCallbacks {
    fn config(&mut self, config: &mut interface::Config) {
        let need_shallow_hir = !self.target_fns.is_empty() && !self.query_graph;
        if let Some(v) = self.svh_override {
            OVERRIDE_SVH.store(v, Ordering::SeqCst);
            #[cfg(carnage_rustc_1_103)]
            {
                config.opts.unstable_opts.metadata_crate_hash = false;
            }
            config.opts.unstable_opts.cross_crate_inline_threshold =
                rustc_session::config::InliningThreshold::Never;
        }
        if self.svh_override.is_some() || need_shallow_hir {
            config.override_queries = Some(override_driver_queries);
        }
        if self.policy.as_ref().is_some_and(|p| !p.is_empty()) {
            config.register_lints = Some(Box::new(|_sess, lint_store| {
                policy::register_policy_lints(lint_store);
            }));
        }
        if let Some(cache) = self.stub_cache.take() {
            config.file_loader = Some(Box::new(StubbingFileLoader {
                cwd: self.cwd.clone(),
                edited_files: self.edited_files.clone(),
                strip_cfg_test: self.strip_cfg_test,
                cache,
            }));
        }
    }

    fn after_expansion<'tcx>(
        &mut self,
        _compiler: &interface::Compiler,
        tcx: TyCtxt<'tcx>,
    ) -> Compilation {
        if self.target_fns.is_empty() {
            return Compilation::Continue;
        }

        let mut matched = Vec::new();
        let mut matched_targets = vec![false; self.target_fns.len()];
        let num_defs = tcx.definitions_untracked().num_definitions();
        for raw in 0..num_defs {
            let def_id = LocalDefId {
                local_def_index: rustc_hir::def_id::DefIndex::from_usize(raw),
            };
            let def_kind = tcx.def_kind(def_id);
            let is_body_candidate = matches!(
                def_kind,
                DefKind::Fn
                    | DefKind::AssocFn
                    | DefKind::Const { .. }
                    | DefKind::AssocConst { .. }
                    | DefKind::Static { .. }
                    | DefKind::AnonConst
            );
            #[cfg(not(carnage_rustc_1_103))]
            let is_body_candidate =
                is_body_candidate || matches!(def_kind, DefKind::InlineConst);
            if !is_body_candidate {
                continue;
            }
            if !def_in_edited_files(tcx, def_id, &self.edited_files, &self.cwd, &self.path_cache) {
                continue;
            }
            let def_path = tcx.def_path_str(def_id.to_def_id());
            let mut hit_indices = Vec::new();
            for (idx, target) in self.target_fns.iter().enumerate() {
                if def_path_matches_target(&def_path, target) {
                    hit_indices.push(idx);
                }
            }
            if !hit_indices.is_empty()
                && !tcx.is_typeck_child(def_id.to_def_id())
                && tcx.hir_maybe_body_owned_by(def_id).is_some()
            {
                for idx in hit_indices {
                    matched_targets[idx] = true;
                }
                matched.push(def_id);
            }
        }

        // Fail closed: if ANY requested target failed to match at least one LocalDefId
        // (within edited_files when specified), fall back to full compilation.
        if matched.is_empty() || !matched_targets.iter().all(|&hit| hit) {
            return Compilation::Continue;
        }

        #[cfg(carnage_rustc_1_103)]
        if !self.query_graph
            && !tcx
                .crate_types()
                .iter()
                .any(|ct| format!("{ct:?}") == "ProcMacro")
        {
            USE_SHALLOW_HIR_CRATE_ITEMS.store(true, Ordering::SeqCst);
        }

        let t0 = Instant::now();
        let mut violations = BTreeSet::new();
        for local_def_id in &matched {
            let _ = tcx.typeck(*local_def_id);
            let _ = tcx.mir_borrowck(*local_def_id);
            if let Some(ref policy) = self.policy {
                audit_def_policy(tcx, *local_def_id, policy, &mut violations);
            }
        }
        let elapsed_us = t0.elapsed().as_micros() as usize;
        self.typeck_us.store(elapsed_us, Ordering::Relaxed);
        self.checked_defs.store(matched.len(), Ordering::Relaxed);
        self.targeted.store(true, Ordering::Relaxed);
        if !violations.is_empty() {
            if let Ok(mut guard) = self.policy_out.lock() {
                guard.extend(violations);
            }
        }

        self.populate_dep_info(tcx);
        self.populate_graph(tcx);

        if tcx.dcx().has_errors().is_some() {
            self.had_errors.store(true, Ordering::Relaxed);
        }

        Compilation::Stop
    }

    fn after_analysis<'tcx>(
        &mut self,
        _compiler: &interface::Compiler,
        tcx: TyCtxt<'tcx>,
    ) -> Compilation {
        self.populate_dep_info(tcx);
        self.populate_graph(tcx);
        if let Some(ref policy) = self.policy
            && !policy.is_empty()
        {
            let mut violations = BTreeSet::new();
            for local_def_id in tcx.hir_body_owners() {
                if def_in_edited_files(tcx, local_def_id, &self.edited_files, &self.cwd, &self.path_cache) {
                    audit_def_policy(tcx, local_def_id, policy, &mut violations);
                }
            }
            if !violations.is_empty() {
                if let Ok(mut guard) = self.policy_out.lock() {
                    guard.extend(violations);
                }
            }
        }
        if tcx.dcx().has_errors().is_some() {
            self.had_errors.store(true, Ordering::Relaxed);
        }
        if self.target_fns.is_empty() && !self.query_graph {
            Compilation::Continue
        } else {
            Compilation::Stop
        }
    }
}

fn run_one(req: DriverRequest, cache: &StubCache) -> DriverResponse {
    let total_t0 = Instant::now();
    let checked_defs = Arc::new(AtomicUsize::new(0));
    let targeted = Arc::new(AtomicBool::new(false));
    let had_errors = Arc::new(AtomicBool::new(false));
    let typeck_us = Arc::new(AtomicUsize::new(0));
    let graph_out = Arc::new(Mutex::new(GraphOutput::default()));
    let dep_out = Arc::new(Mutex::new(DepInfoOutput::default()));
    let policy_out = Arc::new(Mutex::new(BTreeSet::new()));

    if let Err(e) = env::set_current_dir(&req.cwd) {
        return DriverResponse {
            ok: false,
            elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
            typeck_borrowck_ms: 0.0,
            checked_defs: 0,
            targeted: false,
            stubbed: false,
            error: Some(format!("set_current_dir: {e}")),
            call_edges: Vec::new(),
            sig_hashes: BTreeMap::new(),
            dep_info_reported: false,
            dep_files: Vec::new(),
            env_deps: BTreeMap::new(),
            policy_violations: Vec::new(),
        };
    }
    let mut saved_env: BTreeMap<String, Option<String>> = BTreeMap::new();
    if req.clear_env {
        let existing: Vec<(String, String)> = env::vars().collect();
        for (k, v) in existing {
            if !req.env.contains_key(&k) {
                saved_env.insert(k.clone(), Some(v));
                unsafe {
                    env::remove_var(&k);
                }
            }
        }
    }
    for (k, v) in &req.env {
        saved_env.entry(k.clone()).or_insert_with(|| env::var(k).ok());
        unsafe {
            env::set_var(k, v);
        }
    }
    struct EnvRestore(BTreeMap<String, Option<String>>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (k, prev) in &self.0 {
                unsafe {
                    match prev {
                        Some(v) => env::set_var(k, v),
                        None => env::remove_var(k),
                    }
                }
            }
        }
    }
    let _env_guard = EnvRestore(saved_env);
    let _svh_guard = SvhRestore;

    let raw_svh = req
        .svh_hex
        .clone()
        .or_else(|| req.env.get("CARNAGE_SVH_HEX").cloned())
        .or_else(|| env::var("CARNAGE_SVH_HEX").ok());
    let svh_override = match raw_svh {
        Some(raw) => match parse_svh_hex(&raw) {
            Ok(v) => Some(v),
            Err(err) => {
                return DriverResponse {
                    ok: false,
                    elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                    typeck_borrowck_ms: 0.0,
                    checked_defs: 0,
                    targeted: false,
                    stubbed: false,
                    error: Some(err),
                    call_edges: Vec::new(),
                    sig_hashes: BTreeMap::new(),
                    dep_info_reported: false,
                    dep_files: Vec::new(),
                    env_deps: BTreeMap::new(),
                    policy_violations: Vec::new(),
                };
            }
        },
        None => None,
    };
    OVERRIDE_SVH.store(svh_override.unwrap_or(0), Ordering::SeqCst);

    let cwd = req.cwd.clone();
    let edited_files: BTreeSet<PathBuf> = req
        .edited_files
        .iter()
        .map(|p| cache.canonicalize_cached(p, &cwd))
        .collect();
    let use_stubbing = req.stub_siblings && !req.query_graph && !edited_files.is_empty();

    let checked_defs_c = Arc::clone(&checked_defs);
    let targeted_c = Arc::clone(&targeted);
    let had_errors_c = Arc::clone(&had_errors);
    let typeck_us_c = Arc::clone(&typeck_us);
    let graph_out_c = Arc::clone(&graph_out);
    let dep_out_c = Arc::clone(&dep_out);
    let policy_out_c = Arc::clone(&policy_out);
    let args = req.args;
    let strip_cfg_test = !args_enable_cfg_test(&args);
    let target_fns = req.target_fns;
    let query_graph = req.query_graph;
    let policy = req.policy;
    let path_cache = cache.clone();
    let stub_cache = if use_stubbing {
        Some(cache.clone())
    } else {
        None
    };

    let handle = std::thread::Builder::new()
        .name("carnage-rustc".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let mut callbacks = BodyOnlyCallbacks {
                cwd,
                target_fns,
                edited_files,
                strip_cfg_test,
                path_cache,
                stub_cache,
                query_graph,
                svh_override,
                policy,
                checked_defs: checked_defs_c,
                targeted: targeted_c,
                had_errors: had_errors_c,
                typeck_us: typeck_us_c,
                graph_out: graph_out_c,
                dep_out: dep_out_c,
                policy_out: policy_out_c,
            };
            rustc_driver::catch_fatal_errors(|| {
                #[cfg(carnage_rustc_1_103)]
                rustc_driver::compiler_entrypoint(&args, &mut callbacks);
                #[cfg(not(carnage_rustc_1_103))]
                rustc_driver::run_compiler(&args, &mut callbacks);
            })
            .is_ok()
        });

    let join_res = match handle {
        Ok(h) => h.join(),
        Err(e) => {
            return DriverResponse {
                ok: false,
                elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
                typeck_borrowck_ms: 0.0,
                checked_defs: 0,
                targeted: false,
                stubbed: use_stubbing,
                error: Some(format!("spawn thread: {e}")),
                call_edges: Vec::new(),
                sig_hashes: BTreeMap::new(),
                dep_info_reported: false,
                dep_files: Vec::new(),
                env_deps: BTreeMap::new(),
                policy_violations: Vec::new(),
            };
        }
    };

    let targeted_val = targeted.load(Ordering::Relaxed);
    let (mut ok, mut error) = match join_res {
        Ok(true) => (!had_errors.load(Ordering::Relaxed), None),
        Ok(false) => (false, Some("rustc fatal error".into())),
        Err(_) => (false, Some("rustc panicked".into())),
    };
    // Fail closed: never report `ok: true` if sibling bodies were stubbed to `{ loop {} }`
    // and targeted checking did not match every requested target.
    if ok && use_stubbing && !targeted_val {
        ok = false;
        error = Some(
            "stubbed check did not match all targets; refusing untargeted stubbed pass".into(),
        );
    }

    let policy_violations: Vec<PolicyViolation> = policy_out
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default();
    if !policy_violations.is_empty() {
        ok = false;
        let formatted = format_policy_violations(&policy_violations);
        error = Some(match error {
            Some(prev) => format!("{prev}\n{formatted}"),
            None => formatted,
        });
    }

    let graph = graph_out.lock().unwrap();
    let dep = dep_out.lock().unwrap();
    DriverResponse {
        ok,
        elapsed_ms: total_t0.elapsed().as_secs_f64() * 1000.0,
        typeck_borrowck_ms: (typeck_us.load(Ordering::Relaxed) as f64) / 1000.0,
        checked_defs: checked_defs.load(Ordering::Relaxed),
        targeted: targeted_val,
        stubbed: use_stubbing,
        error,
        call_edges: graph.call_edges.clone(),
        sig_hashes: graph.sig_hashes.clone(),
        dep_info_reported: dep.populated,
        dep_files: dep.dep_files.clone(),
        env_deps: dep.env_deps.clone(),
        policy_violations,
    }
}

fn main() {
    let stub_cache = StubCache::default();
    let cli_args: Vec<String> = env::args().collect();
    if cli_args.len() > 1 {
        // Drop-in `rustc` CLI mode (supports `CARNAGE_TURBINE_SVH=1 carnage_header -- carnage-driver ...`).
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let req = DriverRequest {
            args: cli_args,
            env: BTreeMap::new(),
            cwd,
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp = run_one(req, &stub_cache);
        if !resp.ok {
            if let Some(err) = resp.error {
                eprintln!("carnage-driver: {err}");
            }
            std::process::exit(1);
        }
        return;
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "QUIT" {
            break;
        }
        let resp = match serde_json::from_str::<DriverRequest>(trimmed) {
            Ok(req) => run_one(req, &stub_cache),
            Err(e) => DriverResponse {
                ok: false,
                elapsed_ms: 0.0,
                typeck_borrowck_ms: 0.0,
                checked_defs: 0,
                targeted: false,
                stubbed: false,
                error: Some(format!("invalid json request: {e}")),
                call_edges: Vec::new(),
                sig_hashes: BTreeMap::new(),
                dep_info_reported: false,
                dep_files: Vec::new(),
                env_deps: BTreeMap::new(),
                policy_violations: Vec::new(),
            },
        };
        let encoded = serde_json::to_string(&resp).unwrap();
        let _ = writeln!(stdout, "{encoded}");
        let _ = stdout.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::OnceLock;

    static DRIVER_TEST_LOCK: Mutex<()> = Mutex::new(());
    static SYSROOT: OnceLock<String> = OnceLock::new();

    fn nightly_sysroot() -> &'static str {
        SYSROOT.get_or_init(|| {
            let out = Command::new("rustc")
                .args(["+nightly", "--print", "sysroot"])
                .output()
                .expect("rustc +nightly --print sysroot");
            assert!(out.status.success(), "failed to query nightly sysroot");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        })
    }

    fn base_args(dir: &Path, lib_rs: &Path) -> Vec<String> {
        let out_rmeta = dir.join("libtest_crate.rmeta");
        vec![
            "rustc".to_string(),
            "--crate-name".to_string(),
            "test_crate".to_string(),
            "--crate-type".to_string(),
            "lib".to_string(),
            "--edition=2021".to_string(),
            "--emit=metadata".to_string(),
            "--sysroot".to_string(),
            nightly_sysroot().to_string(),
            "-o".to_string(),
            out_rmeta.to_string_lossy().into_owned(),
            lib_rs.to_string_lossy().into_owned(),
        ]
    }

    #[test]
    fn exact_defid_span_file_matching_filters_by_edited_files() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_span_match_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let a_rs = dir.join("a.rs");
        let b_rs = dir.join("b.rs");

        fs::write(&lib_rs, "pub mod a;\npub mod b;\n").unwrap();
        fs::write(
            &a_rs,
            "pub fn compute(x: i64) -> i64 {\n    let y = x + 1;\n    y * 2\n}\n",
        )
        .unwrap();
        // Same bare function name `compute`, but with a deliberate type error in b.rs.
        fs::write(
            &b_rs,
            "pub fn compute(x: i64) -> i64 {\n    let _: i64 = \"type_error\";\n    x\n}\n",
        )
        .unwrap();

        let cache = StubCache::default();

        // Targeting `compute` with edited_files = [a.rs] must match ONLY a::compute (span in a.rs).
        let req_a = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["compute".to_string()],
            edited_files: vec![a_rs.clone()],
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_a = run_one(req_a, &cache);
        assert!(resp_a.ok, "expected a::compute check to pass: {resp_a:?}");
        assert!(resp_a.targeted, "expected targeted=true: {resp_a:?}");
        assert_eq!(resp_a.checked_defs, 1, "expected only 1 matched LocalDefId");

        // Targeting `compute` with edited_files = [b.rs] must match ONLY b::compute and catch the error.
        let req_b = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["compute".to_string()],
            edited_files: vec![b_rs.clone()],
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_b = run_one(req_b, &cache);
        assert!(!resp_b.ok, "expected b::compute type error to fail: {resp_b:?}");
        assert!(resp_b.targeted, "expected targeted=true for b.rs: {resp_b:?}");
        assert_eq!(resp_b.checked_defs, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_target_fails_closed_to_full_compile() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_fail_closed_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let a_rs = dir.join("a.rs");
        let b_rs = dir.join("b.rs");

        fs::write(&lib_rs, "pub mod a;\npub mod b;\n").unwrap();
        fs::write(&a_rs, "pub fn good(x: i64) -> i64 { x + 1 }\n").unwrap();
        fs::write(
            &b_rs,
            "pub fn broken() -> i64 { let _: i64 = \"boom\"; 0 }\n",
        )
        .unwrap();

        let cache = StubCache::default();

        // One target exists in a.rs, one does not -> MUST fail closed (targeted=false) and run full analysis.
        let req = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["a::good".to_string(), "a::missing_fn".to_string()],
            edited_files: vec![a_rs.clone()],
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp = run_one(req, &cache);
        assert!(
            !resp.targeted,
            "partial target match must fail closed to Compilation::Continue: {resp:?}"
        );
        assert_eq!(resp.checked_defs, 0);
        assert!(
            !resp.ok,
            "full fallback compilation must catch b::broken error: {resp:?}"
        );

        // Even with stub_siblings=true (which stubs b::broken to { loop {} }), missing a target
        // MUST still fail closed (`ok=false, targeted=false`).
        let req_stubbed = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["a::good".to_string(), "a::missing_fn".to_string()],
            edited_files: vec![a_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_stubbed = run_one(req_stubbed, &cache);
        assert!(
            !resp_stubbed.targeted && !resp_stubbed.ok,
            "stubbed missing-target check must never return ok=true: {resp_stubbed:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn query_graph_emits_compiler_resolved_edges_and_sig_hashes() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_query_graph_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let src_v1 = r#"
pub fn leaf(x: i64) -> i64 {
    x + 1
}

pub fn caller(x: i64) -> i64 {
    leaf(x)
}

pub struct Calc;

impl Calc {
    pub fn mul(&self, x: i64) -> i64 {
        caller(x) * 2
    }
}

pub trait Op {
    fn run(&self, x: i64) -> i64;
}

impl Op for Calc {
    fn run(&self, x: i64) -> i64 {
        self.mul(x)
    }
}

pub fn entry(c: &Calc, x: i64) -> i64 {
    c.run(x)
}
"#;
        fs::write(&lib_rs, src_v1).unwrap();

        let cache = StubCache::default();
        let req1 = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: true,
            query_graph: true,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp1 = run_one(req1, &cache);
        assert!(resp1.ok, "query_graph compile failed: {resp1:?}");

        assert!(
            resp1.call_edges.contains(&("caller".into(), "leaf".into())),
            "missing caller -> leaf edge in {:?}",
            resp1.call_edges
        );
        assert!(
            resp1.call_edges.contains(&("Calc::mul".into(), "caller".into())),
            "missing Calc::mul -> caller edge in {:?}",
            resp1.call_edges
        );
        assert!(
            resp1
                .call_edges
                .contains(&("<Calc as Op>::run".into(), "Calc::mul".into())),
            "missing <Calc as Op>::run -> Calc::mul edge in {:?}",
            resp1.call_edges
        );
        assert!(
            resp1
                .call_edges
                .contains(&("entry".into(), "<Calc as Op>::run".into())),
            "missing entry -> <Calc as Op>::run edge in {:?}",
            resp1.call_edges
        );

        let leaf_sig_v1 = resp1
            .sig_hashes
            .get("leaf")
            .cloned()
            .expect("missing leaf sig_hash");
        assert!(resp1.sig_hashes.contains_key("caller"));
        assert!(resp1.sig_hashes.contains_key("Calc::mul"));
        assert!(resp1.sig_hashes.contains_key("<Calc as Op>::run"));
        assert!(resp1.sig_hashes.contains_key("entry"));

        // Body-only edit to `leaf` must preserve its sig_hash.
        let src_v2 = src_v1.replace("x + 1", "x + 42");
        fs::write(&lib_rs, &src_v2).unwrap();
        let req2 = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: true,
            query_graph: true,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp2 = run_one(req2, &cache);
        assert!(resp2.ok);
        assert_eq!(
            resp2.sig_hashes.get("leaf"),
            Some(&leaf_sig_v1),
            "body-only edit must not change sig_hash"
        );

        // Signature edit to `leaf` must change its sig_hash.
        let src_v3 = src_v2
            .replace("pub fn leaf(x: i64) -> i64", "pub fn leaf(x: i32) -> i64")
            .replace("x + 42", "i64::from(x) + 42")
            .replace("leaf(x)", "leaf(x as i32)");
        fs::write(&lib_rs, &src_v3).unwrap();
        let req3 = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: true,
            query_graph: true,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp3 = run_one(req3, &cache);
        assert!(resp3.ok);
        assert_ne!(
            resp3.sig_hashes.get("leaf"),
            Some(&leaf_sig_v1),
            "signature edit must change sig_hash"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_protocol_is_backwards_compatible() {
        let legacy_req = r#"{"args":["rustc"],"cwd":"/tmp","target_fns":["foo"]}"#;
        let req: DriverRequest = serde_json::from_str(legacy_req).unwrap();
        assert!(!req.query_graph);
        assert!(req.stub_siblings);
        assert!(req.edited_files.is_empty());
        assert!(req.svh_hex.is_none());

        let resp = DriverResponse {
            ok: true,
            elapsed_ms: 1.0,
            typeck_borrowck_ms: 0.5,
            checked_defs: 1,
            targeted: true,
            stubbed: false,
            error: None,
            call_edges: Vec::new(),
            sig_hashes: BTreeMap::new(),
            dep_info_reported: false,
            dep_files: Vec::new(),
            env_deps: BTreeMap::new(),
            policy_violations: Vec::new(),
        };
        let encoded = serde_json::to_string(&resp).unwrap();
        assert!(!encoded.contains("call_edges"), "{encoded}");
        assert!(!encoded.contains("sig_hashes"), "{encoded}");
        assert!(!encoded.contains("dep_files"), "{encoded}");
        assert!(!encoded.contains("env_deps"), "{encoded}");
    }

    #[test]
    fn targeted_check_reports_file_and_env_dep_info_with_clear_env() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_dep_info_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let data_path = dir.join("data.bin");
        let lib_rs = dir.join("lib.rs");
        fs::write(&data_path, b"AB").unwrap();
        fs::write(
            &lib_rs,
            r#"pub fn check() -> usize {
    let raw = include_bytes!("data.bin");
    let tag = env!("DRIVER_TAG_VAR");
    let opt = option_env!("DRIVER_OPT_VAR");
    raw.len() + tag.len() + usize::from(opt.is_some())
}
"#,
        )
        .unwrap();

        let mut env_map: BTreeMap<String, String> = env::vars().collect();
        env_map.insert("DRIVER_TAG_VAR".into(), "OK".into());
        env_map.remove("DRIVER_OPT_VAR");

        // Set DRIVER_OPT_VAR in parent process to verify clear_env strips it during run_one.
        unsafe {
            env::set_var("DRIVER_OPT_VAR", "LEAKED");
        }
        let cache = StubCache::default();
        let req = DriverRequest {
            args: vec![
                "rustc".into(),
                "--crate-name".into(),
                "dep_probe".into(),
                "--crate-type".into(),
                "lib".into(),
                "--edition".into(),
                "2021".into(),
                "--emit=metadata".into(),
                "-o".into(),
                dir.join("libdep_probe.rmeta").to_string_lossy().into_owned(),
                lib_rs.to_string_lossy().into_owned(),
            ],
            env: env_map,
            clear_env: true,
            cwd: dir.clone(),
            target_fns: vec!["check".into()],
            edited_files: vec![lib_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            policy: None,
        };
        let resp = run_one(req, &cache);
        let restored = env::var("DRIVER_OPT_VAR").ok();
        unsafe {
            env::remove_var("DRIVER_OPT_VAR");
        }
        assert_eq!(
            restored.as_deref(),
            Some("LEAKED"),
            "EnvRestore must restore cleared parent env var"
        );
        assert!(resp.ok && resp.targeted, "resp={resp:?}");
        assert!(resp.dep_info_reported, "dep_info_reported must be true");
        assert!(
            resp.dep_files
                .iter()
                .any(|p| p.file_name().and_then(|s| s.to_str()) == Some("data.bin")),
            "dep_files must contain data.bin: {:?}",
            resp.dep_files
        );
        assert_eq!(
            resp.env_deps.get("DRIVER_TAG_VAR"),
            Some(&Some("OK".to_string()))
        );
        assert_eq!(
            resp.env_deps.get("DRIVER_OPT_VAR"),
            Some(&None),
            "clear_env must hide DRIVER_OPT_VAR from option_env!"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn svh_override_links_cached_downstream_against_new_rlib_without_e0460() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_svh_turbine_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let a_rs = dir.join("a.rs");
        let b_rs = dir.join("b.rs");
        let c_rs = dir.join("c.rs");
        let a_rmeta = dir.join("liba.rmeta");
        let a_rlib = dir.join("liba.rlib");
        let b_rlib = dir.join("libb.rlib");
        let c_bin = dir.join("c_bin");

        // 1. Emit stripped liba.rmeta with fixed interface SVH
        fs::write(&a_rs, "pub fn add_one(x: i64) -> i64 { loop {} }\n").unwrap();
        let cache = StubCache::default();
        let mut svh_env = BTreeMap::new();
        svh_env.insert("CARNAGE_SVH_HEX".to_string(), "123456789abcdef0".to_string());

        let req_a_meta = DriverRequest {
            args: vec![
                "rustc".into(),
                "--crate-name".into(),
                "a".into(),
                "--edition=2021".into(),
                "--crate-type=lib".into(),
                "--emit=metadata,link".into(),
                "--out-dir".into(),
                dir.to_string_lossy().into_owned(),
                a_rs.to_string_lossy().into_owned(),
            ],
            env: svh_env.clone(),
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let r1 = run_one(req_a_meta, &cache);
        assert!(r1.ok, "Action A (.rmeta) failed: {r1:?}");

        // 2. Compile downstream crate B against stripped liba.rmeta
        fs::write(&b_rs, "pub fn call_a(x: i64) -> i64 { a::add_one(x) }\n").unwrap();
        let req_b = DriverRequest {
            args: vec![
                "rustc".into(),
                "--crate-name".into(),
                "b".into(),
                "--edition=2021".into(),
                "--crate-type=lib".into(),
                "-Z".into(),
                "mir-opt-level=0".into(),
                "--extern".into(),
                format!("a={}", a_rmeta.display()),
                "-L".into(),
                format!("dependency={}", dir.display()),
                "-o".into(),
                b_rlib.to_string_lossy().into_owned(),
                b_rs.to_string_lossy().into_owned(),
            ],
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let r2 = run_one(req_b, &cache);
        assert!(r2.ok, "Downstream B compile failed: {r2:?}");

        // 3. Edit A's concrete body to `x + 99` and compile real liba.rlib with the SAME interface SVH
        fs::write(&a_rs, "pub fn add_one(x: i64) -> i64 { x + 99 }\n").unwrap();
        let req_a_rlib = DriverRequest {
            args: vec![
                "rustc".into(),
                "--crate-name".into(),
                "a".into(),
                "--edition=2021".into(),
                "--crate-type=lib".into(),
                "--emit=link".into(),
                "-o".into(),
                a_rlib.to_string_lossy().into_owned(),
                a_rs.to_string_lossy().into_owned(),
            ],
            env: svh_env,
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let r3 = run_one(req_a_rlib, &cache);
        assert!(r3.ok, "Action B (.rlib) failed: {r3:?}");

        // 4. Link binary C against CACHED libb.rlib + NEW liba.rlib (NEVER recompiling B!)
        // (In Bazel, link actions only mount `.rlib`s, not `.rmeta`s.)
        let _ = fs::remove_file(&a_rmeta);
        fs::write(
            &c_rs,
            "fn main() { assert_eq!(b::call_a(1), 100); }\n",
        )
        .unwrap();
        let req_c = DriverRequest {
            args: vec![
                "rustc".into(),
                "--crate-name".into(),
                "c".into(),
                "--edition=2021".into(),
                "--crate-type=bin".into(),
                "--extern".into(),
                format!("b={}", b_rlib.display()),
                "--extern".into(),
                format!("a={}", a_rlib.display()),
                "-L".into(),
                format!("dependency={}", dir.display()),
                "-o".into(),
                c_bin.to_string_lossy().into_owned(),
                c_rs.to_string_lossy().into_owned(),
            ],
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let r4 = run_one(req_c, &cache);
        assert!(r4.ok, "Link C failed (E0460 regression!): {r4:?}");

        // 5. Execute C and prove it ran the NEW `x + 99` body via cached B!
        let out = std::process::Command::new(&c_bin).output().unwrap();
        assert!(
            out.status.success(),
            "c_bin exited with {}\nstdout: {}\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        assert_eq!(
            OVERRIDE_SVH.load(Ordering::SeqCst),
            0,
            "OVERRIDE_SVH must be reset to 0 after run_one"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_or_zero_svh_hex_fails_closed() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_bad_svh_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lib_rs = dir.join("lib.rs");
        fs::write(&lib_rs, "pub fn ok() -> i64 { 1 }\n").unwrap();

        let cache = StubCache::default();
        for bad in ["", "   ", "0", "0x0", "0000000000000000", "not_hex", "123456789abcdef01"] {
            let req = DriverRequest {
                args: base_args(&dir, &lib_rs),
                env: BTreeMap::new(),
                cwd: dir.clone(),
                target_fns: Vec::new(),
                edited_files: Vec::new(),
                stub_siblings: false,
                query_graph: false,
                svh_hex: Some(bad.to_string()),
                clear_env: false,
                policy: None,
            };
            let resp = run_one(req, &cache);
            assert!(
                !resp.ok && resp.error.is_some(),
                "expected malformed svh_hex '{bad}' to fail closed: {resp:?}"
            );
            assert_eq!(OVERRIDE_SVH.load(Ordering::SeqCst), 0);
        }

        // Also fail closed when malformed value arrives via req.env["CARNAGE_SVH_HEX"].
        let mut bad_env = BTreeMap::new();
        bad_env.insert("CARNAGE_SVH_HEX".to_string(), "zzzz".to_string());
        let req_env = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: bad_env,
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: false,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_env = run_one(req_env, &cache);
        assert!(
            !resp_env.ok && resp_env.error.is_some(),
            "expected malformed CARNAGE_SVH_HEX env to fail closed: {resp_env:?}"
        );
        assert_eq!(OVERRIDE_SVH.load(Ordering::SeqCst), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn override_svh_resets_to_zero_after_request() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_svh_reset_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lib_rs = dir.join("lib.rs");
        fs::write(&lib_rs, "pub fn ok() -> i64 { 42 }\n").unwrap();

        let cache = StubCache::default();
        let req = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: Vec::new(),
            edited_files: Vec::new(),
            stub_siblings: false,
            query_graph: false,
            svh_hex: Some("deadbeefcafebabe".to_string()),
            clear_env: false,
            policy: None,
        };
        let resp = run_one(req, &cache);
        assert!(resp.ok, "valid svh_hex request should succeed: {resp:?}");
        assert_eq!(
            OVERRIDE_SVH.load(Ordering::SeqCst),
            0,
            "SvhRestore drop guard must reset OVERRIDE_SVH to 0 after run_one"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn soundness_sibling_async_rc_across_await_fails_e0277() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_sound_async_send_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let sibling_rs = dir.join("sibling.rs");
        let edited_rs = dir.join("edited.rs");

        fs::write(&lib_rs, "pub mod sibling;\npub mod edited;\n").unwrap();
        fs::write(
            &sibling_rs,
            r#"
pub async fn not_send_fut() {
    let rc = std::rc::Rc::new(());
    std::future::ready(()).await;
    drop(rc);
}

pub async fn send_fut() {
    let x = 42u64;
    std::future::ready(()).await;
    let _ = x;
}
"#,
        )
        .unwrap();
        fs::write(
            &edited_rs,
            r#"
fn assert_send<T: Send>(_: T) {}

pub fn check_me() {
    assert_send(crate::sibling::not_send_fut());
}
"#,
        )
        .unwrap();

        let cache = StubCache::default();
        let req_fail = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_me".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_fail = run_one(req_fail, &cache);
        assert!(
            !resp_fail.ok && resp_fail.targeted && resp_fail.stubbed,
            "sibling async fn holding Rc<()> across .await MUST fail E0277: {resp_fail:?}"
        );

        // Control: calling the Send future succeeds cleanly.
        fs::write(
            &edited_rs,
            r#"
fn assert_send<T: Send>(_: T) {}

pub fn check_me() {
    assert_send(crate::sibling::send_fut());
}
"#,
        )
        .unwrap();
        let req_ok = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_me".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_ok = run_one(req_ok, &cache);
        assert!(
            resp_ok.ok && resp_ok.targeted && resp_ok.stubbed,
            "control Send future should pass: {resp_ok:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn soundness_cfg_macro_stubs_concrete_but_preserves_async_e0277() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_sound_cfg_macro_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let sibling_rs = dir.join("sibling.rs");
        let edited_rs = dir.join("edited.rs");

        fs::write(
            &lib_rs,
            r#"
#[macro_export]
macro_rules! cfg_foo {
    ($($item:item)*) => { $($item)* };
}
pub mod sibling;
pub mod edited;
"#,
        )
        .unwrap();
        let sibling_src = r#"
crate::cfg_foo! {
    pub fn heavy(x: i64) -> i64 {
        let a = x + 1;
        let b = a * 2;
        b + 3
    }

    pub async fn not_send() {
        let rc = std::rc::Rc::new(());
        std::future::ready(()).await;
        drop(rc);
    }
}
"#;
        fs::write(&sibling_rs, sibling_src).unwrap();

        // Verify stubber stubs `heavy` while preserving `not_send`.
        let stubbed = stub::stub_sibling_source_opts(sibling_src, true);
        assert!(
            stubbed.contains("pub fn heavy(x: i64) -> i64 { loop {} }"),
            "heavy should be stubbed inside cfg_foo!:\n{stubbed}"
        );
        assert!(
            stubbed.contains("std::rc::Rc::new(())"),
            "not_send must NOT be stubbed inside cfg_foo!:\n{stubbed}"
        );

        // Edited file calling `assert_send(sibling::not_send())` MUST fail E0277.
        fs::write(
            &edited_rs,
            r#"
fn assert_send<T: Send>(_: T) {}

pub fn check_me() {
    let _ = crate::sibling::heavy(10);
    assert_send(crate::sibling::not_send());
}
"#,
        )
        .unwrap();

        let cache = StubCache::default();
        let req_fail = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_me".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_fail = run_one(req_fail, &cache);
        assert!(
            !resp_fail.ok && resp_fail.targeted && resp_fail.stubbed,
            "async fn inside cfg_foo! holding Rc<()> across .await MUST fail E0277: {resp_fail:?}"
        );

        // Control: calling only `heavy(10)` passes cleanly.
        fs::write(
            &edited_rs,
            r#"
pub fn check_me() -> i64 {
    crate::sibling::heavy(10)
}
"#,
        )
        .unwrap();
        let req_ok = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_me".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_ok = run_one(req_ok, &cache);
        assert!(
            resp_ok.ok && resp_ok.targeted && resp_ok.stubbed,
            "calling stubbed concrete fn inside cfg_foo! should pass: {resp_ok:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn soundness_deny_missing_docs_passes_with_stubbing_and_comment_stripping() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_sound_missing_docs_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let sibling_rs = dir.join("sibling.rs");
        let edited_rs = dir.join("edited.rs");

        fs::write(
            &lib_rs,
            "//! Crate docs.\n#![deny(missing_docs)]\n/// Sibling mod.\npub mod sibling;\n/// Edited mod.\npub mod edited;\n",
        )
        .unwrap();
        fs::write(
            &sibling_rs,
            r#"//! Sibling inner docs.
// Non-doc comment that should be stripped.
/* Block non-doc comment that should be stripped. */

/// Public documented struct.
pub struct Item {
    /// Public documented field.
    pub val: i64,
}

/// Public documented function.
pub fn compute(x: i64) -> i64 {
    // internal comment
    let a = x + 1;
    let b = a * 2;
    b + 3
}
"#,
        )
        .unwrap();
        fs::write(
            &edited_rs,
            "/// Checked function.\npub fn check_me(x: i64) -> i64 {\n    crate::sibling::compute(x)\n}\n",
        )
        .unwrap();

        let cache = StubCache::default();
        let req = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_me".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp = run_one(req, &cache);
        assert!(
            resp.ok && resp.targeted && resp.stubbed,
            "#![deny(missing_docs)] crate must pass when sibling is stubbed and non-doc comments stripped: {resp:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn soundness_cfg_test_preserved_when_test_or_cfg_test_in_args() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_sound_cfg_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let sibling_rs = dir.join("sibling.rs");
        let edited_rs = dir.join("edited.rs");

        fs::write(&lib_rs, "pub mod sibling;\npub mod edited;\n").unwrap();
        fs::write(
            &sibling_rs,
            r#"
#[cfg(test)]
pub fn test_only_helper() -> i64 {
    let a = 20;
    let b = a + 22;
    b
}
"#,
        )
        .unwrap();
        fs::write(
            &edited_rs,
            r#"
#[cfg(test)]
pub fn check_test_caller() -> i64 {
    crate::sibling::test_only_helper()
}
"#,
        )
        .unwrap();

        let cache = StubCache::default();

        // 1. With `--cfg test` in args, sibling's `#[cfg(test)]` fn MUST NOT be stripped.
        let mut args_cfg_test = base_args(&dir, &lib_rs);
        args_cfg_test.push("--cfg".to_string());
        args_cfg_test.push("test".to_string());
        let req_cfg = DriverRequest {
            args: args_cfg_test,
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_test_caller".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_cfg = run_one(req_cfg, &cache);
        assert!(
            resp_cfg.ok && resp_cfg.targeted && resp_cfg.stubbed,
            "--cfg test must preserve sibling #[cfg(test)] items: {resp_cfg:?}"
        );

        // 2. With `--test` in args, sibling's `#[cfg(test)]` fn MUST NOT be stripped.
        let mut args_test = base_args(&dir, &lib_rs);
        args_test.push("--test".to_string());
        let req_test = DriverRequest {
            args: args_test,
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_test_caller".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_test = run_one(req_test, &cache);
        assert!(
            resp_test.ok && resp_test.targeted && resp_test.stubbed,
            "--test must preserve sibling #[cfg(test)] items: {resp_test:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn soundness_shallow_hir_preserves_inherent_trait_variance_closure_and_opaque() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_sound_shallow_hir_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let sibling_rs = dir.join("sibling.rs");
        let edited_rs = dir.join("edited.rs");

        fs::write(&lib_rs, "pub mod sibling;\npub mod edited;\n").unwrap();
        fs::write(
            &sibling_rs,
            r#"
use std::cell::Cell;

pub struct Counter {
    pub val: i64,
}

impl Counter {
    pub fn new(val: i64) -> Self {
        Self { val }
    }

    pub fn inc(&mut self, delta: i64) -> i64 {
        self.val += delta;
        self.val
    }
}

pub trait Transform {
    fn apply(&self, x: i64) -> i64;
}

impl Transform for Counter {
    fn apply(&self, x: i64) -> i64 {
        self.val + x
    }
}

pub struct CovRef<'a, T: 'a>(pub &'a T);

pub struct InvCell<'a, T: 'a>(pub Cell<&'a T>);
"#,
        )
        .unwrap();

        // 1. Positive case: inherent method + sibling trait impl + covariant lifetime coercion
        //    + closure + opaque `impl Iterator` return type all succeed.
        fs::write(
            &edited_rs,
            r#"
use crate::sibling::{Counter, CovRef, Transform};

fn shorten<'a>(c: CovRef<'static, i64>) -> CovRef<'a, i64> {
    c
}

pub fn check_all(base: i64) -> impl Iterator<Item = i64> {
    let mut c = Counter::new(base);
    let step = c.inc(2);
    let mapped = c.apply(step);
    let _cov = shorten(CovRef(&1));
    let closure = move |x: i64| x + mapped;
    [1, 2, 3].into_iter().map(closure)
}
"#,
        )
        .unwrap();

        let cache = StubCache::default();
        let req_ok = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_all".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_ok = run_one(req_ok, &cache);
        assert!(
            resp_ok.ok && resp_ok.targeted && resp_ok.stubbed && resp_ok.checked_defs == 1,
            "shallow HIR must preserve inherent impls, trait impls, variance, closures, and opaques: {resp_ok:?}"
        );

        // 2. Negative variance case: trying to shorten an invariant `InvCell<'static, i64>`
        //    to `InvCell<'a, i64>` MUST fail borrow/variance checking!
        fs::write(
            &edited_rs,
            r#"
use crate::sibling::InvCell;

pub fn check_all<'a>(c: InvCell<'static, i64>) -> InvCell<'a, i64> {
    c
}
"#,
        )
        .unwrap();
        let req_inv_fail = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::check_all".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp_inv_fail = run_one(req_inv_fail, &cache);
        assert!(
            !resp_inv_fail.ok && resp_inv_fail.targeted && resp_inv_fail.stubbed,
            "shallow HIR must reject illegal variance coercion on sibling InvCell: {resp_inv_fail:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn soundness_nested_const_inside_edited_fn_fails_e0499() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!(
            "carnage_driver_sound_nested_const_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let edited_rs = dir.join("edited.rs");

        fs::write(&lib_rs, "pub mod edited;\n").unwrap();
        fs::write(
            &edited_rs,
            r#"
pub fn compute() -> usize {
    const BAD: usize = {
        let mut x = 1usize;
        let a = &mut x;
        let b = &mut x;
        *a + *b
    };
    BAD
}
"#,
        )
        .unwrap();

        let cache = StubCache::default();
        let req = DriverRequest {
            args: base_args(&dir, &lib_rs),
            env: BTreeMap::new(),
            cwd: dir.clone(),
            target_fns: vec!["edited::compute".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            clear_env: false,
            policy: None,
        };
        let resp = run_one(req, &cache);
        assert!(
            !resp.ok && resp.targeted && resp.checked_defs >= 2,
            "nested const with E0499 inside edited fn MUST fail loudly: {resp:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_edition_2024_and_deny_warnings_pass_with_stubbed_sibling() {
        let _guard = DRIVER_TEST_LOCK.lock().unwrap();
        let dir = env::temp_dir().join(format!(
            "carnage_driver_valid_ed2024_deny_warnings_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let lib_rs = dir.join("lib.rs");
        let sibling_rs = dir.join("sibling.rs");
        let edited_rs = dir.join("edited.rs");

        fs::write(
            &lib_rs,
            "#![deny(warnings)]\npub mod sibling;\npub mod edited;\n",
        )
        .unwrap();
        fs::write(
            &sibling_rs,
            r#"
pub fn sibling_work(x: i64, y: i64) -> i64 {
    let sum = x.wrapping_add(y);
    sum.wrapping_mul(2)
}

#[unsafe(no_mangle)]
pub extern "C" fn exported_sym(v: i64) -> i64 {
    v.wrapping_add(1)
}

pub fn use_precise<'a>(s: &'a str) -> impl core::fmt::Display + use<'a> {
    s
}

pub fn cstr_and_raw(x: &i64) -> (*const i64, &'static core::ffi::CStr) {
    (&raw const *x, c"hello")
}
"#,
        )
        .unwrap();
        fs::write(
            &edited_rs,
            r#"
pub fn check_ed24(a: Option<i64>, b: Option<i64>) -> i64 {
    if let Some(x) = a && let Some(y) = b {
        let (ptr, _c) = crate::sibling::cstr_and_raw(&x);
        let _ = ptr;
        let _disp = crate::sibling::use_precise("ok");
        crate::sibling::sibling_work(x, y)
    } else {
        0
    }
}
"#,
        )
        .unwrap();

        let cache = StubCache::default();
        let mut args = base_args(&dir, &lib_rs);
        for arg in &mut args {
            if arg == "--edition=2021" {
                *arg = "--edition=2024".to_string();
            }
        }
        let req = DriverRequest {
            args,
            env: BTreeMap::new(),
            clear_env: false,
            cwd: dir.clone(),
            target_fns: vec!["edited::check_ed24".to_string()],
            edited_files: vec![edited_rs.clone()],
            stub_siblings: true,
            query_graph: false,
            svh_hex: None,
            policy: None,
        };
        let resp = run_one(req, &cache);
        assert!(
            resp.ok && resp.targeted && resp.stubbed,
            "valid Edition 2024 + #![deny(warnings)] crate must pass stubbed targeted check: {resp:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
