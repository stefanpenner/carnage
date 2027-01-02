//! Zero-dependency `rustc_private` SVH override driver for linkable Bazel Turbine early cutoff.
//!
//! Compiles hermetically against `rustc-dev` (including stable `rustc 1.99.1` with
//! `RUSTC_BOOTSTRAP=1`) with ZERO external crate dependencies.
//!
//! When `CARNAGE_SVH_HEX` (16 lowercase hex chars) is set in the environment:
//! - Sets `config.opts.unstable_opts.metadata_crate_hash = false`
//! - Overrides `providers.queries.crate_hash` to return the interface-derived `Svh`
//!
//! Both Action A (`RustcMetadata` on stripped sources) and Action B (`Rustc` on unstripped
//! sources) therefore emit the exact same SVH, allowing downstream crates compiled against
//! stripped `.rmeta` to link cleanly against unstripped `.rlib` with zero `E0460`.

#![feature(rustc_private)]

extern crate rustc_data_structures;
extern crate rustc_driver;
extern crate rustc_interface;
extern crate rustc_middle;
extern crate rustc_session;

use std::env;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use rustc_data_structures::fingerprint::Fingerprint;
use rustc_data_structures::svh::Svh;
use rustc_driver::Callbacks;
use rustc_interface::interface;
use rustc_middle::query::LocalCrate;
use rustc_middle::ty::TyCtxt;

static OVERRIDE_SVH: AtomicU64 = AtomicU64::new(0);

fn custom_crate_hash(_tcx: TyCtxt<'_>, _cnum: LocalCrate) -> Svh {
    let v = OVERRIDE_SVH.load(Ordering::Relaxed);
    Svh::new(Fingerprint::new(v, v))
}

fn has_cranelift_backend(sysroot: &Path) -> bool {
    let rustlib = sysroot.join("lib").join("rustlib");
    let Ok(entries) = fs::read_dir(rustlib) else {
        return false;
    };
    for entry in entries.flatten() {
        let backends = entry.path().join("codegen-backends");
        if let Ok(files) = fs::read_dir(backends) {
            for f in files.flatten() {
                if f.file_name()
                    .to_string_lossy()
                    .contains("rustc_codegen_cranelift")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn file_uses_asm_or_arch(path: &Path) -> bool {
    let Ok(src) = fs::read_to_string(path) else {
        return false;
    };
    src.contains("asm!")
        || src.contains("global_asm!")
        || src.contains("core::arch::")
        || src.contains("std::arch::")
        || src.contains("target_feature")
}

fn dir_uses_asm_or_arch(dir: &Path, remaining: &mut usize) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if *remaining == 0 {
            return false;
        }
        let p = entry.path();
        if p.is_dir() {
            if dir_uses_asm_or_arch(&p, remaining) {
                return true;
            }
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            *remaining -= 1;
            if file_uses_asm_or_arch(&p) {
                return true;
            }
        }
    }
    false
}

fn source_uses_asm_or_arch(input: &rustc_session::config::Input) -> bool {
    let rustc_session::config::Input::File(path) = input else {
        return false;
    };
    if file_uses_asm_or_arch(path) {
        return true;
    }
    if let Some(parent) = path.parent() {
        let mut budget = 256usize;
        return dir_uses_asm_or_arch(parent, &mut budget);
    }
    false
}

fn find_sysroot_from_args() -> Option<std::path::PathBuf> {
    let args: Vec<String> = env::args().collect();
    for i in 0..args.len() {
        if args[i] == "--sysroot" {
            return args.get(i + 1).map(std::path::PathBuf::from);
        }
        if let Some(p) = args[i].strip_prefix("--sysroot=") {
            return Some(std::path::PathBuf::from(p));
        }
    }
    None
}

fn is_embed_bitcode_cg_value(val: &str) -> bool {
    let key = val.split('=').next().unwrap_or(val);
    key == "embed-bitcode" || key == "embed_bitcode"
}

fn expand_rustc_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        if let Some(path) = arg.strip_prefix('@') {
            if !path.is_empty() {
                if let Ok(contents) = fs::read_to_string(path) {
                    for line in contents.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_string());
                        }
                    }
                    continue;
                }
            }
        }
        out.push(arg.clone());
    }
    out
}

fn args_explicitly_set_embed_bitcode(args: &[String]) -> bool {
    let expanded = expand_rustc_args(args);
    let mut i = 0;
    while i < expanded.len() {
        let a = &expanded[i];
        if a == "-C" || a == "--codegen" {
            if let Some(next) = expanded.get(i + 1) {
                if is_embed_bitcode_cg_value(next) {
                    return true;
                }
            }
            i += 2;
            continue;
        }
        if let Some(rest) = a
            .strip_prefix("-C")
            .or_else(|| a.strip_prefix("--codegen="))
        {
            if is_embed_bitcode_cg_value(rest) {
                return true;
            }
        }
        i += 1;
    }
    false
}

struct SvhCallbacks;

impl Callbacks for SvhCallbacks {
    fn config(&mut self, config: &mut interface::Config) {
        // Only apply Turbine SVH/generic/MIR-inlining guards on dev/fastbuild opt levels
        // (`opt-level=0` / `opt-level=1`). Optimized release builds (`opt-level=2/3/s/z`,
        // such as `-c opt` and `wasm32_unknown-opt`) bypass Turbine in `carnage_header`
        // and keep full native `rustc` release optimization and cross-crate inlining.
        let is_dev_opt = matches!(
            config.opts.optimize,
            rustc_session::config::OptLevel::No | rustc_session::config::OptLevel::Less
        );
        if is_dev_opt {
            // Never export monomorphized generic symbols across crates in Turbine builds.
            // `-Z share-generics=no` alone still exports `#[inline(never)]` generics such as
            // `hashbrown::raw::RawTable::reserve_rehash`; overriding `exported_generic_symbols`
            // unconditionally (for both SVH-overridden and passthrough rlibs) ensures stripped
            // `.rmeta` and unstripped `.rlib` can never disagree on which crate owns a generic
            // instantiation.
            config.opts.unstable_opts.share_generics = Some(false);
            // Lock MIR inlining off on dev Turbine builds so upstream `.rmeta` HIR
            // `SyntaxContext` IDs (shifted by stripped `for`/`while`/`?`/`..` bodies) can
            // never be copied into downstream `optimized_mir`.
            config.opts.unstable_opts.inline_mir = Some(false);
            let svh_val = env::var("CARNAGE_SVH_HEX")
                .ok()
                .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
                .filter(|&v| v != 0);
            if let Some(v) = svh_val {
                OVERRIDE_SVH.store(v, Ordering::Relaxed);
                // Prevent inferred cross-crate inlining of small non-#[inline] functions
                // so `{ loop {} }` header stubs can never be inlined into downstream crates.
                config.opts.unstable_opts.cross_crate_inline_threshold =
                    rustc_session::config::InliningThreshold::Never;
                config.override_queries = Some(|_sess, providers| {
                    providers.queries.crate_hash = custom_crate_hash;
                    providers.queries.exported_generic_symbols = |_tcx, _cnum| &[];
                    // Never deduce `read_only` param attrs from `{ loop {} }` header stubs:
                    // otherwise downstream callers skip copying by-value `Indirect` arguments
                    // (e.g. `[i32; 4]`) and the unstripped `.rlib` callee clobbers caller state.
                    providers.queries.deduced_param_attrs = |_tcx, _def_id| &[];
                });
            } else {
                config.override_queries = Some(|_sess, providers| {
                    providers.queries.exported_generic_symbols = |_tcx, _cnum| &[];
                    providers.queries.deduced_param_attrs = |_tcx, _def_id| &[];
                });
            }
        }

        // Skip LLVM bitcode embedding on non-LTO opt-level=0 dev builds (~41% smaller .rlibs,
        // faster dev compiles) unless the caller explicitly passed `-C embed-bitcode`.
        // Release and LTO builds are untouched.
        if config.opts.optimize == rustc_session::config::OptLevel::No
            && matches!(
                config.opts.cg.lto,
                rustc_session::config::LtoCli::No | rustc_session::config::LtoCli::Unspecified
            )
        {
            let args: Vec<String> = env::args().collect();
            if !args_explicitly_set_embed_bitcode(&args) {
                config.opts.cg.embed_bitcode = false;
            }
        }

        // Auto-enable Cranelift on opt-level=0 (fastbuild/dev) when available in sysroot,
        // routing asm!/SIMD crates straight to LLVM in <1ms without a wasted retry.
        if env::var("CARNAGE_NO_CRANELIFT").ok().as_deref() != Some("1")
            && config.opts.optimize == rustc_session::config::OptLevel::No
            && config.opts.unstable_opts.codegen_backend.is_none()
            && !source_uses_asm_or_arch(&config.input)
        {
            if let Some(sysroot) = find_sysroot_from_args() {
                if has_cranelift_backend(&sysroot) {
                    config.opts.unstable_opts.codegen_backend = Some("cranelift".to_string());
                }
            }
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    #[cfg(carnage_rustc_1_103)]
    {
        rustc_driver::compiler_entrypoint(&args, &mut SvhCallbacks);
    }
    #[cfg(not(carnage_rustc_1_103))]
    {
        rustc_driver::run_compiler(&args, &mut SvhCallbacks);
    }
}
