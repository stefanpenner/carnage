//! Parameterized scale & stress harness for `carnage`.
//!
//! Generates a synthetic N-crate workspace and measures wall time (p50/p95),
//! throughput (edits/sec), and peak RSS across the 4 common edit patterns:
//!   1. `body-only`   (concrete fn body edit)
//!   2. `test-only`   (#[test] body edit)
//!   3. `unused-pub`  (signature edit on an unreferenced pub fn)
//!   4. `used-pub`    (signature edit on a pub fn imported by downstream crates)
//!
//! Usage:
//!   cargo run --release --bin stress -- --crates 100 --files-per-crate 5 --fns-per-file 20 --edits 10

use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use carnage::analyze::run_analyze;
use carnage::gate::{evaluate_gate, fingerprint_source, GateDecision};
use carnage::header::{
    compute_changed_test_filter, extract_consumer_used_symbols, prune_pub_items_for_consumer,
    strip_concrete_bodies,
};
use carnage::build_inputs::{BuildInputSnapshot, diff_build_inputs};
use carnage::workspace::{
    parse_build_script_rerun_entries, parse_build_script_rerun_files, parse_out_dir_include_suffix,
};

struct Config {
    crates: usize,
    files_per_crate: usize,
    fns_per_file: usize,
    edits: usize,
    max_edit_ms: Option<f64>,
    max_rss_mb: Option<f64>,
}

impl Config {
    fn from_args() -> Self {
        let args: Vec<String> = env::args().collect();
        let mut cfg = Self {
            crates: 20,
            files_per_crate: 5,
            fns_per_file: 20,
            edits: 10,
            max_edit_ms: None,
            max_rss_mb: None,
        };
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--crates" => {
                    if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                        cfg.crates = v;
                        i += 2;
                        continue;
                    }
                }
                "--files-per-crate" => {
                    if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                        cfg.files_per_crate = v;
                        i += 2;
                        continue;
                    }
                }
                "--fns-per-file" => {
                    if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                        cfg.fns_per_file = v;
                        i += 2;
                        continue;
                    }
                }
                "--edits" => {
                    if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                        cfg.edits = v;
                        i += 2;
                        continue;
                    }
                }
                "--max-edit-ms" => {
                    if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                        cfg.max_edit_ms = Some(v);
                        i += 2;
                        continue;
                    }
                }
                "--max-rss-mb" => {
                    if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                        cfg.max_rss_mb = Some(v);
                        i += 2;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        cfg
    }
}

fn gen_module_src(mod_idx: usize, fns_per_file: usize, salt: usize) -> String {
    let mut s = String::with_capacity(fns_per_file * 96);
    for f in 0..fns_per_file {
        s.push_str(&format!(
            "pub fn m{mod_idx}_fn_{f}(x: i64) -> i64 {{\n    let a = x.wrapping_add({val});\n    a ^ 0x55\n}}\n",
            val = (f + salt) as i64
        ));
    }
    s.push_str(&format!(
        "#[cfg(test)]\nmod tests {{\n    use super::*;\n    #[test]\n    fn test_m{mod_idx}_0() {{ assert_eq!(m{mod_idx}_fn_0(1), (1 + {salt}) ^ 0x55); }}\n}}\n"
    ));
    s
}

fn generate_workspace(root: &PathBuf, cfg: &Config) -> (PathBuf, PathBuf) {
    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(root).unwrap();

    let mut members = Vec::with_capacity(cfg.crates);
    for c in 0..cfg.crates {
        let name = format!("crate_{c:04}");
        let cdir = root.join("crates").join(&name);
        let sdir = cdir.join("src");
        fs::create_dir_all(&sdir).unwrap();

        let dep_line = if c > 0 {
            "crate_0000 = { path = \"../crate_0000\" }\n"
        } else {
            ""
        };
        fs::write(
            cdir.join("Cargo.toml"),
            format!(
                "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{dep_line}"
            ),
        )
        .unwrap();

        let mut lib_rs = String::new();
        for m in 0..cfg.files_per_crate {
            lib_rs.push_str(&format!("pub mod m{m};\n"));
            fs::write(
                sdir.join(format!("m{m}.rs")),
                gen_module_src(m, cfg.fns_per_file, 1),
            )
            .unwrap();
        }
        if c == 0 {
            lib_rs.push_str("pub fn shared_used(x: i64) -> i64 { x + 1 }\n");
            lib_rs.push_str("pub fn shared_unused(x: i64) -> i64 { x + 2 }\n");
        } else {
            lib_rs.push_str("use crate_0000::shared_used;\npub fn call_shared(x: i64) -> i64 { shared_used(x) }\n");
        }
        fs::write(sdir.join("lib.rs"), lib_rs).unwrap();
        members.push(format!("\"crates/{name}\""));
    }

    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[workspace]\nresolver = \"2\"\nmembers = [\n  {}\n]\n",
            members.join(",\n  ")
        ),
    )
    .unwrap();

    (
        root.join("crates/crate_0000/src/m0.rs"),
        root.join("crates/crate_0000/src/lib.rs"),
    )
}

fn percentile_ms(samples: &mut [f64], pct: f64) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = (((samples.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(samples.len().saturating_sub(1));
    samples[idx]
}

fn current_rss_mb() -> f64 {
    #[cfg(target_os = "macos")]
    {
        // Use `ps -o rss=` for zero-unsafe portable RSS measurement in KB.
        let pid = std::process::id().to_string();
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &pid])
            .output()
            && let Ok(kb) = String::from_utf8_lossy(&out.stdout).trim().parse::<f64>()
        {
            return kb / 1024.0;
        }
        0.0
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:")
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<f64>().ok())
                {
                    return kb / 1024.0;
                }
            }
        }
        0.0
    }
}

fn main() {
    let cfg = Config::from_args();
    let total_files = cfg.crates * (cfg.files_per_crate + 1);
    let total_fns = cfg.crates * cfg.files_per_crate * cfg.fns_per_file;

    let root = env::temp_dir().join(format!("carnage_stress_{}", std::process::id()));
    let t_gen = Instant::now();
    let (target_mod, target_lib) = generate_workspace(&root, &cfg);
    let gen_ms = t_gen.elapsed().as_secs_f64() * 1000.0;

    println!(
        "=== carnage stress (crates={}, files={}, fns={}, edits={}) ===",
        cfg.crates, total_files, total_fns, cfg.edits
    );
    println!("workspace_gen: {:.1} ms", gen_ms);

    // 1. Full workspace `carnage analyze` (AST audit + pub-fanout + ratchet)
    let t_an = Instant::now();
    let report = run_analyze(&root).expect("run_analyze");
    let an_ms = t_an.elapsed().as_secs_f64() * 1000.0;
    println!(
        "carnage_analyze: {:.1} ms (crates={}, isolated_fns={}, hotspots={}, rss={:.1} MB)",
        an_ms,
        report.workspace_crates,
        report.isolated_fns,
        report.velocity_hotspots.len(),
        current_rss_mb()
    );

    // 2. Body-only edit pattern (AST gate + header strip)
    let orig_mod = fs::read_to_string(&target_mod).unwrap();
    let orig_fp = fingerprint_source(&orig_mod).unwrap();
    let orig_header = strip_concrete_bodies(&orig_mod).unwrap();
    let mut body_samples = Vec::with_capacity(cfg.edits);
    for e in 0..cfg.edits {
        let edited = orig_mod.replacen("a ^ 0x55", &format!("a ^ 0x{:02x}", 0x56 + e), 1);
        let t0 = Instant::now();
        let new_fp = fingerprint_source(&edited).unwrap();
        let decision = evaluate_gate(&orig_fp, &new_fp);
        let new_header = strip_concrete_bodies(&edited).unwrap();
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(matches!(decision, GateDecision::BodyOnly { .. }));
        assert_eq!(orig_header, new_header, "body edit must keep .rmeta header bit-identical");
        body_samples.push(dt);
    }

    // 3. Test-only edit pattern (`compute_changed_test_filter`)
    let mut test_samples = Vec::with_capacity(cfg.edits);
    for e in 0..cfg.edits {
        let edited = orig_mod.replace("assert_eq!(m0_fn_0(1)", &format!("assert_eq!(m0_fn_0({})", e + 2));
        let t0 = Instant::now();
        let changed = compute_changed_test_filter(&orig_mod, &edited);
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(changed, Some(vec!["test_m0_0".to_string()]));
        test_samples.push(dt);
    }

    // 4. Unused-pub vs Used-pub consumer pruning (`CARNAGE_FILTER_FOR`)
    let orig_lib = fs::read_to_string(&target_lib).unwrap();
    let consumer_src = fs::read_to_string(root.join("crates/crate_0001/src/lib.rs")).unwrap();
    let used_syms = extract_consumer_used_symbols(&[&consumer_src], "crate_0000").unwrap();
    let base_pruned = prune_pub_items_for_consumer(&orig_lib, &used_syms).unwrap();

    let mut unused_pub_samples = Vec::with_capacity(cfg.edits);
    for e in 0..cfg.edits {
        let edited = orig_lib.replace(
            "pub fn shared_unused(x: i64) -> i64",
            &format!("pub fn shared_unused(x: i64, extra_{e}: u32) -> i64"),
        );
        let t0 = Instant::now();
        let pruned = prune_pub_items_for_consumer(&edited, &used_syms).unwrap();
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(base_pruned, pruned, "unused pub sig edit must keep pruned header bit-identical");
        unused_pub_samples.push(dt);
    }

    let mut used_pub_samples = Vec::with_capacity(cfg.edits);
    for e in 0..cfg.edits {
        let edited = orig_lib.replace(
            "pub fn shared_used(x: i64) -> i64",
            &format!("pub fn shared_used(x: i64, extra_{e}: u32) -> i64"),
        );
        let t0 = Instant::now();
        let pruned = prune_pub_items_for_consumer(&edited, &used_syms).unwrap();
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        assert_ne!(base_pruned, pruned, "used pub sig edit must invalidate consumer header");
        used_pub_samples.push(dt);
    }

    // 5. Categorical build.rs contract resolution (files + recursive dir + rerun-if-env-changed)
    let spec_dir = root.join("spec");
    fs::create_dir_all(spec_dir.join("nested")).unwrap();
    let proto_file = spec_dir.join("protocol.proto");
    let nested_shader = spec_dir.join("nested/shader.metal");
    fs::write(&proto_file, "message Tick { int64 px = 1; }\n").unwrap();
    fs::write(&nested_shader, "kernel void main() {}\n").unwrap();
    let build_out = concat!(
        "cargo:rerun-if-changed=../../spec\n",
        "cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET\n",
        "cargo:rerun-if-env-changed=DEVELOPER_DIR\n",
    );
    let crate_dir = root.join("crates/crate_0000");
    let mut base_snap = BuildInputSnapshot::default();
    base_snap
        .watched_env
        .insert("MACOSX_DEPLOYMENT_TARGET".into(), Some("15.0".into()));
    base_snap.watched_env.insert("DEVELOPER_DIR".into(), None);
    let mut drifted_snap = base_snap.clone();
    drifted_snap
        .watched_env
        .insert("DEVELOPER_DIR".into(), Some("/Xcode".into()));

    let mut out_dir_samples = Vec::with_capacity(cfg.edits);
    for _ in 0..cfg.edits {
        let t0 = Instant::now();
        let suffix = parse_out_dir_include_suffix(
            "concat!(env!(\"OUT_DIR\"), \"/proto.rs\")".parse().unwrap(),
        );
        let contract = parse_build_script_rerun_entries(build_out, &crate_dir);
        let same_diff = diff_build_inputs(&base_snap, &base_snap);
        let env_diff = diff_build_inputs(&base_snap, &drifted_snap);
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(suffix.as_deref(), Some("proto.rs"));
        let c = contract.expect("categorical build.rs contract must resolve");
        assert_eq!(c.files.len(), 2);
        assert_eq!(c.dirs.len(), 2);
        assert_eq!(c.env_vars.len(), 2);
        assert!(same_diff.is_none());
        assert!(env_diff.is_some());
        out_dir_samples.push(dt);
    }
    assert!(
        parse_build_script_rerun_entries("", &crate_dir).is_none(),
        "build.rs with zero rerun directives must fail closed"
    );
    assert!(
        parse_build_script_rerun_files("cargo:rerun-if-env-changed=PROTO_MODE\n", &crate_dir)
            .is_none(),
        "file-only helper stays strict on env directives"
    );

    let body_p50 = percentile_ms(&mut body_samples, 0.50);
    let body_p95 = percentile_ms(&mut body_samples, 0.95);
    let test_p50 = percentile_ms(&mut test_samples, 0.50);
    let test_p95 = percentile_ms(&mut test_samples, 0.95);
    let unused_p50 = percentile_ms(&mut unused_pub_samples, 0.50);
    let unused_p95 = percentile_ms(&mut unused_pub_samples, 0.95);
    let used_p50 = percentile_ms(&mut used_pub_samples, 0.50);
    let used_p95 = percentile_ms(&mut used_pub_samples, 0.95);
    let out_dir_p50 = percentile_ms(&mut out_dir_samples, 0.50);
    let out_dir_p95 = percentile_ms(&mut out_dir_samples, 0.95);
    let rss = current_rss_mb();

    println!(
        "body-only  (gate+strip):  p50={:.2} ms | p95={:.2} ms | 100% bit-identical .rmeta",
        body_p50, body_p95
    );
    println!(
        "test-only  (test-filter): p50={:.2} ms | p95={:.2} ms | 100% exact 1-test narrow",
        test_p50, test_p95
    );
    println!(
        "unused-pub (pub-prune):   p50={:.2} ms | p95={:.2} ms | 100% bit-identical consumer header",
        unused_p50, unused_p95
    );
    println!(
        "used-pub   (fail-closed): p50={:.2} ms | p95={:.2} ms | 100% invalidated (0 false greens)",
        used_p50, used_p95
    );
    println!(
        "out-dir    (build.rs):    p50={:.2} ms | p95={:.2} ms | 100% rerun-if-changed tracked",
        out_dir_p50, out_dir_p95
    );
    println!("peak_rss: {:.1} MB", rss);

    let _ = fs::remove_dir_all(&root);

    if let Some(limit) = cfg.max_edit_ms {
        let worst = body_p50
            .max(test_p50)
            .max(unused_p50)
            .max(used_p50)
            .max(out_dir_p50);
        if worst > limit {
            eprintln!("BUDGET BREACH: worst edit p50 ({worst:.2} ms) > --max-edit-ms ({limit:.2} ms)");
            std::process::exit(1);
        }
    }
    if let Some(limit) = cfg.max_rss_mb
        && rss > limit
    {
        eprintln!("BUDGET BREACH: peak_rss ({rss:.1} MB) > --max-rss-mb ({limit:.1} MB)");
        std::process::exit(1);
    }
}
