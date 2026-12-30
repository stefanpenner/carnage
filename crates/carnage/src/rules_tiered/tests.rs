use super::*;

#[test]
fn capability_scopes_match_complete_module_paths() {
    let none = CapabilityScope::default();
    assert!(none.is_none() && !none.is_all());
    assert!(!none.matches_file("engine.rs"));
    let all = CapabilityScope::All;
    assert!(all.is_all() && !all.is_none());
    assert!(all.matches_file("src/lib.rs"));

    let scope = CapabilityScope::Modules(vec!["engine".into(), "engine::dir_watch".into()]);
    assert!(!scope.is_none() && !scope.is_all());
    for file in [
        "engine.rs",
        "src/engine.rs",
        "crates/x/src/engine/mod.rs",
        "engine/a/b.rs",
    ] {
        assert!(scope.matches_file(file), "{file}");
    }
    for file in [
        "src/engines.rs",
        "src/other/engine.rs",
        "engine/../lib.rs",
        "engine.rs.bak",
    ] {
        assert!(!scope.matches_file(file), "{file}");
    }
    let nested = CapabilityScope::Modules(vec!["engine::dir_watch".into()]);
    for file in [
        "engine/dir_watch.rs",
        "x/src/engine/dir_watch/mod.rs",
        r"src\engine\dir_watch\os.rs",
    ] {
        assert!(nested.matches_file(file), "{file}");
    }
    for file in [
        "engine.rs",
        "src/dir_watch.rs",
        "src/engine/dir_watcher.rs",
        "engine/other.rs",
    ] {
        assert!(!nested.matches_file(file), "{file}");
    }
}

#[test]
fn safe_tier_defaults_and_dotted_grants() {
    let meta = parse_crate_meta("[package.metadata.carnage]\nallow_io = false\nallow_ffi = []");
    assert_eq!(meta, CrateMeta::default());
    for safe in [false, true] {
        assert_eq!(meta.is_tcb_crate(safe), safe);
        assert_eq!(meta.file_requires_tcb(safe, "lib.rs"), safe);
        assert_eq!(meta.file_requires_sans_io(safe, "lib.rs"), safe);
    }
    let meta = parse_crate_meta(
        "[package]\nmetadata.carnage.allow_io = true\nmetadata.carnage.allow_ffi = false",
    );
    assert!(meta.allow_io.is_all());
    assert!(!meta.is_tcb_crate(true));
    assert!(!meta.file_requires_sans_io(true, "lib.rs"));
    assert!(meta.config_conflicts("x").is_empty());
}

#[test]
fn mixed_grants_reject_every_module() {
    for key in ["allow_io", "allow_ffi"] {
        for value in [
            "['native', false]",
            "[0, 'native']",
            "['native', ['nested']]",
        ] {
            let meta = parse_crate_meta(&format!("package.metadata.carnage.{key} = {value}"));
            assert!(meta.allow_io.is_none() && meta.allow_ffi.is_none());
            assert_eq!(
                meta.config_conflicts("app"),
                BTreeSet::from(["tcb app::invalid_grant".into()])
            );
        }
    }
}

#[test]
fn invalid_ffi_scopes_preserve_crate_checks() {
    for value in ["'true'", "['']", "['engine::']", "['../native']", "['*']"] {
        let meta = parse_crate_meta(&format!("package.metadata.carnage.allow_ffi = {value}"));
        assert!(meta.is_tcb_crate(true), "{value}");
    }
}

#[test]
fn module_grants_are_independent() {
    let meta = parse_crate_meta(
        r#"
            [package.metadata.carnage]
            allow_io = [
                "engine", # adapter
                'engine::dir_watch',
            ]
            allow_ffi = ["native"]
        "#,
    );
    assert_eq!(
        meta.allow_io,
        CapabilityScope::Modules(vec!["engine".into(), "engine::dir_watch".into()])
    );
    assert!(!meta.is_tcb_crate(true));
    assert!(meta.file_requires_tcb(true, "src/engine.rs"));
    assert!(!meta.file_requires_sans_io(true, "src/engine.rs"));
    assert!(!meta.file_requires_tcb(true, "src/native.rs"));
    assert!(meta.file_requires_sans_io(true, "src/native.rs"));
    assert!(meta.config_conflicts("x").is_empty());
}

#[test]
fn explicit_tcb_overrides_either_grant() {
    for grant in [
        "allow_io = ['engine']",
        "allow_ffi = true",
        "allow_io = true\nallow_ffi = true",
    ] {
        let meta = parse_crate_meta(&format!("[package.metadata.carnage]\ntcb = true\n{grant}"));
        assert_eq!(
            meta.config_conflicts("x"),
            BTreeSet::from(["tcb x::conflicting_grants".into()])
        );
        for safe in [false, true] {
            assert!(meta.is_tcb_crate(safe));
            assert!(meta.file_requires_tcb(safe, "engine.rs"));
            assert!(meta.file_requires_sans_io(safe, "engine.rs"));
        }
    }
}

#[test]
fn dotted_metadata_and_multiline_modules() {
    let raw = "[workspace]\nmetadata.carnage.tiers = ['safe']\n[package]\nmetadata.carnage.tcb = true\nmetadata.carnage.hot = [\n 'codec', # comment\n 'io',\n]";
    assert!(parse_workspace_tiers(raw).safe);
    let meta = parse_crate_meta(raw);
    assert!(meta.tcb);
    assert_eq!(meta.hot_modules, ["codec", "io"]);
}

#[test]
fn io_requires_a_matching_buffer_in_scope() {
    let file = syn::parse_file(r#"
            fn raw() { loop { out.write(data); } }
            fn shadow() { let w = BufWriter::new(f); for b in bytes { let w = raw; w.write_all(b); } }
            fn mixed() { let r = BufReader::new(f); while ok { other.read(buf); } }
            fn clean(r: &mut BufReader<File>) {
                let w = std::io::BufWriter::with_capacity(64, f);
                loop { w.write_all(data); r.read(data); lock.read(); }
            }
            fn once() { out.write(data); }
            #[test] fn tests() { loop { f.read(buf); } }
        "#).unwrap();
    let hits = audit_hot_file("k", "src/lib.rs", &file);
    assert_eq!(
        hits.iter()
            .filter(|h| h.rule == "hw::unbuffered_io_in_loop")
            .map(|h| h.item.as_str())
            .collect::<Vec<_>>(),
        ["raw", "shadow", "mixed"]
    );
}

#[test]
fn combined_rules_preserve_scopes_and_opt_in() {
    let file = syn::parse_file(r#"
            fn a() { m.lock().unwrap(); std::thread::spawn(task); }
            fn b() { m.read().expect("ok"); let _ = thread::spawn(task); }
            impl T { fn c() { m.write().unwrap(); tokio::spawn(task); loop { w.write(data); } } }
            fn clean() { m.lock()?; f.read(buf).unwrap(); let h = thread::spawn(task); h.join(); other::spawn(task); }
            #[cfg(test)] mod tests { fn ignored() { m.lock().unwrap(); thread::spawn(task); println!(); } }
        "#).unwrap();
    let (hot, keys) = audit_tiered_file(
        "k",
        "lib.rs",
        &file,
        TieredOptions {
            hot: true,
            tcb: true,
            ..Default::default()
        },
    );
    assert_eq!(hot, audit_hot_file("k", "lib.rs", &file));
    assert_eq!(keys.len(), 6, "{keys:?}");
    for name in ["a", "b", "c"] {
        for rule in ["lock_unwrap", "detached_spawn"] {
            assert!(keys.contains(&format!("{rule} lib.rs::{name}")));
        }
    }
    assert_eq!(
        audit_tiered_file("k", "lib.rs", &file, TieredOptions::default()),
        Default::default()
    );
}

#[test]
fn strict_patterns_are_scoped_and_deduplicated() {
    let file = syn::parse_file(
        r#"
            fn f() {
                tokio::fs::read(p); tokio::net::TcpStream::connect(p);
                tokio::process::Command::new(p); tokio::time::sleep(d);
                std::time::Instant::now(); rand::thread_rng(); rand::random::<u8>();
                println!(); println!(); eprintln!();
                static mut VALUE: u8 = 0;
                static A: OnceLock<u8> = OnceLock::new(); static B: std::sync::LazyLock<u8> = std::sync::LazyLock::new(f); thread_local! {}
            }
            fn clean() { rand::randomized(); tokio::timer(); let s = "OnceLock"; }
        "#,
    )
    .unwrap();
    let keys = audit_tiered_safe_file("lib.rs", false, false, true, &file);
    let patterns = [
        "tokio::fs",
        "tokio::net",
        "tokio::process",
        "tokio::time",
        "std::time::Instant",
        "rand::thread_rng",
        "rand::random",
        "println!",
        "eprintln!",
        "static mut",
        "OnceLock",
        "LazyLock",
        "thread_local!",
    ];
    assert_eq!(
        keys,
        patterns
            .map(|p| format!("sans_io_strict lib.rs::f::{p}"))
            .into_iter()
            .collect()
    );
    assert_eq!(
        audit_tiered_safe_file("tests/x.rs", true, false, false, &file),
        BTreeSet::from(["test_sleep tests/x.rs::f".into()])
    );
    let binary = syn::parse_file("fn main() { println!(); eprintln!(); }").unwrap();
    assert!(audit_tiered_safe_file("src/main.rs", false, false, true, &binary).is_empty());
}

#[test]
fn file_budget_uses_strict_byte_thresholds() {
    let file = syn::parse_file("").unwrap();
    for (bytes, count) in [(65536, 0), (65537, 1), (131072, 1), (131073, 1)] {
        for test in [false, true] {
            let (_, keys) = audit_tiered_file(
                "k",
                "a.rs",
                &file,
                TieredOptions {
                    safe: true,
                    test,
                    bytes,
                    ..Default::default()
                },
            );
            assert_eq!(keys.len(), if test { 0 } else { count });
            if !test && count == 1 {
                let limit = if bytes == 131073 { 128 } else { 64 };
                assert!(keys.contains(&format!("file_budget a.rs::{limit}KiB")));
            }
        }
    }
}

#[test]
fn packs_and_metadata_aliases() {
    let all = parse_workspace_tiers(
        r#"[workspace.metadata.carnage]
            packs = ["fast", "safe", # old name: "promises"
                     "live", "verify"]
        "#,
    );
    assert!(all.explicit && all.fast && all.safe && all.live && all.verify && all.proven);
    assert!(!all.promises);
    for key in ["packs", "tiers"] {
        let parse = |list: &str| {
            parse_workspace_tiers(&format!("workspace.metadata.carnage.{key} = [{list}]"))
        };
        let old = parse("'promises', 'proven'");
        assert!(old.live && old.promises && old.verify && old.proven && !old.safe && !old.fast);
        assert_eq!(parse("'verify'"), parse("'proven'"));
        assert_eq!(
            parse("'lively', 'unverified', 'unsafe'"),
            WorkspaceTiers {
                explicit: true,
                ..Default::default()
            }
        );
    }
    for key in ["core", "tcb"] {
        let meta = parse_crate_meta(&format!("package.metadata.carnage.{key} = true"));
        assert!(meta.tcb && meta.file_requires_sans_io(false, "lib.rs"));
        assert!(!parse_crate_meta(&format!("package.metadata.carnage.{key} = 'true'")).tcb);
    }
    assert!(!parse_crate_meta("[package]\ncore = true").tcb);
}

fn pack_keys(source: &str, options: TieredOptions) -> BTreeSet<String> {
    let parsed = syn::parse_file(source).unwrap();
    audit_tiered_file("k", "lib.rs", &parsed, options).1
}

#[test]
fn live_capacity_tracks_untrusted_sources_and_bounds() {
    let live = TieredOptions {
        live: true,
        ..Default::default()
    };
    for ty in [
        "Vec::<u8>",
        "String",
        "std::collections::HashMap",
        "HashSet",
    ] {
        for arg in [
            "declared_size as usize",
            "req.count",
            "header.len",
            "len.min(1024) + req.extra",
            "items.len() * (declared_size as usize)",
            "usize::try_from(size)?",
            "raw.parse::<usize>()?",
            "u64::from_be_bytes(buf) as usize",
            "digest.size_bytes()",
        ] {
            let src = format!("fn f() {{ {ty}::with_capacity({arg}); }}");
            assert_eq!(
                pack_keys(&src, live),
                BTreeSet::from(["live lib.rs::f::untrusted_capacity".into()]),
                "{src}"
            );
        }
    }
    // 1-hop tainted local + wire int parameter
    for src in [
        "fn f(expected_size: i64) { let cap = expected_size as usize; Vec::with_capacity(cap); }",
        "fn f(s: &str) { let n: usize = s.parse().unwrap(); Vec::with_capacity(n); }",
        "fn f(req: &Req) { let n = req.items; HashMap::with_capacity(n); }",
    ] {
        assert_eq!(
            pack_keys(src, live),
            BTreeSet::from(["live lib.rs::f::untrusted_capacity".into()]),
            "{src}"
        );
    }
    // Benign internal sizes and explicit bounds/guards must NOT false-positive.
    assert!(
        pack_keys(
            r#"
            fn internal(workers: usize, small: u8, small16: u16) {
                Vec::with_capacity(workers);
                Vec::with_capacity(small as usize);
                Vec::with_capacity(small16 as usize);
                Vec::with_capacity(64 * 1024);
                Vec::with_capacity((limits::MAX_BYTES + 1 - 1) / 2 << 3 >> 1);
                Vec::with_capacity(items.len() * (data.len() + 1));
                Vec::with_capacity(data.len() + 72);
                Vec::with_capacity(self.ranges.len() + 1);
                Vec::with_capacity(buf.capacity());
                Vec::with_capacity(std::mem::size_of::<u64>());
                Vec::with_capacity(n.saturating_sub(1));
                Vec::with_capacity(64); String::with_capacity((0xff_usize));
                Vec::with_capacity((req.count % 10) + 1);
                Vec::with_capacity((req.count & 0xff) as usize);
                Vec::with_capacity(items.len()); HashSet::with_capacity(len.min(1024));
                HashMap::with_capacity((n.clamp(1, MAX))); OtherVec::with_capacity(req.count);
                let s = "Vec::with_capacity(req.count)";
            }
            fn guarded_return(expected_size: u64) -> Result<(), ()> {
                if expected_size > MAX_BLOB { return Err(()); }
                let _v: Vec<u8> = Vec::with_capacity(expected_size as usize);
                Ok(())
            }
            fn guarded_assert(expected_size: u64) {
                assert!(expected_size <= MAX_BLOB, "too large");
                let _v: Vec<u8> = Vec::with_capacity(expected_size as usize);
            }
            fn guarded_if(expected_size: u64) {
                if expected_size <= MAX_BLOB {
                    let _v: Vec<u8> = Vec::with_capacity(expected_size as usize);
                }
            }
        "#,
            live
        )
        .is_empty()
    );
}

#[test]
fn verify_nondet_hash_iter_ignores_lookups_and_sorted_reads() {
    let verify = TieredOptions {
        verify: true,
        ..Default::default()
    };
    let src = r#"
        struct State {
            sessions: std::collections::HashMap<u64, u64>,
            ordered: std::collections::BTreeMap<u64, u64>,
        }
        impl State {
            fn lookup_only(&mut self, k: u64) -> Option<u64> {
                let mut local = HashMap::new();
                local.insert(k, 1);
                self.sessions.get(&k).copied().or_else(|| local.get(&k).copied())
            }
            fn commutative(&self) -> usize {
                let _ = self.sessions.values().all(|v| *v > 0);
                self.sessions.keys().count()
            }
            fn sorted(&self) -> Vec<u64> {
                let mut ks: Vec<u64> = self.sessions.keys().copied().collect();
                ks.sort();
                ks
            }
            fn btree_iter(&self) -> Vec<u64> {
                self.ordered.keys().copied().collect()
            }
            fn bad_for(&self) {
                for (k, _v) in &self.sessions { let _ = k; }
            }
            fn bad_keys(map: &HashMap<String, usize>) -> Vec<String> {
                map.keys().cloned().collect()
            }
            fn bad_local_set() {
                let s = HashSet::new();
                for x in s { let _ = x; }
            }
            fn bad_nested_closure(&self) -> usize {
                self.sessions.values().filter(|_| {
                    for _k in self.sessions.keys() {}
                    true
                }).count()
            }
        }
    "#;
    assert_eq!(
        pack_keys(src, verify),
        ["bad_for", "bad_keys", "bad_local_set", "bad_nested_closure"]
            .map(|n| format!("verify lib.rs::{n}::nondet_hash_iter"))
            .into()
    );
}

#[test]
fn live_await_under_sync_lock_vs_async_lock_and_cheap_to_string() {
    let live = TieredOptions {
        live: true,
        ..Default::default()
    };
    let src = r#"
        async fn sync_across_await() {
            let g = std_mutex.lock().unwrap();
            io_op().await;
            let _ = &*g;
        }
        async fn async_lock_ok() {
            let g = tokio_mutex.lock().await;
            io_op().await;
            let _ = &*g;
        }
        async fn dropped_before_await() {
            let g = std_mutex.lock().unwrap();
            let copy = g.name.to_string();
            drop(g);
            io_op(copy).await;
        }
    "#;
    assert_eq!(
        pack_keys(src, live),
        BTreeSet::from(["live lib.rs::sync_across_await::await_under_lock".into()])
    );
}

#[test]
fn live_sleep_and_channel_scope() {
    let live = TieredOptions {
        live: true,
        ..Default::default()
    };
    let src = r#"
            fn a() { loop { std::thread::sleep(d); } }
            fn b() { while ok { thread::sleep(d); } }
            impl T { async fn c() { for x in xs { tokio::time::sleep(d).await; } } }
            fn ok() { thread::sleep(d); loop { other::time::sleep(d); fn nested() { thread::sleep(d); } } }
            fn d() { mpsc::channel(); tokio::sync::mpsc::unbounded_channel(); }
            fn clean() { mpsc::sync_channel(8); tokio::sync::mpsc::channel(8); my_mpsc::channel(); bounded_channel(); }
        "#;
    let mut expected = BTreeSet::from(["unbounded_channel lib.rs::d".into()]);
    assert_eq!(
        pack_keys(
            "fn d(){ mpsc::channel(); }",
            TieredOptions { safe: true, ..live }
        ),
        expected
    );
    expected.extend(["a", "b", "c"].map(|name| format!("live lib.rs::{name}::prod_sleep_in_loop")));
    assert_eq!(pack_keys(src, live), expected);
}

#[test]
fn live_guards_follow_bindings_blocks_and_explicit_drops() {
    let src = r#"
            fn a() { let g = m.lock().unwrap(); format!("{g}"); }
            fn b() { let g = m.read()?; { serde_json::to_string(&g); } }
            async fn c() { let _guard = m.write().await; serde_json::to_vec(&x); }
            fn d() { let g = m.lock(); let h = n.lock(); drop(h); format!("x"); }
            fn ok() {
                format!("before");
                { let g = m.lock().expect("lock"); }
                m.read(buf); let n = m.read().unwrap().len();
                let g = m.lock().unwrap(); std::mem::drop(g);
                serde_json::to_vec(&x); format!("after");
                let h = m.lock(); fn nested() { format!("nested"); }
            }
        "#;
    assert_eq!(
        pack_keys(
            src,
            TieredOptions {
                live: true,
                ..Default::default()
            }
        ),
        ["a", "b", "c", "d"]
            .map(|name| format!("live lib.rs::{name}::work_under_lock"))
            .into()
    );
}

#[test]
fn verify_determinism_only_in_pure_libraries() {
    let verify = TieredOptions {
        verify: true,
        ..Default::default()
    };
    for (rule, calls) in [
        (
            "nondet_clock",
            &["std::time::Instant::now()", "SystemTime::now()"][..],
        ),
        (
            "nondet_rng",
            &[
                "rand::thread_rng()",
                "rand::random::<u8>()",
                "fastrand::u32(..)",
            ][..],
        ),
    ] {
        for call in calls {
            let src = format!("fn f() {{ {call}; {call}; }}");
            let keys = pack_keys(&src, verify);
            assert_eq!(
                keys,
                BTreeSet::from([format!("verify lib.rs::f::{rule}")]),
                "{call}"
            );
            for excluded in [
                TieredOptions {
                    allow_io: true,
                    ..verify
                },
                TieredOptions {
                    binary: true,
                    ..verify
                },
                TieredOptions::default(),
            ] {
                assert!(pack_keys(&src, excluded).is_empty());
            }
        }
    }
    assert!(
        pack_keys(
            r#"fn ok() {
            HashMap::new(); HashSet::new(); HashMap::with_capacity(n); std::collections::HashSet::<u8>::with_capacity(4);
            BTreeMap::new(); HashMap::with_hasher(seed); HashSet::with_capacity_and_hasher(n, seed);
            MyHashSet::new(); FakeInstant::now(); rand::randomized(); fastrand_extra::u8(..);
            let s = "rand::random()";
        }"#,
            verify
        )
        .is_empty()
    );
}

#[test]
fn packs_ignore_test_files_and_nested_tests() {
    let opts = TieredOptions {
        live: true,
        verify: true,
        ..Default::default()
    };
    let src = "fn f() { loop { thread::sleep(d); } HashMap::with_capacity(req.count); rand::random(); }";
    assert!(pack_keys(src, TieredOptions { test: true, ..opts }).is_empty());
    for prefix in ["#![cfg(test)]", "#[test]", "#[tokio::test]"] {
        assert!(pack_keys(&format!("{prefix} {src}"), opts).is_empty());
    }
    assert!(pack_keys(&format!("#[cfg(test)] mod tests {{ {src} }}"), opts).is_empty());
    assert_eq!(pack_keys(src, opts).len(), 3);
}

#[test]
fn parses_workspace_tiers_and_crate_meta() {
    let ws = r#"
[workspace]
members = ["a"]

[workspace.metadata.carnage]
tiers = ["fast", "safe", "promises"]
"#;
    let t = parse_workspace_tiers(ws);
    assert!(t.explicit && t.fast && t.safe && t.promises && !t.proven);

    assert!(
        parse_workspace_tiers("[workspace.metadata.carnage]\ntiers = [\n'fast', 'safe',\n]").safe
    );
    assert!(
        !parse_workspace_tiers("[workspace.metadata.carnage]\ntiers = ['unsafe'] # 'safe'").safe
    );

    let narrow = "[workspace.metadata.carnage]\nprofile = \"narrow\"\n";
    let tn = parse_workspace_tiers(narrow);
    assert!(tn.explicit && tn.fast && tn.safe && tn.promises && tn.proven && tn.live && tn.verify);

    let pkg = "[package]\nname = \"k\"\n[package.metadata.carnage]\nhot = true\ntcb = true\n";
    let m = parse_crate_meta(pkg);
    assert!(m.hot && m.tcb && m.file_is_hot("crates/k/src/any.rs"));

    let scoped = "[package.metadata.carnage]\nhot = [\"analyze\", \"gate\"]\n";
    let ms = parse_crate_meta(scoped);
    assert!(!ms.hot && ms.hot_modules == vec!["analyze", "gate"]);
    assert!(ms.file_is_hot("crates/carnage/src/analyze.rs"));
    assert!(ms.file_is_hot("crates/carnage/src/gate/sub.rs"));
    assert!(!ms.file_is_hot("crates/carnage/src/bin/stress.rs"));
}

#[test]
fn hot_audit_detects_all_hardware_floor_traps_and_ignores_clean_code() {
    let bad = r#"
use std::sync::atomic::AtomicU64;
use std::time::Instant;

struct BadCounters {
    rx: AtomicU64,
    tx: AtomicU64,
}

#[repr(align(128))]
struct PaddedCounter(AtomicU64);

struct GoodCounters {
    rx: PaddedCounter,
    tx: PaddedCounter,
}

#[repr(align(128))]
struct OuterAlignedOnlyCounters {
    rx: AtomicU64,
    tx: AtomicU64,
}

struct BadCatalog(Vec<Box<u64>>);

pub fn hot_bad(items: &[u8], lock: &std::sync::Mutex<Vec<String>>) {
    for i in 0..items.len() {
        let b = items[i];
        let _ = Instant::now();
        let _ = format!("v={b}");
    }
    let mut g = lock.lock().unwrap();
    for x in items {
        g.push(x.to_string());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn ignored_test_loop() {
        for i in 0..10 {
            let _ = format!("{i}");
        }
    }
}
"#;
    let parsed = syn::parse_file(bad).unwrap();
    let findings = audit_hot_file("demo_hot", "src/lib.rs", &parsed);
    let rules: BTreeSet<String> = findings
        .iter()
        .map(|f| format!("{}::{}", f.item, f.rule))
        .collect();

    assert!(rules.contains("BadCounters::unpadded_shared_atomic"));
    assert!(rules.contains("OuterAlignedOnlyCounters::unpadded_shared_atomic"));
    assert!(!rules.contains("GoodCounters::unpadded_shared_atomic"));
    assert!(rules.contains("BadCatalog::boxed_collection"));
    assert!(rules.contains("hot_bad::clock_in_loop"));
    assert!(rules.contains("hot_bad::alloc_in_loop"));
    assert!(rules.contains("hot_bad::index_in_hot_loop"));
    assert!(rules.contains("hot_bad::work_under_lock"));
    assert!(!rules.iter().any(|r| r.contains("ignored_test_loop")));
}

#[test]
fn tiered_safe_catches_allow_escape_test_sleep_unbounded_channel_and_tcb_forbid() {
    let prod = r#"
#![allow(unsafe_code)]
use std::sync::mpsc;

#[allow(clippy::unwrap_used)]
pub fn run() {
    let (_tx, _rx) = mpsc::channel::<u32>();
}

#[cfg(test)]
mod tests {
    #[test]
    fn flaky() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
"#;
    let parsed = syn::parse_file(prod).unwrap();
    let keys = audit_tiered_safe_file("crates/core/src/lib.rs", false, true, true, &parsed);
    assert!(keys.contains("escape crates/core/src/lib.rs::allow"));
    assert!(keys.contains("escape crates/core/src/lib.rs::run::allow"));
    assert!(keys.contains("unbounded_channel crates/core/src/lib.rs::run"));
    assert!(keys.contains("test_sleep crates/core/src/lib.rs::flaky"));
    assert!(keys.contains("tcb crates/core/src/lib.rs::missing_forbid_unsafe"));

    let clean_tcb = "#![forbid(unsafe_code)]\npub fn ok() -> u32 { 1 }\n";
    let clean_parsed = syn::parse_file(clean_tcb).unwrap();
    let clean_keys =
        audit_tiered_safe_file("crates/core/src/lib.rs", false, true, true, &clean_parsed);
    assert!(
        clean_keys.is_empty(),
        "clean TCB must emit 0 keys: {clean_keys:?}"
    );
}

#[test]
fn dispatch_card_stays_under_2kb() {
    let h = HotFinding {
        crate_name: "k".into(),
        file: "src/scan.rs".into(),
        line: 12,
        item: "scan".into(),
        rule: "alloc_in_loop".into(),
        layer: 1,
        suggestion: "hoist".into(),
        verify_cmd: "cargo test -p k".into(),
    };
    let card = format_dispatch_card(4, &[h], &[], &BTreeSet::new());
    assert!(card.len() < 2048);
    assert!(card.contains("HOT|L1|alloc_in_loop|src/scan.rs:12|scan|"));
}

#[test]
fn escape_requires_a_policy_lint_in_production() {
    let safe = TieredOptions {
        safe: true,
        ..Default::default()
    };
    assert!(
        pack_keys(
            r#"
        #![allow(dead_code, unexpected_cfgs, non_snake_case)]
        #[allow(clippy::too_many_arguments, clippy::needless_lifetimes, clippy::type_complexity)]
        fn f() { #[cfg(test)] #[allow(warnings)] let a = 0; }
        #[allow(other::panic, clippy::panic_in_result_fn, reason="unsafe_code")] struct S;
    "#,
            safe
        )
        .is_empty()
    );
    for lint in [
        "unsafe_code",
        "warnings",
        "clippy::disallowed_types",
        "clippy::disallowed_methods",
        "clippy::unwrap_used",
        "clippy::expect_used",
        "clippy::panic",
        "clippy::indexing_slicing",
        "clippy::await_holding_lock",
        "clippy::undocumented_unsafe_blocks",
        "clippy::cast_possible_truncation",
        "clippy::all",
    ] {
        assert_eq!(
            pack_keys(
                &format!(r#"#![allow(dead_code, {lint}, reason="reviewed")]"#),
                safe
            ),
            BTreeSet::from(["escape lib.rs::allow".into()])
        );
    }
    for item in ["struct A;", "enum E {}", "mod m {}", "impl A {}"] {
        assert_eq!(
            pack_keys(&format!("#[allow(warnings)] {item}"), safe),
            BTreeSet::from(["escape lib.rs::allow".into()])
        );
    }
    assert_eq!(
        pack_keys(
            "fn f(){ #[allow(clippy::disallowed_types)] let f = File::create(p); }",
            safe
        ),
        BTreeSet::from(["escape lib.rs::f::allow".into()])
    );
}

#[test]
fn cold_allocations_preserve_receiver_and_sibling_checks() {
    let file = syn::parse_file(
        r#"
        fn cold() { loop {
            x.map_err(|e| e.to_string()).with_context(|| format!("error"));
            y.ok_or_else(|| Box::new(e));
            bail!("{}", x.to_owned()); anyhow!(format!("bad")); panic!("{}", x.to_string());
            if bad { return Err(format!("bad")); }
            if bad { Result::Err(String::new()); }
            return x.to_owned();
        }}
        fn receiver() { loop { x.to_owned().map_err(|e| e.to_string()); } }
        fn sibling() { loop { Err(Vec::new()); let s = format!("hot"); } }
    "#,
    )
    .unwrap();
    assert_eq!(
        audit_hot_file("k", "lib.rs", &file)
            .iter()
            .filter(|f| f.rule == "alloc_in_loop")
            .map(|f| f.item.as_str())
            .collect::<Vec<_>>(),
        ["receiver", "sibling"]
    );
}

#[test]
fn live_work_requires_a_guard_and_expensive_work() {
    let src = r#"
        fn input() {
            let s = std::io::stdin().lock(); for l in s.lines() { format!("line"); }
            let mut o = std::io::stdout().lock(); let _ = o.write_all(b"hi");
            let mut e = std::io::stderr().lock(); let _ = e.write_all(b"err");
        }
        fn input_param(stdout: &std::io::Stdout, stderr: &std::io::Stderr) {
            let mut o = stdout.lock(); let _ = o.write_all(b"hi");
            let mut e = stderr.lock(); let _ = e.write_all(b"err");
        }
        fn cheap() { let mut g = m.lock()?; g.insert(x.clone()); return Err(format!("bad")); }
        fn read() { let g = m.read()?; for x in xs {} }
        fn write() { let g = m.write()?; while ready {} }
        fn spin() { let g = m.lock()?; loop {} }
        fn disk() { let g = m.lock()?; std::fs::read(p); }
        fn net() { let g = m.lock()?; client.connect(addr); }
        fn wait() { let g = m.lock()?; rt.block_on(task); }
    "#;
    assert_eq!(
        pack_keys(
            src,
            TieredOptions {
                live: true,
                ..Default::default()
            }
        ),
        ["read", "write", "spin", "disk", "net", "wait"]
            .map(|n| format!("live lib.rs::{n}::work_under_lock"))
            .into()
    );
}

#[test]
fn strict_ignores_local_locks_and_test_macros() {
    let src = r#"
        struct Hooks { whisper_hook: OnceLock<F>, other: std::sync::LazyLock<F> }
        fn f(){ OnceLock::new(); LazyLock::new(init); }
        #[cfg(test)] thread_local! { static X: u8 = 0; }
    "#;
    assert!(
        pack_keys(
            src,
            TieredOptions {
                safe: true,
                ..Default::default()
            }
        )
        .is_empty()
    );
}

#[test]
fn hot_layout_vendor_simd_and_arc_clone_rules() {
    let file = syn::parse_file(
        r#"
        struct Jagged { rows: Vec<Vec<u32>> }
        enum Bloated { Small(u64), Big([u8; 256]) }
        enum Compact { Small(u64), Big(Box<[u8; 256]>) }
        fn hot_loop(p: &Arc<u32>, xs: &[u32]) {
            for _ in xs {
                let _c = Arc::clone(p);
            }
            for _ in 0..4 {
                let c = Arc::clone(p);
                std::thread::spawn(move || { let _ = c; });
            }
        }
        fn simd_intrinsics() {
            let _ = core::arch::x86_64::_mm256_setzero_si256;
            let _ = core::arch::asm;
        }
        fn fn_jagged() -> Vec<Vec<u8>> { Vec::new() }
    "#,
    )
    .unwrap();
    let findings = audit_hot_file("k", "lib.rs", &file);
    let pairs: BTreeSet<(&str, &str)> = findings
        .iter()
        .map(|f| (f.item.as_str(), f.rule.as_str()))
        .collect();
    assert!(pairs.contains(&("Jagged", "jagged_vec")));
    assert!(!pairs.contains(&("<module>", "jagged_vec")));
    assert!(pairs.contains(&("fn_jagged", "jagged_vec")));
    assert!(pairs.contains(&("Bloated", "large_enum_variant")));
    assert!(!pairs.contains(&("Compact", "large_enum_variant")));
    assert!(pairs.contains(&("hot_loop", "arc_clone_in_loop")));
    assert!(pairs.contains(&("simd_intrinsics", "vendor_simd")));

    // Spawn-only loop must NOT emit arc_clone_in_loop.
    let spawn_only = syn::parse_file(
        "fn accept(p: &Arc<u32>) { for _ in 0..4 { let c = Arc::clone(p); std::thread::spawn(move || { let _ = c; }); } }",
    )
    .unwrap();
    assert!(
        audit_hot_file("k", "lib.rs", &spawn_only)
            .iter()
            .all(|f| f.rule != "arc_clone_in_loop")
    );

    // core::arch::asm (non-SIMD) must NOT emit vendor_simd.
    let asm_only = syn::parse_file("fn fence() { let _ = core::arch::asm; }").unwrap();
    assert!(
        audit_hot_file("k", "lib.rs", &asm_only)
            .iter()
            .all(|f| f.rule != "vendor_simd")
    );
}

#[test]
fn spacetime_floor_rules_catch_atomic_array_push_le_chars_unwrap_and_nested_div() {
    let file = syn::parse_file(
        r#"
        #[repr(align(128))]
        struct AlignedAtomic(std::sync::atomic::AtomicUsize);
        fn bad_atomic_arr() {
            let _pending: [std::sync::atomic::AtomicUsize; 8] = todo!();
        }
        fn good_atomic_arr() {
            let _pending: [AlignedAtomic; 8] = todo!();
        }
        fn bad_decode(b: &[u8]) -> Vec<u16> {
            let mut v = Vec::new();
            for c in b.chunks_exact(2) {
                v.push(u16::from_le_bytes([c[0], c[1]]));
            }
            v
        }
        fn bad_xml(s: &str) {
            let mut i = 0;
            while i < s.len() {
                let ch = s[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
        }
        fn bad_nested_div(w: usize, h: usize) -> usize {
            let mut acc = 0;
            for y in 0..h {
                for x in 0..w {
                    acc += (x * 8) / w + y;
                }
            }
            acc
        }
        fn good_const_div(w: usize, h: usize) -> usize {
            let mut acc = 0;
            for y in 0..h {
                for x in 0..w {
                    acc += (x / 8) + (y % 4);
                }
            }
            acc
        }
    "#,
    )
    .unwrap();
    let findings = audit_hot_file("k", "lib.rs", &file);
    let pairs: BTreeSet<(&str, &str)> = findings
        .iter()
        .map(|f| (f.item.as_str(), f.rule.as_str()))
        .collect();
    assert!(pairs.contains(&("bad_atomic_arr", "unaligned_atomic_array")));
    assert!(!pairs.contains(&("good_atomic_arr", "unaligned_atomic_array")));
    assert!(pairs.contains(&("bad_decode", "push_from_le_bytes")));
    assert!(pairs.contains(&("bad_xml", "chars_unwrap_in_loop")));
    assert!(pairs.contains(&("bad_nested_div", "div_in_nested_loop")));
    assert!(!pairs.contains(&("good_const_div", "div_in_nested_loop")));
}

#[test]
fn per_rule_enable_and_disable_toggles_override_packs() {
    let ws = parse_workspace_tiers(
        r#"
        [workspace.metadata.carnage]
        packs = ["fast", "safe"]
        enable = ["unaligned_atomic_array", "live::await_under_lock"]
        disable = ["index_in_hot_loop", "core::long_fn"]
        "#,
    );
    assert!(ws.enable.contains("unaligned_atomic_array"));
    assert!(ws.enable.contains("live::await_under_lock"));
    assert!(ws.disable.contains("index_in_hot_loop"));
    assert!(ws.disable.contains("core::long_fn"));

    let cr = parse_crate_meta(
        r#"
        [package.metadata.carnage]
        enable = ["index_in_hot_loop"]
        disable = ["vendor_simd"]
        "#,
    );
    let toggles = EffectiveToggles::for_crate(&ws, &cr);
    assert!(toggles.activates_hot());
    assert!(toggles.activates_live());
    // Crate re-enables a workspace-disabled rule, and disables another rule locally.
    assert!(toggles.keep_hot_rule("index_in_hot_loop", true));
    assert!(!toggles.keep_hot_rule("vendor_simd", true));
    // Cherry-picked rule runs even when `hot = false`.
    assert!(toggles.keep_hot_rule("unaligned_atomic_array", false));
    assert!(!toggles.keep_hot_rule("jagged_vec", false));
    // Workspace-disabled core rule is suppressed; cherry-picked live rule runs without `live` pack.
    assert!(!toggles.keep_tiered_key("core src/lib.rs::big::long_fn", true, false, false, false));
    assert!(toggles.keep_tiered_key(
        "live src/lib.rs::f::await_under_lock",
        true,
        false,
        false,
        false
    ));
    assert!(!toggles.keep_tiered_key(
        "live src/lib.rs::f::sleep_in_loop",
        true,
        false,
        false,
        false
    ));
    assert!(toggles.keep_tiered_key(
        "tcb src/core.rs::missing_forbid_unsafe",
        false,
        true,
        false,
        false
    ));
}

#[test]
fn core_long_fn_enforces_tigerstyle_cap_only_in_pure_core() {
    let body = "let x = 1;\n".repeat(125);
    let src = format!("fn giant() {{\n{body}}}\nfn short() {{ let x = 1; }}\n");
    let pure_core = TieredOptions {
        safe: true,
        ..Default::default()
    };
    assert_eq!(
        pack_keys(&src, pure_core),
        BTreeSet::from(["core lib.rs::giant::long_fn".into()])
    );
    assert!(
        pack_keys(
            &src,
            TieredOptions {
                allow_io: true,
                ..pure_core
            }
        )
        .is_empty()
    );
    assert!(
        pack_keys(
            &src,
            TieredOptions {
                binary: true,
                ..pure_core
            }
        )
        .is_empty()
    );
}

#[test]
fn vendor_simd_and_unpadded_shared_atomic_calibration() {
    let src = r#"
use std::arch::x86_64::{_mm256_cmpeq_epi8, __m256i, __cpuid};
use std::arch as isa;
use core::arch::asm;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Mutex;

struct CompletionSlot {
    done: AtomicBool,
    value: AtomicU64,
}

#[repr(align(128))]
struct OuterAlignedOnlySlot {
    done: AtomicBool,
    value: AtomicU64,
}

#[repr(C)]
struct PaddedSlot {
    done: AtomicBool,
    _pad: [u8; 128],
    value: AtomicU64,
}

struct CachePaddedSlot {
    done: CachePadded<AtomicBool>,
    value: CachePadded<AtomicU64>,
}

struct SharedPool {
    queue: Mutex<u64>,
    workers: Mutex<u64>,
}

fn scalar_cpuid_only() {
    unsafe {
        let _ = std::arch::x86_64::__cpuid(0);
        let _ = isa::x86_64::__cpuid(1);
        let _ = __cpuid(2);
    }
}

fn aliased_simd_call() {
    unsafe {
        let _ = isa::x86_64::_mm256_setzero_si256();
    }
}
"#;
    let parsed = syn::parse_file(src).unwrap();
    let findings = audit_hot_file("demo_hot", "src/lib.rs", &parsed);
    let pairs: BTreeSet<(String, String)> = findings
        .iter()
        .map(|f| (f.item.clone(), f.rule.to_string()))
        .collect();
    assert!(
        pairs.contains(&("<module>".into(), "vendor_simd".into())),
        "expected vendor_simd on top-level SIMD import: {pairs:?}"
    );
    assert!(
        pairs.contains(&("aliased_simd_call".into(), "vendor_simd".into())),
        "expected vendor_simd via `use std::arch as isa` alias: {pairs:?}"
    );
    assert!(
        !pairs.contains(&("scalar_cpuid_only".into(), "vendor_simd".into())),
        "scalar __cpuid must not emit vendor_simd: {pairs:?}"
    );
    assert!(
        pairs.contains(&("CompletionSlot".into(), "unpadded_shared_atomic".into())),
        "unpadded AtomicBool+AtomicU64 struct must emit unpadded_shared_atomic (no blanket suppression): {pairs:?}"
    );
    assert!(
        pairs.contains(&(
            "OuterAlignedOnlySlot".into(),
            "unpadded_shared_atomic".into()
        )),
        "outer #[repr(align(128))] cannot separate adjacent atomics inside a struct: {pairs:?}"
    );
    assert!(
        !pairs.contains(&("PaddedSlot".into(), "unpadded_shared_atomic".into())),
        "#[repr(C)] struct with explicit cache-line padding between atomics must not emit unpadded_shared_atomic: {pairs:?}"
    );
    assert!(
        !pairs.contains(&("CachePaddedSlot".into(), "unpadded_shared_atomic".into())),
        "per-field CachePadded<Atomic*> struct must not emit unpadded_shared_atomic: {pairs:?}"
    );
    assert!(
        pairs.contains(&("SharedPool".into(), "unpadded_shared_atomic".into())),
        "multi-Mutex struct must still emit unpadded_shared_atomic: {pairs:?}"
    );
}

#[test]
fn vendor_simd_ignores_cpuid_only_import() {
    let src = r#"
use std::arch::x86_64::{__cpuid, __cpuid_count, CpuidResult};
use core::arch::asm;

fn probe() -> CpuidResult {
    unsafe { __cpuid(0) }
}
"#;
    let parsed = syn::parse_file(src).unwrap();
    let findings = audit_hot_file("demo_cpuid", "src/lib.rs", &parsed);
    assert!(
        findings.iter().all(|f| f.rule != "vendor_simd"),
        "cpuid-only and asm imports must not emit vendor_simd: {findings:?}"
    );
}

#[test]
fn live_catches_mutex_around_mpsc_receiver_in_structs_tuples_and_locals_ignoring_oneshot_watch_broadcast() {
    let src = r#"
use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use tokio::sync::{broadcast, oneshot, watch};

struct BadPool {
    receive: Arc<Mutex<mpsc::Receiver<u64>>>,
}

struct BadTuple(u64, Mutex<mpsc::Receiver<u8>>);

struct BadNestedTuple {
    pair: (u64, Arc<Mutex<mpsc::Receiver<u8>>>),
}

struct GoodNonMpsc {
    one: Mutex<oneshot::Receiver<u8>>,
    watched: Mutex<watch::Receiver<u64>>,
    bcast: Mutex<broadcast::Receiver<u64>>,
    flights: Mutex<HashMap<u64, watch::Receiver<u64>>>,
}

fn bad_local_mpsc() {
    let (_tx, inbox) = mpsc::channel::<u64>();
    let _wrapped = Arc::new(Mutex::new(inbox));
}

fn bad_local_sync_channel() {
    use std::sync::mpsc::sync_channel;
    let (_tx, rx) = sync_channel::<u64>(8);
    let _wrapped = Arc::new(Mutex::new(rx));
}

fn good_local_oneshot_watch_broadcast() {
    let (_tx1, rx1) = oneshot::channel::<u8>();
    let _m1 = Mutex::new(rx1);
    let (_tx2, rx2) = watch::channel(0u8);
    let _m2 = Mutex::new(rx2);
    let (_tx3, rx3) = broadcast::channel::<u8>(4);
    let _m3 = Mutex::new(rx3);
}
"#;
    let keys = pack_keys(
        src,
        TieredOptions {
            live: true,
            ..Default::default()
        },
    );
    assert!(
        keys.contains("live lib.rs::BadPool::mutex_around_mpsc_receiver"),
        "missing BadPool: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::BadTuple::mutex_around_mpsc_receiver"),
        "missing BadTuple: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::BadNestedTuple::mutex_around_mpsc_receiver"),
        "missing BadNestedTuple: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_local_mpsc::mutex_around_mpsc_receiver"),
        "missing bad_local_mpsc: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_local_sync_channel::mutex_around_mpsc_receiver"),
        "missing bad_local_sync_channel: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("GoodNonMpsc")),
        "oneshot/watch/broadcast struct fields must not trigger: {keys:?}"
    );
    assert!(
        !keys
            .iter()
            .any(|k| k.contains("good_local_oneshot_watch_broadcast")),
        "oneshot/watch/broadcast local Mutex::new(rx) must not trigger: {keys:?}"
    );
}

#[test]
fn live_catches_mutex_around_renamed_mpsc_module_alias() {
    let src = r#"
use std::sync::{Arc, Mutex, mpsc as chan};
use tokio::sync::mpsc as mq;
use tokio::sync::oneshot as os;

struct AliasedStruct {
    inbox: Arc<Mutex<chan::Receiver<u64>>>,
}

struct AliasedTokioStruct {
    inbox: Mutex<mq::UnboundedReceiver<u8>>,
}

struct AliasedOneshotOk {
    done: Mutex<os::Receiver<u8>>,
}

fn bad_aliased_mpsc_local() {
    let (_tx, rx) = chan::channel::<u64>();
    let _guard = Arc::new(Mutex::new(rx));
}

fn bad_aliased_sync_channel_local() {
    let (_tx, rx) = chan::sync_channel::<u64>(4);
    let _guard = Mutex::new(rx);
}

fn bad_aliased_reimported_mpsc_glob() {
    use chan::*;
    let (_tx, rx) = channel::<u64>();
    let _guard = Mutex::new(rx);
}

fn good_aliased_oneshot_local() {
    let (_tx, rx) = os::channel::<u8>();
    let _guard = Mutex::new(rx);
}
"#;
    let keys = pack_keys(
        src,
        TieredOptions {
            live: true,
            ..Default::default()
        },
    );
    assert!(
        keys.contains("live lib.rs::AliasedStruct::mutex_around_mpsc_receiver"),
        "renamed mpsc struct field must be caught: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::AliasedTokioStruct::mutex_around_mpsc_receiver"),
        "renamed tokio mpsc struct field must be caught: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_aliased_mpsc_local::mutex_around_mpsc_receiver"),
        "Mutex::new(rx) from renamed `use std::sync::mpsc as chan` must be caught: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_aliased_sync_channel_local::mutex_around_mpsc_receiver"),
        "Mutex::new(rx) from chan::sync_channel must be caught: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_aliased_reimported_mpsc_glob::mutex_around_mpsc_receiver"),
        "Mutex::new(rx) from glob import of aliased mpsc module must be caught: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("AliasedOneshotOk")),
        "aliased oneshot struct must not trigger: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("good_aliased_oneshot_local")),
        "aliased oneshot local must not trigger: {keys:?}"
    );
}

#[test]
fn live_catches_mutex_around_mpsc_self_rename_alias() {
    let src = r#"
use std::sync::{Arc, Mutex};
use std::sync::mpsc::{self as chan};
use tokio::sync::oneshot::{self as os};

struct SelfAliasedStruct {
    inbox: Arc<Mutex<chan::Receiver<u64>>>,
}

struct SelfAliasedOneshotOk {
    done: Mutex<os::Receiver<u8>>,
}

fn bad_self_aliased_mpsc_local() {
    let (_tx, rx) = chan::channel::<u64>();
    let _guard = Arc::new(Mutex::new(rx));
}

fn good_self_aliased_oneshot_local() {
    let (_tx, rx) = os::channel::<u8>();
    let _guard = Mutex::new(rx);
}
"#;
    let keys = pack_keys(
        src,
        TieredOptions {
            live: true,
            ..Default::default()
        },
    );
    assert!(
        keys.contains("live lib.rs::SelfAliasedStruct::mutex_around_mpsc_receiver"),
        "mpsc::{{self as chan}} struct field must be caught: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_self_aliased_mpsc_local::mutex_around_mpsc_receiver"),
        "mpsc::{{self as chan}} chan::channel() local must be caught: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("SelfAliasedOneshotOk")),
        "oneshot::{{self as os}} struct must not trigger: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("good_self_aliased_oneshot_local")),
        "oneshot::{{self as os}} local must not trigger: {keys:?}"
    );
}

#[test]
fn live_catches_spawn_in_loop_only_on_execution() {
    let src = r#"
use std::process::Command;

fn bad_chained_spawn(pids: &[u32]) {
    for pid in pids {
        let _ = Command::new("ps")
            .arg("-o")
            .arg(pid.to_string())
            .spawn();
    }
}

fn bad_local_output(items: &[&str]) {
    for item in items {
        let mut cmd = std::process::Command::new("echo");
        cmd.arg(item);
        let _ = cmd.output();
    }
}

fn bad_while_status(mut n: usize) {
    while n > 0 {
        let _ = tokio::process::Command::new("true").status();
        n -= 1;
    }
}

fn good_builder_only_in_loop(items: &[&str]) -> Vec<Command> {
    let mut cmds = Vec::new();
    for item in items {
        let mut cmd = Command::new("echo");
        cmd.arg(item);
        cmds.push(cmd);
    }
    cmds
}

fn good_unrelated_methods_in_loop(items: &[FakeResp]) {
    for item in items {
        let _ = item.status();
        let _ = item.output();
    }
}

fn good_spawn_outside_loop() {
    let _ = Command::new("ps").output();
}
"#;
    let keys = pack_keys(
        src,
        TieredOptions {
            live: true,
            ..Default::default()
        },
    );
    assert!(
        keys.contains("live lib.rs::bad_chained_spawn::spawn_in_loop"),
        "chained Command::new().spawn() in loop must be caught: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_local_output::spawn_in_loop"),
        "local Command::output() in loop must be caught: {keys:?}"
    );
    assert!(
        keys.contains("live lib.rs::bad_while_status::spawn_in_loop"),
        "tokio Command::status() in while loop must be caught: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("good_builder_only_in_loop")),
        "Command::new without execution must not trigger: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("good_unrelated_methods_in_loop")),
        "unrelated .status()/.output() must not trigger: {keys:?}"
    );
    assert!(
        !keys.iter().any(|k| k.contains("good_spawn_outside_loop")),
        "Command execution outside loop must not trigger: {keys:?}"
    );
}

#[test]
fn unpadded_shared_atomic_requires_128_byte_cache_line_pad() {
    let src = r#"
use std::sync::atomic::AtomicU64;

#[repr(C)]
struct Underpadded64 {
    a: AtomicU64,
    _pad: [u8; 64],
    b: AtomicU64,
}

#[repr(C)]
struct Padded128 {
    a: AtomicU64,
    _pad: [u8; 128],
    b: AtomicU64,
}
"#;
    let parsed = syn::parse_file(src).unwrap();
    let findings = audit_hot_file("demo_hot", "src/lib.rs", &parsed);
    let pairs: BTreeSet<(String, String)> = findings
        .iter()
        .map(|f| (f.item.clone(), f.rule.to_string()))
        .collect();
    assert!(
        pairs.contains(&("Underpadded64".into(), "unpadded_shared_atomic".into())),
        "64-byte pad is insufficient on 128-byte cache lines: {pairs:?}"
    );
    assert!(
        !pairs.contains(&("Padded128".into(), "unpadded_shared_atomic".into())),
        "128-byte pad separates adjacent atomics cleanly: {pairs:?}"
    );
}

#[test]
fn live_blocking_in_async_flags_sync_os_calls_and_allows_offload_and_async_apis() {
    let src = r#"
pub async fn bad_sleep() {
    std::thread::sleep(std::time::Duration::from_millis(5));
}

pub async fn bad_fs() -> std::io::Result<String> {
    std::fs::read_to_string("a.txt")
}

pub fn sync_with_async_block() -> impl std::future::Future<Output = ()> {
    async {
        let _ = std::net::TcpStream::connect("127.0.0.1:80");
    }
}

pub async fn ok_offloaded() {
    let _ = tokio::task::spawn_blocking(|| {
        std::thread::sleep(std::time::Duration::from_millis(5));
        let _ = std::fs::read_to_string("a.txt");
    });
}

pub async fn ok_async_apis() {
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let _ = tokio::fs::read_to_string("a.txt").await;
}

pub fn ok_sync_fn() {
    std::thread::sleep(std::time::Duration::from_millis(5));
    let _ = std::fs::read_to_string("a.txt");
}

#[test]
fn ok_test_async_block() {
    let _ = async {
        std::thread::sleep(std::time::Duration::from_millis(1));
    };
}
"#;
    let live = TieredOptions {
        live: true,
        ..Default::default()
    };
    assert_eq!(
        pack_keys(src, live),
        BTreeSet::from([
            "live lib.rs::bad_sleep::blocking_in_async".into(),
            "live lib.rs::bad_fs::blocking_in_async".into(),
            "live lib.rs::sync_with_async_block::blocking_in_async".into(),
        ])
    );

    let ws = WorkspaceTiers {
        disable: BTreeSet::from(["blocking_in_async".into()]),
        ..Default::default()
    };
    let toggles = EffectiveToggles::for_crate(&ws, &CrateMeta::default());
    assert!(!toggles.keep_tiered_key(
        "live lib.rs::bad_fs::blocking_in_async",
        false,
        false,
        true,
        false
    ));
}

#[test]
fn glob_match_supports_double_star_single_star_question_and_stays_linear() {
    assert!(glob_match("examples/**", "examples/src/lib.rs"));
    assert!(glob_match("examples/**", "examples"));
    assert!(!glob_match("examples/**", "examples2/src/lib.rs"));

    assert!(glob_match("crates/core-*/**", "crates/core-math/src/lib.rs"));
    assert!(!glob_match("crates/core-*/**", "crates/cli/src/lib.rs"));

    assert!(glob_match("crates/*/benches/**", "crates/foo/benches/b.rs"));
    assert!(!glob_match(
        "crates/*/benches/**",
        "crates/foo/bar/benches/b.rs"
    ));

    assert!(glob_match("**/*.rs", "lib.rs"));
    assert!(glob_match("**/*.rs", "a/b/c.rs"));
    assert!(!glob_match("**/*.rs", "a/b/c.toml"));

    assert!(glob_match("crates/foo/src/a?c.rs", "crates\\foo\\src\\abc.rs"));
    assert!(!glob_match("crates/foo/src/a?c.rs", "crates/foo/src/ab/c.rs"));

    // Literal `*` in filename must still match wildcard `*` cleanly.
    assert!(glob_match("*", "*abc"));

    // Pathological backtracking bait must finish immediately in O(|pattern| * |path|).
    let long = "a".repeat(64);
    assert!(!glob_match("*a*a*a*a*a*a*a*a*b", &long));
}

#[test]
fn workspace_exclude_and_paths_glob_overrides_respect_order_and_core_invariant() {
    let toml = r#"
[workspace.metadata.carnage]
packs = ["fast", "safe", "live", "verify"]
disable = ["core::long_fn"]
exclude = [
    "examples/**",
    "xtask/**",
]

[workspace.metadata.carnage.paths."crates/core-*/**"]
hot = true
enable = ["test_impure", "long_fn"]

[workspace.metadata.carnage.paths."crates/cli/**"]
allow_io = true
disable = ["test_impure", "core::long_fn"]

[workspace.metadata.carnage.paths.'crates/legacy/**']
packs = ["fast"]

[workspace.metadata.carnage.paths.'bad'.'nested']
hot = true
"#;
    let ws = parse_workspace_tiers(toml);
    assert!(ws.is_excluded("examples/src/lib.rs"));
    assert!(ws.is_excluded("xtask/src/main.rs"));
    assert!(!ws.is_excluded("crates/core-math/src/lib.rs"));
    assert_eq!(ws.paths.len(), 3);

    // Core glob enables hot + test_impure and bare `long_fn` overrides workspace `core::long_fn`.
    let (core_ws, core_meta) = ws.resolve_for_file("crates/core-math/src/lib.rs", &CrateMeta::default());
    assert!(core_meta.hot);
    assert!(core_ws.enable.contains("test_impure"));
    assert!(core_ws.enable.contains("long_fn"));
    assert!(!core_ws.disable.contains("core::long_fn"));
    assert!(core_ws.safe && core_ws.verify);

    // Explicit crate `hot = false` / `allow_io = false` MUST override workspace path grants.
    let explicit_false = parse_crate_meta("[package.metadata.carnage]\nhot = false\nallow_io = false\n");
    let (_, core_opt_out) = ws.resolve_for_file("crates/core-math/src/lib.rs", &explicit_false);
    assert!(!core_opt_out.hot);
    let (_, cli_opt_out) = ws.resolve_for_file("crates/cli/src/main.rs", &explicit_false);
    assert!(cli_opt_out.allow_io.is_none());

    // CLI glob enables allow_io and disables test_impure + core::long_fn.
    let (cli_ws, cli_meta) = ws.resolve_for_file("crates/cli/src/main.rs", &CrateMeta::default());
    assert!(cli_meta.allow_io.is_all());
    assert!(cli_ws.disable.contains("test_impure"));
    assert!(cli_ws.disable.contains("core::long_fn"));

    // Legacy glob switches packs to ["fast"] only.
    let (leg_ws, _) = ws.resolve_for_file("crates/legacy/src/lib.rs", &CrateMeta::default());
    assert!(leg_ws.fast);
    assert!(!leg_ws.safe && !leg_ws.live && !leg_ws.verify);

    // Explicit `core = true` crate MUST reject `allow_io` / `allow_ffi` path overrides.
    let strict_core = parse_crate_meta("[package.metadata.carnage]\ncore = true\n");
    let (_, strict_meta) = ws.resolve_for_file("crates/cli/src/lib.rs", &strict_core);
    assert!(strict_meta.tcb);
    assert!(strict_meta.allow_io.is_none());
    assert!(!strict_meta.file_allows_io("src/lib.rs"));
}
