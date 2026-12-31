//! Deterministic fuzzing and differential property verification suite for `CGR1`.
//!
//! Runs 11,000+ zero-dependency deterministic cases verifying:
//! 1. Wire decoder (`from_bytes`, `from_source`, `load_shard`) never panics or OOMs on hostile input.
//! 2. ELF64, Mach-O 64, `ar`, and Rust legacy/v0 demangler never panic on malformed bytes/UTF-8.
//! 3. `evaluate_cgr1` matches an independent brute-force oracle across 1,000 random workspaces
//!    while proving seek-only lazy shard reads never touch shards outside the reverse closure.
//! 4. `contract_workspace_shards` preserves exact reachability equivalence across 1,000 random graphs.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use carnage::cgr1::{
    CGR1_MAGIC, Cgr1Archive, Cgr1ByteSource, Cgr1Decision, Cgr1DiffEntry, Cgr1Directory,
    Cgr1EditSummary, Cgr1EvalRequest, Cgr1InputRole, Cgr1Node, Cgr1Shard, Cgr1TargetKind,
    Cgr1UnitDir, Csr, NODE_FLAG_BOUNDARY, NODE_FLAG_COLLAPSED_SECTION, NODE_FLAG_INIT_ROOT,
    NODE_FLAG_TEST, NODE_FLAG_VTABLE_DATA, UNIT_FLAG_BOUNDARY, UNIT_FLAG_INCOMPLETE,
    UNIT_FLAG_SHARED_SECTION, blake3_bridge_id, compare_shadow_prediction,
    contract_workspace_shards, crc32_ieee, demangle_rust_path, encode_cgr1_archive, evaluate_cgr1,
    parse_object_or_archive,
};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn gen_bool(&mut self, pct: usize) -> bool {
        self.gen_range(100) < pct
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }
}

/// Tracking seek-only byte source that records every `(offset, len)` read to prove zero over-reads.
struct TrackingSource {
    raw: Vec<u8>,
    reads: Arc<Mutex<Vec<(u64, usize)>>>,
}

impl Cgr1ByteSource for TrackingSource {
    fn total_len(&self) -> u64 {
        self.raw.len() as u64
    }

    fn read_exact_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        self.reads.lock().unwrap().push((offset, len));
        let start = usize::try_from(offset).map_err(|_| "offset overflow".to_string())?;
        let end = start.checked_add(len).ok_or("range overflow")?;
        if end > self.raw.len() {
            return Err("out of bounds".into());
        }
        Ok(self.raw[start..end].to_vec())
    }
}

fn build_seed_archive() -> Vec<u8> {
    let dir = Cgr1Directory {
        units: vec![
            Cgr1UnitDir {
                unit_key: "a:lib".into(),
                crate_name: "a".into(),
                target_kind: Cgr1TargetKind::Lib,
                target_name: "a".into(),
                flags: 0,
                inputs: vec![("a/src/lib.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0; 32],
            },
            Cgr1UnitDir {
                unit_key: "b:test:it".into(),
                crate_name: "b".into(),
                target_kind: Cgr1TargetKind::Integration,
                target_name: "it".into(),
                flags: 0,
                inputs: vec![("b/tests/it.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0; 32],
            },
        ],
        unit_rdeps: Csr::from_adj(&[vec![1], vec![]]),
        all_inputs: vec!["a/src/lib.rs".into(), "b/tests/it.rs".into()],
        input_to_units: Csr::from_adj(&[vec![0], vec![1]]),
        bin_to_consumers: Vec::new(),
        feature_unification_unsafe: false,
    };
    let shards = vec![
        Cgr1Shard {
            unit_key: "a:lib".into(),
            unit_complete: true,
            nodes: vec![
                Cgr1Node {
                    sym_key: String::new(),
                    demangled_path: "a::leaf".into(),
                    bridge_id: blake3_bridge_id("_ZN1a4leafE"),
                    flags: 0,
                    test_name: String::new(),
                },
                Cgr1Node {
                    sym_key: String::new(),
                    demangled_path: "a::tests::t_unit".into(),
                    bridge_id: [0; 16],
                    flags: NODE_FLAG_TEST,
                    test_name: "tests::t_unit".into(),
                },
            ],
            rev_edges: Csr::from_adj(&[vec![1], vec![]]),
            listed_tests: vec!["tests::t_unit".into()],
        },
        Cgr1Shard {
            unit_key: "b:test:it".into(),
            unit_complete: true,
            nodes: vec![
                Cgr1Node {
                    sym_key: String::new(),
                    demangled_path: "a::leaf".into(),
                    bridge_id: blake3_bridge_id("_ZN1a4leafE"),
                    flags: 0,
                    test_name: String::new(),
                },
                Cgr1Node {
                    sym_key: String::new(),
                    demangled_path: "it::t_integ".into(),
                    bridge_id: [0; 16],
                    flags: NODE_FLAG_TEST,
                    test_name: "t_integ".into(),
                },
            ],
            rev_edges: Csr::from_adj(&[vec![1], vec![]]),
            listed_tests: vec!["t_integ".into()],
        },
    ];
    encode_cgr1_archive("deadbeef", [9u8; 32], dir, &shards).unwrap()
}

#[test]
fn fuzz_01_wire_archive_and_shard_decoder_never_panics_or_ooms() {
    let mut rng = Rng::new(0xC681_F001);
    let valid = build_seed_archive();

    // 1. Standard IEEE 802.3 CRC32 check vector (`"123456789"` == `0xCBF4_3926`).
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

    // 1b. Decompression-bomb locks: both indexed `test_name` cloning (1.3 MiB -> 64 GiB)
    //     and front-coded prefix cloning MUST be rejected before allocating past 64 MiB!
    {
        let mut bomb = vec![0, 0, 0, 0, 1, 1, 0, 128, 128, 64];
        bomb.extend(vec![b'a'; 1 << 20]);
        bomb.extend([128, 128, 4]);
        for _ in 0..65536 {
            bomb.extend([33, 0, 0, 0]);
        }
        bomb.extend(vec![0; 65537]);
        let crc = crc32_ieee(&bomb);
        let h = *blake3::hash(&bomb).as_bytes();
        assert!(
            carnage::cgr1::wire::decode_shard(&bomb, crc, &h).is_err(),
            "indexed test_name decompression bomb MUST be rejected!"
        );
    }
    {
        // Front-coded prefix bomb: 1 MiB first node demangled_path repeated 100x via shared prefix.
        let mut bomb = vec![0, 0, 0, 0, 1, 0, 100]; // empty unit_key, complete=1, 0 listed, 100 nodes
        bomb.push(0); // hdr=0
        bomb.extend([0, 128, 128, 64]); // shared=0, suffix_len=1MiB
        bomb.extend(vec![b'b'; 1 << 20]);
        for _ in 1..100 {
            bomb.push(0); // hdr=0
            bomb.extend([128, 128, 64, 0]); // shared=1MiB, suffix_len=0
        }
        bomb.extend(vec![0; 101]);
        let crc = crc32_ieee(&bomb);
        let h = *blake3::hash(&bomb).as_bytes();
        assert!(
            carnage::cgr1::wire::decode_shard(&bomb, crc, &h).is_err(),
            "front-coded prefix decompression bomb MUST be rejected!"
        );
    }

    // 2. 1,500 random mutations of a valid archive (bit flips, truncations, u32::MAX length bombs).
    for case in 0..1500usize {
        let mut buf = valid.clone();
        match case % 5 {
            0 => {
                // Single-bit flip anywhere in header/dir/shards: MUST fail either open or load_shard.
                let byte_idx = rng.gen_range(buf.len());
                let bit = 1u8 << rng.gen_range(8);
                buf[byte_idx] ^= bit;
                let any_err = match Cgr1Archive::from_bytes(buf) {
                    Err(_) => true,
                    Ok(mut arch) => (0..arch.dir.units.len())
                        .any(|u| arch.load_shard(u as u32).is_err()),
                };
                assert!(any_err, "bit flip at byte {byte_idx} went undetected!");
            }
            1 => {
                // Truncate at random offset.
                let cut = rng.gen_range(buf.len());
                buf.truncate(cut);
                if let Ok(mut arch) = Cgr1Archive::from_bytes(buf) {
                    for u in 0..arch.dir.units.len() {
                        let _ = arch.load_shard(u as u32);
                    }
                }
            }
            2 => {
                // Inject u32::MAX length/count bomb at random offset.
                if buf.len() >= 8 {
                    let pos = rng.gen_range(buf.len() - 4);
                    buf[pos..pos + 4].copy_from_slice(&u32::MAX.to_le_bytes());
                }
                if let Ok(mut arch) = Cgr1Archive::from_bytes(buf) {
                    for u in 0..arch.dir.units.len() {
                        let _ = arch.load_shard(u as u32);
                    }
                }
            }
            3 => {
                // Multi-byte random smash.
                for _ in 0..rng.gen_range(16) + 1 {
                    let idx = rng.gen_range(buf.len());
                    buf[idx] = rng.gen_range(256) as u8;
                }
                if let Ok(mut arch) = Cgr1Archive::from_bytes(buf) {
                    for u in 0..arch.dir.units.len() {
                        let _ = arch.load_shard(u as u32);
                    }
                }
            }
            _ => {
                // Pure random bytes with CGR1 magic prefix.
                let len = rng.gen_range(512);
                let mut raw = vec![0u8; len];
                rng.fill_bytes(&mut raw);
                if raw.len() >= 4 {
                    raw[..4].copy_from_slice(CGR1_MAGIC);
                }
                let _ = Cgr1Archive::from_bytes(raw);
            }
        }
    }

    // 3. 200 randomized round-trip encode/decode checks (UTF-8 multi-byte front coding + unsorted CSR).
    for case in 0..200usize {
        let n_nodes = rng.gen_range(25) + 1;
        let mut listed = BTreeSet::new();
        for t in 0..rng.gen_range(8) {
            listed.insert(format!("mod_{}::t_{t}", rng.gen_range(3)));
        }
        let listed_vec: Vec<String> = listed.into_iter().collect();
        let mut nodes = Vec::with_capacity(n_nodes);
        for i in 0..n_nodes {
            let demangled = match i % 4 {
                0 => format!("pkg::mod_{}::fn_{i}", i / 3),
                1 => format!("pkg::üñîçødé::fn_{i}"),
                2 => String::new(),
                _ => format!("pkg::mod_0::nested::item_{i}"),
            };
            let sym_key = if demangled.is_empty() && rng.gen_bool(50) {
                format!("raw_c_sym_{i}")
            } else {
                String::new()
            };
            let bridge_id = if rng.gen_bool(30) {
                blake3_bridge_id(&format!("bridge_{case}_{i}"))
            } else {
                [0u8; 16]
            };
            let mut flags = 0u32;
            let mut test_name = String::new();
            if rng.gen_bool(25) {
                flags |= NODE_FLAG_TEST;
                if !listed_vec.is_empty() && rng.gen_bool(80) {
                    test_name = listed_vec[rng.gen_range(listed_vec.len())].clone();
                } else {
                    test_name = format!("unlisted_t_{i}");
                }
            }
            if rng.gen_bool(10) {
                flags |= NODE_FLAG_VTABLE_DATA;
            }
            nodes.push(Cgr1Node {
                sym_key,
                demangled_path: demangled,
                bridge_id,
                flags,
                test_name,
            });
        }
        let mut adj = vec![Vec::new(); n_nodes];
        for row in &mut adj {
            for _ in 0..rng.gen_range(5) {
                row.push(rng.gen_range(n_nodes) as u32);
            }
            // Exercise both sorted (delta) and unsorted (raw varint) CSR wire modes.
            if case % 2 == 0 {
                row.sort_unstable();
                row.dedup();
            }
        }
        let shard = Cgr1Shard {
            unit_key: "u:lib".into(),
            unit_complete: rng.gen_bool(80),
            nodes,
            rev_edges: Csr::from_adj(&adj),
            listed_tests: listed_vec,
        };
        let dir = Cgr1Directory {
            units: vec![Cgr1UnitDir {
                unit_key: "u:lib".into(),
                crate_name: "u".into(),
                target_kind: Cgr1TargetKind::Lib,
                target_name: "u".into(),
                flags: 0,
                inputs: vec![("src/lib.rs".into(), Cgr1InputRole::Source)],
                shard_offset: 0,
                shard_len: 0,
                shard_crc: 0,
                shard_blake3: [0; 32],
            }],
            unit_rdeps: Csr::from_adj(&[vec![]]),
            all_inputs: vec!["src/lib.rs".into()],
            input_to_units: Csr::from_adj(&[vec![0]]),
            bin_to_consumers: Vec::new(),
            feature_unification_unsafe: false,
        };
        let raw = encode_cgr1_archive("sha1", [3u8; 32], dir, std::slice::from_ref(&shard)).unwrap();
        let mut arch = Cgr1Archive::from_bytes(raw).unwrap();
        let decoded = arch.load_shard(0).unwrap();
        assert_eq!(decoded, &shard, "round-trip mismatch at case {case}");
    }
}

#[test]
fn fuzz_02_elf64_macho64_ar_and_demangler_never_panic() {
    let mut rng = Rng::new(0xC681_F002);

    // 1. 4,500 hostile ELF64 / Mach-O 64 / `ar` inputs.
    for case in 0..4500usize {
        let len = rng.gen_range(512);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        match case % 3 {
            0 if buf.len() >= 16 => {
                // ELF64 LE magic
                buf[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
            }
            1 if buf.len() >= 16 => {
                // Mach-O 64 LE magic
                buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
            }
            2 if buf.len() >= 16 => {
                // Unix `ar` archive magic
                buf[0..8].copy_from_slice(b"!<arch>\n");
            }
            _ => {}
        }
        let _ = parse_object_or_archive(&buf);
    }

    // 2. 2,000 random / malformed legacy `_ZN` and v0 `_R` symbol strings (including `B<n>_` backrefs).
    let alphabet: &[u8] = b"_ZNRE0123456789abcdefCsNvMnCuXYIBGLK$LP$.:<>!@#\xC3\xA9";
    for case in 0..2000usize {
        let len = rng.gen_range(128);
        let mut s = String::new();
        match case % 4 {
            0 => s.push_str("_ZN"),
            1 => s.push_str("_R"),
            2 => s.push_str("__RNvMs0_"),
            _ => {}
        }
        for _ in 0..len {
            let b = alphabet[rng.gen_range(alphabet.len())];
            if b < 0x80 {
                s.push(b as char);
            } else {
                s.push('é');
            }
        }
        let _ = demangle_rust_path(&s);
    }
}

struct RandomWorkspace {
    dir: Cgr1Directory,
    shards: Vec<Cgr1Shard>,
    ws_idents: BTreeSet<String>,
    /// Ground-truth `(unit_id, node_id, edited_symbol_name, file_path)` tuples for workspace functions.
    editable_fns: Vec<(usize, usize, String, String)>,
}

fn generate_random_workspace(rng: &mut Rng, with_third_party_chains: bool) -> RandomWorkspace {
    let n_units = rng.gen_range(5) + 3; // 3..7 units
    let mut ws_idents = BTreeSet::new();
    let mut units = Vec::with_capacity(n_units);
    let mut unit_rdeps_adj = vec![Vec::new(); n_units];
    let mut input_map: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    let mut bin_consumers: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();

    for uid in 0..n_units {
        let cname = format!("crate_{uid}");
        ws_idents.insert(cname.clone());
        let (kind, tname, ukey) = match uid % 4 {
            0 => (Cgr1TargetKind::Lib, cname.clone(), format!("{cname}:lib")),
            1 => (Cgr1TargetKind::Integration, format!("it_{uid}"), format!("{cname}:test:it_{uid}")),
            2 => (Cgr1TargetKind::Bin, format!("bin_{uid}"), format!("{cname}:bin:bin_{uid}")),
            _ => (Cgr1TargetKind::CustomHarness, format!("cust_{uid}"), format!("{cname}:test:cust_{uid}")),
        };
        let src_path = format!("crates/{cname}/src/lib.rs");
        let mut inputs = vec![(src_path.clone(), Cgr1InputRole::Source)];
        input_map.entry(src_path).or_default().insert(uid as u32);
        if rng.gen_bool(15) {
            let data_path = format!("crates/{cname}/src/data.txt");
            inputs.push((data_path.clone(), Cgr1InputRole::IncludedData));
            input_map.entry(data_path).or_default().insert(uid as u32);
        }
        let mut flags = 0u32;
        if kind == Cgr1TargetKind::CustomHarness || rng.gen_bool(12) {
            flags |= UNIT_FLAG_INCOMPLETE;
        }
        if rng.gen_bool(8) {
            flags |= UNIT_FLAG_SHARED_SECTION;
        }
        if rng.gen_bool(8) {
            flags |= UNIT_FLAG_BOUNDARY;
        }
        units.push(Cgr1UnitDir {
            unit_key: ukey,
            crate_name: cname,
            target_kind: kind,
            target_name: tname,
            flags,
            inputs,
            shard_offset: 0,
            shard_len: 0,
            shard_crc: 0,
            shard_blake3: [0; 32],
        });
    }

    // Random DAG unit_rdeps (edges go only from lower uid -> higher uid).
    for (u, row) in unit_rdeps_adj.iter_mut().enumerate().take(n_units) {
        for v in (u + 1)..n_units {
            if rng.gen_bool(35) {
                row.push(v as u32);
            }
        }
    }
    for u in 0..n_units {
        if units[u].target_kind == Cgr1TargetKind::Bin {
            for v in (u + 1)..n_units {
                if units[v].target_kind != Cgr1TargetKind::Bin && rng.gen_bool(40) {
                    bin_consumers
                        .entry(units[u].target_name.clone())
                        .or_default()
                        .insert(v as u32);
                }
            }
        }
    }

    // Pre-generate shared cross-unit bridge symbol names.
    let shared_syms: Vec<String> = (0..4).map(|k| format!("_ZN6shared4sym_{k}E")).collect();

    let mut shards = Vec::with_capacity(n_units);
    let mut editable_fns = Vec::new();
    for (uid, u) in units.iter().enumerate() {
        let mut nodes = Vec::new();
        let mut listed = BTreeSet::new();
        let n_ws_fns = rng.gen_range(4) + 2;
        let mut used_shared = BTreeSet::new();
        for f in 0..n_ws_fns {
            let demangled = format!("{}::fn_{f}", u.crate_name);
            let sym_key = format!("_ZN7{}_fn_{f}E", u.crate_name);
            let sym_key_eff = if rng.gen_bool(25) {
                let cand = rng.gen_range(shared_syms.len());
                if used_shared.insert(cand) {
                    shared_syms[cand].clone()
                } else {
                    sym_key
                }
            } else {
                sym_key
            };
            editable_fns.push((uid, nodes.len(), demangled.clone(), u.inputs[0].0.clone()));
            nodes.push(Cgr1Node {
                sym_key: sym_key_eff,
                demangled_path: demangled,
                bridge_id: [0; 16],
                flags: 0,
                test_name: String::new(),
            });
        }
        // Optional `#[no_mangle]` raw symbol.
        if rng.gen_bool(20) {
            let raw_name = format!("c_hook_{uid}");
            editable_fns.push((uid, nodes.len(), raw_name.clone(), u.inputs[0].0.clone()));
            nodes.push(Cgr1Node {
                sym_key: raw_name,
                demangled_path: String::new(),
                bridge_id: [0; 16],
                flags: 0,
                test_name: String::new(),
            });
        }
        // Optional unpinned third-party / stdlib / vtable interior nodes.
        if with_third_party_chains {
            let n_ext = rng.gen_range(10) + 4;
            for e in 0..n_ext {
                let is_vtable = e % 3 == 0;
                nodes.push(Cgr1Node {
                    sym_key: if is_vtable {
                        format!("$const:vtable_{uid}_{e}")
                    } else {
                        format!("_ZN3std6helper_{uid}_{e}E")
                    },
                    demangled_path: if is_vtable {
                        String::new()
                    } else {
                        format!("std::vec::helper_{uid}_{e}")
                    },
                    bridge_id: [0; 16],
                    flags: if is_vtable { NODE_FLAG_VTABLE_DATA } else { 0 },
                    test_name: String::new(),
                });
            }
        }
        // Add 2..4 tests (for runnable test units).
        if u.target_kind == Cgr1TargetKind::Lib || u.target_kind == Cgr1TargetKind::Integration {
            let n_tests = rng.gen_range(3) + 1;
            for t in 0..n_tests {
                let tname = format!("tests::t_{uid}_{t}");
                listed.insert(tname.clone());
                nodes.push(Cgr1Node {
                    sym_key: format!("_ZN7{}_t_{t}E", u.crate_name),
                    demangled_path: format!("{}::{tname}", u.crate_name),
                    bridge_id: [0; 16],
                    flags: NODE_FLAG_TEST,
                    test_name: tname,
                });
            }
        }
        // Optional special flag node (`INIT_ROOT` / `BOUNDARY` / `COLLAPSED_SECTION`).
        if rng.gen_bool(20) {
            let special = match rng.gen_range(3) {
                0 => NODE_FLAG_INIT_ROOT,
                1 => NODE_FLAG_BOUNDARY,
                _ => NODE_FLAG_COLLAPSED_SECTION,
            };
            nodes.push(Cgr1Node {
                sym_key: format!("_ZN7{}_ctorE", u.crate_name),
                demangled_path: format!("{}::ctor", u.crate_name),
                bridge_id: [0; 16],
                flags: special,
                test_name: String::new(),
            });
        }
        let nn = nodes.len();
        let mut adj = vec![Vec::new(); nn];
        for (i, row) in adj.iter_mut().enumerate() {
            let deg = rng.gen_range(4);
            for _ in 0..deg {
                let dst = rng.gen_range(nn);
                if dst != i {
                    row.push(dst as u32);
                }
            }
            row.sort_unstable();
            row.dedup();
        }
        shards.push(Cgr1Shard {
            unit_key: u.unit_key.clone(),
            unit_complete: (u.flags & UNIT_FLAG_INCOMPLETE) == 0,
            nodes,
            rev_edges: Csr::from_adj(&adj),
            listed_tests: listed.into_iter().collect(),
        });
    }

    let all_inputs: Vec<String> = input_map.keys().cloned().collect();
    let input_adj: Vec<Vec<u32>> = input_map
        .into_values()
        .map(|s| s.into_iter().collect())
        .collect();
    let bin_to_consumers: Vec<(String, Vec<u32>)> = bin_consumers
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    let dir = Cgr1Directory {
        units,
        unit_rdeps: Csr::from_adj(&unit_rdeps_adj),
        all_inputs,
        input_to_units: Csr::from_adj(&input_adj),
        bin_to_consumers,
        feature_unification_unsafe: false,
    };
    RandomWorkspace {
        dir,
        shards,
        ws_idents,
        editable_fns,
    }
}

/// Independent brute-force ground-truth reachability oracle over all units and symbols.
fn brute_force_reachable_tests(
    dir: &Cgr1Directory,
    shards: &[Cgr1Shard],
    seed_uid: usize,
    seed_nid: usize,
) -> Vec<String> {
    // 1. Compute unit closure reachable from `seed_uid`.
    let mut closure = BTreeSet::from([seed_uid as u32]);
    let mut uq = VecDeque::from([seed_uid as u32]);
    while let Some(u) = uq.pop_front() {
        for &r in dir.unit_rdeps.neighbors(u as usize) {
            if closure.insert(r) {
                uq.push_back(r);
            }
        }
        let ud = &dir.units[u as usize];
        if ud.target_kind == Cgr1TargetKind::Bin {
            for &c in dir.consumers_for_bin(&ud.target_name) {
                if closure.insert(c) {
                    uq.push_back(c);
                }
            }
        }
    }

    // 2. Build bridge map across closure shards.
    let mut by_sym: BTreeMap<[u8; 16], Vec<(usize, usize)>> = BTreeMap::new();
    for &u in &closure {
        for (ni, n) in shards[u as usize].nodes.iter().enumerate() {
            let bid = if n.bridge_id != [0; 16] {
                Some(n.bridge_id)
            } else if !n.sym_key.is_empty() {
                Some(blake3_bridge_id(&n.sym_key))
            } else {
                None
            };
            if let Some(b) = bid {
                by_sym.entry(b).or_default().push((u as usize, ni));
            }
        }
    }

    // 3. Reverse BFS from `(seed_uid, seed_nid)`.
    let mut visited = BTreeSet::from([(seed_uid, seed_nid)]);
    let mut q = VecDeque::from([(seed_uid, seed_nid)]);
    let mut tests = BTreeSet::new();
    while let Some((u, n)) = q.pop_front() {
        let node = &shards[u].nodes[n];
        let ud = &dir.units[u];
        if (node.flags & NODE_FLAG_TEST) != 0 && !node.test_name.is_empty() {
            let lbl = match ud.target_kind {
                Cgr1TargetKind::Lib => format!("test:{}:lib::{}", ud.crate_name, node.test_name),
                Cgr1TargetKind::Integration => {
                    format!("test:{}:{}::{}", ud.crate_name, ud.target_name, node.test_name)
                }
                Cgr1TargetKind::CustomHarness => {
                    format!("test:{}:{}", ud.crate_name, ud.target_name)
                }
                _ => format!("test:{}:all", ud.crate_name),
            };
            tests.insert(lbl);
        }
        for &caller in shards[u].rev_edges.neighbors(n) {
            if visited.insert((u, caller as usize)) {
                q.push_back((u, caller as usize));
            }
        }
        let bid = if node.bridge_id != [0; 16] {
            Some(node.bridge_id)
        } else if !node.sym_key.is_empty() {
            Some(blake3_bridge_id(&node.sym_key))
        } else {
            None
        };
        if let Some(b) = bid
            && let Some(peers) = by_sym.get(&b)
        {
            for &(pu, pn) in peers {
                if visited.insert((pu, pn)) {
                    q.push_back((pu, pn));
                }
            }
        }
    }
    tests.into_iter().collect()
}

#[test]
fn fuzz_03_differential_eval_soundness_oracle_1000_graphs() {
    let mut rng = Rng::new(0xC681_F003);
    let build_digest = [42u8; 32];

    for case in 0..1000usize {
        let ws = generate_random_workspace(&mut rng, true);
        let raw = encode_cgr1_archive("base_sha", build_digest, ws.dir.clone(), &ws.shards)
            .expect("encode random workspace");

        let pick = rng.gen_range(ws.editable_fns.len());
        let (seed_uid, seed_nid, edited_sym, edited_file) = ws.editable_fns[pick].clone();
        let ground_truth = brute_force_reachable_tests(&ws.dir, &ws.shards, seed_uid, seed_nid);

        // Wrap archive in TrackingSource to verify seek-only lazy shard reads!
        let reads = Arc::new(Mutex::new(Vec::new()));
        let src = TrackingSource {
            raw,
            reads: Arc::clone(&reads),
        };
        let mut arch = Cgr1Archive::from_source(Box::new(src)).expect("open tracking archive");

        let req = Cgr1EvalRequest {
            expected_baseline_sha: "base_sha".into(),
            expected_build_digest: build_digest,
            drift_changes: vec![],
            pr_changes: vec![Cgr1DiffEntry {
                status: "M".into(),
                path: edited_file,
            }],
            edit_summary: Cgr1EditSummary {
                body_only_verified: true,
                test_only_verified: false,
                edited_symbols: vec![edited_sym],
                edited_tests: vec![],
                has_opaque_macro_edit: false,
            },
        };
        let eval_res = evaluate_cgr1(&mut arch, &req);
        let shadow = compare_shadow_prediction(&eval_res.decision, &ground_truth);
        assert!(
            shadow.ok,
            "case {case}: CGR1 missed ground-truth failing test(s): {:?}\ndecision={:?}",
            shadow.missed_failures, eval_res.decision
        );

        // Verify seek-only invariant: bytes read NEVER exceed header + dir + loaded closure shards!
        if let Cgr1Decision::Narrow {
            affected_units,
            shards_loaded,
            ..
        } = &eval_res.decision
        {
            assert_eq!(*shards_loaded, affected_units.len());
            let total_bytes_read: usize = reads.lock().unwrap().iter().map(|(_, l)| *l).sum();
            let untouched_bytes: usize = arch
                .dir
                .units
                .iter()
                .filter(|u| !affected_units.contains(&u.unit_key))
                .map(|u| u.shard_len as usize)
                .sum();
            if untouched_bytes > 0 {
                // Header is read twice (12B probe + full header), plus dir + touched shards;
                // must never have read the untouched shards!
                let expected_max = 12
                    + 128
                    + arch.header.dir_len as usize
                    + arch
                        .dir
                        .units
                        .iter()
                        .filter(|u| affected_units.contains(&u.unit_key))
                        .map(|u| u.shard_len as usize)
                        .sum::<usize>();
                assert!(
                    total_bytes_read <= expected_max,
                    "case {case}: seek-only reader over-read {total_bytes_read}B > {expected_max}B"
                );
            }
        }
    }
}

#[test]
fn fuzz_04_graph_contraction_exact_reachability_equivalence_1000_graphs() {
    let mut rng = Rng::new(0xC681_F004);
    let build_digest = [77u8; 32];
    let mut total_nodes_before = 0usize;
    let mut total_nodes_after = 0usize;

    for case in 0..1000usize {
        let ws = generate_random_workspace(&mut rng, true);
        total_nodes_before += ws.shards.iter().map(|s| s.nodes.len()).sum::<usize>();
        let contracted_shards = contract_workspace_shards(ws.shards.clone(), &ws.ws_idents);
        total_nodes_after += contracted_shards.iter().map(|s| s.nodes.len()).sum::<usize>();

        let raw_full = encode_cgr1_archive("s0", build_digest, ws.dir.clone(), &ws.shards)
            .expect("encode full");
        let raw_contracted =
            encode_cgr1_archive("s0", build_digest, ws.dir.clone(), &contracted_shards)
                .expect("encode contracted");

        // Test 3 distinct random edits per workspace (3,000 equivalence checks!).
        for _ in 0..3 {
            let pick = rng.gen_range(ws.editable_fns.len());
            let (_, _, edited_sym, edited_file) = ws.editable_fns[pick].clone();
            let req = Cgr1EvalRequest {
                expected_baseline_sha: "s0".into(),
                expected_build_digest: build_digest,
                drift_changes: vec![],
                pr_changes: vec![Cgr1DiffEntry {
                    status: "M".into(),
                    path: edited_file,
                }],
                edit_summary: Cgr1EditSummary {
                    body_only_verified: true,
                    test_only_verified: false,
                    edited_symbols: vec![edited_sym.clone()],
                    edited_tests: vec![],
                    has_opaque_macro_edit: false,
                },
            };
            let mut a_full = Cgr1Archive::from_bytes(raw_full.clone()).unwrap();
            let mut a_con = Cgr1Archive::from_bytes(raw_contracted.clone()).unwrap();
            let r_full = evaluate_cgr1(&mut a_full, &req);
            let r_con = evaluate_cgr1(&mut a_con, &req);

            let norm = |d: Cgr1Decision| -> Vec<String> {
                match d {
                    Cgr1Decision::Full { .. } => vec!["full".into()],
                    Cgr1Decision::NoTargets => vec![],
                    Cgr1Decision::Narrow { targets, .. }
                    | Cgr1Decision::ScopedUnits { targets, .. } => targets,
                }
            };
            let t_full = norm(r_full.decision);
            let t_con = norm(r_con.decision);
            assert_eq!(
                t_con, t_full,
                "case {case} edit `{edited_sym}`: contracted targets != full targets!"
            );
        }
    }

    assert!(
        total_nodes_after < total_nodes_before / 2,
        "expected >2x node contraction across 1,000 graphs: before={total_nodes_before} after={total_nodes_after}"
    );
}

/// 500 random multi-unit workspaces testing **partial PR shard contraction + splice** equivalence:
/// contracts a random subset of units in isolation (supplying only retained shards' `bridge_id`s),
/// splices them into the base contracted archive, and proves 100% reachability equivalence against
/// the uncontracted full-workspace oracle (regression lock for Gap #10).
#[test]
fn fuzz_05_partial_splice_contraction_equivalence() {
    let mut rng = Rng::new(0x5B11_CE50_C0DE_1234);
    let build_digest = [88u8; 32];

    for case in 0..500usize {
        let ws = generate_random_workspace(&mut rng, true);
        let n_units = ws.shards.len();
        let base_contracted = contract_workspace_shards(ws.shards.clone(), &ws.ws_idents);

        // Pick a non-empty strict subset of units to re-contract and splice (at least 1 replaced).
        let mut replaced = vec![false; n_units];
        let first_pick = rng.gen_range(n_units);
        replaced[first_pick] = true;
        for (i, flag) in replaced.iter_mut().enumerate() {
            if i != first_pick && rng.gen_bool(40) {
                *flag = true;
            }
        }

        // Collect bridge_ids from all RETAINED base shards (mirrors `splice_cgr1_archive`).
        let mut retained_bridges: BTreeSet<[u8; 16]> = BTreeSet::new();
        for (uid, shard) in base_contracted.iter().enumerate() {
            if !replaced[uid] {
                for n in &shard.nodes {
                    if n.bridge_id != [0u8; 16] {
                        retained_bridges.insert(n.bridge_id);
                    } else if !n.sym_key.is_empty() {
                        retained_bridges.insert(blake3_bridge_id(&n.sym_key));
                    }
                }
            }
        }

        // Contract ONLY the replaced raw shards in isolation with `retained_bridges`!
        let fresh_raw: Vec<Cgr1Shard> = ws
            .shards
            .iter()
            .enumerate()
            .filter(|(uid, _)| replaced[*uid])
            .map(|(_, s)| s.clone())
            .collect();
        let fresh_contracted = carnage::cgr1::contract::contract_workspace_shards_with_bridges(
            fresh_raw,
            &ws.ws_idents,
            &retained_bridges,
        );

        let mut fresh_it = fresh_contracted.into_iter();
        let mut spliced_shards = Vec::with_capacity(n_units);
        for (uid, base_sh) in base_contracted.into_iter().enumerate() {
            if replaced[uid] {
                spliced_shards.push(fresh_it.next().unwrap());
            } else {
                spliced_shards.push(base_sh);
            }
        }

        let raw_full = encode_cgr1_archive("s0", build_digest, ws.dir.clone(), &ws.shards)
            .expect("encode full");
        let raw_spliced = encode_cgr1_archive("s0", build_digest, ws.dir.clone(), &spliced_shards)
            .expect("encode spliced");

        for _ in 0..3 {
            let pick = rng.gen_range(ws.editable_fns.len());
            let (_, _, edited_sym, edited_file) = ws.editable_fns[pick].clone();
            let req = Cgr1EvalRequest {
                expected_baseline_sha: "s0".into(),
                expected_build_digest: build_digest,
                drift_changes: vec![],
                pr_changes: vec![Cgr1DiffEntry {
                    status: "M".into(),
                    path: edited_file,
                }],
                edit_summary: Cgr1EditSummary {
                    body_only_verified: true,
                    test_only_verified: false,
                    edited_symbols: vec![edited_sym.clone()],
                    edited_tests: vec![],
                    has_opaque_macro_edit: false,
                },
            };
            let mut a_full = Cgr1Archive::from_bytes(raw_full.clone()).unwrap();
            let mut a_spl = Cgr1Archive::from_bytes(raw_spliced.clone()).unwrap();
            let r_full = evaluate_cgr1(&mut a_full, &req);
            let r_spl = evaluate_cgr1(&mut a_spl, &req);

            let norm = |d: Cgr1Decision| -> Vec<String> {
                match d {
                    Cgr1Decision::Full { .. } => vec!["full".into()],
                    Cgr1Decision::NoTargets => vec![],
                    Cgr1Decision::Narrow { targets, .. }
                    | Cgr1Decision::ScopedUnits { targets, .. } => targets,
                }
            };
            assert_eq!(
                norm(r_spl.decision),
                norm(r_full.decision),
                "splice case {case} edit `{edited_sym}` diverged from full uncontracted oracle!"
            );
        }
    }
}
