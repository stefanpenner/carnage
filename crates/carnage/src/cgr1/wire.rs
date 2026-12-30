//! Pure zero-I/O `CGR1` binary wire format, IEEE CRC32, validated CSR, and lazy shard reader.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const CGR1_MAGIC: &[u8; 4] = b"CGR1";
pub const CGR1_VERSION: u32 = 1;
pub const MAX_SHARD_BYTES: u32 = 64 * 1024 * 1024;
pub const MAX_DIR_BYTES: u32 = 64 * 1024 * 1024;

// Unit-level flags in Cgr1UnitDir::flags.
pub const UNIT_FLAG_INCOMPLETE: u32 = 1 << 0;
pub const UNIT_FLAG_SHARED_SECTION: u32 = 1 << 1;
pub const UNIT_FLAG_BOUNDARY: u32 = 1 << 2;
pub const UNIT_FLAG_HAS_BIN_EXE: u32 = 1 << 3;
pub const UNIT_FLAG_HAS_DATA_INCLUDE: u32 = 1 << 4;
pub const UNIT_KNOWN_FLAGS: u32 = UNIT_FLAG_INCOMPLETE
    | UNIT_FLAG_SHARED_SECTION
    | UNIT_FLAG_BOUNDARY
    | UNIT_FLAG_HAS_BIN_EXE
    | UNIT_FLAG_HAS_DATA_INCLUDE;

// Node-level flags in Cgr1Node::flags.
pub const NODE_FLAG_TEST: u32 = 1 << 0;
pub const NODE_FLAG_BOUNDARY: u32 = 1 << 1;
pub const NODE_FLAG_COLLAPSED_SECTION: u32 = 1 << 2;
pub const NODE_FLAG_INIT_ROOT: u32 = 1 << 3;
pub const NODE_FLAG_VTABLE_DATA: u32 = 1 << 4;
pub const NODE_KNOWN_FLAGS: u32 = NODE_FLAG_TEST
    | NODE_FLAG_BOUNDARY
    | NODE_FLAG_COLLAPSED_SECTION
    | NODE_FLAG_INIT_ROOT
    | NODE_FLAG_VTABLE_DATA;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Cgr1TargetKind {
    Lib = 0,
    Integration = 1,
    Bin = 2,
    CustomHarness = 3,
    BinTest = 4,
    LibRlib = 5,
}

impl Cgr1TargetKind {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Lib),
            1 => Ok(Self::Integration),
            2 => Ok(Self::Bin),
            3 => Ok(Self::CustomHarness),
            4 => Ok(Self::BinTest),
            5 => Ok(Self::LibRlib),
            _ => Err(format!("unknown CGR1 target kind {v}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Cgr1InputRole {
    Source = 0,
    IncludedData = 1,
    BuildScript = 2,
    BinExe = 3,
}

impl Cgr1InputRole {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            0 => Ok(Self::Source),
            1 => Ok(Self::IncludedData),
            2 => Ok(Self::BuildScript),
            3 => Ok(Self::BinExe),
            _ => Err(format!("unknown CGR1 input role {v}")),
        }
    }
}

/// Compact flat CSR adjacency list (`offsets.len() == n + 1`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Csr {
    pub offsets: Vec<u32>,
    pub edges: Vec<u32>,
}

impl Csr {
    pub fn empty(n: usize) -> Self {
        Self {
            offsets: vec![0; n + 1],
            edges: Vec::new(),
        }
    }

    pub fn from_adj(adj: &[Vec<u32>]) -> Self {
        let mut offsets = Vec::with_capacity(adj.len() + 1);
        let mut total = 0usize;
        for row in adj {
            offsets.push(total as u32);
            total = total.saturating_add(row.len());
        }
        offsets.push(total as u32);
        let mut edges = Vec::with_capacity(total);
        for row in adj {
            edges.extend_from_slice(row);
        }
        Self { offsets, edges }
    }

    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn neighbors(&self, row: usize) -> &[u32] {
        if row.checked_add(1).is_none_or(|r1| r1 >= self.offsets.len()) {
            return &[];
        }
        let s = self.offsets[row] as usize;
        let e = self.offsets[row + 1] as usize;
        if s <= e && e <= self.edges.len() {
            &self.edges[s..e]
        } else {
            &[]
        }
    }

    pub fn validate(&self, name: &str, expected_rows: usize, max_edge: usize) -> Result<(), String> {
        if self.offsets.len() != expected_rows + 1 {
            return Err(format!(
                "CSR `{name}` offsets len {} != {}",
                self.offsets.len(),
                expected_rows + 1
            ));
        }
        if self.offsets[0] != 0 {
            return Err(format!("CSR `{name}` offsets[0] == {} != 0", self.offsets[0]));
        }
        if let Some(w) = self.offsets.windows(2).find(|w| w[1] < w[0]) {
            return Err(format!("CSR `{name}` non-monotone {} > {}", w[0], w[1]));
        }
        if (*self.offsets.last().unwrap_or(&0) as usize) != self.edges.len() {
            return Err(format!("CSR `{name}` final offset != edges.len()"));
        }
        if let Some(&bad) = self.edges.iter().find(|&&e| (e as usize) >= max_edge) {
            return Err(format!("CSR `{name}` edge {bad} >= {max_edge}"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1Header {
    pub version: u32,
    pub baseline_sha: String,
    pub build_digest: [u8; 32],
    pub unit_count: u32,
    pub dir_len: u32,
    pub header_dir_crc: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1UnitDir {
    pub unit_key: String,
    pub crate_name: String,
    pub target_kind: Cgr1TargetKind,
    pub target_name: String,
    pub flags: u32,
    pub inputs: Vec<(String, Cgr1InputRole)>,
    pub shard_offset: u64,
    pub shard_len: u32,
    pub shard_crc: u32,
    pub shard_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1Directory {
    pub units: Vec<Cgr1UnitDir>,
    pub unit_rdeps: Csr,
    pub all_inputs: Vec<String>,
    pub input_to_units: Csr,
    pub bin_to_consumers: Vec<(String, Vec<u32>)>,
    pub feature_unification_unsafe: bool,
}

impl Cgr1Directory {
    pub fn find_input_units(&self, rel_path: &str) -> Option<&[u32]> {
        self.all_inputs
            .binary_search_by(|k| k.as_bytes().cmp(rel_path.as_bytes()))
            .ok()
            .map(|idx| self.input_to_units.neighbors(idx))
    }

    pub fn find_unit_by_key(&self, unit_key: &str) -> Option<u32> {
        self.units
            .binary_search_by(|u| u.unit_key.as_bytes().cmp(unit_key.as_bytes()))
            .ok()
            .map(|idx| idx as u32)
    }

    pub fn consumers_for_bin(&self, bin_name: &str) -> &[u32] {
        self.bin_to_consumers
            .binary_search_by(|(k, _)| k.as_bytes().cmp(bin_name.as_bytes()))
            .ok()
            .map_or(&[], |idx| self.bin_to_consumers[idx].1.as_slice())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1Node {
    pub sym_key: String,
    pub demangled_path: String,
    pub source_file: String,
    pub flags: u32,
    pub test_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cgr1Shard {
    pub unit_key: String,
    pub unit_complete: bool,
    pub nodes: Vec<Cgr1Node>,
    pub rev_edges: Csr,
    pub listed_tests: Vec<String>,
}

/// Pure IEEE 802.3 CRC32 (tableless nibble/bit loop, zero deps, `#![forbid(unsafe_code)]`).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32_ieee_update(0xFFFF_FFFF, bytes) ^ 0xFFFF_FFFF
}

fn crc32_ieee_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}

fn write_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn write_csr(out: &mut Vec<u8>, csr: &Csr) {
    write_u32(out, csr.offsets.len() as u32);
    for &o in &csr.offsets {
        write_u32(out, o);
    }
    write_u32(out, csr.edges.len() as u32);
    for &e in &csr.edges {
        write_u32(out, e);
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("CGR1 cursor overflow")?;
        if end > self.buf.len() {
            return Err(format!("CGR1 truncated at byte {} (need {n})", self.pos));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_bytes32(&mut self) -> Result<[u8; 32], String> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_str(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_string)
            .map_err(|e| format!("CGR1 invalid UTF-8: {e}"))
    }

    fn read_csr(&mut self, name: &str, rows: usize, max_edge: usize) -> Result<Csr, String> {
        let olen = self.read_u32()? as usize;
        if olen != rows + 1 {
            return Err(format!("CGR1 CSR `{name}` offsets len {olen} != {}", rows + 1));
        }
        let rem = self.buf.len().saturating_sub(self.pos);
        if olen > rem / 4 {
            return Err(format!("CGR1 CSR `{name}` offsets truncated"));
        }
        let mut offsets = Vec::new();
        for _ in 0..olen {
            offsets.push(self.read_u32()?);
        }
        let elen = self.read_u32()? as usize;
        let rem_e = self.buf.len().saturating_sub(self.pos);
        if elen > rem_e / 4 {
            return Err(format!("CGR1 CSR `{name}` edges truncated"));
        }
        let mut edges = Vec::new();
        for _ in 0..elen {
            edges.push(self.read_u32()?);
        }
        let csr = Csr { offsets, edges };
        csr.validate(name, rows, max_edge)?;
        Ok(csr)
    }
}

fn validate_strictly_sorted_keys(name: &str, keys: &[String]) -> Result<(), String> {
    for w in keys.windows(2) {
        if w[0].as_bytes() >= w[1].as_bytes() {
            return Err(format!("CGR1 `{name}` not strictly sorted: `{}` >= `{}`", w[0], w[1]));
        }
    }
    Ok(())
}

pub fn encode_shard(shard: &Cgr1Shard) -> Result<Vec<u8>, String> {
    shard.rev_edges.validate("shard.rev_edges", shard.nodes.len(), shard.nodes.len())?;
    let mut out = Vec::with_capacity(256 + shard.nodes.len() * 48);
    write_str(&mut out, &shard.unit_key);
    write_u8(&mut out, u8::from(shard.unit_complete));
    write_u32(&mut out, shard.nodes.len() as u32);
    for n in &shard.nodes {
        if (n.flags & !NODE_KNOWN_FLAGS) != 0 {
            return Err(format!("unknown CGR1 node flags 0x{:x}", n.flags));
        }
        write_str(&mut out, &n.sym_key);
        write_str(&mut out, &n.demangled_path);
        write_str(&mut out, &n.source_file);
        write_u32(&mut out, n.flags);
        write_str(&mut out, &n.test_name);
    }
    write_csr(&mut out, &shard.rev_edges);
    write_u32(&mut out, shard.listed_tests.len() as u32);
    for t in &shard.listed_tests {
        write_str(&mut out, t);
    }
    if out.len() > MAX_SHARD_BYTES as usize {
        return Err(format!("CGR1 shard `{}` exceeds 64 MiB cap", shard.unit_key));
    }
    Ok(out)
}

pub fn decode_shard(raw: &[u8], expected_crc: u32, expected_blake3: &[u8; 32]) -> Result<Cgr1Shard, String> {
    if raw.len() > MAX_SHARD_BYTES as usize {
        return Err("CGR1 shard exceeds size cap".into());
    }
    let got_crc = crc32_ieee(raw);
    if got_crc != expected_crc {
        return Err(format!("CGR1 shard CRC mismatch: got 0x{got_crc:08x}, expected 0x{expected_crc:08x}"));
    }
    let got_hash = blake3::hash(raw);
    if got_hash.as_bytes() != expected_blake3 {
        return Err("CGR1 shard BLAKE3 digest mismatch".into());
    }
    let mut cur = Cursor::new(raw);
    let unit_key = cur.read_str()?;
    let unit_complete = cur.read_u8()? != 0;
    let n_nodes = cur.read_u32()? as usize;
    let mut nodes = Vec::new();
    for _ in 0..n_nodes {
        let sym_key = cur.read_str()?;
        let demangled_path = cur.read_str()?;
        let source_file = cur.read_str()?;
        let flags = cur.read_u32()?;
        if (flags & !NODE_KNOWN_FLAGS) != 0 {
            return Err(format!("CGR1 unknown node flags 0x{flags:x}"));
        }
        let test_name = cur.read_str()?;
        nodes.push(Cgr1Node {
            sym_key,
            demangled_path,
            source_file,
            flags,
            test_name,
        });
    }
    let rev_edges = cur.read_csr("shard.rev_edges", n_nodes, n_nodes)?;
    let n_listed = cur.read_u32()? as usize;
    let mut listed_tests = Vec::new();
    for _ in 0..n_listed {
        listed_tests.push(cur.read_str()?);
    }
    validate_strictly_sorted_keys("listed_tests", &listed_tests)?;
    if cur.pos != raw.len() {
        return Err("CGR1 trailing bytes in shard".into());
    }
    Ok(Cgr1Shard {
        unit_key,
        unit_complete,
        nodes,
        rev_edges,
        listed_tests,
    })
}

fn encode_directory(dir: &Cgr1Directory) -> Result<Vec<u8>, String> {
    let n_units = dir.units.len();
    dir.unit_rdeps.validate("unit_rdeps", n_units, n_units)?;
    dir.input_to_units
        .validate("input_to_units", dir.all_inputs.len(), n_units)?;
    validate_strictly_sorted_keys("all_inputs", &dir.all_inputs)?;
    let mut out = Vec::with_capacity(1024 + n_units * 128);
    write_u32(&mut out, n_units as u32);
    for u in &dir.units {
        if (u.flags & !UNIT_KNOWN_FLAGS) != 0 {
            return Err(format!("unknown CGR1 unit flags 0x{:x}", u.flags));
        }
        write_str(&mut out, &u.unit_key);
        write_str(&mut out, &u.crate_name);
        write_u8(&mut out, u.target_kind as u8);
        write_str(&mut out, &u.target_name);
        write_u32(&mut out, u.flags);
        write_u32(&mut out, u.inputs.len() as u32);
        for (p, role) in &u.inputs {
            write_str(&mut out, p);
            write_u8(&mut out, *role as u8);
        }
        write_u64(&mut out, u.shard_offset);
        write_u32(&mut out, u.shard_len);
        write_u32(&mut out, u.shard_crc);
        out.extend_from_slice(&u.shard_blake3);
    }
    write_csr(&mut out, &dir.unit_rdeps);
    write_u32(&mut out, dir.all_inputs.len() as u32);
    for p in &dir.all_inputs {
        write_str(&mut out, p);
    }
    write_csr(&mut out, &dir.input_to_units);
    write_u32(&mut out, dir.bin_to_consumers.len() as u32);
    for (bname, uids) in &dir.bin_to_consumers {
        write_str(&mut out, bname);
        write_u32(&mut out, uids.len() as u32);
        for &uid in uids {
            write_u32(&mut out, uid);
        }
    }
    write_u8(&mut out, u8::from(dir.feature_unification_unsafe));
    Ok(out)
}

fn decode_directory(raw: &[u8], expected_units: usize) -> Result<Cgr1Directory, String> {
    let mut cur = Cursor::new(raw);
    let n_units = cur.read_u32()? as usize;
    if n_units != expected_units {
        return Err(format!("CGR1 directory unit count {n_units} != header {expected_units}"));
    }
    let mut units = Vec::new();
    let mut prev_key: Option<String> = None;
    for _ in 0..n_units {
        let unit_key = cur.read_str()?;
        if let Some(prev) = &prev_key
            && prev.as_bytes() >= unit_key.as_bytes()
        {
            return Err(format!("CGR1 units not strictly sorted: `{prev}` >= `{unit_key}`"));
        }
        prev_key = Some(unit_key.clone());
        let crate_name = cur.read_str()?;
        let target_kind = Cgr1TargetKind::from_u8(cur.read_u8()?)?;
        let target_name = cur.read_str()?;
        let flags = cur.read_u32()?;
        if (flags & !UNIT_KNOWN_FLAGS) != 0 {
            return Err(format!("CGR1 unknown unit flags 0x{flags:x}"));
        }
        let n_inputs = cur.read_u32()? as usize;
        let mut inputs = Vec::new();
        for _ in 0..n_inputs {
            let p = cur.read_str()?;
            let role = Cgr1InputRole::from_u8(cur.read_u8()?)?;
            inputs.push((p, role));
        }
        let shard_offset = cur.read_u64()?;
        let shard_len = cur.read_u32()?;
        let shard_crc = cur.read_u32()?;
        let shard_blake3 = cur.read_bytes32()?;
        units.push(Cgr1UnitDir {
            unit_key,
            crate_name,
            target_kind,
            target_name,
            flags,
            inputs,
            shard_offset,
            shard_len,
            shard_crc,
            shard_blake3,
        });
    }
    let unit_rdeps = cur.read_csr("unit_rdeps", n_units, n_units)?;
    let n_all_inputs = cur.read_u32()? as usize;
    let mut all_inputs = Vec::new();
    for _ in 0..n_all_inputs {
        all_inputs.push(cur.read_str()?);
    }
    validate_strictly_sorted_keys("all_inputs", &all_inputs)?;
    let input_to_units = cur.read_csr("input_to_units", n_all_inputs, n_units)?;
    let n_bins = cur.read_u32()? as usize;
    let mut bin_to_consumers = Vec::new();
    let mut prev_bin: Option<String> = None;
    for _ in 0..n_bins {
        let bname = cur.read_str()?;
        if let Some(prev) = &prev_bin
            && prev.as_bytes() >= bname.as_bytes()
        {
            return Err(format!("CGR1 bin_to_consumers not sorted: `{prev}` >= `{bname}`"));
        }
        prev_bin = Some(bname.clone());
        let n_cons = cur.read_u32()? as usize;
        let mut uids = Vec::new();
        for _ in 0..n_cons {
            let uid = cur.read_u32()?;
            if (uid as usize) >= n_units {
                return Err(format!("CGR1 bin consumer uid {uid} >= {n_units}"));
            }
            uids.push(uid);
        }
        bin_to_consumers.push((bname, uids));
    }
    let feature_unification_unsafe = cur.read_u8()? != 0;
    if cur.pos != raw.len() {
        return Err("CGR1 trailing bytes in directory".into());
    }
    Ok(Cgr1Directory {
        units,
        unit_rdeps,
        all_inputs,
        input_to_units,
        bin_to_consumers,
        feature_unification_unsafe,
    })
}

fn encode_header_bytes(
    baseline_sha: &str,
    build_digest: &[u8; 32],
    unit_count: u32,
    dir_len: u32,
    crc: u32,
) -> Vec<u8> {
    let mut h = Vec::with_capacity(64 + baseline_sha.len());
    h.extend_from_slice(CGR1_MAGIC);
    write_u32(&mut h, CGR1_VERSION);
    write_str(&mut h, baseline_sha);
    h.extend_from_slice(build_digest);
    write_u32(&mut h, unit_count);
    write_u32(&mut h, dir_len);
    write_u32(&mut h, crc);
    h
}

/// Encodes a complete lazy-sharded `CGR1` archive (`Header | Directory | Shard_0 | ... | Shard_N-1`).
pub fn encode_cgr1_archive(
    baseline_sha: &str,
    build_digest: [u8; 32],
    mut dir: Cgr1Directory,
    shards: &[Cgr1Shard],
) -> Result<Vec<u8>, String> {
    if dir.units.len() != shards.len() {
        return Err("CGR1 units.len() != shards.len()".into());
    }
    let mut encoded_shards: Vec<Vec<u8>> = Vec::with_capacity(shards.len());
    for (u, s) in dir.units.iter_mut().zip(shards.iter()) {
        if u.unit_key != s.unit_key {
            return Err(format!("CGR1 shard key mismatch: `{}` != `{}`", u.unit_key, s.unit_key));
        }
        let raw = encode_shard(s)?;
        u.shard_len = raw.len() as u32;
        u.shard_crc = crc32_ieee(&raw);
        u.shard_blake3 = *blake3::hash(&raw).as_bytes();
        encoded_shards.push(raw);
    }

    // Two-pass offset computation: header length is fixed once dir_len is known, and directory
    // size is independent of numeric shard_offset values (fixed 8-byte u64 per unit).
    let probe_dir = encode_directory(&dir)?;
    let header_len = encode_header_bytes(baseline_sha, &build_digest, dir.units.len() as u32, probe_dir.len() as u32, 0).len();
    let mut cur_off = (header_len + probe_dir.len()) as u64;
    for (u, raw) in dir.units.iter_mut().zip(&encoded_shards) {
        u.shard_offset = cur_off;
        cur_off = cur_off
            .checked_add(raw.len() as u64)
            .ok_or("CGR1 archive offset overflow")?;
    }

    let dir_bytes = encode_directory(&dir)?;
    if dir_bytes.len() > MAX_DIR_BYTES as usize {
        return Err("CGR1 directory exceeds 64 MiB cap".into());
    }
    let header_zero_crc = encode_header_bytes(
        baseline_sha,
        &build_digest,
        dir.units.len() as u32,
        dir_bytes.len() as u32,
        0,
    );
    let crc = crc32_ieee_update(crc32_ieee_update(0xFFFF_FFFF, &header_zero_crc), &dir_bytes) ^ 0xFFFF_FFFF;
    let header_bytes = encode_header_bytes(
        baseline_sha,
        &build_digest,
        dir.units.len() as u32,
        dir_bytes.len() as u32,
        crc,
    );

    let total_len = cur_off as usize;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&dir_bytes);
    for raw in encoded_shards {
        out.extend_from_slice(&raw);
    }
    Ok(out)
}

/// Validated, lazy-loading `CGR1` archive backed by an in-memory byte slice (or owned `Vec<u8>`).
/// Opening parses ONLY Header + Directory; shards are decoded & verified on demand per unit.
#[derive(Debug, Clone)]
pub struct Cgr1Archive {
    pub header: Cgr1Header,
    pub dir: Cgr1Directory,
    raw: Vec<u8>,
    pub loaded_shards_count: usize,
    shard_cache: BTreeMap<u32, Cgr1Shard>,
}

impl Cgr1Archive {
    pub fn from_bytes(raw: Vec<u8>) -> Result<Self, String> {
        let mut cur = Cursor::new(&raw);
        let magic = cur.take(4)?;
        if magic != CGR1_MAGIC {
            return Err(format!("invalid CGR1 magic: {magic:?}"));
        }
        let version = cur.read_u32()?;
        if version != CGR1_VERSION {
            return Err(format!("unsupported CGR1 version {version}"));
        }
        let baseline_sha = cur.read_str()?;
        let build_digest = cur.read_bytes32()?;
        let unit_count = cur.read_u32()?;
        let dir_len = cur.read_u32()?;
        if dir_len > MAX_DIR_BYTES {
            return Err("CGR1 directory exceeds 64 MiB cap".into());
        }
        let crc_pos = cur.pos;
        let header_dir_crc = cur.read_u32()?;
        let header_end = cur.pos;
        let dir_bytes = cur.take(dir_len as usize)?;

        let mut header_zero = raw[..header_end].to_vec();
        header_zero[crc_pos..crc_pos + 4].copy_from_slice(&[0u8; 4]);
        let computed_crc =
            crc32_ieee_update(crc32_ieee_update(0xFFFF_FFFF, &header_zero), dir_bytes) ^ 0xFFFF_FFFF;
        if computed_crc != header_dir_crc {
            return Err(format!(
                "CGR1 header+dir CRC mismatch: got 0x{computed_crc:08x}, expected 0x{header_dir_crc:08x}"
            ));
        }

        let dir = decode_directory(dir_bytes, unit_count as usize)?;
        let header = Cgr1Header {
            version,
            baseline_sha,
            build_digest,
            unit_count,
            dir_len,
            header_dir_crc,
        };
        Ok(Self {
            header,
            dir,
            raw,
            loaded_shards_count: 0,
            shard_cache: BTreeMap::new(),
        })
    }

    /// Lazily loads, CRC32+BLAKE3 verifies, and caches a single unit shard.
    pub fn load_shard(&mut self, unit_id: u32) -> Result<&Cgr1Shard, String> {
        if !self.shard_cache.contains_key(&unit_id) {
            let u = self
                .dir
                .units
                .get(unit_id as usize)
                .ok_or_else(|| format!("CGR1 unit_id {unit_id} out of bounds"))?;
            let start = u.shard_offset as usize;
            let end = start
                .checked_add(u.shard_len as usize)
                .ok_or("CGR1 shard slice overflow")?;
            if end > self.raw.len() {
                return Err(format!(
                    "CGR1 shard `{}` out of archive bounds ({end} > {})",
                    u.unit_key,
                    self.raw.len()
                ));
            }
            let shard = decode_shard(&self.raw[start..end], u.shard_crc, &u.shard_blake3)?;
            if shard.unit_key != u.unit_key {
                return Err("CGR1 decoded shard key mismatch".into());
            }
            self.shard_cache.insert(unit_id, shard);
            self.loaded_shards_count += 1;
        }
        self.shard_cache
            .get(&unit_id)
            .ok_or_else(|| "CGR1 shard cache missing entry".into())
    }
}
