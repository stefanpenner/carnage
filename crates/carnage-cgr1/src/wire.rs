//! Pure zero-I/O `CGR1` binary wire format, IEEE CRC32, validated CSR, and lazy shard reader.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const CGR1_MAGIC: &[u8; 4] = b"CGR1";
pub const CGR1_VERSION: u32 = 1;
pub(crate) const MAX_SHARD_BYTES: u32 = 64 * 1024 * 1024;
pub(crate) const MAX_DIR_BYTES: u32 = 64 * 1024 * 1024;
pub(crate) const MAX_DECODED_SHARD_STRING_BYTES: usize = 64 * 1024 * 1024;

// Unit-level flags in Cgr1UnitDir::flags.
pub const UNIT_FLAG_INCOMPLETE: u32 = 1 << 0;
pub const UNIT_FLAG_SHARED_SECTION: u32 = 1 << 1;
pub const UNIT_FLAG_BOUNDARY: u32 = 1 << 2;
pub const UNIT_FLAG_HAS_BIN_EXE: u32 = 1 << 3;
pub const UNIT_FLAG_HAS_DATA_INCLUDE: u32 = 1 << 4;
pub(crate) const UNIT_KNOWN_FLAGS: u32 = UNIT_FLAG_INCOMPLETE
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
pub(crate) const NODE_KNOWN_FLAGS: u32 = NODE_FLAG_TEST
    | NODE_FLAG_BOUNDARY
    | NODE_FLAG_COLLAPSED_SECTION
    | NODE_FLAG_INIT_ROOT
    | NODE_FLAG_VTABLE_DATA;

const WIRE_NODE_HAS_TEST: u8 = 1 << 5;
const WIRE_NODE_HAS_RAW_SYM: u8 = 1 << 6;
const WIRE_NODE_HAS_BRIDGE: u8 = 1 << 7;

/// Computes the 128-bit BLAKE3 bridge identifier for cross-unit symbol matching.
pub fn blake3_bridge_id(sym_key: &str) -> [u8; 16] {
    let h = blake3::hash(sym_key.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.as_bytes()[..16]);
    out
}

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
    pub bridge_id: [u8; 16],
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

static CRC32_TABLE: [u32; 256] = [
    0x0000_0000, 0x7707_3096, 0xee0e_612c, 0x9909_51ba, 0x076d_c419, 0x706a_f48f, 0xe963_a535, 0x9e64_95a3,
    0x0edb_8832, 0x79dc_b8a4, 0xe0d5_e91e, 0x97d2_d988, 0x09b6_4c2b, 0x7eb1_7cbd, 0xe7b8_2d07, 0x90bf_1d91,
    0x1db7_1064, 0x6ab0_20f2, 0xf3b9_7148, 0x84be_41de, 0x1ada_d47d, 0x6ddd_e4eb, 0xf4d4_b551, 0x83d3_85c7,
    0x136c_9856, 0x646b_a8c0, 0xfd62_f97a, 0x8a65_c9ec, 0x1401_5c4f, 0x6306_6cd9, 0xfa0f_3d63, 0x8d08_0df5,
    0x3b6e_20c8, 0x4c69_105e, 0xd560_41e4, 0xa267_7172, 0x3c03_e4d1, 0x4b04_d447, 0xd20d_85fd, 0xa50a_b56b,
    0x35b5_a8fa, 0x42b2_986c, 0xdbbb_c9d6, 0xacbc_f940, 0x32d8_6ce3, 0x45df_5c75, 0xdcd6_0dcf, 0xabd1_3d59,
    0x26d9_30ac, 0x51de_003a, 0xc8d7_5180, 0xbfd0_6116, 0x21b4_f4b5, 0x56b3_c423, 0xcfba_9599, 0xb8bd_a50f,
    0x2802_b89e, 0x5f05_8808, 0xc60c_d9b2, 0xb10b_e924, 0x2f6f_7c87, 0x5868_4c11, 0xc161_1dab, 0xb666_2d3d,
    0x76dc_4190, 0x01db_7106, 0x98d2_20bc, 0xefd5_102a, 0x71b1_8589, 0x06b6_b51f, 0x9fbf_e4a5, 0xe8b8_d433,
    0x7807_c9a2, 0x0f00_f934, 0x9609_a88e, 0xe10e_9818, 0x7f6a_0dbb, 0x086d_3d2d, 0x9164_6c97, 0xe663_5c01,
    0x6b6b_51f4, 0x1c6c_6162, 0x8565_30d8, 0xf262_004e, 0x6c06_95ed, 0x1b01_a57b, 0x8208_f4c1, 0xf50f_c457,
    0x65b0_d9c6, 0x12b7_e950, 0x8bbe_b8ea, 0xfcb9_887c, 0x62dd_1ddf, 0x15da_2d49, 0x8cd3_7cf3, 0xfbd4_4c65,
    0x4db2_6158, 0x3ab5_51ce, 0xa3bc_0074, 0xd4bb_30e2, 0x4adf_a541, 0x3dd8_95d7, 0xa4d1_c46d, 0xd3d6_f4fb,
    0x4369_e96a, 0x346e_d9fc, 0xad67_8846, 0xda60_b8d0, 0x4404_2d73, 0x3303_1de5, 0xaa0a_4c5f, 0xdd0d_7cc9,
    0x5005_713c, 0x2702_41aa, 0xbe0b_1010, 0xc90c_2086, 0x5768_b525, 0x206f_85b3, 0xb966_d409, 0xce61_e49f,
    0x5ede_f90e, 0x29d9_c998, 0xb0d0_9822, 0xc7d7_a8b4, 0x59b3_3d17, 0x2eb4_0d81, 0xb7bd_5c3b, 0xc0ba_6cad,
    0xedb8_8320, 0x9abf_b3b6, 0x03b6_e20c, 0x74b1_d29a, 0xead5_4739, 0x9dd2_77af, 0x04db_2615, 0x73dc_1683,
    0xe363_0b12, 0x9464_3b84, 0x0d6d_6a3e, 0x7a6a_5aa8, 0xe40e_cf0b, 0x9309_ff9d, 0x0a00_ae27, 0x7d07_9eb1,
    0xf00f_9344, 0x8708_a3d2, 0x1e01_f268, 0x6906_c2fe, 0xf762_575d, 0x8065_67cb, 0x196c_3671, 0x6e6b_06e7,
    0xfed4_1b76, 0x89d3_2be0, 0x10da_7a5a, 0x67dd_4acc, 0xf9b9_df6f, 0x8ebe_eff9, 0x17b7_be43, 0x60b0_8ed5,
    0xd6d6_a3e8, 0xa1d1_937e, 0x38d8_c2c4, 0x4fdf_f252, 0xd1bb_67f1, 0xa6bc_5767, 0x3fb5_06dd, 0x48b2_364b,
    0xd80d_2bda, 0xaf0a_1b4c, 0x3603_4af6, 0x4104_7a60, 0xdf60_efc3, 0xa867_df55, 0x316e_8eef, 0x4669_be79,
    0xcb61_b38c, 0xbc66_831a, 0x256f_d2a0, 0x5268_e236, 0xcc0c_7795, 0xbb0b_4703, 0x2202_16b9, 0x5505_262f,
    0xc5ba_3bbe, 0xb2bd_0b28, 0x2bb4_5a92, 0x5cb3_6a04, 0xc2d7_ffa7, 0xb5d0_cf31, 0x2cd9_9e8b, 0x5bde_ae1d,
    0x9b64_c2b0, 0xec63_f226, 0x756a_a39c, 0x026d_930a, 0x9c09_06a9, 0xeb0e_363f, 0x7207_6785, 0x0500_5713,
    0x95bf_4a82, 0xe2b8_7a14, 0x7bb1_2bae, 0x0cb6_1b38, 0x92d2_8e9b, 0xe5d5_be0d, 0x7cdc_efb7, 0x0bdb_df21,
    0x86d3_d2d4, 0xf1d4_e242, 0x68dd_b3f8, 0x1fda_836e, 0x81be_16cd, 0xf6b9_265b, 0x6fb0_77e1, 0x18b7_4777,
    0x8808_5ae6, 0xff0f_6a70, 0x6606_3bca, 0x1101_0b5c, 0x8f65_9eff, 0xf862_ae69, 0x616b_ffd3, 0x166c_cf45,
    0xa00a_e278, 0xd70d_d2ee, 0x4e04_8354, 0x3903_b3c2, 0xa767_2661, 0xd060_16f7, 0x4969_474d, 0x3e6e_77db,
    0xaed1_6a4a, 0xd9d6_5adc, 0x40df_0b66, 0x37d8_3bf0, 0xa9bc_ae53, 0xdebb_9ec5, 0x47b2_cf7f, 0x30b5_ffe9,
    0xbdbd_f21c, 0xcaba_c28a, 0x53b3_9330, 0x24b4_a3a6, 0xbad0_3605, 0xcdd7_0693, 0x54de_5729, 0x23d9_67bf,
    0xb366_7a2e, 0xc461_4ab8, 0x5d68_1b02, 0x2a6f_2b94, 0xb40b_be37, 0xc30c_8ea1, 0x5a05_df1b, 0x2d02_ef8d,
];

/// Pure IEEE 802.3 CRC32 (256-entry compile-time table, zero deps, `#![forbid(unsafe_code)]`).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32_ieee_update(0xFFFF_FFFF, bytes) ^ 0xFFFF_FFFF
}

fn crc32_ieee_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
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

fn write_varu32(out: &mut Vec<u8>, mut v: u32) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn write_front_coded(out: &mut Vec<u8>, prev: &str, cur: &str) {
    let pb = prev.as_bytes();
    let cb = cur.as_bytes();
    let mut shared = 0usize;
    let limit = pb.len().min(cb.len());
    while shared < limit && pb[shared] == cb[shared] {
        shared += 1;
    }
    // Keep prefix boundary on a UTF-8 char boundary so decoded bytes are always valid UTF-8.
    while shared > 0 && !cur.is_char_boundary(shared) {
        shared -= 1;
    }
    let suffix = &cb[shared..];
    write_varu32(out, shared as u32);
    write_varu32(out, suffix.len() as u32);
    out.extend_from_slice(suffix);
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

fn write_csr_compact(out: &mut Vec<u8>, csr: &Csr) {
    let rows = csr.offsets.len().saturating_sub(1);
    let is_sorted = (0..rows).all(|r| {
        let s = csr.offsets[r] as usize;
        let e = csr.offsets[r + 1] as usize;
        csr.edges[s..e].windows(2).all(|w| w[0] <= w[1])
    });
    write_u8(out, u8::from(is_sorted));
    for r in 0..rows {
        let s = csr.offsets[r] as usize;
        let e = csr.offsets[r + 1] as usize;
        let row = &csr.edges[s..e];
        write_varu32(out, row.len() as u32);
        if is_sorted {
            let mut prev = 0u32;
            for &dst in row {
                write_varu32(out, dst - prev);
                prev = dst;
            }
        } else {
            for &dst in row {
                write_varu32(out, dst);
            }
        }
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

    fn read_varu32(&mut self) -> Result<u32, String> {
        let mut out = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8()?;
            let val = u32::from(b & 0x7F);
            if shift == 28 && (b & 0xF0) != 0 {
                return Err("CGR1 varu32 overflow".into());
            }
            out |= val << shift;
            if (b & 0x80) == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err("CGR1 varu32 exceeded 5 bytes".into())
    }

    fn read_bytes16(&mut self) -> Result<[u8; 16], String> {
        let b = self.take(16)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(b);
        Ok(out)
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

    fn read_front_coded(&mut self, prev: &str, budget: &mut usize) -> Result<String, String> {
        let shared = self.read_varu32()? as usize;
        let suffix_len = self.read_varu32()? as usize;
        if shared > prev.len() || !prev.is_char_boundary(shared) {
            return Err("CGR1 invalid front-coded prefix length".into());
        }
        let total = shared
            .checked_add(suffix_len)
            .ok_or("CGR1 front-coded length overflow")?;
        if total > *budget {
            return Err("CGR1 decoded shard string budget exceeded".into());
        }
        *budget -= total;
        let suffix_bytes = self.take(suffix_len)?;
        let suffix = std::str::from_utf8(suffix_bytes)
            .map_err(|e| format!("CGR1 invalid front-coded UTF-8: {e}"))?;
        let mut s = String::new();
        s.push_str(&prev[..shared]);
        s.push_str(suffix);
        Ok(s)
    }

    fn read_csr_compact(&mut self, name: &str, rows: usize, max_edge: usize) -> Result<Csr, String> {
        let mode = self.read_u8()?;
        if mode > 1 {
            return Err(format!("CGR1 CSR `{name}` invalid mode {mode}"));
        }
        let is_delta = mode == 1;
        let rem_rows = self.buf.len().saturating_sub(self.pos);
        if rows > rem_rows {
            return Err(format!("CGR1 CSR `{name}` rows truncated"));
        }
        let mut offsets = Vec::new();
        offsets.push(0u32);
        let mut edges = Vec::new();
        for _ in 0..rows {
            let deg = self.read_varu32()? as usize;
            let rem = self.buf.len().saturating_sub(self.pos);
            if deg > rem {
                return Err(format!("CGR1 CSR `{name}` row truncated"));
            }
            let mut prev = 0u32;
            for _ in 0..deg {
                let raw_val = self.read_varu32()?;
                let dst = if is_delta {
                    prev.checked_add(raw_val)
                        .ok_or_else(|| format!("CGR1 CSR `{name}` delta overflow"))?
                } else {
                    raw_val
                };
                if (dst as usize) >= max_edge {
                    return Err(format!("CGR1 CSR `{name}` edge {dst} >= {max_edge}"));
                }
                edges.push(dst);
                prev = dst;
            }
            offsets.push(edges.len() as u32);
        }
        let csr = Csr { offsets, edges };
        csr.validate(name, rows, max_edge)?;
        Ok(csr)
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

pub(crate) fn encode_shard(shard: &Cgr1Shard) -> Result<Vec<u8>, String> {
    shard.rev_edges.validate("shard.rev_edges", shard.nodes.len(), shard.nodes.len())?;
    validate_strictly_sorted_keys("listed_tests", &shard.listed_tests)?;
    let mut out = Vec::with_capacity(256 + shard.nodes.len() * 20);
    write_str(&mut out, &shard.unit_key);
    write_u8(&mut out, u8::from(shard.unit_complete));
    write_varu32(&mut out, shard.listed_tests.len() as u32);
    let mut prev_test = "";
    for t in &shard.listed_tests {
        write_front_coded(&mut out, prev_test, t);
        prev_test = t.as_str();
    }
    write_varu32(&mut out, shard.nodes.len() as u32);
    let mut prev_demangled = "";
    for n in &shard.nodes {
        if (n.flags & !NODE_KNOWN_FLAGS) != 0 {
            return Err(format!("unknown CGR1 node flags 0x{:x}", n.flags));
        }
        let mut hdr = n.flags as u8;
        let has_bridge = n.bridge_id != [0u8; 16];
        let has_raw = !n.sym_key.is_empty();
        let has_test = !n.test_name.is_empty();
        if has_test {
            hdr |= WIRE_NODE_HAS_TEST;
        }
        if has_raw {
            hdr |= WIRE_NODE_HAS_RAW_SYM;
        }
        if has_bridge {
            hdr |= WIRE_NODE_HAS_BRIDGE;
        }
        write_u8(&mut out, hdr);
        write_front_coded(&mut out, prev_demangled, &n.demangled_path);
        prev_demangled = n.demangled_path.as_str();
        if has_bridge {
            out.extend_from_slice(&n.bridge_id);
        }
        if has_raw {
            write_str(&mut out, &n.sym_key);
        }
        if has_test {
            if let Ok(idx) = shard
                .listed_tests
                .binary_search_by(|t| t.as_bytes().cmp(n.test_name.as_bytes()))
            {
                write_varu32(&mut out, idx as u32);
            } else {
                write_varu32(&mut out, shard.listed_tests.len() as u32);
                write_str(&mut out, &n.test_name);
            }
        }
    }
    write_csr_compact(&mut out, &shard.rev_edges);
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
    let mut str_budget = MAX_DECODED_SHARD_STRING_BYTES;
    let unit_key = cur.read_str()?;
    let unit_complete = cur.read_u8()? != 0;
    let n_listed = cur.read_varu32()? as usize;
    let mut listed_tests = Vec::new();
    let mut prev_test = String::new();
    for _ in 0..n_listed {
        let t = cur.read_front_coded(&prev_test, &mut str_budget)?;
        prev_test.clone_from(&t);
        listed_tests.push(t);
    }
    validate_strictly_sorted_keys("listed_tests", &listed_tests)?;

    let n_nodes = cur.read_varu32()? as usize;
    let mut nodes = Vec::new();
    let mut prev_demangled = String::new();
    for _ in 0..n_nodes {
        let hdr = cur.read_u8()?;
        let flags = u32::from(hdr & 0x1F);
        if (flags & !NODE_KNOWN_FLAGS) != 0 {
            return Err(format!("CGR1 unknown node flags 0x{flags:x}"));
        }
        let demangled_path = cur.read_front_coded(&prev_demangled, &mut str_budget)?;
        prev_demangled.clone_from(&demangled_path);
        let bridge_id = if (hdr & WIRE_NODE_HAS_BRIDGE) != 0 {
            cur.read_bytes16()?
        } else {
            [0u8; 16]
        };
        let sym_key = if (hdr & WIRE_NODE_HAS_RAW_SYM) != 0 {
            let s = cur.read_str()?;
            if s.len() > str_budget {
                return Err("CGR1 decoded shard string budget exceeded".into());
            }
            str_budget -= s.len();
            s
        } else {
            String::new()
        };
        let test_name = if (hdr & WIRE_NODE_HAS_TEST) != 0 {
            let idx = cur.read_varu32()? as usize;
            if idx < listed_tests.len() {
                let t = &listed_tests[idx];
                if t.len() > str_budget {
                    return Err("CGR1 decoded shard string budget exceeded".into());
                }
                str_budget -= t.len();
                t.clone()
            } else if idx == listed_tests.len() {
                let s = cur.read_str()?;
                if s.len() > str_budget {
                    return Err("CGR1 decoded shard string budget exceeded".into());
                }
                str_budget -= s.len();
                s
            } else {
                return Err(format!("CGR1 test_name index {idx} out of range"));
            }
        } else {
            String::new()
        };
        nodes.push(Cgr1Node {
            sym_key,
            demangled_path,
            bridge_id,
            flags,
            test_name,
        });
    }
    let rev_edges = cur.read_csr_compact("shard.rev_edges", n_nodes, n_nodes)?;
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

/// Pure zero-I/O byte range source for lazy `CGR1` archive reading (in-memory slice or seek-only file).
pub trait Cgr1ByteSource {
    fn total_len(&self) -> u64;
    fn read_exact_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String>;
}

struct Cgr1SliceSource {
    raw: Vec<u8>,
}

impl Cgr1ByteSource for Cgr1SliceSource {
    fn total_len(&self) -> u64 {
        self.raw.len() as u64
    }

    fn read_exact_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let start = usize::try_from(offset).map_err(|_| "CGR1 offset overflow".to_string())?;
        let end = start.checked_add(len).ok_or("CGR1 range overflow")?;
        if end > self.raw.len() {
            return Err(format!(
                "CGR1 read out of bounds ({end} > {})",
                self.raw.len()
            ));
        }
        Ok(self.raw[start..end].to_vec())
    }
}

/// Validated, lazy-loading `CGR1` archive.
/// Opening reads ONLY Header + Directory; shards are read, verified, and decoded on demand.
pub struct Cgr1Archive {
    pub header: Cgr1Header,
    pub dir: Cgr1Directory,
    source: Box<dyn Cgr1ByteSource>,
    pub loaded_shards_count: usize,
    shard_cache: BTreeMap<u32, Cgr1Shard>,
}

impl Cgr1Archive {
    pub fn from_bytes(raw: Vec<u8>) -> Result<Self, String> {
        Self::from_source(Box::new(Cgr1SliceSource { raw }))
    }

    /// Opens a `CGR1` archive from any seekable byte source without reading shard payloads.
    pub fn from_source(mut source: Box<dyn Cgr1ByteSource>) -> Result<Self, String> {
        let total_len = source.total_len();
        if total_len < 56 {
            return Err("CGR1 archive truncated (smaller than minimum header)".into());
        }
        let prefix = source.read_exact_at(0, 12)?;
        if &prefix[0..4] != CGR1_MAGIC {
            return Err(format!("invalid CGR1 magic: {:?}", &prefix[0..4]));
        }
        let version = u32::from_le_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
        if version != CGR1_VERSION {
            return Err(format!("unsupported CGR1 version {version}"));
        }
        let sha_len = u32::from_le_bytes([prefix[8], prefix[9], prefix[10], prefix[11]]) as usize;
        if sha_len > 256 {
            return Err("CGR1 baseline_sha exceeds 256B cap".into());
        }
        let header_end = 12usize
            .checked_add(sha_len)
            .and_then(|v| v.checked_add(44))
            .ok_or("CGR1 header length overflow")?;
        if (header_end as u64) > total_len {
            return Err("CGR1 header truncated".into());
        }
        let header_raw = source.read_exact_at(0, header_end)?;
        let mut cur = Cursor::new(&header_raw);
        let _ = cur.take(8)?;
        let baseline_sha = cur.read_str()?;
        let build_digest = cur.read_bytes32()?;
        let unit_count = cur.read_u32()?;
        let dir_len = cur.read_u32()?;
        if dir_len > MAX_DIR_BYTES {
            return Err("CGR1 directory exceeds 64 MiB cap".into());
        }
        let crc_pos = cur.pos;
        let header_dir_crc = cur.read_u32()?;
        let dir_bytes = source.read_exact_at(header_end as u64, dir_len as usize)?;

        let mut header_zero = header_raw;
        header_zero[crc_pos..crc_pos + 4].copy_from_slice(&[0u8; 4]);
        let computed_crc =
            crc32_ieee_update(crc32_ieee_update(0xFFFF_FFFF, &header_zero), &dir_bytes) ^ 0xFFFF_FFFF;
        if computed_crc != header_dir_crc {
            return Err(format!(
                "CGR1 header+dir CRC mismatch: got 0x{computed_crc:08x}, expected 0x{header_dir_crc:08x}"
            ));
        }

        let dir = decode_directory(&dir_bytes, unit_count as usize)?;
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
            source,
            loaded_shards_count: 0,
            shard_cache: BTreeMap::new(),
        })
    }

    /// Lazily reads, CRC32+BLAKE3 verifies, and caches a single unit shard.
    pub fn load_shard(&mut self, unit_id: u32) -> Result<&Cgr1Shard, String> {
        if !self.shard_cache.contains_key(&unit_id) {
            let u = self
                .dir
                .units
                .get(unit_id as usize)
                .ok_or_else(|| format!("CGR1 unit_id {unit_id} out of bounds"))?;
            let end = u
                .shard_offset
                .checked_add(u64::from(u.shard_len))
                .ok_or("CGR1 shard slice overflow")?;
            if end > self.source.total_len() {
                return Err(format!(
                    "CGR1 shard `{}` out of archive bounds ({end} > {})",
                    u.unit_key,
                    self.source.total_len()
                ));
            }
            let raw_shard = self.source.read_exact_at(u.shard_offset, u.shard_len as usize)?;
            let shard = decode_shard(&raw_shard, u.shard_crc, &u.shard_blake3)?;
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
