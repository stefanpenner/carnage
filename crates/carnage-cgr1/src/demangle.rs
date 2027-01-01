//! Bounded, panic-free Rust legacy (`_ZN...E`) and v0 (`_R...`) symbol path demangler
//! (`#![forbid(unsafe_code)]`).
//!
//! Used by `cgr1::obj_reloc` to match emitted object symbols against concrete AST function
//! paths while rejecting malformed/truncated symbols so C exports never escape `INIT_ROOT`.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

const V0_MAX_DEPTH: usize = 32;
const V0_MAX_STEPS: usize = 512;
const V0_MAX_OUT_LEN: usize = 4096;
const V0_MAX_TOTAL_OUT: usize = 16_384;

/// Demangles Rust legacy (`_ZN...E`) and v0 (`_R...`) symbol names into canonical `::`-separated
/// path segments (stripping leading Mach-O `_` and hash disambiguators) for matching concrete
/// AST function paths.
pub fn demangle_rust_path(raw: &str) -> Option<String> {
    // Real Rust symbols ALWAYS carry a leading `_` (ELF `_ZN`/`_R`, Mach-O `__ZN`/`__R`).
    // Requiring a leading `_` plus a valid v0 root tag prevents unmangled C exports like `R2D2`
    // or `_R2D2` from being misclassified as Rust symbols.
    let s = raw.strip_prefix("__").or_else(|| raw.strip_prefix('_'))?;
    if let Some(rest) = s.strip_prefix("ZN") {
        return demangle_legacy(rest);
    }
    if let Some(rest) = s.strip_prefix('R')
        && matches!(
            rest.as_bytes().first(),
            Some(b'C' | b'N' | b'M' | b'X' | b'Y' | b'I' | b'W' | b'V')
        )
    {
        return demangle_v0_path(rest);
    }
    None
}

fn demangle_legacy(mut rest: &str) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    while !rest.is_empty() && !rest.starts_with('E') {
        let digits_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_end == 0 {
            return None;
        }
        let len: usize = rest[..digits_end].parse().ok()?;
        if len == 0 {
            return None;
        }
        rest = &rest[digits_end..];
        if len > rest.len() || !rest.is_char_boundary(len) {
            return None;
        }
        let seg = &rest[..len];
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.'))
        {
            return None;
        }
        rest = &rest[len..];
        parts.push(unescape_legacy_seg(seg));
    }
    // Require exact `E` terminator with zero trailing garbage so truncated/malformed C symbols
    // like `_ZN1c1f` never escape unmangled-export detection!
    if rest != "E" {
        return None;
    }
    if parts.last().is_some_and(|p| {
        p.len() == 17 && p.starts_with('h') && p[1..].bytes().all(|b| b.is_ascii_hexdigit())
    }) {
        parts.pop();
    }
    let out = parts.join("::");
    if out.is_empty() { None } else { Some(out) }
}

fn unescape_legacy_seg(seg: &str) -> String {
    let s = if seg.starts_with("_$") {
        &seg[1..]
    } else {
        seg
    };
    s.replace("$LT$", "<")
        .replace("$GT$", ">")
        .replace("$RF$", "&")
        .replace("$LP$", "(")
        .replace("$RP$", ")")
        .replace("$C$", ",")
        .replace("$SP$", "@")
        .replace("$BP$", "*")
        .replace("$u20$", " ")
        .replace("$u27$", "'")
        .replace("$u2b$", "+")
        .replace("$u3b$", ";")
        .replace("$u5b$", "[")
        .replace("$u5d$", "]")
        .replace("$u7b$", "{")
        .replace("$u7d$", "}")
        .replace("..", "::")
}

struct V0Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    steps: usize,
    out_bytes: usize,
    bound_lifetimes: usize,
    valid_path_starts: BTreeSet<usize>,
    valid_type_starts: BTreeSet<usize>,
    valid_const_starts: BTreeSet<usize>,
}

impl<'a> V0Parser<'a> {
    fn tick(&mut self) -> Option<()> {
        self.steps += 1;
        (self.steps <= V0_MAX_STEPS).then_some(())
    }

    fn charge_out(&mut self, len: usize) -> Option<()> {
        if len > V0_MAX_OUT_LEN {
            return None;
        }
        self.out_bytes = self.out_bytes.checked_add(len)?;
        (self.out_bytes <= V0_MAX_TOTAL_OUT).then_some(())
    }

    fn parse_base62(&mut self, pos: &mut usize) -> Option<usize> {
        self.tick()?;
        if *pos >= self.bytes.len() {
            return None;
        }
        if self.bytes[*pos] == b'_' {
            *pos += 1;
            return Some(0);
        }
        let mut acc: usize = 0;
        while *pos < self.bytes.len() {
            let b = self.bytes[*pos];
            if b == b'_' {
                *pos += 1;
                return acc.checked_add(1);
            }
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'z' => (b - b'a') as usize + 10,
                b'A'..=b'Z' => (b - b'A') as usize + 36,
                _ => return None,
            };
            acc = acc.checked_mul(62)?.checked_add(digit)?;
            *pos += 1;
        }
        None
    }

    fn parse_lifetime(&mut self, pos: &mut usize) -> Option<()> {
        let idx = self.parse_base62(pos)?;
        // `L_` (idx == 0) is an erased lifetime; `idx > 0` MUST reference an enclosing `G<n>_` binder.
        (idx <= self.bound_lifetimes).then_some(())
    }

    fn skip_opt_disambiguator(&mut self, pos: &mut usize) -> Option<()> {
        if *pos < self.bytes.len() && self.bytes[*pos] == b's' {
            *pos += 1;
            self.parse_base62(pos)?;
        }
        Some(())
    }

    fn parse_ident(&mut self, pos: &mut usize) -> Option<String> {
        self.tick()?;
        self.skip_opt_disambiguator(pos)?;
        // Fail closed on punycode (`u`-prefixed) non-ASCII idents rather than emitting
        // raw punycode that could diverge from AST names.
        if *pos < self.bytes.len() && self.bytes[*pos] == b'u' {
            return None;
        }
        let start = *pos;
        if start >= self.bytes.len() || !self.bytes[start].is_ascii_digit() {
            return None;
        }
        if self.bytes[start] == b'0' {
            *pos += 1;
        } else {
            while *pos < self.bytes.len() && self.bytes[*pos].is_ascii_digit() {
                *pos += 1;
            }
        }
        let len: usize = self.src.get(start..*pos)?.parse().ok()?;
        self.charge_out(len)?;
        if *pos < self.bytes.len() && self.bytes[*pos] == b'_' {
            *pos += 1;
        }
        let end = (*pos).checked_add(len)?;
        if end > self.bytes.len()
            || !self.src.is_char_boundary(*pos)
            || !self.src.is_char_boundary(end)
        {
            return None;
        }
        let ident = &self.src[*pos..end];
        if !ident.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        *pos = end;
        Some(ident.to_string())
    }

    fn parse_impl_path(&mut self, pos: &mut usize, depth: usize) -> Option<()> {
        self.tick()?;
        if depth > V0_MAX_DEPTH {
            return None;
        }
        self.skip_opt_disambiguator(pos)?;
        let _ = self.parse_path(pos, depth + 1, false)?;
        Some(())
    }

    fn parse_nested_path(&mut self, pos: &mut usize, depth: usize, is_root: bool) -> Option<String> {
        if *pos >= self.bytes.len() || !self.bytes[*pos].is_ascii_alphabetic() {
            return None;
        }
        let ns = self.bytes[*pos] as char;
        *pos += 1;
        let parent = self.parse_path(pos, depth + 1, false)?;
        let ident = self.parse_ident(pos)?;
        // Tag non-root non-type namespaces (e.g. `Nv` nested fn inside another fn)
        // so `_RNvNvC1c1a1f` (`c::a{v}::f`) NEVER collides with module path `_RNvNtC1c1a1f`.
        let s = if ident.is_empty() {
            format!("{parent}::{{{ns}}}")
        } else if !is_root && ns != 't' {
            if parent.is_empty() {
                format!("{ident}{{{ns}}}")
            } else {
                format!("{parent}::{ident}{{{ns}}}")
            }
        } else if parent.is_empty() {
            ident
        } else {
            format!("{parent}::{ident}")
        };
        self.charge_out(s.len())?;
        Some(s)
    }

    fn parse_generic_path(&mut self, pos: &mut usize, depth: usize, is_root: bool) -> Option<String> {
        let base = self.parse_path(pos, depth + 1, is_root)?;
        let mut non_lt_args: Vec<String> = Vec::new();
        while *pos < self.bytes.len() && self.bytes[*pos] != b'E' {
            self.tick()?;
            match self.bytes[*pos] {
                b'L' => {
                    *pos += 1;
                    self.parse_lifetime(pos)?;
                }
                b'K' => {
                    *pos += 1;
                    non_lt_args.push(self.parse_const(pos, depth + 1)?);
                }
                _ => non_lt_args.push(self.parse_type(pos, depth + 1)?),
            }
        }
        if *pos >= self.bytes.len() || self.bytes[*pos] != b'E' {
            return None;
        }
        *pos += 1;
        if non_lt_args.is_empty() {
            Some(base)
        } else {
            let s = format!("{base}<{}>", non_lt_args.join(", "));
            self.charge_out(s.len())?;
            Some(s)
        }
    }

    fn parse_path(&mut self, pos: &mut usize, depth: usize, is_root: bool) -> Option<String> {
        self.tick()?;
        if depth > V0_MAX_DEPTH || *pos >= self.bytes.len() {
            return None;
        }
        let start = *pos;
        let tag = self.bytes[*pos];
        *pos += 1;
        let out = match tag {
            b'C' => {
                let id = self.parse_ident(pos)?;
                if id.is_empty() {
                    return None;
                }
                id
            }
            b'M' => {
                self.parse_impl_path(pos, depth + 1)?;
                let ty = self.parse_type(pos, depth + 1)?;
                let s = format!("<{ty}>");
                self.charge_out(s.len())?;
                s
            }
            b'X' => {
                self.parse_impl_path(pos, depth + 1)?;
                let ty = self.parse_type(pos, depth + 1)?;
                let tr = self.parse_path(pos, depth + 1, false)?;
                let s = format!("<{ty} as {tr}>");
                self.charge_out(s.len())?;
                s
            }
            b'Y' => {
                let ty = self.parse_type(pos, depth + 1)?;
                let tr = self.parse_path(pos, depth + 1, false)?;
                let s = format!("<{ty} as {tr}>");
                self.charge_out(s.len())?;
                s
            }
            b'N' => self.parse_nested_path(pos, depth, is_root)?,
            b'I' => self.parse_generic_path(pos, depth, is_root)?,
            b'B' => {
                let target = self.parse_base62(pos)?;
                if target >= start || !self.valid_path_starts.contains(&target) {
                    return None;
                }
                let mut sub = target;
                self.parse_path(&mut sub, depth + 1, is_root)?
            }
            _ => return None,
        };
        if out.len() > V0_MAX_OUT_LEN {
            return None;
        }
        if tag != b'B' {
            self.valid_path_starts.insert(start);
        }
        Some(out)
    }

    fn parse_fn_sig_type(&mut self, pos: &mut usize, depth: usize) -> Option<String> {
        *pos += 1;
        let prev_lt = self.bound_lifetimes;
        if *pos < self.bytes.len() && self.bytes[*pos] == b'G' {
            *pos += 1;
            let n = self.parse_base62(pos)?;
            self.bound_lifetimes = self.bound_lifetimes.checked_add(n)?;
        }
        let res = (|| {
            if *pos < self.bytes.len() && self.bytes[*pos] == b'U' {
                *pos += 1;
            }
            if *pos < self.bytes.len() && self.bytes[*pos] == b'K' {
                *pos += 1;
                if *pos < self.bytes.len() && self.bytes[*pos] == b'C' {
                    *pos += 1;
                } else {
                    let abi = self.parse_ident(pos)?;
                    if abi.is_empty() {
                        return None;
                    }
                }
            }
            let mut params = Vec::new();
            while *pos < self.bytes.len() && self.bytes[*pos] != b'E' {
                self.tick()?;
                params.push(self.parse_type(pos, depth + 1)?);
            }
            if *pos >= self.bytes.len() || self.bytes[*pos] != b'E' {
                return None;
            }
            *pos += 1;
            let ret = self.parse_type(pos, depth + 1)?;
            let s = format!("fn({}) -> {ret}", params.join(", "));
            self.charge_out(s.len())?;
            Some(s)
        })();
        self.bound_lifetimes = prev_lt;
        res
    }

    fn parse_dyn_type(&mut self, pos: &mut usize, depth: usize) -> Option<String> {
        *pos += 1;
        let prev_lt = self.bound_lifetimes;
        if *pos < self.bytes.len() && self.bytes[*pos] == b'G' {
            *pos += 1;
            let n = self.parse_base62(pos)?;
            self.bound_lifetimes = self.bound_lifetimes.checked_add(n)?;
        }
        let res = (|| {
            let mut traits = Vec::new();
            while *pos < self.bytes.len() && self.bytes[*pos] != b'E' {
                self.tick()?;
                let tr = self.parse_path(pos, depth + 1, false)?;
                while *pos < self.bytes.len() && self.bytes[*pos] == b'p' {
                    *pos += 1;
                    let _ = self.parse_ident(pos)?;
                    let _ = self.parse_type(pos, depth + 1)?;
                }
                traits.push(tr);
            }
            if *pos >= self.bytes.len() || self.bytes[*pos] != b'E' {
                return None;
            }
            *pos += 1;
            Some(traits)
        })();
        self.bound_lifetimes = prev_lt;
        let traits = res?;
        // RFC 2603 REQUIRES a trailing lifetime `L<base62>` on `dyn` trait objects (outside binder)!
        if *pos >= self.bytes.len() || self.bytes[*pos] != b'L' {
            return None;
        }
        *pos += 1;
        self.parse_lifetime(pos)?;
        let s = format!("dyn {}", traits.join(" + "));
        self.charge_out(s.len())?;
        Some(s)
    }

    fn parse_compound_type(&mut self, pos: &mut usize, depth: usize, start: usize) -> Option<String> {
        let tag = self.bytes[*pos];
        match tag {
            b'C' | b'N' | b'M' | b'X' | b'Y' | b'I' => self.parse_path(pos, depth + 1, false),
            b'B' => {
                *pos += 1;
                let target = self.parse_base62(pos)?;
                if target >= start
                    || !(self.valid_type_starts.contains(&target)
                        || self.valid_path_starts.contains(&target))
                {
                    return None;
                }
                let mut sub = target;
                self.parse_type(&mut sub, depth + 1)
            }
            b'R' | b'Q' => {
                *pos += 1;
                if *pos < self.bytes.len() && self.bytes[*pos] == b'L' {
                    *pos += 1;
                    self.parse_lifetime(pos)?;
                }
                let inner = self.parse_type(pos, depth + 1)?;
                let s = if tag == b'R' {
                    format!("&{inner}")
                } else {
                    format!("&mut {inner}")
                };
                self.charge_out(s.len())?;
                Some(s)
            }
            b'P' | b'O' | b'S' => {
                *pos += 1;
                let inner = self.parse_type(pos, depth + 1)?;
                let s = match tag {
                    b'P' => format!("*const {inner}"),
                    b'O' => format!("*mut {inner}"),
                    _ => format!("[{inner}]"),
                };
                self.charge_out(s.len())?;
                Some(s)
            }
            b'A' => {
                *pos += 1;
                let inner = self.parse_type(pos, depth + 1)?;
                let len = self.parse_const(pos, depth + 1)?;
                let s = format!("[{inner}; {len}]");
                self.charge_out(s.len())?;
                Some(s)
            }
            b'T' => {
                *pos += 1;
                let mut elems = Vec::new();
                while *pos < self.bytes.len() && self.bytes[*pos] != b'E' {
                    self.tick()?;
                    elems.push(self.parse_type(pos, depth + 1)?);
                }
                if *pos >= self.bytes.len() || self.bytes[*pos] != b'E' {
                    return None;
                }
                *pos += 1;
                let s = format!("({})", elems.join(", "));
                self.charge_out(s.len())?;
                Some(s)
            }
            b'F' => self.parse_fn_sig_type(pos, depth),
            b'D' => self.parse_dyn_type(pos, depth),
            _ => None,
        }
    }

    fn parse_type(&mut self, pos: &mut usize, depth: usize) -> Option<String> {
        self.tick()?;
        if depth > V0_MAX_DEPTH || *pos >= self.bytes.len() {
            return None;
        }
        let start = *pos;
        if let Some(name) = v0_basic_type_name(self.bytes[*pos]) {
            *pos += 1;
            self.charge_out(name.len())?;
            return Some(name.to_string());
        }
        let tag = self.bytes[*pos];
        let out = self.parse_compound_type(pos, depth, start)?;
        if out.len() > V0_MAX_OUT_LEN {
            return None;
        }
        if tag != b'B' {
            self.valid_type_starts.insert(start);
        }
        Some(out)
    }

    fn parse_const(&mut self, pos: &mut usize, depth: usize) -> Option<String> {
        self.tick()?;
        if depth > V0_MAX_DEPTH || *pos >= self.bytes.len() {
            return None;
        }
        let start = *pos;
        match self.bytes[*pos] {
            b'p' => {
                *pos += 1;
                self.charge_out(1)?;
                Some("_".to_string())
            }
            b'B' => {
                *pos += 1;
                let target = self.parse_base62(pos)?;
                if target >= start || !self.valid_const_starts.contains(&target) {
                    return None;
                }
                let mut sub = target;
                self.parse_const(&mut sub, depth + 1)
            }
            _ => {
                let ty_tag = self.bytes[*pos];
                let _ty = self.parse_type(pos, depth + 1)?;
                let neg = if *pos < self.bytes.len() && self.bytes[*pos] == b'n' {
                    *pos += 1;
                    true
                } else {
                    false
                };
                let hex_start = *pos;
                // RFC 2603 permits lowercase hex digits only (`0-9`, `a-f`), no leading zero unless `"0"`.
                while *pos < self.bytes.len()
                    && matches!(self.bytes[*pos], b'0'..=b'9' | b'a'..=b'f')
                {
                    *pos += 1;
                    if *pos - hex_start > V0_MAX_OUT_LEN {
                        return None;
                    }
                }
                if *pos >= self.bytes.len() || self.bytes[*pos] != b'_' {
                    return None;
                }
                let hex = &self.src[hex_start..*pos];
                if hex.is_empty() || (hex.len() > 1 && hex.starts_with('0')) {
                    return None;
                }
                // Validate scalar const domains per RFC 2603 (exact bit width & valid Unicode char).
                if !is_valid_v0_scalar_const(ty_tag, neg, hex) {
                    return None;
                }
                self.charge_out(hex.len() + if neg { 3 } else { 2 })?;
                *pos += 1;
                self.valid_const_starts.insert(start);
                if neg {
                    Some(format!("-0x{hex}"))
                } else {
                    Some(format!("0x{hex}"))
                }
            }
        }
    }
}

fn is_valid_v0_scalar_const(ty_tag: u8, neg: bool, hex: &str) -> bool {
    let fits_signed = |bits: u32| -> bool {
        let Ok(v) = u128::from_str_radix(hex, 16) else {
            return false;
        };
        if bits == 128 {
            if neg {
                v <= (1u128 << 127)
            } else {
                v < (1u128 << 127)
            }
        } else {
            let lim = 1u128 << (bits - 1);
            if neg { v <= lim } else { v < lim }
        }
    };
    match ty_tag {
        b'b' => !neg && (hex == "0" || hex == "1"),
        b'c' => !neg && u32::from_str_radix(hex, 16).ok().and_then(char::from_u32).is_some(),
        b'h' => !neg && u8::from_str_radix(hex, 16).is_ok(),
        b't' => !neg && u16::from_str_radix(hex, 16).is_ok(),
        b'm' => !neg && u32::from_str_radix(hex, 16).is_ok(),
        b'y' | b'j' => !neg && u64::from_str_radix(hex, 16).is_ok(),
        b'o' => !neg && u128::from_str_radix(hex, 16).is_ok(),
        b'a' => fits_signed(8),
        b's' => fits_signed(16),
        b'l' => fits_signed(32),
        b'x' | b'i' => fits_signed(64),
        b'n' => fits_signed(128),
        _ => false,
    }
}

fn v0_basic_type_name(tag: u8) -> Option<&'static str> {
    match tag {
        b'a' => Some("i8"),
        b'b' => Some("bool"),
        b'c' => Some("char"),
        b'd' => Some("f64"),
        b'e' => Some("str"),
        b'f' => Some("f32"),
        b'h' => Some("u8"),
        b'i' => Some("isize"),
        b'j' => Some("usize"),
        b'l' => Some("i32"),
        b'm' => Some("u32"),
        b'n' => Some("i128"),
        b'o' => Some("u128"),
        b'p' => Some("_"),
        b's' => Some("i16"),
        b't' => Some("u16"),
        b'u' => Some("()"),
        b'v' => Some("..."),
        b'x' => Some("i64"),
        b'y' => Some("u64"),
        b'z' => Some("!"),
        _ => None,
    }
}

fn demangle_v0_path(rest: &str) -> Option<String> {
    let mut parser = V0Parser {
        src: rest,
        bytes: rest.as_bytes(),
        steps: 0,
        out_bytes: 0,
        bound_lifetimes: 0,
        valid_path_starts: BTreeSet::new(),
        valid_type_starts: BTreeSet::new(),
        valid_const_starts: BTreeSet::new(),
    };
    let mut pos = 0usize;
    let out = parser.parse_path(&mut pos, 0, true)?;
    // Optional RFC 2603 `<instantiating-crate>` path; reject any trailing garbage (e.g. `_RNvC1c1f!`)
    // so malformed C exports never escape unmangled-export detection.
    if pos < parser.bytes.len() {
        let _ = parser.parse_path(&mut pos, 0, false)?;
    }
    if pos != parser.bytes.len() || out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangle_legacy_strips_leading_underscore_angle_brackets_and_escapes() {
        let seg_inherent = "_$LT$ratatui_widgets..gauge..Gauge$GT$";
        let sym_inherent = format!(
            "__ZN{}{seg_inherent}12render_gauge17h0123456789abcdefE",
            seg_inherent.len()
        );
        assert_eq!(
            demangle_rust_path(&sym_inherent).as_deref(),
            Some("<ratatui_widgets::gauge::Gauge>::render_gauge")
        );
        let seg_trait = "_$LT$ratatui_widgets..gauge..Gauge$u20$as$u20$core..fmt..Debug$GT$";
        let sym_trait = format!(
            "_ZN{}{seg_trait}3fmt17h0123456789abcdefE",
            seg_trait.len()
        );
        assert_eq!(
            demangle_rust_path(&sym_trait).as_deref(),
            Some("<ratatui_widgets::gauge::Gauge as core::fmt::Debug>::fmt")
        );
        assert_eq!(
            unescape_legacy_seg("_$LT$$u5b$u8$u3b$$u20$4$u5d$$GT$"),
            "<[u8; 4]>"
        );
    }

    #[test]
    fn demangle_v0_resolves_backrefs_inherent_trait_lifetime_and_blocks_bombs() {
        // Free fn: `mycrate::leaf`
        assert_eq!(
            demangle_rust_path("_RNvCs123_7mycrate4leaf").as_deref(),
            Some("mycrate::leaf")
        );
        // Inherent impl with backward base-62 backref `B5_` -> offset 6 (`NtCs1_7mycrate5gauge`)
        let sym_inherent = "_RNvMs0_NtCs1_7mycrate5gaugeINtB5_5GaugeL_E12render_gauge";
        assert_eq!(
            demangle_rust_path(sym_inherent).as_deref(),
            Some("<mycrate::gauge::Gauge>::render_gauge")
        );
        // Non-lifetime generic `Gauge<i32>` keeps `<i32>` so it never collides with concrete `Gauge`!
        let sym_generic = "_RNvMs0_NtCs1_7mycrate5gaugeINtB5_5GaugelE12render_gauge";
        assert_eq!(
            demangle_rust_path(sym_generic).as_deref(),
            Some("<mycrate::gauge::Gauge<i32>>::render_gauge")
        );
        // Trait impl `X` with `B5_` -> offset 6 (`Cs1_7mycrate`) produces `<ty as tr>::method`
        let sym_trait = "_RNvXs0_Cs1_7mycrateNtB5_5GaugeNtCs2_4core5Debug3fmt";
        assert_eq!(
            demangle_rust_path(sym_trait).as_deref(),
            Some("<mycrate::Gauge as core::Debug>::fmt")
        );
        // Closure inside `leaf` gets `{C}` suffix so it never collides with `leaf` itself
        let sym_closure = "_RNCNvCs1_7mycrate4leaf0";
        assert_eq!(
            demangle_rust_path(sym_closure).as_deref(),
            Some("mycrate::leaf{v}::{C}")
        );
        // Nested function inside function (`Nv` under `Nv`) MUST NOT collide with module path (`Nv` under `Nt`)!
        assert_eq!(
            demangle_rust_path("_RNvNtC1c1a1f").as_deref(),
            Some("c::a::f")
        );
        assert_eq!(
            demangle_rust_path("_RNvNvC1c1a1f").as_deref(),
            Some("c::a{v}::f")
        );
        assert_ne!(
            demangle_rust_path("_RNvNvC1c1a1f"),
            demangle_rust_path("_RNvNtC1c1a1f")
        );
        // Trailing garbage, truncated legacy, empty legacy, invalid punctuation idents, and
        // mid-ident backrefs MUST all return `None` (never escape unmangled-export boundary!)
        assert_eq!(demangle_rust_path("_RNvC1c1f!"), None);
        assert_eq!(demangle_rust_path("_ZN1c1f"), None);
        assert_eq!(demangle_rust_path("_ZN0E"), None);
        assert_eq!(demangle_rust_path("_ZN1!E"), None);
        assert_eq!(demangle_rust_path("_RNvC1c1!"), None);
        assert_eq!(demangle_rust_path("_RNvC3C1x1fB3_"), None);
        assert_eq!(demangle_rust_path("_RINvC1c1fDC1aEE"), None);
        assert_eq!(demangle_rust_path("_RINvC1c1fKb2_E"), None);
        assert_eq!(demangle_rust_path("_RINvC1c1fKcd800_E"), None);
        assert_eq!(demangle_rust_path("_RINvC1c1fKh100_E"), None);
        assert_eq!(demangle_rust_path("_RINvC1c1fL0_E"), None);
        assert_eq!(demangle_rust_path("_RINvC1c1fKhFF_E"), None);
        assert_eq!(demangle_rust_path("_RINvC1c1fFK0EuE"), None);
        // Positive vs negative const generics remain distinct; punycode fails closed
        assert_eq!(
            demangle_rust_path("_RINvC1c1fKl1_E").as_deref(),
            Some("c::f<0x1>")
        );
        assert_eq!(
            demangle_rust_path("_RINvC1c1fKln1_E").as_deref(),
            Some("c::f<-0x1>")
        );
        assert_eq!(demangle_rust_path("_RNvC1cu3abc"), None);
        // Self-referential / forward / single-path exponential backref DAG bombs MUST fail closed!
        assert_eq!(demangle_rust_path("_RB_"), None);
        assert_eq!(demangle_rust_path("_RNvB0_4leaf"), None);
        assert_eq!(demangle_rust_path("_R2D2"), None);
        // Single syntactically valid RFC 2603 path with nested `I<path, arg0, arg1>E`:
        // `I(C1a, B_a, B_a)` where each layer is a single `T<prev, prev>E` tuple doubling 14 times!
        // Offset 0: `I`, 1..4: `C1a`, then `T` nodes referencing the previous `T` twice via `B<n>_`.
        fn enc_b62(off: usize) -> String {
            if off == 0 {
                return "B_".to_string();
            }
            let mut n = off - 1;
            let mut digits = Vec::new();
            const ALPHA: &[u8] =
                b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
            loop {
                digits.push(ALPHA[n % 62] as char);
                n /= 62;
                if n == 0 {
                    break;
                }
            }
            digits.reverse();
            format!("B{}_", digits.into_iter().collect::<String>())
        }
        // Build ONE valid path `_RIC1a <T0> <T1> ... <T13> E`:
        // Each `<Tk>` is `T <B(T_{k-1})> <B(T_{k-1})> E`, doubling expanded size 2^13 times!
        let mut dag = String::from("_RIC1a");
        let mut prev_off = dag.len() - 2;
        dag.push_str("TC1aC1aE"); // T0 at offset 4 -> "(a, a)"
        for _ in 0..13 {
            let b = enc_b62(prev_off);
            let cur_off = dag.len() - 2;
            dag.push('T');
            dag.push_str(&b);
            dag.push_str(&b);
            dag.push('E');
            prev_off = cur_off;
        }
        dag.push('E');
        assert_eq!(
            demangle_rust_path(&dag),
            None,
            "single-path syntactically valid exponential backref DAG bomb MUST hit step/out cap and return None"
        );
    }
}
