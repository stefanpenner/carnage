//! Workspace and per-crate `[metadata.carnage]` pack, capability, and rule-toggle config.

use std::collections::BTreeSet;

use serde::Serialize;

/// Workspace-level path-glob policy override from `[workspace.metadata.carnage.paths."<glob>"]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PathOverride {
    pub glob: String,
    pub packs: Option<Vec<String>>,
    pub hot: Option<bool>,
    pub allow_io: Option<bool>,
    pub allow_ffi: Option<bool>,
    pub allow_os: Option<bool>,
    pub enable: BTreeSet<String>,
    pub disable: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct WorkspaceTiers {
    pub explicit: bool,
    pub fast: bool,
    pub safe: bool,
    pub live: bool,
    pub verify: bool,
    pub promises: bool,
    pub proven: bool,
    pub enable: BTreeSet<String>,
    pub disable: BTreeSet<String>,
    pub exclude: Vec<String>,
    pub paths: Vec<PathOverride>,
}

fn seg_glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Match a workspace-relative path against a glob pattern (`**`, `*`, `?`) in O(|pattern| * |path|).
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p_norm = pattern.replace('\\', "/");
    let s_norm = path.replace('\\', "/");
    let p_segs: Vec<&str> = p_norm
        .trim_start_matches("./")
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let s_segs: Vec<&str> = s_norm
        .trim_start_matches("./")
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let sn = s_segs.len();
    let mut prev = vec![false; sn + 1];
    let mut curr = vec![false; sn + 1];
    prev[0] = true;
    for &p_seg in &p_segs {
        curr.fill(false);
        if p_seg == "**" {
            curr[0] = prev[0];
            for si in 1..=sn {
                curr[si] = prev[si] || curr[si - 1];
            }
        } else {
            for si in 1..=sn {
                if prev[si - 1] && seg_glob_match(p_seg, s_segs[si - 1]) {
                    curr[si] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[sn]
}

fn toggle_conflicts(a: &str, b: &str) -> bool {
    a == b
        || a.rsplit_once("::").is_some_and(|(_, tail)| tail == b)
        || b.rsplit_once("::").is_some_and(|(_, tail)| tail == a)
}

fn apply_pack_list(out: &mut WorkspaceTiers, packs: &[String]) {
    out.explicit = true;
    out.fast = false;
    out.safe = false;
    out.live = false;
    out.verify = false;
    out.promises = false;
    out.proven = false;
    for tier in packs {
        match tier.as_str() {
            "fast" => out.fast = true,
            "safe" => out.safe = true,
            "live" => out.live = true,
            "promises" => {
                out.promises = true;
                out.live = true;
            }
            "verify" | "proven" => {
                out.verify = true;
                out.proven = true;
            }
            _ => {}
        }
    }
}

impl WorkspaceTiers {
    /// Returns `true` if `rel_path` matches any `[workspace.metadata.carnage].exclude` glob.
    pub fn is_excluded(&self, rel_path: &str) -> bool {
        self.exclude.iter().any(|g| glob_match(g, rel_path))
    }

    /// Resolve effective `(WorkspaceTiers, CrateMeta)` for `rel_path` by applying
    /// workspace defaults, matching `paths."<glob>"` blocks top to bottom, and
    /// preserving explicit crate `[package.metadata.carnage]` overrides (including `core = true`).
    pub fn resolve_for_file(&self, rel_path: &str, crate_meta: &CrateMeta) -> (Self, CrateMeta) {
        if self.paths.is_empty() {
            return (self.clone(), crate_meta.clone());
        }
        let mut eff_ws = Self {
            explicit: self.explicit,
            fast: self.fast,
            safe: self.safe,
            live: self.live,
            verify: self.verify,
            promises: self.promises,
            proven: self.proven,
            enable: self.enable.clone(),
            disable: self.disable.clone(),
            exclude: Vec::new(),
            paths: Vec::new(),
        };
        let mut path_hot: Option<bool> = None;
        let mut path_allow_io: Option<bool> = None;
        let mut path_allow_ffi: Option<bool> = None;
        let mut path_allow_os: Option<bool> = None;

        for ov in &self.paths {
            if !glob_match(&ov.glob, rel_path) {
                continue;
            }
            if let Some(packs) = &ov.packs {
                apply_pack_list(&mut eff_ws, packs);
            }
            if let Some(h) = ov.hot {
                path_hot = Some(h);
            }
            if let Some(io) = ov.allow_io {
                path_allow_io = Some(io);
            }
            if let Some(ffi) = ov.allow_ffi {
                path_allow_ffi = Some(ffi);
            }
            if let Some(os) = ov.allow_os {
                path_allow_os = Some(os);
            }
            for rule in &ov.enable {
                eff_ws.disable.retain(|d| !toggle_conflicts(d, rule));
                eff_ws.enable.insert(rule.clone());
            }
            for rule in &ov.disable {
                eff_ws.enable.retain(|e| !toggle_conflicts(e, rule));
                eff_ws.disable.insert(rule.clone());
            }
        }

        let mut eff_meta = crate_meta.clone();
        if !eff_meta.has_explicit_hot() && path_hot == Some(true) {
            eff_meta.hot = true;
        }
        if !eff_meta.tcb {
            if !eff_meta.has_explicit_allow_io() && path_allow_io == Some(true) {
                eff_meta.allow_io = CapabilityScope::All;
            }
            if !eff_meta.has_explicit_allow_ffi() && path_allow_ffi == Some(true) {
                eff_meta.allow_ffi = CapabilityScope::All;
            }
            if !eff_meta.has_explicit_allow_os() && path_allow_os == Some(true) {
                eff_meta.allow_os = CapabilityScope::All;
            }
        }
        (eff_ws, eff_meta)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub enum CapabilityScope {
    #[default]
    None,
    All,
    Modules(Vec<String>),
}

impl CapabilityScope {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "true" => return Some(Self::All),
            "false" => return Some(Self::None),
            _ => {}
        }
        let mut rest = value.strip_prefix('[')?.strip_suffix(']')?;
        let mut modules = Vec::new();
        while !rest.trim().is_empty() {
            let (entry, next) = crate::toml_fields::split_outside_quotes(rest, ',');
            let module = crate::toml_fields::string_value(entry)?;
            if module
                .split("::")
                .any(|segment| syn::parse_str::<syn::Ident>(segment).is_err())
            {
                return None;
            }
            modules.push(module);
            rest = next.unwrap_or_default();
        }
        Some(if modules.is_empty() {
            Self::None
        } else {
            Self::Modules(modules)
        })
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    pub fn matches_file(&self, rel_file: &str) -> bool {
        let modules = match self {
            Self::None => return false,
            Self::All => return true,
            Self::Modules(modules) => modules,
        };
        let parts = rel_file.split(['/', '\\']);
        if parts.clone().any(|part| matches!(part, "" | "." | "..")) {
            return false;
        }
        // Anchor at the source root so a sibling's nested module cannot inherit a grant.
        let mut source = parts.clone();
        if !source.any(|part| part == "src") {
            source = parts;
        }
        modules.iter().any(|module| {
            let mut path = source.clone().peekable();
            for segment in module.split("::") {
                let Some(part) = path.next() else {
                    return false;
                };
                if segment.is_empty() || segment.contains('.') {
                    return false;
                }
                if path.peek().is_none() {
                    if part.strip_suffix(".rs") != Some(segment) {
                        return false;
                    }
                } else if part != segment {
                    return false;
                }
            }
            true
        })
    }
}

const EXPLICIT_HOT: u8 = 1 << 0;
const EXPLICIT_ALLOW_IO: u8 = 1 << 1;
const EXPLICIT_ALLOW_FFI: u8 = 1 << 2;
const EXPLICIT_ALLOW_OS: u8 = 1 << 3;

/// Tracks which crate keys were explicitly written (including `= false`) so workspace
/// `paths."<glob>"` defaults never clobber an explicit local crate opt-out.
#[derive(Debug, Clone, Default, Eq, Serialize)]
pub struct ExplicitCrateKeys(u8);

impl PartialEq for ExplicitCrateKeys {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CrateMeta {
    pub hot: bool,
    pub hot_modules: Vec<String>,
    pub tcb: bool,
    pub allow_native: Vec<String>,
    pub allowed_deps: Option<Vec<String>>,
    pub allow_io: CapabilityScope,
    pub allow_ffi: CapabilityScope,
    pub allow_os: CapabilityScope,
    pub invalid_grant: bool,
    pub enable: BTreeSet<String>,
    pub disable: BTreeSet<String>,
    pub explicit_keys: ExplicitCrateKeys,
}

impl CrateMeta {
    fn has_explicit_hot(&self) -> bool {
        self.hot || !self.hot_modules.is_empty() || (self.explicit_keys.0 & EXPLICIT_HOT) != 0
    }

    fn has_explicit_allow_io(&self) -> bool {
        !self.allow_io.is_none() || (self.explicit_keys.0 & EXPLICIT_ALLOW_IO) != 0
    }

    fn has_explicit_allow_ffi(&self) -> bool {
        !self.allow_ffi.is_none() || (self.explicit_keys.0 & EXPLICIT_ALLOW_FFI) != 0
    }

    fn has_explicit_allow_os(&self) -> bool {
        !self.allow_os.is_none() || (self.explicit_keys.0 & EXPLICIT_ALLOW_OS) != 0
    }

    pub fn is_tcb_crate(&self, safe_tier: bool) -> bool {
        self.tcb
            || (safe_tier
                && self.allow_ffi.is_none()
                && self.allow_io.is_none()
                && self.allow_os.is_none())
    }

    pub fn requires_forbid_unsafe(&self, safe_tier: bool) -> bool {
        self.tcb || (safe_tier && self.allow_ffi.is_none())
    }

    pub fn file_requires_tcb(&self, safe_tier: bool, rel_file: &str) -> bool {
        self.tcb || (safe_tier && !self.allow_ffi.matches_file(rel_file))
    }

    pub fn file_allows_io(&self, rel_file: &str) -> bool {
        !self.tcb && self.allow_io.matches_file(rel_file)
    }

    pub fn file_allows_os(&self, rel_file: &str) -> bool {
        !self.tcb && self.allow_os.matches_file(rel_file)
    }

    pub fn file_requires_sans_io(&self, safe_tier: bool, rel_file: &str) -> bool {
        self.tcb || (safe_tier && !self.file_allows_io(rel_file))
    }

    pub fn config_conflicts(&self, crate_name: &str) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        if self.invalid_grant {
            keys.insert(format!("tcb {crate_name}::invalid_grant"));
        }
        if self.tcb
            && (!self.allow_io.is_none() || !self.allow_ffi.is_none() || !self.allow_os.is_none())
        {
            keys.insert(format!("tcb {crate_name}::conflicting_grants"));
        }
        keys
    }

    /// Returns true if `rel_file` falls under `hot = true` or a scoped `hot = ["mod"]` entry.
    pub fn file_is_hot(&self, rel_file: &str) -> bool {
        if self.hot {
            return true;
        }
        if self.hot_modules.is_empty() {
            return false;
        }
        let norm = rel_file.replace('\\', "/");
        self.hot_modules.iter().any(|m| {
            let m = m.trim_matches('/');
            norm.ends_with(&format!("/{m}.rs"))
                || norm.ends_with(&format!("/{m}/mod.rs"))
                || norm.contains(&format!("/src/{m}/"))
                || norm == format!("{m}.rs")
        })
    }
}

/// Parses `[workspace.metadata.carnage]` from a root `Cargo.toml`.
pub fn parse_workspace_tiers(cargo_toml: &str) -> WorkspaceTiers {
    let mut out = WorkspaceTiers::default();
    for (key, value) in crate::toml_fields::fields(cargo_toml, "workspace.metadata.carnage") {
        match key.as_str() {
            "profile" if crate::toml_fields::string_value(&value).as_deref() == Some("narrow") => {
                out.explicit = true;
                out.fast = true;
                out.safe = true;
                out.live = true;
                out.verify = true;
                out.promises = true;
                out.proven = true;
            }
            "packs" | "tiers" if value.starts_with('[') => {
                out.explicit = true;
                for tier in crate::toml_fields::strings(&value) {
                    match tier.as_str() {
                        "fast" => out.fast = true,
                        "safe" => out.safe = true,
                        "live" => out.live = true,
                        "promises" => {
                            out.promises = true;
                            out.live = true;
                        }
                        "verify" | "proven" => {
                            out.verify = true;
                            out.proven = true;
                        }
                        _ => {}
                    }
                }
            }
            "enable" | "enable_rules" if value.starts_with('[') => {
                out.enable.extend(crate::toml_fields::strings(&value));
            }
            "disable" | "disable_rules" if value.starts_with('[') => {
                out.disable.extend(crate::toml_fields::strings(&value));
            }
            "exclude" if value.starts_with('[') => {
                out.exclude.extend(crate::toml_fields::strings(&value));
            }
            _ => {}
        }
    }
    for (glob, kvs) in
        crate::toml_fields::keyed_subtables(cargo_toml, "workspace.metadata.carnage.paths")
    {
        let mut ov = PathOverride {
            glob,
            ..Default::default()
        };
        for (key, value) in kvs {
            match key.as_str() {
                "packs" | "tiers" if value.starts_with('[') => {
                    ov.packs = Some(crate::toml_fields::strings(&value));
                }
                "hot" if value == "true" || value == "false" => {
                    ov.hot = Some(value == "true");
                }
                "allow_io" if value == "true" || value == "false" => {
                    ov.allow_io = Some(value == "true");
                }
                "allow_ffi" if value == "true" || value == "false" => {
                    ov.allow_ffi = Some(value == "true");
                }
                "allow_os" if value == "true" || value == "false" => {
                    ov.allow_os = Some(value == "true");
                }
                "enable" | "enable_rules" if value.starts_with('[') => {
                    ov.enable.extend(crate::toml_fields::strings(&value));
                }
                "disable" | "disable_rules" if value.starts_with('[') => {
                    ov.disable.extend(crate::toml_fields::strings(&value));
                }
                _ => {}
            }
        }
        out.paths.push(ov);
    }
    out
}

pub fn parse_crate_meta(cargo_toml: &str) -> CrateMeta {
    let mut meta = CrateMeta::default();
    for (key, value) in crate::toml_fields::fields(cargo_toml, "package.metadata.carnage") {
        match key.as_str() {
            "core" | "tcb" => meta.tcb |= value == "true",
            "allow_io" | "allow_ffi" | "allow_os" => {
                let scope = CapabilityScope::parse(&value);
                meta.invalid_grant |= scope.is_none();
                if key == "allow_io" {
                    meta.explicit_keys.0 |= EXPLICIT_ALLOW_IO;
                    meta.allow_io = scope.unwrap_or_default();
                } else if key == "allow_ffi" {
                    meta.explicit_keys.0 |= EXPLICIT_ALLOW_FFI;
                    meta.allow_ffi = scope.unwrap_or_default();
                } else {
                    meta.explicit_keys.0 |= EXPLICIT_ALLOW_OS;
                    meta.allow_os = scope.unwrap_or_default();
                }
            }
            "hot" if value == "true" => {
                meta.explicit_keys.0 |= EXPLICIT_HOT;
                meta.hot = true;
            }
            "hot" if value == "false" => {
                meta.explicit_keys.0 |= EXPLICIT_HOT;
                meta.hot = false;
            }
            "hot" if value.starts_with('[') => {
                meta.explicit_keys.0 |= EXPLICIT_HOT;
                meta.hot_modules = crate::toml_fields::strings(&value);
            }
            "allow_native" => meta.allow_native = crate::toml_fields::strings(&value),
            "allowed_deps" => meta.allowed_deps = Some(crate::toml_fields::strings(&value)),
            "enable" | "enable_rules" if value.starts_with('[') => {
                meta.enable.extend(crate::toml_fields::strings(&value));
            }
            "disable" | "disable_rules" if value.starts_with('[') => {
                meta.disable.extend(crate::toml_fields::strings(&value));
            }
            _ => {}
        }
    }
    meta
}
