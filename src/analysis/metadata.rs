//! Opt-in Cargo/rustc metadata loader, config/toolchain guards, feature closure, and 3-valued cfg evaluator.
use super::*;
use quote::ToTokens;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    env, fs,
    os::unix::fs::DirBuilderExt,
    path::{Component, Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use syn::{Attribute, Lit, LitStr, Token, parse::Parse, parse::ParseStream, spanned::Spanned};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempTargetDir(PathBuf);
impl TempTargetDir {
    fn new() -> Result<Self, String> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            env::temp_dir().join(format!("rattle-meta-{}-{stamp}-{seq}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| format!("create temp target dir: {e}"))?;
        Ok(Self(path))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempTargetDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CfgVal {
    True,
    False,
    Unknown,
}

impl CfgVal {
    pub(super) fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }
    pub(super) fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
    pub(super) fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct HostCfg {
    pub(super) host_triple: String,
    pub(super) flags: Set,
    pub(super) kvs: Map<Set>,
    pub(super) raw_lines: Vec<String>,
}

#[derive(Clone, Debug)]
enum CfgPred {
    Flag(String),
    KeyValue(String, String),
    All(Vec<CfgPred>),
    Any(Vec<CfgPred>),
    Not(Box<CfgPred>),
    Bool(bool),
    Unknown,
}

fn parse_cfg_pred_list(input: ParseStream) -> syn::Result<Vec<CfgPred>> {
    let mut items = Vec::new();
    while !input.is_empty() {
        items.push(input.parse::<CfgPred>()?);
        if input.peek(Token![,]) {
            let _: Token![,] = input.parse()?;
        } else {
            break;
        }
    }
    Ok(items)
}

impl Parse for CfgPred {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        if input.peek(syn::LitBool) {
            let b: syn::LitBool = input.parse()?;
            return Ok(Self::Bool(b.value));
        }
        let ident: syn::Ident = input.parse()?;
        let name = ident.to_string();
        if input.peek(Token![=]) {
            let _: Token![=] = input.parse()?;
            let lit: Lit = input.parse()?;
            if let Lit::Str(s) = lit {
                return Ok(Self::KeyValue(name, s.value()));
            }
            return Ok(Self::Unknown);
        }
        if input.peek(syn::token::Paren) {
            let content;
            syn::parenthesized!(content in input);
            let args = parse_cfg_pred_list(&content)?;
            return match name.as_str() {
                "all" => Ok(Self::All(args)),
                "any" => Ok(Self::Any(args)),
                "not" if args.len() == 1 => {
                    Ok(Self::Not(Box::new(args.into_iter().next().unwrap())))
                }
                _ => Ok(Self::Unknown),
            };
        }
        Ok(Self::Flag(name))
    }
}

struct CfgAttrArgs {
    pred: CfgPred,
    metas: Vec<proc_macro2::TokenStream>,
}

impl Parse for CfgAttrArgs {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let pred: CfgPred = input.parse()?;
        let mut metas = Vec::new();
        while input.peek(Token![,]) {
            let _: Token![,] = input.parse()?;
            if input.is_empty() {
                break;
            }
            let mut ts = proc_macro2::TokenStream::new();
            while !input.is_empty() && !input.peek(Token![,]) {
                let tt: proc_macro2::TokenTree = input.parse()?;
                ts.extend(std::iter::once(tt));
            }
            if !ts.is_empty() {
                metas.push(ts);
            }
        }
        Ok(Self { pred, metas })
    }
}

impl HostCfg {
    fn eval_pred(&self, pred: &CfgPred, active_features: &Set, uncertain_features: &Set) -> CfgVal {
        match pred {
            CfgPred::Bool(true) => CfgVal::True,
            CfgPred::Bool(false) => CfgVal::False,
            CfgPred::Unknown => CfgVal::Unknown,
            CfgPred::All(list) => list.iter().fold(CfgVal::True, |acc, p| {
                acc.and(self.eval_pred(p, active_features, uncertain_features))
            }),
            CfgPred::Any(list) => list.iter().fold(CfgVal::False, |acc, p| {
                acc.or(self.eval_pred(p, active_features, uncertain_features))
            }),
            CfgPred::Not(inner) => self
                .eval_pred(inner, active_features, uncertain_features)
                .not(),
            CfgPred::Flag(flag) => match flag.as_str() {
                "test" | "doctest" | "miri" | "fuzzing" => CfgVal::False,
                "debug_assertions" | "overflow_checks" | "ub_checks" | "panic"
                | "target_feature" => CfgVal::Unknown,
                "unix" | "windows" | "proc_macro" => {
                    if self.flags.contains(flag) {
                        CfgVal::True
                    } else {
                        CfgVal::False
                    }
                }
                _ => CfgVal::Unknown,
            },
            CfgPred::KeyValue(k, v) => match k.as_str() {
                "feature" => {
                    if uncertain_features.contains(v) {
                        CfgVal::Unknown
                    } else if active_features.contains(v) {
                        CfgVal::True
                    } else {
                        CfgVal::False
                    }
                }
                "target_feature" | "panic" | "debug_assertions" | "overflow_checks"
                | "ub_checks" => CfgVal::Unknown,
                "target_os"
                | "target_arch"
                | "target_endian"
                | "target_pointer_width"
                | "target_family"
                | "target_env"
                | "target_vendor"
                | "target_abi"
                | "target_has_atomic" => {
                    if self.kvs.get(k).is_some_and(|vals| vals.contains(v)) {
                        CfgVal::True
                    } else {
                        CfgVal::False
                    }
                }
                _ => CfgVal::Unknown,
            },
        }
    }

    pub(super) fn eval_target_expr(&self, target_expr: &str) -> CfgVal {
        let trimmed = target_expr.trim();
        if let Some(inner) = trimmed
            .strip_prefix("cfg(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let Ok(pred) = syn::parse_str::<CfgPred>(inner) else {
                return CfgVal::Unknown;
            };
            let empty = Set::new();
            self.eval_pred(&pred, &empty, &empty)
        } else if trimmed == self.host_triple {
            CfgVal::True
        } else {
            CfgVal::False
        }
    }
}

pub(super) struct ExpandedAttrs {
    pub(super) active: CfgVal,
    pub(super) attrs: Vec<Attribute>,
    pub(super) unknown_cfgs: Vec<(usize, String)>,
    pub(super) is_test: bool,
}

pub(super) fn expand_attrs(
    attrs: &[Attribute],
    host: &HostCfg,
    active_features: &Set,
    uncertain_features: &Set,
) -> ExpandedAttrs {
    let mut out = ExpandedAttrs {
        active: CfgVal::True,
        attrs: Vec::new(),
        unknown_cfgs: Vec::new(),
        is_test: false,
    };
    expand_attrs_inner(
        attrs,
        host,
        active_features,
        uncertain_features,
        0,
        &mut out,
    );
    out
}

fn expand_attrs_inner(
    attrs: &[Attribute],
    host: &HostCfg,
    active_features: &Set,
    uncertain_features: &Set,
    depth: usize,
    out: &mut ExpandedAttrs,
) {
    if depth > 16 {
        out.active = out.active.and(CfgVal::Unknown);
        out.unknown_cfgs
            .push((1, "cfg_attr nesting depth exceeded".into()));
        return;
    }
    for attr in attrs {
        let line = attr.span().start().line;
        if attr.path().is_ident("cfg") {
            let val = match attr.parse_args::<CfgPred>() {
                Ok(pred) => host.eval_pred(&pred, active_features, uncertain_features),
                Err(_) => CfgVal::Unknown,
            };
            out.active = out.active.and(val);
            if val == CfgVal::Unknown {
                out.unknown_cfgs
                    .push((line, attr.to_token_stream().to_string()));
            }
            continue;
        }
        if attr.path().is_ident("cfg_attr") {
            let parsed = attr.parse_args::<CfgAttrArgs>();
            let Ok(args) = parsed else {
                out.active = out.active.and(CfgVal::Unknown);
                out.unknown_cfgs
                    .push((line, attr.to_token_stream().to_string()));
                continue;
            };
            let val = host.eval_pred(&args.pred, active_features, uncertain_features);
            match val {
                CfgVal::False => {}
                CfgVal::Unknown => {
                    out.unknown_cfgs
                        .push((line, attr.to_token_stream().to_string()));
                }
                CfgVal::True => {
                    let mut expanded = Vec::new();
                    for meta_ts in args.metas {
                        let wrapped = quote::quote!(#[#meta_ts] struct _Dummy;);
                        if let Ok(item) = syn::parse2::<syn::ItemStruct>(wrapped) {
                            expanded.extend(item.attrs);
                        } else {
                            out.unknown_cfgs
                                .push((line, attr.to_token_stream().to_string()));
                        }
                    }
                    expand_attrs_inner(
                        &expanded,
                        host,
                        active_features,
                        uncertain_features,
                        depth + 1,
                        out,
                    );
                }
            }
            continue;
        }
        if attr.path().is_ident("test") {
            out.is_test = true;
            out.active = CfgVal::False;
            continue;
        }
        out.attrs.push(attr.clone());
    }
}

// --- Safe path & symlink helpers ---

pub(super) fn check_rel_no_symlinks(base: &Path, rel: &Path) -> Result<bool, String> {
    let mut cur = base.to_owned();
    for c in rel.components() {
        let Component::Normal(part) = c else {
            return Err(format!("non-local path {}", rel.display()));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.is_symlink() => return Err(format!("source symlink: {}", rel.display())),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(true)
}

pub(super) fn rel_inside_workspace(ws_root: &Path, full: &Path) -> Result<PathBuf, String> {
    let rel = full.strip_prefix(ws_root).map_err(|_| {
        format!(
            "path escapes workspace root {}: {}",
            ws_root.display(),
            full.display()
        )
    })?;
    if !check_rel_no_symlinks(ws_root, rel)? {
        return Err(format!("missing workspace path: {}", rel.display()));
    }
    Ok(rel.to_path_buf())
}

pub(super) fn norm_rel(rel: &Path) -> Result<String, String> {
    let mut parts = Vec::new();
    for c in rel.components() {
        let Component::Normal(part) = c else {
            return Err(format!("non-local path {}", rel.display()));
        };
        let s = part.to_str().ok_or("non-UTF8 source path")?;
        parts.push(s);
    }
    Ok(parts.join("/"))
}

pub(super) fn read_ws_file(ws_root: &Path, rel: &Path) -> Result<String, String> {
    if !check_rel_no_symlinks(ws_root, rel)? || !ws_root.join(rel).is_file() {
        return Err(format!("missing regular file: {}", rel.display()));
    }
    fs::read_to_string(ws_root.join(rel)).map_err(|e| format!("{}: {e}", rel.display()))
}

// --- Config & toolchain pre-flight guards (B9, R10, E3) ---

fn cargo_home_dir() -> Option<PathBuf> {
    if let Some(ch) = env::var_os("CARGO_HOME")
        && !ch.is_empty()
    {
        return Some(PathBuf::from(ch));
    }
    env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".cargo"))
}

fn user_cargo_home_configs() -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    if let Some(home) = cargo_home_dir() {
        for name in ["config.toml", "config"] {
            let p = home.join(name);
            if let Ok(canon) = fs::canonicalize(&p) {
                set.insert(canon);
            }
        }
    }
    set
}

fn check_build_target_value(
    val: &toml::Value,
    host_triple: &str,
    source_label: &str,
) -> Result<(), String> {
    match val {
        toml::Value::String(t) if t == host_triple => Ok(()),
        toml::Value::String(t) => Err(format!(
            "refused non-host build.target `{t}` in {source_label} (host is `{host_triple}`)"
        )),
        _ => Err(format!(
            "refused multi-target or non-string build.target in {source_label}"
        )),
    }
}

fn check_cargo_home_target(host_triple: &str) -> Result<(), String> {
    if let Some(env_target) = env::var_os("CARGO_BUILD_TARGET")
        && !env_target.is_empty()
    {
        let s = env_target.to_string_lossy();
        if s != host_triple {
            return Err(format!(
                "refused non-host CARGO_BUILD_TARGET `{s}` (host is `{host_triple}`)"
            ));
        }
    }
    if let Some(home) = cargo_home_dir() {
        for name in ["config.toml", "config"] {
            let p = home.join(name);
            if !p.is_file() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&p)
                && let Ok(doc) = text.parse::<toml::Table>()
                && let Some(target) = doc
                    .get("build")
                    .and_then(|v| v.as_table())
                    .and_then(|b| b.get("target"))
            {
                check_build_target_value(target, host_triple, &p.display().to_string())?;
            }
        }
    }
    Ok(())
}

fn bounded_pre_cargo_dirs(canonical_pkg_root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut cur = canonical_pkg_root;
    let mut found_git = false;
    let mut last_cargo_idx: Option<usize> = None;
    loop {
        if cur.join("Cargo.toml").is_file() {
            last_cargo_idx = Some(dirs.len());
        }
        dirs.push(cur.to_path_buf());
        if cur.join(".git").exists() {
            found_git = true;
            break;
        }
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }
    if found_git {
        return dirs;
    }
    // No .git in ancestors (e.g., scratch workspace under /tmp): stop at the highest Cargo.toml ancestor.
    if let Some(idx) = last_cargo_idx {
        dirs.truncate(idx + 1);
        dirs
    } else {
        vec![canonical_pkg_root.to_path_buf()]
    }
}

fn dirs_up_to_workspace(canonical_pkg_root: &Path, canonical_ws_root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut cur = canonical_pkg_root;
    loop {
        dirs.push(cur.to_path_buf());
        if cur == canonical_ws_root {
            break;
        }
        match cur.parent() {
            Some(parent) if parent != cur && parent.starts_with(canonical_ws_root) => cur = parent,
            _ => break,
        }
    }
    dirs
}

fn inspect_repo_configs(
    dirs: &[PathBuf],
    cargo_home_cfgs: &BTreeSet<PathBuf>,
    host_triple: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let mut found_files = Vec::new();
    for dir in dirs {
        let dot_cargo = dir.join(".cargo");
        if let Ok(meta) = fs::symlink_metadata(&dot_cargo) {
            if meta.is_symlink() {
                return Err(format!(
                    "refused symlinked .cargo directory: {}",
                    dot_cargo.display()
                ));
            }
            for name in ["config.toml", "config"] {
                let cfg_path = dot_cargo.join(name);
                let Ok(fmeta) = fs::symlink_metadata(&cfg_path) else {
                    continue;
                };
                if fmeta.is_symlink() {
                    return Err(format!(
                        "refused symlinked Cargo config: {}",
                        cfg_path.display()
                    ));
                }
                if !fmeta.is_file() {
                    continue;
                }
                if let Ok(canon) = fs::canonicalize(&cfg_path)
                    && cargo_home_cfgs.contains(&canon)
                {
                    continue;
                }
                let text = fs::read_to_string(&cfg_path)
                    .map_err(|e| format!("{}: {e}", cfg_path.display()))?;
                let doc = text
                    .parse::<toml::Table>()
                    .map_err(|e| format!("{}: {e}", cfg_path.display()))?;
                if doc.contains_key("include") {
                    return Err(format!(
                        "refused Cargo config `include` directive in {}",
                        cfg_path.display()
                    ));
                }
                if let Some(build) = doc.get("build").and_then(|v| v.as_table()) {
                    for forbidden in ["rustc", "rustc-wrapper", "rustc-workspace-wrapper"] {
                        if build.contains_key(forbidden) {
                            return Err(format!(
                                "refused [build] `{forbidden}` in {}",
                                cfg_path.display()
                            ));
                        }
                    }
                    if let (Some(target), Some(host)) = (build.get("target"), host_triple) {
                        check_build_target_value(target, host, &cfg_path.display().to_string())?;
                    }
                }
                found_files.push(cfg_path);
            }
        }
        for tc_name in ["rust-toolchain.toml", "rust-toolchain"] {
            let tc_path = dir.join(tc_name);
            let Ok(fmeta) = fs::symlink_metadata(&tc_path) else {
                continue;
            };
            if fmeta.is_symlink() {
                return Err(format!(
                    "refused symlinked toolchain file: {}",
                    tc_path.display()
                ));
            }
            if !fmeta.is_file() {
                continue;
            }
            let text =
                fs::read_to_string(&tc_path).map_err(|e| format!("{}: {e}", tc_path.display()))?;
            if let Ok(doc) = text.parse::<toml::Table>() {
                if doc
                    .get("toolchain")
                    .and_then(|v| v.as_table())
                    .is_some_and(|t| t.contains_key("path"))
                {
                    return Err(format!(
                        "refused [toolchain] `path` override in {}",
                        tc_path.display()
                    ));
                }
            } else {
                let trimmed = text.trim();
                if trimmed.starts_with('/') || trimmed.starts_with('.') || trimmed.contains('/') {
                    return Err(format!(
                        "refused toolchain path override in {}",
                        tc_path.display()
                    ));
                }
            }
            found_files.push(tc_path);
        }
    }
    Ok(found_files)
}

fn run_tool(program: &str, args: &[&str], cwd: &Path, target_dir: &Path) -> Result<String, String> {
    let out = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .env("CARGO_NET_OFFLINE", "true")
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .env("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER", "")
        .env("CARGO_TARGET_DIR", target_dir)
        .output()
        .map_err(|e| format!("failed to launch `{program}`: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "`{program} {}` failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("non-UTF8 output from `{program}`: {e}"))
}

fn query_host_cfg(cwd: &Path, target_dir: &Path) -> Result<HostCfg, String> {
    let vv = run_tool("rustc", &["-vV"], cwd, target_dir)?;
    let host_triple = vv
        .lines()
        .find_map(|line| line.strip_prefix("host:"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or("could not parse host triple from `rustc -vV`")?;

    let cfg_out = run_tool("rustc", &["--print=cfg"], cwd, target_dir)?;
    let mut flags = Set::new();
    let mut kvs: Map<Set> = Map::new();
    let mut raw_lines: Vec<String> = cfg_out
        .lines()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    raw_lines.sort();
    raw_lines.dedup();
    for line in &raw_lines {
        if let Some((k, rest)) = line.split_once('=') {
            let val = syn::parse_str::<LitStr>(rest.trim())
                .map(|s| s.value())
                .unwrap_or_else(|_| rest.trim().trim_matches('"').to_owned());
            kvs.entry(k.trim().to_owned()).or_default().insert(val);
        } else {
            flags.insert(line.clone());
        }
    }
    Ok(HostCfg {
        host_triple,
        flags,
        kvs,
        raw_lines,
    })
}

// --- Cargo metadata JSON structs ---

#[derive(Deserialize)]
struct CargoMetadata {
    packages: Vec<MetaPackage>,
    workspace_members: Vec<String>,
    workspace_root: String,
    resolve: Option<MetaResolve>,
}

#[derive(Deserialize)]
struct MetaPackage {
    id: String,
    name: String,
    edition: String,
    manifest_path: String,
    #[serde(default)]
    links: Option<String>,
    #[serde(default)]
    dependencies: Vec<MetaDep>,
    #[serde(default)]
    targets: Vec<MetaTarget>,
    #[serde(default)]
    features: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct MetaDep {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    optional: bool,
    #[serde(default = "default_true")]
    uses_default_features: bool,
    #[serde(default)]
    features: Vec<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    rename: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Deserialize)]
struct MetaTarget {
    name: String,
    kind: Vec<String>,
    src_path: String,
    #[serde(default)]
    edition: Option<String>,
}

#[derive(Deserialize)]
struct MetaResolve {
    nodes: Vec<MetaNode>,
}

#[derive(Deserialize)]
struct MetaNode {
    id: String,
    #[serde(default)]
    deps: Vec<MetaNodeDep>,
}

#[derive(Deserialize)]
struct MetaNodeDep {
    name: String,
    pkg: String,
    #[serde(default)]
    dep_kinds: Vec<MetaDepKind>,
}

#[derive(Deserialize)]
struct MetaDepKind {
    #[serde(default)]
    kind: Option<String>,
}

fn is_linkable_lib_target(t: &MetaTarget) -> bool {
    let has_lib = t.kind.iter().any(|k| {
        matches!(
            k.as_str(),
            "lib" | "rlib" | "dylib" | "cdylib" | "staticlib"
        )
    });
    let is_proc_macro = t.kind.iter().any(|k| k == "proc-macro");
    has_lib && !is_proc_macro
}

fn is_proc_macro_target(t: &MetaTarget) -> bool {
    t.kind.iter().any(|k| k == "proc-macro")
}

fn is_custom_build_target(t: &MetaTarget) -> bool {
    t.kind.iter().any(|k| k == "custom-build")
}

fn select_primary_target(pkg: &MetaPackage) -> Result<(&MetaTarget, bool, Set), String> {
    if let Some(lib) = pkg.targets.iter().find(|t| is_linkable_lib_target(t)) {
        let siblings: Set = pkg
            .targets
            .iter()
            .filter(|t| {
                t.kind
                    .iter()
                    .any(|k| matches!(k.as_str(), "bin" | "example" | "bench"))
            })
            .map(|t| format!("{}:{}", t.kind[0], t.name))
            .collect();
        return Ok((lib, true, siblings));
    }
    let bins: Vec<&MetaTarget> = pkg
        .targets
        .iter()
        .filter(|t| t.kind.iter().any(|k| k == "bin"))
        .collect();
    if bins.len() != 1 {
        return Err(format!(
            "package `{}` must have a library target or exactly one binary target (found {} bins)",
            pkg.name,
            bins.len()
        ));
    }
    let siblings: Set = pkg
        .targets
        .iter()
        .filter(|t| {
            t.kind
                .iter()
                .any(|k| matches!(k.as_str(), "example" | "bench"))
        })
        .map(|t| format!("{}:{}", t.kind[0], t.name))
        .collect();
    Ok((bins[0], false, siblings))
}

#[derive(Clone, Debug)]
pub(super) struct LoadedCrate {
    pub(super) pkg_name: String,
    pub(super) crate_ident: String,
    pub(super) edition: String,
    pub(super) manifest_rel: String,
    pub(super) manifest_dir_rel: PathBuf,
    pub(super) src_rel: String,
    pub(super) library: bool,
    pub(super) active_features: Set,
    pub(super) uncertain_features: Set,
    /// Extern crate identifier (e.g. `core_types`, `renamed_dep`) -> target workspace package name
    pub(super) workspace_externs: Map<String>,
    /// Extern crate identifier -> external package name (non-workspace normal deps)
    pub(super) external_externs: Map<String>,
    pub(super) build_script_rel: Option<String>,
    pub(super) has_proc_macro_self: bool,
}

pub(super) struct LoadedWorkspace {
    pub(super) workspace_root: PathBuf,
    pub(super) selected_pkg: String,
    pub(super) selected_target_pkg_rel: String,
    pub(super) default_features: bool,
    pub(super) host_cfg: HostCfg,
    pub(super) lockfile_mode: String,
    pub(super) workspace_root_above_input: bool,
    pub(super) crates: BTreeMap<String, LoadedCrate>,
    pub(super) unanalyzed_workspace_dependents: Set,
    pub(super) unanalyzed_sibling_targets: Set,
    pub(super) package_wide_hazards: Set,
    pub(super) extra_config_files: Map<String>,
    pub(super) issues: Map<BTreeSet<Finding>>,
    pub(super) selected_dependencies: Set,
}

fn dep_effective_key(dep: &MetaDep) -> &str {
    dep.rename.as_deref().unwrap_or(&dep.name)
}

fn find_workspace_dep_target<'a>(
    dep: &MetaDep,
    ws_by_dir: &BTreeMap<PathBuf, &'a MetaPackage>,
    ws_by_name: &BTreeMap<&'a str, &'a MetaPackage>,
) -> Option<&'a MetaPackage> {
    if let Some(p) = &dep.path
        && let Ok(canon) = fs::canonicalize(p)
        && let Some(pkg) = ws_by_dir.get(&canon)
    {
        return Some(*pkg);
    }
    ws_by_name.get(dep.name.as_str()).copied()
}

pub(super) fn scan_with_metadata(
    package_root: &Path,
    cli_features: Set,
    default_features: bool,
) -> Result<(Inventory, ResolutionSummary), String> {
    let canonical_pkg_root = fs::canonicalize(package_root)
        .map_err(|e| format!("canonicalize {}: {e}", package_root.display()))?;
    let cargo_home_cfgs = user_cargo_home_configs();

    // Step A pre-flight guard: refuse repo-local rustc/wrapper/include/toolchain.path BEFORE running rustc or cargo.
    let pre_dirs = bounded_pre_cargo_dirs(&canonical_pkg_root);
    inspect_repo_configs(&pre_dirs, &cargo_home_cfgs, None)?;

    let temp_target = TempTargetDir::new()?;
    let host_cfg = query_host_cfg(&canonical_pkg_root, temp_target.path())?;

    // Check host-target constraints (CARGO_BUILD_TARGET, $CARGO_HOME/config*, repo-local configs).
    check_cargo_home_target(&host_cfg.host_triple)?;
    inspect_repo_configs(&pre_dirs, &cargo_home_cfgs, Some(&host_cfg.host_triple))?;

    // Phase 1 metadata: --no-deps --offline (never creates or modifies Cargo.lock).
    let manifest_arg = canonical_pkg_root.join("Cargo.toml");
    let manifest_str = manifest_arg
        .to_str()
        .ok_or("non-UTF8 package manifest path")?;
    let no_deps_json = run_tool(
        "cargo",
        &[
            "metadata",
            "--format-version=1",
            "--no-deps",
            "--offline",
            "--manifest-path",
            manifest_str,
        ],
        &canonical_pkg_root,
        temp_target.path(),
    )?;
    let no_deps_meta: CargoMetadata = serde_json::from_str(&no_deps_json)
        .map_err(|e| format!("parse cargo metadata (--no-deps): {e}"))?;

    let canonical_ws_root = fs::canonicalize(&no_deps_meta.workspace_root)
        .map_err(|e| format!("canonicalize workspace_root: {e}"))?;
    if !canonical_pkg_root.starts_with(&canonical_ws_root) {
        return Err("selected package lies outside cargo workspace_root".into());
    }
    let workspace_root_above_input = canonical_ws_root != canonical_pkg_root;

    // Step B guard: re-check all dirs from package_root up to canonical_ws_root inclusive, and hash configs.
    let ws_dirs = dirs_up_to_workspace(&canonical_pkg_root, &canonical_ws_root);
    let config_paths =
        inspect_repo_configs(&ws_dirs, &cargo_home_cfgs, Some(&host_cfg.host_triple))?;

    let mut extra_config_files: Map<String> = Map::new();
    // Hash workspace root Cargo.toml
    let ws_manifest_rel = PathBuf::from("Cargo.toml");
    extra_config_files.insert(
        "Cargo.toml".into(),
        hash(read_ws_file(&canonical_ws_root, &ws_manifest_rel)?),
    );
    for cfg_abs in config_paths {
        if let Ok(rel) = rel_inside_workspace(&canonical_ws_root, &cfg_abs) {
            let key = norm_rel(&rel)?;
            let raw = read_ws_file(&canonical_ws_root, &rel)?;
            extra_config_files.insert(key, hash(raw));
        }
    }

    // Lockfile policy: use --locked --offline iff Cargo.lock exists at workspace_root.
    let lock_rel = PathBuf::from("Cargo.lock");
    let has_lockfile = check_rel_no_symlinks(&canonical_ws_root, &lock_rel)?
        && canonical_ws_root.join(&lock_rel).is_file();
    let (meta, is_locked) = if has_lockfile {
        let lock_raw = read_ws_file(&canonical_ws_root, &lock_rel)?;
        extra_config_files.insert("Cargo.lock".into(), hash(lock_raw));
        let locked_json = run_tool(
            "cargo",
            &[
                "metadata",
                "--format-version=1",
                "--offline",
                "--locked",
                "--filter-platform",
                &host_cfg.host_triple,
                "--manifest-path",
                manifest_str,
            ],
            &canonical_pkg_root,
            temp_target.path(),
        )?;
        let locked_meta: CargoMetadata = serde_json::from_str(&locked_json)
            .map_err(|e| format!("parse cargo metadata (--locked): {e}"))?;
        (locked_meta, true)
    } else {
        (no_deps_meta, false)
    };

    let ws_member_ids: Set = meta.workspace_members.iter().cloned().collect();
    let mut pkg_by_id: BTreeMap<&str, &MetaPackage> = BTreeMap::new();
    let mut ws_by_dir: BTreeMap<PathBuf, &MetaPackage> = BTreeMap::new();
    let mut ws_by_name: BTreeMap<&str, &MetaPackage> = BTreeMap::new();
    for p in &meta.packages {
        pkg_by_id.insert(p.id.as_str(), p);
        if ws_member_ids.contains(&p.id) {
            let mp = Path::new(&p.manifest_path);
            if let Some(dir) = mp.parent()
                && let Ok(canon) = fs::canonicalize(dir)
            {
                ws_by_dir.insert(canon, p);
            }
            ws_by_name.insert(p.name.as_str(), p);
        }
    }

    // Match selected package by canonicalized manifest dir == canonical_pkg_root.
    let selected = *ws_by_dir.get(&canonical_pkg_root).ok_or_else(|| {
        format!(
            "selected package at {} not found in cargo workspace members",
            canonical_pkg_root.display()
        )
    })?;

    // Validate CLI features against selected package features + optional dep names.
    let selected_opt_deps: Set = selected
        .dependencies
        .iter()
        .filter(|d| d.optional)
        .map(|d| dep_effective_key(d).to_owned())
        .collect();
    for feat in &cli_features {
        if !selected.features.contains_key(feat) && !selected_opt_deps.contains(feat) {
            return Err(format!(
                "unknown feature `{feat}` for package `{}`",
                selected.name
            ));
        }
    }

    // --- Exact per-target normal host-active feature & dependency closure (B8, R9) ---
    let mut active_pkgs: Set = Set::from([selected.id.clone()]);
    let mut active_features: Map<Set> = Map::new();
    let mut uncertain_features: Map<Set> = Map::new();
    let mut active_opt_deps: Map<Set> = Map::new();
    let mut uncertain_opt_deps: Map<Set> = Map::new();

    if default_features && selected.features.contains_key("default") {
        active_features
            .entry(selected.id.clone())
            .or_default()
            .insert("default".into());
    }
    for f in &cli_features {
        active_features
            .entry(selected.id.clone())
            .or_default()
            .insert(f.clone());
        if selected_opt_deps.contains(f) {
            active_opt_deps
                .entry(selected.id.clone())
                .or_default()
                .insert(f.clone());
        }
    }

    // Fixed-point propagation across workspace packages (normal deps only).
    loop {
        let mut changed = false;
        let current_pkgs: Vec<String> = active_pkgs.iter().cloned().collect();
        for pkg_id in current_pkgs {
            let Some(&pkg) = pkg_by_id.get(pkg_id.as_str()) else {
                continue;
            };
            let pkg_opt_deps: Set = pkg
                .dependencies
                .iter()
                .filter(|d| d.kind.is_none() && d.optional)
                .map(|d| dep_effective_key(d).to_owned())
                .collect();

            // 1. Expand feature definitions in `pkg`.
            let cert_feats: Vec<String> = active_features
                .get(&pkg_id)
                .into_iter()
                .flatten()
                .cloned()
                .collect();
            let unc_feats: Vec<String> = uncertain_features
                .get(&pkg_id)
                .into_iter()
                .flatten()
                .cloned()
                .collect();

            for (feats, is_uncertain) in [(cert_feats, false), (unc_feats, true)] {
                for feat in feats {
                    let Some(entries) = pkg.features.get(&feat) else {
                        if pkg_opt_deps.contains(&feat) {
                            if is_uncertain {
                                if !active_opt_deps
                                    .get(&pkg_id)
                                    .is_some_and(|s| s.contains(&feat))
                                    && uncertain_opt_deps
                                        .entry(pkg_id.clone())
                                        .or_default()
                                        .insert(feat.clone())
                                {
                                    changed = true;
                                }
                            } else if active_opt_deps
                                .entry(pkg_id.clone())
                                .or_default()
                                .insert(feat.clone())
                            {
                                uncertain_opt_deps
                                    .entry(pkg_id.clone())
                                    .or_default()
                                    .remove(&feat);
                                changed = true;
                            }
                        }
                        continue;
                    };
                    for entry in entries {
                        if let Some(dep_name) = entry.strip_prefix("dep:") {
                            if is_uncertain {
                                if !active_opt_deps
                                    .get(&pkg_id)
                                    .is_some_and(|s| s.contains(dep_name))
                                    && uncertain_opt_deps
                                        .entry(pkg_id.clone())
                                        .or_default()
                                        .insert(dep_name.to_owned())
                                {
                                    changed = true;
                                }
                            } else if active_opt_deps
                                .entry(pkg_id.clone())
                                .or_default()
                                .insert(dep_name.to_owned())
                            {
                                uncertain_opt_deps
                                    .entry(pkg_id.clone())
                                    .or_default()
                                    .remove(dep_name);
                                changed = true;
                            }
                        } else if let Some((dep_name, dep_feat)) = entry.split_once("?/") {
                            // Weak dep feature: propagate ONLY if dep_name is already active/uncertain-active.
                            let dep_cert = active_opt_deps
                                .get(&pkg_id)
                                .is_some_and(|s| s.contains(dep_name))
                                || pkg.dependencies.iter().any(|d| {
                                    d.kind.is_none()
                                        && !d.optional
                                        && dep_effective_key(d) == dep_name
                                });
                            let dep_unc = uncertain_opt_deps
                                .get(&pkg_id)
                                .is_some_and(|s| s.contains(dep_name));
                            if dep_cert || dep_unc {
                                let prop_unc = is_uncertain || !dep_cert;
                                for d in pkg.dependencies.iter().filter(|d| {
                                    d.kind.is_none() && dep_effective_key(d) == dep_name
                                }) {
                                    let t_val = d
                                        .target
                                        .as_deref()
                                        .map(|t| host_cfg.eval_target_expr(t))
                                        .unwrap_or(CfgVal::True);
                                    if t_val == CfgVal::False {
                                        continue;
                                    }
                                    if let Some(target_pkg) =
                                        find_workspace_dep_target(d, &ws_by_dir, &ws_by_name)
                                    {
                                        let final_unc = prop_unc || t_val == CfgVal::Unknown;
                                        if final_unc {
                                            if !active_features
                                                .get(&target_pkg.id)
                                                .is_some_and(|s| s.contains(dep_feat))
                                                && uncertain_features
                                                    .entry(target_pkg.id.clone())
                                                    .or_default()
                                                    .insert(dep_feat.to_owned())
                                            {
                                                changed = true;
                                            }
                                        } else if active_features
                                            .entry(target_pkg.id.clone())
                                            .or_default()
                                            .insert(dep_feat.to_owned())
                                        {
                                            uncertain_features
                                                .entry(target_pkg.id.clone())
                                                .or_default()
                                                .remove(dep_feat);
                                            changed = true;
                                        }
                                    }
                                }
                            }
                        } else if let Some((dep_name, dep_feat)) = entry.split_once('/') {
                            // R9: dep/feat activates optional dep AND implicit feature if present on `pkg`.
                            if pkg_opt_deps.contains(dep_name) {
                                if is_uncertain {
                                    if !active_opt_deps
                                        .get(&pkg_id)
                                        .is_some_and(|s| s.contains(dep_name))
                                        && uncertain_opt_deps
                                            .entry(pkg_id.clone())
                                            .or_default()
                                            .insert(dep_name.to_owned())
                                    {
                                        changed = true;
                                    }
                                } else if active_opt_deps
                                    .entry(pkg_id.clone())
                                    .or_default()
                                    .insert(dep_name.to_owned())
                                {
                                    uncertain_opt_deps
                                        .entry(pkg_id.clone())
                                        .or_default()
                                        .remove(dep_name);
                                    changed = true;
                                }
                                if pkg.features.contains_key(dep_name) {
                                    if is_uncertain {
                                        if !active_features
                                            .get(&pkg_id)
                                            .is_some_and(|s| s.contains(dep_name))
                                            && uncertain_features
                                                .entry(pkg_id.clone())
                                                .or_default()
                                                .insert(dep_name.to_owned())
                                        {
                                            changed = true;
                                        }
                                    } else if active_features
                                        .entry(pkg_id.clone())
                                        .or_default()
                                        .insert(dep_name.to_owned())
                                    {
                                        uncertain_features
                                            .entry(pkg_id.clone())
                                            .or_default()
                                            .remove(dep_name);
                                        changed = true;
                                    }
                                }
                            }
                            for d in pkg
                                .dependencies
                                .iter()
                                .filter(|d| d.kind.is_none() && dep_effective_key(d) == dep_name)
                            {
                                let t_val = d
                                    .target
                                    .as_deref()
                                    .map(|t| host_cfg.eval_target_expr(t))
                                    .unwrap_or(CfgVal::True);
                                if t_val == CfgVal::False {
                                    continue;
                                }
                                if let Some(target_pkg) =
                                    find_workspace_dep_target(d, &ws_by_dir, &ws_by_name)
                                {
                                    let final_unc = is_uncertain || t_val == CfgVal::Unknown;
                                    if final_unc {
                                        if !active_features
                                            .get(&target_pkg.id)
                                            .is_some_and(|s| s.contains(dep_feat))
                                            && uncertain_features
                                                .entry(target_pkg.id.clone())
                                                .or_default()
                                                .insert(dep_feat.to_owned())
                                        {
                                            changed = true;
                                        }
                                    } else if active_features
                                        .entry(target_pkg.id.clone())
                                        .or_default()
                                        .insert(dep_feat.to_owned())
                                    {
                                        uncertain_features
                                            .entry(target_pkg.id.clone())
                                            .or_default()
                                            .remove(dep_feat);
                                        changed = true;
                                    }
                                }
                            }
                        } else {
                            // Local feature or optional dependency name.
                            if pkg.features.contains_key(entry) {
                                if is_uncertain {
                                    if !active_features
                                        .get(&pkg_id)
                                        .is_some_and(|s| s.contains(entry))
                                        && uncertain_features
                                            .entry(pkg_id.clone())
                                            .or_default()
                                            .insert(entry.clone())
                                    {
                                        changed = true;
                                    }
                                } else if active_features
                                    .entry(pkg_id.clone())
                                    .or_default()
                                    .insert(entry.clone())
                                {
                                    uncertain_features
                                        .entry(pkg_id.clone())
                                        .or_default()
                                        .remove(entry);
                                    changed = true;
                                }
                            }
                            if pkg_opt_deps.contains(entry) {
                                if is_uncertain {
                                    if !active_opt_deps
                                        .get(&pkg_id)
                                        .is_some_and(|s| s.contains(entry))
                                        && uncertain_opt_deps
                                            .entry(pkg_id.clone())
                                            .or_default()
                                            .insert(entry.clone())
                                    {
                                        changed = true;
                                    }
                                } else if active_opt_deps
                                    .entry(pkg_id.clone())
                                    .or_default()
                                    .insert(entry.clone())
                                {
                                    uncertain_opt_deps
                                        .entry(pkg_id.clone())
                                        .or_default()
                                        .remove(entry);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }

            // 2. Propagate active normal dependencies of `pkg`.
            for d in pkg.dependencies.iter().filter(|d| d.kind.is_none()) {
                let eff = dep_effective_key(d);
                let dep_cert = !d.optional
                    || active_opt_deps
                        .get(&pkg_id)
                        .is_some_and(|s| s.contains(eff));
                let dep_unc = d.optional
                    && uncertain_opt_deps
                        .get(&pkg_id)
                        .is_some_and(|s| s.contains(eff));
                if !dep_cert && !dep_unc {
                    continue;
                }
                let t_val = d
                    .target
                    .as_deref()
                    .map(|t| host_cfg.eval_target_expr(t))
                    .unwrap_or(CfgVal::True);
                if t_val == CfgVal::False {
                    continue;
                }
                let Some(target_pkg) = find_workspace_dep_target(d, &ws_by_dir, &ws_by_name) else {
                    continue;
                };
                if active_pkgs.insert(target_pkg.id.clone()) {
                    changed = true;
                }
                let edge_unc = !dep_cert || t_val == CfgVal::Unknown;
                let mut to_enable: Vec<&str> = d.features.iter().map(String::as_str).collect();
                if d.uses_default_features && target_pkg.features.contains_key("default") {
                    to_enable.push("default");
                }
                for f in to_enable {
                    if edge_unc {
                        if !active_features
                            .get(&target_pkg.id)
                            .is_some_and(|s| s.contains(f))
                            && uncertain_features
                                .entry(target_pkg.id.clone())
                                .or_default()
                                .insert(f.to_owned())
                        {
                            changed = true;
                        }
                    } else if active_features
                        .entry(target_pkg.id.clone())
                        .or_default()
                        .insert(f.to_owned())
                    {
                        uncertain_features
                            .entry(target_pkg.id.clone())
                            .or_default()
                            .remove(f);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Index resolve graph for locked extern crate names.
    let mut resolve_normal_deps: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    if let Some(res) = &meta.resolve {
        for node in &res.nodes {
            let list = resolve_normal_deps.entry(node.id.as_str()).or_default();
            for dep in &node.deps {
                let is_normal =
                    dep.dep_kinds.is_empty() || dep.dep_kinds.iter().any(|k| k.kind.is_none());
                if is_normal {
                    list.push((dep.name.as_str(), dep.pkg.as_str()));
                }
            }
        }
    }

    // Build LoadedCrate for every active workspace package.
    let mut crates: BTreeMap<String, LoadedCrate> = BTreeMap::new();
    let mut package_wide_hazards: Set = Set::new();
    let mut issues: Map<BTreeSet<Finding>> = Map::new();
    let mut any_active_external_dep = false;
    let mut unanalyzed_sibling_targets = Set::new();
    let mut selected_target_pkg_rel = String::new();
    let mut selected_dependencies = Set::new();

    for pkg_id in &active_pkgs {
        let pkg = pkg_by_id[pkg_id.as_str()];
        let is_selected = pkg.id == selected.id;
        let manifest_abs = Path::new(&pkg.manifest_path);
        let manifest_rel_pb = rel_inside_workspace(&canonical_ws_root, manifest_abs)?;
        let manifest_rel = norm_rel(&manifest_rel_pb)?;
        let manifest_dir_rel = manifest_rel_pb
            .parent()
            .unwrap_or_else(|| Path::new(""))
            .to_path_buf();

        // Check build.rs (custom-build) and package.links
        let build_script_rel =
            if let Some(bt) = pkg.targets.iter().find(|t| is_custom_build_target(t)) {
                let rel = rel_inside_workspace(&canonical_ws_root, Path::new(&bt.src_path))?;
                let rel_str = norm_rel(&rel)?;
                issues
                    .entry(manifest_rel.clone())
                    .or_default()
                    .insert(Finding::new(
                        "build",
                        1,
                        format!("build hook {rel_str} not run"),
                    ));
                package_wide_hazards.insert(format!("build_script:{}", pkg.name));
                Some(rel_str)
            } else {
                None
            };
        if pkg.links.is_some() {
            issues
                .entry(manifest_rel.clone())
                .or_default()
                .insert(Finding::new("foreign", 1, "native links"));
            package_wide_hazards.insert(format!("native_links:{}", pkg.name));
        }

        // Check if this package is a proc-macro itself.
        let has_proc_macro_self = pkg.targets.iter().any(is_proc_macro_target);
        if has_proc_macro_self {
            issues
                .entry(manifest_rel.clone())
                .or_default()
                .insert(Finding::new(
                    "build",
                    1,
                    format!("procedural macro workspace crate {}", pkg.name),
                ));
            package_wide_hazards.insert(format!("workspace_proc_macro:{}", pkg.name));
            if !is_selected {
                continue;
            }
        }

        let (primary, library, siblings) = if is_selected {
            select_primary_target(pkg)?
        } else {
            let Some(lib) = pkg.targets.iter().find(|t| is_linkable_lib_target(t)) else {
                continue;
            };
            (lib, true, Set::new())
        };
        if is_selected {
            unanalyzed_sibling_targets = siblings;
            let src_abs = Path::new(&primary.src_path);
            let pkg_dir = Path::new(&pkg.manifest_path)
                .parent()
                .ok_or("invalid package manifest_path")?;
            let rel_to_pkg = src_abs
                .strip_prefix(pkg_dir)
                .map_err(|_| "primary target outside package directory")?;
            selected_target_pkg_rel = norm_rel(rel_to_pkg)?;
        }

        let src_rel_pb = rel_inside_workspace(&canonical_ws_root, Path::new(&primary.src_path))?;
        let src_rel = norm_rel(&src_rel_pb)?;
        let crate_ident = primary.name.replace('-', "_");
        let edition = primary
            .edition
            .clone()
            .unwrap_or_else(|| pkg.edition.clone());

        // Map active normal deps to workspace_externs and external_externs.
        let mut workspace_externs = Map::new();
        let mut external_externs = Map::new();
        let resolved_for_pkg = resolve_normal_deps.get(pkg.id.as_str());

        for d in pkg.dependencies.iter().filter(|d| d.kind.is_none()) {
            if is_selected {
                selected_dependencies.insert(d.name.clone());
            }
            let eff = dep_effective_key(d);
            let dep_active = !d.optional
                || active_opt_deps.get(pkg_id).is_some_and(|s| s.contains(eff))
                || uncertain_opt_deps
                    .get(pkg_id)
                    .is_some_and(|s| s.contains(eff));
            if !dep_active {
                continue;
            }
            let t_val = d
                .target
                .as_deref()
                .map(|t| host_cfg.eval_target_expr(t))
                .unwrap_or(CfgVal::True);
            if t_val == CfgVal::False {
                continue;
            }
            if let Some(target_pkg) = find_workspace_dep_target(d, &ws_by_dir, &ws_by_name) {
                if target_pkg.targets.iter().any(is_proc_macro_target) {
                    issues
                        .entry(manifest_rel.clone())
                        .or_default()
                        .insert(Finding::new(
                            "build",
                            1,
                            format!("procedural macro workspace dependency {}", target_pkg.name),
                        ));
                    package_wide_hazards
                        .insert(format!("workspace_proc_macro:{}", target_pkg.name));
                    continue;
                }
                // Look up extern crate ident from resolve.nodes if present; else manifest fallback (R9).
                let extern_ident = resolved_for_pkg
                    .and_then(|list| {
                        let expected_fallback = d
                            .rename
                            .as_deref()
                            .or_else(|| {
                                target_pkg
                                    .targets
                                    .iter()
                                    .find(|t| is_linkable_lib_target(t))
                                    .map(|t| t.name.as_str())
                            })
                            .unwrap_or(&target_pkg.name)
                            .replace('-', "_");
                        list.iter()
                            .find(|(name, pid)| *pid == target_pkg.id && *name == expected_fallback)
                            .or_else(|| {
                                d.rename
                                    .is_none()
                                    .then(|| list.iter().find(|(_, pid)| *pid == target_pkg.id))
                                    .flatten()
                            })
                            .map(|(name, _)| (*name).to_owned())
                    })
                    .unwrap_or_else(|| {
                        let base = d
                            .rename
                            .as_deref()
                            .or_else(|| {
                                target_pkg
                                    .targets
                                    .iter()
                                    .find(|t| is_linkable_lib_target(t))
                                    .map(|t| t.name.as_str())
                            })
                            .unwrap_or(&target_pkg.name);
                        base.replace('-', "_")
                    });
                workspace_externs.insert(extern_ident, target_pkg.name.clone());
            } else {
                any_active_external_dep = true;
                let extern_ident = resolved_for_pkg
                    .and_then(|list| {
                        let expected = eff.replace('-', "_");
                        list.iter()
                            .find(|(name, _)| *name == expected)
                            .map(|(name, _)| (*name).to_owned())
                    })
                    .unwrap_or_else(|| eff.replace('-', "_"));
                external_externs.insert(extern_ident, d.name.clone());
            }
        }

        crates.insert(
            pkg.name.clone(),
            LoadedCrate {
                pkg_name: pkg.name.clone(),
                crate_ident,
                edition,
                manifest_rel,
                manifest_dir_rel,
                src_rel,
                library,
                active_features: active_features.remove(pkg_id).unwrap_or_default(),
                uncertain_features: uncertain_features.remove(pkg_id).unwrap_or_default(),
                workspace_externs,
                external_externs,
                build_script_rel,
                has_proc_macro_self,
            },
        );
    }

    let lockfile_mode = if is_locked {
        "locked".to_owned()
    } else if any_active_external_dep {
        issues
            .entry("Cargo.toml".into())
            .or_default()
            .insert(Finding::new(
                "dependency",
                1,
                "external dependencies unpinned without Cargo.lock",
            ));
        package_wide_hazards.insert("unpinned_external_deps".into());
        "no_deps_unpinned_external".to_owned()
    } else {
        "no_deps_workspace_only".to_owned()
    };

    // --- Unanalyzed workspace dependents (B10): reverse closure over ALL workspace members & ALL dep kinds ---
    let mut rev_ws: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for id in &ws_member_ids {
        let Some(&pkg) = pkg_by_id.get(id.as_str()) else {
            continue;
        };
        for d in &pkg.dependencies {
            if let Some(target_pkg) = find_workspace_dep_target(d, &ws_by_dir, &ws_by_name) {
                rev_ws
                    .entry(target_pkg.name.as_str())
                    .or_default()
                    .insert(pkg.name.as_str());
            }
        }
    }
    let loaded_pkg_names: Set = crates.keys().cloned().collect();
    let mut visited_deps: Set = loaded_pkg_names.clone();
    let mut queue: VecDeque<String> = loaded_pkg_names.iter().cloned().collect();
    let mut unanalyzed_workspace_dependents = Set::new();
    while let Some(name) = queue.pop_front() {
        for &dependent in rev_ws.get(name.as_str()).into_iter().flatten() {
            if visited_deps.insert(dependent.to_owned()) {
                if !loaded_pkg_names.contains(dependent) {
                    unanalyzed_workspace_dependents.insert(dependent.to_owned());
                }
                queue.push_back(dependent.to_owned());
            }
        }
    }

    let loaded = LoadedWorkspace {
        workspace_root: canonical_ws_root,
        selected_pkg: selected.name.clone(),
        selected_target_pkg_rel,
        default_features,
        host_cfg,
        lockfile_mode,
        workspace_root_above_input,
        crates,
        unanalyzed_workspace_dependents,
        unanalyzed_sibling_targets,
        package_wide_hazards,
        extra_config_files,
        issues,
        selected_dependencies,
    };

    resolve::resolve_workspace(loaded)
}
