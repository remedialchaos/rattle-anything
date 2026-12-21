//! M25 Rust-to-Rattle dialect porter for a named `std`-only profile (`rattle-anything/app-port-v1`).
//! Strictly read-only on the source Rust package, zero execution, exact line-pinned unsupported
//! span diagnostics, and isolated external Bazel workspace emission pinned to `@rattle//library/std`.
use crate::scaffold::wire_v2::check_crate_name;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};
use syn::{
    Expr, Item, Type,
    spanned::Spanned,
    visit::{self, Visit},
};

pub const APP_PORT_SCHEMA: &str = "rattle-anything/app-port-v1";
pub const SUPPORTED_PROFILE: &str = "std-only-2024";

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct UnsupportedSpan {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppPortReport {
    pub schema: String,
    pub profile: String,
    pub crate_name: String,
    pub source_sha256: String,
    pub read_only_verified: bool,
    pub packages: Vec<String>,
    pub unsupported_spans: Vec<UnsupportedSpan>,
    pub out_dir: String,
}

fn sha256_tree(root: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(root).map_err(|e| format!("{}: {e}", root.display()))?;
    if meta.is_symlink() || !meta.is_dir() {
        return Err(format!(
            "source root must be a real directory: {}",
            root.display()
        ));
    }
    let mut files = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let name = entry.file_name();
            if dir == root
                && name
                    .to_str()
                    .is_some_and(|n| matches!(n, "target" | ".git"))
            {
                continue;
            }
            let m = fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            if m.is_symlink() {
                return Err(format!(
                    "symlink refused in source package: {}",
                    p.display()
                ));
            }
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_str()
                    .ok_or("non-UTF8 path")?
                    .replace('\\', "/");
                files.insert(rel, fs::read(&p).map_err(|e| e.to_string())?);
            }
        }
    }
    let mut h = Sha256::new();
    for (rel, bytes) in files {
        h.update((rel.len() as u64).to_le_bytes());
        h.update(rel.as_bytes());
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    Ok(format!("{:x}", h.finalize()))
}

struct UnsupportedVisitor {
    file: String,
    spans: Vec<UnsupportedSpan>,
}

impl UnsupportedVisitor {
    fn record(&mut self, line: usize, kind: &str, detail: impl Into<String>) {
        let span = UnsupportedSpan {
            file: self.file.clone(),
            line,
            kind: kind.to_owned(),
            detail: detail.into(),
        };
        if !self.spans.contains(&span) {
            self.spans.push(span);
        }
    }
}

impl<'ast> Visit<'ast> for UnsupportedVisitor {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Fn(f) => {
                if f.sig.unsafety.is_some() {
                    self.record(
                        f.sig.span().start().line,
                        "unsafe",
                        format!("unsafe fn `{}`", f.sig.ident),
                    );
                }
                if f.sig.asyncness.is_some() {
                    self.record(
                        f.sig.span().start().line,
                        "async",
                        format!("async fn `{}`", f.sig.ident),
                    );
                }
                if f.sig.abi.is_some() {
                    self.record(
                        f.sig.span().start().line,
                        "foreign_ffi",
                        format!("extern fn `{}`", f.sig.ident),
                    );
                }
            }
            Item::ForeignMod(fm) => {
                self.record(
                    fm.span().start().line,
                    "foreign_ffi",
                    "extern foreign block",
                );
                return;
            }
            Item::Impl(im) if im.unsafety.is_some() => {
                self.record(im.span().start().line, "unsafe", "unsafe impl");
            }
            Item::Trait(tr) if tr.unsafety.is_some() => {
                self.record(tr.span().start().line, "unsafe", "unsafe trait");
            }
            Item::Union(u) => {
                self.record(
                    u.span().start().line,
                    "unsafe",
                    format!("union `{}`", u.ident),
                );
            }
            Item::Static(st) if !matches!(st.mutability, syn::StaticMutability::None) => {
                self.record(
                    st.span().start().line,
                    "unsafe",
                    format!("static mut `{}`", st.ident),
                );
            }
            _ => {}
        }
        visit::visit_item(self, item);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Unsafe(u) => {
                self.record(u.span().start().line, "unsafe", "unsafe block");
            }
            Expr::Async(a) => {
                self.record(a.span().start().line, "async", "async block");
            }
            Expr::Await(a) => {
                self.record(a.span().start().line, "async", "await expression");
            }
            Expr::Closure(cl) if cl.asyncness.is_some() => {
                self.record(cl.span().start().line, "async", "async closure");
            }
            Expr::Call(c) => {
                let txt = c.func.to_token_stream().to_string().replace(' ', "");
                if txt.ends_with("Command::new") || txt.contains("std::process::Command") {
                    self.record(
                        c.span().start().line,
                        "process_spawn",
                        "std::process::Command is omitted from Rattle std",
                    );
                }
            }
            _ => {}
        }
        visit::visit_expr(self, expr);
    }

    fn visit_type(&mut self, ty: &'ast Type) {
        match ty {
            Type::Ptr(p) => {
                self.record(p.span().start().line, "raw_pointer", "raw pointer type");
            }
            Type::TraitObject(t) => {
                self.record(t.span().start().line, "trait_object", "dyn Trait object");
            }
            Type::BareFn(bf) if bf.unsafety.is_some() || bf.abi.is_some() => {
                self.record(
                    bf.span().start().line,
                    "foreign_ffi",
                    "unsafe/extern function pointer type",
                );
            }
            _ => {}
        }
        visit::visit_type(self, ty);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let single_ident = m.path.get_ident().map(|i| i.to_string());
        if !matches!(
            single_ident.as_deref(),
            Some(
                "println"
                    | "eprintln"
                    | "print"
                    | "eprint"
                    | "format"
                    | "vec"
                    | "assert"
                    | "assert_eq"
                    | "assert_ne"
            )
        ) {
            let name = m.path.to_token_stream().to_string();
            self.record(
                m.span().start().line,
                "macro",
                format!("unsupported macro `{name}!`"),
            );
        }
        visit::visit_macro(self, m);
    }
}

fn annotate_source_with_markers(src: &str, spans: &[UnsupportedSpan], rel_file: &str) -> String {
    let mut by_line: BTreeMap<usize, Vec<&UnsupportedSpan>> = BTreeMap::new();
    for s in spans {
        if s.file == rel_file {
            by_line.entry(s.line).or_default().push(s);
        }
    }
    let mut out = String::new();
    for (idx, line) in src.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(list) = by_line.get(&line_no) {
            for sp in list {
                out.push_str(&format!(
                    "// UNSUPPORTED[{}@{}:{}]: {}\n",
                    sp.kind, sp.file, sp.line, sp.detail
                ));
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn collect_local_modules(
    source_pkg: &Path,
    parent_dir: &Path,
    items: &[Item],
    rs_files: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for item in items {
        if let Item::Mod(m) = item {
            if m.attrs.iter().any(|a| a.path().is_ident("path")) {
                return Err(format!(
                    "#[path] attribute on `mod {}` is unsupported in std-only-2024 profile",
                    m.ident
                ));
            }
            let mname = m.ident.to_string();
            if let Some((_, inner)) = &m.content {
                collect_local_modules(source_pkg, &parent_dir.join(&mname), inner, rs_files)?;
            } else {
                let file_cand = parent_dir.join(format!("{mname}.rs"));
                let dir_cand = parent_dir.join(&mname).join("mod.rs");
                let (chosen, next_dir) = if file_cand.exists() {
                    (file_cand, parent_dir.join(&mname))
                } else if dir_cand.exists() {
                    (dir_cand, parent_dir.join(&mname))
                } else {
                    return Err(format!("missing module file for `mod {mname}`"));
                };
                let meta = fs::symlink_metadata(&chosen)
                    .map_err(|e| format!("{}: {e}", chosen.display()))?;
                if meta.is_symlink() || !meta.is_file() {
                    return Err(format!(
                        "symlinked or non-regular module file: {}",
                        chosen.display()
                    ));
                }
                let rel = chosen
                    .strip_prefix(source_pkg)
                    .map_err(|e| e.to_string())?
                    .to_str()
                    .ok_or("non-UTF8 module path")?
                    .replace('\\', "/");
                if rs_files.contains_key(&rel) {
                    continue;
                }
                let msrc = fs::read_to_string(&chosen).map_err(|e| format!("{rel}: {e}"))?;
                let mast = syn::parse_file(&msrc).map_err(|e| format!("{rel}: {e}"))?;
                rs_files.insert(rel, msrc);
                collect_local_modules(source_pkg, &next_dir, &mast.items, rs_files)?;
            }
        }
    }
    Ok(())
}

pub fn port_std_only_app(
    source_pkg: &Path,
    out_dir: &Path,
    crate_name: &str,
) -> Result<AppPortReport, String> {
    check_crate_name(crate_name)?;
    let before_sha = sha256_tree(source_pkg)?;

    // Refuse symlinked out_dir or out_dir inside source_pkg before touching filesystem
    let src_canon = source_pkg.canonicalize().map_err(|e| e.to_string())?;
    if out_dir.exists() {
        let out_meta = fs::symlink_metadata(out_dir).map_err(|e| e.to_string())?;
        if out_meta.is_symlink() || !out_meta.is_dir() {
            return Err("out_dir must be a real directory (symlink refused)".into());
        }
        let out_canon = out_dir.canonicalize().map_err(|e| e.to_string())?;
        if out_canon.starts_with(&src_canon) {
            return Err(
                "out_dir must be outside source_pkg to preserve read-only guarantee".into(),
            );
        }
    } else if let Ok(abs_out) = std::path::absolute(out_dir)
        && abs_out.starts_with(&src_canon)
    {
        return Err("out_dir must be outside source_pkg to preserve read-only guarantee".into());
    }

    // Validate std-only-2024 Cargo.toml profile strictly
    let manifest_path = source_pkg.join("Cargo.toml");
    if manifest_path.is_symlink() || !manifest_path.is_file() {
        return Err("missing Cargo.toml in source package".into());
    }
    if source_pkg.join("build.rs").exists() {
        return Err("build.rs is forbidden in std-only-2024 profile".into());
    }
    let manifest_text =
        fs::read_to_string(&manifest_path).map_err(|e| format!("Cargo.toml: {e}"))?;
    let doc = manifest_text
        .parse::<toml::Table>()
        .map_err(|e| format!("Cargo.toml parse error: {e}"))?;
    let pkg_tbl = doc
        .get("package")
        .and_then(|v| v.as_table())
        .ok_or("missing [package] in Cargo.toml")?;
    if pkg_tbl.get("edition").and_then(|v| v.as_str()) != Some("2024") {
        return Err("std-only-2024 profile requires package.edition = \"2024\"".into());
    }
    if let Some(build_val) = pkg_tbl.get("build")
        && build_val.as_bool() != Some(false)
    {
        return Err("custom package.build script is forbidden in std-only-2024 profile".into());
    }
    if pkg_tbl.contains_key("links") {
        return Err(
            "package.links native library hook is forbidden in std-only-2024 profile".into(),
        );
    }
    if let Some(lib_tbl) = doc.get("lib").and_then(|v| v.as_table())
        && (lib_tbl.get("proc-macro").and_then(|v| v.as_bool()) == Some(true)
            || lib_tbl.get("proc_macro").and_then(|v| v.as_bool()) == Some(true))
    {
        return Err("proc-macro crates are forbidden in std-only-2024 profile".into());
    }
    for forbidden_top in ["workspace", "patch", "replace"] {
        if doc.contains_key(forbidden_top) {
            return Err(format!(
                "[{forbidden_top}] is forbidden in std-only-2024 profile"
            ));
        }
    }
    for section in ["dependencies", "build-dependencies"] {
        if let Some(tbl) = doc.get(section).and_then(|v| v.as_table())
            && !tbl.is_empty()
        {
            return Err(format!(
                "external [{section}] are forbidden in std-only-2024 profile"
            ));
        }
    }
    if let Some(targets) = doc.get("target").and_then(|v| v.as_table()) {
        for (tkey, tval) in targets {
            if let Some(ttbl) = tval.as_table() {
                for section in ["dependencies", "build-dependencies"] {
                    if let Some(deps) = ttbl.get(section).and_then(|v| v.as_table())
                        && !deps.is_empty()
                    {
                        return Err(format!(
                            "external [target.{tkey}.{section}] are forbidden in std-only-2024 profile"
                        ));
                    }
                }
            }
        }
    }

    let main_path = source_pkg.join("src/main.rs");
    if main_path.is_symlink() || !main_path.is_file() {
        return Err("missing src/main.rs in std-only CLI package".into());
    }
    let main_src = fs::read_to_string(&main_path).map_err(|e| format!("src/main.rs: {e}"))?;
    let main_ast = syn::parse_file(&main_src).map_err(|e| format!("src/main.rs: {e}"))?;

    // Recursively discover all local modules declared from src/main.rs
    let mut rs_files: BTreeMap<String, String> = BTreeMap::new();
    rs_files.insert("src/main.rs".into(), main_src);
    collect_local_modules(
        source_pkg,
        &source_pkg.join("src"),
        &main_ast.items,
        &mut rs_files,
    )?;

    // Collect exact line-pinned unsupported spans across all source files
    let mut all_spans = Vec::new();
    for (rel, src) in &rs_files {
        let ast = syn::parse_file(src).map_err(|e| format!("{rel}: {e}"))?;
        let mut v = UnsupportedVisitor {
            file: rel.clone(),
            spans: Vec::new(),
        };
        v.visit_file(&ast);
        all_spans.extend(v.spans);
    }
    all_spans.sort();

    // Emit isolated external Rattle Bazel workspace pinned to @rattle//library/std
    let pkg_dir = out_dir.join(crate_name);
    fs::create_dir_all(pkg_dir.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(pkg_dir.join("specs")).map_err(|e| e.to_string())?;
    fs::create_dir_all(pkg_dir.join("proofs")).map_err(|e| e.to_string())?;
    fs::write(out_dir.join(".bazelversion"), "9.3.1\n").map_err(|e| e.to_string())?;
    fs::write(
        out_dir.join("MODULE.bazel"),
        "bazel_dep(name = \"rattle\")\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        pkg_dir.join("BUILD.bazel"),
        format!(
            "load(\"@rattle//bazel:rules.bzl\", \"rattle_binary\")\n\n\
             rattle_binary(\n\
                 name = \"{crate_name}\",\n\
                 proved = True,\n\
                 deps = [\"@rattle//library/std\"],\n\
             )\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    fs::write(pkg_dir.join("specs/Lib.antt"), "mod specs where\n").map_err(|e| e.to_string())?;
    fs::write(
        pkg_dir.join("proofs/Lib.antt"),
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n",
    )
    .map_err(|e| e.to_string())?;

    for (rel, src) in &rs_files {
        let dest = pkg_dir.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let annotated = annotate_source_with_markers(src, &all_spans, rel);
        fs::write(&dest, annotated).map_err(|e| e.to_string())?;
    }

    // Verify source repo remained strictly byte-identical (read-only guarantee)
    let after_sha = sha256_tree(source_pkg)?;
    if before_sha != after_sha {
        return Err("source package mutated during read-only port-app".into());
    }

    let report = AppPortReport {
        schema: APP_PORT_SCHEMA.into(),
        profile: SUPPORTED_PROFILE.into(),
        crate_name: crate_name.to_owned(),
        source_sha256: before_sha,
        read_only_verified: true,
        packages: vec![format!("//{crate_name}:{crate_name}")],
        unsupported_spans: all_spans,
        out_dir: out_dir.display().to_string(),
    };
    fs::write(
        out_dir.join("app-port-manifest.json"),
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())?;
    Ok(report)
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    // Accepts `port-app SOURCE --out DIR [--crate NAME] [--json]`
    // or `port --app SOURCE --out DIR [--crate NAME] [--json]`
    let start_idx = if args.first().map(String::as_str) == Some("port")
        && args.get(1).map(String::as_str) == Some("--app")
    {
        2
    } else {
        1
    };
    let source = args
        .get(start_idx)
        .ok_or("missing SOURCE package directory")?;
    let mut out_dir: Option<String> = None;
    let mut crate_name = String::from("m25_app");
    let mut i = start_idx + 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out_dir = Some(args.get(i + 1).ok_or("missing --out DIR")?.clone());
                i += 2;
            }
            "--crate" => {
                crate_name = args.get(i + 1).ok_or("missing --crate NAME")?.clone();
                i += 2;
            }
            "--json" => i += 1,
            other => return Err(format!("unexpected option: {other}")),
        }
    }
    let out = out_dir.ok_or("missing --out DIR")?;
    let report = port_std_only_app(Path::new(source), Path::new(&out), &crate_name)?;
    println!(
        "{}",
        serde_json::to_string(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}
