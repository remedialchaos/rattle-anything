//! Read-only package context snapshotting, path-dependency refusal, edition resolution,
//! body literal extraction, and --standalone-copy AST safety guard.
use crate::analysis::{self, Inventory};
use crate::scaffold::types::UnitSig;
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use syn::{
    Expr, Item, ItemFn, Lit, Pat, UseTree,
    visit::{self, Visit},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScaffoldContext {
    pub package_name: String,
    pub edition: String,
    pub library: bool,
    pub target: String,
    pub default_features: bool,
    pub features: BTreeSet<String>,
    pub package_files: BTreeMap<String, String>,
    pub workspace_rel: Option<String>,
    pub workspace_manifest_sha256: Option<String>,
    pub lockfile_rel: Option<String>,
    pub lockfile_sha256: Option<String>,
    pub has_external_deps: bool,
    pub body_literals: Vec<i128>,
    pub standalone_fn_source: Option<String>,
}

fn check_regular_unaliased(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.is_symlink() {
        return Err(format!(
            "symlink refused in package snapshot: {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!("expected regular file: {}", path.display()));
    }
    if meta.nlink() != 1 {
        return Err(format!(
            "hardlink alias refused in package snapshot: {}",
            path.display()
        ));
    }
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Hash every regular file under `package_root`, excluding only `target/` and `.git/`.
pub fn hash_package_files(package_root: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut files = BTreeMap::new();
    let mut stack = vec![package_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name();
            let path = entry.path();
            let rel = path.strip_prefix(package_root).map_err(|e| e.to_string())?;
            if rel.components().count() == 1 && matches!(name.to_str(), Some("target" | ".git")) {
                continue;
            }
            let meta =
                fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if meta.is_symlink() {
                return Err(format!(
                    "symlink refused in package snapshot: {}",
                    rel.display()
                ));
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                if meta.nlink() != 1 {
                    return Err(format!("hardlink alias refused: {}", rel.display()));
                }
                let rel_str = rel
                    .to_str()
                    .ok_or_else(|| format!("non-UTF8 path: {}", rel.display()))?
                    .to_owned();
                let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                files.insert(rel_str, analysis::hash(&bytes));
            }
        }
    }
    Ok(files)
}

fn find_workspace_root(
    package_root: &Path,
    member_doc: &toml::Table,
    manifest_bytes: &[u8],
) -> Result<Option<(PathBuf, toml::Table, String)>, String> {
    let pkg_abs = package_root.canonicalize().map_err(|e| e.to_string())?;
    if member_doc
        .get("workspace")
        .and_then(|v| v.as_table())
        .is_some()
    {
        return Ok(Some((
            pkg_abs,
            member_doc.clone(),
            analysis::hash(manifest_bytes),
        )));
    }
    let mut cur = pkg_abs.parent();
    while let Some(dir) = cur {
        let manifest = dir.join("Cargo.toml");
        if manifest.exists() {
            let bytes = check_regular_unaliased(&manifest)?;
            let text = String::from_utf8(bytes.clone())
                .map_err(|e| format!("{}: {e}", manifest.display()))?;
            let doc = text
                .parse::<toml::Table>()
                .map_err(|e| format!("{}: {e}", manifest.display()))?;
            if doc.get("workspace").and_then(|v| v.as_table()).is_some() {
                return Ok(Some((dir.to_path_buf(), doc, analysis::hash(&bytes))));
            }
            break;
        }
        cur = dir.parent();
    }
    Ok(None)
}

fn check_no_path_deps(
    member_doc: &toml::Table,
    ws_doc: Option<&toml::Table>,
) -> Result<bool, String> {
    let ws_deps = ws_doc
        .and_then(|d| d.get("workspace"))
        .and_then(|v| v.as_table())
        .and_then(|w| w.get("dependencies"))
        .and_then(|v| v.as_table());

    let mut has_external = false;
    let dep_tables = std::iter::once(member_doc).chain(
        member_doc
            .get("target")
            .and_then(|v| v.as_table())
            .into_iter()
            .flat_map(|t| t.values())
            .filter_map(|v| v.as_table()),
    );
    for table in dep_tables {
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            let Some(deps) = table.get(section).and_then(|v| v.as_table()) else {
                continue;
            };
            for (dep_name, spec) in deps {
                if section == "dependencies" {
                    has_external = true;
                }
                if let Some(tbl) = spec.as_table() {
                    if tbl.contains_key("path") {
                        return Err(format!(
                            "local path dependency `{dep_name}` in [{section}] is unsupported in M14 v1"
                        ));
                    }
                    if tbl.get("workspace").and_then(|v| v.as_bool()) == Some(true) {
                        let ws_key = tbl
                            .get("package")
                            .and_then(|v| v.as_str())
                            .unwrap_or(dep_name);
                        if let Some(ws_spec) = ws_deps.and_then(|m| m.get(ws_key))
                            && ws_spec.as_table().is_some_and(|wt| wt.contains_key("path"))
                        {
                            return Err(format!(
                                "workspace-inherited local path dependency `{dep_name}` (`{ws_key}`) is unsupported in M14 v1"
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(has_external)
}

fn resolve_edition(
    member_doc: &toml::Table,
    ws_doc: Option<&toml::Table>,
) -> Result<String, String> {
    let pkg = member_doc
        .get("package")
        .and_then(|v| v.as_table())
        .ok_or("missing [package] table")?;
    let raw = match pkg.get("edition") {
        None => "2015",
        Some(toml::Value::String(s)) => s.as_str(),
        Some(toml::Value::Table(t))
            if t.get("workspace").and_then(|v| v.as_bool()) == Some(true) =>
        {
            ws_doc
                .and_then(|w| w.get("workspace"))
                .and_then(|v| v.as_table())
                .and_then(|w| w.get("package"))
                .and_then(|v| v.as_table())
                .and_then(|p| p.get("edition"))
                .and_then(|v| v.as_str())
                .ok_or("cannot resolve workspace-inherited package.edition")?
        }
        _ => return Err("unsupported package.edition form".into()),
    };
    match raw {
        "2015" | "2018" | "2021" | "2024" => Ok(raw.to_owned()),
        other => Err(format!("unsupported Rust edition `{other}`")),
    }
}

struct BodyLiteralCollector {
    literals: BTreeSet<i128>,
}

impl<'ast> Visit<'ast> for BodyLiteralCollector {
    fn visit_expr(&mut self, expr: &'ast Expr) {
        if let Expr::Unary(u) = expr
            && matches!(u.op, syn::UnOp::Neg(_))
            && let Expr::Lit(lit) = &*u.expr
            && let Lit::Int(int) = &lit.lit
            && let Ok(v) = int.base10_parse::<i128>()
        {
            self.literals.insert(-v);
            return;
        }
        if let Expr::Lit(lit) = expr
            && let Lit::Int(int) = &lit.lit
            && let Ok(v) = int.base10_parse::<i128>()
        {
            self.literals.insert(v);
        }
        visit::visit_expr(self, expr);
    }
}

/// AST safety guard for `--standalone-copy`:
/// refuses constant/uppercase pattern captures (B10) and non-local references outside prelude constructors.
struct StandaloneGuard<'a> {
    locals: BTreeSet<String>,
    module_names: &'a BTreeSet<String>,
    error: Option<String>,
}

impl StandaloneGuard<'_> {
    fn fail(&mut self, msg: impl Into<String>) {
        if self.error.is_none() {
            self.error = Some(msg.into());
        }
    }
}

impl<'ast> Visit<'ast> for StandaloneGuard<'_> {
    fn visit_pat(&mut self, pat: &'ast Pat) {
        if self.error.is_some() {
            return;
        }
        match pat {
            Pat::Path(p) => {
                let s = p.to_token_stream().to_string();
                if !matches!(
                    s.as_str(),
                    "None"
                        | "Option :: None"
                        | "core :: option :: Option :: None"
                        | "std :: option :: Option :: None"
                ) {
                    self.fail(format!(
                        "--standalone-copy refused path pattern `{s}` (possible constant/enum reference)"
                    ));
                    return;
                }
            }
            Pat::Ident(pi) => {
                let name = pi.ident.to_string();
                let starts_upper = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                let is_prelude_none = name == "None";
                if (!is_prelude_none && starts_upper) || self.module_names.contains(&name) {
                    self.fail(format!(
                        "--standalone-copy refused identifier pattern `{name}` (possible constant pattern capture)"
                    ));
                    return;
                }
                self.locals.insert(name);
            }
            Pat::Struct(ps) => {
                self.fail(format!(
                    "--standalone-copy refused struct pattern `{}`",
                    ps.path.to_token_stream()
                ));
                return;
            }
            Pat::TupleStruct(pt) => {
                let name = pt
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                if !matches!(
                    name.as_str(),
                    "Some" | "Ok" | "Err" | "Option::Some" | "Result::Ok" | "Result::Err"
                ) {
                    self.fail(format!(
                        "--standalone-copy refused tuple-struct pattern `{name}`"
                    ));
                    return;
                }
            }
            _ => {}
        }
        visit::visit_pat(self, pat);
    }

    fn visit_expr_path(&mut self, ep: &'ast syn::ExprPath) {
        if self.error.is_some() {
            return;
        }
        let name = ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if ep.qself.is_some() || ep.path.leading_colon.is_some() {
            self.fail(format!("--standalone-copy refused qualified path `{name}`"));
            return;
        }
        let is_prelude = matches!(
            name.as_str(),
            "Ok" | "Err"
                | "Some"
                | "None"
                | "Option::Some"
                | "Option::None"
                | "Result::Ok"
                | "Result::Err"
                | "core::option::Option::Some"
                | "core::option::Option::None"
                | "std::option::Option::Some"
                | "std::option::Option::None"
                | "core::result::Result::Ok"
                | "core::result::Result::Err"
                | "std::result::Result::Ok"
                | "std::result::Result::Err"
        );
        if is_prelude {
            return;
        }
        if let Some(ident) = ep.path.get_ident() {
            let s = ident.to_string();
            if self.locals.contains(&s) {
                return;
            }
        }
        self.fail(format!(
            "--standalone-copy refused external/non-local reference `{name}`"
        ));
    }

    fn visit_item(&mut self, item: &'ast Item) {
        self.fail(format!(
            "--standalone-copy refused block-local item `{}`",
            item.to_token_stream()
        ));
    }
}

fn collect_module_names(items: &[Item]) -> (BTreeSet<String>, bool) {
    fn collect_use(tree: &UseTree, out: &mut BTreeSet<String>, has_glob: &mut bool) {
        match tree {
            UseTree::Path(p) => collect_use(&p.tree, out, has_glob),
            UseTree::Group(g) => g.items.iter().for_each(|i| collect_use(i, out, has_glob)),
            UseTree::Name(n) => {
                out.insert(n.ident.to_string());
            }
            UseTree::Rename(r) => {
                out.insert(r.rename.to_string());
            }
            UseTree::Glob(_) => *has_glob = true,
        }
    }
    let mut names = BTreeSet::new();
    let mut has_glob = false;
    for item in items {
        match item {
            Item::Const(i) => {
                names.insert(i.ident.to_string());
            }
            Item::Static(i) => {
                names.insert(i.ident.to_string());
            }
            Item::Enum(i) => {
                names.insert(i.ident.to_string());
            }
            Item::Struct(i) => {
                names.insert(i.ident.to_string());
            }
            Item::Type(i) => {
                names.insert(i.ident.to_string());
            }
            Item::Fn(i) => {
                names.insert(i.sig.ident.to_string());
            }
            Item::Mod(i) => {
                names.insert(i.ident.to_string());
            }
            Item::Use(u) => collect_use(&u.tree, &mut names, &mut has_glob),
            _ => {}
        }
    }
    (names, has_glob)
}

fn find_item_fn_in_items<'a>(
    items: &'a [Item],
    mod_path: &[&str],
    fn_name: &str,
    expected_digest: &str,
) -> Option<(&'a ItemFn, BTreeSet<String>, bool)> {
    if mod_path.is_empty() {
        let (mod_names, has_glob) = collect_module_names(items);
        for item in items {
            if let Item::Fn(f) = item
                && f.sig.ident == fn_name
                && analysis::hash(item.to_token_stream().to_string()) == expected_digest
            {
                return Some((f, mod_names, has_glob));
            }
        }
        return None;
    }
    for item in items {
        if let Item::Mod(m) = item
            && m.ident == mod_path[0]
            && let Some((_, inner)) = &m.content
            && let Some(found) =
                find_item_fn_in_items(inner, &mod_path[1..], fn_name, expected_digest)
        {
            return Some(found);
        }
    }
    None
}

pub fn locate_and_extract_fn(
    package_root: &Path,
    rel_file: &str,
    unit_key: &str,
    expected_digest: &str,
    sig: &UnitSig,
    standalone_copy: bool,
) -> Result<(Vec<i128>, Option<String>), String> {
    let bytes = check_regular_unaliased(&package_root.join(rel_file))?;
    let source = String::from_utf8(bytes).map_err(|e| format!("{rel_file}: {e}"))?;
    let ast = syn::parse_file(&source).map_err(|e| format!("{rel_file}: {e}"))?;

    // Locate the exact ItemFn by digest anywhere in the parsed file (handles top-level and inline mods).
    let parts: Vec<&str> = unit_key.split("::").collect();
    let fn_name = *parts.last().ok_or("invalid unit key")?;
    let found = find_item_fn_in_items(&ast.items, &[], fn_name, expected_digest).or_else(|| {
        // Try matching nested inline module suffixes
        for start in 1..parts.len().saturating_sub(1) {
            if let Some(f) = find_item_fn_in_items(
                &ast.items,
                &parts[start..parts.len() - 1],
                fn_name,
                expected_digest,
            ) {
                return Some(f);
            }
        }
        None
    });
    let (item_fn, module_names, has_glob) = found
        .ok_or_else(|| format!("could not locate exact AST for `{unit_key}` in {rel_file}"))?;

    let mut collector = BodyLiteralCollector {
        literals: BTreeSet::new(),
    };
    collector.visit_block(&item_fn.block);
    let body_literals: Vec<i128> = collector.literals.into_iter().collect();

    if !standalone_copy {
        return Ok((body_literals, None));
    }
    if has_glob {
        return Err(
            "--standalone-copy refused: enclosing module contains a glob import (`use ...::*`) that could shadow pattern constants"
                .into(),
        );
    }

    let mut guard = StandaloneGuard {
        locals: sig.params.iter().map(|p| p.name.clone()).collect(),
        module_names: &module_names,
        error: None,
    };
    guard.visit_block(&item_fn.block);
    if let Some(err) = guard.error {
        return Err(err);
    }

    // Format the verbatim ItemFn AST (preserving semantics; wrapped in `mod subject` by rust_gen).
    let fn_tokens = item_fn.to_token_stream().to_string();
    Ok((body_literals, Some(fn_tokens)))
}

#[allow(clippy::too_many_arguments)]
pub fn build_context(
    package_root: &Path,
    inventory: &Inventory,
    unit_key: &str,
    sig: &UnitSig,
    default_features: bool,
    features: &BTreeSet<String>,
    standalone_copy: bool,
    allow_target_build_hooks: bool,
) -> Result<ScaffoldContext, String> {
    let unit = inventory
        .units
        .get(unit_key)
        .ok_or_else(|| format!("unknown unit: {unit_key}"))?;
    if unit.status != crate::analysis::catalog::Status::Supported {
        let reasons: Vec<_> = unit
            .findings
            .iter()
            .filter(|f| f.rule != "direct")
            .map(|f| format!("{}: {}", f.rule, f.evidence))
            .collect();
        return Err(format!(
            "unit `{unit_key}` is {:?}, not Supported ({})",
            unit.status,
            reasons.join("; ")
        ));
    }
    if unit.kind != "function" || unit.test || unit.conditional {
        return Err(format!(
            "unit `{unit_key}` must be a non-test, unconditional free function"
        ));
    }
    if !unit.dependencies.is_empty() {
        let deps: Vec<_> = unit.dependencies.iter().cloned().collect();
        return Err(format!(
            "M14 v1 requires a pure leaf function with zero local dependencies (found: {})",
            deps.join(", ")
        ));
    }
    if !standalone_copy && (!inventory.library || !unit.exported) {
        return Err(format!(
            "unit `{unit_key}` is not an exported library function (pass --standalone-copy for an AST-guarded private leaf)"
        ));
    }
    if !standalone_copy && !allow_target_build_hooks {
        for (file, findings) in &inventory.issues {
            for f in findings {
                if matches!(f.rule.as_str(), "build" | "foreign" | "macro") {
                    return Err(format!(
                        "package has `{}` finding at {file}:{} ({}); pass --allow-target-build-hooks only for trusted packages",
                        f.rule, f.line, f.evidence
                    ));
                }
            }
        }
    }

    let manifest_bytes = check_regular_unaliased(&package_root.join("Cargo.toml"))?;
    let manifest_text = String::from_utf8(manifest_bytes.clone()).map_err(|e| e.to_string())?;
    let member_doc = manifest_text
        .parse::<toml::Table>()
        .map_err(|e| format!("Cargo.toml: {e}"))?;

    let ws = find_workspace_root(package_root, &member_doc, &manifest_bytes)?;
    let ws_doc = ws.as_ref().map(|(_, d, _)| d);
    let has_external_deps = if standalone_copy {
        false
    } else {
        check_no_path_deps(&member_doc, ws_doc)?
    };
    let edition = resolve_edition(&member_doc, ws_doc)?;
    let package_files = hash_package_files(package_root)?;

    let pkg_abs = package_root.canonicalize().map_err(|e| e.to_string())?;
    let (workspace_rel, workspace_manifest_sha256) = match &ws {
        Some((ws_dir, _, sha)) => {
            let rel = pkg_abs
                .strip_prefix(ws_dir)
                .map_err(|_| "package not inside workspace root")?
                .to_str()
                .ok_or("non-UTF8 workspace relative path")?
                .to_owned();
            (Some(rel), Some(sha.clone()))
        }
        None => (None, None),
    };

    // Locate Cargo.lock in member package or enclosing workspace.
    let (lockfile_rel, lockfile_sha256) = if package_root.join("Cargo.lock").exists() {
        let bytes = check_regular_unaliased(&package_root.join("Cargo.lock"))?;
        (
            Some("package/Cargo.lock".into()),
            Some(analysis::hash(&bytes)),
        )
    } else if let Some((ws_dir, _, _)) = &ws
        && ws_dir.join("Cargo.lock").exists()
    {
        let bytes = check_regular_unaliased(&ws_dir.join("Cargo.lock"))?;
        (
            Some("workspace/Cargo.lock".into()),
            Some(analysis::hash(&bytes)),
        )
    } else if has_external_deps {
        return Err("package declares external dependencies but has no Cargo.lock".into());
    } else {
        (None, None)
    };

    let (body_literals, standalone_fn_source) = locate_and_extract_fn(
        package_root,
        &unit.file,
        unit_key,
        &unit.digest,
        sig,
        standalone_copy,
    )?;

    Ok(ScaffoldContext {
        package_name: inventory.package.clone(),
        edition,
        library: inventory.library,
        target: inventory.target.clone(),
        default_features,
        features: features.clone(),
        package_files,
        workspace_rel,
        workspace_manifest_sha256,
        lockfile_rel,
        lockfile_sha256,
        has_external_deps,
        body_literals,
        standalone_fn_source,
    })
}
