use super::*;
use quote::ToTokens;
use std::{fs, path::Component};
use syn::{Attribute, Item, UseTree, Visibility, spanned::Spanned};

// No canonicalization through project-controlled links. The selected root itself is explicit.
fn exists(root: &Path, rel: &Path) -> Result<bool, String> {
    let mut path = root.to_owned();
    for c in rel.components() {
        let Component::Normal(part) = c else {
            return Err(format!("non-local path {}", rel.display()));
        };
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_symlink() => return Err(format!("source symlink: {}", rel.display())),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(true)
}
fn read(root: &Path, rel: &Path) -> Result<String, String> {
    if !exists(root, rel)? || !root.join(rel).is_file() {
        return Err(format!("missing regular file: {}", rel.display()));
    }
    fs::read_to_string(root.join(rel)).map_err(|e| format!("{}: {e}", rel.display()))
}

#[derive(Clone)]
struct Module {
    name: String,
    file: String,
    dir: PathBuf,
    public: bool,
    conditional: bool,
}
struct ConstDef {
    module: String,
    file: String,
    line: usize,
    expr: syn::Expr,
    ambiguous: bool,
}

struct NonFnExpr {
    module: String,
    file: String,
    line: usize,
    expr: syn::Expr,
    label: &'static str,
    const_params: Set,
}

struct Scan<'a> {
    root: &'a Path,
    inv: Inventory,
    context: Vec<String>,
    imports: Map<Map<String>>,
    calls: Map<inspect::Calls>,
    ambiguous: Set,
    module_items: Map<Set>,
    module_consts: Map<Set>,
    const_defs: Map<ConstDef>,
    non_fn_exprs: Vec<NonFnExpr>,
    opaque_modules: Set,
    no_implicit_prelude: bool,
}

fn expand_workspace_pattern(root: &Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    if pattern.is_empty() {
        return Err("empty workspace member pattern".into());
    }
    if !pattern.contains('*') {
        let rel = Path::new(pattern);
        if rel == Path::new(".") {
            return Ok(vec![PathBuf::new()]);
        }
        if !exists(root, rel)? {
            return Err(format!("missing workspace member: {pattern}"));
        }
        if !root.join(rel).is_dir() {
            return Err(format!("workspace member is not a directory: {pattern}"));
        }
        return Ok(vec![rel.to_path_buf()]);
    }
    let prefix = pattern
        .strip_suffix("/*")
        .or_else(|| (pattern == "*").then_some(""))
        .ok_or_else(|| format!("unsupported workspace member glob: {pattern}"))?;
    if prefix.contains('*') {
        return Err(format!("unsupported workspace member glob: {pattern}"));
    }
    let dir_rel = Path::new(prefix);
    if !prefix.is_empty() && (!exists(root, dir_rel)? || !root.join(dir_rel).is_dir()) {
        return Ok(Vec::new());
    }
    let dir = if prefix.is_empty() {
        root.to_path_buf()
    } else {
        root.join(dir_rel)
    };
    let mut found = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = entry.file_name();
        let rel = if prefix.is_empty() {
            PathBuf::from(&name)
        } else {
            dir_rel.join(&name)
        };
        let meta =
            fs::symlink_metadata(root.join(&rel)).map_err(|e| format!("{}: {e}", rel.display()))?;
        if meta.is_symlink() || !meta.is_dir() {
            continue;
        }
        if exists(root, &rel.join("Cargo.toml"))? && root.join(&rel).join("Cargo.toml").is_file() {
            found.push(rel);
        }
    }
    found.sort();
    Ok(found)
}

fn manifest_package_name(doc: &toml::Table) -> Result<Option<String>, String> {
    let Some(pkg) = doc.get("package").and_then(|v| v.as_table()) else {
        return Ok(None);
    };
    let name = pkg
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        })
        .ok_or("invalid package.name")?;
    Ok(Some(name.to_owned()))
}

pub(super) fn resolve_package(root: &Path, selected: Option<&str>) -> Result<PathBuf, String> {
    let manifest = read(root, Path::new("Cargo.toml"))?;
    let doc = manifest
        .parse::<toml::Table>()
        .map_err(|e| format!("Cargo.toml: {e}"))?;
    let root_pkg = manifest_package_name(&doc)?;
    let workspace = doc.get("workspace").and_then(|v| v.as_table());

    if selected.is_none() {
        if root_pkg.is_some() {
            return Ok(root.to_path_buf());
        }
        if workspace.is_none() {
            return Err("select one package, not a virtual workspace".into());
        }
    }

    let mut packages = BTreeMap::new();
    if let Some(name) = root_pkg {
        packages.insert(name, PathBuf::new());
    }
    if let Some(ws) = workspace {
        let mut excluded = BTreeSet::new();
        if let Some(list) = ws.get("exclude").and_then(|v| v.as_array()) {
            for item in list {
                let pat = item
                    .as_str()
                    .ok_or("workspace.exclude entries must be strings")?;
                for rel in expand_workspace_pattern(root, pat)? {
                    excluded.insert(rel);
                }
            }
        }
        if let Some(list) = ws.get("members").and_then(|v| v.as_array()) {
            for item in list {
                let pat = item
                    .as_str()
                    .ok_or("workspace.members entries must be strings")?;
                for rel in expand_workspace_pattern(root, pat)? {
                    if excluded.contains(&rel) || rel.as_os_str().is_empty() {
                        continue;
                    }
                    let text = read(root, &rel.join("Cargo.toml"))?;
                    let member_doc = text
                        .parse::<toml::Table>()
                        .map_err(|e| format!("{}/Cargo.toml: {e}", rel.display()))?;
                    if let Some(name) = manifest_package_name(&member_doc)?
                        && packages.insert(name.clone(), rel).is_some()
                    {
                        return Err(format!("duplicate workspace package: {name}"));
                    }
                }
            }
        }
    }

    let available: Vec<&str> = packages.keys().map(String::as_str).collect();
    let Some(wanted) = selected else {
        if available.is_empty() {
            return Err("select one package, not a virtual workspace".into());
        }
        return Err(format!(
            "select one package with --package NAME (available: {})",
            available.join(", ")
        ));
    };
    let Some(rel) = packages.get(wanted) else {
        return Err(format!(
            "unknown package: {wanted} (available: {})",
            available.join(", ")
        ));
    };
    Ok(if rel.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    })
}

pub(super) fn scan(root: &Path, features: Set) -> Result<Inventory, String> {
    let manifest = read(root, Path::new("Cargo.toml"))?;
    let doc = manifest
        .parse::<toml::Table>()
        .map_err(|e| format!("Cargo.toml: {e}"))?;
    let pkg = doc
        .get("package")
        .and_then(|v| v.as_table())
        .ok_or("select one package, not a virtual workspace")?;
    let package = pkg
        .get("name")
        .and_then(|v| v.as_str())
        .filter(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        })
        .ok_or("invalid package.name")?
        .to_owned();
    let edition = pkg
        .get("edition")
        .map(|v| v.as_str().unwrap_or("inherited"))
        .unwrap_or("2015")
        .to_owned();
    let lib = doc.get("lib").and_then(|v| v.as_table());
    let library = lib.is_some()
        || (pkg.get("autolib").and_then(|v| v.as_bool()) != Some(false)
            && exists(root, Path::new("src/lib.rs"))?);
    let target = if library {
        lib.and_then(|t| t.get("path"))
            .and_then(|v| v.as_str())
            .unwrap_or("src/lib.rs")
    } else if let Some(bins) = doc.get("bin").and_then(|v| v.as_array()) {
        if bins.len() != 1 {
            return Err("select a package with one primary target".into());
        }
        bins[0]
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("src/main.rs")
    } else {
        "src/main.rs"
    }
    .to_string();
    let mut dependencies = Set::new();
    for table in std::iter::once(&doc).chain(
        doc.get("target")
            .and_then(|v| v.as_table())
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(|v| v.as_table()),
    ) {
        for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(deps) = table.get(key).and_then(|v| v.as_table()) {
                dependencies.extend(deps.keys().cloned())
            }
        }
    }
    let mut files = Map::from([("Cargo.toml".into(), hash(&manifest))]);
    let build = match pkg.get("build") {
        Some(toml::Value::Boolean(false)) => None,
        Some(toml::Value::String(path)) => Some(path.as_str()),
        _ => exists(root, Path::new("build.rs"))?.then_some("build.rs"),
    };
    for file in [Some("Cargo.lock"), build].into_iter().flatten() {
        if exists(root, Path::new(file))? {
            files.insert(file.to_owned(), hash(read(root, Path::new(file))?));
        }
    }
    let context = vec![identity(&files)];
    let mut scan = Scan {
        root,
        inv: Inventory {
            schema: SCHEMA.into(),
            package: package.clone(),
            edition,
            library,
            target: target.clone(),
            revision: String::new(),
            default_features: true,
            feature_id: identity(&features),
            features,
            configuration: String::new(),
            files,
            dependencies,
            modules: Map::new(),
            issues: Map::new(),
            units: Map::new(),
            incomplete: false,
        },
        context,
        imports: Map::new(),
        calls: Map::new(),
        ambiguous: Set::new(),
        module_items: Map::new(),
        module_consts: Map::new(),
        const_defs: Map::new(),
        non_fn_exprs: Vec::new(),
        opaque_modules: Set::new(),
        no_implicit_prelude: false,
    };
    if let Some(script) = build {
        scan.issue(
            "Cargo.toml",
            1,
            "build",
            format!("build hook {script} not run"),
        );
    }
    if lib
        .and_then(|v| v.get("proc-macro"))
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        scan.issue("Cargo.toml", 1, "build", "procedural macro crate");
    }
    if pkg.contains_key("links") {
        scan.issue("Cargo.toml", 1, "foreign", "native links");
    }
    if !scan.inv.dependencies.is_empty()
        || doc.contains_key("workspace")
        || scan.inv.edition == "inherited"
    {
        scan.issue(
            "Cargo.toml",
            1,
            "dependency",
            "external or workspace inputs not resolved",
        );
    }
    let dir = Path::new(&target)
        .parent()
        .ok_or("invalid crate root")?
        .to_owned();
    scan.file(Module {
        name: package,
        file: target,
        dir,
        public: library,
        conditional: false,
    })?;
    let pure_consts = scan.check_non_fn_exprs();
    inspect::resolve(
        &mut scan.inv,
        scan.calls,
        &scan.imports,
        &scan.ambiguous,
        &scan.module_items,
        &scan.module_consts,
        &pure_consts,
        &scan.opaque_modules,
        scan.no_implicit_prelude,
    );
    scan.inv.configuration = identity(&scan.context);
    if scan.inv.incomplete && exists(root, Path::new("src"))? {
        // Hidden macro/cfg edges can reach Rust sources outside the parsed module tree.
        // Record their bytes for invalidation, never treat them as resolved functions.
        fingerprint_extra_sources(root, &mut scan.inv.files)?;
    }
    scan.inv.revision = identity(&scan.inv.files);
    Ok(scan.inv)
}

fn fingerprint_extra_sources(root: &Path, files: &mut Map<String>) -> Result<(), String> {
    let mut dirs = vec![root.join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let file = entry.path();
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_symlink() {
                return Err(format!("source symlink: {}", file.display()));
            }
            if kind.is_dir() {
                dirs.push(file);
                continue;
            }
            if !kind.is_file() || file.extension().is_none_or(|s| s != "rs") {
                continue;
            }
            let rel = file
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .ok_or("non-UTF8 source path")?;
            if !files.contains_key(rel) {
                files.insert(
                    rel.to_owned(),
                    hash(fs::read(file).map_err(|e| e.to_string())?),
                );
            }
        }
    }
    Ok(())
}

fn imports(tree: &UseTree, prefix: &str, map: &mut Map<String>) -> bool {
    let (key, path) = match tree {
        UseTree::Path(p) => return imports(&p.tree, &format!("{prefix}{}::", p.ident), map),
        UseTree::Group(g) => {
            let mut complete = true;
            for item in &g.items {
                complete &= imports(item, prefix, map);
            }
            return complete;
        }
        UseTree::Name(n) if n.ident == "self" => {
            let path = prefix.trim_end_matches("::");
            (
                path.rsplit("::").next().unwrap_or("").into(),
                path.to_owned(),
            )
        }
        UseTree::Name(n) => (n.ident.to_string(), format!("{prefix}{}", n.ident)),
        UseTree::Rename(n) => (n.rename.to_string(), format!("{prefix}{}", n.ident)),
        UseTree::Glob(_) => return false,
    };
    use std::collections::btree_map::Entry;
    match map.entry(key) {
        Entry::Vacant(e) => {
            e.insert(path);
            true
        }
        Entry::Occupied(mut e) => {
            e.insert(String::new());
            false
        }
    }
}
fn public(vis: &Visibility) -> bool {
    matches!(vis, Visibility::Public(_))
}
fn conditional(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") || a.path().is_ident("cfg_attr"))
}

fn item_ident(item: &Item) -> Option<String> {
    let ident = match item {
        Item::Const(i) => &i.ident,
        Item::Enum(i) => &i.ident,
        Item::ExternCrate(i) => i.rename.as_ref().map(|(_, r)| r).unwrap_or(&i.ident),
        Item::Fn(i) => &i.sig.ident,
        Item::Mod(i) => &i.ident,
        Item::Static(i) => &i.ident,
        Item::Struct(i) => &i.ident,
        Item::Trait(i) => &i.ident,
        Item::TraitAlias(i) => &i.ident,
        Item::Type(i) => &i.ident,
        Item::Union(i) => &i.ident,
        _ => return None,
    };
    Some(ident.to_string())
}

fn const_param_names(generics: &syn::Generics) -> Set {
    generics
        .const_params()
        .map(|p| p.ident.to_string())
        .collect()
}

impl Scan<'_> {
    fn issue(&mut self, file: &str, line: usize, rule: &str, evidence: impl Into<String>) {
        self.inv.incomplete = true;
        self.inv
            .issues
            .entry(file.to_owned())
            .or_default()
            .insert(Finding::new(rule, line, evidence));
    }
    fn collect_non_fn_types(
        &mut self,
        m: &Module,
        const_params: &Set,
        visit_fn: impl FnOnce(&mut inspect::NonFnTypeCollector),
    ) {
        let mut collector = inspect::NonFnTypeCollector::new();
        visit_fn(&mut collector);
        for (line, mac) in collector.macros {
            self.issue(&m.file, line, "macro", format!("type macro {mac}"));
        }
        for (line, expr, label) in collector.exprs {
            self.non_fn_exprs.push(NonFnExpr {
                module: m.name.clone(),
                file: m.file.clone(),
                line,
                expr,
                label,
                const_params: const_params.clone(),
            });
        }
    }
    fn check_non_fn_exprs(&mut self) -> Set {
        let mut pure_consts = Set::new();
        let empty = Set::new();
        loop {
            let mut changed = false;
            for (qual, def) in &self.const_defs {
                if def.ambiguous || pure_consts.contains(qual) {
                    continue;
                }
                if inspect::is_pure_literal_expr(
                    &def.expr,
                    &self.inv.package,
                    &def.module,
                    &self.imports,
                    &pure_consts,
                    &empty,
                ) {
                    pure_consts.insert(qual.clone());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let non_pure_consts: Vec<(String, usize, String)> = self
            .const_defs
            .iter()
            .filter(|(qual, _)| !pure_consts.contains(*qual))
            .map(|(qual, def)| (def.file.clone(), def.line, qual.clone()))
            .collect();
        for (file, line, qual) in non_pure_consts {
            self.issue(
                &file,
                line,
                "unresolved",
                format!("non-literal const {qual}"),
            );
        }
        let non_fn = std::mem::take(&mut self.non_fn_exprs);
        for entry in non_fn {
            if !inspect::is_pure_literal_expr(
                &entry.expr,
                &self.inv.package,
                &entry.module,
                &self.imports,
                &pure_consts,
                &entry.const_params,
            ) {
                self.issue(
                    &entry.file,
                    entry.line,
                    "unresolved",
                    format!("non-literal {}", entry.label),
                );
            }
        }
        pure_consts
    }
    fn file(&mut self, mut m: Module) -> Result<(), String> {
        let raw = read(self.root, Path::new(&m.file))?;
        let ast = syn::parse_file(&raw)
            .map_err(|e| format!("{}:{}: {e}", m.file, e.span().start().line))?;
        self.inv.files.insert(m.file.clone(), hash(&raw));
        for a in &ast.attrs {
            self.context.push(a.to_token_stream().to_string());
            if a.path().is_ident("no_implicit_prelude") {
                self.no_implicit_prelude = true;
            }
        }
        if conditional(&ast.attrs) {
            m.conditional = true;
            self.issue(&m.file, 1, "cfg", "conditional module");
        }
        self.items(&m, &ast.items)
    }
    fn items(&mut self, m: &Module, items: &[Item]) -> Result<(), String> {
        if m.name.matches("::").count() > 96 {
            return Err("module nesting limit".into());
        }
        self.inv.modules.insert(m.name.clone(), m.file.clone());
        self.context.push(format!("{}@{}", m.name, m.file));
        for item in items {
            let line = item.span().start().line;
            if let Some(ident) = item_ident(item) {
                self.module_items
                    .entry(m.name.clone())
                    .or_default()
                    .insert(ident);
            }
            match item {
                Item::Mod(module) => {
                    let id = module.ident.to_string();
                    let stem = id.trim_start_matches("r#");
                    let mut child = Module {
                        name: format!("{}::{id}", m.name),
                        file: m.file.clone(),
                        dir: m.dir.join(stem),
                        public: m.public && public(&module.vis),
                        conditional: m.conditional || conditional(&module.attrs),
                    };
                    self.context.push(format!(
                        "{} {} {}",
                        module.vis.to_token_stream(),
                        child.name,
                        child.conditional
                    ));
                    for attr in &module.attrs {
                        self.context.push(attr.to_token_stream().to_string());
                        if attr.path().is_ident("no_implicit_prelude") {
                            self.opaque_modules.insert(child.name.clone());
                        }
                    }
                    if child.conditional {
                        self.issue(&m.file, line, "cfg", format!("conditional {}", child.name));
                    }
                    if let Some((_, items)) = &module.content {
                        self.items(&child, items)?;
                        continue;
                    }
                    if module
                        .attrs
                        .iter()
                        .any(|a| a.path().is_ident("path") || a.path().is_ident("cfg_attr"))
                    {
                        self.issue(&m.file, line, "module", format!("custom module path: {id}"));
                        continue;
                    }
                    let a = m.dir.join(format!("{stem}.rs"));
                    let b = child.dir.join("mod.rs");
                    child.file = match (exists(self.root, &a)?, exists(self.root, &b)?) {
                        (true, false) => a,
                        (false, true) => b,
                        _ => {
                            self.issue(
                                &m.file,
                                line,
                                "module",
                                format!("missing or ambiguous module: {id}"),
                            );
                            continue;
                        }
                    }
                    .to_string_lossy()
                    .into_owned();
                    self.file(child)?;
                }
                Item::Fn(f) => self.function(
                    m,
                    "function",
                    &f.sig,
                    &f.vis,
                    &f.attrs,
                    Some(&f.block),
                    item,
                ),
                Item::Impl(i) => {
                    let mut scope = m.clone();
                    let ty = i.self_ty.to_token_stream().to_string();
                    let owner = i
                        .trait_
                        .as_ref()
                        .map(|(_, t, _)| format!("<{ty} as {}>", t.to_token_stream()))
                        .unwrap_or(ty);
                    scope.name = format!("{}::{owner}", m.name);
                    scope.conditional |= conditional(&i.attrs);
                    self.context.push(format!(
                        "impl {} {} {} {} {} {} {}",
                        i.attrs
                            .iter()
                            .map(|a| a.to_token_stream().to_string())
                            .collect::<Vec<_>>()
                            .join(" "),
                        i.defaultness.to_token_stream(),
                        i.unsafety.to_token_stream(),
                        i.generics.to_token_stream(),
                        i.trait_
                            .as_ref()
                            .map(|(not, path, _)| format!(
                                "{} {}",
                                not.to_token_stream(),
                                path.to_token_stream()
                            ))
                            .unwrap_or_default(),
                        i.self_ty.to_token_stream(),
                        i.generics.where_clause.to_token_stream(),
                    ));
                    let impl_const_params = const_param_names(&i.generics);
                    self.collect_non_fn_types(m, &impl_const_params, |c| {
                        syn::visit::visit_generics(c, &i.generics);
                        if let Some((_, path, _)) = &i.trait_ {
                            syn::visit::visit_path(c, path);
                        }
                        syn::visit::visit_type(c, &i.self_ty);
                    });
                    self.issue(
                        &m.file,
                        line,
                        "dispatch",
                        format!("implementation {owner} requires type resolution"),
                    );
                    for member in &i.items {
                        match member {
                            syn::ImplItem::Fn(f) => self.function(
                                &scope,
                                "method",
                                &f.sig,
                                &f.vis,
                                &f.attrs,
                                Some(&f.block),
                                f,
                            ),
                            syn::ImplItem::Const(c) => {
                                self.context.push(c.to_token_stream().to_string());
                                let mut params = impl_const_params.clone();
                                params.extend(const_param_names(&c.generics));
                                self.collect_non_fn_types(m, &params, |v| {
                                    syn::visit::visit_generics(v, &c.generics);
                                    syn::visit::visit_type(v, &c.ty);
                                });
                                self.non_fn_exprs.push(NonFnExpr {
                                    module: m.name.clone(),
                                    file: m.file.clone(),
                                    line: c.expr.span().start().line,
                                    expr: c.expr.clone(),
                                    label: "associated const",
                                    const_params: params,
                                });
                            }
                            syn::ImplItem::Type(t) => {
                                self.context.push(t.to_token_stream().to_string());
                                let mut params = impl_const_params.clone();
                                params.extend(const_param_names(&t.generics));
                                self.collect_non_fn_types(m, &params, |v| {
                                    syn::visit::visit_generics(v, &t.generics);
                                    syn::visit::visit_type(v, &t.ty);
                                });
                            }
                            syn::ImplItem::Macro(mac) => {
                                self.context.push(mac.to_token_stream().to_string());
                                self.issue(
                                    &m.file,
                                    mac.span().start().line,
                                    "macro",
                                    "impl macro not expanded",
                                );
                            }
                            other => {
                                self.context.push(other.to_token_stream().to_string());
                                self.issue(
                                    &m.file,
                                    other.span().start().line,
                                    "unresolved",
                                    "unrecognized impl item",
                                );
                            }
                        }
                    }
                }
                Item::Trait(t) => {
                    let mut scope = m.clone();
                    scope.name = format!("{}::{}", m.name, t.ident);
                    self.context.push(format!(
                        "trait {} {} {} {} {} {} {} {}",
                        t.attrs
                            .iter()
                            .map(|a| a.to_token_stream().to_string())
                            .collect::<Vec<_>>()
                            .join(" "),
                        t.vis.to_token_stream(),
                        t.unsafety.to_token_stream(),
                        t.auto_token.to_token_stream(),
                        t.ident,
                        t.generics.to_token_stream(),
                        t.supertraits.to_token_stream(),
                        t.generics.where_clause.to_token_stream(),
                    ));
                    let trait_const_params = const_param_names(&t.generics);
                    self.collect_non_fn_types(m, &trait_const_params, |c| {
                        syn::visit::visit_generics(c, &t.generics);
                        for bound in &t.supertraits {
                            syn::visit::visit_type_param_bound(c, bound);
                        }
                    });
                    self.issue(&m.file, line, "dispatch", format!("trait {}", t.ident));
                    for member in &t.items {
                        match member {
                            syn::TraitItem::Fn(f) => self.function(
                                &scope,
                                "trait",
                                &f.sig,
                                &t.vis,
                                &f.attrs,
                                f.default.as_ref(),
                                f,
                            ),
                            syn::TraitItem::Const(c) => {
                                self.context.push(c.to_token_stream().to_string());
                                let mut params = trait_const_params.clone();
                                params.extend(const_param_names(&c.generics));
                                self.collect_non_fn_types(m, &params, |v| {
                                    syn::visit::visit_generics(v, &c.generics);
                                    syn::visit::visit_type(v, &c.ty);
                                });
                                if let Some((_, expr)) = &c.default {
                                    self.non_fn_exprs.push(NonFnExpr {
                                        module: m.name.clone(),
                                        file: m.file.clone(),
                                        line: expr.span().start().line,
                                        expr: expr.clone(),
                                        label: "trait associated const",
                                        const_params: params,
                                    });
                                }
                            }
                            syn::TraitItem::Type(ty) => {
                                self.context.push(ty.to_token_stream().to_string());
                                let mut params = trait_const_params.clone();
                                params.extend(const_param_names(&ty.generics));
                                self.collect_non_fn_types(m, &params, |v| {
                                    syn::visit::visit_generics(v, &ty.generics);
                                    for bound in &ty.bounds {
                                        syn::visit::visit_type_param_bound(v, bound);
                                    }
                                    if let Some((_, def)) = &ty.default {
                                        syn::visit::visit_type(v, def);
                                    }
                                });
                            }
                            syn::TraitItem::Macro(mac) => {
                                self.context.push(mac.to_token_stream().to_string());
                                self.issue(
                                    &m.file,
                                    mac.span().start().line,
                                    "macro",
                                    "trait macro not expanded",
                                );
                            }
                            other => {
                                self.context.push(other.to_token_stream().to_string());
                                self.issue(
                                    &m.file,
                                    other.span().start().line,
                                    "unresolved",
                                    "unrecognized trait item",
                                );
                            }
                        }
                    }
                }
                _ => {
                    self.context.push(item.to_token_stream().to_string());
                    match item {
                        Item::Use(u) => {
                            let map = self.imports.entry(m.name.clone()).or_default();
                            if u.leading_colon.is_some()
                                || conditional(&u.attrs)
                                || !imports(&u.tree, "", map)
                            {
                                self.opaque_modules.insert(m.name.clone());
                                self.issue(
                                    &m.file,
                                    line,
                                    "unresolved",
                                    "glob, conditional or ambiguous import",
                                );
                            }
                        }
                        Item::Const(c) => {
                            let ident = c.ident.to_string();
                            self.module_consts
                                .entry(m.name.clone())
                                .or_default()
                                .insert(ident.clone());
                            let params = const_param_names(&c.generics);
                            self.collect_non_fn_types(m, &params, |v| {
                                syn::visit::visit_generics(v, &c.generics);
                                syn::visit::visit_type(v, &c.ty);
                            });
                            let qual = format!("{}::{ident}", m.name);
                            let cond = m.conditional || conditional(&c.attrs);
                            if cond {
                                self.issue(
                                    &m.file,
                                    line,
                                    "cfg",
                                    format!("conditional const {qual}"),
                                );
                            }
                            match self.const_defs.entry(qual) {
                                std::collections::btree_map::Entry::Vacant(e) => {
                                    e.insert(ConstDef {
                                        module: m.name.clone(),
                                        file: m.file.clone(),
                                        line,
                                        expr: (*c.expr).clone(),
                                        ambiguous: cond,
                                    });
                                }
                                std::collections::btree_map::Entry::Occupied(mut e) => {
                                    e.get_mut().ambiguous = true;
                                }
                            }
                        }
                        Item::Struct(s) => {
                            let params = const_param_names(&s.generics);
                            self.collect_non_fn_types(m, &params, |v| {
                                syn::visit::visit_item_struct(v, s);
                            });
                        }
                        Item::Enum(e) => {
                            let params = const_param_names(&e.generics);
                            self.collect_non_fn_types(m, &params, |v| {
                                syn::visit::visit_generics(v, &e.generics);
                                for variant in &e.variants {
                                    syn::visit::visit_fields(v, &variant.fields);
                                }
                            });
                            for variant in &e.variants {
                                if let Some((_, expr)) = &variant.discriminant {
                                    self.non_fn_exprs.push(NonFnExpr {
                                        module: m.name.clone(),
                                        file: m.file.clone(),
                                        line: expr.span().start().line,
                                        expr: expr.clone(),
                                        label: "enum discriminant",
                                        const_params: params.clone(),
                                    });
                                }
                            }
                        }
                        Item::Union(u) => {
                            let params = const_param_names(&u.generics);
                            self.collect_non_fn_types(m, &params, |v| {
                                syn::visit::visit_item_union(v, u);
                            });
                        }
                        Item::Type(t) => {
                            let params = const_param_names(&t.generics);
                            self.collect_non_fn_types(m, &params, |v| {
                                syn::visit::visit_item_type(v, t);
                            });
                        }
                        Item::Macro(_) => {
                            self.opaque_modules.insert(m.name.clone());
                            self.issue(&m.file, line, "macro", "item macro not expanded")
                        }
                        Item::ForeignMod(_) => {
                            self.issue(&m.file, line, "foreign", "foreign block")
                        }
                        Item::Static(s) => {
                            let empty = Set::new();
                            self.collect_non_fn_types(m, &empty, |v| {
                                syn::visit::visit_type(v, &s.ty);
                            });
                            self.issue(&m.file, line, "unresolved", "global storage")
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn function(
        &mut self,
        m: &Module,
        kind: &str,
        sig: &syn::Signature,
        vis: &Visibility,
        attrs: &[Attribute],
        body: Option<&syn::Block>,
        tokens: &impl ToTokens,
    ) {
        let base = format!("{}::{}", m.name, sig.ident);
        let mut key = base.clone();
        let line = sig.ident.span().start().line;
        if self.inv.units.contains_key(&key) {
            self.issue(&m.file, line, "cfg", format!("ambiguous definition {base}"));
            self.ambiguous.insert(base.clone());
            if let Some(prev) = self.inv.units.get_mut(&base) {
                prev.conditional = true;
            }
            let mut suffix = 2;
            while self.inv.units.contains_key(&key) {
                key = format!("{base}#{suffix}");
                suffix += 1;
            }
        }
        let test = attrs.iter().any(|a| a.path().is_ident("test"));
        let mut unit = Unit {
            file: m.file.clone(),
            line,
            kind: kind.into(),
            signature: sig.to_token_stream().to_string(),
            visibility: vis.to_token_stream().to_string(),
            exported: m.public && public(vis) && kind == "function",
            test,
            conditional: m.conditional || conditional(attrs) || self.ambiguous.contains(&base),
            digest: hash(tokens.to_token_stream().to_string()),
            dependencies: Set::new(),
            tested_by: Set::new(),
            findings: BTreeSet::new(),
            status: Status::Supported,
        };
        let calls = inspect::inspect(&mut unit, &m.name, sig, attrs, body);
        self.inv.units.insert(key.clone(), unit);
        self.calls.insert(key, calls);
    }
}

#[cfg(test)]
mod tests {
    use super::{resolve_package, scan};
    use std::{
        collections::BTreeSet,
        fs,
        os::unix::fs::symlink,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("rattle-ws-{label}-{}-{stamp}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_member(root: &Path, rel: &str, name: &str) {
        let dir = root.join(rel);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n"),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), "pub fn id(x: u8) -> u8 { x }\n").unwrap();
    }

    #[test]
    fn resolves_virtual_workspace_members_and_respects_exclude() {
        let tmp = TempDir::new("resolve");
        fs::write(
            tmp.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\nexclude = [\"crates/skipped\"]\n",
        )
        .unwrap();
        write_member(tmp.path(), "crates/alpha", "alpha");
        write_member(tmp.path(), "crates/beta", "beta");
        write_member(tmp.path(), "crates/skipped", "skipped");

        let err = resolve_package(tmp.path(), None).unwrap_err();
        assert!(err.contains("alpha, beta"), "unexpected error: {err}");
        assert!(!err.contains("skipped"), "excluded member leaked: {err}");

        let resolved = resolve_package(tmp.path(), Some("alpha")).unwrap();
        assert_eq!(resolved, tmp.path().join("crates/alpha"));
        let via_ws = scan(&resolved, BTreeSet::new()).unwrap();
        let direct = scan(&tmp.path().join("crates/alpha"), BTreeSet::new()).unwrap();
        assert_eq!(via_ws.revision, direct.revision);
        assert_eq!(via_ws.package, "alpha");

        let missing = resolve_package(tmp.path(), Some("skipped")).unwrap_err();
        assert!(missing.contains("unknown package: skipped"));
    }

    #[test]
    fn rejects_traversal_and_symlinks_in_workspace_members() {
        let tmp = TempDir::new("escape");
        fs::write(
            tmp.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"../outside\"]\n",
        )
        .unwrap();
        let err = resolve_package(tmp.path(), Some("outside")).unwrap_err();
        assert!(err.contains("non-local path"), "unexpected error: {err}");

        let link_ws = TempDir::new("symlink");
        write_member(tmp.path(), "real", "real");
        symlink(tmp.path().join("real"), link_ws.path().join("linked")).unwrap();
        fs::write(
            link_ws.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"linked\"]\n",
        )
        .unwrap();
        let err = resolve_package(link_ws.path(), Some("real")).unwrap_err();
        assert!(err.contains("source symlink"), "unexpected error: {err}");
    }
}
