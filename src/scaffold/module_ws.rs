//! M21 multi-unit `rattle_library` workspaces, composable contracts, and transitive refutation.
use crate::analysis::{self, Inventory, catalog::Status};
use crate::scaffold::{
    types::{UnitSig, parse_signature},
    wire_v2::check_crate_name,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const MODULE_WS_SCHEMA: &str = "rattle-anything/module-ws-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackageNode {
    pub unit_key: String,
    pub crate_name: String,
    pub fn_name: String,
    pub is_binary: bool,
    pub direct_deps: Vec<String>,
    pub signature: UnitSig,
    pub requires_termination_measure: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModuleWorkspaceEmit {
    pub schema: String,
    pub root_unit: String,
    pub build_order: Vec<String>,
    pub packages: Vec<PackageNode>,
    pub approval_sha256: String,
    pub files: BTreeMap<String, String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn sanitize_crate_name(unit_key: &str, prefix: &str) -> Result<String, String> {
    let fn_part = unit_key
        .rsplit("::")
        .next()
        .ok_or_else(|| format!("invalid unit key: {unit_key}"))?;
    if !fn_part.is_ascii() || !prefix.is_ascii() {
        return Err(format!("non-ASCII identifier in unit key `{unit_key}`"));
    }
    let raw = format!("{prefix}{}", fn_part.replace('-', "_").to_ascii_lowercase());
    let trimmed = if raw.len() > 48 { &raw[..48] } else { &raw };
    check_crate_name(trimmed)?;
    Ok(trimmed.to_owned())
}

/// Compute a deterministic length-prefixed approval digest over ALL workspace files
/// (excluding only Bazel output convenience symlinks and `MODULE.bazel.lock`).
pub fn compute_approval_digest(files: &BTreeMap<String, String>) -> String {
    let mut h = Sha256::new();
    h.update(MODULE_WS_SCHEMA.as_bytes());
    h.update(b"\n");
    for (rel, content) in files {
        if rel == "MODULE.bazel.lock" {
            continue;
        }
        h.update((rel.len() as u64).to_le_bytes());
        h.update(rel.as_bytes());
        h.update((content.len() as u64).to_le_bytes());
        h.update(content.as_bytes());
    }
    format!("{:x}", h.finalize())
}

/// Verify an on-disk workspace directory against a pinned `approval_sha256`.
pub fn verify_workspace_approval(ws_dir: &Path, expected_approval: &str) -> Result<String, String> {
    let root_meta =
        std::fs::symlink_metadata(ws_dir).map_err(|e| format!("{}: {e}", ws_dir.display()))?;
    if root_meta.is_symlink() || !root_meta.is_dir() {
        return Err(format!(
            "workspace root must be a real directory (symlink refused): {}",
            ws_dir.display()
        ));
    }
    let mut files = BTreeMap::new();
    let mut stack = vec![ws_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = std::fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name();
            let meta =
                std::fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            if dir == ws_dir
                && meta.is_symlink()
                && name.to_str().is_some_and(|n| {
                    matches!(
                        n,
                        "bazel-bin" | "bazel-out" | "bazel-testlogs" | "bazel-external"
                    )
                })
            {
                continue;
            }
            if meta.is_symlink() {
                return Err(format!("symlink refused in workspace: {}", path.display()));
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(ws_dir)
                    .map_err(|e| e.to_string())?
                    .to_str()
                    .ok_or("non-UTF8 workspace path")?
                    .replace('\\', "/");
                if rel == "MODULE.bazel.lock" {
                    continue;
                }
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))?;
                files.insert(rel, text);
            }
        }
    }
    let actual = compute_approval_digest(&files);
    if actual != expected_approval {
        return Err(format!(
            "approval invalidated: spec, import, or build surface changed (expected {expected_approval}, got {actual})"
        ));
    }
    Ok(actual)
}

/// Emit a dependency-first multi-package `rattle_library` + `rattle_binary` workspace
/// from a Rust package's analyzed call graph starting at `root_unit`.
/// Rejects unresolved edges and cross-target cycles.
pub fn emit_module_workspace(
    inventory: &Inventory,
    root_unit: &str,
    crate_prefix: &str,
) -> Result<ModuleWorkspaceEmit, String> {
    if !crate_prefix.is_empty() {
        check_crate_name(crate_prefix.trim_end_matches('_'))?;
    }
    if !inventory.units.contains_key(root_unit) {
        return Err(format!("unknown root unit: {root_unit}"));
    }

    // Traverse transitive dependency closure with strict cycle & unresolved-edge rejection.
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut order: Vec<String> = Vec::new();
    let catalog = analysis::catalog::catalog();
    if inventory.incomplete {
        return Err("package inventory is incomplete (possible unresolved edges or macros)".into());
    }
    for (file, findings) in &inventory.issues {
        for f in findings {
            if let Some(rule) = catalog.get(f.rule.as_str())
                && matches!(rule.severity, Status::Unknown | Status::Blocked)
            {
                return Err(format!(
                    "package-level unresolved/blocked issue at {file}:{} ({}: {})",
                    f.line, f.rule, f.evidence
                ));
            }
        }
    }

    fn dfs(
        key: &str,
        inventory: &Inventory,
        catalog: &BTreeMap<&'static str, analysis::catalog::Rule>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
    ) -> Result<(), String> {
        if visited.contains(key) {
            return Ok(());
        }
        if !visiting.insert(key.to_owned()) {
            return Err(format!(
                "cross-target dependency cycle detected involving `{key}` (cycles across separate rattle_library targets are rejected; group mutual recursion into one target with a termination measure)"
            ));
        }
        let unit = inventory
            .units
            .get(key)
            .ok_or_else(|| format!("unresolved dependency edge `{key}`"))?;
        // Reject any unresolved / unknown / blocked finding in the closure
        for f in &unit.findings {
            if let Some(rule) = catalog.get(f.rule.as_str())
                && matches!(rule.severity, Status::Unknown | Status::Blocked)
            {
                return Err(format!(
                    "unresolved or blocked finding in `{key}` ({}: {})",
                    f.rule, f.evidence
                ));
            }
        }
        for dep in &unit.dependencies {
            if !inventory.units.contains_key(dep) {
                return Err(format!("unresolved dependency edge `{key} -> {dep}`"));
            }
            dfs(dep, inventory, catalog, visiting, visited, order)?;
        }
        visiting.remove(key);
        visited.insert(key.to_owned());
        order.push(key.to_owned());
        Ok(())
    }

    dfs(
        root_unit,
        inventory,
        &catalog,
        &mut visiting,
        &mut visited,
        &mut order,
    )?;

    if order.len() < 2 {
        return Err(format!(
            "root unit `{root_unit}` has no local dependencies; use single-unit `port` instead of `--module`"
        ));
    }

    // Assign unique valid crate names
    let mut key_to_crate = BTreeMap::new();
    let mut used_names = BTreeSet::new();
    for key in &order {
        let mut cname = sanitize_crate_name(key, crate_prefix)?;
        if !used_names.insert(cname.clone()) {
            let suffix = &sha256_hex(key.as_bytes())[..6];
            cname = format!("{cname}_{suffix}");
            check_crate_name(&cname)?;
            used_names.insert(cname.clone());
        }
        key_to_crate.insert(key.clone(), cname);
    }

    let mut files = BTreeMap::new();
    files.insert(".bazelversion".into(), "9.3.1\n".into());
    files.insert(
        "MODULE.bazel".into(),
        "bazel_dep(name = \"rattle\")\n".into(),
    );

    let mut packages = Vec::with_capacity(order.len());
    let mut build_order = Vec::with_capacity(order.len());

    for key in &order {
        let unit = &inventory.units[key];
        let syn_sig = syn::parse_str::<syn::Signature>(&unit.signature)
            .map_err(|e| format!("cannot parse signature of `{key}`: {e}"))?;
        let sig = parse_signature(&syn_sig)?;
        let cname = key_to_crate[key].clone();
        let is_binary = key == root_unit;
        let direct_deps: Vec<String> = unit
            .dependencies
            .iter()
            .map(|d| key_to_crate[d].clone())
            .collect();

        // Explicit direct deps only
        let mut bazel_deps: Vec<String> =
            direct_deps.iter().map(|d| format!("\"//{d}\"")).collect();
        if is_binary {
            bazel_deps.push("\"@rattle//library/std\"".into());
        }
        let deps_str = if bazel_deps.is_empty() {
            String::new()
        } else {
            format!("    deps = [{}],\n", bazel_deps.join(", "))
        };
        let rule = if is_binary {
            "rattle_binary"
        } else {
            "rattle_library"
        };
        files.insert(
            format!("{cname}/BUILD.bazel"),
            format!(
                "load(\"@rattle//bazel:rules.bzl\", \"{rule}\")\n\n\
                 {rule}(\n\
                     name = \"{cname}\",\n\
                     proved = True,\n\
                 {deps_str})\n"
            ),
        );

        // specs/Lib.antt: re-export direct dep specs via `pub from Rattle.<dep>.specs use ...`
        // (never importing private `proofs/`)
        let mut specs_antt = format!("-- Public specifications for `{cname}` (unit `{key}`)\n");
        for dep in &direct_deps {
            specs_antt.push_str(&format!(
                "-- Re-export dependency specs from `Rattle.{dep}.specs` as needed\n"
            ));
        }
        specs_antt.push_str("mod specs where\n");
        files.insert(format!("{cname}/specs/Lib.antt"), specs_antt);

        // proofs/Lib.antt: private proof tactics only (never exported)
        files.insert(
            format!("{cname}/proofs/Lib.antt"),
            "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n".into(),
        );

        let params_str = sig
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, p.ty.rust_name()))
            .collect::<Vec<_>>()
            .join(", ");
        let ret_str = sig.ret.rust_name();

        if is_binary {
            files.insert(
                format!("{cname}/src/main.rt"),
                format!(
                    "// Root consumer binary `{cname}` (unit `{key}`)\n\
                     use std::io::{{self, Read}};\n\n\
                     #[total]\n\
                     pub fn {fn_name}({params_str}) -> {ret_str}\n\
                         ensures consumer_contract {{ result ≡ result }}\n\
                     {{\n\
                         // TODO: call direct library deps ({deps}) and return result\n\
                     }}\n\n\
                     #[unconfined]\n\
                     fn main() -> u8 {{\n\
                         let mut input = Vec::new();\n\
                         if io::stdin().take(1025).read_to_end(&mut input).is_err() {{ return 1; }}\n\
                         0\n\
                     }}\n",
                    fn_name = sig.name,
                    deps = direct_deps.join(", "),
                ),
            );
        } else {
            files.insert(
                format!("{cname}/src/lib.rt"),
                format!(
                    "// Library crate `{cname}` (unit `{key}`)\n\
                     #[total]\n\
                     pub fn {fn_name}({params_str}) -> {ret_str}\n\
                         ensures lib_contract {{ result ≡ result }}\n\
                     {{\n\
                         // TODO: implement `{fn_name}`\n\
                     }}\n",
                    fn_name = sig.name,
                ),
            );
        }

        build_order.push(format!("//{cname}:{cname}"));
        packages.push(PackageNode {
            unit_key: key.clone(),
            crate_name: cname,
            fn_name: sig.name.clone(),
            is_binary,
            direct_deps,
            signature: sig,
            requires_termination_measure: false,
        });
    }

    // Multi-package transitive `<root>_refute` library importing ONLY public specs (never candidate proofs/)
    let root_crate = &key_to_crate[root_unit];
    let mut refute_crate = format!("{root_crate}_refute");
    if used_names.contains(&refute_crate) {
        refute_crate = format!(
            "{root_crate}_refute_{}",
            &sha256_hex(root_unit.as_bytes())[..6]
        );
        check_crate_name(&refute_crate)?;
        if used_names.contains(&refute_crate) {
            return Err(format!("refute crate name collision: `{refute_crate}`"));
        }
    }
    let transitive_lib_deps: Vec<String> = order
        .iter()
        .filter(|k| k.as_str() != root_unit)
        .map(|k| format!("\"//{}\"", key_to_crate[k]))
        .collect();
    files.insert(
        format!("{refute_crate}/BUILD.bazel"),
        format!(
            "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n\n\
             rattle_library(\n\
                 name = \"{refute_crate}\",\n\
                 proved = True,\n\
                 deps = [{}],\n\
             )\n",
            transitive_lib_deps.join(", ")
        ),
    );
    files.insert(
        format!("{refute_crate}/specs/Lib.antt"),
        format!("-- Multi-package transitive refutation specs for `{root_crate}` (zero candidate proofs imported)\nmod specs where\n"),
    );
    files.insert(
        format!("{refute_crate}/proofs/Lib.antt"),
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n".into(),
    );
    files.insert(
        format!("{refute_crate}/src/lib.rt"),
        format!(
            "// Protected multi-package refuter for `{root_crate}`\n\
             #[total]\n\
             pub fn refute_placeholder() -> u8\n\
                 ensures ok {{ result ≡ 0 }}\n\
             {{\n\
                 0\n\
             }}\n"
        ),
    );

    let approval_sha256 = compute_approval_digest(&files);
    Ok(ModuleWorkspaceEmit {
        schema: MODULE_WS_SCHEMA.into(),
        root_unit: root_unit.to_owned(),
        build_order,
        packages,
        approval_sha256,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_pkg(label: &str, lib_rs: &str) -> std::path::PathBuf {
        let ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("rattle-m21-{label}-{}-{ns}", std::process::id()));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"chain\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), lib_rs).unwrap();
        dir
    }

    #[test]
    fn emits_dependency_first_chain_and_rejects_cycles_and_unresolved() {
        let good = temp_pkg(
            "good",
            "pub fn step_a(x: u8) -> u8 { if x > 100 { 100 } else { x } }\n\
             pub fn step_b(x: u8) -> u8 { step_a(x) + 1 }\n\
             pub fn step_c(x: u8) -> u8 { step_b(x) }\n",
        );
        let inv = analysis::scan_package(&good, BTreeSet::new()).unwrap();
        let ws = emit_module_workspace(&inv, "chain::step_c", "m21_").unwrap();
        assert_eq!(ws.schema, MODULE_WS_SCHEMA);
        assert_eq!(
            ws.build_order,
            vec![
                "//m21_step_a:m21_step_a",
                "//m21_step_b:m21_step_b",
                "//m21_step_c:m21_step_c"
            ]
        );
        assert!(ws.files.contains_key("m21_step_c_refute/BUILD.bazel"));
        let _ = fs::remove_dir_all(&good);

        // Cross-target cycle rejected
        let cyc = temp_pkg(
            "cyc",
            "pub fn a(x: u8) -> u8 { if x == 0 { 0 } else { b(x - 1) } }\n\
             pub fn b(x: u8) -> u8 { a(x) }\n",
        );
        let inv_c = analysis::scan_package(&cyc, BTreeSet::new()).unwrap();
        let err = emit_module_workspace(&inv_c, "chain::a", "m21_").unwrap_err();
        assert!(err.contains("cycle"), "expected cycle error, got: {err}");
        let _ = fs::remove_dir_all(&cyc);

        // Unresolved call rejected
        let unres = temp_pkg(
            "unres",
            "pub fn leaf(x: u8) -> u8 { x }\n\
             pub fn root(x: u8) -> u8 { println!(\"{}\", x); leaf(x) }\n",
        );
        let inv_u = analysis::scan_package(&unres, BTreeSet::new()).unwrap();
        assert!(emit_module_workspace(&inv_u, "chain::root", "m21_").is_err());
        let _ = fs::remove_dir_all(&unres);
    }
}
