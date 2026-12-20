//! Read-only, syntax-level analysis. No Cargo, git, rustc, build scripts or expansion.
mod budget;
pub(crate) mod catalog;
mod difference;
mod inspect;
mod plan;
mod source;

use catalog::{Finding, Status};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

type Set = BTreeSet<String>;
type Map<T> = BTreeMap<String, T>;
pub(crate) const SCHEMA: &str = "rattle-anything/rust-v1";
pub(crate) const CATALOG_VERSION: u32 = 2;
pub(crate) const PIN: &str = "3237c1496bb7566637d2bacf51c67d8c984d4e56";

pub(crate) fn hash(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub(crate) fn identity(data: &impl Serialize) -> String {
    hash(serde_json::to_vec(data).expect("serializable inventory"))
}

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Unit {
    pub(crate) file: String,
    pub(crate) line: usize,
    pub(crate) kind: String,
    pub(crate) signature: String,
    pub(crate) visibility: String,
    pub(crate) exported: bool,
    pub(crate) test: bool,
    pub(crate) conditional: bool,
    pub(crate) digest: String,
    pub(crate) dependencies: Set,
    pub(crate) tested_by: Set,
    pub(crate) findings: BTreeSet<Finding>,
    pub(crate) status: Status,
}
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Inventory {
    pub(crate) schema: String,
    pub(crate) package: String,
    pub(crate) edition: String,
    pub(crate) target: String,
    pub(crate) library: bool,
    pub(crate) revision: String,
    pub(crate) features: Set,
    pub(crate) feature_id: String,
    pub(crate) configuration: String,
    pub(crate) files: Map<String>,
    pub(crate) dependencies: Set,
    pub(crate) modules: Map<String>,
    pub(crate) issues: Map<BTreeSet<Finding>>,
    pub(crate) units: Map<Unit>,
    pub(crate) incomplete: bool,
}

#[derive(Serialize)]
pub(crate) struct Output {
    #[serde(flatten)]
    pub(crate) inventory: Inventory,
    pub(crate) catalog_version: u32,
    pub(crate) rattle_pin: &'static str,
    pub(crate) catalog: BTreeMap<&'static str, catalog::Rule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) plan: Option<plan::Plan>,
}

pub(crate) fn resolve_package(root: &Path, selected: Option<&str>) -> Result<PathBuf, String> {
    source::resolve_package(root, selected)
}

pub(crate) fn scan_package(root: &Path, features: Set) -> Result<Inventory, String> {
    source::scan(root, features)
}

pub(crate) fn build_plan_output(inventory: Inventory) -> Result<Output, String> {
    let plan = plan::build(
        &inventory,
        None,
        None,
        difference::Engine::select(Some("rust"))?,
    )?;
    Ok(Output {
        inventory,
        catalog_version: CATALOG_VERSION,
        rattle_pin: PIN,
        catalog: catalog::catalog(),
        plan: Some(plan),
    })
}

pub fn run(args: &[String]) -> Result<(), String> {
    let command = &args[0];
    let mut it = args[1..].iter();
    let path = it
        .next()
        .filter(|s| !s.starts_with('-'))
        .ok_or("expected a Rust package directory")?;
    let mut options = Map::new();
    let mut json = false;
    while let Some(flag) = it.next() {
        match (command.as_str(), flag.as_str()) {
            ("plan" | "analyze" | "diff" | "migrate" | "rollback", "--json") if !json => {
                json = true;
                continue;
            }
            (_, "--features" | "--package")
            | ("plan", "--since" | "--routes" | "--engine")
            | ("diff", "--since" | "--engine")
            | ("migrate", "--since" | "--routes" | "--engine")
            | ("rollback", "--since" | "--routes")
            | ("harness", "--unit" | "--seed" | "--holdout") => {}
            _ => return Err(format!("unexpected option: {flag}")),
        }
        let value = it
            .next()
            .filter(|s| !s.is_empty() && !s.starts_with("--"))
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if options.insert(flag.clone(), value.as_str()).is_some() {
            return Err(format!("duplicate option: {flag}"));
        }
    }
    let features: Set = options
        .get("--features")
        .into_iter()
        .flat_map(|s| s.split(','))
        .map(String::from)
        .collect();
    if features.contains("") {
        return Err("empty feature".into());
    }
    let package_root = source::resolve_package(Path::new(path), options.get("--package").copied())?;
    let inventory = source::scan(&package_root, features)?;
    if command == "harness" {
        let key = *options
            .get("--unit")
            .ok_or("harness requires --unit package::module::symbol")?;
        let batch = match (options.get("--seed"), options.get("--holdout")) {
            (Some(_), Some(_)) => return Err("choose --seed or --holdout, not both".into()),
            (_, Some(path)) => crate::harness::Batch::after_freeze(Path::new(path))?,
            (seed, None) => crate::harness::Batch::Public(
                seed.unwrap_or(&"20261219")
                    .parse()
                    .map_err(|_| "invalid seed")?,
            ),
        };
        return harness(&inventory, key, batch);
    }
    let plan = if matches!(command.as_str(), "plan" | "diff" | "migrate" | "rollback") {
        if command == "diff" && !options.contains_key("--since") {
            return Err("diff requires --since SNAPSHOT.json".into());
        }
        if options.contains_key("--engine")
            && !options.contains_key("--since")
            && !options.contains_key("--routes")
        {
            return Err("--engine requires --since or --routes".into());
        }
        let engine = if command == "rollback" {
            difference::Engine::select(Some("rust"))?
        } else {
            difference::Engine::select(options.get("--engine").copied())?
        };
        Some(plan::build(
            &inventory,
            options.get("--since").copied(),
            options.get("--routes").copied(),
            engine,
        )?)
    } else {
        None
    };
    let out = Output {
        inventory,
        catalog_version: CATALOG_VERSION,
        rattle_pin: PIN,
        catalog: catalog::catalog(),
        plan,
    };
    if json {
        let data = serde_json::to_string(&out).map_err(|e| e.to_string())?;
        write_stdout(|w| writeln!(w, "{data}"))
    } else {
        write_stdout(|w| out.display(w))
    }
}

use std::io::{self, Write};
fn write_stdout(write: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> Result<(), String> {
    let mut writer = io::BufWriter::new(io::stdout().lock());
    match write(&mut writer).and_then(|_| writer.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

impl Output {
    fn display(&self, w: &mut dyn Write) -> io::Result<()> {
        let s = &self.inventory;
        writeln!(
            w,
            "{} {}: {} units, {} modules, incomplete={} (syntax only)",
            s.package,
            s.target,
            s.units.len(),
            s.modules.len(),
            s.incomplete
        )?;
        for (path, issues) in &s.issues {
            for i in issues {
                writeln!(w, "  {path}:{} {}: {}", i.line, i.rule, i.evidence)?;
            }
        }
        for (key, u) in &s.units {
            writeln!(
                w,
                "{:?} {key} {}:{} {} {} -> {}",
                u.status,
                u.file,
                u.line,
                u.visibility,
                u.signature,
                u.dependencies
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
            for i in &u.findings {
                if i.rule != "direct" {
                    writeln!(
                        w,
                        "  {}:{} {}: {}. {}",
                        u.file,
                        i.line,
                        i.rule,
                        i.evidence,
                        self.catalog[i.rule.as_str()].alternative
                    )?;
                }
            }
        }
        if let Some(plan) = &self.plan {
            plan.display(w)?;
        }
        Ok(())
    }
}

fn harness(inv: &Inventory, key: &str, batch: crate::harness::Batch) -> Result<(), String> {
    let unit = inv.units.get(key).ok_or("unknown unit")?;
    if !inv.library
        || !unit.exported
        || unit.kind != "function"
        || unit.conditional
        || unit.test
        || unit.status == Status::Blocked
    {
        return Err("select a public, unconditional, non-blocked library function".into());
    }
    let sig = syn::parse_str::<syn::Signature>(&unit.signature).map_err(|e| e.to_string())?;
    let (_, path) = key.split_once("::").ok_or("invalid unit key")?;
    let code = crate::harness::generate(&sig, &format!("subject::{path}"), batch)?;
    write_stdout(|w| {
        write!(
            w,
            "// revision {} feature_id {}\n{code}",
            inv.revision, inv.feature_id
        )
    })
}
