//! M14 Rust-to-Rattle scaffolding core and internal JSON helper commands.
pub mod context;
pub mod corpus;
pub mod rattle_gen;
pub mod rust_gen;
pub mod types;
pub mod validate;

use crate::analysis;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use types::{
    DEFAULT_MAX_SLICE_LEN, MAX_ALLOWED_SLICE_LEN, WIRE_SCHEMA, parse_signature, unit_slug,
};
use validate::{ContractClause, ContractDoc};

#[derive(Serialize)]
struct EmitResponse {
    unit_key: String,
    unit_slug: String,
    fn_name: String,
    wire_schema: &'static str,
    max_slice_len: usize,
    standalone_copy: bool,
    allow_target_build_hooks: bool,
    plan: analysis::Output,
    context: context::ScaffoldContext,
    signature: types::UnitSig,
    contract: ContractDoc,
    scaffold_files: BTreeMap<String, String>,
    reference_files: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct FreezeResponse {
    unit_key: String,
    unit_slug: String,
    fn_name: String,
    ensures_clauses: Vec<(String, String)>,
    contract: ContractDoc,
    refute_files: BTreeMap<String, String>,
    witness_wire: Vec<WitnessWire>,
}

#[derive(Serialize)]
struct WitnessWire {
    index: usize,
    input_hex: String,
    expected_hex: String,
    refutation_hex: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

fn draft_contract(
    unit_key: &str,
    rel_file: &str,
    sig: &types::UnitSig,
    max_slice_len: usize,
) -> ContractDoc {
    let mut assumptions =
        vec!["Rattle pinned upstream 3237c1496bb7566637d2bacf51c67d8c984d4e56".to_owned()];
    if sig.needs_target_x86_64() {
        assumptions
            .push("x86_64-linux 64-bit pointer width (#![targets(\"x86_64-linux\")])".to_owned());
    }
    ContractDoc {
        version: 2,
        unit_key: unit_key.to_owned(),
        signature: sig.clone(),
        max_slice_len,
        assumptions,
        checklist: vec![
            "Compare each clause and boundary witness against the Rust source, docs, and recordings.".into(),
            "Replace placeholder `ensures` in draft/scaffold/<crate>/src/unit.rt (no `requires` in M14 v1).".into(),
            "Supply at least 2 typed {input, expected, refutation} witnesses in contract.json where expected != refutation.".into(),
            "Run `specify --freeze --tree PATH` to prove every refutation contradicts `ensures` (→ ⊥) before soliciting proposals.".into(),
        ],
        clauses: vec![ContractClause {
            origin: vec![format!("{rel_file}:{}", sig.name)],
            domain: "TODO: describe total input domain".into(),
            failure: "TODO: terminates without panic or side effects across the total domain".into(),
            postcondition: "TODO: state domain-complete behavioral postcondition".into(),
            examples: vec![],
        }],
    }
}

struct ScaffoldOpts {
    package_dir: String,
    package_name: Option<String>,
    unit_key: String,
    default_features: bool,
    features: BTreeSet<String>,
    max_slice_len: usize,
    standalone_copy: bool,
    allow_target_build_hooks: bool,
}

fn parse_scaffold_opts(
    args: &[String],
) -> Result<(ScaffoldOpts, BTreeMap<String, String>), String> {
    let mut it = args.iter();
    let package_dir = it
        .next()
        .filter(|s| !s.starts_with('-'))
        .ok_or("expected PACKAGE directory")?
        .clone();
    let mut package_name = None;
    let mut unit_key = None;
    let mut default_features = true;
    let mut features = BTreeSet::new();
    let mut max_slice_len = DEFAULT_MAX_SLICE_LEN;
    let mut standalone_copy = false;
    let mut allow_target_build_hooks = false;
    let mut extra = BTreeMap::new();

    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--no-default-features" => default_features = false,
            "--standalone-copy" => standalone_copy = true,
            "--allow-target-build-hooks" => allow_target_build_hooks = true,
            "--package" => {
                let v = it.next().ok_or("missing value for --package")?;
                package_name = Some(v.clone());
            }
            "--unit" => {
                let v = it.next().ok_or("missing value for --unit")?;
                unit_key = Some(v.clone());
            }
            "--features" => {
                let v = it.next().ok_or("missing value for --features")?;
                default_features = false;
                if !v.is_empty() {
                    for f in v.split(',') {
                        if f.is_empty()
                            || !f.bytes().all(|b| {
                                b.is_ascii_alphanumeric()
                                    || matches!(b, b'_' | b'-' | b'+' | b'/' | b'.')
                            })
                        {
                            return Err(format!("invalid feature name: `{f}`"));
                        }
                        features.insert(f.to_owned());
                    }
                }
            }
            "--max-slice-len" => {
                let v = it.next().ok_or("missing value for --max-slice-len")?;
                let n: usize = v.parse().map_err(|_| "invalid --max-slice-len")?;
                if !(1..=MAX_ALLOWED_SLICE_LEN).contains(&n) {
                    return Err(format!(
                        "--max-slice-len must be in 1..={MAX_ALLOWED_SLICE_LEN}"
                    ));
                }
                max_slice_len = n;
            }
            "--draft-unit" | "--contract" | "--specs-antt" | "--refute-proofs" | "--holdout" => {
                let v = it
                    .next()
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                extra.insert(flag.clone(), v.clone());
            }
            other => return Err(format!("unexpected option: {other}")),
        }
    }
    let unit_key = unit_key.ok_or("missing --unit PKG::MOD::FN")?;
    Ok((
        ScaffoldOpts {
            package_dir,
            package_name,
            unit_key,
            default_features,
            features,
            max_slice_len,
            standalone_copy,
            allow_target_build_hooks,
        },
        extra,
    ))
}

fn emit_bundle(opts: &ScaffoldOpts) -> Result<EmitResponse, String> {
    let pkg_root =
        analysis::resolve_package(Path::new(&opts.package_dir), opts.package_name.as_deref())?;
    let inventory = analysis::scan_package(&pkg_root, opts.features.clone())?;
    let unit = inventory
        .units
        .get(&opts.unit_key)
        .ok_or_else(|| format!("unknown unit: {}", opts.unit_key))?
        .clone();
    let syn_sig = syn::parse_str::<syn::Signature>(&unit.signature)
        .map_err(|e| format!("failed to parse unit signature: {e}"))?;
    let sig = parse_signature(&syn_sig)?;
    let slug = unit_slug(&opts.unit_key)?;
    let ctx = context::build_context(
        &pkg_root,
        &inventory,
        &opts.unit_key,
        &sig,
        opts.default_features,
        &opts.features,
        opts.standalone_copy,
        opts.allow_target_build_hooks,
    )?;
    let scaffold_files = rattle_gen::generate_scaffold_files(
        &slug,
        &opts.unit_key,
        &inventory.revision,
        &unit.digest,
        &sig,
        opts.max_slice_len,
    );
    let reference_files = rust_gen::generate_reference_files(
        &opts.unit_key,
        &sig,
        &ctx,
        opts.max_slice_len,
        opts.standalone_copy,
    )?;
    let contract = draft_contract(&opts.unit_key, &unit.file, &sig, opts.max_slice_len);
    let plan = analysis::build_plan_output(inventory)?;
    Ok(EmitResponse {
        unit_key: opts.unit_key.clone(),
        unit_slug: slug,
        fn_name: sig.name.clone(),
        wire_schema: WIRE_SCHEMA,
        max_slice_len: opts.max_slice_len,
        standalone_copy: opts.standalone_copy,
        allow_target_build_hooks: opts.allow_target_build_hooks,
        plan,
        context: ctx,
        signature: sig,
        contract,
        scaffold_files,
        reference_files,
    })
}

/// Entry point for internal M14 Rust helper subcommands:
///   __scaffold-emit PACKAGE --unit KEY [...]
///   __scaffold-freeze PACKAGE --unit KEY --draft-unit FILE --contract FILE --specs-antt FILE [--refute-proofs FILE] [...]
///   __scaffold-validate --frozen-unit FILE --candidate-unit FILE [--proof-file REL=PATH ...]
///   __scaffold-corpus --contract FILE --body-literals JSON [--holdout]
///   __scaffold-slug UNIT_KEY
pub fn run(args: &[String]) -> Result<(), String> {
    match args[0].as_str() {
        "__scaffold-slug" => {
            let key = args.get(1).ok_or("missing unit key")?;
            println!("{}", unit_slug(key)?);
            Ok(())
        }
        "__scaffold-emit" => {
            let (opts, _) = parse_scaffold_opts(&args[1..])?;
            let resp = emit_bundle(&opts)?;
            println!(
                "{}",
                serde_json::to_string(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-freeze" => {
            let (opts, extra) = parse_scaffold_opts(&args[1..])?;
            let draft_unit_path = extra.get("--draft-unit").ok_or("missing --draft-unit")?;
            let contract_path = extra.get("--contract").ok_or("missing --contract")?;
            let specs_path = extra.get("--specs-antt").ok_or("missing --specs-antt")?;
            let bundle = emit_bundle(&opts)?;
            let gen_unit_key = format!("{}/src/unit.rt", bundle.unit_slug);
            let generated_unit = &bundle.scaffold_files[&gen_unit_key];
            let draft_unit = fs::read_to_string(draft_unit_path).map_err(|e| e.to_string())?;
            let contract_raw = fs::read_to_string(contract_path).map_err(|e| e.to_string())?;
            let specs_antt = fs::read_to_string(specs_path).map_err(|e| e.to_string())?;
            let refute_proofs = extra
                .get("--refute-proofs")
                .map(fs::read_to_string)
                .transpose()
                .map_err(|e| e.to_string())?;

            let (clauses, contract) = validate::validate_freeze(
                generated_unit,
                &draft_unit,
                &contract_raw,
                &bundle.unit_key,
                &bundle.signature,
                opts.max_slice_len,
            )?;
            let witnesses: Vec<validate::Witness> = contract
                .clauses
                .iter()
                .flat_map(|c| c.examples.iter().cloned())
                .collect();
            let refute_files = rattle_gen::generate_refute_files(
                &bundle.unit_slug,
                &bundle.signature,
                &specs_antt,
                refute_proofs.as_deref(),
                &clauses,
                &witnesses,
                opts.max_slice_len,
            )?;
            let mut witness_wire = Vec::new();
            for (index, w) in witnesses.iter().enumerate() {
                witness_wire.push(WitnessWire {
                    index,
                    input_hex: hex_encode(&types::encode_witness_input(
                        &bundle.signature,
                        &w.input,
                        opts.max_slice_len,
                    )?),
                    expected_hex: hex_encode(&types::encode_witness_ret(
                        bundle.signature.ret,
                        &w.expected,
                    )?),
                    refutation_hex: hex_encode(&types::encode_witness_ret(
                        bundle.signature.ret,
                        &w.refutation,
                    )?),
                });
            }
            let resp = FreezeResponse {
                unit_key: bundle.unit_key,
                unit_slug: bundle.unit_slug,
                fn_name: bundle.fn_name,
                ensures_clauses: clauses,
                contract,
                refute_files,
                witness_wire,
            };
            println!(
                "{}",
                serde_json::to_string(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-validate" => {
            let mut it = args[1..].iter();
            let mut frozen_unit = None;
            let mut candidate_unit = None;
            let mut proof_files: Vec<(String, String)> = Vec::new();
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--frozen-unit" => {
                        frozen_unit = Some(it.next().ok_or("missing --frozen-unit")?.clone())
                    }
                    "--candidate-unit" => {
                        candidate_unit = Some(it.next().ok_or("missing --candidate-unit")?.clone())
                    }
                    "--proof-file" => {
                        let pair = it.next().ok_or("missing --proof-file")?;
                        let (rel, path) = pair.split_once('=').ok_or("expected REL=PATH")?;
                        proof_files.push((rel.to_owned(), path.to_owned()));
                    }
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let frozen = fs::read_to_string(frozen_unit.ok_or("missing --frozen-unit")?)
                .map_err(|e| e.to_string())?;
            let cand = fs::read_to_string(candidate_unit.ok_or("missing --candidate-unit")?)
                .map_err(|e| e.to_string())?;
            validate::validate_unit_file(&frozen, &cand)?;
            for (rel, path) in proof_files {
                let data = fs::read_to_string(&path).map_err(|e| e.to_string())?;
                validate::validate_proof_file(&rel, &data)?;
            }
            println!("{{\"status\":\"ok\"}}");
            Ok(())
        }
        "__scaffold-corpus" => {
            let mut it = args[1..].iter();
            let mut contract_path = None;
            let mut literals_json = "[]".to_owned();
            let mut holdout = false;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--contract" => {
                        contract_path = Some(it.next().ok_or("missing --contract")?.clone())
                    }
                    "--body-literals" => {
                        literals_json = it.next().ok_or("missing --body-literals")?.clone()
                    }
                    "--holdout" => holdout = true,
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let contract_raw = fs::read_to_string(contract_path.ok_or("missing --contract")?)
                .map_err(|e| e.to_string())?;
            let contract: ContractDoc = serde_json::from_str(&contract_raw)
                .map_err(|e| format!("invalid contract.json: {e}"))?;
            if holdout {
                let resp = corpus::generate_holdout_corpus(
                    &contract.signature,
                    contract.max_slice_len,
                    &[],
                )?;
                println!(
                    "{}",
                    serde_json::to_string(&resp).map_err(|e| e.to_string())?
                );
            } else {
                let lits: Vec<i128> =
                    serde_json::from_str(&literals_json).map_err(|e| e.to_string())?;
                let witnesses: Vec<validate::Witness> = contract
                    .clauses
                    .iter()
                    .flat_map(|c| c.examples.iter().cloned())
                    .collect();
                let resp = corpus::generate_public_corpus(
                    &contract.signature,
                    &witnesses,
                    &lits,
                    contract.max_slice_len,
                )?;
                println!(
                    "{}",
                    serde_json::to_string(&resp).map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
        other => Err(format!("unknown scaffold command: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::catalog::Status;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TmpDir(std::path::PathBuf);
    impl TmpDir {
        fn new(label: &str) -> Self {
            let ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let p = std::env::temp_dir()
                .join(format!("rattle-m14-{label}-{}-{ns}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_pkg(root: &Path, cargo_toml: &str, lib_rs: &str) {
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("Cargo.toml"), cargo_toml).unwrap();
        fs::write(root.join("src/lib.rs"), lib_rs).unwrap();
    }

    #[test]
    fn prelude_constructors_resolve_unless_shadowed() {
        let tmp = TmpDir::new("prelude");
        let base_toml = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";

        // Unshadowed Ok/Err/Some/None -> Supported
        let ok_dir = tmp.path().join("clean");
        write_pkg(
            &ok_dir,
            base_toml,
            "pub fn check_res(x: u8) -> Result<u8, u8> { if x <= 100 { Ok(x) } else { Err(x) } }\n\
             pub fn check_opt(x: u8) -> Option<u8> { if x <= 100 { Some(x) } else { None } }\n",
        );
        let inv = analysis::scan_package(&ok_dir, BTreeSet::new()).unwrap();
        assert_eq!(inv.units["demo::check_res"].status, Status::Supported);
        assert_eq!(inv.units["demo::check_opt"].status, Status::Supported);

        // Local `fn Ok` shadows prelude `Ok` -> resolves as local dependency `demo::Ok`, NOT prelude!
        let local_fn_dir = tmp.path().join("local_fn");
        write_pkg(
            &local_fn_dir,
            base_toml,
            "fn Ok(x: u8) -> Result<u8, u8> { Result::Ok(x) }\npub fn f(x: u8) -> Result<u8, u8> { Ok(x) }\n",
        );
        let inv = analysis::scan_package(&local_fn_dir, BTreeSet::new()).unwrap();
        assert!(inv.units["demo::f"].dependencies.contains("demo::Ok"));

        // Shadowed by struct, use, glob use, item macro, or #![no_implicit_prelude] -> Unknown
        for (name, src) in [
            (
                "struct_shadow",
                "struct Some(u8); pub fn f(x: u8) -> Option<u8> { Some(x); None }",
            ),
            (
                "use_shadow",
                "use other::Some; pub fn f(x: u8) -> Option<u8> { Some(x) }",
            ),
            (
                "glob_shadow",
                "use other::*; pub fn f(x: u8) -> Option<u8> { Some(x) }",
            ),
            (
                "item_macro",
                "define_things!(); pub fn f(x: u8) -> Option<u8> { Some(x) }",
            ),
            (
                "no_prelude",
                "#![no_implicit_prelude]\npub fn f(x: u8) -> Option<u8> { Some(x) }",
            ),
        ] {
            let dir = tmp.path().join(name);
            write_pkg(&dir, base_toml, src);
            let inv = analysis::scan_package(&dir, BTreeSet::new()).unwrap();
            assert_ne!(
                inv.units["demo::f"].status,
                Status::Supported,
                "{name} must not resolve shadowed prelude constructor as Supported"
            );
        }
    }

    #[test]
    fn unit_slug_and_signature_eligibility() {
        assert_eq!(
            unit_slug("pi-rs-schema::value::k_in_range").unwrap(),
            "pi_rs_schema_value_k_in_range_ebb2cb3e"
        );
        // Valid signatures
        for good in [
            "fn f() -> bool",
            "fn f(x: u8, y: i64, z: usize, w: isize) -> Option<u32>",
            "fn f(a: [u8; 4], b: &[u8; 64], c: &[u8]) -> Result<i16, u8>",
            "fn f(mut x: i8) -> i8",
        ] {
            let s = syn::parse_str::<syn::Signature>(good).unwrap();
            assert!(parse_signature(&s).is_ok(), "should accept: {good}");
        }
        // Rejected signatures (types, reserved names, wildcards, collisions)
        for bad in [
            "fn main(x: u8) -> u8",
            "fn __ra_helper(x: u8) -> u8",
            "fn f(_: u8) -> u8",
            "fn f(result: u8) -> u8",
            "fn f(data: u8) -> u8",
            "fn f(length: u8) -> u8",
            "fn f(axiom: u8) -> u8",
            "fn f(x: u128) -> u8",
            "fn f(x: f64) -> bool",
            "fn f(x: &mut [u8]) -> u8",
            "fn f(x: [u8; 0]) -> u8",
            "fn f(x: [u8; 4097]) -> u8",
            "fn f<T>(x: T) -> u8",
            "fn f(&self) -> u8",
            "unsafe fn f(x: u8) -> u8",
            "async fn f(x: u8) -> u8",
            "fn f(x: u8)",
            "fn f(x: u8) -> Option<Option<u8>>",
        ] {
            let s = syn::parse_str::<syn::Signature>(bad).unwrap();
            assert!(parse_signature(&s).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn lexer_validator_blocks_b2_brace_escape_and_s7_literals() {
        // B2 exploit: close fn brace early, shadow Vec, open pad fn
        let b2_exploit =
            "true\n}\nstruct Vec;\nimpl Vec { fn new() -> Self { Vec } }\nfn pad() {\n    false\n";
        assert!(validate::validate_impl_body(b2_exploit).is_err());

        for bad in [
            "true } { false\n",
            "    // TODO: supply the pure body\n",
            "#[ unconfined ]\ntrue\n",
            "#[partial]\ntrue\n",
            "ghost { true }\n",
            "mod evil {}\ntrue\n",
            "use std::fs;\ntrue\n",
            "/* sneaky } */ true\n",
            "let _s = \"}\"; true\n",
            "let _c = '}'; true\n",
            "println!(); true\n",
        ] {
            assert!(
                validate::validate_impl_body(bad).is_err(),
                "must reject: {bad}"
            );
        }

        for good in [
            "    count <= n && n <= 21\n",
            "    if len < 1240 { 107 } else if len < 33900 { 1131 } else { 32768 }\n",
            "    if x <= 100 { Some(x) } else { None }\n",
        ] {
            assert!(
                validate::validate_impl_body(good).is_ok(),
                "must accept: {good}"
            );
        }
    }

    #[test]
    fn standalone_copy_rejects_b10_const_pattern_capture_and_strips_mut() {
        let tmp = TmpDir::new("standalone");
        let base_toml = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";

        // B10 exploit: const LIMIT matched in pattern
        let bad_dir = tmp.path().join("const_pat");
        write_pkg(
            &bad_dir,
            base_toml,
            "const LIMIT: u8 = 7;\nfn is_limit(x: u8) -> bool { match x { LIMIT => true, _ => false } }\n",
        );
        let inv = analysis::scan_package(&bad_dir, BTreeSet::new()).unwrap();
        let sig = parse_signature(&syn::parse_str(&inv.units["demo::is_limit"].signature).unwrap())
            .unwrap();
        let err = context::build_context(
            &bad_dir,
            &inv,
            "demo::is_limit",
            &sig,
            true,
            &BTreeSet::new(),
            true,
            false,
        )
        .unwrap_err();
        assert!(err.contains("constant pattern"), "unexpected error: {err}");

        // Valid private leaf with `mut` parameter -> wrapper strips `mut` (S2)
        let ok_dir = tmp.path().join("mut_param");
        write_pkg(
            &ok_dir,
            base_toml,
            "fn pick(mut b: bool, x: u8) -> u8 { if b { b = false; x } else { 0 } }\n",
        );
        let inv = analysis::scan_package(&ok_dir, BTreeSet::new()).unwrap();
        let sig =
            parse_signature(&syn::parse_str(&inv.units["demo::pick"].signature).unwrap()).unwrap();
        let ctx = context::build_context(
            &ok_dir,
            &inv,
            "demo::pick",
            &sig,
            true,
            &BTreeSet::new(),
            true,
            false,
        )
        .unwrap();
        let refs =
            rust_gen::generate_reference_files("demo::pick", &sig, &ctx, 4098, true).unwrap();
        assert!(refs["src/main.rs"].contains("pub fn __ra_call(b: bool, x: u8) -> u8"));
        assert!(!refs["src/main.rs"].contains("pub fn __ra_call(mut b"));
    }

    #[test]
    fn rejects_all_path_dependency_spellings_and_catalog_v1_snapshots() {
        let tmp = TmpDir::new("pathdeps");
        for (name, toml_src) in [
            (
                "direct",
                "[package]\nname=\"d\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dependencies]\na = { path = \"../a\" }\n",
            ),
            (
                "dev",
                "[package]\nname=\"d\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dev-dependencies]\na = { path = \"../a\" }\n",
            ),
            (
                "build",
                "[package]\nname=\"d\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[build-dependencies]\na = { path = \"../a\" }\n",
            ),
            (
                "target",
                "[package]\nname=\"d\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[target.'cfg(unix)'.dependencies]\na = { path = \"../a\" }\n",
            ),
        ] {
            let dir = tmp.path().join(name);
            write_pkg(&dir, toml_src, "pub fn id(x: u8) -> u8 { x }\n");
            let inv = analysis::scan_package(&dir, BTreeSet::new()).unwrap();
            let sig =
                parse_signature(&syn::parse_str(&inv.units["d::id"].signature).unwrap()).unwrap();
            let err = context::build_context(
                &dir,
                &inv,
                "d::id",
                &sig,
                true,
                &BTreeSet::new(),
                false,
                false,
            )
            .unwrap_err();
            assert!(err.contains("path dependency"), "{name}: {err}");
        }

        // Workspace-inherited path dependency
        let ws = tmp.path().join("ws");
        fs::create_dir_all(ws.join("member/src")).unwrap();
        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers=[\"member\"]\n[workspace.dependencies]\nlocal = { path = \"other\" }\n",
        )
        .unwrap();
        fs::write(
            ws.join("member/Cargo.toml"),
            "[package]\nname=\"m\"\nversion=\"0.1.0\"\nedition=\"2024\"\n[dependencies]\nlocal = { workspace = true }\n",
        )
        .unwrap();
        fs::write(
            ws.join("member/src/lib.rs"),
            "pub fn id(x: u8) -> u8 { x }\n",
        )
        .unwrap();
        let inv = analysis::scan_package(&ws.join("member"), BTreeSet::new()).unwrap();
        let sig = parse_signature(&syn::parse_str(&inv.units["m::id"].signature).unwrap()).unwrap();
        let err = context::build_context(
            &ws.join("member"),
            &inv,
            "m::id",
            &sig,
            true,
            &BTreeSet::new(),
            false,
            false,
        )
        .unwrap_err();
        assert!(
            err.contains("workspace-inherited local path dependency"),
            "{err}"
        );
    }

    #[test]
    fn corpus_respects_1byte_truncation_zero_arity_and_literal_neighbors() {
        // 1-byte u8 -> exhaustive, no truncation probe
        let sig_u8 = parse_signature(&syn::parse_str("fn f(x: u8) -> u8").unwrap()).unwrap();
        let c_u8 = corpus::generate_public_corpus(&sig_u8, &[], &[], 4098).unwrap();
        assert!(c_u8.exhaustive);
        assert_eq!(c_u8.total_records, 256);
        assert!(!c_u8.truncation_applicable);
        assert!(
            !c_u8
                .negative_probes
                .iter()
                .any(|p| p.label.starts_with("truncated_"))
        );

        // Zero-arity -> invalid trigger byte probe
        let sig_0 = parse_signature(&syn::parse_str("fn f() -> u8").unwrap()).unwrap();
        let c_0 = corpus::generate_public_corpus(&sig_0, &[], &[], 4098).unwrap();
        assert!(
            c_0.negative_probes
                .iter()
                .any(|p| p.label.starts_with("invalid_trigger_"))
        );

        // u32 with body literals 1240, 33900 -> literal neighbors +/-1 included (S1)
        let sig_bias =
            parse_signature(&syn::parse_str("fn calc_subroutine_bias(len: u32) -> u16").unwrap())
                .unwrap();
        let c_bias = corpus::generate_public_corpus(&sig_bias, &[], &[1240, 33900], 4098).unwrap();
        assert!(!c_bias.exhaustive);
        assert!(c_bias.literal_neighbor_cases >= 6);
        assert!(c_bias.truncation_applicable);
        let all_hex: String = c_bias.batches_hex.join("");
        for v in [1239u32, 1240, 1241, 33899, 33900, 33901] {
            let needle = hex_encode(&v.to_le_bytes());
            assert!(all_hex.contains(&needle), "missing literal neighbor {v}");
        }
    }

    #[test]
    fn freeze_validation_rejects_requires_tautologies_and_bad_witnesses() {
        let sig = parse_signature(&syn::parse_str("fn f(x: u8) -> u8").unwrap()).unwrap();
        let template = rattle_gen::generate_unit_rt("p::f", "rev", "dig", &sig);
        let good_contract = serde_json::to_string(&ContractDoc {
            version: 2,
            unit_key: "p::f".into(),
            signature: sig.clone(),
            max_slice_len: 4098,
            assumptions: vec![],
            checklist: vec![],
            clauses: vec![ContractClause {
                origin: vec!["src/lib.rs:f".into()],
                domain: "u8".into(),
                failure: "no panic".into(),
                postcondition: "min(x, 100)".into(),
                examples: vec![
                    validate::Witness {
                        input: serde_json::json!([100]),
                        expected: serde_json::json!(100),
                        refutation: serde_json::json!(99),
                    },
                    validate::Witness {
                        input: serde_json::json!([101]),
                        expected: serde_json::json!(100),
                        refutation: serde_json::json!(101),
                    },
                ],
            }],
        })
        .unwrap();

        let with_spec = |spec: &str| {
            let (before, rest) = template.split_once(validate::BEGIN_SPEC).unwrap();
            let (_, after) = rest.split_once(validate::END_SPEC).unwrap();
            format!(
                "{before}{}{spec}{}{after}",
                validate::BEGIN_SPEC,
                validate::END_SPEC
            )
        };

        for bad_spec in [
            "    requires bound { x ≤ 100 }\n    ensures ok { result ≡ x }\n",
            "    ensures todo_replace_spec { result ≡ x }\n",
            "    ensures triv { true }\n",
            "    ensures triv { ⊤ }\n",
            "    ensures triv { result ≡ result }\n",
            "    // nothing here\n",
        ] {
            let draft = with_spec(bad_spec);
            assert!(
                validate::validate_freeze(&template, &draft, &good_contract, "p::f", &sig, 4098)
                    .is_err(),
                "must reject spec: {bad_spec}"
            );
        }

        let good_draft = with_spec(
            "    ensures low { x ≤ 100 → result ≡ x }\n    ensures high { 100 < x → result ≡ 100 }\n",
        );
        let (clauses, _) =
            validate::validate_freeze(&template, &good_draft, &good_contract, "p::f", &sig, 4098)
                .unwrap();
        assert_eq!(clauses.len(), 2);
    }
}
