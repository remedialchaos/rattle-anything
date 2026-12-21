//! M14 Rust-to-Rattle scaffolding core and internal JSON helper commands.
pub mod context;
pub mod corpus;
pub mod module_ws;
pub mod rattle_gen;
pub mod rust_gen;
pub mod types;
pub mod validate;
pub mod wire_v2;

use crate::analysis;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
use types::{
    ArgTy, DEFAULT_MAX_SLICE_LEN, MAX_ALLOWED_SLICE_LEN, RetTy, WIRE_SCHEMA, parse_signature,
    unit_slug,
};
use validate::{ContractClause, ContractDoc};

const MAX_ADAPTER_FILE_BYTES: usize = 256 * 1024;
const MAX_ADAPTER_EMIT_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_ADAPTER_RECORD_WIDTH: usize = 131_072;

const PYTHON_ALLOWED_BUILTINS: &[&str] =
    &["abs", "bool", "bytes", "int", "len", "max", "min", "range"];

const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield", "gen",
];

#[derive(Serialize)]
struct AdapterEmitResponse {
    unit_key: String,
    unit_slug: String,
    fn_name: String,
    wire_schema: &'static str,
    max_slice_len: usize,
    signature: types::UnitSig,
    contract: ContractDoc,
    scaffold_files: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct AdapterFreezeResponse {
    unit_key: String,
    unit_slug: String,
    fn_name: String,
    ensures_clauses: Vec<(String, String)>,
    allowed_return_goals: Vec<String>,
    contract: ContractDoc,
    refute_files: BTreeMap<String, String>,
    witness_wire: Vec<WitnessWire>,
}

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

fn check_adapter_ident(name: &str, label: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err(format!("{label} must be 1..=64 ASCII characters: `{name}`"));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(format!(
            "{label} must match ^[a-z][a-z0-9_]{{0,63}}$: `{name}`"
        ));
    }
    if name == "main"
        || name.starts_with('_')
        || RUST_KEYWORDS.contains(&name)
        || types::is_reserved_param_name(name)
        || PYTHON_ALLOWED_BUILTINS.contains(&name)
    {
        return Err(format!("{label} `{name}` is reserved or forbidden"));
    }
    Ok(())
}

fn check_source_digest(digest: &str) -> Result<(), String> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("source digest must be 64 lowercase hex characters".into());
    }
    Ok(())
}

fn check_source_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(format!("invalid --source-name basename: `{name}`"));
    }
    Ok(())
}

pub fn validate_adapter_signature(
    sig: &types::UnitSig,
    unit_key: &str,
    source_digest: &str,
    max_slice_len: usize,
) -> Result<(), String> {
    check_source_digest(source_digest)?;
    if !(1..=MAX_ALLOWED_SLICE_LEN).contains(&max_slice_len) {
        return Err(format!(
            "--max-slice-len must be in 1..={MAX_ALLOWED_SLICE_LEN}"
        ));
    }
    if sig.params.len() > 8 {
        return Err(format!(
            "python-pure supports at most 8 parameters (found {})",
            sig.params.len()
        ));
    }
    check_adapter_ident(&sig.name, "function name")?;
    let expected_key = format!("python::{}", sig.name);
    if unit_key != expected_key {
        return Err(format!("unit_key `{unit_key}` must equal `{expected_key}`"));
    }
    let mut worst_width = if sig.params.is_empty() {
        1usize
    } else {
        0usize
    };
    let mut seen_params = BTreeSet::new();
    for p in &sig.params {
        check_adapter_ident(&p.name, "parameter name")?;
        if !seen_params.insert(p.name.as_str()) {
            return Err(format!("duplicate parameter name `{}`", p.name));
        }
        if p.is_mut {
            return Err(format!(
                "mutable parameter `{}` is unsupported in python-pure",
                p.name
            ));
        }
        let param_max = match &p.ty {
            ArgTy::Scalar { ty } => {
                if ty.is_pointer_width() {
                    return Err(format!(
                        "pointer-width parameter type `{}` is unsupported in python-pure",
                        ty.rust_name()
                    ));
                }
                ty.wire_width()
            }
            ArgTy::ByteArray { len, is_ref } => {
                if *is_ref {
                    return Err(
                        "borrowed byte-array parameter &[u8; N] is unsupported in python-pure"
                            .into(),
                    );
                }
                if !(1..=4096).contains(len) {
                    return Err(format!(
                        "byte-array length {len} out of allowed range 1..=4096"
                    ));
                }
                *len
            }
            ArgTy::ByteSlice => 4usize
                .checked_add(max_slice_len)
                .ok_or_else(|| "slice wire width overflow".to_string())?,
        };
        worst_width = worst_width
            .checked_add(param_max)
            .ok_or_else(|| "wire record width overflow".to_string())?;
    }
    if worst_width > MAX_ADAPTER_RECORD_WIDTH {
        return Err(format!(
            "worst-case single wire record width ({worst_width} B) exceeds {MAX_ADAPTER_RECORD_WIDTH} B limit"
        ));
    }
    match sig.ret {
        RetTy::Scalar { ty } => {
            if ty.is_pointer_width() {
                return Err(format!(
                    "pointer-width return type `{}` is unsupported in python-pure",
                    ty.rust_name()
                ));
            }
        }
        RetTy::Option { inner } => {
            if inner.is_pointer_width() {
                return Err(format!(
                    "pointer-width Option return inner type `{}` is unsupported in python-pure",
                    inner.rust_name()
                ));
            }
        }
        RetTy::Result { .. } => {
            return Err("Result return type is unsupported in python-pure".into());
        }
    }

    // Round-trip through syn::Signature + types::parse_signature so JSON signatures obey
    // every M14 invariant identically to Rust-parsed signatures.
    let params_rendered = sig
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.rust_name()))
        .collect::<Vec<_>>()
        .join(", ");
    let rendered = format!(
        "fn {}({}) -> {}",
        sig.name,
        params_rendered,
        sig.ret.rust_name()
    );
    let syn_sig = syn::parse_str::<syn::Signature>(&rendered)
        .map_err(|e| format!("rendered signature failed syn parse: {e}"))?;
    let round_tripped = parse_signature(&syn_sig)?;
    if round_tripped != *sig {
        return Err("signature failed parse_signature round-trip check".into());
    }
    Ok(())
}

fn draft_adapter_contract(
    unit_key: &str,
    source_name: &str,
    sig: &types::UnitSig,
    max_slice_len: usize,
) -> ContractDoc {
    let witness_note = if sig.params.is_empty() {
        "Supply 1..=16 typed {input: [], expected, refutation} witnesses in contract.json with distinct refutations where expected != refutation."
    } else {
        "Supply 2..=16 typed {input, expected, refutation} witnesses in contract.json with distinct inputs where expected != refutation."
    };
    ContractDoc {
        version: 2,
        unit_key: unit_key.to_owned(),
        signature: sig.clone(),
        max_slice_len,
        assumptions: vec![
            "Rattle pinned upstream 3237c1496bb7566637d2bacf51c67d8c984d4e56".into(),
            "Python source adapter (python-pure): no independent semantic oracle; slice replay covers up to max_slice_len bytes.".into(),
        ],
        checklist: vec![
            "Compare each clause and boundary witness against the Python source and double-observed recordings.".into(),
            "Replace placeholder `ensures` in scaffold/src/unit.rt with explicit unique named `ensures <name> { ... }` clauses (no `requires`).".into(),
            witness_note.into(),
            "Run `rattle-anything adapter qualify python-pure ...` with --candidate, --false-contract, and --wrong-port.".into(),
        ],
        clauses: vec![ContractClause {
            origin: vec![format!("{source_name}:{}", sig.name)],
            domain: "TODO: describe total input domain".into(),
            failure: "TODO: terminates without Python exception or side effects across the total domain".into(),
            postcondition: "TODO: state domain-complete behavioral postcondition".into(),
            examples: vec![],
        }],
    }
}

fn parse_sig_json_file(path: &str) -> Result<types::UnitSig, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    if raw.len() > MAX_ADAPTER_FILE_BYTES {
        return Err("signature json exceeds 256 KiB".into());
    }
    validate::check_no_duplicate_json_keys(&raw)?;
    serde_json::from_str::<types::UnitSig>(&raw).map_err(|e| format!("invalid signature json: {e}"))
}

fn parse_max_slice_len_arg(raw: &str) -> Result<usize, String> {
    let n: usize = raw.parse().map_err(|_| "invalid --max-slice-len")?;
    if !(1..=MAX_ALLOWED_SLICE_LEN).contains(&n) {
        return Err(format!(
            "--max-slice-len must be in 1..={MAX_ALLOWED_SLICE_LEN}"
        ));
    }
    Ok(n)
}

fn emit_adapter_scaffold_files(
    slug: &str,
    unit_key: &str,
    source_digest: &str,
    sig: &types::UnitSig,
    max_slice_len: usize,
) -> Result<BTreeMap<String, String>, String> {
    let raw_files = rattle_gen::generate_scaffold_files(
        slug,
        unit_key,
        "python-pure",
        source_digest,
        sig,
        max_slice_len,
    );
    let prefix = format!("{slug}/");
    let mut crate_files = BTreeMap::new();
    for (rel, contents) in raw_files {
        if let Some(stripped) = rel.strip_prefix(&prefix) {
            if contents.len() > MAX_ADAPTER_FILE_BYTES {
                return Err(format!(
                    "generated scaffold file `{stripped}` ({} B) exceeds {MAX_ADAPTER_FILE_BYTES} B limit",
                    contents.len()
                ));
            }
            crate_files.insert(stripped.to_owned(), contents);
        }
    }
    Ok(crate_files)
}

/// Entry point for internal M14/M17 Rust helper subcommands:
///   __scaffold-emit PACKAGE --unit KEY [...]
///   __scaffold-freeze PACKAGE --unit KEY --draft-unit FILE --contract FILE --specs-antt FILE [--refute-proofs FILE] [...]
///   __scaffold-validate --frozen-unit FILE --candidate-unit FILE [--proof-file REL=PATH ...]
///   __scaffold-corpus --contract FILE [--body-literals JSON] [--holdout [--seed-file FILE] [--exclude-batches FILE]]
///   __scaffold-adapter-emit --unit-key KEY --source-name NAME --source-digest SHA256 --signature-json FILE --max-slice-len N
///   __scaffold-adapter-freeze --unit-key KEY --source-digest SHA256 --signature-json FILE --max-slice-len N --candidate-unit FILE --contract FILE --specs-antt FILE [--proof-file REL=PATH ...]
///   __scaffold-adapter-validate-control --unit-key KEY --source-digest SHA256 --max-slice-len N --signature-json FILE --candidate-unit FILE --control-unit FILE --mode impl-only|spec-and-impl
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
            let mut ordinary = Vec::new();
            let mut it = args[1..].iter();
            while let Some(flag) = it.next() {
                if flag == "--proof-file" {
                    let pair = it.next().ok_or("missing --proof-file")?;
                    let (rel, path) = pair.split_once('=').ok_or("expected REL=PATH")?;
                    validate::validate_proof_file(
                        rel,
                        &fs::read_to_string(path).map_err(|e| e.to_string())?,
                    )?;
                } else {
                    ordinary.push(flag.clone());
                }
            }
            let (opts, extra) = parse_scaffold_opts(&ordinary)?;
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

            validate::validate_proof_file("specs/Lib.antt", &specs_antt)?;
            if let Some(proofs) = &refute_proofs {
                validate::validate_proof_file("proofs/Lib.antt", proofs)?;
            }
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
            let mut literals_json = None;
            let mut holdout = false;
            let mut seed_file = None;
            let mut exclude_batches_file = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--contract" if contract_path.is_none() => {
                        contract_path = Some(it.next().ok_or("missing --contract")?.clone())
                    }
                    "--body-literals" if literals_json.is_none() => {
                        literals_json = Some(it.next().ok_or("missing --body-literals")?.clone())
                    }
                    "--holdout" if !holdout => holdout = true,
                    "--seed-file" if seed_file.is_none() => {
                        seed_file = Some(it.next().ok_or("missing --seed-file")?.clone())
                    }
                    "--exclude-batches" if exclude_batches_file.is_none() => {
                        exclude_batches_file =
                            Some(it.next().ok_or("missing --exclude-batches")?.clone())
                    }
                    other => return Err(format!("unexpected or duplicate option: {other}")),
                }
            }
            if !holdout && (seed_file.is_some() || exclude_batches_file.is_some()) {
                return Err("--seed-file and --exclude-batches require --holdout".into());
            }
            let contract_raw = fs::read_to_string(contract_path.ok_or("missing --contract")?)
                .map_err(|e| e.to_string())?;
            let contract: ContractDoc = serde_json::from_str(&contract_raw)
                .map_err(|e| format!("invalid contract.json: {e}"))?;
            let out_json = if holdout {
                let seed_bytes = seed_file
                    .as_deref()
                    .map(fs::read)
                    .transpose()
                    .map_err(|e| format!("cannot read --seed-file: {e}"))?;
                let (exclude_batches, strict_exclude) = match exclude_batches_file.as_deref() {
                    Some(path) => {
                        let raw = fs::read_to_string(path)
                            .map_err(|e| format!("cannot read --exclude-batches: {e}"))?;
                        let list: Vec<String> = serde_json::from_str(&raw)
                            .map_err(|e| format!("invalid --exclude-batches JSON: {e}"))?;
                        (list, true)
                    }
                    None => (Vec::new(), false),
                };
                let resp = corpus::generate_holdout_corpus_with_options(
                    &contract.signature,
                    contract.max_slice_len,
                    seed_bytes.as_deref(),
                    &exclude_batches,
                    strict_exclude,
                )?;
                serde_json::to_string(&resp).map_err(|e| e.to_string())?
            } else {
                let lits: Vec<i128> =
                    serde_json::from_str(literals_json.as_deref().unwrap_or("[]"))
                        .map_err(|e| e.to_string())?;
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
                serde_json::to_string(&resp).map_err(|e| e.to_string())?
            };
            if out_json.len() > corpus::MAX_CORPUS_JSON_BYTES {
                return Err(format!(
                    "corpus JSON ({} B) exceeds {} B limit",
                    out_json.len(),
                    corpus::MAX_CORPUS_JSON_BYTES
                ));
            }
            println!("{out_json}");
            Ok(())
        }
        "__scaffold-adapter-emit" => {
            let mut it = args[1..].iter();
            let mut unit_key = None;
            let mut source_name = None;
            let mut source_digest = None;
            let mut sig_path = None;
            let mut max_slice_len = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--unit-key" if unit_key.is_none() => {
                        unit_key = Some(it.next().ok_or("missing --unit-key")?.clone())
                    }
                    "--source-name" if source_name.is_none() => {
                        source_name = Some(it.next().ok_or("missing --source-name")?.clone())
                    }
                    "--source-digest" if source_digest.is_none() => {
                        source_digest = Some(it.next().ok_or("missing --source-digest")?.clone())
                    }
                    "--signature-json" if sig_path.is_none() => {
                        sig_path = Some(it.next().ok_or("missing --signature-json")?.clone())
                    }
                    "--max-slice-len" if max_slice_len.is_none() => {
                        let raw = it.next().ok_or("missing --max-slice-len")?;
                        max_slice_len = Some(parse_max_slice_len_arg(raw)?);
                    }
                    other => return Err(format!("unexpected or duplicate option: {other}")),
                }
            }
            let unit_key = unit_key.ok_or("missing --unit-key")?;
            let source_name = source_name.ok_or("missing --source-name")?;
            let source_digest = source_digest.ok_or("missing --source-digest")?;
            let sig_path = sig_path.ok_or("missing --signature-json")?;
            let max_slice_len = max_slice_len.unwrap_or(DEFAULT_MAX_SLICE_LEN);
            check_source_name(&source_name)?;
            let sig = parse_sig_json_file(&sig_path)?;
            validate_adapter_signature(&sig, &unit_key, &source_digest, max_slice_len)?;
            let slug = unit_slug(&unit_key)?;
            let scaffold_files =
                emit_adapter_scaffold_files(&slug, &unit_key, &source_digest, &sig, max_slice_len)?;
            let contract = draft_adapter_contract(&unit_key, &source_name, &sig, max_slice_len);
            let resp = AdapterEmitResponse {
                unit_key,
                unit_slug: slug,
                fn_name: sig.name.clone(),
                wire_schema: WIRE_SCHEMA,
                max_slice_len,
                signature: sig,
                contract,
                scaffold_files,
            };
            let out_json = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            if out_json.len() > MAX_ADAPTER_EMIT_JSON_BYTES {
                return Err(format!(
                    "adapter emit JSON ({} B) exceeds {MAX_ADAPTER_EMIT_JSON_BYTES} B limit",
                    out_json.len()
                ));
            }
            println!("{out_json}");
            Ok(())
        }
        "__scaffold-adapter-freeze" => {
            let mut it = args[1..].iter();
            let mut unit_key = None;
            let mut source_digest = None;
            let mut sig_path = None;
            let mut max_slice_len = None;
            let mut candidate_unit_path = None;
            let mut contract_path = None;
            let mut specs_path = None;
            let mut proof_files: Vec<(String, String)> = Vec::new();
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--unit-key" if unit_key.is_none() => {
                        unit_key = Some(it.next().ok_or("missing --unit-key")?.clone())
                    }
                    "--source-digest" if source_digest.is_none() => {
                        source_digest = Some(it.next().ok_or("missing --source-digest")?.clone())
                    }
                    "--signature-json" if sig_path.is_none() => {
                        sig_path = Some(it.next().ok_or("missing --signature-json")?.clone())
                    }
                    "--max-slice-len" if max_slice_len.is_none() => {
                        let raw = it.next().ok_or("missing --max-slice-len")?;
                        max_slice_len = Some(parse_max_slice_len_arg(raw)?);
                    }
                    "--candidate-unit" if candidate_unit_path.is_none() => {
                        candidate_unit_path =
                            Some(it.next().ok_or("missing --candidate-unit")?.clone())
                    }
                    "--contract" if contract_path.is_none() => {
                        contract_path = Some(it.next().ok_or("missing --contract")?.clone())
                    }
                    "--specs-antt" if specs_path.is_none() => {
                        specs_path = Some(it.next().ok_or("missing --specs-antt")?.clone())
                    }
                    "--proof-file" => {
                        let pair = it.next().ok_or("missing --proof-file")?;
                        let (rel, path) = pair.split_once('=').ok_or("expected REL=PATH")?;
                        proof_files.push((rel.to_owned(), path.to_owned()));
                    }
                    other => return Err(format!("unexpected or duplicate option: {other}")),
                }
            }
            let unit_key = unit_key.ok_or("missing --unit-key")?;
            let source_digest = source_digest.ok_or("missing --source-digest")?;
            let sig_path = sig_path.ok_or("missing --signature-json")?;
            let max_slice_len = max_slice_len.ok_or("missing --max-slice-len")?;
            let candidate_unit_path = candidate_unit_path.ok_or("missing --candidate-unit")?;
            let contract_path = contract_path.ok_or("missing --contract")?;
            let specs_path = specs_path.ok_or("missing --specs-antt")?;

            let sig = parse_sig_json_file(&sig_path)?;
            validate_adapter_signature(&sig, &unit_key, &source_digest, max_slice_len)?;
            let slug = unit_slug(&unit_key)?;
            let generated_unit =
                rattle_gen::generate_unit_rt(&unit_key, "python-pure", &source_digest, &sig);
            let candidate_unit =
                fs::read_to_string(&candidate_unit_path).map_err(|e| e.to_string())?;
            let contract_raw = fs::read_to_string(&contract_path).map_err(|e| e.to_string())?;
            let specs_antt = fs::read_to_string(&specs_path).map_err(|e| e.to_string())?;
            validate::validate_proof_file("specs/Lib.antt", &specs_antt)?;
            for (rel, path) in proof_files {
                let data = fs::read_to_string(&path).map_err(|e| e.to_string())?;
                validate::validate_proof_file(&rel, &data)?;
            }

            let (clauses, contract) = validate::validate_adapter_freeze(
                &generated_unit,
                &candidate_unit,
                &contract_raw,
                &unit_key,
                &sig,
                max_slice_len,
            )?;
            let allowed_return_goals: Vec<String> = clauses
                .iter()
                .map(|(name, _)| format!("returns-clause-{name}"))
                .collect();
            let witnesses: Vec<validate::Witness> = contract
                .clauses
                .iter()
                .flat_map(|c| c.examples.iter().cloned())
                .collect();
            let refute_files = rattle_gen::generate_refute_files(
                &slug,
                &sig,
                &specs_antt,
                None,
                &clauses,
                &witnesses,
                max_slice_len,
            )?;
            let mut witness_wire = Vec::with_capacity(witnesses.len());
            for (index, w) in witnesses.iter().enumerate() {
                witness_wire.push(WitnessWire {
                    index,
                    input_hex: hex_encode(&types::encode_witness_input(
                        &sig,
                        &w.input,
                        max_slice_len,
                    )?),
                    expected_hex: hex_encode(&types::encode_witness_ret(sig.ret, &w.expected)?),
                    refutation_hex: hex_encode(&types::encode_witness_ret(sig.ret, &w.refutation)?),
                });
            }
            let resp = AdapterFreezeResponse {
                unit_key,
                unit_slug: slug,
                fn_name: sig.name,
                ensures_clauses: clauses,
                allowed_return_goals,
                contract,
                refute_files,
                witness_wire,
            };
            let out_json = serde_json::to_string(&resp).map_err(|e| e.to_string())?;
            if out_json.len() > MAX_ADAPTER_EMIT_JSON_BYTES {
                return Err(format!(
                    "adapter freeze JSON ({} B) exceeds {MAX_ADAPTER_EMIT_JSON_BYTES} B limit",
                    out_json.len()
                ));
            }
            println!("{out_json}");
            Ok(())
        }
        "__scaffold-adapter-validate-control" => {
            let mut it = args[1..].iter();
            let mut unit_key = None;
            let mut source_digest = None;
            let mut max_slice_len = None;
            let mut sig_path = None;
            let mut candidate_unit_path = None;
            let mut control_unit_path = None;
            let mut mode = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--unit-key" if unit_key.is_none() => {
                        unit_key = Some(it.next().ok_or("missing --unit-key")?.clone())
                    }
                    "--source-digest" if source_digest.is_none() => {
                        source_digest = Some(it.next().ok_or("missing --source-digest")?.clone())
                    }
                    "--max-slice-len" if max_slice_len.is_none() => {
                        let raw = it.next().ok_or("missing --max-slice-len")?;
                        max_slice_len = Some(parse_max_slice_len_arg(raw)?);
                    }
                    "--signature-json" if sig_path.is_none() => {
                        sig_path = Some(it.next().ok_or("missing --signature-json")?.clone())
                    }
                    "--candidate-unit" if candidate_unit_path.is_none() => {
                        candidate_unit_path =
                            Some(it.next().ok_or("missing --candidate-unit")?.clone())
                    }
                    "--control-unit" if control_unit_path.is_none() => {
                        control_unit_path = Some(it.next().ok_or("missing --control-unit")?.clone())
                    }
                    "--mode" if mode.is_none() => {
                        mode = Some(it.next().ok_or("missing --mode")?.clone())
                    }
                    other => return Err(format!("unexpected or duplicate option: {other}")),
                }
            }
            let unit_key = unit_key.ok_or("missing --unit-key")?;
            let source_digest = source_digest.ok_or("missing --source-digest")?;
            let max_slice_len = max_slice_len.ok_or("missing --max-slice-len")?;
            let sig_path = sig_path.ok_or("missing --signature-json")?;
            let candidate_unit_path = candidate_unit_path.ok_or("missing --candidate-unit")?;
            let control_unit_path = control_unit_path.ok_or("missing --control-unit")?;
            let impl_only = match mode.ok_or("missing --mode")?.as_str() {
                "impl-only" => true,
                "spec-and-impl" => false,
                other => {
                    return Err(format!(
                        "invalid --mode `{other}` (expected impl-only|spec-and-impl)"
                    ));
                }
            };
            let sig = parse_sig_json_file(&sig_path)?;
            validate_adapter_signature(&sig, &unit_key, &source_digest, max_slice_len)?;
            let generated_unit =
                rattle_gen::generate_unit_rt(&unit_key, "python-pure", &source_digest, &sig);
            let candidate_unit =
                fs::read_to_string(&candidate_unit_path).map_err(|e| e.to_string())?;
            let control_unit = fs::read_to_string(&control_unit_path).map_err(|e| e.to_string())?;
            validate::validate_adapter_control(
                &generated_unit,
                &candidate_unit,
                &control_unit,
                &sig,
                impl_only,
            )?;
            println!("{{\"status\":\"ok\"}}");
            Ok(())
        }
        "__scaffold-v2-emit" => {
            let mut it = args[1..].iter();
            let source_path = it.next().ok_or("missing SOURCE file")?.clone();
            let mut unit = None;
            let mut crate_name = None;
            let mut limits = wire_v2::WireLimits::default();
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--unit" if unit.is_none() => {
                        unit = Some(it.next().ok_or("missing --unit")?.clone())
                    }
                    "--crate" if crate_name.is_none() => {
                        crate_name = Some(it.next().ok_or("missing --crate")?.clone())
                    }
                    "--max-str-len" => {
                        let n: usize = it
                            .next()
                            .ok_or("missing --max-str-len")?
                            .parse()
                            .map_err(|_| "invalid --max-str-len")?;
                        if !(1..=65536).contains(&n) {
                            return Err("--max-str-len must be in 1..=65536".into());
                        }
                        limits.max_str_len = n;
                    }
                    "--max-vec-len" => {
                        let n: usize = it
                            .next()
                            .ok_or("missing --max-vec-len")?
                            .parse()
                            .map_err(|_| "invalid --max-vec-len")?;
                        if !(1..=4096).contains(&n) {
                            return Err("--max-vec-len must be in 1..=4096".into());
                        }
                        limits.max_vec_len = n;
                    }
                    "--max-record-alloc" => {
                        let n: usize = it
                            .next()
                            .ok_or("missing --max-record-alloc")?
                            .parse()
                            .map_err(|_| "invalid --max-record-alloc")?;
                        if !(1..=wire_v2::MAX_STREAM_ALLOC_V2).contains(&n) {
                            return Err("--max-record-alloc out of range".into());
                        }
                        limits.max_record_alloc = n;
                    }
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let unit = unit.ok_or("missing --unit")?;
            let source =
                fs::read_to_string(&source_path).map_err(|e| format!("{source_path}: {e}"))?;
            let sig = wire_v2::extract_unit_v2_from_source(&source, &unit)?;
            let cname = crate_name.unwrap_or_else(|| {
                let raw = unit.replace("::", "_").to_ascii_lowercase();
                format!("m20_{raw}")
            });
            wire_v2::check_crate_name(&cname)?;
            let scaffold_files = wire_v2::generate_rattle_scaffold_v2(&cname, &unit, &sig, limits)?;
            let reference_files = wire_v2::generate_rust_harness_v2(&source, &sig, limits)?;
            let resp = serde_json::json!({
                "wire_schema": wire_v2::WIRE_V2_SCHEMA,
                "cases_schema": wire_v2::CASES_V3_SCHEMA,
                "unit": unit,
                "crate_name": cname,
                "limits": limits,
                "signature": sig,
                "scaffold_files": scaffold_files,
                "reference_files": reference_files,
            });
            println!(
                "{}",
                serde_json::to_string(&resp).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-v2-corpus" => {
            let mut it = args[1..].iter();
            let source_path = it.next().ok_or("missing SOURCE file")?.clone();
            let mut unit = None;
            let mut seed: u64 = 20261220;
            let mut random_count: usize = 32;
            let mut limits = wire_v2::WireLimits::default();
            let mut exclude_hex: Vec<String> = Vec::new();
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--unit" if unit.is_none() => {
                        unit = Some(it.next().ok_or("missing --unit")?.clone())
                    }
                    "--seed" => {
                        seed = it
                            .next()
                            .ok_or("missing --seed")?
                            .parse()
                            .map_err(|_| "invalid --seed")?;
                    }
                    "--random-count" => {
                        let n: usize = it
                            .next()
                            .ok_or("missing --random-count")?
                            .parse()
                            .map_err(|_| "invalid --random-count")?;
                        if n > wire_v2::MAX_RECORDS_V2 {
                            return Err("--random-count exceeds MAX_RECORDS_V2".into());
                        }
                        random_count = n;
                    }
                    "--max-str-len" => {
                        let n: usize = it
                            .next()
                            .ok_or("missing --max-str-len")?
                            .parse()
                            .map_err(|_| "invalid --max-str-len")?;
                        if !(1..=65536).contains(&n) {
                            return Err("--max-str-len must be in 1..=65536".into());
                        }
                        limits.max_str_len = n;
                    }
                    "--max-vec-len" => {
                        let n: usize = it
                            .next()
                            .ok_or("missing --max-vec-len")?
                            .parse()
                            .map_err(|_| "invalid --max-vec-len")?;
                        if !(1..=4096).contains(&n) {
                            return Err("--max-vec-len must be in 1..=4096".into());
                        }
                        limits.max_vec_len = n;
                    }
                    "--max-record-alloc" => {
                        let n: usize = it
                            .next()
                            .ok_or("missing --max-record-alloc")?
                            .parse()
                            .map_err(|_| "invalid --max-record-alloc")?;
                        if !(1..=wire_v2::MAX_STREAM_ALLOC_V2).contains(&n) {
                            return Err("--max-record-alloc out of range".into());
                        }
                        limits.max_record_alloc = n;
                    }
                    "--exclude-stream-hex" => {
                        exclude_hex.push(it.next().ok_or("missing --exclude-stream-hex")?.clone());
                    }
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let unit = unit.ok_or("missing --unit")?;
            let source =
                fs::read_to_string(&source_path).map_err(|e| format!("{source_path}: {e}"))?;
            let sig = wire_v2::extract_unit_v2_from_source(&source, &unit)?;
            let mut excluded = BTreeSet::new();
            let input_types = sig.input_types();
            for hx in &exclude_hex {
                let raw = corpus::decode_hex_strict(hx)?;
                if raw.len() < 12 || &raw[0..4] != wire_v2::WIRE_V2_MAGIC {
                    return Err(
                        "excluded stream is not wire-v2 (cross-version trust refused)".into(),
                    );
                }
                wire_v2::decode_stream_v2(&raw, &input_types, &sig.type_defs, limits).map_err(
                    |e| {
                        format!("invalid excluded wire-v2 stream (cross-version or malformed): {e}")
                    },
                )?;
                let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
                let mut cur = &raw[12..];
                for _ in 0..count {
                    let rlen = u32::from_le_bytes(cur[..4].try_into().unwrap()) as usize;
                    cur = &cur[4..];
                    excluded.insert(cur[..rlen].to_vec());
                    cur = &cur[rlen..];
                }
            }
            let doc = wire_v2::generate_cases_v3(&sig, limits, seed, random_count, &excluded)?;
            println!(
                "{}",
                serde_json::to_string(&doc).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-v2-verify-codec" => {
            let mut it = args[1..].iter();
            let source_path = it.next().ok_or("missing SOURCE file")?.clone();
            let mut unit = None;
            let mut stream_hex = None;
            let mut is_output = false;
            let mut limits = wire_v2::WireLimits::default();
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--unit" if unit.is_none() => {
                        unit = Some(it.next().ok_or("missing --unit")?.clone())
                    }
                    "--stream-hex" if stream_hex.is_none() => {
                        stream_hex = Some(it.next().ok_or("missing --stream-hex")?.clone())
                    }
                    "--output" => is_output = true,
                    "--max-record-alloc" => {
                        limits.max_record_alloc = it
                            .next()
                            .ok_or("missing --max-record-alloc")?
                            .parse()
                            .map_err(|_| "invalid --max-record-alloc")?;
                    }
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let unit = unit.ok_or("missing --unit")?;
            let stream_hex = stream_hex.ok_or("missing --stream-hex")?;
            let source =
                fs::read_to_string(&source_path).map_err(|e| format!("{source_path}: {e}"))?;
            let sig = wire_v2::extract_unit_v2_from_source(&source, &unit)?;
            let raw = corpus::decode_hex_strict(&stream_hex)?;
            let types = if is_output {
                sig.output_types()
            } else {
                sig.input_types()
            };
            let decoded = wire_v2::decode_stream_v2(&raw, &types, &sig.type_defs, limits)?;
            // Re-encode and verify canonical byte-for-byte agreement
            let mut recs = Vec::with_capacity(decoded.len());
            for row in &decoded {
                let mut buf = Vec::new();
                let mut alloc = 0usize;
                for ((_, t), v) in types.iter().zip(row) {
                    wire_v2::encode_json_value_v2(
                        t,
                        v,
                        &sig.type_defs,
                        limits,
                        0,
                        &mut alloc,
                        &mut buf,
                    )?;
                }
                recs.push(buf);
            }
            let reencoded = wire_v2::encode_stream_v2(&recs, limits)?;
            if reencoded != raw {
                return Err("canonical round-trip mismatch".into());
            }
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "wire_schema": wire_v2::WIRE_V2_SCHEMA,
                    "records": decoded.len(),
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-module-emit" => {
            let mut it = args[1..].iter();
            let pkg_dir = it.next().ok_or("missing PACKAGE directory")?.clone();
            let mut package_name = None;
            let mut root_unit = None;
            let mut crate_prefix = String::from("m21_");
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--package" if package_name.is_none() => {
                        package_name = Some(it.next().ok_or("missing --package")?.clone())
                    }
                    "--root" if root_unit.is_none() => {
                        root_unit = Some(it.next().ok_or("missing --root")?.clone())
                    }
                    "--prefix" => {
                        crate_prefix = it.next().ok_or("missing --prefix")?.clone();
                    }
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let root_unit = root_unit.ok_or("missing --root UNIT")?;
            let pkg_root = analysis::resolve_package(Path::new(&pkg_dir), package_name.as_deref())?;
            let inv = analysis::scan_package(&pkg_root, BTreeSet::new())?;
            let emitted = module_ws::emit_module_workspace(&inv, &root_unit, &crate_prefix)?;
            println!(
                "{}",
                serde_json::to_string(&emitted).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-module-verify-approval" => {
            let mut it = args[1..].iter();
            let ws_dir = it.next().ok_or("missing WORKSPACE directory")?.clone();
            let mut expected = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--approval" if expected.is_none() => {
                        expected = Some(it.next().ok_or("missing --approval")?.clone())
                    }
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let expected = expected.ok_or("missing --approval SHA256")?;
            let actual = module_ws::verify_workspace_approval(Path::new(&ws_dir), &expected)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "schema": module_ws::MODULE_WS_SCHEMA,
                    "approval_sha256": actual,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-validate-module-repair" => {
            let mut it = args[1..].iter();
            let mut base_path = None;
            let mut base_digest = None;
            let mut patch_path = None;
            while let Some(flag) = it.next() {
                match flag.as_str() {
                    "--base" if base_path.is_none() => {
                        base_path = Some(it.next().ok_or("missing --base")?.clone())
                    }
                    "--base-digest" if base_digest.is_none() => {
                        base_digest = Some(it.next().ok_or("missing --base-digest")?.clone())
                    }
                    "--patch" if patch_path.is_none() => {
                        patch_path = Some(it.next().ok_or("missing --patch")?.clone())
                    }
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let base_raw = fs::read_to_string(base_path.ok_or("missing --base")?)
                .map_err(|e| e.to_string())?;
            let patch_raw = fs::read_to_string(patch_path.ok_or("missing --patch")?)
                .map_err(|e| e.to_string())?;
            validate::check_no_duplicate_json_keys(&base_raw)?;
            validate::check_no_duplicate_json_keys(&patch_raw)?;
            let base: BTreeMap<String, String> =
                serde_json::from_str(&base_raw).map_err(|e| format!("invalid --base JSON: {e}"))?;
            let edits: BTreeMap<String, String> = serde_json::from_str(&patch_raw)
                .map_err(|e| format!("invalid --patch JSON: {e}"))?;
            let accepted = validate::validate_module_repair_patch(
                &base,
                &base_digest.ok_or("missing --base-digest")?,
                &edits,
            )?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "status": "ok",
                    "accepted_files": accepted,
                }))
                .map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "__scaffold-check-packet" => {
            let path = args.get(1).ok_or("missing PACKET.json")?;
            let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
            validate::validate_repair_packet_export(&raw)?;
            println!("{{\"status\":\"ok\"}}");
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

    #[test]
    fn adapter_signature_validation_enforces_python_pure_bounds() {
        let digest = "a".repeat(64);
        let mk_sig =
            |raw: &str| parse_signature(&syn::parse_str::<syn::Signature>(raw).unwrap()).unwrap();

        // Valid python-pure signatures
        let clamp = mk_sig("fn clamp_i32(x: i32, lo: i32, hi: i32) -> i32");
        assert!(validate_adapter_signature(&clamp, "python::clamp_i32", &digest, 4098).is_ok());

        let count = mk_sig("fn count_byte(haystack: &[u8], target: u8) -> u32");
        assert!(validate_adapter_signature(&count, "python::count_byte", &digest, 65536).is_ok());

        let zero = mk_sig("fn const_42() -> u8");
        assert!(validate_adapter_signature(&zero, "python::const_42", &digest, 4098).is_ok());

        let opt = mk_sig("fn find_byte(haystack: &[u8], target: u8) -> Option<u32>");
        assert!(validate_adapter_signature(&opt, "python::find_byte", &digest, 4098).is_ok());

        let arr = mk_sig("fn xor_sum_4(buf: [u8; 4]) -> u8");
        assert!(validate_adapter_signature(&arr, "python::xor_sum_4", &digest, 4098).is_ok());

        // Bad unit_key / source_digest / max_slice_len
        assert!(validate_adapter_signature(&clamp, "rust::clamp_i32", &digest, 4098).is_err());
        assert!(validate_adapter_signature(&clamp, "python::other", &digest, 4098).is_err());
        assert!(validate_adapter_signature(&clamp, "python::clamp_i32", "short", 4098).is_err());
        assert!(validate_adapter_signature(&clamp, "python::clamp_i32", &digest, 0).is_err());
        assert!(validate_adapter_signature(&clamp, "python::clamp_i32", &digest, 65537).is_err());

        // Worst-case single wire record width > 131_072 B (3 slices at 65536 each)
        let three_slices = mk_sig("fn f(a: &[u8], b: &[u8], c: &[u8]) -> u8");
        assert!(validate_adapter_signature(&three_slices, "python::f", &digest, 65536).is_err());

        // Arity > 8
        let nine =
            mk_sig("fn f(a: u8, b: u8, c: u8, d: u8, e: u8, f1: u8, g: u8, h: u8, i: u8) -> u8");
        assert!(validate_adapter_signature(&nine, "python::f", &digest, 4098).is_err());

        // Directly constructed JSON UnitSigs that bypass syn/parse_signature
        let mut bad_cases: Vec<(types::UnitSig, &str)> = vec![
            (
                types::UnitSig {
                    name: "main".into(),
                    params: vec![],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::main",
            ),
            (
                types::UnitSig {
                    name: "match".into(),
                    params: vec![],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::match",
            ),
            (
                types::UnitSig {
                    name: "abs".into(),
                    params: vec![],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::abs",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![types::Param {
                        name: "data".into(),
                        is_mut: false,
                        ty: ArgTy::ByteSlice,
                    }],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::f",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![types::Param {
                        name: "x".into(),
                        is_mut: true,
                        ty: ArgTy::Scalar {
                            ty: types::ScalarTy::U8,
                        },
                    }],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::f",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![types::Param {
                        name: "x".into(),
                        is_mut: false,
                        ty: ArgTy::ByteArray {
                            len: 0,
                            is_ref: false,
                        },
                    }],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::f",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![types::Param {
                        name: "x".into(),
                        is_mut: false,
                        ty: ArgTy::ByteArray {
                            len: 5000,
                            is_ref: false,
                        },
                    }],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::f",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![types::Param {
                        name: "x".into(),
                        is_mut: false,
                        ty: ArgTy::ByteArray {
                            len: 4,
                            is_ref: true,
                        },
                    }],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::f",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![types::Param {
                        name: "x".into(),
                        is_mut: false,
                        ty: ArgTy::Scalar {
                            ty: types::ScalarTy::Usize,
                        },
                    }],
                    ret: RetTy::Scalar {
                        ty: types::ScalarTy::U8,
                    },
                },
                "python::f",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![],
                    ret: RetTy::Option {
                        inner: types::ScalarTy::Isize,
                    },
                },
                "python::f",
            ),
            (
                types::UnitSig {
                    name: "f".into(),
                    params: vec![],
                    ret: RetTy::Result {
                        ok: types::ScalarTy::U8,
                        err: types::ScalarTy::U8,
                    },
                },
                "python::f",
            ),
        ];
        for (bad_sig, key) in bad_cases.drain(..) {
            assert!(
                validate_adapter_signature(&bad_sig, key, &digest, 4098).is_err(),
                "must reject invalid adapter signature: {bad_sig:?}"
            );
        }
    }

    #[test]
    fn adapter_freeze_and_control_enforce_unique_names_witnesses_and_modes() {
        let digest = "b".repeat(64);
        let sig = parse_signature(&syn::parse_str("fn f(x: u8) -> u8").unwrap()).unwrap();
        let template = rattle_gen::generate_unit_rt("python::f", "python-pure", &digest, &sig);

        let build_unit = |spec: &str, body: &str| {
            let (before_spec, rest) = template.split_once(validate::BEGIN_SPEC).unwrap();
            let (_, after_spec) = rest.split_once(validate::END_SPEC).unwrap();
            let (between, rest2) = after_spec.split_once(validate::BEGIN_IMPL).unwrap();
            let (_, after_impl) = rest2.split_once(validate::END_IMPL).unwrap();
            format!(
                "{before_spec}{}{spec}{}{between}{}{body}{}{after_impl}",
                validate::BEGIN_SPEC,
                validate::END_SPEC,
                validate::BEGIN_IMPL,
                validate::END_IMPL
            )
        };

        let good_unit = build_unit("    ensures id { result ≡ x }\n", "    x\n");
        let good_contract = serde_json::to_string(&ContractDoc {
            version: 2,
            unit_key: "python::f".into(),
            signature: sig.clone(),
            max_slice_len: 4098,
            assumptions: vec![],
            checklist: vec![],
            clauses: vec![ContractClause {
                origin: vec!["f.py:f".into()],
                domain: "u8".into(),
                failure: "total".into(),
                postcondition: "returns x".into(),
                examples: vec![
                    validate::Witness {
                        input: serde_json::json!([0]),
                        expected: serde_json::json!(0),
                        refutation: serde_json::json!(1),
                    },
                    validate::Witness {
                        input: serde_json::json!([7]),
                        expected: serde_json::json!(7),
                        refutation: serde_json::json!(6),
                    },
                ],
            }],
        })
        .unwrap();

        let (clauses, _) = validate::validate_adapter_freeze(
            &template,
            &good_unit,
            &good_contract,
            "python::f",
            &sig,
            4098,
        )
        .unwrap();
        assert_eq!(clauses.len(), 1);
        assert_eq!(clauses[0].0, "id");

        // Unnamed ensures rejected in M17 adapter freeze, still accepted in M14
        let unnamed_unit = build_unit("    ensures { result ≡ x }\n", "    x\n");
        assert!(
            validate::validate_adapter_freeze(
                &template,
                &unnamed_unit,
                &good_contract,
                "python::f",
                &sig,
                4098
            )
            .is_err()
        );
        assert!(
            validate::parse_and_validate_spec_region("    ensures { result ≡ x }\n", &sig).is_ok()
        );

        // Duplicate ensures name rejected
        let dup_name_unit = build_unit(
            "    ensures dup { result ≡ x }\n    ensures dup { result ≡ x }\n",
            "    x\n",
        );
        assert!(
            validate::validate_adapter_freeze(
                &template,
                &dup_name_unit,
                &good_contract,
                "python::f",
                &sig,
                4098
            )
            .is_err()
        );

        // Duplicate JSON keys rejected
        let dup_json = format!(
            "{{\"version\":2,\"version\":2,{}}}",
            good_contract.trim_start_matches('{')
        );
        assert!(
            validate::validate_adapter_freeze(
                &template,
                &good_unit,
                &dup_json,
                "python::f",
                &sig,
                4098
            )
            .is_err()
        );

        // Duplicate witness input rejected
        let dup_witness_contract = serde_json::to_string(&ContractDoc {
            version: 2,
            unit_key: "python::f".into(),
            signature: sig.clone(),
            max_slice_len: 4098,
            assumptions: vec![],
            checklist: vec![],
            clauses: vec![ContractClause {
                origin: vec!["f.py:f".into()],
                domain: "u8".into(),
                failure: "total".into(),
                postcondition: "returns x".into(),
                examples: vec![
                    validate::Witness {
                        input: serde_json::json!([7]),
                        expected: serde_json::json!(7),
                        refutation: serde_json::json!(6),
                    },
                    validate::Witness {
                        input: serde_json::json!([7]),
                        expected: serde_json::json!(7),
                        refutation: serde_json::json!(8),
                    },
                ],
            }],
        })
        .unwrap();
        assert!(
            validate::validate_adapter_freeze(
                &template,
                &good_unit,
                &dup_witness_contract,
                "python::f",
                &sig,
                4098
            )
            .is_err()
        );

        // Zero-arity: 1 witness allowed, duplicate refutation rejected
        let sig0 = parse_signature(&syn::parse_str("fn c() -> u8").unwrap()).unwrap();
        let tmpl0 = rattle_gen::generate_unit_rt("python::c", "python-pure", &digest, &sig0);
        let unit0 = {
            let (before_spec, rest) = tmpl0.split_once(validate::BEGIN_SPEC).unwrap();
            let (_, after_spec) = rest.split_once(validate::END_SPEC).unwrap();
            let (between, rest2) = after_spec.split_once(validate::BEGIN_IMPL).unwrap();
            let (_, after_impl) = rest2.split_once(validate::END_IMPL).unwrap();
            format!(
                "{before_spec}{}    ensures val {{ result ≡ 42 }}\n{}{between}{}    42\n{}{after_impl}",
                validate::BEGIN_SPEC,
                validate::END_SPEC,
                validate::BEGIN_IMPL,
                validate::END_IMPL
            )
        };
        let c0_ok = serde_json::to_string(&ContractDoc {
            version: 2,
            unit_key: "python::c".into(),
            signature: sig0.clone(),
            max_slice_len: 4098,
            assumptions: vec![],
            checklist: vec![],
            clauses: vec![ContractClause {
                origin: vec!["c.py:c".into()],
                domain: "()".into(),
                failure: "total".into(),
                postcondition: "42".into(),
                examples: vec![validate::Witness {
                    input: serde_json::json!([]),
                    expected: serde_json::json!(42),
                    refutation: serde_json::json!(0),
                }],
            }],
        })
        .unwrap();
        assert!(
            validate::validate_adapter_freeze(&tmpl0, &unit0, &c0_ok, "python::c", &sig0, 4098)
                .is_ok()
        );

        // Control validation: impl-only vs spec-and-impl
        let false_ok = build_unit("    ensures id { result ≡ x }\n", "    0\n");
        let wrong_ok = build_unit("    ensures zero { result ≡ 0 }\n", "    0\n");
        let spec_only = build_unit("    ensures zero { result ≡ 0 }\n", "    x\n");
        assert!(
            validate::validate_adapter_control(&template, &good_unit, &false_ok, &sig, true)
                .is_ok()
        );
        assert!(
            validate::validate_adapter_control(&template, &good_unit, &wrong_ok, &sig, true)
                .is_err()
        );
        assert!(
            validate::validate_adapter_control(&template, &good_unit, &wrong_ok, &sig, false)
                .is_ok()
        );
        assert!(
            validate::validate_adapter_control(&template, &good_unit, &spec_only, &sig, false)
                .is_err()
        );
        assert!(
            validate::validate_adapter_control(&template, &good_unit, &good_unit, &sig, true)
                .is_err()
        );
        // Mismatched signature in control rejected
        let sig_other = parse_signature(&syn::parse_str("fn f(x: u16) -> u16").unwrap()).unwrap();
        let tmpl_other =
            rattle_gen::generate_unit_rt("python::f", "python-pure", &digest, &sig_other);
        assert!(
            validate::validate_adapter_control(
                &tmpl_other,
                &good_unit,
                &false_ok,
                &sig_other,
                true
            )
            .is_err()
        );

        // RLE witness exceeding MAX_ADAPTER_WITNESS_EXPANDED_BYTES (16_384 B) is rejected
        let sig_slice =
            parse_signature(&syn::parse_str("fn f(haystack: &[u8]) -> u8").unwrap()).unwrap();
        let tmpl_slice =
            rattle_gen::generate_unit_rt("python::f", "python-pure", &digest, &sig_slice);
        let unit_slice = {
            let (before_spec, rest) = tmpl_slice.split_once(validate::BEGIN_SPEC).unwrap();
            let (_, after_spec) = rest.split_once(validate::END_SPEC).unwrap();
            let (between, rest2) = after_spec.split_once(validate::BEGIN_IMPL).unwrap();
            let (_, after_impl) = rest2.split_once(validate::END_IMPL).unwrap();
            format!(
                "{before_spec}{}    ensures ok {{ result ≡ 0 }}\n{}{between}{}    0\n{}{after_impl}",
                validate::BEGIN_SPEC,
                validate::END_SPEC,
                validate::BEGIN_IMPL,
                validate::END_IMPL
            )
        };
        let rle_bloated = serde_json::to_string(&ContractDoc {
            version: 2,
            unit_key: "python::f".into(),
            signature: sig_slice.clone(),
            max_slice_len: 20_000,
            assumptions: vec![],
            checklist: vec![],
            clauses: vec![ContractClause {
                origin: vec!["f.py:f".into()],
                domain: "&[u8]".into(),
                failure: "total".into(),
                postcondition: "0".into(),
                examples: vec![
                    validate::Witness {
                        input: serde_json::json!([{"rle": [[1, 16_385]]}]),
                        expected: serde_json::json!(0),
                        refutation: serde_json::json!(1),
                    },
                    validate::Witness {
                        input: serde_json::json!([[]]),
                        expected: serde_json::json!(0),
                        refutation: serde_json::json!(1),
                    },
                ],
            }],
        })
        .unwrap();
        assert!(
            validate::validate_adapter_freeze(
                &tmpl_slice,
                &unit_slice,
                &rle_bloated,
                "python::f",
                &sig_slice,
                20_000
            )
            .is_err()
        );
    }

    #[test]
    fn corpus_strict_exclusions_interior_collision_retry_exhaustion_and_probes() {
        // 1. Interior-record collision: draw deterministic holdouts with seed, then put the
        //    second record inside a multi-record excluded batch and assert it is excluded.
        let sig_u32 = parse_signature(&syn::parse_str("fn f(x: u32) -> u32").unwrap()).unwrap();
        let seed = [0x5au8; 32];
        let base =
            corpus::generate_holdout_corpus_with_options(&sig_u32, 4098, Some(&seed), &[], true)
                .unwrap();
        assert_eq!(base.private_cases, 32);
        let raw_base = corpus::decode_hex_strict(&base.batches_hex[0]).unwrap();
        let recs_base = corpus::split_wire_records(&sig_u32, 4098, &raw_base).unwrap();
        assert_eq!(recs_base.len(), 32);
        let interior = recs_base[5].clone();
        // Pack dummy + interior + dummy2 into a single multi-record batch.
        let mut combined = Vec::new();
        combined.extend_from_slice(&1u32.to_le_bytes());
        combined.extend_from_slice(&interior);
        combined.extend_from_slice(&2u32.to_le_bytes());
        let excl = vec![hex_encode(&combined)];
        let filtered =
            corpus::generate_holdout_corpus_with_options(&sig_u32, 4098, Some(&seed), &excl, true)
                .unwrap();
        let recs_filtered = corpus::split_wire_records(
            &sig_u32,
            4098,
            &corpus::decode_hex_strict(&filtered.batches_hex[0]).unwrap(),
        )
        .unwrap();
        assert_eq!(recs_filtered.len(), 32);
        assert!(
            !recs_filtered.contains(&interior),
            "interior excluded record leaked into holdouts"
        );

        // 2. Strict exclusion errors are fatal EVEN on exhaustive domains!
        let sig_u8 = parse_signature(&syn::parse_str("fn f(x: u8) -> u8").unwrap()).unwrap();
        assert!(
            corpus::generate_holdout_corpus_with_options(
                &sig_u8,
                4098,
                Some(&seed),
                &["zz".into()],
                true
            )
            .is_err()
        );
        let sig_bool = parse_signature(&syn::parse_str("fn f(b: bool) -> bool").unwrap()).unwrap();
        assert!(
            corpus::generate_holdout_corpus_with_options(
                &sig_bool,
                4098,
                Some(&seed),
                &["02".into()],
                true
            )
            .is_err()
        );

        // 3. Retry exhaustion fails closed on tiny sampled domain (&[u8], max_slice_len=1 -> 257 records).
        let sig_slice =
            parse_signature(&syn::parse_str("fn f(haystack: &[u8]) -> u8").unwrap()).unwrap();
        let mut excl_all_but_10 = Vec::new();
        excl_all_but_10.extend_from_slice(&0u32.to_le_bytes());
        for b in 10u8..=255u8 {
            excl_all_but_10.extend_from_slice(&1u32.to_le_bytes());
            excl_all_but_10.push(b);
        }
        assert!(
            corpus::generate_holdout_corpus_with_options(
                &sig_slice,
                1,
                Some(&seed),
                &[hex_encode(&excl_all_but_10)],
                true
            )
            .is_err()
        );

        // 4. Conditional valid_then_truncated and truncated_slice_payload probes.
        let pub_u8 = corpus::generate_public_corpus(&sig_u8, &[], &[], 4098).unwrap();
        assert!(
            !pub_u8
                .negative_probes
                .iter()
                .any(|p| p.label == "valid_then_truncated" || p.label == "truncated_slice_payload")
        );

        let pub_u32 = corpus::generate_public_corpus(&sig_u32, &[], &[], 4098).unwrap();
        assert!(
            pub_u32
                .negative_probes
                .iter()
                .any(|p| p.label == "valid_then_truncated" && p.expected_exit == 2)
        );
        assert!(
            !pub_u32
                .negative_probes
                .iter()
                .any(|p| p.label == "truncated_slice_payload")
        );

        for max_len in [1usize, 4098usize] {
            let pub_slice = corpus::generate_public_corpus(&sig_slice, &[], &[], max_len).unwrap();
            assert!(
                pub_slice
                    .negative_probes
                    .iter()
                    .any(|p| p.label == "valid_then_truncated" && p.expected_exit == 2),
                "missing valid_then_truncated for max_len={max_len}"
            );
            let probe = pub_slice
                .negative_probes
                .iter()
                .find(|p| p.label == "truncated_slice_payload")
                .expect("missing truncated_slice_payload");
            assert_eq!(probe.expected_exit, 2);
            let raw = corpus::decode_hex_strict(&probe.stdin_hex).unwrap();
            assert!(corpus::split_wire_records(&sig_slice, max_len, &raw).is_err());
        }
    }
}
