#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::{
    env,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

const ASSETS_SCHEMA: &str = "rattle-anything/assets-v1";
const MANIFEST_PATH: &str = "bundle-manifest.json";

/// Closed, strictly ASCII-sorted list of runtime helper files bundled into the CLI.
const RUNTIME_ASSETS: &[&str] = &[
    "feasibility/adapters/c_leap.c",
    "feasibility/adapters/c_leap.py",
    "feasibility/adapters/c_leap_port.py",
    "feasibility/adapters/calendar_port.py",
    "feasibility/adapters/go_leap.go",
    "feasibility/adapters/go_leap.py",
    "feasibility/adapters/go_leap_port.py",
    "feasibility/adapters/js_leap.mjs",
    "feasibility/adapters/js_leap.py",
    "feasibility/adapters/js_leap_port.py",
    "feasibility/adapters/kit.py",
    "feasibility/adapters/leap/BUILD.bazel",
    "feasibility/adapters/leap/proofs/Lib.antt",
    "feasibility/adapters/leap/src/main.rt",
    "feasibility/adapters/main.py",
    "feasibility/adapters/python_calendar.py",
    "feasibility/adapters/python_pure.py",
    "feasibility/adapters/python_pure_port.py",
    "feasibility/adapters/targets.py",
    "feasibility/qualification/checks.py",
    "feasibility/qualification/pilot.py",
    "feasibility/qualification/record.py",
    "feasibility/qualification/workload.py",
    "feasibility/rattle/adapter.py",
    "feasibility/rattle/assistance.py",
    "feasibility/rattle/bounds.antt",
    "feasibility/rattle/build_gate.py",
    "feasibility/rattle/callers.py",
    "feasibility/rattle/checked/main.rt",
    "feasibility/rattle/checked/reference.rs",
    "feasibility/rattle/contracts.py",
    "feasibility/rattle/controls.py",
    "feasibility/rattle/coverage.py",
    "feasibility/rattle/demo.py",
    "feasibility/rattle/emit.py",
    "feasibility/rattle/exchange.py",
    "feasibility/rattle/interfaces.json",
    "feasibility/rattle/inventory.py",
    "feasibility/rattle/library.py",
    "feasibility/rattle/main.rt",
    "feasibility/rattle/migrate_recording.py",
    "feasibility/rattle/migration.py",
    "feasibility/rattle/native.py",
    "feasibility/rattle/percent.antt",
    "feasibility/rattle/proof.py",
    "feasibility/rattle/proof_lib.py",
    "feasibility/rattle/proof_lib/README.md",
    "feasibility/rattle/proof_lib/byte_predicates.antt",
    "feasibility/rattle/proof_lib/checked_arith.antt",
    "feasibility/rattle/proof_lib/index.json",
    "feasibility/rattle/proof_lib/option_result.antt",
    "feasibility/rattle/proof_lib/range.antt",
    "feasibility/rattle/proof_lib/slice_invariants.antt",
    "feasibility/rattle/proof_lib/string_utf8.antt",
    "feasibility/rattle/proof_lib/struct_fields.antt",
    "feasibility/rattle/proof_lib/vec_invariants.antt",
    "feasibility/rattle/repair.py",
    "feasibility/rattle/repair_packet.py",
    "feasibility/rattle/replay.py",
    "feasibility/rattle/scaffold.py",
    "feasibility/rattle/scale/.bazelversion",
    "feasibility/rattle/scale/MODULE.bazel",
    "feasibility/rattle/scale/observer/BUILD.bazel",
    "feasibility/rattle/scale/observer/proofs/Lib.antt",
    "feasibility/rattle/scale/observer/src/main.rt",
    "feasibility/rattle/scale/scale/BUILD.bazel",
    "feasibility/rattle/scale/scale/proofs/Lib.antt",
    "feasibility/rattle/scale/scale/specs/Lib.antt",
    "feasibility/rattle/scale/scale/src/lib.rt",
    "feasibility/rattle/sequence/BUILD.bazel",
    "feasibility/rattle/sequence/proofs/Invariants.antt",
    "feasibility/rattle/sequence/proofs/Lib.antt",
    "feasibility/rattle/sequence/specs/Lib.antt",
    "feasibility/rattle/sequence/src/main.rt",
    "feasibility/rattle/server.py",
    "feasibility/reference.rs",
    "feasibility/self/wire.py",
    "feasibility/source/corpus.py",
    "feasibility/source/fixture.rs",
    "tests/check-self.py",
];

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn read_regular(root: &Path, rel: &str) -> Vec<u8> {
    assert!(
        !rel.is_empty()
            && !rel.starts_with('/')
            && !rel
                .split('/')
                .any(|p| p.is_empty() || p == "." || p == "..")
            && rel
                .bytes()
                .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\'),
        "invalid asset path: {rel}"
    );
    let full = root.join(rel);
    let meta =
        fs::symlink_metadata(&full).unwrap_or_else(|e| panic!("missing build input {rel}: {e}"));
    assert!(
        meta.file_type().is_file(),
        "build input must be a regular file (not symlink): {rel}"
    );
    fs::read(&full).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

fn collect_rs_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let rel_dir = dir
        .strip_prefix(root)
        .expect("dir under root")
        .to_str()
        .expect("utf-8 src path");
    println!("cargo:rerun-if-changed={rel_dir}");
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("cannot read {rel_dir}: {e}"))
        .map(|entry| entry.expect("dir entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("cannot stat {}: {e}", path.display()));
        assert!(
            !meta.file_type().is_symlink(),
            "symlink refused under src/: {}",
            path.display()
        );
        if meta.file_type().is_dir() {
            collect_rs_files(root, &path, out);
        } else if meta.file_type().is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            let rel = path
                .strip_prefix(root)
                .expect("file under root")
                .to_str()
                .expect("utf-8 rs path")
                .replace('\\', "/");
            println!("cargo:rerun-if-changed={rel}");
            out.push(rel);
        }
    }
}

fn main() {
    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let release = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION");

    assert!(
        RUNTIME_ASSETS.windows(2).all(|w| w[0] < w[1]),
        "RUNTIME_ASSETS must be strictly ASCII-sorted"
    );

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rerun-if-changed=Cargo.lock");

    // Compute cli_source_digest over Cargo.toml, Cargo.lock, build.rs, and src/**/*.rs.
    let mut cli_inputs = vec![
        "Cargo.lock".to_string(),
        "Cargo.toml".to_string(),
        "build.rs".to_string(),
    ];
    collect_rs_files(&manifest_dir, &manifest_dir.join("src"), &mut cli_inputs);
    cli_inputs.sort();
    let mut cli_manifest = String::new();
    for rel in &cli_inputs {
        let bytes = read_regular(&manifest_dir, rel);
        let digest = sha256_hex(&bytes);
        let _ = writeln!(cli_manifest, "{digest}  {rel}");
    }
    let cli_source_digest = sha256_hex(cli_manifest.as_bytes());

    // Hash and collect all 76 runtime assets.
    let mut asset_records: Vec<(&str, Vec<u8>, String)> = Vec::with_capacity(RUNTIME_ASSETS.len());
    let mut bundle_input = format!("{ASSETS_SCHEMA}\nrelease {release}\ncli {cli_source_digest}\n");
    for &rel in RUNTIME_ASSETS {
        println!("cargo:rerun-if-changed={rel}");
        let bytes = read_regular(&manifest_dir, rel);
        let digest = sha256_hex(&bytes);
        let _ = writeln!(bundle_input, "{digest}  {rel}");
        asset_records.push((rel, bytes, digest));
    }
    let bundle_digest = sha256_hex(bundle_input.as_bytes());
    let bundle_id = format!("{release}-{}", &bundle_digest[..16]);

    // Synthesize canonical bundle-manifest.json matching json.dumps(..., sort_keys=True, indent=2) + '\n'.
    let mut manifest_json = String::new();
    let _ = writeln!(manifest_json, "{{");
    let _ = writeln!(manifest_json, "  \"bundle_digest\": \"{bundle_digest}\",");
    let _ = writeln!(manifest_json, "  \"bundle_id\": \"{bundle_id}\",");
    let _ = writeln!(
        manifest_json,
        "  \"cli_source_digest\": \"{cli_source_digest}\","
    );
    let _ = writeln!(manifest_json, "  \"files\": {{");
    for (idx, (rel, _, digest)) in asset_records.iter().enumerate() {
        let comma = if idx + 1 == asset_records.len() {
            ""
        } else {
            ","
        };
        let _ = writeln!(manifest_json, "    \"{rel}\": \"{digest}\"{comma}");
    }
    let _ = writeln!(manifest_json, "  }},");
    let _ = writeln!(manifest_json, "  \"release\": \"{release}\",");
    let _ = writeln!(manifest_json, "  \"schema\": \"{ASSETS_SCHEMA}\"");
    let _ = writeln!(manifest_json, "}}");

    let manifest_bytes = manifest_json.into_bytes();
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    // Combine manifest + 76 assets in strictly sorted path order ('bundle-manifest.json' < 'feasibility/...').
    let mut all_entries: Vec<(&str, Vec<u8>, String)> = Vec::with_capacity(asset_records.len() + 1);
    all_entries.push((MANIFEST_PATH, manifest_bytes, manifest_sha256));
    all_entries.extend(asset_records);
    assert!(
        all_entries.windows(2).all(|w| w[0].0 < w[1].0),
        "all_entries must be strictly ASCII-sorted"
    );

    let mut blob = Vec::new();
    let mut table = String::new();
    let _ = writeln!(
        table,
        "pub const ASSETS_SCHEMA: &str = \"{ASSETS_SCHEMA}\";"
    );
    let _ = writeln!(
        table,
        "pub const BUNDLE_DIGEST: &str = \"{bundle_digest}\";"
    );
    let _ = writeln!(table, "pub const BUNDLE_ID: &str = \"{bundle_id}\";");
    let _ = writeln!(
        table,
        "pub const CLI_SOURCE_DIGEST: &str = \"{cli_source_digest}\";"
    );
    let _ = writeln!(
        table,
        "pub const MANIFEST_PATH: &str = \"{MANIFEST_PATH}\";"
    );
    let _ = writeln!(table, "pub const ASSETS: &[AssetEntry] = &[");
    for (rel, bytes, digest) in &all_entries {
        let offset = blob.len();
        let len = bytes.len();
        blob.extend_from_slice(bytes);
        let _ = writeln!(
            table,
            "    AssetEntry {{ rel_path: \"{rel}\", offset: {offset}, len: {len}, sha256: \"{digest}\" }},"
        );
    }
    let _ = writeln!(table, "];");

    fs::write(out_dir.join("assets.blob"), &blob).expect("write assets.blob");
    fs::write(out_dir.join("assets_table.rs"), &table).expect("write assets_table.rs");
}
