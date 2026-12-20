use crate::{analysis, assets};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::Command,
};

const PIN: &str = "3237c1496bb7566637d2bacf51c67d8c984d4e56";
const NOTE: &str = "Prerequisites only, not a proof. See FEASIBILITY.md for setup.";

#[derive(Serialize)]
struct Worker<'a> {
    status: &'static str,
    expected_sha256: &'a str,
    actual_sha256: Option<String>,
    remediation: Option<String>,
}

#[derive(Serialize)]
struct Report<'a> {
    schema: &'static str,
    status: &'static str,
    analysis_ready: bool,
    source_ready: bool,
    verified_ready: bool,
    workers_ready: bool,
    pin: &'static str,
    assets_bundle: &'static str,
    assets_source: &'a str,
    checks: BTreeMap<&'static str, bool>,
    workers: BTreeMap<&'static str, Worker<'a>>,
    note: &'static str,
}

// Static inspection under trusted local writers; execution has its own checks.
fn digest(path: &Path, entry: &fs::Metadata) -> Option<String> {
    let eligible = |m: &fs::Metadata| m.is_file() && m.mode() & 0o111 != 0;
    if !eligible(entry) {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let before = file.metadata().ok()?;
    if !eligible(&before) || (entry.dev(), entry.ino()) != (before.dev(), before.ino()) {
        return None;
    }
    let mut hash = Sha256::new();
    let mut total = 0_u64;
    let mut buf = [0; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        total += n as u64;
    }
    let stamp = |m: &fs::Metadata| (m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec());
    let after = file.metadata().ok()?;
    (total == before.len() && stamp(&before) == stamp(&after))
        .then(|| format!("{:x}", hash.finalize()))
}

fn inspect_worker<'a>(dir: Option<&Path>, name: &str, expected: &'a str) -> Worker<'a> {
    let mut missing = false;
    let actual = dir.and_then(|dir| {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(entry) => digest(&path, &entry),
            Err(e) => {
                missing = e.kind() == ErrorKind::NotFound;
                None
            }
        }
    });
    let (status, remediation) = if missing {
        (
            "missing",
            Some(format!(
                "Install pinned {name} beside rattle-anything using install.sh or pass --engine rust"
            )),
        )
    } else if actual.as_deref() == Some(expected) {
        ("ok", None)
    } else {
        (
            "mismatch",
            Some(format!(
                "Replace non-regular, non-executable, or tampered {name} with pinned verdict {} or pass --engine rust",
                &expected[..8]
            )),
        )
    };
    Worker {
        status,
        expected_sha256: expected,
        actual_sha256: actual,
        remediation,
    }
}

fn report<'a>(
    checks: [(&'static str, bool); 9],
    assets_source: &'a str,
    dir: Option<&Path>,
    pins: [&'a str; 2],
) -> Report<'a> {
    let (analysis, source, verified) = levels(checks.map(|(_, ok)| ok));
    let workers: BTreeMap<_, _> = ["rattle-difference", "rattle-budget"]
        .into_iter()
        .zip(pins)
        .map(|(name, pin)| (name, inspect_worker(dir, name, pin)))
        .collect();
    Report {
        schema: "rattle-anything/doctor-v1",
        status: readiness(analysis, source, verified),
        analysis_ready: analysis,
        source_ready: source,
        verified_ready: verified,
        workers_ready: workers.values().all(|w| w.status == "ok"),
        pin: PIN,
        assets_bundle: assets::BUNDLE_ID,
        assets_source,
        checks: checks.into_iter().collect(),
        workers,
        note: NOTE,
    }
}

fn executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn available(tool: &str, args: &[&str]) -> bool {
    Command::new(tool)
        .args(args)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn git_matches(tree: &Path, args: &[&str], expected: &[u8]) -> bool {
    Command::new("git")
        .current_dir(tree)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args(args)
        .output()
        .is_ok_and(|out| out.status.success() && out.stdout.trim_ascii() == expected)
}

fn levels(
    [
        git,
        python,
        helper_assets,
        rust,
        bazel,
        root,
        pinned,
        clean,
        compiler,
    ]: [bool; 9],
) -> (bool, bool, bool) {
    let analysis = git && python && helper_assets;
    let source = analysis && rust;
    let verified = source && bazel && root && pinned && clean && compiler;
    (analysis, source, verified)
}

fn readiness(analysis: bool, source: bool, verified: bool) -> &'static str {
    if verified {
        "verified-ready"
    } else if source {
        "missing-toolchain"
    } else if analysis {
        "analysis-only"
    } else {
        "unavailable"
    }
}

pub fn run(tree: Option<&Path>, json: bool) {
    let git = available("git", &["--version"]);
    let python = available(
        "python3",
        &[
            "-I",
            "-S",
            "-B",
            "-c",
            "import sys; sys.exit(sys.version_info < (3, 11))",
        ],
    );
    let asset_info = assets::inspect();
    let helper_assets = asset_info.ok;
    let assets_source = asset_info.source.as_str();
    let assets_bundle = assets::BUNDLE_ID;
    let rust = available("rustc", &["--edition=2024", "--print=cfg"]);
    // Bazelisk can download a distribution even for a version query.
    let bazel = env::var_os("PATH")
        .is_some_and(|paths| env::split_paths(&paths).any(|p| executable(&p.join("bazel"))));
    let root = tree.filter(|p| git_matches(p, &["rev-parse", "--show-prefix"], b""));
    let pinned = root.is_some_and(|p| git_matches(p, &["rev-parse", "HEAD"], PIN.as_bytes()));
    let clean = root
        .is_some_and(|p| git_matches(p, &["status", "--porcelain", "--untracked-files=all"], b""));
    let compiler = tree.is_some_and(|p| executable(&p.join("rattle/build/rattle")));
    let checks = [
        ("git", git),
        ("python3>=3.11", python),
        ("helper-assets", helper_assets),
        ("rustc-edition-2024", rust),
        ("bazel-on-PATH", bazel),
        ("--tree-upstream-root", root.is_some()),
        ("pinned-HEAD", pinned),
        ("clean-tree", clean),
        ("rattle/build/rattle", compiler),
    ];
    let exe = env::current_exe().ok();
    let result = report(
        checks,
        assets_source,
        exe.as_deref().and_then(Path::parent),
        [analysis::DIFFERENCE_VERDICT, analysis::BUDGET_VERDICT],
    );
    if json {
        println!("{}", serde_json::to_string(&result).expect("doctor report"));
    } else {
        println!(
            "{}: analysis={} source={} verified={}\nExpected upstream: {PIN}\nAssets: {assets_bundle} ({assets_source})",
            result.status, result.analysis_ready, result.source_ready, result.verified_ready
        );
        for (name, ok) in checks {
            println!("{} {name}", if ok { "ok" } else { "missing or invalid" });
        }
        println!("{NOTE}");
        println!("Workers: ready={}", result.workers_ready);
        for name in ["rattle-difference", "rattle-budget"] {
            let worker = &result.workers[name];
            println!("{} {name}", worker.status);
            if let Some(msg) = &worker.remediation {
                println!("  remediation: {msg}");
            }
        }
    }
}

#[test]
fn worker_inspection_and_slash_free_json() {
    use std::os::unix::fs::symlink;

    let dir = env::temp_dir().join(format!("doctor-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("rattle-difference");
    let pin = format!("{:x}", Sha256::digest(b"valid"));
    let check = || inspect_worker(Some(&dir), "rattle-difference", &pin);
    assert_eq!(check().status, "missing");
    assert_eq!(
        inspect_worker(None, "rattle-budget", &pin).status,
        "mismatch"
    );
    fs::write(&path, b"valid").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(check().status, "ok");
    let mixed = report(
        [("rattle/build/rattle", true); 9],
        "installed",
        Some(&dir),
        [&pin; 2],
    );
    assert!(!mixed.workers_ready);
    let json = serde_json::to_string(&mixed).unwrap();
    assert!(
        !json
            .replace("rattle/build/rattle", "")
            .replace("rattle-anything/doctor-v1", "")
            .contains('/')
    );
    let valid = dir.join("valid");
    fs::rename(&path, &valid).unwrap();
    symlink(&valid, &path).unwrap();
    let reject = || {
        let w = check();
        assert_eq!(w.status, "mismatch");
        assert_eq!(w.actual_sha256, None);
    };
    reject();
    fs::remove_file(valid).unwrap();
    reject();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    reject();
    fs::remove_dir(&path).unwrap();
    fs::write(&path, b"changed").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    reject();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(check().status, "mismatch");
    assert_eq!(
        check().actual_sha256,
        Some(format!("{:x}", Sha256::digest(b"changed")))
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn each_prerequisite_limits_readiness() {
    assert_eq!(levels([true; 9]), (true, true, true));
    assert_eq!(readiness(true, true, true), "verified-ready");
    for index in 0..9 {
        let mut checks = [true; 9];
        checks[index] = false;
        let (analysis, source, verified) = levels(checks);
        assert!(!verified);
        assert_eq!(
            readiness(analysis, source, verified),
            match index {
                0..=2 => "unavailable",
                3 => "analysis-only",
                _ => "missing-toolchain",
            }
        );
    }
}
