use crate::assets;
use std::{env, os::unix::fs::PermissionsExt, path::Path, process::Command};

const PIN: &str = "3237c1496bb7566637d2bacf51c67d8c984d4e56";
const NOTE: &str = "Prerequisites only, not a proof. See FEASIBILITY.md for setup.";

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
    let (analysis, source, verified) = levels(checks.map(|(_, ok)| ok));
    let state = readiness(analysis, source, verified);
    if json {
        // Keys and strings are fixed literals or bundle IDs, never paths or subprocess output.
        let fields = checks
            .map(|(name, ok)| format!(r#""{name}":{ok}"#))
            .join(",");
        println!(
            r#"{{"schema":"rattle-anything/doctor-v1","status":"{state}","analysis_ready":{analysis},"source_ready":{source},"verified_ready":{verified},"pin":"{PIN}","assets_bundle":"{assets_bundle}","assets_source":"{assets_source}","checks":{{{fields}}},"note":"{NOTE}"}}"#
        );
    } else {
        println!(
            "{state}: analysis={analysis} source={source} verified={verified}\nExpected upstream: {PIN}\nAssets: {assets_bundle} ({assets_source})"
        );
        for (name, ok) in checks {
            println!("{} {name}", if ok { "ok" } else { "missing or invalid" });
        }
        println!("{NOTE}");
    }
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
