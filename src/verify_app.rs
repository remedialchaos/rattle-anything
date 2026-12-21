//! M27 incremental whole-app verification and clean release reproduction (`rattle-anything/verify-app-v1`).
//! Maps Rust/Rattle unit edits to Bazel packages, verifies actual Bazel execution logs
//! (distinguishing `aquery` planned actions from executed spawns), enforces `coverage-v1`
//! non-regression (blocking deleted/renamed units, omitted deps, and stale outputs on failed builds),
//! and checks clean-root byte-identical release reproduction with distinct attempt IDs and fresh batches.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::Path,
};

pub const VERIFY_APP_SCHEMA: &str = "rattle-anything/verify-app-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSpec {
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub deps: Vec<String>,
    #[serde(default)]
    pub contract_files: Vec<String>,
    #[serde(default)]
    pub body_files: Vec<String>,
    #[serde(default)]
    pub proof_files: Vec<String>,
    #[serde(default)]
    pub lemma_files: Vec<String>,
    #[serde(default)]
    pub is_binary: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceMap {
    pub schema: String,
    pub packages: BTreeMap<String, PackageSpec>,
    #[serde(default)]
    pub config_files: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSet {
    pub schema: String,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub deleted_units: Vec<String>,
    #[serde(default)]
    pub renamed_units: Vec<String>,
    #[serde(default)]
    pub omitted_deps: Vec<String>,
    #[serde(default)]
    pub uncertain_edges: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ImpactReport {
    pub schema: String,
    pub status: String,
    pub promotion: String,
    pub edit_kind: String,
    pub widened: bool,
    pub coverage_retained: bool,
    pub reasons: Vec<String>,
    pub impacted_packages: Vec<String>,
    pub unrelated_packages: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecParseReport {
    pub schema: String,
    pub status: String,
    pub promotion: String,
    pub build_exit: i32,
    pub aquery_is_authoritative: bool,
    pub aquery_planned_actions: Option<usize>,
    pub executed_spawns: usize,
    pub target_theorem_executions: usize,
    pub unrelated_theorem_executions: usize,
    pub verdict_executions: usize,
    pub coverage_retained: bool,
    pub exe_sha256: Option<String>,
    pub verdict_sha256: Option<String>,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReproduceReport {
    pub schema: String,
    pub status: String,
    pub promotion: String,
    pub reproduced: bool,
    pub warm_attempt: String,
    pub clean_attempt: String,
    pub warm_batch: String,
    pub clean_batch: String,
    pub exe_sha256: String,
    pub verdict_sha256: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredLedger {
    retired: Vec<String>,
}

fn sha256_regular_file(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(format!(
            "artifact must be a regular file: {}",
            path.display()
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("artifact must be non-empty: {}", path.display()));
    }
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

fn read_regular_text(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(format!("input must be a regular file: {}", path.display()));
    }
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn reverse_dependents(
    packages: &BTreeMap<String, PackageSpec>,
    seeds: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut rev: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (pkg, spec) in packages {
        for dep in &spec.deps {
            rev.entry(dep.clone()).or_default().push(pkg.clone());
        }
    }
    let mut visited = seeds.clone();
    let mut q: VecDeque<String> = seeds.iter().cloned().collect();
    while let Some(cur) = q.pop_front() {
        if let Some(callers) = rev.get(&cur) {
            for c in callers {
                if visited.insert(c.clone()) {
                    q.push_back(c.clone());
                }
            }
        }
    }
    visited
}

pub fn analyze_impact(map: &WorkspaceMap, changes: &ChangeSet) -> Result<ImpactReport, String> {
    if map.schema != VERIFY_APP_SCHEMA || changes.schema != VERIFY_APP_SCHEMA {
        return Err(format!("incompatible schema: expected {VERIFY_APP_SCHEMA}"));
    }
    if map.packages.is_empty() {
        return Err("workspace map has zero packages".into());
    }

    let all_pkgs: BTreeSet<String> = map.packages.keys().cloned().collect();
    for (pkg, spec) in &map.packages {
        for dep in &spec.deps {
            if !all_pkgs.contains(dep) {
                return Err(format!(
                    "package `{pkg}` declares unresolved dependency `{dep}` not in workspace map"
                ));
            }
        }
    }
    let mut reasons = Vec::new();
    let mut coverage_retained = true;

    if !changes.deleted_units.is_empty() {
        coverage_retained = false;
        reasons.push(format!(
            "deleted units invalidate prior coverage: {:?}",
            changes.deleted_units
        ));
    }
    if !changes.renamed_units.is_empty() {
        coverage_retained = false;
        reasons.push(format!(
            "renamed units invalidate prior coverage: {:?}",
            changes.renamed_units
        ));
    }
    if !changes.omitted_deps.is_empty() {
        coverage_retained = false;
        reasons.push(format!(
            "omitted dependencies invalidate prior coverage: {:?}",
            changes.omitted_deps
        ));
    }

    if !coverage_retained {
        return Ok(ImpactReport {
            schema: VERIFY_APP_SCHEMA.into(),
            status: "fail".into(),
            promotion: "blocked".into(),
            edit_kind: "coverage_regression".into(),
            widened: true,
            coverage_retained: false,
            reasons,
            impacted_packages: all_pkgs.into_iter().collect(),
            unrelated_packages: Vec::new(),
        });
    }

    let config_set: BTreeSet<&str> = map.config_files.iter().map(String::as_str).collect();
    let mut widened = !changes.uncertain_edges.is_empty();
    if widened {
        reasons.push("uncertain call-graph edges force conservative widening".into());
    }

    let mut contract_seeds = BTreeSet::new();
    let mut lemma_seeds = BTreeSet::new();
    let mut body_seeds = BTreeSet::new();

    for file in &changes.changed_files {
        if config_set.contains(file.as_str()) {
            widened = true;
            reasons.push(format!(
                "config/policy edit `{file}` widens to all packages"
            ));
            continue;
        }
        let mut matched = false;
        for (pkg, spec) in &map.packages {
            if spec.contract_files.iter().any(|f| f == file) {
                contract_seeds.insert(pkg.clone());
                matched = true;
            }
            if spec.lemma_files.iter().any(|f| f == file) {
                lemma_seeds.insert(pkg.clone());
                matched = true;
            }
            if spec.body_files.iter().any(|f| f == file)
                || spec.proof_files.iter().any(|f| f == file)
            {
                body_seeds.insert(pkg.clone());
                matched = true;
            }
        }
        if !matched {
            widened = true;
            reasons.push(format!(
                "unmapped file `{file}` forces conservative widening"
            ));
        }
    }

    let (edit_kind, impacted) = if widened {
        ("unknown_or_config".to_owned(), all_pkgs.clone())
    } else {
        let mut imp = BTreeSet::new();
        if !contract_seeds.is_empty() {
            imp.extend(reverse_dependents(&map.packages, &contract_seeds));
        }
        if !lemma_seeds.is_empty() {
            imp.extend(reverse_dependents(&map.packages, &lemma_seeds));
        }
        if !body_seeds.is_empty() {
            imp.extend(body_seeds.iter().cloned());
            // Private body/proof edits recheck the edited crate + final binary verdict targets that transitively depend on it.
            let reach = reverse_dependents(&map.packages, &body_seeds);
            for pkg in reach {
                if map.packages.get(&pkg).is_some_and(|s| s.is_binary) {
                    imp.insert(pkg);
                }
            }
        }
        let kind = if !contract_seeds.is_empty() {
            "exported_contract"
        } else if !lemma_seeds.is_empty() {
            "rattle_lemma"
        } else if !body_seeds.is_empty() {
            "private_body"
        } else {
            "no_op"
        };
        (kind.to_owned(), imp)
    };

    let unrelated: Vec<String> = all_pkgs.difference(&impacted).cloned().collect();
    Ok(ImpactReport {
        schema: VERIFY_APP_SCHEMA.into(),
        status: "pass".into(),
        promotion: "blocked".into(),
        edit_kind,
        widened,
        coverage_retained: true,
        reasons,
        impacted_packages: impacted.into_iter().collect(),
        unrelated_packages: unrelated,
    })
}

fn validate_pkg_label(pkg: &str) -> Result<(), String> {
    let norm = pkg.trim_start_matches('@');
    if !norm.starts_with("//")
        || norm.len() <= 2
        || norm.contains(':')
        || norm.chars().any(char::is_whitespace)
    {
        return Err(format!("invalid Bazel package label: `{pkg}`"));
    }
    Ok(())
}

fn label_matches_pkg(label: &str, pkg: &str) -> bool {
    let norm_label = label.trim_start_matches('@');
    let norm_pkg = pkg.trim_start_matches('@');
    norm_label == norm_pkg
        || norm_label.starts_with(&format!("{norm_pkg}:"))
        || norm_label.starts_with(&format!("{norm_pkg}/"))
}

#[allow(clippy::too_many_arguments)]
pub fn parse_exec_log(
    exec_log_path: &Path,
    target_pkg: &str,
    unrelated_pkg: &str,
    aquery_path: Option<&Path>,
    build_exit: i32,
    prev_proved: usize,
    curr_proved: usize,
    curr_exe: Option<&Path>,
    curr_verdict: Option<&Path>,
    assert_target_executed: bool,
    assert_zero_unrelated: bool,
) -> Result<ExecParseReport, String> {
    validate_pkg_label(target_pkg)?;
    validate_pkg_label(unrelated_pkg)?;
    let raw = read_regular_text(exec_log_path)?;
    let mut executed_spawns = 0usize;
    let mut target_theorem_executions = 0usize;
    let mut unrelated_theorem_executions = 0usize;
    let mut verdict_executions = 0usize;

    let stream = serde_json::Deserializer::from_str(&raw).into_iter::<serde_json::Value>();
    for item in stream {
        let val = item.map_err(|e| format!("malformed Bazel execution log JSON: {e}"))?;
        if !val.is_object() {
            return Err("Bazel execution log entries must be JSON objects".into());
        }
        let runner = val.get("runner").and_then(|v| v.as_str()).unwrap_or("");
        let cache_hit = val
            .get("cacheHit")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || runner.contains("cache hit");
        if cache_hit {
            continue;
        }
        executed_spawns += 1;
        let label = val
            .get("targetLabel")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mnemonic = val.get("mnemonic").and_then(|v| v.as_str()).unwrap_or("");
        let outputs: Vec<&str> = val
            .get("listedOutputs")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();

        let is_verdict = outputs.iter().any(|o| o.ends_with(".verdict"))
            || mnemonic.to_ascii_lowercase().contains("verdict");
        if is_verdict {
            verdict_executions += 1;
        }
        let is_theorem_or_rattle = outputs.iter().any(|o| {
            o.ends_with(".theorem")
                || o.ends_with(".rtb")
                || o.ends_with(".rts")
                || o.ends_with(".verdict")
        }) || mnemonic.to_ascii_lowercase().contains("rattle")
            || mnemonic.to_ascii_lowercase().contains("antt")
            || mnemonic.to_ascii_lowercase().contains("theorem");

        if is_theorem_or_rattle && label_matches_pkg(label, target_pkg) {
            target_theorem_executions += 1;
        }
        if is_theorem_or_rattle && label_matches_pkg(label, unrelated_pkg) {
            unrelated_theorem_executions += 1;
        }
    }

    let aquery_planned_actions = if let Some(ap) = aquery_path {
        let text = read_regular_text(ap)?;
        Some(text.lines().filter(|l| l.starts_with("action '")).count())
    } else {
        None
    };

    let mut reasons = Vec::new();
    let mut coverage_retained = true;
    let mut exe_sha256 = None;
    let mut verdict_sha256 = None;

    if build_exit != 0 {
        coverage_retained = false;
        reasons.push(format!(
            "build failed (exit {build_exit}); stale outputs cannot retain coverage or verdict"
        ));
    }
    if curr_proved < prev_proved {
        coverage_retained = false;
        reasons.push(format!(
            "coverage regressed: proved units dropped from {prev_proved} to {curr_proved}"
        ));
    }
    if let Some(ep) = curr_exe {
        match sha256_regular_file(ep) {
            Ok(h) => exe_sha256 = Some(h),
            Err(e) => {
                coverage_retained = false;
                reasons.push(format!("missing/invalid executable: {e}"));
            }
        }
    }
    if let Some(vp) = curr_verdict {
        match sha256_regular_file(vp) {
            Ok(h) => verdict_sha256 = Some(h),
            Err(e) => {
                coverage_retained = false;
                reasons.push(format!("missing/invalid verdict: {e}"));
            }
        }
    }
    if let (Some(eh), Some(vh)) = (&exe_sha256, &verdict_sha256)
        && eh != vh
    {
        coverage_retained = false;
        reasons.push("executable bytes do not match .verdict bytes".into());
    }
    if assert_target_executed && target_theorem_executions == 0 {
        reasons.push(format!(
            "expected theorem execution for target `{target_pkg}`, observed 0"
        ));
    }
    if assert_zero_unrelated && unrelated_theorem_executions > 0 {
        reasons.push(format!(
            "unrelated sibling `{unrelated_pkg}` executed {unrelated_theorem_executions} theorem action(s)"
        ));
    }

    let status = if coverage_retained && reasons.is_empty() {
        "pass"
    } else {
        "fail"
    };
    Ok(ExecParseReport {
        schema: VERIFY_APP_SCHEMA.into(),
        status: status.into(),
        promotion: "blocked".into(),
        build_exit,
        aquery_is_authoritative: false,
        aquery_planned_actions,
        executed_spawns,
        target_theorem_executions,
        unrelated_theorem_executions,
        verdict_executions,
        coverage_retained,
        exe_sha256,
        verdict_sha256,
        reasons,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn verify_reproduce(
    warm_exe: &Path,
    warm_verdict: &Path,
    clean_exe: &Path,
    clean_verdict: &Path,
    warm_attempt: &str,
    clean_attempt: &str,
    warm_batch: &str,
    clean_batch: &str,
    retired_path: Option<&Path>,
) -> Result<ReproduceReport, String> {
    let warm_attempt = warm_attempt.trim();
    let clean_attempt = clean_attempt.trim();
    let warm_batch = warm_batch.trim();
    let clean_batch = clean_batch.trim();
    let mut reasons = Vec::new();
    if warm_attempt.is_empty() || clean_attempt.is_empty() {
        reasons.push("attempt IDs must be non-empty".into());
    } else if warm_attempt == clean_attempt {
        reasons.push(
            "clean reproduction must use a distinct attempt ID (receipt reuse refused)".into(),
        );
    }
    if warm_batch.is_empty() || clean_batch.is_empty() {
        reasons.push("batch IDs must be non-empty".into());
    } else if warm_batch == clean_batch {
        reasons.push("clean reproduction must use a fresh holdout batch ID".into());
    }

    if let Some(rp) = retired_path {
        let raw = read_regular_text(rp)?;
        let ledger: RetiredLedger =
            serde_json::from_str(&raw).map_err(|e| format!("invalid retired ledger JSON: {e}"))?;
        let retired: BTreeSet<String> = ledger
            .retired
            .into_iter()
            .map(|s| s.trim().to_owned())
            .collect();
        if retired.contains(warm_batch) || retired.contains(clean_batch) {
            reasons.push("reused retired holdout batch ID refused".into());
        }
    }

    let w_exe = sha256_regular_file(warm_exe)?;
    let w_ver = sha256_regular_file(warm_verdict)?;
    let c_exe = sha256_regular_file(clean_exe)?;
    let c_ver = sha256_regular_file(clean_verdict)?;

    if w_exe != w_ver {
        reasons.push("warm executable does not match warm .verdict".into());
    }
    if c_exe != c_ver {
        reasons.push("clean executable does not match clean .verdict".into());
    }
    if w_exe != c_exe {
        reasons.push("clean-root executable bytes differ from warm executable".into());
    }
    if w_ver != c_ver {
        reasons.push("clean-root .verdict bytes differ from warm .verdict".into());
    }

    let reproduced = reasons.is_empty();
    Ok(ReproduceReport {
        schema: VERIFY_APP_SCHEMA.into(),
        status: if reproduced { "pass" } else { "fail" }.into(),
        promotion: "blocked".into(),
        reproduced,
        warm_attempt: warm_attempt.into(),
        clean_attempt: clean_attempt.into(),
        warm_batch: warm_batch.into(),
        clean_batch: clean_batch.into(),
        exe_sha256: c_exe,
        verdict_sha256: c_ver,
        reasons,
    })
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let sub = args
        .get(1)
        .map(String::as_str)
        .ok_or("usage: rattle-anything verify-app impact|parse-exec|reproduce ...")?;
    match sub {
        "impact" => {
            let mut map_path: Option<String> = None;
            let mut changes_path: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--map" => {
                        map_path = Some(args.get(i + 1).ok_or("missing --map")?.clone());
                        i += 2;
                    }
                    "--changes" => {
                        changes_path = Some(args.get(i + 1).ok_or("missing --changes")?.clone());
                        i += 2;
                    }
                    "--json" => i += 1,
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let map: WorkspaceMap = serde_json::from_str(&read_regular_text(Path::new(
                &map_path.ok_or("missing --map")?,
            ))?)
            .map_err(|e| format!("invalid map JSON: {e}"))?;
            let changes: ChangeSet = serde_json::from_str(&read_regular_text(Path::new(
                &changes_path.ok_or("missing --changes")?,
            ))?)
            .map_err(|e| format!("invalid changes JSON: {e}"))?;
            let report = analyze_impact(&map, &changes)?;
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|e| e.to_string())?
            );
            if report.status != "pass" {
                return Err(format!(
                    "verify-app impact failed: {}",
                    report.reasons.join("; ")
                ));
            }
            Ok(())
        }
        "parse-exec" => {
            let mut exec_log: Option<String> = None;
            let mut target_pkg: Option<String> = None;
            let mut unrelated_pkg: Option<String> = None;
            let mut aquery: Option<String> = None;
            let mut build_exit: Option<i32> = None;
            let mut prev_proved: usize = 0;
            let mut curr_proved: usize = 0;
            let mut curr_exe: Option<String> = None;
            let mut curr_verdict: Option<String> = None;
            let mut assert_target_executed = false;
            let mut assert_zero_unrelated = false;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--exec-log" => {
                        exec_log = Some(args.get(i + 1).ok_or("missing --exec-log")?.clone());
                        i += 2;
                    }
                    "--target-pkg" => {
                        target_pkg = Some(args.get(i + 1).ok_or("missing --target-pkg")?.clone());
                        i += 2;
                    }
                    "--unrelated-pkg" => {
                        unrelated_pkg =
                            Some(args.get(i + 1).ok_or("missing --unrelated-pkg")?.clone());
                        i += 2;
                    }
                    "--aquery" => {
                        aquery = Some(args.get(i + 1).ok_or("missing --aquery")?.clone());
                        i += 2;
                    }
                    "--build-exit" => {
                        build_exit = Some(
                            args.get(i + 1)
                                .ok_or("missing --build-exit")?
                                .parse()
                                .map_err(|_| "invalid --build-exit")?,
                        );
                        i += 2;
                    }
                    "--prev-proved" => {
                        prev_proved = args
                            .get(i + 1)
                            .ok_or("missing --prev-proved")?
                            .parse()
                            .map_err(|_| "invalid --prev-proved")?;
                        i += 2;
                    }
                    "--curr-proved" => {
                        curr_proved = args
                            .get(i + 1)
                            .ok_or("missing --curr-proved")?
                            .parse()
                            .map_err(|_| "invalid --curr-proved")?;
                        i += 2;
                    }
                    "--curr-exe" => {
                        curr_exe = Some(args.get(i + 1).ok_or("missing --curr-exe")?.clone());
                        i += 2;
                    }
                    "--curr-verdict" => {
                        curr_verdict =
                            Some(args.get(i + 1).ok_or("missing --curr-verdict")?.clone());
                        i += 2;
                    }
                    "--assert-target-executed" => {
                        assert_target_executed = true;
                        i += 1;
                    }
                    "--assert-zero-unrelated" => {
                        assert_zero_unrelated = true;
                        i += 1;
                    }
                    "--json" => i += 1,
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let report = parse_exec_log(
                Path::new(&exec_log.ok_or("missing --exec-log")?),
                &target_pkg.ok_or("missing --target-pkg")?,
                &unrelated_pkg.ok_or("missing --unrelated-pkg")?,
                aquery.as_deref().map(Path::new),
                build_exit.ok_or("missing --build-exit")?,
                prev_proved,
                curr_proved,
                curr_exe.as_deref().map(Path::new),
                curr_verdict.as_deref().map(Path::new),
                assert_target_executed,
                assert_zero_unrelated,
            )?;
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|e| e.to_string())?
            );
            if report.status != "pass" {
                return Err(format!(
                    "verify-app parse-exec failed: {}",
                    report.reasons.join("; ")
                ));
            }
            Ok(())
        }
        "reproduce" => {
            let mut warm_exe: Option<String> = None;
            let mut warm_verdict: Option<String> = None;
            let mut clean_exe: Option<String> = None;
            let mut clean_verdict: Option<String> = None;
            let mut warm_attempt: Option<String> = None;
            let mut clean_attempt: Option<String> = None;
            let mut warm_batch: Option<String> = None;
            let mut clean_batch: Option<String> = None;
            let mut retired: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--warm-exe" => {
                        warm_exe = Some(args.get(i + 1).ok_or("missing --warm-exe")?.clone());
                        i += 2;
                    }
                    "--warm-verdict" => {
                        warm_verdict =
                            Some(args.get(i + 1).ok_or("missing --warm-verdict")?.clone());
                        i += 2;
                    }
                    "--clean-exe" => {
                        clean_exe = Some(args.get(i + 1).ok_or("missing --clean-exe")?.clone());
                        i += 2;
                    }
                    "--clean-verdict" => {
                        clean_verdict =
                            Some(args.get(i + 1).ok_or("missing --clean-verdict")?.clone());
                        i += 2;
                    }
                    "--warm-attempt" => {
                        warm_attempt =
                            Some(args.get(i + 1).ok_or("missing --warm-attempt")?.clone());
                        i += 2;
                    }
                    "--clean-attempt" => {
                        clean_attempt =
                            Some(args.get(i + 1).ok_or("missing --clean-attempt")?.clone());
                        i += 2;
                    }
                    "--warm-batch" => {
                        warm_batch = Some(args.get(i + 1).ok_or("missing --warm-batch")?.clone());
                        i += 2;
                    }
                    "--clean-batch" => {
                        clean_batch = Some(args.get(i + 1).ok_or("missing --clean-batch")?.clone());
                        i += 2;
                    }
                    "--retired" => {
                        retired = Some(args.get(i + 1).ok_or("missing --retired")?.clone());
                        i += 2;
                    }
                    "--json" => i += 1,
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let report = verify_reproduce(
                Path::new(&warm_exe.ok_or("missing --warm-exe")?),
                Path::new(&warm_verdict.ok_or("missing --warm-verdict")?),
                Path::new(&clean_exe.ok_or("missing --clean-exe")?),
                Path::new(&clean_verdict.ok_or("missing --clean-verdict")?),
                &warm_attempt.ok_or("missing --warm-attempt")?,
                &clean_attempt.ok_or("missing --clean-attempt")?,
                &warm_batch.ok_or("missing --warm-batch")?,
                &clean_batch.ok_or("missing --clean-batch")?,
                retired.as_deref().map(Path::new),
            )?;
            println!(
                "{}",
                serde_json::to_string(&report).map_err(|e| e.to_string())?
            );
            if report.status != "pass" {
                return Err(format!(
                    "verify-app reproduce failed: {}",
                    report.reasons.join("; ")
                ));
            }
            Ok(())
        }
        other => Err(format!("unknown verify-app subcommand: {other}")),
    }
}
