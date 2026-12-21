//! M26 generalized whole-application black-box CLI differential harness (`rattle-anything/app-replay-v1`).
//! Runs original and candidate binaries separately from identical clean state inside Bubblewrap
//! namespaces, comparing exact stdout/stderr bytes, exit status vs. signal, and output filesystem
//! trees (names, types, modes, contents), with nondeterminism detection and holdout batch retirement.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    os::unix::process::ExitStatusExt,
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const APP_REPLAY_SCHEMA: &str = "rattle-anything/app-replay-v1";
const BWRAP_PATH: &str = "/usr/bin/bwrap";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayCase {
    pub id: String,
    pub class: String,
    pub argv: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin_hex: String,
    #[serde(default)]
    pub files: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplaySuite {
    pub schema: String,
    pub batch_id: String,
    pub cases: Vec<ReplayCase>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsEntry {
    pub kind: String,
    pub mode: u32,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RunObservation {
    exit_code: Option<i32>,
    signal: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    fs_tree: BTreeMap<String, FsEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MismatchRecord {
    pub case_id: String,
    pub assertion: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppReplayReport {
    pub schema: String,
    pub status: String,
    pub promotion: String,
    pub batch_id: String,
    pub sandbox: String,
    pub total_cases: usize,
    pub matched_cases: usize,
    pub mismatches: Vec<MismatchRecord>,
    pub ref_sha256: String,
    pub cand_sha256: String,
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd-length hex string".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let b = u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex byte")?;
        out.push(b);
    }
    Ok(out)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(format!("binary must be a regular file: {}", path.display()));
    }
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

fn snapshot_work_tree(root: &Path) -> Result<BTreeMap<String, FsEntry>, String> {
    let mut tree = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let rel = p
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_str()
                .ok_or("non-UTF8 output path")?
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
            let mode = meta.permissions().mode() & 0o777;
            if meta.is_symlink() {
                let target = fs::read_link(&p).map_err(|e| e.to_string())?;
                tree.insert(
                    rel,
                    FsEntry {
                        kind: "symlink".into(),
                        mode,
                        sha256: format!(
                            "{:x}",
                            Sha256::digest(target.as_os_str().as_encoded_bytes())
                        ),
                    },
                );
            } else if meta.is_dir() {
                tree.insert(
                    rel,
                    FsEntry {
                        kind: "dir".into(),
                        mode,
                        sha256: String::new(),
                    },
                );
                stack.push(p);
            } else if meta.is_file() {
                let bytes = fs::read(&p).map_err(|e| e.to_string())?;
                tree.insert(
                    rel,
                    FsEntry {
                        kind: "file".into(),
                        mode,
                        sha256: format!("{:x}", Sha256::digest(&bytes)),
                    },
                );
            } else {
                return Err(format!("unsupported special file in work tree: `{rel}`"));
            }
        }
    }
    Ok(tree)
}

fn make_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("{prefix}-{}-{ns}-{seq}", std::process::id()));
    DirBuilder::new()
        .mode(0o700)
        .create(&p)
        .map_err(|e| format!("failed to create exclusive temp dir: {e}"))?;
    Ok(p)
}

fn populate_work_tree(work: &Path, files: &BTreeMap<String, String>) -> Result<(), String> {
    for (rel, hex) in files {
        if rel.is_empty() || rel.contains('\0') {
            return Err(format!("unsafe relative file path in case: `{rel}`"));
        }
        let rel_p = Path::new(rel);
        let mut saw_normal = false;
        for comp in rel_p.components() {
            match comp {
                Component::Normal(_) => saw_normal = true,
                _ => return Err(format!("unsafe relative file path in case: `{rel}`")),
            }
        }
        if !saw_normal {
            return Err(format!("unsafe relative file path in case: `{rel}`"));
        }
        let dest = work.join(rel_p);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let bytes = decode_hex(hex)?;
        fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn preflight_bwrap() -> Result<(), String> {
    let work = make_temp_dir("rattle-m26-probe")?;
    let res = (|| {
        let out = Command::new(BWRAP_PATH)
            .args([
                "--unshare-all",
                "--new-session",
                "--die-with-parent",
                "--clearenv",
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--bind",
            ])
            .arg(&work)
            .args(["/tmp/work", "--chdir", "/tmp/work", "--ro-bind"])
            .arg("/bin/true")
            .args(["/tmp/bin_under_test", "--", "/tmp/bin_under_test"])
            .output()
            .map_err(|e| format!("bubblewrap preflight spawn failed: {e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "bubblewrap preflight failed (exit {:?}): {}",
                out.status.code(),
                err.trim()
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&work);
    res
}

fn run_once(bin: &Path, case: &ReplayCase, use_bwrap: bool) -> Result<RunObservation, String> {
    let work = make_temp_dir("rattle-m26-work")?;
    let res = (|| {
        populate_work_tree(&work, &case.files)?;
        let stdin_bytes = decode_hex(&case.stdin_hex)?;
        let abs_bin = bin
            .canonicalize()
            .map_err(|e| format!("{}: {e}", bin.display()))?;
        let mut cmd = if use_bwrap {
            let mut c = Command::new(BWRAP_PATH);
            c.args([
                "--unshare-all",
                "--new-session",
                "--die-with-parent",
                "--clearenv",
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--bind",
            ])
            .arg(&work)
            .args(["/tmp/work", "--chdir", "/tmp/work", "--ro-bind"])
            .arg(&abs_bin)
            .arg("/tmp/bin_under_test");
            for (k, v) in &case.env {
                c.args(["--setenv", k, v]);
            }
            c.arg("--").arg("/tmp/bin_under_test");
            c.args(&case.argv);
            c
        } else {
            let mut c = Command::new(&abs_bin);
            c.env_clear();
            c.envs(&case.env);
            c.current_dir(&work);
            c.args(&case.argv);
            c
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
        let writer = child.stdin.take().map(|mut sin| {
            thread::spawn(move || {
                let _ = sin.write_all(&stdin_bytes);
            })
        });
        let out = child
            .wait_with_output()
            .map_err(|e| format!("wait failed: {e}"))?;
        if let Some(h) = writer {
            let _ = h.join();
        }
        let fs_tree = snapshot_work_tree(&work)?;
        Ok(RunObservation {
            exit_code: out.status.code(),
            signal: out.status.signal(),
            stdout: out.stdout,
            stderr: out.stderr,
            fs_tree,
        })
    })();
    let _ = fs::remove_dir_all(&work);
    res
}

pub fn run_app_replay(
    ref_bin: &Path,
    cand_bin: &Path,
    suite: &ReplaySuite,
    retired: &BTreeSet<String>,
    use_bwrap: bool,
) -> Result<AppReplayReport, String> {
    if suite.schema != APP_REPLAY_SCHEMA {
        return Err(format!(
            "incompatible schema: expected {APP_REPLAY_SCHEMA}, got {}",
            suite.schema
        ));
    }
    if suite.batch_id.is_empty() {
        return Err("missing batch_id in replay suite".into());
    }
    if retired.contains(&suite.batch_id) {
        return Err(format!(
            "stale/reused retired holdout batch `{}` refused",
            suite.batch_id
        ));
    }
    if suite.cases.is_empty() {
        return Err("replay suite has zero cases (missing cases refused)".into());
    }
    let mut seen_ids = BTreeSet::new();
    for c in &suite.cases {
        if c.id.is_empty() || !seen_ids.insert(c.id.clone()) {
            return Err(format!("empty or duplicate case id `{}`", c.id));
        }
    }

    let ref_sha256 = sha256_file(ref_bin)?;
    let cand_sha256 = sha256_file(cand_bin)?;
    if use_bwrap {
        preflight_bwrap()?;
    }

    let mut mismatches = Vec::new();
    let mut matched = 0usize;

    for case in &suite.cases {
        // Run reference twice to detect nondeterminism fail-closed
        let ref1 = run_once(ref_bin, case, use_bwrap)?;
        let ref2 = run_once(ref_bin, case, use_bwrap)?;
        if ref1 != ref2 {
            mismatches.push(MismatchRecord {
                case_id: case.id.clone(),
                assertion: "nondeterministic_reference".into(),
                detail: "two clean reference runs disagreed on stdout, stderr, exit, or filesystem"
                    .into(),
            });
            continue;
        }
        let cand = run_once(cand_bin, case, use_bwrap)?;
        if ref1.exit_code != cand.exit_code || ref1.signal != cand.signal {
            mismatches.push(MismatchRecord {
                case_id: case.id.clone(),
                assertion: "exit_status_or_signal".into(),
                detail: format!(
                    "expected exit={:?} sig={:?}, got exit={:?} sig={:?}",
                    ref1.exit_code, ref1.signal, cand.exit_code, cand.signal
                ),
            });
        } else if ref1.stdout != cand.stdout {
            mismatches.push(MismatchRecord {
                case_id: case.id.clone(),
                assertion: "stdout".into(),
                detail: format!(
                    "stdout mismatch (expected {} B, got {} B)",
                    ref1.stdout.len(),
                    cand.stdout.len()
                ),
            });
        } else if ref1.stderr != cand.stderr {
            mismatches.push(MismatchRecord {
                case_id: case.id.clone(),
                assertion: "stderr".into(),
                detail: format!(
                    "stderr mismatch (expected {} B, got {} B)",
                    ref1.stderr.len(),
                    cand.stderr.len()
                ),
            });
        } else if ref1.fs_tree != cand.fs_tree {
            mismatches.push(MismatchRecord {
                case_id: case.id.clone(),
                assertion: "filesystem".into(),
                detail: "output filesystem tree (names, types, modes, or contents) differs".into(),
            });
        } else {
            matched += 1;
        }
    }

    let status = if mismatches.is_empty() && matched == suite.cases.len() {
        "pass"
    } else {
        "fail"
    };
    Ok(AppReplayReport {
        schema: APP_REPLAY_SCHEMA.into(),
        status: status.into(),
        promotion: "blocked".into(),
        batch_id: suite.batch_id.clone(),
        sandbox: if use_bwrap {
            "bubblewrap".into()
        } else {
            "direct".into()
        },
        total_cases: suite.cases.len(),
        matched_cases: matched,
        mismatches,
        ref_sha256,
        cand_sha256,
    })
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetiredLedger {
    retired: Vec<String>,
}

fn write_ledger_atomic(dest: &Path, retired: &BTreeSet<String>) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.is_symlink()
    {
        return Err(format!(
            "refusing symlinked --retire-out: {}",
            dest.display()
        ));
    }
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("invalid --retire-out filename")?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.tmp-{}-{seq}", std::process::id()));
    let ledger = RetiredLedger {
        retired: retired.iter().cloned().collect(),
    };
    let payload = serde_json::to_string_pretty(&ledger).map_err(|e| e.to_string())? + "\n";
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("failed to create temp ledger: {e}"))?;
    if let Err(e) = f.write_all(payload.as_bytes()).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write temp ledger: {e}"));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to rename temp ledger: {e}"));
    }
    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut ref_bin: Option<String> = None;
    let mut cand_bin: Option<String> = None;
    let mut cases_path: Option<String> = None;
    let mut retired_path: Option<String> = None;
    let mut retire_out: Option<String> = None;
    let mut use_bwrap = true;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--ref" => {
                ref_bin = Some(args.get(i + 1).ok_or("missing --ref")?.clone());
                i += 2;
            }
            "--cand" => {
                cand_bin = Some(args.get(i + 1).ok_or("missing --cand")?.clone());
                i += 2;
            }
            "--cases" => {
                cases_path = Some(args.get(i + 1).ok_or("missing --cases")?.clone());
                i += 2;
            }
            "--retired" => {
                retired_path = Some(args.get(i + 1).ok_or("missing --retired")?.clone());
                i += 2;
            }
            "--retire-out" => {
                retire_out = Some(args.get(i + 1).ok_or("missing --retire-out")?.clone());
                i += 2;
            }
            "--no-bwrap" => {
                use_bwrap = false;
                i += 1;
            }
            "--json" => i += 1,
            other => return Err(format!("unexpected option: {other}")),
        }
    }

    let ref_p = PathBuf::from(ref_bin.ok_or("missing --ref")?);
    let cand_p = PathBuf::from(cand_bin.ok_or("missing --cand")?);
    let cases_raw =
        fs::read_to_string(cases_path.ok_or("missing --cases")?).map_err(|e| e.to_string())?;
    let suite: ReplaySuite =
        serde_json::from_str(&cases_raw).map_err(|e| format!("invalid cases JSON: {e}"))?;

    let mut retired = BTreeSet::new();
    if let Some(rp) = &retired_path {
        let p = Path::new(rp);
        let meta = fs::symlink_metadata(p)
            .map_err(|e| format!("--retired file missing or unreadable ({rp}): {e}"))?;
        if meta.is_symlink() || !meta.is_file() {
            return Err(format!("--retired file missing or symlinked: {rp}"));
        }
        let ledger: RetiredLedger =
            serde_json::from_str(&fs::read_to_string(p).map_err(|e| e.to_string())?)
                .map_err(|e| format!("invalid retired JSON: {e}"))?;
        for item in ledger.retired {
            if item.is_empty() {
                return Err("retired JSON contains empty batch_id".into());
            }
            retired.insert(item);
        }
    }
    if let Some(ro) = &retire_out {
        let ro_p = Path::new(ro);
        if let Ok(meta) = fs::symlink_metadata(ro_p) {
            if meta.is_symlink() {
                return Err(format!("refusing symlinked --retire-out: {ro}"));
            }
            if retired_path.is_none() {
                return Err(format!(
                    "--retire-out `{ro}` already exists; pass --retired to load existing retired batches first"
                ));
            }
        }
    }

    let report = run_app_replay(&ref_p, &cand_p, &suite, &retired, use_bwrap)?;
    if let Some(ro) = &retire_out {
        retired.insert(suite.batch_id.clone());
        write_ledger_atomic(Path::new(ro), &retired)?;
    }

    println!(
        "{}",
        serde_json::to_string(&report).map_err(|e| e.to_string())?
    );
    if report.status != "pass" {
        return Err(format!(
            "app-replay-v1 failed: {} mismatches",
            report.mismatches.len()
        ));
    }
    Ok(())
}
