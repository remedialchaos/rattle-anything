mod analysis;
mod doctor;
mod harness;
mod scaffold;

use std::{
    env,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const HELP: &str = "Usage: rattle-anything COMMAND [OPTIONS]
  --version
  interfaces --json
  migrate-recording PUBLIC.json --json
  analyze PACKAGE [--package NAME] [--features A,B] [--no-default-features] [--metadata] [--json]
  adapter analyze python-calendar|js-leap|go-leap|c-leap SOURCE [--json]
  adapter record python-calendar|js-leap|go-leap|c-leap SOURCE --work PATH [--json]
  adapter qualify python-calendar|js-leap|go-leap|c-leap SOURCE --work PATH --tree PATH [--json]
  plan PACKAGE [--package NAME] [--features A,B] [--no-default-features] [--metadata] [--since SNAPSHOT.json] [--routes METRICS.json] [--engine rust|shadow|rattle] [--json]
  diff PACKAGE [--package NAME] [--features A,B] [--no-default-features] [--metadata] --since SNAPSHOT.json [--engine rust|shadow|rattle] [--json]
  migrate PACKAGE [--package NAME] [--features A,B] [--no-default-features] [--metadata] [--since SNAPSHOT.json] [--routes METRICS.json] [--engine rust|shadow|rattle] [--json]
  rollback PACKAGE [--package NAME] [--features A,B] [--no-default-features] [--metadata] [--since SNAPSHOT.json] [--routes METRICS.json] [--json]
  bench REF_CLI CANDIDATE_CLI MANIFEST OUTPUT CGROUP --freeze SHA256
  apply (refuses live caller edits without explicit operator switch authorization)
  harness PACKAGE [--package NAME] --unit PACKAGE::MODULE::FUNCTION [--seed U64 | --holdout FROZEN_FILE] [--features A,B]
  new DIRECTORY --requirements FILE [--tree PATH --work PATH] [--json]
  audit DIRECTORY [--symbol TARGET::FUNCTION] [--tree PATH --work PATH] [--json]
  strengthen DIRECTORY [--max-input BYTE] [--tree PATH --work PATH] [--json]
  repair DIRECTORY [--tree PATH --work PATH] [--json]
  assist --work PATH --unit UNIT [--run ID] [--patch FILE | --send --exec /path/to/program ARGS...]
  recheck [PACKAGE] --work PATH --unit UNIT --run ID [--review SHA256] --accept DIGEST --private PATH --tree PATH
  mcp --work PATH --unit UNIT --run ID [--allow-propose] [--private PATH]
  specify [PACKAGE] [--freeze] [--package NAME] [--features A,B | --no-default-features] --work PATH --unit UNIT [--max-slice-len N] [--standalone-copy] [--allow-target-build-hooks] [--tree PATH] [--json]
  port [PACKAGE] [--package NAME] [--features A,B | --no-default-features] --work PATH --unit UNIT --review SHA256 [--example] [--json]
  prove --candidate [PACKAGE] --work PATH --unit UNIT [--review SHA256] --tree PATH [--repair] [--attempts 1..3] [--seconds 1..7200] [--json]
  report --candidate --work PATH --unit UNIT [--json]
UNIT: clamp_percent, checked_percent, count_nonzero, or an M14 PKG::MOD::FN key / unit slug
  doctor [--tree PATH] [--json]
  demo|prove|verify --tree PATH --work PATH --unit NAME [--json] [--controls]
  record --work PATH --unit NAME [--json]
  report --work PATH [--json]
NAME: clamp_percent, count_nonzero or all
Use trusted local checkouts only (--metadata invokes cargo and rustc). Doctor checks prerequisites, not proofs.";

#[derive(Default, Debug)]
struct Args {
    command: String,
    tree: Option<PathBuf>,
    work: Option<PathBuf>,
    unit: Option<String>,
    json: bool,
    controls: bool,
}

impl Args {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut a = Self {
            command: args.next().ok_or("missing command")?,
            ..Self::default()
        };
        let build = match a.command.as_str() {
            "demo" | "prove" | "verify" => true,
            "doctor" | "record" | "report" => false,
            other => return Err(format!("unknown command: {other}")),
        };
        let work = a.command != "doctor";
        let unit = build || a.command == "record";
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    .ok_or_else(|| format!("missing value for {flag}"))
            };
            let mut path = || std::path::absolute(value()?).map_err(|e| e.to_string());
            match flag.as_str() {
                "--tree" if (build || !work) && a.tree.is_none() => a.tree = Some(path()?),
                "--work" if work && a.work.is_none() => a.work = Some(path()?),
                "--unit" if unit && a.unit.is_none() => {
                    let name = value()?;
                    if !matches!(name.as_str(), "clamp_percent" | "count_nonzero" | "all") {
                        return Err(format!("unknown unit: {name}"));
                    }
                    a.unit = Some(name);
                }
                "--json" if !a.json => a.json = true,
                "--controls" if build && !a.controls => a.controls = true,
                _ => return Err(format!("unexpected or duplicate option: {flag}")),
            }
        }
        if build && a.tree.is_none() {
            return Err("missing --tree".into());
        }
        if work && a.work.is_none() {
            return Err("missing --work".into());
        }
        if unit && a.unit.is_none() {
            return Err("missing --unit".into());
        }
        Ok(a)
    }

    fn backend(&self) -> Command {
        let mut cmd = Command::new("python3");
        cmd.arg("-B")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("feasibility/rattle/demo.py"))
            .arg(&self.command);
        if let Some(tree) = &self.tree {
            cmd.arg("--tree").arg(tree);
        }
        if let Some(work) = &self.work {
            cmd.arg("--work").arg(work);
        }
        if let Some(unit) = &self.unit {
            cmd.arg("--unit").arg(unit);
        }
        if self.json {
            cmd.arg("--json");
        }
        if self.controls {
            cmd.arg("--controls");
        }
        cmd
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args == ["--version"] || args == ["-V"] {
        println!("rattle-anything {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args == ["interfaces", "--json"] {
        print!("{}", include_str!("../feasibility/rattle/interfaces.json"));
        return ExitCode::SUCCESS;
    }
    if let [command, path, format] = args.as_slice()
        && command == "migrate-recording"
        && format == "--json"
    {
        let err = Command::new("python3")
            .args(["-I", "-S", "-B"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/feasibility/rattle/migrate_recording.py"
            ))
            .arg(path)
            .exec();
        eprintln!("cannot launch recording reader: {err}");
        return ExitCode::FAILURE;
    }
    if args.first().is_some_and(|s| s == "adapter") {
        let err = Command::new("python3")
            .args(["-I", "-S", "-B"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/feasibility/adapters/main.py"
            ))
            .args(&args[1..])
            .exec();
        eprintln!("cannot launch source adapter: {err}");
        return ExitCode::FAILURE;
    }
    if args.first().is_some_and(|s| s == "bench") {
        let err = Command::new("python3")
            .arg("-B")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/feasibility/qualification/pilot.py"
            ))
            .args(&args[1..])
            .exec();
        eprintln!("cannot launch benchmark runner: {err}");
        return ExitCode::FAILURE;
    }
    if args.first().is_some_and(|s| s == "apply") {
        eprintln!(
            "promotion blocked: caller switch requires explicit operator authorization; use plan --routes or migrate to inspect qualified boundaries"
        );
        return ExitCode::FAILURE;
    }
    if args.first().is_some_and(|s| s.starts_with("__scaffold-")) {
        return match scaffold::run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if matches!(
        args.first().map(String::as_str),
        Some("analyze" | "plan" | "diff" | "migrate" | "rollback" | "harness")
    ) {
        return match analysis::run(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if matches!(
        args.first().map(String::as_str),
        Some("new" | "audit" | "strengthen" | "repair")
    ) {
        let err = Command::new("python3")
            .arg("-B")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/feasibility/rattle/native.py"
            ))
            .args(args)
            .exec();
        eprintln!("cannot launch native workflow: {err}");
        return ExitCode::FAILURE;
    }
    if matches!(
        args.first().map(String::as_str),
        Some("specify" | "port" | "assist" | "recheck" | "mcp")
    ) || (matches!(args.first().map(String::as_str), Some("prove" | "report"))
        && args.iter().any(|arg| arg == "--candidate"))
    {
        let err = match env::current_exe() {
            Ok(cli) => Command::new("python3")
                .arg("-B")
                .arg(
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("feasibility/rattle")
                        .join(match args[0].as_str() {
                            "assist" | "recheck" | "mcp" => "assistance.py",
                            _ => "migration.py",
                        }),
                )
                .arg(cli)
                .args(args)
                .exec(),
            Err(error) => error,
        };
        eprintln!("cannot launch migration workflow: {err}");
        return ExitCode::FAILURE;
    }
    match Args::parse(args.into_iter()) {
        Err(e) => {
            eprintln!("{e}\n{HELP}");
            ExitCode::from(2)
        }
        Ok(a) if a.command == "doctor" => {
            doctor::run(a.tree.as_deref(), a.json);
            ExitCode::SUCCESS
        }
        Ok(a) => {
            // Replace this process so signals, status and both streams pass through intact.
            let err = a.backend().exec();
            eprintln!("cannot launch python3: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Result<Args, String> {
        Args::parse(line.split_whitespace().map(String::from))
    }

    #[test]
    fn forwards_absolute_paths_and_switches() {
        let cwd = env::current_dir().unwrap();
        for name in ["demo", "prove", "verify"] {
            let cmd = parse(&format!(
                "{name} --controls --unit count_nonzero --work w --json --tree t"
            ))
            .unwrap()
            .backend();
            assert_eq!(cmd.get_program(), "python3");
            assert_eq!(
                cmd.get_args().collect::<Vec<_>>(),
                [
                    "-B",
                    concat!(env!("CARGO_MANIFEST_DIR"), "/feasibility/rattle/demo.py"),
                    name,
                    "--tree",
                    cwd.join("t").to_str().unwrap(),
                    "--work",
                    cwd.join("w").to_str().unwrap(),
                    "--unit",
                    "count_nonzero",
                    "--json",
                    "--controls"
                ]
            );
        }
    }

    #[test]
    fn source_and_report_need_no_upstream() {
        for line in [
            "report --work /w",
            "record --work /w --unit all",
            "record --work /w --unit clamp_percent",
        ] {
            let cmd = parse(line).unwrap().backend();
            assert!(cmd.get_args().skip(2).eq(line.split_whitespace()));
        }
    }

    #[test]
    fn rejects_invalid_calls_before_launch() {
        for line in [
            "",
            "other",
            "doctor --json --json",
            "doctor --work w",
            "doctor --tree --json",
            "report",
            "report --work w --unit all",
            "record --work w",
            "record --work w --unit bogus",
            "demo --work w --unit all",
            "prove --tree t --unit all",
            "verify --tree t --work w",
            "demo --tree t --work w --unit all --work z",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }
}
