# Rattle Anything

**Port one piece at a time. Compare it with the original. Prove the properties that matter.**

Rattle Anything is an experimental Rust CLI for planning migrations and comparing a reference program with a checked Rattle implementation. It can inventory a Rust package, group dependency cycles, identify affected callers and generate typed Rust drivers without executing the inspected project. The manual port workflow adds reviewed drafts, a bounded repair loop and replay for three fixed examples: a clamp, a byte validator returning `Result` and a loop counting nonzero bytes. It does not translate arbitrary code or change callers.

**[Install from source](#install-from-source)** · [Six tutorials with failure and recovery](TUTORIALS.md) · [Versioned interfaces](M9.md#interface-contract) · [Upgrade from M8](M9.md#upgrade-without-inheriting-trust)

## Install from source

On Linux, use a trusted checkout, stable Rust (edition 2024), Bash, GNU coreutils and `/usr/bin/python3` (3.11+). Provision with `cargo fetch --locked` before working offline. For example, choose **one** install mode:

```sh
scripts/install.sh --offline --prefix "$HOME/.local" --workers-dir "$verified_workers"
scripts/install.sh --offline --prefix "$HOME/.local" --no-workers
scripts/install.sh --offline  # reuse both pinned workers already in ~/.local/bin
```

`--workers-dir` requires both pinned executables and replaces destination workers, including symlinks. `--no-workers` preserves zero, one or both valid workers and refuses invalid entries. It uses `--engine rust` for planning checks only: the installed CLI still defaults to Rattle. Pass `--engine rust` for `plan --since` and `plan --routes` without the corresponding worker. `--target-dir` overrides `CARGO_TARGET_DIR`; paths are relative to the caller. `--skip-smoke` skips live checks, not integrity verification.

`doctor --json` adds `workers_ready` and per-worker `workers` reports (`ok`, `missing`, `mismatch`, digests and remediation) independently of the nine prerequisite checks. It inspects regular executable siblings of the real CLI, never PATH. Under trusted local writers this checks bytes, not mount, loader or execution support.

The installer verifies the versioned bundle before publishing workers and then the CLI. Replacement is atomic per file, not across directories. After interruption a bundle or individual workers may already be installed; fix the cause and rerun with trusted inputs. For removal from a shared prefix, remove only `bin/rattle-anything`, workers you installed and no longer need, and the reported `share/rattle-anything/<bundle_id>` if unused. Never remove the shared prefix or preserved workers.

[CI](.github/workflows/ci.yml) runs on main pushes and pull requests. It provisions Ubuntu 24.04, system Python with PyYAML, sandbox tools and Cargo dependencies before offline checks. Local release acceptance additionally runs `tests/check-doctor-workers.py CLI --require-worker`, `tests/check-install.py --workers-dir DIR --offline` and `tests/check-relocatable.py CLI --require-worker --delete-checkout` with the verified pair. Baseline comparisons, delegated cgroup budgets, off-host evidence and live Rattle proofs need separate infrastructure.

## Relocatable CLI

`rattle-anything` (`0.2.0`) is self-contained and relocatable: it embeds its versioned helper asset bundle (`rattle-anything/assets-v1`) verified by compile-time SHA-256 digest and runs without the original source checkout or `.git`. Install sibling helper assets into a prefix with `rattle-anything assets install <prefix>/share/rattle-anything` (or verify with `rattle-anything assets verify`), or run the standalone binary directly via its digest-verified cache/ephemeral bundle. CLI-launched helper workflows record `revision: "bundle:<sha256>"` over the CLI sources and bundled assets. It uses the M11 full-record proved `rattle-difference` binary (`f417feb5…`) by default for `plan --since` digest comparisons when installed alongside the CLI. Use `--engine shadow` to compare both implementations or `--engine rust` for instant rollback (missing or modified worker binaries are refused without silent fallback).

The [Python adapters](M7.md#reproduce-the-python-port) include both the pinned CPython 3.12.3 `calendar.isleap` fixture and the generalized [`python-pure`](M7.md#generalized-python-python-pure-m17-local-acceptance) adapter for arbitrary user-supplied pure scalar and byte-slice Python functions (`adapter analyze|record|qualify python-pure SOURCE --unit FN`), reusing M14's `wire-v1`/`cases-v2`/`<slug>_refute` scaffolding and M7's unchanged proof acceptance rules.

For native Rattle work, audit a project without running it, generate a byte-clamp library from examples, strengthen a bound into an exact guarantee or repair a known proof failure on a copy. Native checks use mathematical examples, not a Rust baseline. Only recognized layouts can be built.

The [application rehearsal](M6.md) compares a standalone Rattle program with a fixed GNU `uniq` caller profile. It tests rollback with candidate-written files and rechecks the replacement before a second switch. It changes only a disposable private caller.

**Optional assistance:** use the [project skill](.agents/skills/rattle-anything/SKILL.md), a local MCP client or an explicitly selected command to stage a proposal. Review it before a separate operator rerun. No provider or account is needed, and the CLI does not send tasks to a provider by default.

**[Partial self-migration, frozen record](M8.md)** · [Language support and adapter kit](M7.md#capability-matrix) · [Rehearse an application switch](M6.md) · [Propose and recheck an edit](M5.md) · [Create or audit a Rattle project](M4.md) · [Inspect and repair a port](M3.md) · [Plan a Rust migration](M2.md) · [Run the two-port tutorial](M1.md) · [Bootstrap and feasibility results](FEASIBILITY.md) · [Execution roadmap](ROADMAP.md)

From a clean checkout on Linux with Git, Rust (tested on 1.98.0), a linker and Python 3.11+ for the proof and port commands. If needed, cache the CLI dependencies once with `cargo fetch --locked` here, never inside an untrusted project.

```sh
scratch=$(mktemp -d)
export CARGO_TARGET_DIR="$scratch/target"
cargo run --offline --locked -- plan tests/fixtures/branches
cargo run --offline --locked -- audit feasibility/rattle/scale --symbol scale::clamp
cargo run --offline --locked -- doctor
cargo run --offline --locked -- record --unit all --work "$scratch/records"
cargo run --offline --locked -- report --work "$scratch/records"
```

The plan is read-only. The demo commands record **Rust only**. For a smaller check without Cargo, `sh feasibility/check-rust.sh` checks 256 rows and rejects six bad recordings. Neither path needs Rattle or a model. The [full demo](M1.md#run-both-proofs-and-every-control) needs the pinned, bootstrapped compiler and Bazel. Run `cargo test --offline --locked`, `python3 -B tests/check-analysis.py "$CARGO_TARGET_DIR/debug/rattle-anything"` and `python3 -B tests/check-demo.py "$CARGO_TARGET_DIR/debug/rattle-anything"` after the quick start to exercise the CLI.

A replay answers “Did these inputs produce the same results?” A proof answers “Does this implementation satisfy this contract under these assumptions?” Changing the cap and its contract to 99 passed its own proof. Replay caught the wrong answer at input 100. That is why the CLI reports these results separately.

The design takes inspiration from [Rust Anything](https://github.com/erkamyaman/rust-anything) and is independent of that project and of Anthropic. [Rattle](https://github.com/anthropics/rattle) is an unaudited research preview. This prototype is for trusted research workloads, not production deployment or verification of untrusted code.

### M10–M12 qualification checks

Run `python3 -B tests/check-qualification.py` on Linux with Python 3.11+ and
OpenSSL 3. The [verification runbook](feasibility/qualification/README.md)
covers the two offline M1 rebuilds, off-host ledger custody, multi-UID `probe.py`
refusal checks, the M11 full-record proof target, isolated host fault drills, and
M12 real-corpus cgroup v2 workload measurements. See the
[production qualification status](ROADMAP.md#production-qualification-proposal).
