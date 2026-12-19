# Feasibility: local source bootstrap and standalone checks pass

**2026-12-19 · [Execution order](ROADMAP.md#first-work-queue) · Rust fixtures `9bc820a`, `8eb8d51` · External fixtures `4489d76`**

The Rust reference matches the policy on every byte. Both AnTT kernels accepted the standalone mathematical specification and the checker rejected a wrong cap. **Neither result verifies the Rattle implementation.** The proof-enabled external build remains the deciding experiment.

| Gate | Result | Evidence |
| --- | --- | --- |
| 01: pinned tools | Trial only | Full pinned tree, exact nightly and musl target, Bazel 9.3.1. RAM below upstream guidance. |
| 02: source bootstrap | Pass | All six stages completed in 8h33m19s. Final two builds byte-identical. Smoke tests in progress. |
| Standalone model | Pass | Both kernels, fresh cache twice. Wrong cap and missing proof rejected. |
| External project configuration | Pass | Both targets analyzed. Omitted target detected. No actions executed. |
| 03 and 03b: external proof, identity and call routes | Blocked | Require compiler and smoke checks. No verified switch. |
| 04 and 08a: exhaustive Rust replay | Pass | Two runs, 256 ordered rows each. All six negative controls rejected. |
| Source, integrity and process pilots | Pass in isolation | Real function replay, sequence faults, changed approvals, process errors and state recovery. |
| Integrated migration | Blocked | No Rattle executable compared. No migration level awarded. |

## Reproduce 04 and 08a

From a checkout of this project, run `time sh feasibility/check-rust.sh`. Tested on Linux with `rustc 1.98.0` and edition 2024, default unoptimized build, warnings denied. Requires a shell, linker, `mktemp`, `sed`, `cat`, `grep` and `rm`. The [script](feasibility/check-rust.sh) compiles into a temporary directory and deletes it on exit. No Cargo packages, network, model or target compiler are needed.

The [reference](feasibility/reference.rs) uses a branch. The [comparator](feasibility/compare.rs) independently checks the exact decimal encoding of `min(input, 100)` for every input from 0 through 255. Each row is `input,result` followed by one LF, with no header or padding. Only after validating the first recording does it compare the second. This prevents two identically broken runs from passing. This comparator is deliberately specific to the byte fixture.

Observed both times: exit 0, empty stderr, 1,828 stdout bytes, SHA-256 `2f1c4d5a64aac9f753060953bfbf84a60c98d50ca151cdc548052644c103b85d`. Boundary rows: `0,0`, `99,99`, `100,100`, `101,100`, `255,100`. A separate calculation of the expected bytes matched both runs.

The six rejected inputs omitted 255, repeated 100, changed the result at 100 to 99, appended an extra corpus, encoded zero with an extra leading digit, and supplied identical wrong recordings. In temporary copies, returning 99 above the threshold failed at 101, bypassing reference validation accepted identical wrong outputs, and bypassing comparison accepted the missing row. The suite caught all three mutations. No test suite existed before this experiment. One positive replay and six negative controls were added, none removed. An integrated run including compilation took 0.285 seconds. This is not a performance benchmark.

## Additional bootstrap-independent experiments

Run from the project root with Python 3.11+, `rustc` and a linker:

```sh
python3 -B feasibility/source/run.py ../rust-anything
python3 -B feasibility/boundary.py
```

- [Source pilot](feasibility/source/README.md): two lexical plans agreed on 97 units in two modules. A digest-pinned header predicate matched nine cases. The analyzer cannot resolve a complete Rust program. It invalidates conservatively and qualifies no switch. The sequence fixture used 22 boundary cases, 64 generated cases and 32 fresh holdouts per candidate. Both faulty counters satisfied the weak bounds but failed the full model, first at lengths 4097 and 4098 respectively.
- [Patch and evidence pilot](feasibility/boundary.py): accepted a known equivalent body edit, rejected changes to the contract, driver, baseline, path or policy, a stale edit and a symlink. Altered model, truncated corpus, forged observation with a matching local digest, and a different executable producing identical bytes all failed against separate in-memory approvals. This is a fixed fixture with an allowlist, not a general patch engine or hardened executor. In a separate Linux mount namespace trial a draft write succeeded while both direct and symlink writes to a read-only approval file failed.
- [Process pilot](feasibility/boundary.rs): Rust only. Exercised arguments, binary stdin, byte-exact stdout, stderr and exit status, timeout, file state across restarts, incompatible version rejection and recovery. Twelve alternating pairs gave medians of 4.026 ms for one row and 5.326 ms for 256 rows under load, including process startup. No Rattle performance or ABI inference. The three Rust probes together took 3.024 s on this run, versus 0.285 s for the original byte suite alone. Two new Rust-side probe groups, none removed.

## Runner and pin

The [pinned build instructions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md) call for 32 GiB for source bootstrap. **Go for a bounded low-memory experiment, not runner qualification.** Linux 7.0.0, x86-64-v3 with AVX2, four logical CPUs, 15.51 GiB RAM, about 7 to 9 GiB available at preflight, over 570 GiB free disk. GCC 13.3, Bash 5.2 and GNU coreutils 9.4. No system swap tuning, replacement compiler or remote runner.

Use fresh private directories on a trusted host. Set `work` to an absolute path outside this repository, isolate HOME, Cargo, rustup, Bazelisk and temporary files, and install Bazelisk on the private PATH as `bazel`. Tested v1.31.0 Linux amd64, SHA-256 `37c6c243a5a0d2cb6a16a74012c108c47ae9eb5c0455251881e66e7f393a4ce1`, with signed Bazel 9.3.1. The [AnTT toolchain](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt/rust-toolchain.toml) selected `nightly-2026-08-15` (`d453bdd8f`). No floating compiler selection.

```bash
set -euo pipefail
: "${work:?set work to a private absolute directory}"
pin=3237c1496bb7566637d2bacf51c67d8c984d4e56
tree=$work/upstream
git init "$tree"
git -C "$tree" fetch --depth=1 https://github.com/anthropics/rattle.git "$pin"
git -C "$tree" checkout --detach FETCH_HEAD
test "$(git -C "$tree" rev-parse HEAD)" = "$pin"
export CARGO_TARGET_DIR=$work/antt-target RUSTC_WRAPPER=''
(cd "$tree/antt"
 rustup target add x86_64-unknown-linux-musl
 cargo fetch --locked
 cargo build -j 2 --offline --locked --release -p antt -p antt-core \
   --config profile.release.lto=false --config profile.release.codegen-units=16)
export PATH=$CARGO_TARGET_DIR/release:$PATH
```

## Standalone model and external configuration

```bash
python3 -B feasibility/rattle/emit.py "$tree" "$work/pilot"
python3 -B feasibility/rattle/check-spec.py "$work/pilot"
python3 -B feasibility/rattle/check-plan.py "$work/pilot"
```

[Generation](feasibility/rattle/emit.py) refuses a different revision, tracked source edits or an existing output directory. It emits a standalone specification and an external Bazel module with a direct-call sentinel and a separate percentage program. No ambient upstream `user.bazelrc` import is needed for this trial. The projects were generated early for **analysis only**. Do not treat them as approved inputs to the later clean build.

[Model check](feasibility/rattle/check-spec.py): `percent n = min n 100` for natural numbers, with unchanged and capped theorems meeting at 100. Both `antt-core` kernels checked 156 items with the `nat` native extension enabled. Five items used native answers. The theorem reports listed no axioms. This trusts AnTT, its native arithmetic and the tools that built it. It says nothing about the lowering, driver or byte implementation. Changing only the definition to 99 produced `TacticRefused` on **both** theorems at `n = 100`, `percent n = 99`. Replacing a proof with a hole also returned 1. A new empty cache restored both passes. The model source SHA-256 was `9f9a07b4353ff25416aa2e77d2ec0f015a5a2f8f6bb1de0e3bf402696c7a5cfe` in both projects. Standalone release build: 25m02s including contention, peak process RSS 4,583,932 KiB. Four cold model checks: 4.59 s.

[Bazel plan check](feasibility/rattle/check-plan.py): `build --nobuild` worked in upstream `tests/outside` and on the two generated targets. The latter took 24.35 s. `aquery` reported one `RattleTheorem`, `RattleVerdict` and `RattlePublish` action per target. Repeating with only the sentinel correctly failed the two-target expectation. The paired queries took 47.27 s. These are planned actions, not successful verdicts. Inspect the exclusions in `library/core` and `library/std` for actual reachability before claiming aggregate coverage.

## Bootstrap trial

From a fresh `rattle/build` in the dedicated tree, launch upstream `./bootstrap.sh` with **no compiler argument**. The script deletes stage directories on startup. Do not rerun over a partial build without considering its recovery path. Give only this trial a private Cargo configuration with two jobs, release `lto = false`, `codegen-units = 16` and `overflow-checks = true`. Keep upstream's required package debug assertions. This profile differs from the normal optimized build. Do not assume artifact identity with a default release.

```bash
(cd "$tree/rattle"
 export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 JOBS=2 JOB_MEMORY=2 RAYON_NUM_THREADS=2
 timeout 16h ./bootstrap.sh)
```

The first eight hours were a time target. The running trial was explicitly extended to a 16-hour ceiling without restarting or increasing its resource limits. It used a transient user service, private network and temporary directory, hidden home, read-only sources and writable private tools and build outputs. CPU affinity two cores, quota 175%, nice 12, memory high 4.5 GiB, hard limit 5.5 GiB, swap limit 3.5 GiB. The reference stage can retry large jobs singly. The monitor reserves 100 GiB free and stops on an hour without output or new artifacts. Do not impose a virtual address-space limit on AnTT. Stage 0 builds a separate musl AnTT. Successful bootstrap requires byte-identical stages 4 and 5. Even then, upstream does **not** prove the compiler itself.

### Observed result

The unmodified pinned script exited 0 in **8h33m19s**. Observed peak cgroup memory was 4,609 MiB, peak swap 3,155 MiB, and the completed `rattle/build` tree occupied 7.3 GiB. Peaks need not coincide. This is evidence for one specific runner, build profile and workload, not a new minimum memory requirement. The standalone checker and upstream checkout are separate from those disk figures.

| Stage | Approximate wall time | Evidence |
| --- | ---: | --- |
| 0 | 21 min | musl AnTT built and sources generated. |
| 1 | 6h48m | Backend theorem check accepted seven declarations without holes. 509 syntax batches, 76 crates, 2,679 MIR batches, then 418 code pieces. One piece exceeded 2 GiB on the parallel pass and succeeded on the upstream serial retry. |
| 2 | 58 min | Full 209-crate compiler with prover and linked image. |
| 3 | 15 min | Development compiler built by Stage 2. |
| 4 and 5 | 12 min combined | Both optimized builds completed. The upstream comparison and a separate recursive diff passed. |

`build/stage4/rattle`, `build/stage5/rattle` and the installed-in-tree `build/rattle` matched SHA-256 `358439cdcbcdf397b0e18b3fbd721932bcc2cd98c2d18a902a64bf4b604cd654`. No global compiler was installed. Stage 1 reported 11 uncompiled functions mapping to ten distinct paths and passed the upstream allowlist check. The reference front end, native extensions, cache, bootstrap script and toolchain are trust assumptions. See [bootstrap trust and stages](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bootstrap/README.md). Neither self-consistency nor the backend proof establishes correctness of the entire compiler.

### What the pinned source already tells us

- The [proof rules](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/proofs.bzl) expose `proved`, `unproved` module exclusions and `axioms`. The [build rules](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/rules.bzl) distinguish a full verdict from code-only output. A quiet build does not itself demonstrate per-symbol coverage. Require the [identity controls](ROADMAP.md#one-decision-one-candidate) on the actual artifact.
- The [guide](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/GUIDE.md) requires `proved = False` when foreign code calls into the program. The [ABI documentation](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/abi/ffi/README.md) describes calling conventions, not a proof for the combined executable. Exclude an in-process Rust caller from verified switching at this pin. Test a separate process first. No process route has passed yet.
- The [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) makes machine, kernel behavior, build and cache assumptions. A CPU feature check or kernel version alone cannot discharge them. Use trusted inputs in an isolated workspace and record the assumptions.

## Smoke and external checks

Before running a candidate, require successful bootstrap, then run the following smoke checks within the [M0 limits](ROADMAP.md#m0-establish-the-real-toolchain):

```bash
cd "$tree/rattle"
diff --recursive --brief build/stage4 build/stage5
sha256sum build/rattle
printf 'hello\n' > "$work/expected"
timeout 45m bazel run //tests/programs/cat < "$work/expected" > "$work/actual"
cmp "$work/expected" "$work/actual"
timeout 45m bazel test //tests/runner/stack:stack_test
```

Stop on any failure. Generate a new external workspace. Require a true sentinel claim, a rejected false claim on the same symbol and a fresh successful full build. Only then probe symbol coverage, identity and process behavior. The standalone model, planned actions and Rust simulations do not replace any of those gates.
