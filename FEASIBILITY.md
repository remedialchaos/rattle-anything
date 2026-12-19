# Feasibility decision: Rust checks pass, Rattle bootstrap blocked

**2026-12-19 · Fixture revision `9bc820a` · [Execution order](ROADMAP.md#first-work-queue)**

Proceed with the source-side experiment. **Do not bootstrap on either available runner.** No Rattle code was compiled or run. There is no proof verdict, migration level or qualified switching mechanism yet.

| Gate | Result | Evidence |
| --- | --- | --- |
| 01: pin and qualify a runner | Blocked | Upstream revision confirmed. The x86-64 host has 15.51 GiB RAM and no Bazel. The alternative host is Linux aarch64. |
| 02: bootstrap and smoke checks | Not run | Requires a qualified x86-64 Linux runner. |
| 03 and 03b: external proof, identity and call routes | Not run | The proof settings and foreign-caller restriction were inspected in source only. |
| 04: exhaustive Rust reference | Pass | Two independent executions emitted the same 256 ordered rows and matched the mathematical reference. |
| 08a: strict comparison | Pass | All six negative controls were rejected. Deliberately broken comparator and reference variants failed. |
| 05 onward: integrated migration | Blocked | Requires 03b as well as 08a. No candidate binary exists. |

## Reproduce 04 and 08a

From a checkout of this project, run `time sh feasibility/check-rust.sh`. Tested on Linux with `rustc 1.98.0` and edition 2024, default unoptimized build, warnings denied. Requires a shell, linker, `mktemp`, `sed`, `cat`, `grep` and `rm`. The [script](feasibility/check-rust.sh) compiles into a temporary directory and deletes it on exit. No Cargo packages, network, model or target compiler are needed.

The [reference](feasibility/reference.rs) uses a branch. The [comparator](feasibility/compare.rs) independently checks the exact decimal encoding of `min(input, 100)` for every input from 0 through 255. Each row is `input,result` followed by one LF, with no header or padding. Only after validating the first recording does it compare the second. This prevents two identically broken runs from passing. This comparator is deliberately specific to the byte fixture.

Observed both times: exit 0, empty stderr, 1,828 stdout bytes, SHA-256 `2f1c4d5a64aac9f753060953bfbf84a60c98d50ca151cdc548052644c103b85d`. Boundary rows: `0,0`, `99,99`, `100,100`, `101,100`, `255,100`. A separate calculation of the expected bytes matched both runs.

The six rejected inputs omitted 255, repeated 100, changed the result at 100 to 99, appended an extra corpus, encoded zero with an extra leading digit, and supplied identical wrong recordings. In temporary copies, returning 99 above the threshold failed at 101, bypassing reference validation accepted identical wrong outputs, and bypassing comparison accepted the missing row. The suite caught all three mutations. No test suite existed before this experiment. One positive replay and six negative controls were added, none removed. An integrated run including compilation took 0.285 seconds. This is not a performance benchmark.

## Why bootstrap stopped

The [pinned build instructions](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md) call for 32 GiB for source bootstrap. Local preflight found four logical CPUs, Linux 7.0 on x86-64, AVX2 and x86-64-v3 support, approximately 8.5 GiB available RAM and 588 GiB free storage. GCC 13.3, Bash 5.2, coreutils 9.4 and rustup are available. No `bazel`, `bazelisk` or `rattle` on PATH. The [AnTT toolchain](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt/rust-toolchain.toml) pins `nightly-2026-08-15`, not a floating nightly. Neither extra swap nor proof skipping qualifies the machine. No tools or services were installed.

### What the pinned source already tells us

- The [proof rules](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/proofs.bzl) expose `proved`, `unproved` module exclusions and `axioms`. The [build rules](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/bazel/rules.bzl) distinguish a full verdict from code-only output. A quiet build does not itself demonstrate per-symbol coverage. Require the [identity controls](ROADMAP.md#one-decision-one-candidate) on the actual artifact.
- The [guide](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/GUIDE.md) requires `proved = False` when foreign code calls into the program. The [ABI documentation](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/abi/ffi/README.md) describes calling conventions, not a proof for the combined executable. Exclude an in-process Rust caller from verified switching at this pin. Test a separate process first. No process route has passed yet.
- The [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) makes machine, kernel behavior, build and cache assumptions. A CPU feature check or kernel version alone cannot discharge them. Use trusted inputs in an isolated workspace and record the assumptions.

## Resume at 01, then 02

On a trusted x86-64-v3 Linux build host, confirm at least 32 GiB of memory available to the build, adequate disk for the checkout and build, working network for provisioning, GCC, rustup, Bash, GNU coreutils and Bazelisk as `bazel` with the pinned [Bazel 9.3.1](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/.bazelversion). Check container limits, not only host totals. Use the [M0 limits](ROADMAP.md#m0-establish-the-real-toolchain). Record runner and tool versions before a go decision.

The following recipe is **pending**, not a record of commands completed. Use a fresh private directory, isolated caches and no inherited credentials. The bootstrap replaces its own build stages. Provision rustup targets only in the dedicated runner environment.

```bash
set -euo pipefail
pin=3237c1496bb7566637d2bacf51c67d8c984d4e56
git init upstream
cd upstream
git fetch --depth=1 https://github.com/anthropics/rattle.git "$pin"
git checkout --detach FETCH_HEAD
test "$(git rev-parse HEAD)" = "$pin"
(cd antt && rustup target add x86_64-unknown-linux-musl)
cd rattle
timeout 8h ./bootstrap.sh
sha256sum build/rattle
printf 'hello\n' > ../expected
timeout 45m bazel run //tests/programs/cat < ../expected > ../actual
cmp ../expected ../actual
timeout 45m bazel test //tests/runner/stack:stack_test
```

Stop on a failed command. Keep a log with elapsed time, peak memory, compiler digest and test results. Enforce the overall probe budget independently of the per-command ceilings. Then build a **new** minimal external module using the [outside example](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/outside), updating both the module override and `.bazelrc` import. A configuration-only build is not proof evidence. Require a true claim, a rejected false claim on the same symbol and a fresh successful rebuild before the identity and process probes. Keep the integrated port blocked until those results are recorded.
