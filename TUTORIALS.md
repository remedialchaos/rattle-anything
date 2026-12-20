# Six local tutorials

Start with setup, then pick a section. Run its blocks in order in the same **Bash** shell, keeping this repository root as the working directory. No agent, service or provider is needed. Light steps inspect or stage files, not proofs. Skip every **Heavy** block for a build-free walkthrough.

## Setup

Use Linux, Git, Python 3.11+ and the `rattle-anything` CLI (either installed in a relocatable prefix or built from this checkout; see [M1](M1.md#quick-start-without-rattle)). Set `cli` to its absolute path if it isn't on `PATH`. CLI runs execute from their digest-verified asset bundle (`revision: "bundle:<sha256>"`) without requiring a live `.git` checkout; direct Python runs inside the source tree still require a clean checkout. Use a private, executable scratch filesystem outside the verified asset bundle and target repositories. Start again with fresh scratch to repeat a tutorial.

```bash
set -euo pipefail
umask 077
cli=${cli:-$(command -v rattle-anything)}
test -x "$cli"
scratch=$(mktemp -d)
printf 'Tutorial files: %s\n' "$scratch"
scale=feasibility/rattle/scale
reject() {
  if "$@"; then echo 'Unexpected success' >&2; return 1; fi
}
field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}
```

`reject` expects a nonzero exit. Check the stated reason before continuing. A missing tool or unrelated error doesn't count.

**Heavy setup, once.** Use a trusted clean checkout and the [pinned, already bootstrapped environment](M1.md#run-both-proofs-and-every-control), including Bazel 9.3.1. Set `TREE` to the absolute upstream root containing `antt/` and `rattle/`. Expect `verified-ready` before proceeding. Run serially. Cold proofs can take tens of minutes and Bazel may fetch dependencies.

```bash
: "${TREE:?export TREE=/absolute/path/to/pinned/upstream}"
export RUSTUP_TOOLCHAIN=nightly-2026-08-15
"$cli" doctor --tree "$TREE" --json
```

**Shared helper for sections 1 and 6.** This prints the review material, not an approval.

```bash
draft_clamp() {
  local dir=$1
  mkdir "$dir"
  port_args=(--work "$dir/exchange" --unit clamp_percent)
  packet="$dir/exchange/clamp_percent/review"
  "$cli" specify "${port_args[@]}" --json > "$dir/draft.json"
  cat "$packet/"{contract,task}.json "$packet/baseline/src/main.rs"
  cat "$packet/example/"{MODULE.bazel,percent/BUILD.bazel,percent/src/main.rt,percent/specs/Lib.antt,percent/proofs/Lib.antt}
  cat "$dir/draft.json"
}
```

## 1. Port one function

The [M3](M3.md) fixture `clamp_percent` maps a byte to `min(x, 100)`. Check that 100 stays 100 and 101 becomes 100.

```bash
fn="$scratch/function"
draft_clamp "$fn"
```

**Failure:** give `port` a well-formed but unrelated review digest. **Recovery:** after checking the reference, contract, examples and build rules, use this draft's actual digest. `--example` copies a hand-written implementation. An empty diff confirms the copy, not its correctness.

```bash
reject "$cli" port "${port_args[@]}" --review "$(printf '%064d' 0)" --example
"$cli" port "${port_args[@]}" --review "$(field "$fn/draft.json" review)" --example
diff -ru "$packet/example" "$fn/exchange/clamp_percent/candidate"
```

**Heavy: prove and replay.** Look for both a checked pure function and 256 matching Rust comparisons. The I/O driver isn't proved total.

```bash
"$cli" prove --candidate --work "$fn/exchange" --unit clamp_percent --tree "$TREE"
"$cli" report --candidate --work "$fn/exchange" --unit clamp_percent
```

## 2. Strengthen a module with callers

Use the supported [M4 library](M4.md) and its observer, not a general module translator. The old bound permits returning 0 for input 1. **Failure:** restricting callers to inputs through 80 excludes `scale::maximum`'s 255. **Recovery:** keep all bytes legal and add the exact result clause instead. Inspect the proposed diff and the callers, including `observer::reading`.

```bash
mod="$scratch/module"
mkdir "$mod"
cp -R "$scale" "$mod/input"
"$cli" audit "$mod/input" --symbol scale::clamp
reject "$cli" strengthen "$mod/input" --max-input 80
"$cli" strengthen "$mod/input"
```

**Heavy: check both versions.** Inspect `native-*/proposal.patch` and `decision.json` under the work directory. The revision is separate from the input. These native checks use mathematical examples, not Rust replay.

```bash
"$cli" strengthen "$mod/input" --tree "$TREE" --work "$mod/check"
```

## 3. Rehearse a whole CLI switch

[M6](M6.md) supports one pinned GNU coreutils 9.4 `uniq` caller profile, not arbitrary CLIs or all GNU options. Keep `/usr/bin/uniq` as the reference. **Failure:** assume adjacent `alpha` and `ALPHA` collapse by default. `cmp` should differ. **Recovery:** request ASCII case folding with `-i` in the C locale. The second comparison should be silent.

```bash
app="$scratch/uniq"
mkdir "$app"
printf 'alpha\nALPHA\nbeta\n' > "$app/input"
printf 'alpha\nbeta\n' > "$app/expected"
LC_ALL=C /usr/bin/uniq "$app/input" > "$app/plain"
reject cmp "$app/expected" "$app/plain"
LC_ALL=C /usr/bin/uniq -i "$app/input" > "$app/folded"
cmp "$app/expected" "$app/folded"
test "$(sha256sum /usr/bin/uniq | cut -d' ' -f1)" = "$(field feasibility/app/contract.json sha256)"
```

A digest mismatch means stop, not edit the pin. **Heavy: prove, compare and roll back.** Also requires Linux x86-64, static Rust linking, GNU readelf and Bubblewrap with user namespaces and `--argv0`. The `negative` stage deliberately folds by 31 instead of 32. Its wrapper must succeed with a **rejected** build (`returns-clause-letter`). Keep that receipt, then build the correct `app` from unchanged sources. Only the latter can be switched in.

```bash
trial_args=(--tree "$TREE" --work "$app/check")
for stage in core negative app; do
  python3 -B feasibility/app/build.py --tree "$TREE" --work "$app/check" \
    --stage "$stage" | tee "$app/$stage.log"
  folder=$(head -n 1 "$app/$stage.log")
  trial_args+=("--$stage" "$(field "$folder/build.json" run)")
done
python3 -B feasibility/app/trial.py "${trial_args[@]}"
python3 -B feasibility/app/trial.py "${trial_args[@]}" --rehearse
```

Expect `planned`, then `rehearsed` with two cycles ending on `original`. Inspect each printed `report.json` for 65 candidate matches per pass, zero fallbacks and matching rollback cases. A noisy or failed benchmark blocks the switch. Only a disposable caller changes. The proofs cover core properties, not process equivalence.

## 4. Repair a failed proof

**Failure:** remove proof automation from a copy, keeping the bound. Strengthening must refuse this broken starting point. **Recovery:** ask `repair` for a diagnosis. Without the verifier this is only a proposal. For a light manual fix, restore exactly the original tactic in a second copy and compare the trees.

```bash
fix="$scratch/repair"
mkdir "$fix"
cp -R "$scale" "$fix/broken"
tactic=scale/proofs/Lib.antt
printf '%s\n' '-- Missing automation' > "$fix/broken/$tactic"
reject "$cli" strengthen "$fix/broken"
"$cli" repair "$fix/broken"
cp -R "$fix/broken" "$fix/restored"
cp "$scale/$tactic" "$fix/restored/$tactic"
diff -ru "$scale" "$fix/restored"
```

**Heavy: reproduce and repair the actual obligation.** Pass the still-broken copy. Expect `returns-clause-bound` in the original, then a passing proof and examples after restoring only the default tactic. Inspect the patch before adopting any change. Missing tools are not a theorem failure.

```bash
"$cli" repair "$fix/broken" --tree "$TREE" --work "$fix/check"
cat "$fix/check"/native-*/proposal.patch
diff -ru "$fix/restored" "$fix/check"/native-*/project
```

## 5. Create a new project

Start from the `byte-clamp-v1` requirements, not free-form prose. **Failure:** declare that 81 should stay 81 despite a limit of 80. Generation must reject the contradiction without creating a project. **Recovery:** use the original requirements, where 81 → 80 is an example and 81 → 81 is a counterexample. Audit the generated library and observer.

```bash
new="$scratch/new"
mkdir "$new"
req="$scale/requirements.json"
sed 's/\[81, 80\]/[81, 81]/' "$req" > "$new/bad.json"
reject "$cli" new "$new/project" --requirements "$new/bad.json"
test ! -e "$new/project"
"$cli" new "$new/project" --requirements "$req"
"$cli" audit "$new/project" --symbol scale::clamp
cat "$new/project/scale/src/lib.rt"
```

**Heavy: check the generated project.** Use `audit` on the existing directory rather than generating over it. Expect the exact guarantee, proof and all byte examples, with legacy comparison not applicable.

```bash
"$cli" audit "$new/project" --tree "$TREE" --work "$new/check"
```

## 6. Connect a custom agent without a provider

Use the shared helper in setup to create a separate exchange. Review the printed material before running the next block.

```bash
agent="$scratch/agent"
draft_clamp "$agent"
```

Omitting `--example` leaves a placeholder. This deterministic local [M5 adapter](M5.md) reads a JSON task on stdin and prints only `run`, `base` and complete replacement `files`. Inspect the preview before sharing it. `--send --exec` runs trusted code, not a sandbox. No model is called.

```bash
"$cli" port "${port_args[@]}" --review "$(field "$agent/draft.json" review)"
"$cli" assist "${port_args[@]}" > "$agent/task.json"
run=$(field "$agent/task.json" run)
proposal=("${port_args[@]}" --run "$run")
python3 -m json.tool "$agent/task.json"
cat > "$agent/propose.py" <<'PY'
import json, sys
task = json.load(sys.stdin)
key = 'percent/src/main.rt'
source = task['files'][key]
marker = '// TODO: supply the pure body'
if source.count(marker) != 1:
    raise SystemExit('unexpected scaffold')
body = 'if x > 100 { 100 } else { x }'
base = '0' * 64 if sys.argv[1] == 'stale' else task['base']
print(json.dumps(dict(run=task['run'], base=base, files={key: source.replace(marker, body)})))
PY
```

**Failure:** send a stale base digest. **Recovery:** return the preview's actual base for the same still-unused run. Check the local adapter output against the reviewed source before submitting it. A successful proposal occupies the ID. Read its diff and `approval_digest`. `proof: not_run` is expected.

```bash
adapter=(--send --exec "$(command -v python3)" -I -B "$agent/propose.py")
reject "$cli" assist "${proposal[@]}" "${adapter[@]}" stale
python3 -I -B "$agent/propose.py" current < "$agent/task.json" > "$agent/patch.json"
python3 -c 'import json,sys; sys.stdout.write(json.load(sys.stdin)["files"]["percent/src/main.rt"])' \
  < "$agent/patch.json" | cmp - "$packet/example/percent/src/main.rt"
```

Submit **once**. To use just the file instead of launching the adapter again, replace the first command with `"$cli" assist "${proposal[@]}" --patch "$agent/patch.json"`.

```bash
"$cli" assist "${proposal[@]}" "${adapter[@]}" current
"$cli" assist "${proposal[@]}" > "$agent/review.json"
python3 -m json.tool "$agent/review.json"
```

**Heavy: operator only.** After independent review, set the shell variable `accept` to the exact approval digest. Recheck in a private root inaccessible to the proposer (a sibling directory alone cannot isolate a hostile same-user program). Compare the fresh result to the report. Neither a proposal nor a passing check authorizes deployment.

```bash
: "${accept:?set accept to the independently reviewed approval_digest}"
"$cli" recheck "${proposal[@]}" --accept "$accept" --tree "$TREE" \
  --private "$agent/private" > "$agent/result.json"
"$cli" report --candidate --work "$agent/private/assisted-$run" \
  --unit clamp_percent --json > "$agent/report.json"
cmp "$agent/result.json" "$agent/report.json"
python3 -m json.tool "$agent/report.json"
```
