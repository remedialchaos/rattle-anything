# M10–M12: local verification, not release authority

Run from the repository root. Python 3.11+, OpenSSL 3, Linux x86-64 with
procfs, Git, Rust 1.98, a linker and the [pinned bootstrap](../../FEASIBILITY.md)
are required. Use a private scratch volume outside both trees. No commands
here publish anything. Leave the normal CLI on Rust. The original M8 target
and its research image are deliberately unchanged.

## M10: two local rebuilds

Use the original private bootstrap layout (`TOOLS` contains `upstream`,
`bin/bazel`, `home`, `bazelisk` and `env.sh`). `LOCK` is the offline
`external/MODULE.bazel.lock` from the M9 full demo on that tree. Its registry
entries are needed even when downloads have been cached. Supply a reviewed
fixture revision, not an unsigned branch name. Run the following from a clean
checkout containing the scripts. `rehearse.sh` requires Bubblewrap and the
original cached dependencies. Budget one hour per run, with no network.

```bash
set -eu
umask 077
export TOOLS LOCK REVISION
bash feasibility/qualification/rehearse.sh
# For two already built work roots, with a private persistent tombstone folder:
python3 -B feasibility/qualification/reproduce.py "$A" "$B" "$RETIRED"
python3 -B tests/check-reconstruction.py "$A"
python3 -B tests/check-ledger.py "$A" "$B" "$RETIRED"
```

This is for **trusted public fixtures only**. The local sandbox has a
read-only host view and writable tool caches. It is not a credential boundary.
Never mount an approval key, verifier state or private workload inside it.
Reconstruction runs only the fixed candidate digests, compiles the reference
again, checks canonical public output and generates 32 new cases per sequence
image. Private inputs and seed exist only in memory. Keep the `used-*`
tombstones across failures. The control changes output 100 and recomputes the
recording, local decision and pointer hashes. A stale pointer error is not a
successful forgery control. The proof and control summaries are not themselves
independent evidence: operators must obtain them from their protected builds.

`probe.py CONFIG` is a refusal probe, not an isolation mechanism. Run it as
each actual build and proposer UID with a JSON object containing numeric `uid`
and absolute paths under `approval`, `verifier`, `cache`, `receipt`, `seed`,
`credentials`. Use nonsecret, identically protected canaries. An inaccessible
parent is inconclusive, not proof. Review capabilities, mounts, network,
resource quotas, logs and administrator access separately.

`authority.Ledger` is for a separate operator process with exclusive custody
of a private SQLite file, independent public keys and trusted time. Call
`start(manifest_bytes)` **before** any build. Supply frozen, externally
reviewed manifest bytes binding every item in the roadmap decision rules.
Sign canonical ASCII JSON (sorted keys, no whitespace) with detached OpenSSL
SHA-256 signatures. Each envelope is `(raw_bytes, signature_path)`. Both have
`role` (`approval` or `receipt`), `release` (SHA-256 of manifest), `attempt`
(returned nonce), `issued` and `expires` (Unix seconds). Approval adds
`byte_image` and `sequence_image`. Receipt adds `approval` (SHA-256 of the
approval bytes) and `runs` (the reconstructed pair). Never automate signing
of local files. `publish` checks both signatures and atomically stores them
with the batch tombstones. `read` rechecks the latest attempt only. `revoke`
takes the raw signed document. Any error is a refusal. Start a new attempt
with fresh approval and batches after revocation, interruption or drift. Back
up the whole ledger including tombstones. Restoring a stale DB is unsafe.
The test uses throwaway keys, not independent identities.

## M11: record proof and fault drills

```bash
# Set WORK to a private 0700 directory. Reuse a provisioned cache, not a live build.
( . "$TOOLS/env.sh"
  python3 -B feasibility/qualification/record.py --work "$WORK" --tree "$TOOLS/upstream" )
# RECORD is the printed record-... directory. REF is a trusted M7 release CLI.
# Use the host Rust environment with locked Cargo dependencies available offline.
python3 -B feasibility/qualification/decision.py "$RECORD"
python3 -B feasibility/qualification/host.py "$REF" "$RECORD/final.bin" "$NEW_SCRATCH"
# After host.py passes the 84 Rust snapshot cases, record host replay completion:
python3 -B feasibility/qualification/decision.py --recorded "$RECORD"
```

The single target contains one total function, `different`, and an unproved
`main`. For equal-length slices the suffix lengths stay equal, and suffix
equality is equivalent to original equality. Initially the whole slices remain.
Each iteration either returns true on a mismatch or consumes equal heads,
strictly decreasing the length of `left`. Empty suffixes imply equality. This
covers all 64 positions without an accumulator to reset. The theorem is about
slice contents, not reading, splitting, ordering, process behavior, allocation,
compiler correctness, Rust graph traversal or the caller. Those are tested.
`main` reads stdin in 128-byte records (64-byte old digest + 64-byte new digest),
emits one `0`/`1` byte per record to stdout, exits `2` with no stdout on any
non-multiple-of-128 truncation, and exits `1` on stdin/stdout I/O errors.
`difference/src/main.rt` is kept byte-identical to its pinned proof digest.

`record.py` pins the complete four-file input, proof rule, auto tactic,
compiler and verdict. It requires named `different` obligations for the false
claim, constant measure, missing invariant, skipped ends and lost mismatch.
Timeout or a parse error fails the run. The build gate checks theorem presence,
no verdict axioms, and byte identity of executable and verdict. Source controls
reject changed driver, missing symbol, reset leak, skipped proof and weakened
contract before build. `host.py` patches **only copies** under a new scratch
root. Never install those hosts. The disabled-reference and malformed/timeout
hosts are intentionally defective. The release comparison uses `candidate/`.

`checks.evaluate` takes a requested integer level and operator-established
facts. Missing or non-true facts block that requested level. It cannot infer
independent coverage, kernel trust or review from a successful build. The
proof maintainer must track the pinned compiler, AnTT kernels, upstream std/core,
Bazel, host ABI and known defects. A domain reviewer must approve the theorem,
caller preconditions and exclusions. Withdraw decisions when any pin, import,
policy, build rule or assumption changes.

## M12: private replay, recovery and samples

```bash
CLI=$NEW_SCRATCH/candidate/rattle-anything
python3 -B feasibility/qualification/workload.py "$REF" "$CLI"
python3 -B tests/check-plan-budgets.py "$CLI" "$CGROUP" "$NEW_RAW_DIR"
python3 -B feasibility/qualification/pilot.py "$REF" "$CLI" "$MANIFEST" \
    "$NEW_PRIVATE_OUTPUT" "$CGROUP" --freeze "$EXPECTED_SHA256"
```

Use a delegated, writable cgroup v2 parent with memory accounting. Each plan
enters its own group before exec. Only that group is measured and removed.
No global cache flush or resource-limit edit. The synthetic test uses 9, 129
and 1024 units. It never counts toward historical coverage. Each cell alternates
100 pairs. Cold means fresh package copies, warm means reused inputs. Both
start new CLI processes. Raw files retain order, full-plan nanoseconds and
peak bytes. The M11 wire report separately times worker round trips. Reject
noisy samples rather than trimming. Repeat under controlled load. Do not
substitute a Python process high-water mark or claim OS-cold measurements.

Before tuning, an independent custodian freezes a **private** JSON manifest
and its SHA-256. Include `caller`, `owner`, `permissions`, `retention`,
`platform`, `deadline_ns`, `reference` and `candidate` (release CLI SHA-256),
`sizes` (increasing positive `small`, `typical`, `maximum` counts) and `pairs`.
Each pair at index i has a numbered sibling directory `i/` containing only
`old.json` and the after `package/`. Supply `files` from `workload.inventory`
on that directory, `package`, `before`, `after` (snapshot revision strings),
`date` (ISO date), booleans `real` and `held_out`, optional `features` and
`class` from `workload.CLASSES`. Mark exactly one row per size `benchmark`.
Malformed controls must be synthetic. Keep the corpus on a private immutable
mount, never in Git. The harness checks contents and classifications but cannot
establish provenance, permissions, unseen status or target machine identity.
The owner must attest these. No production routing is implemented. Repeat the
full approved corpus after rollback on the independently administered target.

## Local results, December 19, 2026 (US Central)

Base `75b7f60`. Two separate offline fixture workspaces took 2575.478 and
1537.617 seconds. Both passed two proofs, 256 byte cases, 86 public and 32
fresh sequence cases, the overlong refusal and 22 controls. Images were
identical across runs, original retired batches distinct. Re-observation,
rehashing a forged public case, two throwaway signing generations and revocation
were tested. This used one administrative identity and shared tool caches.

The new target reproduced theorem `f17b8b87…` and worker `f417feb5…` at two
build paths. All six theorem mutations reached the named goals. Ten source,
policy or image controls rejected. The worker passed 16,384 position/value
probes, reset sentinels, 576 edge rows, 4,096 seeded and 8,193 multi-batch
rows and 15 truncations. The pinned research host passed 84 snapshot cases,
the disabled-reference control, missing/swapped workers, malformed response,
timeout and two private rollback cycles with 81 fixture replays each. Independent
trust and review remain missing. No release is approved.

**Synthetic measurements are inconclusive.** Two complete 600-pair runs
retained all samples. With compiler load, typical warm Rust MAD/median was
22.63%. Repeating on CPUs 2 and 3 after the builds, typical cold Rust and
candidate dispersion reached 25.60% and 27.66%. The threshold is 20%. Do not
combine passing cells from different runs. Maximum warm throughput was 93.7%
and 94.9% of Rust respectively, not evidence of real traffic performance.
Stop here until controlled hardware and a frozen, authorized workload exist.
