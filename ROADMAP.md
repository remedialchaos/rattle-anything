# Rattle Anything execution roadmap

**Revised 2026-12-20 · [M0 pilot passed](FEASIBILITY.md) · [M1 local tutorial passed](M1.md#measured-result) · [M2 static analysis passed](M2.md#acceptance-results) · [M3 local repair passed](M3.md#local-acceptance) · [M4 native projects passed locally](M4.md#local-acceptance) · [M5 assistance passed locally](M5.md#local-acceptance) · [M6 process rehearsal passed locally](M6.md#local-acceptance) · [M7 Python boundary passed locally](M7.md#local-acceptance) · [M8 partial self-migration passed locally](M8.md#local-acceptance) · [M9 research candidate](M9.md) · [M10–M12 verified & CLI 0.1.0 cutover](#production-qualification-proposal) · [M14 general scaffolding passed locally](#m14-general-rust-to-rattle-scaffolding)**

The [CLI tutorial](M1.md) now demonstrates both hand-written ports, full checks, replay, intentional failures and repair. Its decisions are exploratory, not approvals. The [M2 adapter](M2.md) inventories Rust source, plans work across calls and cycles, computes impact and emits typed reference drivers. The [M3 manual exchange](M3.md) drafts specifications for three known Rust units, restricts edits and resumes a native proof repair. The [M4 native workflow](M4.md) builds a new library, audits existing code and checks narrowly scoped changes on copies. The [M5 workflow](M5.md) accepts proposals from a person, agent or local MCP client and independently checks the frozen edit. The [M6 rehearsal](M6.md) switches a private process caller twice and checks rollback against candidate-written state. The [M7 adapter kit](M7.md) demonstrates a pinned CPython function through the same proof engine. The [M8 research build](M8.md) compares snapshot digests in Rattle and retains explicit Rust rollback. The [M9 source candidate](M9.md) packages those workflows with versioned interfaces and a read-only M8 importer. Independently protected approvals and production switching remain open.

[First experiment](#first-experiment) · [Evidence policy](#evidence-policy) · [Engine](#engine) · [Milestones](#milestones) · [M10–M13 production cutover](#production-qualification-proposal) · [Post-0.1.0 roadmap (M14–M19)](#post-010-roadmap-m14m19) · [Post-0.2.0 roadmap (M20–M28)](#post-020-roadmap-m20m28-and-tier-3-horizon) · [First work queue](#first-work-queue) · [Release checks](#release-checks) · [Sources](#sources)

## Scope and sequencing

Build an independent Rust CLI with a language-neutral core. Use it to migrate its own suitable components to Rattle over time. The same engine should serve a human at a terminal, an agent following a skill, and an MCP client. Models propose edits. Local tools decide whether a candidate passes.

Three workflows share the verifier:

- **Migrate:** inventory an existing program, observe its behavior, port a bounded unit, prove selected properties, compare, measure, and switch callers reversibly.
- **Strengthen:** import existing Rattle, identify assumptions and unproved paths, add specifications or resolve proof failures without changing the public contract behind the user's back.
- **Create:** start with examples and an explicit specification, generate a new Rattle project, and check its implementation. Never invent a legacy baseline.

| Delivery point | Required milestones | What a user can demonstrate |
| --- | --- | --- |
| Feasibility | M0 | Build and break a real proof outside the compiler repository. |
| First useful CLI | M1 | Reproduce a full Rust-to-Rattle comparison without a model. |
| Rust migration alpha | M2, M3 | Plan a module, port it, diagnose a failed proof, resume and report. |
| Assisted engineering preview | M4, M5 | Use the same checks for existing code, a new project and agent-proposed changes. |
| Application preview | M6 | Migrate a small CLI, roll back, then run the replacement without its original runtime. |
| Broader adoption | M7, M8 | Qualify more source languages and migrate part of this tool itself. |
| Stable interface | M9 | Reproduce results from a clean checkout, document support limits and upgrade safely. |

**Order:** Run the Rust recording and comparator independently of M0. The integrated path is M0 → M1 → M2 → M3. After M3, work on M4, M5 and M6 can proceed independently against the same evidence format. M7 can start with the M2 adapter interface but cannot claim application support before M6. M8 needs M3 and the M6 rollback path. M9 is a release decision, not a deadline. Estimate later work from measured bootstrap time, proof effort and blockers after M1 and M3.

**Not in the first release:** arbitrary Cargo projects, automatic translation of unsafe code, universal semantic equivalence, new compiler backends, live production traffic, or model-written proofs accepted on trust. Unsupported constructs must produce actionable findings, not stubs that return plausible results.

## First experiment

Use a new, independently written Rust function `clamp_percent(x: u8) -> u8`. It returns `x` through 100 and returns 100 above it. This is small enough to inspect and has a boundary where two kinds of evidence can disagree.

1. Write the Rust reference and a runner that emits one ordered result for every input from 0 through 255. Run twice and require identical records. Save the source revision, build profile and exact inputs.
2. State the desired behavior independently: for every byte, the result is the lesser of the input and 100. No extra preconditions. Review whether the reference actually implements this policy before encoding it in AnTT.
3. Write the Rattle function in `src/`, its mathematical definition in `specs/`, and proof in `proofs/`. Require `#[total]` on the pure function. Keep the input/output driver outside that claim. Have the driver enumerate the same 256 inputs in one process.
4. Build the full target with proofs enabled. Match each result by input, reject missing, duplicate or extra rows, and check the process exit status. A matching count alone is insufficient.
5. Run the following negative controls in separate workspaces. Restore the good candidate and reproduce the passing report from a fresh build.

| Intentional change | Expected observation | What it protects |
| --- | --- | --- |
| Change the cap to 99, keep the contract | The proof fails. A separate, hand-altered output fixture reports `100 → expected 100, got 99`. | A real error is visible through both mechanisms without running an unproved binary. |
| Change the cap to 99 **and** prove a matching new contract | The new proof can pass, but replay fails and contract drift blocks promotion. | A proof of the wrong requirement cannot approve a port. |
| Redirect the driver to a second implementation with equal outputs, or omit the requested module | Reject both builds for missing linkage to the selected checked function, regardless of replay. | The proof and replay must be about the same code. |
| Change only the imported definition of the cap, then reprove | Invalidate review even if the contract text is unchanged and comparison has not run. | Approval covers meaning, not just the top-level clause. |
| Omit input 255 or duplicate 100 in the output | The comparison rejects the evidence even if every received value is correct. | Missing observations never count as matches. |
| Enable proof skipping or introduce an undeclared assumption | The policy rejects the result even if the build command succeeds. | A successful process exit is not a verification verdict. |

**What success means:** exhaustive observed agreement on one finite input domain, plus a checked contract for one Rattle function under stated assumptions. It is not a proof of the Rust compiler, the runner, or the general translation process.

### Companion experiment: a proof that matters

Do not assume a proof can be removed from a byte comparison. Probe what the pinned compiler discharges automatically. Before M1 passes, add a second fixture: count nonzero bytes in a bounded sequence. Use a model independent of the loop, a prefix-count invariant and a decreasing remaining-length measure. Support lengths through at least 4098, including empty, all-zero, all-nonzero and mixed inputs. This domain needs sampling.

1. Demonstrate a passing full build. Remove the essential invariant, then independently break the decreasing measure from the good version. Require distinct failures at the intended functional and termination obligations, not syntax errors. If either proof is automatic, select a loop that demonstrably needs that obligation. A missing manual proof alone is never a failure criterion.
2. Mutate the implementation to return zero past length 4096. A weak result-bounds property can still hold. Reject that specification as partial, require the full count specification to reject the mutant, and test lengths 4097 and 4098 in separate comparison fixtures. Never execute a proof-skipped mutant to manufacture evidence.
3. Rebuild the good version cleanly. Keep the loop verdict separate from the exhaustive byte result. A passing byte exercise alone qualifies only recording and comparison, not proof repair or sampled migration.

## Evidence policy

Store the requested target and observed facts separately. The following levels are **project policy presets**, not language features. Each migration level includes the earlier requirements. A stronger individual fact can exist without all the lower levels passing. Report it separately rather than rounding up.

| Level | Target | Minimum evidence for a migration |
| --- | --- | --- |
| L0 | Build | Candidate builds. Label any proof-skipped artifact unproved and ineligible for promotion. |
| L1 | Replay | All required recorded and fresh cases match under a versioned comparison policy. Exhaustive domains need no extra sampling. Zero missing cases. No safety claim from replay. |
| L2 | Verified safety | L1 plus full proof-enabled build covering the selected unit and required dependencies, with trust checks passed. |
| L3 | No panic | L2 plus a checked no-panic guarantee for the selected scope. No claim of termination. |
| L4 | Functional | L3 plus a reviewed, domain-complete behavioral contract for every selected function on return. Partial properties do not qualify. |
| L5 | Total | L4 plus checked totality for the selected pure computation, under documented execution assumptions. |

**Default:** request L2 for migrations, recommend L4 for pure library APIs and L5 for bounded computations. Resolve project → module → function overrides before building. Show every effective target in the plan. A failed L5 run stays failed at L5 even if useful L2 evidence exists. An explicit policy change creates a new decision and a new run, never a relabeled old result.

- For greenfield or existing Rattle without an original, set legacy comparison to `not_applicable` with a reason. Require independent examples or property checks. Report specific proof properties, not a fictional migration level.
- Separate observable behavior, build verification, no-panic, functional postconditions, termination, trust assumptions and performance. `pass`, `fail`, `blocked`, `not_run`, `stale` and `not_applicable` have distinct meanings. Only demonstrated required passes qualify.
- No single project-wide “verified” badge. Count named units meeting their own targets over **all planned units**, including unsupported ones. Also show cases matched/required, changed contracts, uncovered exports, unresolved proof goals, ignored paths, fallbacks and foreign calls.
- Default to no added axioms, no omitted modules, no proof-skipping flags, and no foreign calls in the fully verified path. Report the upstream trusted base separately. Record exceptions by scope, reason and revision as conditional results, not ordinary passes.
- Totality is inappropriate for an I/O shell. Prove the computation, exercise the shell through external observations, and identify precisely where the proof ends. Resource exhaustion and the upstream machine assumptions remain limitations.

### What counts as a match

- **Domain and completeness.** Compare the reference's accepted inputs and failures with the proposed preconditions. A narrower input domain needs enforced guards at every unproved caller and specified behavior for excluded values. Unknown callers or a parser that accepts only 1023 bytes behind an unchecked 2000-byte input path block L4 and L5. A postcondition must determine the observable result and effects, or state the exact freedom a reviewer accepted. Ordered output alone cannot qualify a sort: require preservation of multiplicities, and stability if promised. The full specification must reject a duplicate-dropping mutant independently of replay.
- **Deviations.** A faithful panic may pass replay but cannot earn no-panic for that input. A panic changed to an error fails L1 unless a separately reviewed mapping pins the input class, original panic, expected error, rationale and revision. Require the new outcome exactly. Report both counts and label the result, for example “L4 with approved deviation”, never exact L4. A stale, absent or overbroad mapping fails. The new contract must cover that error path.
- **Sampled replay.** Before porting, freeze the generator version, coverage classes, boundary witnesses, case budget and seeded faults. For the sequence pilot require at least 64 generated cases in addition to mandatory boundaries and a private holdout batch of at least 32. Include the length transition and a hidden nearby variant. A three-case suite fails before replay. For new adapters justify and pin their own minimums. Report fault detection counts and missed faults, not a probability of correctness.
- **Freshness.** Keep holdout seeds and expected results outside the repairer's view. Freeze the candidate first. Retire a disclosed batch into regression history and regenerate from an independent private seed on every repair. A patch hard-coded to 4097 must face the reserved 4098 case plus fresh examples. Reject reused or underfilled batches. Repeatability for the verifier does not imply visibility to the repairer.

### Example decision

```text
unit: limits::clamp_percent       requested: L5
behavior: FAIL                    156 mismatches / 256 required
first difference: input 100       expected 100, observed 99
candidate contract: PASS          cap = 99, total
reviewed contract: CHANGED        cap = 100
promotion: BLOCKED                restore the reviewed cap and rerun
```

This is a proposed diagnostic for the second negative control. A developer can tell whether to change code, reconsider the specification, or investigate the recording. A changed requirement belongs in a separate reviewed change, not a normalization rule added to make a test pass.

## Engine

Start with one Rust package and small internal modules. Split crates only when a second consumer needs a stable boundary. Use upstream Rattle, Bazel and AnTT as tools, not reimplementations. Learn from Rust Anything's recording and incremental migration workflow without importing its code, templates or branding.

| Component | Owns | Must not decide |
| --- | --- | --- |
| Workspace and planner | Source snapshots, dependency graph, migration order, requested targets, resume state | Whether a generated proof is valid |
| Source adapter | Discovery, type and effect facts, runner generation, value encoding, unsupported constructs | Global approval or rollback policy |
| Recorder and comparator | Deterministic cases, observations, first difference, coverage and drift | Whether a mathematical specification is adequate |
| Rattle target | Crate layout, generated code, Bazel invocation, diagnostics, trusted inputs and proof evidence | Whether to loosen the contract |
| Specification and proof library | Reviewed models, reusable lemmas, applicability conditions and examples | Unconditional trust in generated statements |
| Policy evaluator | Required checks, stale inputs, reasons for refusal, readiness and rollback eligibility | Editing inputs to get a pass |
| CLI, skill and MCP | Present the same operations, progress, structured failures and recovery choices | Alternate acceptance logic |

### State and reproducibility

Use a reviewable project policy file and a private, ignored run directory. Start with versioned files, not a database or hosted service. Separate portable review artifacts from raw recordings. Each run records:

| Record | Required content |
| --- | --- |
| Plan | Run ID, schema version, source revision and actual content digests, build flags, public boundaries, unit IDs, dependency edges, exclusions and per-unit policy |
| Cases | Stable case ID, input type and payload, origin, seed, expected return or error, observed effects, comparator version and normalization rules |
| Candidate | Generated file manifest, mapping back to original symbols, human edits, contract version, reviewed input domain and dependency pins |
| Verification | Toolchain identity, target, build options, proof scope, relevant diagnostics, assumptions, axiom inventory and artifact identity |
| Decision | Required vs observed evidence, mismatches, blocked units, benchmark conditions, next action and reversible switch record |

### One decision, one candidate

Record identifiers are necessary, not sufficient. Promotion requires all of the following relationships, checked again by a trusted executor. A missing link is blocked, never implied by a successful exit or an empty diagnostics stream.

1. **Approval.** Outside the candidate and agent write scopes, store who reviewed what, when and at which revision. Pin a digest of the selected symbol and signature, complete specification including imported definitions, input and error domains, guards, allowed freedom, deviations, assumptions and effective policy. Resolve transitive imports under the actual build configuration. Unknown imports block review. Changed meaning invalidates approval before any proof or replay can count.
2. **Build.** Bind the approved inputs to the frozen source and candidate snapshots, selected crate, checked module and symbol, build graph, proof inputs and options, compiler identity and output digest. Require positive coverage of the selected symbol. Use a dedicated reviewed target with a fixed direct call and explicit module membership if native per-symbol evidence is absent. Demonstrate that a false claim on that exact symbol breaks verification. A renamed target, substituted twin, unaccounted module or ambiguous dispatch must block the decision.
3. **Execution.** Run only the immutable binary produced by that build through the reviewed driver. Bind its digest and the driver, actual invocation, reference snapshot, corpus, independent expected outputs, comparator and observed results to that same decision. Reject a replaced executable even if its outputs match. Recheck identity before switching callers.
4. **Trust.** Treat agent-writable files, including internally consistent manifests, as cache only. Rebuild and rerun from approved immutable revisions in a separate location the agent cannot modify, with protected approval and fresh observations. If isolation is unavailable, report exploratory results only. Replace an observation and recompute every local digest as a negative test: a trusted run must reject or disregard the forgery.

Write results atomically. Resume only completed stages with unchanged inputs. A source change invalidates affected recordings and downstream callers. Unresolved dependencies widen invalidation to the full package and dependency snapshot, including features, generated inputs and build configuration. Invalidate all potential callers until those edges are resolved. A contract, imported lemma, compiler or build-rule change invalidates dependent proofs. A comparison change invalidates previous comparisons. A new binary requires new replay and benchmarks. Preserve previous reports as history, never current evidence. Interrupted stages remain incomplete.

Default to exact comparisons. Encode numbers without a lossy conversion, distinguish byte strings from text, and preserve error categories. Add language-specific representations only with paired examples. Reject unknown values rather than silently stringifying them. Track approved deviations separately from exact matches.

### Trust and data boundaries

Read-only analysis must not execute a repository, fetch dependencies, start a model, or change the working tree. Running a project, recording its behavior and sending a task to an agent are three separate capabilities. Enable each explicitly for a trusted workspace. A repository file cannot grant those capabilities.

Run approved builds against immutable inputs with a private output directory, a minimal environment, no inherited credentials and resource limits. Provision dependencies separately. Bound captured output and exclude raw recordings from commits and reports by default. Provide a preview of exported fields, a retention period and a command to remove a run's sensitive payloads. Missing evidence after deletion requires a new recording. The report may describe the earlier result but cannot authorize a fresh switch.

### Proposed command surface

These are design targets, **not installation or usage instructions**. See [the tutorial](M1.md) for the current CLI and its narrower arguments. Each command should work without a model unless an agent is explicitly selected.

```text
rattle-anything doctor
rattle-anything analyze .
rattle-anything plan . --target L5
rattle-anything record . --unit limits::clamp_percent
rattle-anything specify . --unit limits::clamp_percent
rattle-anything port . --unit limits::clamp_percent
rattle-anything prove . --unit limits::clamp_percent
rattle-anything verify .
rattle-anything diff .
rattle-anything bench .
rattle-anything report . --json
rattle-anything migrate . --target L5 --agent jcode
```

`prove` works on open goals. `verify` checks the frozen candidate with the real toolchain. `diff` compares behavior. `report` explains the decision without re-executing code. `migrate` orchestrates these steps and stops before changing active callers. Add `apply` and `rollback` only with M6. Provide stable machine-readable failure categories for mismatch, proof failure, incompatible input, missing prerequisite, stale evidence and interrupted execution.

## Milestones

### M0. Establish the real toolchain

**Owner:** toolchain integration. **Depends on:** a trusted build environment. **Output:** a pinned setup recipe, one external Bazel project and a dated feasibility report.

**Stop rule:** Before any bootstrap, record a go/no-go decision with runner limits, pin, provenance and disk budget. Allow 30 minutes for preflight, an eight-hour bootstrap target with a recorded hard ceiling (16 hours for the authorized [local trial](FEASIBILITY.md#bootstrap-trial)) and 90 minutes for smoke checks and probes. Stop earlier on resource exhaustion, two identical failures or an hour without a new finding. On timeout or a missing prerequisite, record the last successful step, blocker and concrete retry condition. Do not keep retrying, silently change the pin or use an unproved binary. Continue 04 and 08a separately.

1. Start with the [upstream build instructions](#sources). Use an isolated, trusted x86-64 Linux runner. Check AVX2 for tooling and the stronger x86-64-v3 and Linux model assumptions for verification claims. Record CPU, kernel, available memory, disk, Bazel version, Rust toolchain, compiler revision and flags.
2. Budget from upstream guidance: about 16 GiB RAM and 10 GB disk for normal use, 32 GiB RAM for source bootstrap, and about 100 GB disk for the full upstream test suite. The upstream bootstrap estimate is 4–6 hours on 12 cores, not a local benchmark. Use a suitably sized runner for bootstrap rather than assuming a smaller development machine can build it. Do not use an unidentified prebuilt compiler.
3. Check out the complete pinned upstream tree. Build AnTT and Rattle using the documented bootstrap. Record bootstrap identity and results. Run the upstream `cat` example with known stdin and the stack test before building any external program. Configuration-only previews can run earlier.
4. Follow the external module example, adjusting both module and Bazel configuration paths. Build and run a minimal external program with a single directly called function, independent of the later migration fixtures. Introduce a false postcondition. Inspect the actual error, successful build output, axiom report and relevant artifacts before designing a parser.
5. Repeat a full build in a fresh output directory. Compare cold and incremental time, peak memory, and whether a changed spec invalidates the old verdict. Document cache boundaries and the minimum reliable clean-run recipe.

**Qualification probes after the external build:**

- Inspect whether the compiler exposes positive per-symbol coverage. A quiet full build is not an inventory. Test the direct-call fallback above, the omitted module, a redirected driver and a swapped binary. Probe automatic proof discharge on a byte comparison. Confirm what the clamp itself needs in 05.
- First qualify a process boundary: call a proved standalone Rattle executable from Rust. Check arguments, stdin, files, stdout, stderr, failure exit status, timeouts and per-call cost. Log the exact supported surfaces. A missing required channel blocks switching that interface.
- Separately assess whether a Rust caller can invoke a Rattle export with the requested proof scope. Document ABI, ownership, lifetime, panic behavior, overhead and trust consequences. The pinned guide requires proof skipping for a foreign caller. That excludes the direct route from verified promotion, even if it links. Do not run an unproved binary to qualify it. Until a verified alternative is demonstrated, the smallest eligible switch is a **qualified process**, not an individual Rust call. If neither route qualifies, report analysis and comparison only.

Upstream smoke checks, from the pinned checkout's `rattle/` directory **after** bootstrap:

```sh
printf 'hello\n' | bazel run //tests/programs/cat
bazel test //tests/runner/stack:stack_test
```

Require exactly `hello` followed by a newline on program stdout, successful exit and a passing test result. Neither command alone qualifies the external module.

**Pass:** the independent project builds and runs, the false claim is rejected for the intended reason, and a fresh build restores the correct result. Demonstrate symbol coverage and record the boundary matrix, including any unsupported routes. **If blocked:** record the exact failing command and prerequisite. Static analysis and Rust recording can continue. The verified milestone remains blocked until a proof-enabled build passes.

### M1. Ship the smallest repeatable migration

**Local result:** [Two checked ports, 22 controls and clean-checkout reproduction](M1.md#measured-result). The Rust entry point delegates fixed-fixture builds and replay to Python. No generic proof engine, general translator or trusted promotion service is implied.

**Owner:** Rust CLI and comparison engine. **Depends on:** M0 for the integrated pass. **Output:** one runnable tutorial with a checked-in reference, candidate, specification and proof.

1. Implement `doctor` with separate readiness for analysis, source execution and verified builds. Report missing requirements and remediation without installing anything.
2. Implement explicit selection of one known Rust function. Use a hand-authored case runner and port before generalizing generation. Capture return value, exit status and stderr. Distinguish an expected application error from a harness failure. Keep expected answers independent of the candidate.
3. Implement run manifests, exact replay, first differing input, the full verifier invocation and a text/JSON decision. Expose the individual stages and a single repeatable demo command.
4. Run all first-experiment and companion controls plus the identity substitutions. Separate verifier diagnostics from tool failures. Make stale or missing evidence fail the relevant gate, even when a previous successful report exists.
5. Have a second clean checkout follow only the tutorial. Record wall time, peak memory, manual steps and unresolved assumptions.

**Pass:** 256/256 byte inputs, a checked total contract, the companion loop passing with separate invariant and termination failures demonstrated, and all negative controls detected without an agent or network calls to a model. The original checkout is unchanged. A reviewer can reproduce the decision from the documented inputs.

### M2. Analyze a real Rust module and plan a safe order

**Local result:** [Read-only CLI and acceptance evidence](M2.md#acceptance-results). One primary target per package, syntax-level unknowns retained, no trusted build execution or switch authority.

**Owner:** source adapter and planner. **Depends on:** M1 record format. **Output:** read-only inventory, compatibility report, dependency-aware plan and generated harnesses.

1. Start with source parsing and manifests without executing project code. Inspect modules, visibility, signatures, dependencies, conditional compilation and obvious side effects. Label unresolved names, macro expansion and dynamic dispatch as unknown rather than inventing edges. Use trusted build metadata only in an explicitly selected execution mode.
2. Record a stable unit key from package, module and symbol, plus separate revision and feature-set identities. Group cycles into single migration units. Rank proof candidates separately from switch candidates. Prefer deterministic leaves with small interfaces and meaningful tests for proof work. For switching, require a qualified caller route and account for call frequency and measured boundary cost. A hot helper without a qualified binding must stay inside a larger process migration. Explain both rankings.
3. Add a versioned compatibility catalog. A finding includes location, relevant toolchain pin, evidence, severity, an alternative and a probe to revisit it. Distinguish `supported`, `needs rewrite`, `blocked` and `unknown`.
4. Generate runners for supported scalar arguments, booleans, then bounded sequences and result types. Cover minimum and maximum values, empty inputs, overflow policy and errors. For larger domains save seeds and hold back fresh cases until the candidate is frozen.
5. Exercise a small multi-module Rust library with two callers, a shared dependency, a cycle and an unsupported export. Show which callers need new evidence after the shared dependency changes.

| Finding | First response | Evidence required to close |
| --- | --- | --- |
| Procedural macro or build script | Identify generated behavior and propose a small explicit implementation or isolate the boundary. | Reviewed expansion or replacement with replay coverage. |
| Missing library function or contract | Prefer a supported equivalent or a small verified helper. | Equivalent cases and a checked contract for the required property. |
| Overflow, casts, indexing or NaN | Record source build mode and behavior, then encode checked, wrapping or explicit error semantics. | Boundary cases and proof obligations consistent with that choice. |
| Native dependency or foreign caller | Separate process-level behavior from the proof scope. | Explicit trust boundary or replacement without foreign code. |
| Unsupported async, I/O or unsafe construct | Keep the original path. Propose extracting a pure core first. | Supported build and regression cases before moving the boundary. |

**Pass:** repeated analysis gives the same plan, cycles stay intact, blocked exports remain visible, and a resolved graph invalidates just affected callers. Change a callee separately behind a macro and a trait object. Both must invalidate the caller even when the graph lacks the edge. Refuse a switch with no qualified route. No project hooks run during static analysis.

### M3. Generate specifications, ports and proofs

**Local result:** [Three checked examples, repaired loop and misuse controls](M3.md#local-acceptance). Model-free, closed templates and local digest acknowledgements only. No independent sign-off or general Rust translation.
**Owner:** Rattle target and proof engineering. **Depends on:** M2. **Output:** reviewed contracts, inspectable patches, a bounded repair loop and an initial proof library.

**Model-free first.** Define the task envelope here, before integrations: selected unit, allowlisted files and editable regions, immutable approval and baseline references, redacted diagnostics, relevant cases, requested patch, attempt and time budgets. Support manual file exchange. Without a provider, `specify` drafts a review checklist and clauses, `port` emits a marked scaffold and mappings, and `prove` runs native automation and lists unsolved goals. Humans fill in unresolved semantics. Missing fields and placeholders block verification even if the generated file compiles.

Validate every patch against the frozen tree before executing build steps. Reject escapes, symlinks outside scope, new build actions and changes to baselines, specifications, policy, approvals or contracts embedded in otherwise editable source. Require separate review for changed execution paths. Never allow automated repair to approve its own input.

1. Draft a specification from API documentation, tests, observed behavior and source logic. For each clause record its origin, quantified input domain, failure behavior and examples that would disprove it. Flag contradictions between documented intent and actual behavior. Default to preserving observed behavior and surface any proposed bug fix separately.
2. Reject empty input domains, tautological postconditions, undocumented assumptions and contracts that merely restate the candidate. Check boundary witnesses and known counterexamples. Require explicit review of semantic changes. Freeze the selected specification and policy before running repair.
3. Generate a clean external Bazel project and map each Rust symbol to its Rattle counterpart. Use the Rust dialect for compatible code where helpful. Move selected functions to explicit `.rt` contracts. Never equate dialect compatibility with proof completion.
4. Capture the open goal, file and span, known facts and tool version. Try compiler automation first, then a suitable lemma, local assertion, invariant or decreasing measure. Distinguish ordinary proof obligations from unsupported compiler behavior and resource failures.
5. Permit edits only in the candidate and proof files for the selected scope. Start with a maximum of three repair attempts per goal and a configurable total time budget. Stop after two identical failures with no new evidence. Produce a small reproduction and proposed next action. Never drop a test, strengthen a precondition, weaken a postcondition, add an axiom or disable proofs as a repair.
6. Rebuild the complete frozen candidate after incremental success. Rerun replay including held-out cases. Store the final evidence independently of model reasoning or a model's claim of success.

**Proof library:** begin with bounded arithmetic, order and clamping. Add range and sequence lemmas when a second port needs them, then loop invariants and termination measures. Each entry needs a precise statement, imports, assumptions, toolchain range, a working example, a near-miss where it must not apply and a clean downstream rebuild. Keep reusable lemmas separate from private implementation proofs. Track all consumers when a lemma changes.

**Pass:** a branch, a bounded loop and a failure-returning function each have a reviewed specification, checked implementation and replay evidence. A broken invariant yields a useful goal. A deliberately weakened specification and a stale lemma both block promotion. A budget-exhausted run resumes without losing human edits. Reject an incomplete scaffold, a patch to an inline contract and a patch to reference data before building. Run the partial-sort, unchecked-parser, holdout-reuse and panic-to-error controls from the evidence policy.

### M4. Support new and existing Rattle projects

**Owner:** native project workflow. **Depends on:** M3. **Output:** `new`, `audit`, `strengthen` and `repair` workflows using the same verifier.

- **New project:** gather examples, error behavior and non-goals. Produce a standalone library or CLI layout, minimal Bazel configuration, first contract, failing example and implementation. Keep pure logic separate from I/O.
- **Existing project:** inventory targets, external dependencies, unproved modules, assumptions, imported definitions and public APIs. Capture the original verdict before edits. Distinguish a missing property from a failed proof.
- **Strengthening:** propose the smallest contract improvement with counterexamples and a caller impact report. Recheck callers and imported lemmas, rerun available examples and compare the before/after assumption inventory.

**Pass:** a new library builds from its documented requirements, a deliberately broken existing proof is repaired without weakening its statement, and an attempted incompatible precondition change identifies the affected callers. Neither path fabricates Rust replay evidence.

**Local result:** [M4 walkthrough and evidence](M4.md#local-acceptance). Generated and proved the byte-clamp family, added an exact result clause to the bound-only library, rechecked the observer and repaired two failed obligations without editing the statements. Rejected an incompatible input limit with caller names and a concrete witness. Other projects receive static findings only. Native examples do not count as migration replay.

### M5. Add provider-independent assistance

**Owner:** integrations. **Depends on:** M3 and stable CLI result categories. **Output:** `/rattle-anything`, a local MCP server and a command adapter.

1. Reuse the M3 task envelope and enforcement path. Do not add a second acceptance mechanism. Send no recordings or project contents to external providers by default.
2. Implement a custom executable adapter using explicit arguments and structured input, with timeouts, cancellation and output limits. Treat every proposed patch as untrusted. Reject path escapes, changes to reference data and edits outside the task. Review generated source and build actions before running them in a trusted environment.
3. Publish one skill describing discovery, planning, migration, proof repair, reporting and when to stop. Expose read-only MCP operations first, then scoped write operations with explicit workspace and run IDs. Do not expose general shell access.
4. Start with one agent (Jcode) and one MCP client. List all others as unqualified. After that gate, qualify Antigravity, Claude Code, Codex, OpenCode, custom commands and other compatible MCP clients individually. Record tested versions, interfaces, permissions and any unsupported features. No bundled subscription, required cloud account or automatic provider fallback.

**Pass:** a manual run, an actual agent run and an MCP client produce the same decision for the same frozen candidate. A forged observation with matching local digests cannot influence the protected rerun, malicious or malformed patches are rejected, cancellation preserves prior evidence and removing agent access still leaves the core workflow usable. Claim individual client support only after its own real round trip.

**Local result:** [M5 walkthrough and qualification](M5.md#local-acceptance). Manual, Jcode (skill + stdio MCP), Antigravity (`agy 1.6.1`), Claude Code (`2.1.353`, strict stdio MCP), Codex (`0.179.0`), OpenCode (`v2.6.5`), and isolated Bubblewrap command submissions all yielded identical frozen candidate source (`e6edd1ba…`) and matching exploratory decisions (`proof: pass`, `replay: pass`, 256/256, `promotion: blocked`). Protected reruns ignored self-consistent fabricated observations. Other untested agents and MCP clients remain unqualified. No production approval is implied.

### M6. Migrate a complete application reversibly

**Owner:** application migration and performance. **Depends on:** M3 and an M0-qualified switch route for each affected interface. **Output:** a small standalone CLI migration, switch plan, benchmark report and rollback rehearsal.

1. Choose an independently maintained, trusted test application with argument parsing, a pure transform, output and error cases. Freeze its CLI contract including stdin, stdout, stderr, exit status and file effects. Capture real representative workloads with synthetic data.
2. Profile the original. Move the pure core first. Use an external Rust orchestrator to compare separate processes rather than assuming verified in-process bindings. Track startup, serialization and calls back to the original separately. Do not replay side effects against live systems.
3. Move one boundary at a time. Run both implementations on the same isolated inputs while the original remains authoritative. Count candidate-only successes separately from fallback-assisted results. Add error paths and whole-application cases after each move.
4. Benchmark release-equivalent builds under identical conditions. Alternate execution order, distinguish cold startup from warm throughput and report raw samples, median, tail latency, memory and variation. Set the regression tolerance before the run. Treat noisy results as inconclusive, not speedups.
5. Produce a dry-run patch and rollback manifest. Switch only callers at the qualified granularity when the requested policy passes. A process-only route cannot authorize an in-process call. Detect concurrent edits and refuse to overwrite them. Run the candidate on private test data and retain its written files through rollback. Require the original to open, interpret and update that state correctly, then reapply from clean evidence. An incompatible file blocks switching until a tested reverse migration exists.
6. Remove fallback paths from the candidate. Run in a clean environment without the original executable, source tree or runtime support files. Recheck public behavior, dependencies, assumptions and residual obligations. Extend from CLI to libraries and then isolated service request/response replay only after separate capability checks.

**Pass:** every required application case passes with zero unexplained differences, zero fallbacks and no original runtime dependency. A deliberately changed exit code blocks the switch. Rollback passes the original corpus and reads candidate-written state. An intentionally incompatible file blocks the switch. Report the verified core separately from the tested shell. No deployment is implied.

**Local result:** [M6 acceptance and benchmark report](M6.md#local-acceptance). Two private switches for a bounded GNU `uniq` profile matched 65/65 each, with zero fallbacks. Both rollbacks updated retained state and passed 65/65 under the original. The changed exit, incompatible file and concurrent edit blocked switching. Only the process profile is qualified locally.

### M7. Expand language support by evidence

**Owner:** adapter maintainers. **Depends on:** M2 for discovery, M3 for verified ports, M6 for application qualification. **Output:** an adapter kit and a public capability matrix.

| Wave | Candidates | First semantic risks to resolve |
| --- | --- | --- |
| Reference | Rust | Build profiles, traits, macros, ownership, panics and native dependencies |
| Dynamic | Python, JavaScript, TypeScript | Unbounded integers, absent vs null values, exceptions, Unicode, object order and async effects |
| Compiled | Go, Java, C#, Kotlin, Swift | Integer widths, error conventions, references, runtime services and concurrency |
| Additional | Ruby, PHP, PowerShell, C, then demand-led additions | Coercion, streams, environment, encodings, memory ownership and undefined behavior |

Implement one language at a time within a wave. A source adapter must describe discovery, callable boundaries, supported value types, effect handling, runner construction, error mapping, fresh case generation and unsupported conditions. Do not require a language-neutral representation of every possible program. Translate a supported boundary with explicit semantics.

**Qualification:** score analysis, recording, replay, verified function, module and standalone application independently. For each advertised capability retain a real project, a boundary case, a known-bad port and a clean reproduction. Block undefined or indeterminate reference behavior rather than choosing an arbitrary expected value. A second adapter must integrate without changing proof acceptance rules.

**Pass:** a non-Rust source produces a checked Rattle function through the same policy engine. Its deliberately wrong port fails for a language-specific reason. The published matrix distinguishes planned, experimental, qualified and unsupported cells.

**Local result:** [Capability matrix](M7.md#capability-matrix) and [reproduction](M7.md#local-acceptance). All four M7 waves now have qualified adapters through the exact same proof engine with zero changes to proof acceptance rules: CPython `calendar.isleap` (512/512), Node.js `v26.7.0` `BigInt` `js_leap.isLeap` (512/512), Go `go1.25.14` `math/big` `leap.IsLeap` (515/515), and C11 `gcc 13.3.0` `c_leap.c_is_leap` (516/516), with 11/11 malformed rejections each. Proofs rejected the false century rule, and replay caught independently proved narrowing mutants (32-bit for Python at `2^64 + 100`, 53-bit IEEE-754 safe-integer wrap for JavaScript at `2^53 + 100`, 31-bit signed `int32` wrap for Go at `2^31 + 100`, and 16-bit `uint16_t` wrap for C at `2^16 + 100`). No general module or application support is implied.

### M8. Migrate Rattle Anything itself

**Owner:** core maintainers. **Depends on:** M3 and M6. **Output:** a reversible self-migration with independently checked evidence.

1. Analyze the Rust engine using the released Rust version. Rank pure candidates by interface size and usefulness. Start with a deterministic comparison primitive, not process execution, filesystem control or final acceptance logic.
2. Freeze an independently reviewed specification and run the old Rust and new Rattle paths over the regression corpus and generated cases. Check proof properties and measure process overhead. Keep the Rust implementation as the reference during qualification.
3. Run the new component in shadow mode on the project's own examples. Use the previous release and upstream tools to validate the change. A component cannot be the sole judge of its own replacement.
4. Expand to value comparison, planning helpers and report transformations only where the evidence justifies it. Keep Rust orchestration for missing process and ecosystem features. Revisit each retained boundary when the compatibility catalog changes.

**Pass:** one useful component runs by default in the research build, survives a clean bootstrap and passes the old implementation's corpus. A deliberately wrong result is caught independently and rollback restores the Rust path. Describe this as partial self-migration until the entire build and runtime are independently reproducible without the Rust host.

**Local result:** [Clean application bootstrap](M8.md#clean-research-bootstrap) and [measured acceptance](M8.md#local-acceptance). Two internal components now run in Rattle by default with explicit `--engine shadow` cross-checking and `--engine rust` instant rollback: (1) the M11 full-record `rattle-difference` comparator (`f417feb5…`) for `plan --since` (84/84 differential cases + 114-pair real corpus), and (2) the `#[total]` `rattle-budget` switch-cost classifier (`4e28422b…`, `classify_budget` + `read_u64_le`) for `plan --routes` (negative control rejected at `returns-clause-within`, overflow-safe division across `u64::MAX`, truncation exit `2`, `/dev/full` exit `1`, fail-closed on missing worker). The CLI, graph, proof checks and build remain in Rust.

### M9. Stabilize the interfaces and distribution

**Owner:** release engineering. **Depends on:** demonstrated workflows and the [release checks](#release-checks). **Output:** a reproducible research release, support matrix, tutorials and upgrade instructions.

- Version the CLI output, policy schema, case encoding, evidence format and MCP operations. Read an earlier supported artifact or provide a migration command. Never convert an old trust decision into current evidence without rerunning affected checks.
- Document installation from a clean source checkout, verified runner setup, offline operation after provisioning, troubleshooting, removal, and the exact files written. Separate the lightweight analyzer from heavy verification prerequisites.
- Ship tutorials for one function, a module, a whole CLI, proof repair, a new project and a custom agent. Include a failing example and recovery for each. Publish only capability claims backed by reproducible results on named platforms.
- Pin the upstream toolchain. Treat any new upstream revision or maintained fork as a new qualification target. Rebuild examples and negative controls before changing the default. Keep the repository without a project license. Do not bundle third-party source or binaries without a separate distribution review.

**Pass:** another developer can reproduce the documented happy path and diagnose a failed gate without private infrastructure or an agent account. Stable refers to the interface, not to the safety or production readiness of the upstream research toolchain.

**Local candidate:** [Install, qualify and upgrade](M9.md) or try the [six failure and recovery tutorials](TUTORIALS.md). The default package remains a source-only research build with Rust planning. The [interface contract](M9.md#interface-contract) defines the compatibility boundary, not a production safety claim.

## Production qualification proposal

**Status (2026-12-19, `0.1.0` CLI cutover):** M10–M12 qualification checks passed and owner sign-off was recorded for M11 `trust` and `review`. Because `rattle-anything` is shipped as a standalone CLI rather than a hosted recurring reporting service, the `0.1.0` release promotes the M11 full-record `rattle-difference` binary (`f417feb516b7b0877a7590ce0ce5a883e9be6779d1e57d6e1e5da497ba4df921`) as the default `plan --since` comparator while preserving strict digest verification, zero silent fallback, and instant `--engine rust` rollback.

| Milestone | A pass permits | Required evidence | Status |
| --- | --- | --- | --- |
| [M10](#m10-independent-verification) | Rely on this verifier's observations | Protected approval, two isolated runs, tamper and recovery tests | Verified (cross-host ledger + multi-UID `probe.py`) |
| [M11](#m11-proof-scope-and-policy) | Claim specific properties of one component | Reviewed contract, coverage map, assumption inventory, proofs and fault controls | Passed & signed off (`trust`, `review`) |
| [M12](#m12-real-workload-qualification) | Request a limited rollout | Representative workload, operating budgets and rollback drills | Passed (114-pair real corpus, 6/6 cgroup v2 budget cells, 2 recovery cycles) |
| [M13](#m13-controlled-production-rollout) | Operate this exact route within approved limits | CLI cutover with pinned digest, no silent fallback, and `--engine rust` rollback | Promoted for `0.1.0` CLI (hosted service rollout N/A) |

**Decision rules.** Bind the reference and candidate revisions, exact binary digests, caller, driver, configuration, specification and imports, toolchain, comparison policy, environment and requested level under one release ID. Record owners, timestamps, required versus observed results, counts, exclusions, evidence locations and rollback image. Changed inputs invalidate affected gates and downstream decisions. Unknown impact invalidates the whole decision. Follow the [evidence policy](#evidence-policy) and [candidate identity rules](#one-decision-one-candidate).

The numbers below are **proposed pilot thresholds**, not measurements. Freeze the thresholds and any stricter application limits before collecting results. Missing prerequisites, stale approvals, insufficient samples and inconclusive measurements block advancement. A wrong result or false acceptance fails the gate. Fix the cause and rerun. Never relax a limit or drop a workload after seeing a failure.

### M10. Independent verification

**Owner:** verifier operator and independent reviewer. **Depends on:** M9 and the pinned toolchain. **Output:** a protected verification receipt, not deployment permission.

[The M5 trial](M5.md) showed that a local writer could change an observation, recompute the hashes and retain a passing local report. More hashes in the same writable workspace cannot fix that.

1. Separate proposal, approval and verification. Store who approved the exact manifest, specification, policy and assumptions, when, until when and how to revoke it. Keep approvals outside the proposer and candidate write scopes.
2. Provision an independently controlled runner. Use immutable inputs, pinned tools, a clean build root, no proposer-writable cache, no inherited credentials and no outbound network after provisioning. Bound CPU, memory, disk, time and captured output. The build and candidate must not control the verifier, private case generator or receipt writer.
3. Rebuild the reference and candidate. Generate private observations only after freezing the image. Commit an authenticated receipt atomically in protected storage. Consumers check issuer, identity, expiry and revocation. A crash leaves an incomplete decision, not a fallback to an older pass.

**Acceptance criteria**

- **M10.1 Isolation:** with the actual proposer and build identities, demonstrate that neither can alter approvals, the verifier, protected cache or finalized results, or read private seeds or approval credentials. Test real access boundaries, not simulated permissions.
- **M10.2 Reproduction:** two independent clean runs of the approved M1 fixtures each reproduce both proofs, 256 byte matches, 86 public and 32 fresh sequence matches, the overlong refusal and 22 controls. Require identical candidate digests and distinct retired holdout batches. Investigate any nondeterministic image before proceeding.
- **M10.3 Refusal:** independently inject a forged observation with recomputed hashes, unauthorized reviewer, expired approval, revoked approval, changed imported spec, swapped image, contaminated proposer cache, interrupted run and missing receipt. Predetermine the expected outcome for each. Reject invalid authority and ignore untrusted caches in favor of independent recomputation. **Zero false accepts.**
- **M10.4 Recovery:** a second operator reconstructs a decision, revokes it, demonstrates refusal and obtains a replacement only through fresh authorization and verification. Demonstrate deletion of private payloads under a defined retention policy without making deleted evidence reusable.

**Where to run:** build the reader, controls and access probes locally. A second directory owned by the same agent is insufficient. Final acceptance requires a separately administered identity or runner outside the proposer's control, not necessarily a larger machine.

### M11. Proof scope and policy

**Owner:** proof maintainer and independent domain reviewer. **Depends on:** M10 for trusted results. **Output:** a per-symbol decision and an explicit list of unproved boundaries.

[M8](M8.md#local-acceptance) proved one byte step. A driver starting at offset one still passed that proof and missed 255 differences. Close that specific gap before relying on the comparator.

1. Extract a pure record operation. Request **L5** for this operation: for every pair of 64-byte arrays, return true exactly when at least one corresponding byte differs. Prove initialization, coverage of offsets 0 through 63, the prefix invariant and termination. Reset the accumulator for every record. Keep stream framing, I/O, process startup, Rust dependency handling and caller traversal outside that theorem.
2. Inventory symbols, imports, proof options, dependencies, assumptions and output digests. Require positive coverage. If the toolchain lacks per-symbol reports, use a reviewed single-purpose target with explicit membership and a fixed direct call. A false claim on that exact symbol must fail verification.
3. Implement the [L0–L5 evaluator](#evidence-policy) independently of the candidate. List the trusted compiler, kernels, host assumptions and tested shell. Assign an owner for reviewing upstream defects, maintaining the pin and withdrawing affected decisions. A reproducible bootstrap is not a proof of the compiler.

**Acceptance criteria**

- **M11.1 Coverage:** give every planned symbol a disposition. Require 100% positive coverage of required symbols, no unresolved required edges, omitted modules, proof skips, added axioms or foreign calls in the verified path. Bind the executable actually replayed to the checked target and verdict. Exclusions remain visible and ineligible.
- **M11.2 Semantics:** prove the full record property and termination. Independently pass all 16,384 position/value probes, 84 snapshot cases, the M8 batch suites and 15 truncation cases. Compare exact bytes, order and exit status. Truncation must exit 2 without partial output. These checks test integration, not the universal theorem.
- **M11.3 Faults:** separately break first-byte handling, last-byte handling, sticky mismatch, reset, the invariant and the decreasing measure. Also redirect the driver, omit the symbol, skip proofs, weaken the contract and substitute an equal-output binary. Require each rejection at its intended layer. A syntax error or timeout cannot count as a failed theorem.
- **M11.4 Decision:** show a case with valid lower-level evidence but failed L5. The L5 decision must stay failed. A changed policy, imported lemma, compiler or build rule must invalidate the old decision. Require independent review of the theorem, unproved shell and upstream risks.

**Stop condition:** if the pinned compiler cannot establish the full record guarantee, retain Rust. Report a narrower theorem as research only.

### M12. Real workload qualification

**Owner:** application maintainer and performance engineer. **Depends on:** M10 and M11 for the frozen candidate. **Output:** a report for one named caller, platform and workload range, plus an executable rollback plan. No live switching.

1. Identify the reporting job, its operator, existing Rust route and downstream consumers. Record accepted inputs, limits, outputs, failures and side effects. Agree on data permissions, redaction and deletion. Collect historical revision pairs without executing inspected repositories or copying private project contents into public evidence.
2. Freeze workload classes before tuning. Include unchanged and changed packages, first/last byte differences, dependency-only edits, additions/removals, feature changes, unresolved graphs, large batches and malformed snapshots. Keep a private portion out of development. Synthetic stress cases supplement real traffic, never replace it.
3. Run both release paths on isolated copies. Keep Rust authoritative. Measure full plans and subprocess overhead separately, alternate execution order and retain raw samples. Separate cold startup from warm throughput. Measure the process group without the launcher high-water mark that limited the [M6 memory results](M6.md#local-acceptance).

**Acceptance criteria**

- **M12.1 Representativeness:** collect at least 100 distinct real before/after snapshot pairs across at least three packages used by the caller, spanning at least 14 days. Reserve at least 20 unseen pairs until freeze. Cover every declared class and the largest supported batch. Record exclusions and test the routing guard for each. If coverage is insufficient, collect more or propose a new, narrower pilot before retesting.
- **M12.2 Correctness:** zero missing, extra, reordered or different results and zero fallbacks across all eligible cases. Compare complete plan JSON, changed units, invalidated callers, status and contracted diagnostics, not just digest bits. Independently check invalidation against both graphs. Inject a lost dependency edge and a skipped comparison and catch both. Prove the candidate route ran by exercising it with the Rust comparator disabled while retaining the Rust host.
- **M12.3 Budget:** at least 100 paired runs for each combination of small, typical and maximum-size workloads with cold and warm starts. Proposed limits: median full-plan overhead ≤10 ms, p95 overhead ≤20 ms, additional peak memory ≤64 MiB and sustained throughput ≥90% of Rust for the largest warm batch. Meet the caller's own deadlines too. Overhead is the candidate percentile minus the corresponding Rust percentile. If median absolute deviation exceeds 20% of the median on either path, mark that class inconclusive and repeat under controlled load.
- **M12.4 Recovery:** complete two switch → rollback → reapply cycles in a production-like environment. Inject a missing worker, swapped image, timeout, malformed response and concurrent configuration edit. Never emit a partial plan or overwrite an unrelated change. Restore the pinned Rust route within 60 seconds of the trigger and rerun the complete corpus with exact results. Confirm no persistent application state changes. Any future writer also needs the [M6 retained-state drill](M6.md) and a tested reverse migration.

**Where to run:** develop the harness locally. Qualify on the target hardware class with actual caller inputs and release-equivalent binaries. The [nine-unit M8 timing](M8.md#local-acceptance) is not a substitute.

### M13. Controlled production rollout

**Owner:** service owner and release operator, independent of the proposer. **Depends on:** current M10–M12 receipts, an approved deployment window, an on-call owner and a known-good Rust route. **Output:** a revocable authorization and operating record for exactly one deployment.

1. Revalidate the release ID, binary digests, target environment, routing limits and rollback image immediately before each change. Only a separately authorized operator can start or advance a rollout. Neither an agent, a repository setting nor an MCP proposal can issue permission.
2. Assign whole eligible jobs to stable cohorts. Count jobs, not digest rows. Run both paths on identical immutable inputs, publishing only one result. In shadow, publish Rust. In canary, compare before publication and withhold divergent results. Keep independent comparison active through the pilot. Measure the dual-run path's end-to-end latency and resource use in staging before live exposure. Count emergency Rust service separately, never as a candidate success.
3. Monitor eligible and routed jobs, comparisons, mismatches, fallbacks, process failures, latency, memory, receipt freshness and recovery time per release. Keep payloads out of telemetry. A missing interval is not a healthy interval. Keep Rust immediately available without Rattle, the agent or the approval service.

**Acceptance criteria**

- **M13.1 Preflight:** in staging, refuse a stale receipt, unauthorized actor, wrong environment, changed image and missing rollback target. Rehearse automatic and manual rollback, including a stopped verifier and lost telemetry. Stop candidate routing within 60 seconds of detection, return a correct Rust probe within five minutes and record who or what triggered recovery. Require the combined deployment to meet the caller's service limits.
- **M13.2 Rollout:** require **both duration and volume in each stage**, without carrying counts forward. Advance only on fresh evidence, zero mismatches, zero candidate errors or fallbacks, complete telemetry and the M12 budgets. If traffic is insufficient, hold or revert. Never fill the denominator with synthetic jobs.

| Stage | Candidate-authoritative share | Minimum elapsed | Minimum independently compared jobs in that cohort |
| --- | ---: | ---: | ---: |
| Shadow | 0% | 7 days | 100 shadow jobs |
| Small canary | 5% | 24 hours | 25 candidate jobs |
| Expanded canary | 25% | 48 hours | 100 candidate jobs |
| Full pilot | 100% | 7 days | 500 candidate jobs |

- **M13.3 Automatic stop:** a mismatch, unexpected exit, timeout, fallback, missing comparison, invalid approval or image drift triggers immediate rollback. Also roll back on two missed one-minute telemetry heartbeats, a hard resource or service deadline breach, or two consecutive non-overlapping 100-job windows outside the performance budget. One failed window pauses advancement. Evaluate the entire cohort at each stage boundary even if it has fewer than 100 jobs. Restore Rust, preserve evidence, alert the owner and require incident review and fresh affected checks before restarting at shadow.
- **M13.4 Closeout:** a second operator can identify active and rollback digests, reproduce the decision, revoke it and execute recovery without the original developer. Record observed counts and timings, residual risks, maintenance owner and an authorization expiry no later than 30 days after approval. Renew before expiry or revert to Rust. Removing independent comparison, adding a writer or expanding to another caller requires new qualification.

**What success means:** the named reporting job can use the reviewed comparator under the measured conditions. It does not establish general Rust equivalence, qualify a verified foreign-call ABI, prove the compiler or turn the research CLI into a deployment authority.

### Production work order

Start with M10's forgery test: change an observation, recompute every local digest and show that the protected verifier derives its decision from independently approved inputs. In parallel, draft the M11 record contract and identify the M12 workload owner and data permissions. The protected verifier must exist before its results count. M11 fixes the image before private M12 replay. M13 staging can be designed early, but live routing requires M12 acceptance and separate authorization.

## Post-0.1.0 roadmap (M14–M19)

`v0.1.0` delivered the core proof-and-replay loop, Cargo workspace planning, two proved self-migrated Rattle workers (`rattle-difference`, `rattle-budget`), multi-client M5 assistance, and all four M7 adapter waves. The next six milestones turn `rattle-anything` from a verified fixed-template prototype into a general day-to-day Rust-to-Rattle engineering tool.

| Milestone | Focus | Status |
| --- | --- | --- |
| [M14](#m14-general-rust-to-rattle-scaffolding) | Generate compilable Rattle scaffolds, wire drivers, and differential oracles for any `Supported` Rust function | Passed locally (2026-12-20) |
| [M15](#m15-opt-in-type-resolved-rust-analysis) | Opt-in `--metadata` / compiler type resolution alongside the zero-execution default | Passed locally (2026-12-20) |
| [M16](#m16-self-contained-relocatable-cli) | Remove `CARGO_MANIFEST_DIR` source-tree coupling via relocatable data dirs or native Rust ports | Passed locally (2026-12-20) |
| [M17](#m17-generalized-non-rust-source-adapters) | Generalize an M7 adapter beyond pinned single-function files to arbitrary pure functions | Passed locally (2026-12-20) |
| [M18](#m18-proof-library-and-automated-repair-loop) | Expand `.antt` reusable lemmas and wire structured goal diagnostics through `assist`/`mcp` | Passed locally (2026-12-20) |
| [M19](#m19-ci-doctor-worker-checks-and-installer) | GitHub Actions CI, `doctor` sibling-worker digest checks, and a repeatable install script | Passed (2026-12-20) |

### M14. General Rust-to-Rattle scaffolding

**Owner:** Rattle target and planner. **Depends on:** M2 workspace planning, M3 exchange contract. **Output:** `port --unit <pkg::mod::fn>` for arbitrary `Supported` Rust functions (scalars, fixed-width slices, `Option`, `Result`).

1. Read the unit's signature, module path, and findings from `plan` without modifying the target repository.
2. Emit a compilable external Rattle Bazel project (`BUILD.bazel`, `proofs/Lib.antt`, `src/main.rt`) containing the `#[total]` signature, placeholder `ensures`, `// BEGIN implementation` markers, and a typed little-endian wire driver.
3. Generate a matching Rust differential reference harness and plug the scaffold directly into `assist`, `mcp`, and `recheck` so a human or any M5-qualified agent can fill in the body and invariants without hand-authoring boilerplate.

**Pass:** two distinct real `Supported` functions from external Rust repositories scaffold, compile, prove, fail an injected negative mutation, and pass differential replay through `assist`/`recheck` with zero hand-written Bazel or driver glue.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` with zero hand-written Bazel or driver glue, protected `<crate>_refute` specification refutation proofs, `src/unit.rt` module isolation, operator-pinned `--review <SHA256>`, and binary `rattle-anything/cases-v2` wire replay (`catalog_version` bumped to `2`; see [frozen M8 record](M8.md)):
1. `pi-rs-schema::value::k_in_range` (`--standalone-copy`, `assist --patch`): mutation `21→20` rejected at `returns-clause-in_bounds` (`refute: pass`, `proof: fail`); clean body passed (`b4f7ca68…`, 257 public + 32 retired holdouts + 4 negative probes, `refute/proof/replay: pass`, `promotion: blocked`).
2. `cff-parser::calc_subroutine_bias` (`0.2.0`, exported primary Cargo snapshot, stdio `mcp`): mutation `1240→1239` rejected at `returns-clause-low` (`refute: pass`, `proof: fail`); clean body passed (`468c4010…`, 154 public + 32 retired holdouts + 4 negative probes, `refute/proof/replay: pass`, `promotion: blocked`).

### M15. Opt-in type-resolved Rust analysis

**Owner:** Rust source adapter. **Depends on:** M2 syntax analyzer. **Output:** `analyze`/`plan --metadata` mode for trusted workspaces.

1. Keep the default `analyze`/`plan` strictly zero-execution and syntax-only.
2. Add an explicit opt-in `--metadata` mode (invoking `cargo metadata` / type resolution only when explicitly requested on a trusted checkout) to resolve trait impls, type aliases, glob imports, and cross-crate workspace edges.
3. Reduce false `incomplete` package-wide invalidation on real multi-crate workspaces while preserving fail-closed widening whenever unresolved macros or dynamic dispatch remain.

**Pass:** `--metadata` resolves previously unknown edges on a real multi-crate workspace without running build scripts during default mode, narrows invalidation to affected callers, and still widens on unresolved dynamic dispatch.

**Local result (2026-12-20):** Passed locally with `catalog_version` bumped to `3` (closing four default-mode non-body `const` soundness gaps: const patterns, turbofish const generic args, array lengths, and enum discriminants) and byte-identical syntax-mode JSON output verified against the `catalog_version = 3` baseline (`tests/check-self.py`: 84 syntax byte-parity cases + 5 metadata oracle cases):
1. **Tier 1 multi-crate fixture (`tests/fixtures/workspace`, `tests/check-metadata.py --require-worker`):** default mode runs with `PATH=/nonexistent` and zero workspace writes; `--metadata` leaves the workspace unchanged, matches `cargo tree -p app-lib -e normal` features, resolves cross-crate renamed deps, custom `[lib] name`, glob imports, chained type aliases, trait defaults, and UFCS calls with `incomplete=false` (`scope=callers`), reports unanalyzed workspace dependents, enforces pre-flight config/toolchain/symlink guards (`RUSTUP_AUTO_INSTALL=0`, private `0o700` `CARGO_TARGET_DIR`, repo `include`/`rustc-wrapper`/`toolchain.path` refusal, `$CARGO_HOME` exemption), passes all soundness negative controls (including dynamic dispatch `callers_and_uncertain` and `impl Drop` widening), and matches `--engine rust`/`shadow`/`rattle`.
2. **Tier 2 real workspaces (`tests/check-metadata.py --tier2` on isolated copies):**
   - `qmd-rs` (`--package qmd-rs-cli`): resolves `qmd-rs-cli::cmd_vsearch -> qmd-rs::qmd::Qmd::search_vec_with_offset_in_collection` (56 cross-crate edges, 163 aliases, 203 impl calls, 27 pruned cfgs); editing `search_vec_with_offset_in_collection` narrows to `scope=callers_and_uncertain` (`total=252`, `uncertain=236`, `invalidated=241`, `excluded=11`, excluding `Chunker::new`, `<Chunker as Default>::default`, and `floor_char_boundary`).
   - `pi-rs-schema` (`--package pi-rs-schema`): reports 10 unanalyzed workspace dependents; editing `puny::shift_right_one` invalidates non-uncertain caller `puny::adapt` via its resolved edge (`total=345`, `uncertain=316`, `invalidated=325`, `excluded=20`, excluding `value::k_in_range` and `puny::digit_to_char`); editing `value::k_in_range` excludes `puny::adapt` and `puny::shift_right_one` (`invalidated=324`, `excluded=21`).
   - `pi-rs-agent` (4-crate closure, 14 cross-crate edges) widens via `impl Drop` hazards; `pi-rs-durable` (7-crate closure, 360 cross-crate edges) detects transitive `pi-rs-codemode/build.rs` without executing it.

### M16. Self-contained relocatable CLI

**Owner:** CLI and release engineering. **Depends on:** `0.1.0` unified CLI. **Output:** an installed `rattle-anything` binary that runs without the original source checkout.

1. Eliminate hardcoded `env!("CARGO_MANIFEST_DIR")` lookups for `adapter`, `assist`, `recheck`, `mcp`, `bench`, `new`, `audit`, `strengthen`, and `repair`.
2. Either port the core `assist`/`mcp` orchestration into Rust or bundle/install versioned helper assets into a relocatable data directory (`$XDG_DATA_HOME/rattle-anything` or sibling `share/rattle-anything`) verified by digest.

**Pass:** copying `rattle-anything` (plus its installed sibling assets/workers) into a clean temporary prefix with the source checkout moved or removed passes `doctor`, `plan`, `diff`, `assist`, `mcp`, and `adapter analyze`.

**Local result (2026-12-20):** Passed locally with zero `CARGO_MANIFEST_DIR` lookups anywhere in `src/`, zero `unsafe` code, and unchanged `Cargo.lock` (`sha2 = "0.10"` reused in `[build-dependencies]`):
1. **Compile-time digest-pinned asset bundle (`build.rs`, `src/assets.rs`, `rattle-anything/assets-v1`):** bundles the 65 curated runtime helper files plus canonical `bundle-manifest.json` (66 files, ~257 KiB), computes deterministic `cli_source_digest` + `bundle_digest` (`bundle:<sha256>` revision identity in `demo.revision()`), adds `assets install DIR` / `assets verify [DIR]` CLI commands, extends `doctor` with read-only `helper-assets` check + `assets_bundle`/`assets_source` metadata, isolates all `python3` launches (including `doctor`) with `-I -S -B`, defaults `js-leap`/`go-leap`/`c-leap` optional `[SOURCE]` to their bundled canonical fixtures while preserving `test_only_canonical_source`, and updates `feasibility/qualification/host.py` (`cargo check --offline --locked --features research` verified).
2. **End-to-end relocation & fail-closed verification (`tests/check-relocatable.py --require-worker --delete-checkout`):**
   - **Mode A (installed prefix + `PYTHONPATH` traps):** `assets install`/`verify`, `doctor`, `plan` (syntax, `--since`, `--routes`, `--metadata`), `diff`, `specify`/`port`/`assist`/`recheck`, `mcp`, all 4 `adapter analyze` + `adapter record`, `record`/`report`/`migrate-recording`, `new`/`audit`/`strengthen`, and `bench` all pass with `sitecustomize.py`/`json.py`/`demo.py` traps on `PYTHONPATH`.
   - **Mode B (embedded, cached, ephemeral minimal-env, user namespace):** `doctor` stays read-only (`embedded` -> `cached` after execution), minimal-env ephemeral `.exec()` `runpy` bootstrap preserves `SIGTERM` and cleans up its guard dir, `HOME=/dev/null` (`ENOTDIR`) and read-only cache staging (`EROFS`) fall through cleanly, and `unshare -U` user namespace passes `doctor` and `record`.
   - **Mode C & Mode D (symlinked launcher + 10 negative controls):** `current_exe()`-only resolution behaves identically via absolute path and `PATH`; 1-byte tamper, extra file (`json.py`), extra dir (`__pycache__`), symlink, hardlink (`nlink=2`), group/world-writable (`0664`/`0666`), bad `RATTLE_ANYTHING_DATA_DIR`, tampered cache, git-mode dirty `build.rs`/`tests/check-self.py`/planted manifest, and missing `RATTLE_ANYTHING_BUNDLE_DIGEST` all fail closed.
   - **Mode E (deleted-checkout proof):** built from a disposable clone into a separate target dir, installed into a clean prefix with sibling `rattle-difference`/`rattle-budget`, deleted both the disposable source checkout and target dir, and passed the full command matrix.
3. **Regression parity:** `cargo test --offline --locked` (21/21), `tests/check-self.py` (84 byte-identical syntax cases + 5 metadata oracle cases vs `025096b`), `tests/check-metadata.py --require-worker`, and all 20 standalone offline Python suites passed.

### M17. Generalized non-Rust source adapters

**Owner:** adapter maintainers. **Depends on:** M7 adapter kit, M14 scaffolding. **Output:** at least one non-Rust adapter (Python or C) supporting arbitrary user-supplied pure scalar/slice functions.

1. Extend `adapter analyze` and `adapter record` to discover a named pure function in a user-supplied source file (instead of rejecting any digest outside a single pinned fixture), enforcing explicit type/effect allowlists and rejecting side effects, imports, or coercion.
2. Generate the reference runner, wire encoder, and Rattle scaffold dynamically while keeping `kit.py` proof acceptance rules unchanged.

**Pass:** two distinct user-supplied pure functions in that language analyze, record deterministically, prove in Rattle, reject a false contract, and pass fresh holdout replay without editing adapter code.

**Local result (2026-12-20):** Passed locally on Linux x86-64 (CPython 3.12.3, pinned Rattle `3237c149`, compiler SHA-256 `358439cd…`) with zero new crates in `Cargo.lock`, zero `unsafe` code, unchanged `catalog_version = 3`, and unchanged M7 pinned adapters (`python-calendar`, `js-leap`, `go-leap`, `c-leap`):
1. **Generalized `python-pure` adapter (`feasibility/adapters/python_pure.py`, `python_pure_port.py`, `kit.py:qualify_dynamic`, `src/scaffold/{corpus,validate,mod}.rs`):** closed AST type/effect allowlist (no imports, coding cookies, BOM, non-ASCII identifiers, decorators, globals, attributes, recursion, builtin shadowing, or truthiness coercion; strict sibling closure; annotation stripping before compile), canonical `sys.executable` resolution, isolated `-I -S -B` double-observation wire runner (`RLIMIT_AS=256 MiB`, `RLIMIT_CPU=5 s`, `RLIMIT_CORE=0`, `env={}`), dynamic M14 `wire-v1`/`cases-v2`/Bazel scaffold generation, explicit unique named `ensures`, `<slug>_refute` non-vacuity proofs, strict per-record `--exclude-batches` and off-argv `--seed-file` holdouts, and bundled into `rattle-anything/assets-v1` (68 total files).
2. **Live Rattle acceptance (`tests/check-python-pure.py <CLI> --tree <TREE>`):**
   - `python::clamp_i32` (`--sig "(i32, i32, i32) -> i32"`): `refute`/`probe`/`false_contract` (`returns-clause-above`)/`wrong_port` (first mismatch at index `243`, frozen witness `[9, 2, 5]` at index `257`)/`final` passed; `386` public + `32` disjoint fresh retired holdouts + negative probes + `/dev/full` exit `1` matched.
   - `python::count_byte` (`&[u8]` loop, no `--sig`): `refute`/`probe`/`false_contract` (`returns-clause-counted`)/`wrong_port` (first mismatch at index `7`, frozen witness `[[42, 9, 42], 42]` at index `71`)/`final` passed; `200` public + `32` disjoint fresh retired holdouts + conditional slice probes + `/dev/full` exit `1` matched (`oracle: "none"`, `slice_coverage_max_bytes: 4098`).
   - Live negative controls: vacuous `x ≡ x` rejected at `<slug>_refute` (`returns-clause-contradiction`), unrelated overflow `--false-contract` refused (no `returns-clause-*` goal), impl-only undefined identifier classified as `tool` and refused, and symlinked `adapter-seeds` refused fail-closed.
3. **Offline & relocation parity:** `cargo test --offline --locked` (24/24), `tests/check-python-pure.py` offline checks (51 negative AST/file cases, runtime/rlimit/double-observation/transport controls, 14 negative qualify controls, dynamic-stage & pinned CLI guards), `tests/check-relocatable.py --require-worker --delete-checkout` (Modes A–E with 68 assets + relocated `python-pure`), `tests/check-self.py`, `tests/check-metadata.py --require-worker`, and all standalone offline Python suites passed.

### M18. Proof library and automated repair loop

**Owner:** proof engineering. **Depends on:** M3 proof library (`range.antt`), M5 `assist`/`mcp`, M14. **Output:** reusable `.antt` lemma library and closed-loop goal-directed repair.

1. Expand `feasibility/rattle/proof_lib/` with reusable, tested lemmas covering signed/unsigned range bounds, checked arithmetic, slice prefix/suffix invariants, ASCII/UTF-8 byte predicates, and `Option`/`Result` combinators, each with an applicability note and a near-miss negative test.
2. Wire `prove --repair` to emit structured open-goal packets through `assist`/`mcp`, enforce attempt/time budgets, and reject contract weakening, axiom additions, or proof skipping automatically.

**Pass:** an intentionally broken invariant on a non-tutorial unit is diagnosed as a structured goal packet, repaired through `assist`/`mcp` within the attempt budget without touching the contract, and verified by a clean full rebuild.

**Local acceptance (2026-12-20, pinned Rattle `3237c149`):** The five
[digest-pinned modules](feasibility/rattle/proof_lib/README.md) and unchanged
`pi_schema_range` proved without axiom sidecars. Each consumer failed on its
missing export and on a named return obligation for its near miss. The composed
byte and slice predicates proved `digits::all_ascii_digits`. A constant suffix
measure opened `loop-bytes-smaller`. Both [two-root MCP recheck](M5.md) and
[executable repair](M3.md) recovered in two probes, changing only the invariant.
Each clean final verdict matched the replayed binary on 140 public cases,
32 freshly retired holdouts and seven negative probes. A forbidden edit stopped
after one probe, repeated goals after two and an A/B/A cycle after three.
The M3 one-probe budget and resume also passed. Promotion remains blocked.

Run `python3 -B tests/check-repair.py CLI` for offline checks. Add
`--tree TREE --work WORK` for native controls. Use a private workspace with no
existing digits unit, a config-free `TMPDIR` for the reference snapshot, and the
pinned Rust and Bazel tools. The suite retains the direct proof journal in WORK.

### M19. CI, `doctor` worker checks, and installer

**Owner:** release engineering. **Depends on:** `0.1.0` CLI cutover. **Output:** automated GitHub Actions CI, `doctor` worker digest verification, and `scripts/install.sh`.

**Result (2026-12-20):** Passed locally and on hosted GitHub Actions CI ([run `50701238100`](https://github.com/remedialchaos/rattle-anything/actions/runs/50701238100) on `4138a33`, clean `ubuntu-24.04` runner, `4m6s`, including `shellcheck`, `cargo fmt --check`, strict offline `clippy`, `26/26` Rust tests, and all 26 offline Python suites with `bwrap` and `unshare -U`). Local release acceptance also passed pinned-worker `doctor`, offline installation via `scripts/install.sh` with both planning engines (`plan --since` and `plan --routes`), and deleted-checkout relocation with real workers. See [installation and acceptance](README.md#install-from-source).

1. Add a GitHub Actions workflow running `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and the offline Python suites (`check-analysis`, `check-interfaces`, `check-adapters`, `check-qualification`, `check-dist`, and language adapter tests) on push and pull requests.
2. Extend `rattle-anything doctor` to verify the presence and pinned SHA-256 digests of sibling `rattle-difference` and `rattle-budget` binaries, reporting actionable remediation when missing or mismatched.
3. Add a deterministic, non-destructive install script that builds and installs `rattle-anything` alongside verified sibling workers into a chosen prefix (`~/.local/bin` by default).

**Pass:** CI runs green on a clean runner, `doctor` distinguishes healthy vs. missing/tampered sibling workers, and the installer deploys a working prefix verified by a live `plan --since` and `plan --routes` smoke check.

## Post-0.2.0 roadmap (M20–M28 and Tier 3 horizon)

`v0.2.0` completed the single-function workflow (M14–M19): Rust scaffolding, opt-in `--metadata` resolution, relocatable 77-file asset bundles, generalized `python-pure`, digest-pinned `proof_lib` with bounded diagnostic repair, hosted CI, and deterministic installation. Upstream Rattle (`3237c149`) already exposes `rattle_library` dependency graphs (`tests/programs/separate/{a,b,c}`) and a substantial `library/std` (`Vec`, `String`, `Box`, `HashMap`, `BTreeMap`, `fs`, `io`, `net`, `env`, `path`, `thread`, `sync`, `time`, `async`/`Future`). Availability is not functional or proof coverage: for example, `library/std` omits process spawning, `Vec::spare_capacity_mut` has no qualifying proof, and `String::extend` lacks content/termination facts (see upstream `docs/GUIDE.md`, `library/{core,alloc,std}/BUILD.bazel`, and `library/std/README.md`). Treat unsupported APIs as explicit findings, never silent substitutions.

All new subcommands, flags, and schemas below are **proposed** until specified, implemented, registered in `feasibility/rattle/interfaces.json` with version negotiation and refusal controls, and verified in installed-asset (`M16`/`M19`) and Python-adapter consumer suites.

### Trust, authority, and scope invariants (all post-0.2.0 milestones)

- **No self-issued authority:** Local hashes or generated manifests never grant trust because a candidate writer can recompute them. Every qualifying claim inherits M10/M11 protected boundaries: external approval for exact inputs, trusted issuer and protected comparison baseline, isolated verifier and cache, immutable builds, separate private generator/receipt writer, expiry/revocation, and an authenticated executable-bound decision. Unprotected runs remain exploratory. Prior M13 promotion applies strictly to the M11 comparator, never to a new RPC worker or CLI.
- **No equivalence sunset:** Even with full proofs and replay, Rattle contract proofs plus finite differential replay do **not** establish mathematical equivalence to Rust. Never run unreviewed PR code on a privileged proof lane, never execute a failed proof, and never change live callers or authorize publication from a pilot.
- **Confined read-only planning:** Static planning stays zero-execution. Trusted `--metadata`, reference/build execution, and agent export require separate explicit authorization. Generated Bazel workspaces emit allowlisted files/labels from confined snapshots only — rejecting escaping paths, symlinks, build hooks, unreviewed actions, and ambient credentials or network access — with bounded build and run budgets.

| Milestone | Tier (proposed target) | Focus | Status |
| --- | --- | --- | --- |
| [M20](#m20-structured-types-methods-and-wire-v2-codecs) | Tier 1 (`v0.3.0`) | Structured value types, inherent methods, `wire-v2` transport, and structured corpora | Passed locally (2026-12-20) |
| [M21](#m21-multi-unit-rattle_library-workspaces-and-composable-contracts) | Tier 1 (`v0.3.0`) | Separate-package `rattle_library` call chains (`C -> B -> A`), modular contracts, and multi-package refutation | Passed locally (2026-12-20) |
| [M22](#m22-proof-enabled-core-unconfined-shell-and-symbol-coverage) | Tier 1 (`v0.3.0`) | Proof-enabled `#[total]` core + `#[unconfined]` shell and orthogonal symbol-coverage manifests | Passed locally (2026-12-20) |
| [M23](#m23-persistent-stdio-framed-worker-and-rollback-runtime) | Tier 1 (`v0.3.0`) | Persistent stdio framed `rpc-v1` worker for pure multi-function modules with paired benchmarks and rollback | Passed locally (2026-12-20) |
| [M24](#m24-expanded-proof-library-and-module-aware-repair-loop) | Tier 1 (`v0.3.0`) | Collection/string/struct `.antt` lemma packs and multi-file bounded repair | Passed locally (2026-12-20) |
| [M25](#m25-rust-to-rattle-dialect-porter-for-a-named-std-only-profile) | Tier 2 (`v0.4.0`) | Read-only `Cargo.toml` → external Bazel + `.rt`/`.rs` dialect porter for a named `std`-only profile | Passed locally (2026-12-20) |
| [M26](#m26-whole-application-black-box-cli-differential-harness) | Tier 2 (`v0.4.0`) | Generalized CLI black-box differential harness (`app-replay-v1`) in isolated namespaces | Passed locally (2026-12-20) |
| [M27](#m27-incremental-whole-app-verification-and-clean-release-reproduction) | Tier 2 (`v0.4.0`) | Impact mapping, Bazel execution-record verification, coverage non-regression, and clean-root release reproduction | Passed locally (2026-12-20) |
| [M28](#m28-end-to-end-std-only-rust-cli-rebuild-pilot) | Tier 2 (`v0.4.0`) | Standalone native Rattle rebuild of a pre-selected multi-module `std`-only Rust CLI | Passed locally (2026-12-20) |
| [Tier 3 (H1–H3)](#tier-3-horizon-arbitrary-real-world-rust-applications) | Horizon | Third-party crates/proc-macros, verified in-process FFI, and scalable verification | Deferred / capability-gated |

### M20. Structured types, methods, and `wire-v2` codecs

**Owner:** Rattle target and scaffold. **Depends on:** M14, M15. **Output:** proposed `port` support for owned structured value types and inherent methods, `rattle-anything/wire-v2` transport framing, and structured `rattle-anything/cases-v3` corpora.

1. Extend eligibility, receiver/type resolution, `src/scaffold/types.rs`, M14 reference generation (`src/scaffold/rust_gen.rs`, separate from M2 `src/harness.rs`), `src/scaffold/rattle_gen.rs`, witness/refuter generation, and `src/scaffold/corpus.rs` together to support owned plain `struct`s, fieldless/data `enum`s, tuples, `String`/`&str`, `Vec<T>`, `Option<T>`, `Result<T, E>`, explicit non-aliasing `&mut T` in/out state, and inherent methods (`Type::method(&self, ...)`). Explicitly reject borrowed returns, pointer/identity semantics, and unresolved trait dispatch.
2. Specify `rattle-anything/wire-v2` (transport framing) separately from `rattle-anything/cases-v3` (corpus schema), enforcing canonical length prefixes, strict UTF-8 validation, nesting-depth and aggregate allocation limits, truncation/trailing-byte rejection, and independent Rust/Rattle codec agreement on fixed byte vectors.
3. Keep M14/M17 historical readers (`cases-v1`, `cases-v2`, `wire-v1`) intact with explicit version negotiation and refusal of cross-version trust.

**Pass:** two pinned external units plus a feature matrix exercising **every** claimed shape (`struct`, `enum`, tuple, `String`/`&str`, `Vec<T>`, `Option<T>`, `Result<T, E>`, `&mut` state, inherent method) and nested tags round-trip valid empty and maximum-length values, pass independent codec verification, prove, compare both return value and post-state, and pass fresh holdout replay with zero hand-written codec glue. Malformed UTF-8, malformed length prefixes, lengths above the limit, depth/allocation overflows, truncation, and trailing bytes are rejected cleanly. Injecting a state-only defect in a separately proof-enabled adapter/serialization path (never executing a failed core proof) is caught on replay; an implementation mutation fails at a named proof obligation, and contract drift is rejected at review.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m20.py`, `4/4` including live `--tree` proofs in `579.9s`, zero hand-written codec glue, zero axioms):
1. `src/scaffold/wire_v2.rs` implements structured type/method AST extraction (rejecting borrowed returns, raw pointers, `Rc`/`Arc`/`Cell`/`RefCell`/`Box`, `dyn Trait`, generics, and cyclic types), `rattle-anything/wire-v2` (`RAW2` framed transport with strict UTF-8, tag bounds, depth/allocation limits, and trailing-byte rejection), `rattle-anything/cases-v3` structured corpora, independent Rust and Rattle `proved = True` harness generators, and explicit cross-version refusal in `feasibility/rattle/interfaces.json`.
2. Verified live on `Bounds::clamp_and_count`, `classify_bias`, and the full feature-matrix method `State::step(&mut self, Action, &mut Pair, &str) -> Result<(Option<Point>, String), u8>`: byte-identical `RAW2` outputs (return value + `&mut` post-state) on public and fresh disjoint holdout streams, exit `2` on all malformed wire/UTF-8/tag/overflow probes, state-only defect caught on replay, and negative mutations rejected at `returns-clause-low_clamped` and `returns-clause-low_bias`.

### M21. Multi-unit `rattle_library` workspaces and composable contracts

**Owner:** planner and proof engineering. **Depends on:** M15, M20. **Output:** proposed `port --module` emitting separate-package Bazel `rattle_library` targets and a proof-enabled replay driver (`C -> B -> A`).

1. Follow `src/analysis/plan.rs` caller→dependency edges to emit dependency-first separate Bazel packages: `rattle_library` targets `a` and `b` and a proof-enabled binary/replay driver `c` (`C` calls `B` calls `A`; build `A`, `B`, `C`) with explicit direct dependencies (`@rattle//library/std` where used). Reject unresolved edges and cross-target cycles; if a single mutual-proof SCC target claims total recursion, require a well-founded termination measure and decreasing-measure negative control.
2. Express modular verification accurately: a call supplies the callee's postcondition as a fact (without importing the callee's private proof body); `B` may re-export `A`'s spec, shared lemmas live under the public spec/lemma interface (never private `proofs/`), and proof modularity is tracked independently of optimizer inlining.
3. Extend local `<crate>_refute` policy (showing selected wrong outputs contradict clause conjunction at particular inputs — not a native proof artifact, general non-vacuity theorem, or executable authority) from single-slug filtering to multi-package transitive spec/type closures in M21, preserving valid-domain and positive reference witnesses, negative witnesses, separate implementation proofs, and zero candidate proofs in refuters.

**Pass:** prove and replay the good `C -> B -> A` chain (with a named checked consumer in `C` called by its I/O `main`, or a total `main` for the diagnostic build). In an isolated diagnostic build, weaken **only** `A`'s promised fact while keeping `A` provable and all names, types, and imports valid; assert `B`'s named dependent proof obligation fails (not merely a digest, refutation, parse, or build error). Independently weaken `B` to break `C`'s named consumer. Restore and replay cleanly. Also reject changed imports under the old approval, unresolved edges, and cross-target cycles.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m21.py`, `2/2` including live `--tree` proofs in `583.4s`, zero axioms):
1. `src/scaffold/module_ws.rs` implements `rattle-anything/module-ws-v1`: dependency-first emission of separate `rattle_library` targets and a proof-enabled root `rattle_binary` with explicit direct deps, multi-package `<root>_refute` importing only public specs (zero candidate `proofs/`), transitive spec/import/BUILD approval digest (`__scaffold-module-verify-approval`), and fail-closed rejection of unresolved edges and cross-target cycles.
2. Live modular proof chain `m21_step_c -> m21_step_b -> m21_step_a` + `m21_step_c_refute` passed full verification and 256/256 byte replay; weakening only `A`'s `ensures` kept `A` provable and failed `B` at `returns-clause-shifted`; independently weakening only `B`'s `ensures` kept `B` provable and failed `C` at `returns-clause-consumer`; restoring `B` passed clean rebuild and 256/256 replay.

### M22. Proof-enabled core, `#[unconfined]` shell, and symbol coverage

**Owner:** verifier and evidence schema. **Depends on:** M21. **Output:** proof-enabled core+shell packaging and proposed `rattle-anything/coverage-v1` manifest bound to M10/M11 protected approval.

1. Respect pinned Rattle `3237c149` proof/effect semantics: `proved = True` is the default build setting; `#[total]` excludes panic and requires termination under assumptions (for `async`, each poll — not eventual completion, functional correctness, or immunity to resource aborts); `#[unconfined]` permits exit and arbitrary I/O in a proof-enabled build. An unconfined `main` cannot promise `ensures`; non-entry unconfined helpers can still have checked postconditions on return (e.g., upstream `library/std/src/io/vectored.rt` `read_vectored` with `#[partial]`, `#[unconfined]`, named `ensures`, `panics_only_if`, and `ensures io`). Never treat `proved = False` (which skips proofs including dependencies) or reachable `unproved = [...]` exclusions (even safe unproved code has no memory-safety guarantee) as a verified executable route.
2. Package the positive architecture as a proof-enabled `rattle_library` with a reviewed `#[total]` functional core linked into a proof-enabled `rattle_binary` containing a checked `#[unconfined]` helper with a postcondition alongside an `#[unconfined]` `main` without one (following `feasibility/rattle/scale/`), replaying exact verdict bytes and classifying shell behavior as tested. Keep `proved = False` and `unproved = [...]` exclusions strictly as negative/disposition controls.
3. Emit orthogonal `rattle-anything/coverage-v1` fields per symbol/target — recording planned target/configuration, inclusion and positive proof evidence (accounting for sliced crates and `proves_on_build`), I/O and exit permission independently from termination, panic, and named functional guarantees, assumptions/exclusions, and replay status across **all** planned units (including unsupported, missing, unknown units, and required private dependencies, not just exports), bound to the actual app graph and executable image under protected M10/M11 approval (using reviewed direct-call targets and exact-symbol false-claim controls where native inventory is absent).

**Pass:** a proof-enabled `rattle_library` core linked into a proof-enabled `rattle_binary` (exercising both a checked `#[unconfined]` helper with a postcondition and an `#[unconfined]` `main` without one) passes full verdict verification and replay with complete orthogonal coverage. All negative controls fail closed or are disregarded: a `proved = False` build, an `unproved = [...]` exclusion that causes actual missing proof evidence or protected policy refusal (not merely an unreachable exclusion that still admits a verdict), a forged manifest with recomputed local hashes, an equal-output twin redirection, a swapped binary, and a reused retired batch.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m22.py`, `2/2` including live `--tree` proof in `78.6s`, zero axioms):
1. `feasibility/rattle/coverage.py` (bundled in `rattle-anything/assets-v1`, 78 files; exposed via `rattle-anything coverage evaluate` and `interfaces.json` `"coverage": "rattle-anything/coverage-v1"`) evaluates orthogonal per-symbol coverage across all planned units (including unsupported/excluded units) against external protected approval, live `BUILD.bazel`, direct-call tokens, executable/verdict/theorem/axiom checks, and retired holdout batch IDs.
2. Live `m22_core` (`rattle_library`, `#[total]` `clamp_core`) + `m22_shell` (`rattle_binary`, checked `#[unconfined]` `checked_format` with `ensures exact_echo` + `#[unconfined]` `main`) passed full verdict verification, 256/256 replay, and `coverage-v1` evaluation; all 6 negative controls (`proved = False`, `unproved = ["src/lib.rt"]`, forged approval hash, twin redirection, swapped binary, reused retired batch) failed closed.

### M23. Persistent stdio framed worker and rollback runtime

**Owner:** runtime boundary. **Depends on:** M20, M21, M22. **Output:** proposed persistent stdio framed `rattle-anything/rpc-v1` worker serving reviewed pure endpoints with explicit state.

1. Qualify **stdio first** (upstream `std::net` exposes TCP/UDP, not a demonstrated Unix-stream route): emit one proof-enabled stdio binary serving a reviewed set of pure endpoints with explicit state over length-framed `rpc-v1` messages, isolating sessions and holdouts.
2. Provide a Rust client shim that revalidates the immutable executable image SHA-256 on every launch, keeps Rust authoritative under `--engine shadow`, supports explicit `--engine rust` rollback, and fails outstanding calls cleanly without partial state or blind retries on error, timeout, or crash.
3. Benchmark fairly against the **same** proof-enabled stdio binary running one request per launch versus many requests per launch on identical cases, hardware, and build profile, using fixed paired samples and pre-registered numeric median/p95 latency improvement and memory/noise ceilings (not the M0 Rust-only 4.026 ms pilot).

**Pass:** one persistent worker PID serves ≥10,000 identified replies covering a pre-registered endpoint distribution with zero omissions or fallback-assisted successes (including explicit fallbacks) in the parity denominator, 100% `--engine shadow` parity, and pre-registered paired latency/memory bounds met. Negative controls pass independently: short, oversized, and stale frames, wrong request ID, timeout, mid-frame kill, image tamper on restart, and explicit `--engine rust` rollback.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m23.py`, `2/2` including live `--tree` proof in `100.6s`, zero axioms):
1. `src/rpc.rs` (registered in `interfaces.json` as `"rpc": "rattle-anything/rpc-v1"`) implements length-framed stdio `RPC1` worker emission (`rpc emit-worker`), SHA-256 image-verified persistent Rust client shim (`rpc run --engine rust|shadow|rattle`), and alternating paired 1-request-per-launch vs. persistent benchmarking (`rpc bench`).
2. Live proof-enabled Rattle `m23_worker` (`proved = True`, `#[total]` `clamp_percent` + `accumulate`, `#[unconfined]` stdio loop, `.verdict == exe`, zero axioms) served 10,000 identified replies on a single PID with 100% `--engine shadow` parity (`mismatches: 0`, `fallbacks: 0`), beat one-shot launches by `>= 2.0x` on the fair paired benchmark, and passed all negative controls (short/oversized/bad-magic/unknown-endpoint frames, wrong request ID, timeout, mid-frame kill, image tamper on restart, and instant `--engine rust` rollback).

### M24. Expanded proof library and module-aware repair loop

**Owner:** proof engineering. **Depends on:** M18, M20, M21 (can proceed in parallel with M23; M20/M21 require basic validators and manual proofs first, not repair automation). **Output:** new digest-pinned `.antt` lemma packs and multi-file bounded repair.

1. Expand `feasibility/rattle/proof_lib/` with digest-pinned modules for `Vec` push/index/slice invariants, UTF-8/`String` boundaries, struct field preservation, and an explicitly named extension to `option_result.antt` (e.g., error-preserving fallible chaining/mapping combinators beyond M18's existing `Option`/`Result` pack).
2. Extend `src/scaffold/validate.rs` and `feasibility/rattle/repair.py` to support multi-file module-scoped repairs strictly inside reviewed implementation and proof regions — keeping public lemma statements, models, imports, refutations, signatures, build rules, and drivers frozen.

**Pass:** every new pack passes one consuming proof, a named near-miss obligation failure, and missing/stale export refusal. A multi-file repair recovers an intentionally broken invariant within attempt/time caps with exact target/goal diagnostics, repeated-goal stopping, a clean full rebuild, and fresh final replay. Pre-export checks reject path leakage and oversized packets before leaving the verifier; pre-build negative controls reject cross-file contract or axiom edits and stale bases.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m24.py`, `2/2` including live `--tree` proofs in `101.1s`, plus `tests/check-repair.py` offline with all 8 catalog modules, zero axioms):
1. Expanded `feasibility/rattle/proof_lib/` (bundled in `rattle-anything/assets-v1`, 81 files) with digest-pinned `vec_invariants.antt`, `string_utf8.antt`, `struct_fields.antt`, and extended `option_result.antt` (`result_map_ok_nat`, `result_and_then_ok_nat`).
2. Added `validate_module_repair_patch` and `validate_repair_packet_export` in `src/scaffold/validate.rs` (`__scaffold-validate-module-repair`, `__scaffold-check-packet`): pre-export checks reject host path leakage and oversized packets (`> 32 KiB`); pre-build checks reject cross-file contract/spec/BUILD/refuter/axiom edits and stale base digests; live multi-file repair on `m24_lib` + `m24_app` diagnosed `returns-clause-capped`, repaired within budget, rebuilt cleanly (`.verdict == exe`, zero axioms), and passed 256/256 replay.

### M25. Rust-to-Rattle dialect porter for a named `std`-only profile

**Owner:** source adapter and codegen. **Depends on:** M21, M22. **Output:** proposed `port --app` lowering a named `std`-only Rust profile into an isolated external Rattle Bazel workspace.

1. Define an explicit supported profile before implementation (settling workspace-local library crate inclusion or exclusion when freezing the M28 target): `std`-only Rust crates (external crates.io dependencies excluded) with frozen edition, feature set, `cfg`, overflow/panic, and `Drop` semantics.
2. Emit separate external Bazel packages pinned to `@rattle//library/std` (including on the final binary for transitive `std` use) and lower mechanical Rust → `.rt`/`.rs` dialect differences (noting upstream `.rs` selects Rust dialect without written contracts while `.rt` permits — without requiring — written contracts, and implicit `Drop`/missing `Future::finish` vs. `&pin mut`/`finish(pin self)` are non-mechanical semantics, not equivalence proofs).
3. Keep the source Rust repo strictly read-only; emit exact, line-pinned diagnostics for every unsupported construct with zero execution and zero unmarked holes.

**Pass:** on a fixed fixture containing known unsupported spans, `port --app` emits an unsupported span set equal to the expected set (no missed spans and no flagging the whole program) without executing the source repo or leaving unmarked holes; completing **only** the flagged regions produces a proof-enabled Rattle binary build while the original Rust source remains byte-identical.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m25.py`, `2/2` including live `--tree` proof in `51.6s`, zero axioms) with the M28 target application (`tests/fixtures/std_cli`, `BEHAVIOR_MATRIX.json`) frozen prior to M25:
1. `src/app_port.rs` (`port --app` / `port-app`, registered in `interfaces.json` as `"app_port": "rattle-anything/app-port-v1"`) enforces the `std-only-2024` profile (rejecting external `[dependencies]`, `[build-dependencies]`, `build.rs`, `proc-macro`, and symlinks), scans all local modules with `syn` without executing the repo, emits exact line-pinned `UNSUPPORTED[kind@file:line]` markers, and verifies source tree SHA-256 read-only preservation.
2. Live test on the 3-span fixture (`foreign_ffi@3`, `unsafe@8`, `process_spawn@13`) matched the exact expected span set; completing only those 3 regions built a proved `rattle_binary` (`.verdict == exe`, zero axioms, exit `0`) while the original Rust source stayed byte-identical. `tests/fixtures/std_cli` ported with `0` unsupported spans.

### M26. Whole-application black-box CLI differential harness

**Owner:** verification and replay. **Depends on:** M6 (harness work can start from M6; integrated app acceptance depends on M25). **Output:** proposed `rattle-anything/app-replay-v1` CLI differential runner.

1. Generalize `M6.md`'s bounded GNU `uniq` rehearsal into a reusable CLI black-box differential harness running the original Rust binary and rebuilt Rattle binary separately from identical clean state inside Bubblewrap namespaces — freezing argv, environment, stdin, and disposable filesystem trees — and comparing exact stdout/stderr bytes, exit status versus signal, file names/types/modes/contents, and declared effects over a frozen positive public/holdout minimum and class matrix.
2. Keep daemon, clock, and network claims outside M26 unless separately qualified with a controlled clock seam (Bubblewrap alone does not freeze time), a private loopback-only peer with full transcript and no egress, bounded readiness/shutdown, and timeout controls. Document upstream descriptor, special-file, signal, and syscall assumptions.
3. Generate fresh private holdout batches and explicitly retire them after use, alongside independent injected mutants.

**Pass:** `app-replay-v1` passes on matching binaries across the frozen public + fresh holdout matrix and independently fails at the exact matching assertion for injected exit-code, stdout, stderr, and filesystem mutants, plus missing, stale, and nondeterministic-case controls.

**Local result (2026-12-20):** Passed locally (`tests/check-m26.py`, `1/1` in `6.0s` inside Bubblewrap):
1. `src/app_replay.rs` (`app-replay`, registered in `interfaces.json` as `"app_replay": "rattle-anything/app-replay-v1"`) runs reference and candidate binaries separately in Bubblewrap namespaces (`--unshare-all --clearenv --ro-bind / / --dev /dev --tmpfs /tmp`), runs a `/bin/true` sandbox preflight check, checks reference determinism across two clean runs, compares exact exit status/signal, stdout/stderr bytes, and output filesystem trees (names, types, modes, SHA-256 contents), and enforces holdout batch retirement.
2. Verified against `tests/fixtures/std_cli`: matching binaries passed 8/8 on public and fresh holdout batches; reused retired batch and empty-cases suites failed closed; four independent mutants (`exit_status_or_signal`, `stdout`, `stderr`, `filesystem`) each failed at their exact matching assertion; nondeterministic wall-clock reference failed at `nondeterministic_reference`.

### M27. Incremental whole-app verification and clean release reproduction

**Owner:** planner and release engineering. **Depends on:** M15, M22, M25, M26. **Output:** proposed `verify-app` pipeline separating warm incremental checks from clean-root release reproduction.

1. Map Rust units (`plan --since SNAPSHOT.json --metadata`, which compares Rust inventories and widens for uncertainty) to frozen generated packages, contracts/imports, proof files, policy, and build inputs. Treat Bazel `aquery` strictly as planned actions — verify actual incremental behavior from Bazel execution/cache records (reflecting Rattle's actual rebuild rules: private body/proof edits normally recheck the edited crate + program verdict, while public constants/statics, thread-local needs, and exported contract edits reach wider; `.dev` has no verdict).
2. Enforce `coverage-v1` non-regression and verify that deleted/renamed units, omitted dependencies, and failed builds leaving stale Bazel outputs cannot retain prior coverage or verdicts.
3. Reproduce final release artifacts from a clean trusted root without imposing warm-cache selectivity on the clean build, and keep offline schema/policy checks in CI while isolating native Rattle proof lanes.

**Pass:** on fixed warm fixtures with an unrelated sibling, separately test private-body, exported-contract, Rattle-only lemma, and unknown/config edits: assert expected theorem executions and zero unrelated theorem executions for resolved cases, conservative widening for unknown/config edits, a current successful full binary verdict, and fresh replay for any new image. Prove deletion/rename, omitted dependency, and stale-output failure cannot retain coverage, and reproduce the same executable/`.verdict` bytes and pass decision for the frozen inputs from a clean trusted root (with distinct attempt IDs and freshly generated private batches, never reusing authenticated receipts or retired holdouts).

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m27.py`, `2/2` including live `--tree --work` incremental proofs and reproduction in `44.2s`, zero axioms):
1. `src/verify_app.rs` (`verify-app impact|parse-exec|reproduce`, registered in `interfaces.json` as `"verify_app": "rattle-anything/verify-app-v1"`) maps edits across private bodies, exported contracts, Rattle-only lemmas, and unknown/config files (conservatively widening unknown/config edits and failing closed on deleted/renamed units or omitted dependencies), parses Bazel `--execution_log_json_file` separately from non-authoritative `aquery` plans, blocks stale-output coverage retention on failed builds, and verifies byte-identical executable/`.verdict` reproduction with distinct attempt IDs and fresh unretired batch IDs.
2. Live 3-package warm fixture (`m27_core`, unrelated sibling `m27_sib`, binary `m27_app`) verified that a private body edit executed `m27_core` theorem + `m27_app` verdict with `0` `m27_sib` theorem executions, a failing proof build with stale `bazel-bin` artifacts failed closed (`coverage_retained: false`), and restoring the frozen source reproduced byte-identical executable and `.verdict` digests.

### M28. End-to-end `std`-only Rust CLI rebuild pilot

**Owner:** end-to-end validation. **Depends on:** pre-M25 target/matrix freeze, M21, M22, M25, M26, M27 (M23 is not required for a standalone CLI; M24 is required only if its packs or repair loop are used). **Output:** a pre-selected multi-module `std`-only Rust CLI rebuilt and verified as a standalone native Rattle binary.

1. Prerequisite before starting M25: select and freeze the target application, exact commit/revision, workspace-local dependency policy, and behavior matrix so the supported subset cannot move after a failure.
2. Prove a named algorithmic core theorem (`#[total]`, `proved = True`), package the CLI/I/O shell as proof-enabled `#[unconfined]`, and verify the standalone binary in a clean isolated environment with zero original Rust source, binary, runtime, or host wrapper, including dependency inspection, measured proof/build/runtime costs, and full planned-symbol dispositions (`coverage-v1`).
3. If claiming drop-in replacement (rather than standalone demonstration only), run a private switch → rollback reading candidate-written state → reapply rehearsal, including incompatible-state refusal.

**Pass:** the standalone Rattle binary passes 100% of frozen public + fresh holdout `app-replay-v1` cases with zero missing/extra cases or fallbacks, rejects a proof-failing core mutation at the named theorem (never executing the failed build), rejects a separate proof-enabled shell mutant on replay, passes the private rollback/reapply drill (if claiming replacement), and emits a private review `coverage-v1` manifest noting that a proved core plus tested shell is not whole-app equivalence.

**Local result (2026-12-20):** Passed locally on pinned Rattle `3237c149` (`tests/check-m28.py`, `2/2` including live `--tree --work` standalone rebuild in `30.3s`, zero axioms):
1. Rebuilt pre-frozen `tests/fixtures/std_cli` (`BEHAVIOR_MATRIX.json`, frozen prior to M25) into a standalone native Rattle binary: `m28_core` (`rattle_library`, `proved = True`, `#[total]` `clamp_byte` with `ensures bounded { result ≤ cap }`, `clamp_bytes`, `count_above`) linked into `m28_cli` (`rattle_binary`, `proved = True`, `#[unconfined]` CLI/I/O shell linked to `//m28_core` and `@rattle//library/std`, `.verdict == exe`, zero original Rust binary/runtime dependency via `readelf -d`).
2. `app-replay-v1` (M26) inside Bubblewrap matched 100% across all frozen public (`9/9`) and fresh private holdout (`12/12`) cases with `0` mismatches and `0` fallbacks; private switch → rollback reading candidate-written `--out` state → reapply passed.
3. Negative controls passed: core proof mutation failed at `returns-clause-bounded` (never executed); separate proof-enabled shell mutant (`exit(0)` on unknown flag) was caught by `app-replay-v1` at `exit_status_or_signal`; `coverage-v1` (M22) evaluated `4/4` planned symbols with `promotion: blocked` and explicit non-equivalence note (`whole_app_equivalence_claimed: false`).

### Tier 3 Horizon: Arbitrary Real-World Rust Applications

Full rebuilding of dependency-heavy Rust applications (`tokio`, `serde`, `axum`, `clap`, `rusqlite`, proc-macros, C FFI) is **deferred / capability-gated** across three independent horizons (not every app requires all three; reviewed source ports and local adapter work are distinct from upstream blockers):

| Horizon | What It Unlocks | Preconditions Required Before Scheduling |
| --- | --- | --- |
| **H1. Third-party crate & proc-macro pipeline** | Apps using crates.io dependencies, derive macros, or `build.rs` (distinct from already-feasible reviewed source ports like upstream `third_party/adler2`) | Pinned transitive sources and feature graphs, isolated authorized macro-expansion/codegen, review of generated bytes, and native downstream proof/replay (plus Cargo-to-Bazel adapter support) |
| **H2. Verified in-process Rust↔Rattle FFI** | In-process replacement of modules inside a Rust host binary without an IPC seam or dropping full verdicts | Upstream lifting of the `proved = False` restriction for foreign → Rattle callers (`docs/GUIDE.md`, `compiler/backend/abi/ffi/README.md`) **plus** proved caller preconditions, layouts, ownership/lifetimes, unwinding, and combined-image theorems (reverse `rust_deps`/`cc_deps` today provide only restricted conditional MIR verdicts with foreign axioms, not an executable theorem) |
| **H3. Scalable heap, concurrency & C-FFI verification** | Proving large stateful, concurrent, or C-linked apps within practical time/memory budgets | Demonstrated on a named workload under a stated resource ceiling and theorem (recognizing async poll termination is not liveness and audited foreign C specs remain trust assumptions) |

**Standing policy:** Even if H1–H3 are achieved, Rattle contract proofs plus finite replay never constitute a proof of equivalence to Rust. For dependency-heavy apps today, apply **Tier 1** only after the selected core and persistent process boundary independently qualify.

## First work queue

Run 04 → 08a independently of 01 → 02 → 03 → 03b. The verified path joins at 05. Keep each change reproducible. Do not freeze the evidence schema until the real diagnostics and artifact relationships are understood.

| ID | Depends on | Change | Acceptance evidence |
| --- | --- | --- | --- |
| 01 | None | Qualify a trusted runner and pin the complete upstream revision. | Resource and platform inventory, exact tools, explicit unmet prerequisites. |
| 02 | 01 | Bootstrap and run upstream examples. | Build identity, `cat` output and stack test result. |
| 03 | 02 | Build an external target with a true and a false claim. | Full build succeeds, false assertion fails for the expected reason, clean rebuild succeeds. |
| 03b | 03 | Probe symbol coverage, automatic proofs and Rust caller routes. | Reject a substituted driver, omitted module and swapped binary. Record process and ABI eligibility, not just linkage. |
| 04 | None | Write the Rust percent-cap reference and exhaustive runner. | Two identical, complete 256-input recordings with boundary values inspected. |
| 08a | 04 | Check canonical records independently without Rattle. | Reject missing, duplicate, wrong, extra, malformed and identically wrong recordings. |
| 05 | 03b, 08a | Write both Rattle fixtures, independent specifications, proofs and runners. | Full proof verdict, raw outputs, comparison and measured build costs. |
| 06 | 05 | Run the negative controls by hand. | Failure examples, restored clean result and a list of required diagnostics. |
| 07 | 06 | Create the minimal Rust CLI around the observed commands. | `doctor` distinguishes analysis-only, missing toolchain and verified-ready states. |
| 08b | 06, 07, 08a | Bind trusted approvals, specification dependencies, domains, symbol coverage, binary and corpus to evidence records. | Imported definition drift and stale or mismatched artifact identity cannot pass. |
| 09 | 08b | Connect full verification and policy evaluation. | Failed proof, skipped proof, undeclared assumption and changed contract are distinct outcomes. |
| 10 | 09 | Package the no-agent walkthrough. | Reproduction from another clean checkout, recorded resource use and first release decision. |

At that point, select the first real Rust module from observed repositories. Publish why it was chosen, the estimated manual proof effort, and which unsupported features would prevent a complete migration. Defer broad adapter work until the Rust path is repeatable.

**Real-module milestone (2026-12-19):** [pi-rs-schema::value::k_in_range](feasibility/rattle/pi_schema_range/README.md) (discovered via `rattle-anything plan --package pi-rs-schema`) and reusable closed-interval specification [range.antt](feasibility/rattle/proof_lib/range.antt) proved automatically with `#[total]` (`e0ad521e…`, negative control rejected at `returns-clause-in_bounds`, 337/337 `i32` pairs matched).

## Release checks

### Test strategy

| Lane | When | Required checks |
| --- | --- | --- |
| Fast Rust checks | Each engine change | Focused behavior tests, formatting, linting, schema compatibility and deterministic plan ordering. |
| Source adapter | Each adapter change | Real source runtime, supported and rejected types, language-specific errors, reference drift and known-bad ports. |
| Full proof and replay | Every change affecting claims, before release | Fresh trusted runner, pinned compiler, clean full build, exhaustive small domain, held-out larger cases, negative proof and policy controls. |
| Integration | Each affected client or protocol change | CLI/JSON consistency, an actual client round trip, interruption, refused edits and recovery. |
| Application and benchmark | Before switching a boundary or making performance claims | Isolated end-to-end replay, fallback accounting, regression budget, clean-runtime and rollback drills. |
| Release reproduction | Each release candidate | Fresh checkout, documented bootstrap, previous-format import, no-agent walkthrough and support matrix reconciliation. |

Never execute an unreviewed pull request on a privileged proof runner. Separate trusted qualification from routine checks. Missing prerequisites are visible blockers, not skipped successes. For each regression test, deliberately reproduce the break once and confirm the test fails for the intended reason before restoring the fix. Track tests added, removed and elapsed time before and after each change.

### Operating limits and recovery

| Risk | Detection | Response |
| --- | --- | --- |
| Toolchain is unavailable or exceeds resources | Readiness failure, timeout or resource log | Keep analysis available. Move verification to a suitable trusted runner and preserve the blocked verdict. |
| Specification is wrong or vacuous | Missing domain witness, counterexample, source disagreement or unexpected contract diff | Stop repair. Resolve the requirement, version the spec and recheck affected callers. |
| Recording is nondeterministic | Repeated source runs disagree | Isolate clocks, randomness, locale and effects. Require explicit comparison semantics or mark the boundary unsupported. |
| Evidence is stale | Changed inputs, dependency, build flags or unexpected cache reuse | Freeze a new snapshot and rebuild affected stages in a fresh output directory. |
| Tool cannot prove a valid construct | Same open goal after bounded attempts | Reduce to a small reproduction, suggest a simpler implementation or keep the original path. |
| Sensitive data enters a run | Recording or export contains an unapproved field | Keep raw data local and private. Stop export. Regenerate a minimal synthetic case and revalidate it. |
| Agent response changes the rules | Patch touches policy, originals, baseline cases, build configuration or reviewed specifications | Reject the patch and retain the previous candidate. Route legitimate changes through separate review. |
| Switching causes a regression | Failing replay, performance limit, fallback or changed live files | Keep the original selected, or use the recorded rollback if already switched. Preserve unrelated edits. |

### Decision record

For every milestone record the tested revision, environment, required checks, actual results, evidence locations, blockers, next action and rollback point. Keep a single current status table and move old results into version history. Do not calculate progress from lines translated or proofs generated.

At the end of M1 measure time to first verified port, clean and incremental build time, peak memory and false accepts on the negative controls. At M3 add proof attempts per accepted unit, manual interventions, unsupported units and reasons. At M6 add candidate-only coverage, fallback count, runtime cost and time to roll back. Use those measurements to set realistic budgets for the next milestone. A single false acceptance blocks release regardless of throughput.

## Sources

Design references inspected for this plan, not results of a local compiler run. The pinned Rattle snapshot describes an unmaintained, unaudited research preview. Use reviewed, trusted inputs only. Isolation reduces accidental effects but does not make hostile inputs supported.

- [Rattle project status and overview](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/README.md) and [build requirements](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md): platform and bootstrap planning.
- [Language guide](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/GUIDE.md) and [external module example](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/tests/outside): contracts, project layout, verification modes and limitations.
- [Threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md) and [AnTT primer](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/antt/docs/primer.md): trusted components, proof language, assumptions, cache risks and foreign code.
- [Rust Anything](https://github.com/erkamyaman/rust-anything/blob/a2a4601ddc3f22b60084c3f94de382a9044e3bad/README.md): inspiration for recording the original, replaying against the port and migrating in reversible units. The evidence presets, proposed commands and milestones above are this project's design.
