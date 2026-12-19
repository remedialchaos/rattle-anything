# Offline source pilot

From the repository root: `python3 -B feasibility/source/run.py ../rust-anything`

Needs Python 3.11+, local Rust Anything checkout (observed 6.2.0 at `7ddd01d`),
rustc on PATH (tested on x86-64 Linux) and a linker.
No Cargo, project hooks or project binaries. Only the fixed Rust fixture and
digest-approved slice (rust-anything `src/http.rs` constant and `presence_only`,
checked against the checkout before compiling) run. Temporary files use the system temporary directory.

Two identical plans observed: 97 lexical units across `http` and `app_shadow`.
Rows show investigation rank, unit, line, signature and possible dependencies.
Equal ranks group cycles. `?` means no known edge, not purity. Investigate the
small header predicate after its constant. No process route qualifies. Regexes
can miss calls or match strings/comments, omit methods and conflate cfg variants.
Findings are examples, not a Rust parser or resolved build. Invalidate everything
on drift. Only synthetic controls exercise precise caller closure, cycles and
separate hidden macro/trait edits. No cache or switch is implemented.

Observed with rustc 1.98.0: 9 header cases matched fixed answers. Loop matched
length minus zero frequency on 22 boundaries (empty, singletons, mixed and
4095–4098 zero/full/alternating), 64 generated (v1 seed 20261219) and 32 fresh
cases per binary. Both zero-tail mutants passed weak bounds but failed exact
counts first at 4097 and 4098 respectively (2 detected, 0 missed). Missing,
three-case, short, stale and reused batches rejected. Seeds are drawn after
compilation and retired in memory only. No durable privacy or verifier isolation.
No Rattle, proof, invariant checking, project integration or safety claim.

New suite, none removed, no prior runtime. Clean run 1.70 s including compilation.
Manual in-memory mutations disabling wide invalidation, bypassing admission and
forcing false header expectations each failed as intended.
