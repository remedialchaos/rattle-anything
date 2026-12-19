# M7 snapshot comparison contract

Reference: `a062078`, `src/analysis/plan.rs::changes`, M2 `tests/check-analysis.py`
and `tests/fixtures/branches`. Only digest inequality for shared unit keys moves
across the boundary. No new snapshot validity requirements apply.

Rust retains snapshot validation: schema, package and target must match, and the
old revision and feature ID must match the old file and feature inventories.
Over the union of unit keys, an addition or removal is always changed. A shared
key changes iff its digest differs **or** its dependency sets differ. Rust compares
sets, not dependency order or multiplicity.

Compare decoded JSON strings as UTF-8 bytes, without hex parsing, case folding,
normalization, padding or truncation. Current digests are 64 bytes. Unequal byte
lengths imply changed in Rust, including short or overlong old strings. An old
64-byte string need not be ASCII or valid hex to enter the batch.

## Byte boundary

Each input record is exactly 64 old bytes followed by 64 new bytes. There is no
header, count, separator or text encoding on this binary stream. On success exit
0 and emit exactly one binary byte per record, in order: `0x00` for equal,
`0x01` for different. Empty input succeeds with empty output. Any incomplete
final record exits 2 with **no stdout**, even after complete records.

The total Rattle operation is `step(changed: bool, a: u8, b: u8) -> bool`,
returning `changed || (a != b)`. Start false for each record and fold over all
64 corresponding byte pairs. A mismatch stays set until the record ends.
Check the step independently from accumulation and stream framing. A step proof
does not establish record reset, byte alignment, batch order or error handling.

## Observable plan

Rust retains invalidation. Widen to the entire union in priority order for a
feature ID change, configuration change, or either inventory being incomplete
with a changed revision or nonempty changed set. Otherwise invalidate the changed
keys and all transitive callers using edges from **both** snapshots. Keep sorted
sets and exact reason strings. In M2, unchanged input invalidates nothing,
changing `limits::cap` alone also invalidates `api::left`, `api::right` and
`outer`, and selecting `fast,small` widens to the package.

`python3 -B tests/check-self.py OLD_CLI` checks the baseline against an independent
invalidation oracle. Append `NEW_CLI` to require byte-identical successful
`plan PACKAGE --since FILE --json` stdout for the research default (Rattle) and
explicit `--engine rust`, `shadow` and `rattle`. Ordinary Cargo defaults to Rust.
Output equality tests behavior, not which implementation actually ran.
