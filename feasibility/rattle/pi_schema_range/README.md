# First Real Rust Module Proof: `pi-rs-schema::value::k_in_range`

Discovered automatically by `rattle-anything plan` on the public `remedialchaos/pi-rs` workspace (`--package pi-rs-schema`):

- **Source symbol:** `pi-rs-schema::value::k_in_range(n: i32, count: i32) -> bool` (`src/value.rs`, line 326)
- **Why chosen:** Only `Supported`, non-test pure leaf in `pi-rs-schema` — deterministic signed `i32` closed-interval predicate (`count <= n && n <= 21`) used by ECMAScript/JCS canonical JSON number formatting, with zero allocation, I/O, or external trait dependencies.
- **Manual proof effort:** Zero manual proof scripts beyond `auto`; both `k_in_range` (signed `≤ℤ`/`<ℤ` contract) and the overflow-free two's-complement decoder `read_i32_le` proved automatically as `#[total]`. Reusable closed-interval specification recorded in [range.antt](../proof_lib/range.antt).
- **What blocks migrating the rest of `pi-rs-schema`:** Heap `String`/`BTreeMap`/`Vec` JSON value representation, `f64` Ryu/ECMAScript float formatting, `serde`/`serde_json` derives and traits, and dynamic dispatch.

## Measured Result (2026-12-19)

- **Negative control (`21` → `20`):** Rejected at obligation `returns-clause-in_bounds`.
- **Final verdict SHA-256:** `e0ad521eba08b73b4da8d68e4b8834d96dc544d36e257a31db6c44b35582d9f7` (theorem `e9da3a941e6e92eaf0830105e7de6320158d60671f8a224ed553aee335898399`).
- **Differential replay:** 337/337 matched (81 `i32` boundary pairs including `i32::MIN`/`i32::MAX` + 256 seeded pairs), 5 truncation lengths exited `2` without output, and `/dev/full` exited `1`.
