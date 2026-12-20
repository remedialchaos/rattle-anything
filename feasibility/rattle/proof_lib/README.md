# Pinned proof library

Use proof_lib.compose_specs(["byte_predicates", "slice_invariants"]) to obtain
specs/Lib.antt bytes and their provenance before freeze. Review the exact bytes.
The catalog is pinned to the compiler and SHA-256 of each source. Each source
starts with mod specs where and uses only single-line from MODULE use ITEM, ITEM
imports before public definitions. Keep exports unique. Addition takes cap first,
ranges take lower and upper bounds first. Byte tests classify individual bytes,
not whole UTF-8 sequences. See index.json for assumptions and negative controls.
Run tests/check-repair.py CLI --tree TREE --work WORK for native consumers.
