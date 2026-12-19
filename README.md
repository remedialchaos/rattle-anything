# Rattle Anything

**Port one piece at a time. Compare it with the original. Prove the properties that matter.**

Rattle Anything is a planned toolkit for migrating existing software to Rattle, creating new Rattle projects and strengthening proofs in existing ones. The first target is a small Rust function. The long-term goal is a complete application that no longer needs its original runtime.

**Status: [feasibility passed for one byte function](FEASIBILITY.md).** The pinned compiler bootstrapped locally. Rattle checked a total `clamp_percent` against its specification, and the resulting executable matched Rust on all 256 inputs. A deliberately wrong cap failed verification. The [execution roadmap](ROADMAP.md) describes the planned CLI, skill and MCP server, not currently available commands.

From the repository root, with a recent Rust compiler and standard shell utilities:

```sh
sh feasibility/check-rust.sh
```

This runs the reference twice, checks all 256 possible byte inputs and rejects six bad recordings. It needs neither a model nor a Rattle installation.

A replay answers “Did these inputs produce the same results?” A proof answers “Does this implementation satisfy this contract under these assumptions?” The toolkit should show both answers, including what was never checked.

The design takes inspiration from [Rust Anything](https://github.com/erkamyaman/rust-anything) and is independent of that project and of Anthropic. [Rattle](https://github.com/anthropics/rattle) is an unaudited research preview. This plan is for trusted research workloads, not production deployment or verification of untrusted code.
