# Rattle Anything

**Port one piece at a time. Compare it with the original. Prove the properties that matter.**

Rattle Anything is a planned toolkit for migrating existing software to Rattle, creating new Rattle projects and strengthening proofs in existing ones. The first target is a small Rust function. The long-term goal is a complete application that no longer needs its original runtime.

**Status: planning.** There is no installable CLI, skill, MCP server or test suite yet. No dependencies are needed to read the [execution roadmap](ROADMAP.md). Start with [the first experiment](ROADMAP.md#first-experiment) for the proposed build and validation procedure.

A replay answers “Did these inputs produce the same results?” A proof answers “Does this implementation satisfy this contract under these assumptions?” The toolkit should show both answers, including what was never checked.

The design takes inspiration from [Rust Anything](https://github.com/erkamyaman/rust-anything) and is independent of that project and of Anthropic. [Rattle](https://github.com/anthropics/rattle) is an unaudited research preview. This plan is for trusted research workloads, not production deployment or verification of untrusted code.
