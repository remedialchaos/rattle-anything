//! Version 1 describes this adapter, not all capabilities of Rattle.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Supported,
    Unknown,
    NeedsRewrite,
    Blocked,
}

#[derive(Serialize)]
pub struct Rule {
    pub severity: Status,
    pub alternative: &'static str,
    probe: &'static str,
}

pub fn catalog() -> BTreeMap<&'static str, Rule> {
    use Status::*;
    [
        (
            "direct",
            Supported,
            "Keep the pure computation separate from I/O",
            "Run boundary cases and prove its contract",
        ),
        (
            "shape",
            NeedsRewrite,
            "Expose a small scalar or bounded byte interface",
            "Compile and exercise a typed runner",
        ),
        (
            "build",
            Blocked,
            "Isolate generated or native behavior outside the port",
            "Review generated sources and replay without a build hook",
        ),
        (
            "foreign",
            Blocked,
            "Keep foreign calls behind the original process boundary",
            "Replace the foreign call and verify the target",
        ),
        (
            "unsafe",
            Blocked,
            "Extract a safe computation",
            "Recheck safe source and run the full proof",
        ),
        (
            "async",
            Blocked,
            "Move scheduling into the original caller",
            "Prove the synchronous core separately",
        ),
        (
            "io",
            Blocked,
            "Separate effects from the computation",
            "Record process effects and qualify the boundary",
        ),
        (
            "numeric",
            NeedsRewrite,
            "Choose explicit overflow, conversion or bounds semantics",
            "Test extrema under checked overflow and prove bounds",
        ),
        (
            "float",
            NeedsRewrite,
            "Define NaN and rounding behavior or use a bounded integer",
            "Compare special values and prove the numeric contract",
        ),
        (
            "macro",
            Unknown,
            "Review expansion or replace it with explicit Rust",
            "Compare expanded behavior and reanalyze dependencies",
        ),
        (
            "cfg",
            Unknown,
            "Select and review each configuration",
            "Resolve active definitions in a trusted build",
        ),
        (
            "dispatch",
            Unknown,
            "Expose a direct statically selected function",
            "Resolve the implementation and replay each receiver",
        ),
        (
            "unresolved",
            Unknown,
            "Resolve the name or isolate the dependency",
            "Check the selected function and all possible callees",
        ),
        (
            "module",
            Unknown,
            "Use ordinary module files within the package",
            "Inventory every configured module",
        ),
        (
            "dependency",
            Unknown,
            "Pin and inventory external dependencies separately",
            "Compare the locked build and transitive source snapshots",
        ),
    ]
    .into_iter()
    .map(|(key, severity, alternative, probe)| {
        (
            key,
            Rule {
                severity,
                alternative,
                probe,
            },
        )
    })
    .collect()
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub line: usize,
    pub evidence: String,
}
impl Finding {
    pub fn new(rule: &str, line: usize, evidence: impl Into<String>) -> Self {
        Self {
            rule: rule.into(),
            line,
            evidence: evidence.into(),
        }
    }
}
