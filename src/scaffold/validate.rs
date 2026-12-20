//! Token/AST-level patch validation (closing B2/S7) and --freeze specification validator.
use crate::scaffold::types::{UnitSig, encode_witness_input, encode_witness_ret};
use serde::{Deserialize, Serialize};
use syn::visit::{self, Visit};

pub const BEGIN_SPEC: &str = "// BEGIN spec\n";
pub const END_SPEC: &str = "// END spec\n";
pub const BEGIN_IMPL: &str = "    // BEGIN implementation\n";
pub const END_IMPL: &str = "    // END implementation\n";
pub const MAX_EDIT_BYTES: usize = 65536;

const FORBIDDEN_IMPL_KEYWORDS: &[&str] = &[
    "fn",
    "struct",
    "enum",
    "union",
    "trait",
    "impl",
    "mod",
    "use",
    "type",
    "const",
    "static",
    "extern",
    "unsafe",
    "macro_rules",
    "ghost",
    "pub",
    "crate",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Witness {
    pub input: serde_json::Value,
    pub expected: serde_json::Value,
    pub refutation: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractClause {
    pub origin: Vec<String>,
    pub domain: String,
    pub failure: String,
    pub postcondition: String,
    pub examples: Vec<Witness>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractDoc {
    pub version: u32,
    pub unit_key: String,
    pub signature: UnitSig,
    pub max_slice_len: usize,
    pub assumptions: Vec<String>,
    pub checklist: Vec<String>,
    pub clauses: Vec<ContractClause>,
}

fn split_exact_region<'a>(
    text: &'a str,
    begin: &str,
    end: &str,
    label: &str,
) -> Result<(&'a str, &'a str, &'a str), String> {
    if text.matches(begin).count() != 1 || text.matches(end).count() != 1 {
        return Err(format!("{label}: missing or duplicate region markers"));
    }
    let (before, rest) = text.split_once(begin).unwrap();
    let (inner, after) = rest
        .split_once(end)
        .ok_or_else(|| format!("{label}: END marker appears before BEGIN marker"))?;
    Ok((before, inner, after))
}

/// Strictly scan an editable pure body inside `// BEGIN implementation .. // END implementation`.
/// Enforces:
/// - No block comments (`/*`), no string/char literals (`"`, `'`) (S7)
/// - Balanced `{}`, `()`, `[]` with brace depth NEVER dropping below 0 (B2)
/// - Zero `#` tokens (blocks all attributes including spaced `#[ unconfined ]`, `#[partial]`)
/// - Zero forbidden item/escape keywords
/// - Valid `syn::Block` with zero macros or items
pub fn validate_impl_body(edit: &str) -> Result<(), String> {
    if edit.len() > MAX_EDIT_BYTES {
        return Err("editable body exceeds 64 KiB".into());
    }
    if edit.trim().is_empty() {
        return Err("incomplete scaffold: empty implementation body".into());
    }
    if edit.contains("TODO")
        || edit.contains("BEGIN implementation")
        || edit.contains("END implementation")
    {
        return Err(
            "incomplete scaffold: TODO or region marker found in implementation body".into(),
        );
    }
    let bytes = edit.as_bytes();
    let mut i = 0;
    let mut brace_depth: i32 = 0;
    let mut paren_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // Line comment: skip to newline
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Reject block comments (S7)
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            return Err("block comments are forbidden inside editable implementation body".into());
        }
        // Reject string / char literals (S7; M14 v1 has no char/&str types)
        if b == b'"' || b == b'\'' {
            return Err(
                "string and char literals are forbidden inside editable implementation body".into(),
            );
        }
        // Reject all attributes (including spaced #[ unconfined ])
        if b == b'#' {
            return Err(
                "attributes (`#`) are forbidden inside editable implementation body".into(),
            );
        }
        match b {
            b'{' => brace_depth += 1,
            b'}' => {
                brace_depth -= 1;
                if brace_depth < 0 {
                    return Err("unbalanced closing brace `}` escapes implementation region".into());
                }
            }
            b'(' => paren_depth += 1,
            b')' => {
                paren_depth -= 1;
                if paren_depth < 0 {
                    return Err("unbalanced closing parenthesis `)` in implementation body".into());
                }
            }
            b'[' => bracket_depth += 1,
            b']' => {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    return Err("unbalanced closing bracket `]` in implementation body".into());
                }
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let word = &edit[start..i];
                if FORBIDDEN_IMPL_KEYWORDS.contains(&word) {
                    return Err(format!(
                        "forbidden keyword `{word}` inside editable implementation body"
                    ));
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    if brace_depth != 0 || paren_depth != 0 || bracket_depth != 0 {
        return Err("unbalanced delimiters in editable implementation body".into());
    }

    // Second layer: parse `{ <edit> }` as a syn::Block and reject any Item, Macro, Unsafe, Async, or Attributes.
    let wrapped = format!("{{\n{edit}\n}}");
    let block = syn::parse_str::<syn::Block>(&wrapped)
        .map_err(|e| format!("invalid implementation block syntax: {e}"))?;

    struct BlockGuard {
        error: Option<String>,
    }
    impl<'ast> Visit<'ast> for BlockGuard {
        fn visit_item(&mut self, _: &'ast syn::Item) {
            self.error
                .get_or_insert_with(|| "items are forbidden inside editable body".into());
        }
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            self.error.get_or_insert_with(|| {
                format!(
                    "macro invocation `{}` is forbidden inside editable body",
                    quote::ToTokens::to_token_stream(&m.path)
                )
            });
        }
        fn visit_attribute(&mut self, _: &'ast syn::Attribute) {
            self.error
                .get_or_insert_with(|| "attributes are forbidden inside editable body".into());
        }
        fn visit_expr(&mut self, e: &'ast syn::Expr) {
            match e {
                syn::Expr::Unsafe(_) => {
                    self.error
                        .get_or_insert_with(|| "unsafe block is forbidden".into());
                    return;
                }
                syn::Expr::Async(_) | syn::Expr::Await(_) => {
                    self.error
                        .get_or_insert_with(|| "async/await is forbidden".into());
                    return;
                }
                _ => {}
            }
            visit::visit_expr(self, e);
        }
    }
    let mut guard = BlockGuard { error: None };
    guard.visit_block(&block);
    if let Some(err) = guard.error {
        return Err(err);
    }
    Ok(())
}

/// Validate a candidate `src/unit.rt` against its frozen template from `review/scaffold/`.
pub fn validate_unit_file(frozen_template: &str, candidate: &str) -> Result<(), String> {
    let (t_before, _, t_after) =
        split_exact_region(frozen_template, BEGIN_IMPL, END_IMPL, "template")?;
    let expected_prefix = format!("{t_before}{BEGIN_IMPL}");
    let expected_suffix = format!("{END_IMPL}{t_after}");
    if !candidate.starts_with(&expected_prefix) || !candidate.ends_with(&expected_suffix) {
        return Err(
            "inline contract, signature, or markers changed outside editable region".into(),
        );
    }
    if candidate.len() < expected_prefix.len() + expected_suffix.len() {
        return Err("corrupted editable region".into());
    }
    let edit = &candidate[expected_prefix.len()..candidate.len() - expected_suffix.len()];
    validate_impl_body(edit)
}

/// Validate editable AnTT proof files (`proofs/Lib.antt` and `proofs/Invariants.antt`).
pub fn validate_proof_file(rel_path: &str, content: &str) -> Result<(), String> {
    if content.len() > MAX_EDIT_BYTES {
        return Err(format!("{rel_path} exceeds 64 KiB"));
    }
    if rel_path.ends_with("proofs/Invariants.antt")
        && (!content.contains("from RattleGenerated.Prelude use ThisTarget")
            || !content.contains("mod invariants ⦃this_target : ThisTarget⦄ where"))
    {
        return Err(format!(
            "{rel_path}: must retain required `ThisTarget` / `mod invariants` header"
        ));
    }
    Ok(())
}

/// Parse `ensures [name] { body }` clauses from the `// BEGIN spec .. // END spec` region.
/// Rejects `requires`, `TODO`, `todo_replace_spec`, empty specs, and trivial tautologies.
pub fn parse_and_validate_spec_region(
    spec_text: &str,
    sig: &UnitSig,
) -> Result<Vec<(String, String)>, String> {
    if spec_text.contains("TODO") || spec_text.contains("todo_replace_spec") {
        return Err("draft spec still contains TODO or todo_replace_spec placeholder".into());
    }
    // Strip line comments for scanning
    let cleaned: String = spec_text
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");

    let chars: Vec<char> = cleaned.chars().collect();
    let mut i = 0;
    let mut clauses = Vec::new();
    let mut idx = 0usize;

    let skip_ws = |pos: &mut usize| {
        while *pos < chars.len() && chars[*pos].is_whitespace() {
            *pos += 1;
        }
    };

    loop {
        skip_ws(&mut i);
        if i >= chars.len() {
            break;
        }
        // Read leading keyword
        let kw_start = i;
        while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
            i += 1;
        }
        let kw: String = chars[kw_start..i].iter().collect();
        if kw == "requires" {
            return Err(
                "`requires` clauses are forbidden in M14 v1 (total-domain ensures only)".into(),
            );
        }
        if kw != "ensures" {
            return Err(format!(
                "expected `ensures` clause inside // BEGIN spec region, found `{kw}`"
            ));
        }
        skip_ws(&mut i);
        // Optional clause name before `{`
        let clause_name = if i < chars.len() && chars[i] != '{' {
            let n_start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let n: String = chars[n_start..i].iter().collect();
            if n.is_empty() {
                return Err("malformed ensures clause name".into());
            }
            skip_ws(&mut i);
            n
        } else {
            format!("clause_{idx}")
        };
        if i >= chars.len() || chars[i] != '{' {
            return Err(format!("expected `{{` after `ensures {clause_name}`"));
        }
        i += 1; // consume `{`
        let body_start = i;
        let mut depth = 1i32;
        while i < chars.len() && depth > 0 {
            match chars[i] {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth > 0 {
                i += 1;
            }
        }
        if depth != 0 {
            return Err(format!("unclosed `{{` in `ensures {clause_name}`"));
        }
        let body: String = chars[body_start..i].iter().collect();
        i += 1; // consume `}`
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Err(format!("empty `ensures {clause_name}` clause"));
        }
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if matches!(
            compact.as_str(),
            "true" | "⊤" | "result≡result" | "true≡true"
        ) {
            return Err(format!(
                "tautological `ensures {clause_name}` clause rejected: `{trimmed}`"
            ));
        }
        let mentions_symbol =
            trimmed.contains("result") || sig.params.iter().any(|p| trimmed.contains(&p.name));
        if !mentions_symbol {
            return Err(format!(
                "`ensures {clause_name}` mentions neither `result` nor any parameter"
            ));
        }
        clauses.push((clause_name, trimmed.to_owned()));
        idx += 1;
    }

    if clauses.is_empty() {
        return Err("spec region must contain at least one `ensures` clause".into());
    }
    Ok(clauses)
}

/// Validate edited `draft/scaffold/<crate>/src/unit.rt` + `draft/contract.json` at `--freeze`.
pub fn validate_freeze(
    generated_unit_rt: &str,
    draft_unit_rt: &str,
    contract_raw: &str,
    unit_key: &str,
    sig: &UnitSig,
    max_slice_len: usize,
) -> Result<(Vec<(String, String)>, ContractDoc), String> {
    let (g_before, _, g_after) =
        split_exact_region(generated_unit_rt, BEGIN_SPEC, END_SPEC, "generated unit.rt")?;
    let (d_before, d_spec, d_after) =
        split_exact_region(draft_unit_rt, BEGIN_SPEC, END_SPEC, "draft unit.rt")?;
    if g_before != d_before || g_after != d_after {
        return Err(
            "draft unit.rt modified bytes outside // BEGIN spec .. // END spec (signature, markers, or body must stay untouched at --freeze)"
                .into(),
        );
    }
    let clauses = parse_and_validate_spec_region(d_spec, sig)?;

    let contract: ContractDoc =
        serde_json::from_str(contract_raw).map_err(|e| format!("invalid contract.json: {e}"))?;
    if contract.version != 2 {
        return Err(format!(
            "expected contract.json version 2, got {}",
            contract.version
        ));
    }
    if contract.unit_key != unit_key {
        return Err(format!(
            "contract.json unit_key `{}` does not match `{unit_key}`",
            contract.unit_key
        ));
    }
    if contract.signature != *sig {
        return Err("contract.json signature does not match planned Rust signature".into());
    }
    if contract.max_slice_len != max_slice_len {
        return Err("contract.json max_slice_len does not match --max-slice-len".into());
    }
    if contract.clauses.is_empty() {
        return Err("contract.json must have at least one clause".into());
    }
    let mut total_witnesses = 0usize;
    for clause in &contract.clauses {
        for (name, field) in [
            ("domain", &clause.domain),
            ("failure", &clause.failure),
            ("postcondition", &clause.postcondition),
        ] {
            if field.trim().is_empty() || field.contains("TODO") {
                return Err(format!(
                    "contract.json clause `{name}` is empty or contains TODO"
                ));
            }
        }
        for witness in &clause.examples {
            let _ = encode_witness_input(sig, &witness.input, max_slice_len)?;
            let exp = encode_witness_ret(sig.ret, &witness.expected)?;
            let refut = encode_witness_ret(sig.ret, &witness.refutation)?;
            if exp == refut {
                return Err(
                    "contract.json witness expected and refutation values are identical".into(),
                );
            }
            total_witnesses += 1;
        }
    }
    if total_witnesses < 2 {
        return Err(format!(
            "contract.json requires at least 2 boundary witnesses with refutations (found {total_witnesses})"
        ));
    }
    Ok((clauses, contract))
}
