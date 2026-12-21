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
    if content.contains('\0') {
        return Err(format!("{rel_path}: NUL"));
    }
    let delimiter = |c: char| c.is_ascii_whitespace() || "(){}⦃⦄«»;,.@\"".contains(c);
    let mut tokens = Vec::new();
    let mut rest = content;
    while let Some(c) = rest.chars().next() {
        let prev = content[..content.len() - rest.len()].chars().next_back();
        if rest.starts_with("--") && prev.is_none_or(|p| delimiter(p) && p != '«') {
            rest = rest.split_once('\n').map_or("", |(_, s)| s);
        } else if rest.starts_with("{-") {
            rest = &rest[2..];
            let mut depth = 1;
            while depth > 0 {
                if let Some(s) = rest.strip_prefix("{-") {
                    depth += 1;
                    rest = s;
                } else if let Some(s) = rest.strip_prefix("-}") {
                    depth -= 1;
                    rest = s;
                } else {
                    rest = &rest[rest
                        .chars()
                        .next()
                        .ok_or("unclosed block comment")?
                        .len_utf8()..];
                }
            }
        } else if c == '"'
            || (prev.is_none_or(|p| delimiter(p) && !".«".contains(p))
                && (rest.starts_with("b\"") || rest.starts_with("b'")))
        {
            if c == 'b' {
                rest = &rest[1..];
            }
            let mut chars = rest.chars();
            let quote = chars.next().unwrap();
            loop {
                match chars.next() {
                    None | Some('\n') => return Err("unclosed literal".into()),
                    Some(ch) if ch == quote => break,
                    Some('\\') => {
                        chars.next().ok_or("unclosed escape")?;
                    }
                    _ => {}
                }
            }
            rest = chars.as_str();
            if c == 'b' && rest.chars().next().is_some_and(|p| !delimiter(p)) {
                return Err("invalid byte boundary".into());
            }
            tokens.push("<literal>");
        } else {
            let end = if delimiter(c) {
                c.len_utf8()
            } else {
                rest.find(delimiter).unwrap_or(rest.len())
            };
            let word = &rest[..end];
            rest = &rest[end..];
            if word.contains('#')
                || matches!(
                    word,
                    "axiom"
                        | "sorry"
                        | "admit"
                        | "postulate"
                        | "trusted"
                        | "unsafe"
                        | "unconfined"
                        | "partial"
                        | "TODO"
                )
            {
                return Err(format!("{rel_path}: forbidden proof token"));
            }
            if !c.is_ascii_whitespace() {
                tokens.push(word);
            }
        }
    }
    let has = |seq: &[&str]| tokens.windows(seq.len()).any(|w| w == seq);
    if !rel_path.ends_with("specs/Lib.antt") && has(&["mod", "specs"]) {
        return Err("forbidden proof module".into());
    }
    if rel_path.ends_with("proofs/Invariants.antt")
        && (!has(&[
            "from",
            "RattleGenerated",
            ".",
            "Prelude",
            "use",
            "ThisTarget",
        ]) || !has(&[
            "mod",
            "invariants",
            "⦃",
            "this_target",
            ":",
            "ThisTarget",
            "⦄",
            "where",
        ]))
    {
        return Err(format!(
            "{rel_path}: must retain required ThisTarget / mod invariants header"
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
    parse_and_validate_spec_region_ex(spec_text, sig, false)
}

/// Parse `ensures` clauses with optional enforcement of explicit, unique clause names (M17).
pub fn parse_and_validate_spec_region_ex(
    spec_text: &str,
    sig: &UnitSig,
    require_explicit_unique_names: bool,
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
    let mut seen_names = std::collections::BTreeSet::new();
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
        // Optional (or required for M17) clause name before `{`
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
            if require_explicit_unique_names {
                return Err(
                    "each `ensures` clause must have an explicit unique name (`ensures <name> { ... }`)"
                        .into(),
                );
            }
            format!("clause_{idx}")
        };
        if require_explicit_unique_names && !seen_names.insert(clause_name.clone()) {
            return Err(format!("duplicate `ensures` clause name `{clause_name}`"));
        }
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

const MAX_ADAPTER_WITNESSES: usize = 16;
const MAX_ADAPTER_WITNESS_EXPANDED_BYTES: usize = 16_384;

/// Reject JSON containing any duplicate object keys anywhere in the document.
pub fn check_no_duplicate_json_keys(raw: &str) -> Result<(), String> {
    struct NoDupValue;
    impl<'de> serde::Deserialize<'de> for NoDupValue {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = NoDupValue;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("valid JSON without duplicate keys")
                }
                fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_some<D: serde::Deserializer<'de>>(
                    self,
                    d: D,
                ) -> Result<Self::Value, D::Error> {
                    NoDupValue::deserialize(d)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<NoDupValue>()?.is_some() {}
                    Ok(NoDupValue)
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut keys = std::collections::BTreeSet::new();
                    while let Some(k) = map.next_key::<String>()? {
                        if !keys.insert(k.clone()) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate JSON key `{k}`"
                            )));
                        }
                        let _ = map.next_value::<NoDupValue>()?;
                    }
                    Ok(NoDupValue)
                }
            }
            deserializer.deserialize_any(V)
        }
    }
    serde_json::from_str::<NoDupValue>(raw)
        .map(|_| ())
        .map_err(|e| format!("invalid JSON: {e}"))
}

fn split_spec_and_impl_regions<'a>(
    text: &'a str,
    label: &str,
) -> Result<(&'a str, &'a str, &'a str, &'a str, &'a str), String> {
    if text.len() > MAX_EDIT_BYTES {
        return Err(format!("{label} exceeds 64 KiB"));
    }
    let (before_spec, spec, after_spec) = split_exact_region(text, BEGIN_SPEC, END_SPEC, label)?;
    let (between, impl_body, after_impl) =
        split_exact_region(after_spec, BEGIN_IMPL, END_IMPL, label)?;
    Ok((before_spec, spec, between, impl_body, after_impl))
}

fn witness_expanded_bytes(sig: &UnitSig, encoded_input: &[u8]) -> usize {
    let fixed_non_byte_len: usize = if sig.params.is_empty() {
        1
    } else {
        sig.params
            .iter()
            .map(|p| match p.ty {
                crate::scaffold::types::ArgTy::Scalar { ty } => ty.wire_width(),
                crate::scaffold::types::ArgTy::ByteArray { .. } => 0,
                crate::scaffold::types::ArgTy::ByteSlice => 4,
            })
            .sum()
    };
    encoded_input.len().saturating_sub(fixed_non_byte_len)
}

/// Validate an M17 adapter candidate `src/unit.rt` + `contract.json` against the regenerated
/// scaffold template, enforcing explicit unique named `ensures` clauses and strict witness bounds.
pub fn validate_adapter_freeze(
    generated_unit_rt: &str,
    candidate_unit_rt: &str,
    contract_raw: &str,
    unit_key: &str,
    sig: &UnitSig,
    max_slice_len: usize,
) -> Result<(Vec<(String, String)>, ContractDoc), String> {
    check_no_duplicate_json_keys(contract_raw)?;
    let (g_pre, _, g_mid, _, g_post) =
        split_spec_and_impl_regions(generated_unit_rt, "generated unit.rt")?;
    let (c_pre, c_spec, c_mid, c_impl, c_post) =
        split_spec_and_impl_regions(candidate_unit_rt, "candidate unit.rt")?;
    if g_pre != c_pre || g_mid != c_mid || g_post != c_post {
        return Err(
            "candidate unit.rt modified immutable signature, headers, or markers outside spec/implementation regions"
                .into(),
        );
    }
    let clauses = parse_and_validate_spec_region_ex(c_spec, sig, true)?;
    validate_impl_body(c_impl)?;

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
        return Err("contract.json signature does not match analyzed signature".into());
    }
    if contract.max_slice_len != max_slice_len {
        return Err("contract.json max_slice_len does not match --max-slice-len".into());
    }
    if contract.clauses.is_empty() {
        return Err("contract.json must have at least one clause".into());
    }
    let mut total_witnesses = 0usize;
    let mut expanded_bytes = 0usize;
    let mut seen_inputs = std::collections::BTreeSet::new();
    let mut seen_refutations = std::collections::BTreeSet::new();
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
            let inp = encode_witness_input(sig, &witness.input, max_slice_len)?;
            let expanded_len = witness_expanded_bytes(sig, &inp);
            let exp = encode_witness_ret(sig.ret, &witness.expected)?;
            let refut = encode_witness_ret(sig.ret, &witness.refutation)?;
            if exp == refut {
                return Err(
                    "contract.json witness expected and refutation values are identical".into(),
                );
            }
            if sig.params.is_empty() {
                if !seen_refutations.insert(refut) {
                    return Err("duplicate zero-arity witness refutation in contract.json".into());
                }
            } else if !seen_inputs.insert(inp) {
                return Err("duplicate witness input in contract.json".into());
            }
            expanded_bytes = expanded_bytes.saturating_add(expanded_len);
            if expanded_bytes > MAX_ADAPTER_WITNESS_EXPANDED_BYTES {
                return Err(format!(
                    "contract.json expanded witness byte length exceeds {MAX_ADAPTER_WITNESS_EXPANDED_BYTES} B"
                ));
            }
            total_witnesses += 1;
            if total_witnesses > MAX_ADAPTER_WITNESSES {
                return Err(format!(
                    "contract.json has more than {MAX_ADAPTER_WITNESSES} witnesses"
                ));
            }
        }
    }
    let min_witnesses = if sig.params.is_empty() { 1 } else { 2 };
    if total_witnesses < min_witnesses {
        return Err(format!(
            "contract.json requires at least {min_witnesses} distinct witness(es) with refutations (found {total_witnesses})"
        ));
    }
    Ok((clauses, contract))
}

/// Validate a `--false-contract` (`impl_only = true`) or `--wrong-port` (`impl_only = false`)
/// control file against the regenerated template and frozen candidate `src/unit.rt`.
pub fn validate_adapter_control(
    generated_unit_rt: &str,
    candidate_unit_rt: &str,
    control_unit_rt: &str,
    sig: &UnitSig,
    impl_only: bool,
) -> Result<(), String> {
    let (g_pre, _, g_mid, _, g_post) =
        split_spec_and_impl_regions(generated_unit_rt, "generated unit.rt")?;
    let (c_pre, c_spec, c_mid, c_impl, c_post) =
        split_spec_and_impl_regions(candidate_unit_rt, "candidate unit.rt")?;
    let (k_pre, k_spec, k_mid, k_impl, k_post) =
        split_spec_and_impl_regions(control_unit_rt, "control unit.rt")?;

    if g_pre != c_pre || g_mid != c_mid || g_post != c_post {
        return Err("candidate unit.rt does not match regenerated adapter template".into());
    }
    if g_pre != k_pre || g_mid != k_mid || g_post != k_post {
        return Err(
            "control unit.rt modified immutable signature, headers, or markers outside spec/implementation regions"
                .into(),
        );
    }
    if k_impl == c_impl {
        return Err("control unit.rt must modify the implementation body".into());
    }
    if impl_only {
        if k_spec != c_spec {
            return Err(
                "--false-contract (impl-only) must keep // BEGIN spec .. // END spec byte-identical to candidate"
                    .into(),
            );
        }
        validate_impl_body(k_impl)?;
    } else {
        let _ = parse_and_validate_spec_region_ex(k_spec, sig, true)?;
        validate_impl_body(k_impl)?;
    }
    Ok(())
}

pub const MAX_REPAIR_PACKET_BYTES: usize = 32 * 1024;

/// Pre-export check for repair goal packets: parses JSON strictly and inspects decoded string
/// values to reject host path leakage (including JSON-escaped paths) and oversized payloads.
pub fn validate_repair_packet_export(packet_json: &str) -> Result<(), String> {
    if packet_json.len() > MAX_REPAIR_PACKET_BYTES {
        return Err(format!(
            "repair packet ({} B) exceeds {MAX_REPAIR_PACKET_BYTES} B export limit",
            packet_json.len()
        ));
    }
    check_no_duplicate_json_keys(packet_json)?;
    let val: serde_json::Value = serde_json::from_str(packet_json)
        .map_err(|e| format!("invalid repair packet JSON: {e}"))?;

    fn check_val(v: &serde_json::Value) -> Result<(), String> {
        match v {
            serde_json::Value::String(s) => {
                let lower = s.to_ascii_lowercase();
                for prefix in [
                    "/home/",
                    "/var/",
                    "/tmp/",
                    "/root/",
                    "/users/",
                    "/etc/",
                    "/usr/",
                    "/opt/",
                    "/private/",
                    "/mnt/",
                    "/workspace/",
                    "/github/",
                    "file://",
                    "\\\\",
                ] {
                    if lower.contains(prefix) {
                        return Err(format!(
                            "repair packet rejected before export: host path leakage (`{prefix}`)"
                        ));
                    }
                }
                if s.as_bytes().windows(3).any(|w| {
                    w[0].is_ascii_alphabetic() && w[1] == b':' && (w[2] == b'\\' || w[2] == b'/')
                }) {
                    return Err("repair packet rejected before export: drive path leakage".into());
                }
                Ok(())
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    check_val(item)?;
                }
                Ok(())
            }
            serde_json::Value::Object(map) => {
                for (k, val) in map {
                    check_val(&serde_json::Value::String(k.clone()))?;
                    check_val(val)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    check_val(&val)
}

/// Multi-file module-scoped repair patch validator (M24).
/// Strictly permits edits only inside reviewed `// BEGIN implementation .. // END implementation`
/// regions of `<crate>/src/{lib,main,unit}.rt` and `<crate>/proofs/{Lib,Invariants}.antt`,
/// verifying base digests match the frozen snapshot and rejecting any edit to specs, BUILD,
/// MODULE, refuters, signatures, inline contracts, or axioms.
pub fn validate_module_repair_patch(
    frozen_base: &std::collections::BTreeMap<String, String>,
    expected_base_digest: &str,
    proposed_edits: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (rel, content) in frozen_base {
        h.update((rel.len() as u64).to_le_bytes());
        h.update(rel.as_bytes());
        h.update((content.len() as u64).to_le_bytes());
        h.update(content.as_bytes());
    }
    let actual_base = format!("{:x}", h.finalize());
    if actual_base != expected_base_digest {
        return Err(format!(
            "stale repair base digest: expected {expected_base_digest}, got {actual_base}"
        ));
    }
    if proposed_edits.is_empty() {
        return Err("empty multi-file repair patch".into());
    }
    let mut accepted = Vec::with_capacity(proposed_edits.len());
    for (rel, new_content) in proposed_edits {
        if rel.is_empty()
            || rel.starts_with('/')
            || rel.contains("..")
            || rel.contains('\\')
            || rel.contains('\0')
        {
            return Err(format!("unsafe path in repair patch: `{rel}`"));
        }
        let base_content = frozen_base
            .get(rel)
            .ok_or_else(|| format!("file `{rel}` is not in frozen repair base"))?;
        let parts: Vec<&str> = rel.split('/').collect();
        if parts.len() != 3 {
            return Err(format!("immutable workspace file `{rel}` cannot be edited"));
        }
        let (crate_name, dir, file) = (parts[0], parts[1], parts[2]);
        if crate_name.ends_with("_refute") || crate_name.contains("_refute_") {
            return Err(format!(
                "refuter file `{rel}` is frozen and cannot be edited"
            ));
        }
        match (dir, file) {
            ("src", "lib.rt" | "main.rt" | "unit.rt") => {
                validate_unit_file(base_content, new_content).map_err(|e| format!("{rel}: {e}"))?;
            }
            ("proofs", "Lib.antt" | "Invariants.antt") => {
                validate_proof_file(&format!("proofs/{file}"), new_content)
                    .map_err(|e| format!("{rel}: {e}"))?;
            }
            _ => {
                return Err(format!(
                    "immutable file `{rel}` (specs, BUILD, models, or drivers) cannot be edited during repair"
                ));
            }
        }
        accepted.push(rel.clone());
    }
    Ok(accepted)
}

#[cfg(test)]
mod policy_tests {
    use super::validate_proof_file as check;
    #[test]
    fn antt_policy_preserves_tokens_and_roles() {
        let inv = "proofs/Invariants.antt";
        let lib = "proofs/Lib.antt";
        let header = "from RattleGenerated.Prelude use ThisTarget
mod invariants ⦃this_target : ThisTarget⦄ where";
        for bad in [
            "axiom",
            "axiom{-c-}foo",
            "sorry",
            "admit",
            "postulate",
            "trusted",
            "unsafe",
            "unconfined",
            "partial",
            "TODO",
            "#",
            "{-",
            "\"",
            "foo--bar axiom",
            "b'",
            "\0",
            "mod{-c-}specs",
        ] {
            assert!(check(lib, bad).is_err(), "{bad}");
            assert!(check(inv, &format!("{header}\n{bad}")).is_err());
        }
        assert!(check(inv, &format!("{{- {header} -}}")).is_err());
        assert!(check(inv, &format!("\"{}\"", header.replace('\n', " "))).is_err());
        assert!(check(lib, &"a".repeat(65537)).is_err());
        check(
            inv,
            &format!("{header}\nfoo' b'\"' b\"#\" {{- {{- axiom -}} -}} -- sorry"),
        )
        .unwrap();
        check("specs/Lib.antt", "mod specs where").unwrap();
    }
}
