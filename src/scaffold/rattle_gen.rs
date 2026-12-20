//! Deterministic Rattle external Bazel project & protected `<crate>_refute` generator.
//! Every emitted codec, module header, and refutation form was natively verified in Step 0 on 3237c149.
use crate::scaffold::{
    types::{
        ArgTy, MAX_STREAM_BYTES, RetTy, ScalarTy, UnitSig, antt_arg_constraint, rattle_ret_expr,
    },
    validate::{BEGIN_IMPL, BEGIN_SPEC, END_IMPL, END_SPEC, Witness},
};
use std::collections::BTreeMap;

fn read_codec_fn(ty: ScalarTy) -> Option<&'static str> {
    match ty {
        ScalarTy::Bool | ScalarTy::U8 => None,
        ScalarTy::U16 => Some(
            r#"#[total]
fn __ra_read_u16_le(bytes: &[u8]) -> u16 {
    if let [b0, b1] = bytes {
        (*b0 as u16) | ((*b1 as u16) << 8)
    } else {
        0
    }
}
"#,
        ),
        ScalarTy::U32 => Some(
            r#"#[total]
fn __ra_read_u32_le(bytes: &[u8]) -> u32 {
    if let [b0, b1, b2, b3] = bytes {
        (*b0 as u32) | ((*b1 as u32) << 8) | ((*b2 as u32) << 16) | ((*b3 as u32) << 24)
    } else {
        0
    }
}
"#,
        ),
        ScalarTy::U64 => Some(
            r#"#[total]
fn __ra_read_u64_le(bytes: &[u8]) -> u64 {
    if let [b0, b1, b2, b3, b4, b5, b6, b7] = bytes {
        (*b0 as u64)
            | ((*b1 as u64) << 8)
            | ((*b2 as u64) << 16)
            | ((*b3 as u64) << 24)
            | ((*b4 as u64) << 32)
            | ((*b5 as u64) << 40)
            | ((*b6 as u64) << 48)
            | ((*b7 as u64) << 56)
    } else {
        0
    }
}
"#,
        ),
        ScalarTy::Usize => Some(
            r#"#[total]
fn __ra_read_usize_le(bytes: &[u8]) -> usize {
    if let [b0, b1, b2, b3, b4, b5, b6, b7] = bytes {
        ((*b0 as u64)
            | ((*b1 as u64) << 8)
            | ((*b2 as u64) << 16)
            | ((*b3 as u64) << 24)
            | ((*b4 as u64) << 32)
            | ((*b5 as u64) << 40)
            | ((*b6 as u64) << 48)
            | ((*b7 as u64) << 56)) as usize
    } else {
        0
    }
}
"#,
        ),
        ScalarTy::I8 => Some(
            r#"#[total]
fn __ra_read_i8_le(b: u8) -> i8 {
    let low: i8 = (b % 128) as i8;
    if b >= 128 { (low - 127) - 1 } else { low }
}
"#,
        ),
        ScalarTy::I16 => Some(
            r#"#[total]
fn __ra_read_i16_le(bytes: &[u8]) -> i16 {
    if let [b0, b1] = bytes {
        let low: i16 = (*b0 as i16) + ((*b1 % 128) as i16) * 256;
        if *b1 >= 128 { (low - 32767) - 1 } else { low }
    } else {
        0
    }
}
"#,
        ),
        ScalarTy::I32 => Some(
            r#"#[total]
fn __ra_read_i32_le(bytes: &[u8]) -> i32 {
    if let [b0, b1, b2, b3] = bytes {
        let low: i32 = (*b0 as i32)
            + (*b1 as i32) * 256
            + (*b2 as i32) * 65536
            + ((*b3 % 128) as i32) * 16777216;
        if *b3 >= 128 { (low - 2147483647) - 1 } else { low }
    } else {
        0
    }
}
"#,
        ),
        ScalarTy::I64 => Some(
            r#"#[total]
fn __ra_read_i64_le(bytes: &[u8]) -> i64 {
    if let [b0, b1, b2, b3, b4, b5, b6, b7] = bytes {
        let low: i64 = (*b0 as i64)
            + (*b1 as i64) * 256
            + (*b2 as i64) * 65536
            + (*b3 as i64) * 16777216
            + (*b4 as i64) * 4294967296
            + (*b5 as i64) * 1099511627776
            + (*b6 as i64) * 281474976710656
            + ((*b7 % 128) as i64) * 72057594037927936;
        if *b7 >= 128 { (low - 9223372036854775807) - 1 } else { low }
    } else {
        0
    }
}
"#,
        ),
        ScalarTy::Isize => Some(
            r#"#[total]
fn __ra_read_isize_le(bytes: &[u8]) -> isize {
    if let [b0, b1, b2, b3, b4, b5, b6, b7] = bytes {
        let low: i64 = (*b0 as i64)
            + (*b1 as i64) * 256
            + (*b2 as i64) * 65536
            + (*b3 as i64) * 16777216
            + (*b4 as i64) * 4294967296
            + (*b5 as i64) * 1099511627776
            + (*b6 as i64) * 281474976710656
            + ((*b7 % 128) as i64) * 72057594037927936;
        let v: i64 = if *b7 >= 128 { (low - 9223372036854775807) - 1 } else { low };
        v as isize
    } else {
        0
    }
}
"#,
        ),
    }
}

fn write_codec_fn(ty: ScalarTy) -> Option<&'static str> {
    match ty {
        ScalarTy::Bool | ScalarTy::U8 => None,
        ScalarTy::U16 => Some(
            r#"#[total]
fn __ra_write_u16_le(v: u16) -> [u8; 2] {
    [(v % 256) as u8, ((v >> 8) % 256) as u8]
}
"#,
        ),
        ScalarTy::U32 => Some(
            r#"#[total]
fn __ra_write_u32_le(v: u32) -> [u8; 4] {
    [
        (v % 256) as u8,
        ((v >> 8) % 256) as u8,
        ((v >> 16) % 256) as u8,
        ((v >> 24) % 256) as u8,
    ]
}
"#,
        ),
        ScalarTy::U64 => Some(
            r#"#[total]
fn __ra_write_u64_le(v: u64) -> [u8; 8] {
    [
        (v % 256) as u8,
        ((v >> 8) % 256) as u8,
        ((v >> 16) % 256) as u8,
        ((v >> 24) % 256) as u8,
        ((v >> 32) % 256) as u8,
        ((v >> 40) % 256) as u8,
        ((v >> 48) % 256) as u8,
        ((v >> 56) % 256) as u8,
    ]
}
"#,
        ),
        ScalarTy::Usize => Some(
            r#"#[total]
fn __ra_write_usize_le(v: usize) -> [u8; 8] {
    let w: u64 = v as u64;
    [
        (w % 256) as u8,
        ((w >> 8) % 256) as u8,
        ((w >> 16) % 256) as u8,
        ((w >> 24) % 256) as u8,
        ((w >> 32) % 256) as u8,
        ((w >> 40) % 256) as u8,
        ((w >> 48) % 256) as u8,
        ((w >> 56) % 256) as u8,
    ]
}
"#,
        ),
        ScalarTy::I8 => Some(
            r#"#[total]
fn __ra_write_i8_le(v: i8) -> u8 {
    if v >= 0 {
        v as u8
    } else {
        let low: i8 = (v + 127) + 1;
        (low as u8) + 128
    }
}
"#,
        ),
        ScalarTy::I16 => Some(
            r#"#[total]
fn __ra_write_i16_le(v: i16) -> [u8; 2] {
    if v >= 0 {
        [(v % 256) as u8, (v >> 8) as u8]
    } else {
        let low: i16 = (v + 32767) + 1;
        [(low % 256) as u8, ((low >> 8) as u8) + 128]
    }
}
"#,
        ),
        ScalarTy::I32 => Some(
            r#"#[total]
fn __ra_write_i32_le(v: i32) -> [u8; 4] {
    if v >= 0 {
        [
            (v % 256) as u8,
            ((v >> 8) % 256) as u8,
            ((v >> 16) % 256) as u8,
            (v >> 24) as u8,
        ]
    } else {
        let low: i32 = (v + 2147483647) + 1;
        [
            (low % 256) as u8,
            ((low >> 8) % 256) as u8,
            ((low >> 16) % 256) as u8,
            ((low >> 24) as u8) + 128,
        ]
    }
}
"#,
        ),
        ScalarTy::I64 => Some(
            r#"#[total]
fn __ra_write_i64_le(v: i64) -> [u8; 8] {
    if v >= 0 {
        [
            (v % 256) as u8,
            ((v >> 8) % 256) as u8,
            ((v >> 16) % 256) as u8,
            ((v >> 24) % 256) as u8,
            ((v >> 32) % 256) as u8,
            ((v >> 40) % 256) as u8,
            ((v >> 48) % 256) as u8,
            (v >> 56) as u8,
        ]
    } else {
        let low: i64 = (v + 9223372036854775807) + 1;
        [
            (low % 256) as u8,
            ((low >> 8) % 256) as u8,
            ((low >> 16) % 256) as u8,
            ((low >> 24) % 256) as u8,
            ((low >> 32) % 256) as u8,
            ((low >> 40) % 256) as u8,
            ((low >> 48) % 256) as u8,
            ((low >> 56) as u8) + 128,
        ]
    }
}
"#,
        ),
        ScalarTy::Isize => Some(
            r#"#[total]
fn __ra_write_isize_le(v: isize) -> [u8; 8] {
    let w: i64 = v as i64;
    if w >= 0 {
        [
            (w % 256) as u8,
            ((w >> 8) % 256) as u8,
            ((w >> 16) % 256) as u8,
            ((w >> 24) % 256) as u8,
            ((w >> 32) % 256) as u8,
            ((w >> 40) % 256) as u8,
            ((w >> 48) % 256) as u8,
            (w >> 56) as u8,
        ]
    } else {
        let low: i64 = (w + 9223372036854775807) + 1;
        [
            (low % 256) as u8,
            ((low >> 8) % 256) as u8,
            ((low >> 16) % 256) as u8,
            ((low >> 24) % 256) as u8,
            ((low >> 32) % 256) as u8,
            ((low >> 40) % 256) as u8,
            ((low >> 48) % 256) as u8,
            ((low >> 56) as u8) + 128,
        ]
    }
}
"#,
        ),
    }
}

fn emit_push_scalar(ty: ScalarTy, expr: &str, indent: &str) -> String {
    match ty {
        ScalarTy::Bool => format!("{indent}out.push(if {expr} {{ 1 }} else {{ 0 }});\n"),
        ScalarTy::U8 => format!("{indent}out.push({expr});\n"),
        ScalarTy::I8 => format!("{indent}out.push(__ra_write_i8_le({expr}));\n"),
        other => format!(
            "{indent}out.extend_from_slice(&__ra_write_{}_le({expr}));\n",
            other.rust_name()
        ),
    }
}

fn format_params(sig: &UnitSig, keep_mut: bool) -> String {
    sig.params
        .iter()
        .map(|p| {
            let m = if keep_mut && p.is_mut { "mut " } else { "" };
            format!("{m}{}: {}", p.name, p.ty.rust_name())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn generate_unit_rt(
    unit_key: &str,
    revision: &str,
    unit_digest: &str,
    sig: &UnitSig,
) -> String {
    let params = format_params(sig, true);
    let ret = sig.ret.rust_name();
    format!(
        "// Unit: {unit_key} (revision {revision}, unit_digest {unit_digest})\n\
         #[total]\n\
         pub fn {name}({params}) -> {ret}\n\
         {BEGIN_SPEC}    ensures todo_replace_spec {{ result ≡ result }} // TODO: replace with domain-complete ensures before --freeze\n\
         {END_SPEC}{{\n\
         {BEGIN_IMPL}    // TODO: supply the pure body\n\
         {END_IMPL}}}\n",
        name = sig.name,
    )
}

pub fn generate_main_rt(sig: &UnitSig, max_slice_len: usize) -> String {
    let mut s = String::new();
    if sig.needs_target_x86_64() {
        s.push_str("#![targets(\"x86_64-linux\")]\n");
    }
    s.push_str("mod unit;\nuse std::io::{self, Read};\n\n");

    for ty in sig.used_read_scalars() {
        if let Some(code) = read_codec_fn(ty) {
            s.push_str(code);
            s.push('\n');
        }
    }
    for ty in sig.used_write_scalars() {
        if let Some(code) = write_codec_fn(ty) {
            s.push_str(code);
            s.push('\n');
        }
    }

    s.push_str(&format!(
        "#[unconfined]\n\
         fn main() -> u8 {{\n\
             let mut input = Vec::new();\n\
             if io::stdin().take({}).read_to_end(&mut input).is_err() {{ return 1; }}\n\
             if input.len() > {} {{ return 2; }}\n\
             let mut data = input.as_slice();\n\
             let mut out = Vec::new();\n\
             while data.len() > 0 {{\n",
        MAX_STREAM_BYTES + 1,
        MAX_STREAM_BYTES
    ));

    let mut call_args = Vec::new();
    if sig.params.is_empty() {
        s.push_str("        let (trig, next) = data.split_at(1);\n");
        s.push_str("        if trig[0] != 0 { return 2; }\n");
        s.push_str("        data = next;\n");
    } else {
        for (idx, param) in sig.params.iter().enumerate() {
            let var = format!("__ra_arg_{idx}");
            match &param.ty {
                ArgTy::Scalar { ty } => {
                    let w = ty.wire_width();
                    s.push_str(&format!("        if data.len() < {w} {{ return 2; }}\n"));
                    s.push_str(&format!(
                        "        let (raw_{idx}, next) = data.split_at({w});\n"
                    ));
                    s.push_str("        data = next;\n");
                    match ty {
                        ScalarTy::Bool => {
                            s.push_str(&format!("        if raw_{idx}[0] > 1 {{ return 2; }}\n"));
                            s.push_str(&format!("        let {var}: bool = raw_{idx}[0] == 1;\n"));
                        }
                        ScalarTy::U8 => {
                            s.push_str(&format!("        let {var}: u8 = raw_{idx}[0];\n"));
                        }
                        ScalarTy::I8 => {
                            s.push_str(&format!(
                                "        let {var}: i8 = __ra_read_i8_le(raw_{idx}[0]);\n"
                            ));
                        }
                        other => {
                            s.push_str(&format!(
                                "        let {var}: {t} = __ra_read_{t}_le(raw_{idx});\n",
                                t = other.rust_name()
                            ));
                        }
                    }
                    call_args.push(var);
                }
                ArgTy::ByteArray { len, is_ref } => {
                    s.push_str(&format!("        if data.len() < {len} {{ return 2; }}\n"));
                    s.push_str(&format!(
                        "        let (raw_{idx}, next) = data.split_at({len});\n"
                    ));
                    s.push_str("        data = next;\n");
                    s.push_str(&format!("        let mut {var} = [0u8; {len}];\n"));
                    s.push_str(&format!("        let mut __ra_i_{idx}: usize = 0;\n"));
                    s.push_str(&format!("        while __ra_i_{idx} < {len} {{\n"));
                    s.push_str(&format!(
                        "            {var}[__ra_i_{idx}] = raw_{idx}[__ra_i_{idx}];\n"
                    ));
                    s.push_str(&format!("            __ra_i_{idx} += 1;\n"));
                    s.push_str("        }\n");
                    if *is_ref {
                        call_args.push(format!("&{var}"));
                    } else {
                        call_args.push(var);
                    }
                }
                ArgTy::ByteSlice => {
                    s.push_str("        if data.len() < 4 { return 2; }\n");
                    s.push_str(&format!(
                        "        let (len_{idx}, next) = data.split_at(4);\n"
                    ));
                    s.push_str(&format!(
                        "        let slen_{idx}: usize = __ra_read_u32_le(len_{idx}) as usize;\n"
                    ));
                    s.push_str(&format!(
                        "        if slen_{idx} > {max_slice_len} || next.len() < slen_{idx} {{ return 2; }}\n"
                    ));
                    s.push_str(&format!(
                        "        let ({var}, after_{idx}) = next.split_at(slen_{idx});\n"
                    ));
                    s.push_str(&format!("        data = after_{idx};\n"));
                    call_args.push(var);
                }
            }
        }
    }

    let call = format!("unit::{}({})", sig.name, call_args.join(", "));
    match sig.ret {
        RetTy::Scalar { ty } => {
            s.push_str(&format!("        let __ra_res = {call};\n"));
            s.push_str(&emit_push_scalar(ty, "__ra_res", "        "));
        }
        RetTy::Option { inner } => {
            s.push_str(&format!("        match {call} {{\n"));
            s.push_str("            None => out.push(0),\n");
            s.push_str("            Some(__ra_v) => {\n");
            s.push_str("                out.push(1);\n");
            s.push_str(&emit_push_scalar(inner, "__ra_v", "                "));
            s.push_str("            }\n");
            s.push_str("        }\n");
        }
        RetTy::Result { ok, err } => {
            s.push_str(&format!("        match {call} {{\n"));
            s.push_str("            Ok(__ra_v) => {\n");
            s.push_str("                out.push(0);\n");
            s.push_str(&emit_push_scalar(ok, "__ra_v", "                "));
            s.push_str("            }\n");
            s.push_str("            Err(__ra_e) => {\n");
            s.push_str("                out.push(1);\n");
            s.push_str(&emit_push_scalar(err, "__ra_e", "                "));
            s.push_str("            }\n");
            s.push_str("        }\n");
        }
    }

    s.push_str(
        "    }\n\
         match io::write_all(1, out.as_slice()) {\n\
             Ok(()) => 0,\n\
             Err(_) => 1,\n\
         }\n\
     }\n",
    );
    s
}

/// Generate the complete draft external Rattle Bazel module file map.
pub fn generate_scaffold_files(
    crate_name: &str,
    unit_key: &str,
    revision: &str,
    unit_digest: &str,
    sig: &UnitSig,
    max_slice_len: usize,
) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    files.insert(".bazelversion".into(), "9.3.1\n".into());
    files.insert(
        "MODULE.bazel".into(),
        "bazel_dep(name = \"rattle\")\n".into(),
    );
    files.insert(
        format!("{crate_name}/BUILD.bazel"),
        format!(
            "load(\"@rattle//bazel:rules.bzl\", \"rattle_binary\")\n\n\
             rattle_binary(\n\
                 name = \"{crate_name}\",\n\
                 proved = True,\n\
                 deps = [\"@rattle//library/std\"],\n\
             )\n"
        ),
    );
    files.insert(
        format!("{crate_name}/specs/Lib.antt"),
        "mod specs where\n".into(),
    );
    files.insert(
        format!("{crate_name}/proofs/Lib.antt"),
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n".into(),
    );
    files.insert(
        format!("{crate_name}/proofs/Invariants.antt"),
        "from RattleGenerated.Prelude use ThisTarget\nmod invariants ⦃this_target : ThisTarget⦄ where\n"
            .into(),
    );
    files.insert(
        format!("{crate_name}/src/unit.rt"),
        generate_unit_rt(unit_key, revision, unit_digest, sig),
    );
    files.insert(
        format!("{crate_name}/src/main.rt"),
        generate_main_rt(sig, max_slice_len),
    );
    files
}

/// Generate the standalone protected `<crate>_refute` library verifying `(ensures[input, refutation]) → ⊥`.
/// Imports ONLY `<crate>/specs/Lib.antt` and stdlib, NEVER the candidate's `proofs/`.
pub fn generate_refute_files(
    crate_name: &str,
    sig: &UnitSig,
    specs_antt: &str,
    proofs_lib_antt: Option<&str>,
    ensures_clauses: &[(String, String)],
    witnesses: &[Witness],
    max_slice_len: usize,
) -> Result<BTreeMap<String, String>, String> {
    let refute_crate = format!("{crate_name}_refute");
    let mut lib_rt = String::new();
    if sig.needs_target_x86_64() {
        lib_rt.push_str("#![targets(\"x86_64-linux\")]\n");
    }
    let params = format_params(sig, false);
    let ret = sig.ret.rust_name();

    let mut implication = String::new();
    for (_, body) in ensures_clauses {
        implication.push_str(&format!("        ({body})\n        → "));
    }
    implication.push('⊥');

    for (idx, w) in witnesses.iter().enumerate() {
        let serde_json::Value::Array(args) = &w.input else {
            return Err("witness input must be a JSON array".into());
        };
        let mut reqs = String::new();
        for (k, (param, val)) in sig.params.iter().zip(args).enumerate() {
            let constraint = antt_arg_constraint(param, val, max_slice_len)?;
            reqs.push_str(&format!("    requires arg_{k} {{ {constraint} }}\n"));
        }
        let refut_expr = rattle_ret_expr(sig.ret, &w.refutation)?;
        lib_rt.push_str(&format!(
            "#[total]\n\
             pub fn refute_{idx}({params}) -> {ret}\n\
             {reqs}    ensures contradiction {{\n\
             {implication}\n\
                 }}\n\
             {{\n\
                 {refut_expr}\n\
             }}\n\n"
        ));
    }

    let mut files = BTreeMap::new();
    files.insert(
        format!("{refute_crate}/BUILD.bazel"),
        format!(
            "load(\"@rattle//bazel:rules.bzl\", \"rattle_library\")\n\n\
             rattle_library(\n\
                 name = \"{refute_crate}\",\n\
                 proved = True,\n\
                 deps = [\"@rattle//library/std\"],\n\
             )\n"
        ),
    );
    files.insert(
        format!("{refute_crate}/specs/Lib.antt"),
        specs_antt.to_owned(),
    );
    files.insert(
        format!("{refute_crate}/proofs/Lib.antt"),
        proofs_lib_antt
            .unwrap_or("pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n")
            .to_owned(),
    );
    files.insert(format!("{refute_crate}/src/lib.rt"), lib_rt);
    Ok(files)
}
