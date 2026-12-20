//! Deterministic Rust differential reference harness generator (`rattle-anything/wire-v1`).
//! Uses Rust stdlib `from_le_bytes`/`to_le_bytes` (independent from Rattle's manual codecs),
//! silent panic hook, exit `3` with `panic:record=<index>` on stderr, and `pub fn __ra_call`
//! (with `mut` stripped) for `--standalone-copy`.
use crate::scaffold::{
    context::ScaffoldContext,
    types::{ArgTy, MAX_STREAM_BYTES, RetTy, ScalarTy, UnitSig},
};
use std::collections::BTreeMap;

fn emit_rust_write_scalar(ty: ScalarTy, expr: &str, indent: &str) -> String {
    match ty {
        ScalarTy::Bool => format!("{indent}out.push(if {expr} {{ 1 }} else {{ 0 }});\n"),
        ScalarTy::U8 => format!("{indent}out.push({expr});\n"),
        ScalarTy::I8 => format!("{indent}out.extend_from_slice(&({expr}).to_le_bytes());\n"),
        ScalarTy::Usize => {
            format!("{indent}out.extend_from_slice(&({expr} as u64).to_le_bytes());\n")
        }
        ScalarTy::Isize => {
            format!("{indent}out.extend_from_slice(&({expr} as i64).to_le_bytes());\n")
        }
        _ => format!("{indent}out.extend_from_slice(&({expr}).to_le_bytes());\n"),
    }
}

pub fn generate_reference_files(
    unit_key: &str,
    sig: &UnitSig,
    ctx: &ScaffoldContext,
    max_slice_len: usize,
    standalone_copy: bool,
) -> Result<BTreeMap<String, String>, String> {
    let mut files = BTreeMap::new();

    let cargo_toml = if standalone_copy {
        format!(
            "[package]\n\
             name = \"rattle-anything-reference\"\n\
             version = \"0.0.0\"\n\
             edition = \"{}\"\n\
             publish = false\n\n\
             [workspace]\n",
            ctx.edition
        )
    } else {
        let feat_list = ctx
            .features
            .iter()
            .map(|f| serde_json::to_string(f).expect("feature string"))
            .collect::<Vec<_>>()
            .join(", ");
        let default_feat = if ctx.default_features {
            "true"
        } else {
            "false"
        };
        let dep_path = match &ctx.workspace_rel {
            Some(rel) if !rel.is_empty() => format!("../src-snapshot/{rel}"),
            _ => "../src-snapshot".to_owned(),
        };
        format!(
            "[package]\n\
             name = \"rattle-anything-reference\"\n\
             version = \"0.0.0\"\n\
             edition = \"2024\"\n\
             publish = false\n\n\
             [workspace]\n\n\
             [dependencies]\n\
             subject = {{ package = \"{}\", path = \"{dep_path}\", default-features = {default_feat}, features = [{feat_list}] }}\n",
            ctx.package_name
        )
    };
    files.insert("Cargo.toml".into(), cargo_toml);

    let mut main_rs = String::new();
    main_rs.push_str(
        "// Generated M14 differential reference harness (rattle-anything/wire-v1).\n\
         // Compile with -C overflow-checks=yes -C panic=unwind.\n\
         #[cfg(not(panic = \"unwind\"))]\n\
         compile_error!(\"reference harness requires panic=unwind\");\n\
         use std::io::{self, Read, Write};\n\n",
    );

    let call_target = if standalone_copy {
        let fn_source = ctx
            .standalone_fn_source
            .as_deref()
            .ok_or("missing standalone function source")?;
        // Strip `mut` from wrapper parameters so `#![deny(warnings)]` never fails on `unused_mut` (S2).
        let wrapper_params = sig
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, p.ty.rust_name()))
            .collect::<Vec<_>>()
            .join(", ");
        let wrapper_args = sig
            .params
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        main_rs.push_str(&format!(
            "mod subject {{\n\
                 #![deny(warnings)]\n\
                 {fn_source}\n\
                 pub fn __ra_call({wrapper_params}) -> {ret} {{\n\
                     {name}({wrapper_args})\n\
                 }}\n\
             }}\n\n",
            ret = sig.ret.rust_name(),
            name = sig.name
        ));
        "subject::__ra_call".to_owned()
    } else {
        let (_, path) = unit_key.split_once("::").ok_or("invalid unit key")?;
        format!("subject::{path}")
    };

    main_rs.push_str(&format!(
        "fn main() {{\n\
             std::panic::set_hook(Box::new(|_| {{}}));\n\
             let mut input = Vec::new();\n\
             if io::stdin().take({}).read_to_end(&mut input).is_err() {{\n\
                 std::process::exit(1);\n\
             }}\n\
             if input.len() > {} {{\n\
                 std::process::exit(2);\n\
             }}\n\
             let mut data = input.as_slice();\n\
             let mut out: Vec<u8> = Vec::new();\n\
             let mut record_index: u64 = 0;\n\
             while !data.is_empty() {{\n",
        MAX_STREAM_BYTES + 1,
        MAX_STREAM_BYTES
    ));

    let mut call_args = Vec::new();
    if sig.params.is_empty() {
        main_rs.push_str("        if data[0] != 0 { std::process::exit(2); }\n");
        main_rs.push_str("        data = &data[1..];\n");
    } else {
        for (idx, param) in sig.params.iter().enumerate() {
            let var = format!("a{idx}");
            match &param.ty {
                ArgTy::Scalar { ty } => {
                    let w = ty.wire_width();
                    main_rs.push_str(&format!(
                        "        if data.len() < {w} {{ std::process::exit(2); }}\n\
                         let (raw_{idx}, next) = data.split_at({w});\n\
                         data = next;\n"
                    ));
                    match ty {
                        ScalarTy::Bool => {
                            main_rs.push_str(&format!(
                                "        if raw_{idx}[0] > 1 {{ std::process::exit(2); }}\n\
                                 let {var}: bool = raw_{idx}[0] == 1;\n"
                            ));
                        }
                        ScalarTy::U8 => {
                            main_rs.push_str(&format!("        let {var}: u8 = raw_{idx}[0];\n"));
                        }
                        ScalarTy::Usize => {
                            main_rs.push_str(&format!(
                                "        let {var}: usize = u64::from_le_bytes(raw_{idx}.try_into().unwrap()) as usize;\n"
                            ));
                        }
                        ScalarTy::Isize => {
                            main_rs.push_str(&format!(
                                "        let {var}: isize = i64::from_le_bytes(raw_{idx}.try_into().unwrap()) as isize;\n"
                            ));
                        }
                        other => {
                            main_rs.push_str(&format!(
                                "        let {var}: {t} = {t}::from_le_bytes(raw_{idx}.try_into().unwrap());\n",
                                t = other.rust_name()
                            ));
                        }
                    }
                    call_args.push(var);
                }
                ArgTy::ByteArray { len, is_ref } => {
                    main_rs.push_str(&format!(
                        "        if data.len() < {len} {{ std::process::exit(2); }}\n\
                         let (raw_{idx}, next) = data.split_at({len});\n\
                         data = next;\n\
                         let {var}: [u8; {len}] = raw_{idx}.try_into().unwrap();\n"
                    ));
                    if *is_ref {
                        call_args.push(format!("&{var}"));
                    } else {
                        call_args.push(var);
                    }
                }
                ArgTy::ByteSlice => {
                    main_rs.push_str(&format!(
                        "        if data.len() < 4 {{ std::process::exit(2); }}\n\
                         let (len_{idx}, next) = data.split_at(4);\n\
                         let slen_{idx} = u32::from_le_bytes(len_{idx}.try_into().unwrap()) as usize;\n\
                         if slen_{idx} > {max_slice_len} || next.len() < slen_{idx} {{ std::process::exit(2); }}\n\
                         let ({var}, after_{idx}) = next.split_at(slen_{idx});\n\
                         data = after_{idx};\n"
                    ));
                    call_args.push(var);
                }
            }
        }
    }

    main_rs.push_str(&format!(
        "        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> {} {{ {call_target}({}) }}));\n\
         let res = match outcome {{\n\
             Ok(v) => v,\n\
             Err(_) => {{\n\
                 let _ = writeln!(io::stderr(), \"panic:record={{record_index}}\");\n\
                 std::process::exit(3);\n\
             }}\n\
         }};\n",
        sig.ret.rust_name(),
        call_args.join(", ")
    ));

    match sig.ret {
        RetTy::Scalar { ty } => {
            main_rs.push_str(&emit_rust_write_scalar(ty, "res", "        "));
        }
        RetTy::Option { inner } => {
            main_rs.push_str("        match res {\n");
            main_rs.push_str("            None => out.push(0),\n");
            main_rs.push_str("            Some(v) => {\n");
            main_rs.push_str("                out.push(1);\n");
            main_rs.push_str(&emit_rust_write_scalar(inner, "v", "                "));
            main_rs.push_str("            }\n");
            main_rs.push_str("        }\n");
        }
        RetTy::Result { ok, err } => {
            main_rs.push_str("        match res {\n");
            main_rs.push_str("            Ok(v) => {\n");
            main_rs.push_str("                out.push(0);\n");
            main_rs.push_str(&emit_rust_write_scalar(ok, "v", "                "));
            main_rs.push_str("            }\n");
            main_rs.push_str("            Err(e) => {\n");
            main_rs.push_str("                out.push(1);\n");
            main_rs.push_str(&emit_rust_write_scalar(err, "e", "                "));
            main_rs.push_str("            }\n");
            main_rs.push_str("        }\n");
        }
    }

    main_rs.push_str(
        "        record_index += 1;\n\
             }\n\
             if io::stdout().write_all(&out).is_err() || io::stdout().flush().is_err() {\n\
                 std::process::exit(1);\n\
             }\n\
         }\n",
    );

    files.insert("src/main.rs".into(), main_rs);
    Ok(files)
}
