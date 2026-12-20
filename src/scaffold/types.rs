//! M14 Rust-to-Rattle type contract, identifier validation, slugging, and wire encoding.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use syn::{FnArg, GenericArgument, Pat, PathArguments, ReturnType, Signature, Type};

pub const WIRE_SCHEMA: &str = "rattle-anything/wire-v1";
pub const DEFAULT_MAX_SLICE_LEN: usize = 4098;
pub const MAX_ALLOWED_SLICE_LEN: usize = 65536;
pub const MAX_STREAM_BYTES: usize = 16 * 1024 * 1024;
pub const CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024;

/// Rattle/AnTT reserved, restricted, and prelude-shadowing identifiers forbidden as parameter names.
const RESERVED_PARAM_NAMES: &[&str] = &[
    "data",
    "open",
    "record",
    "module",
    "elim",
    "deriving",
    "specs",
    "types",
    "result",
    "package",
    "axiom",
    "abbrev",
    "unfold",
    "unfolding",
    "unfoldable",
    "ruleset",
    "mutual",
    "infix",
    "infixl",
    "infixr",
    "Type",
    "coe",
    "fcoe",
    "tcoe",
    "com",
    "hcom",
    "contracts",
    "tt",
    "length",
    "max",
    "min",
    "pos",
    "neg",
    "true",
    "false",
    "Ok",
    "Err",
    "Some",
    "None",
];

pub fn is_reserved_param_name(name: &str) -> bool {
    RESERVED_PARAM_NAMES.contains(&name)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScalarTy {
    Bool,
    U8,
    U16,
    U32,
    U64,
    Usize,
    I8,
    I16,
    I32,
    I64,
    Isize,
}

impl ScalarTy {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "bool" => Some(Self::Bool),
            "u8" => Some(Self::U8),
            "u16" => Some(Self::U16),
            "u32" => Some(Self::U32),
            "u64" => Some(Self::U64),
            "usize" => Some(Self::Usize),
            "i8" => Some(Self::I8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "isize" => Some(Self::Isize),
            _ => None,
        }
    }

    pub fn rust_name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::Usize => "usize",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::Isize => "isize",
        }
    }

    pub fn wire_width(self) -> usize {
        match self {
            Self::Bool | Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 => 4,
            Self::U64 | Self::Usize | Self::I64 | Self::Isize => 8,
        }
    }

    pub fn radix(self) -> u64 {
        match self {
            Self::Bool => 2,
            Self::U8 | Self::I8 => 256,
            Self::U16 | Self::I16 => 65536,
            _ => 65537,
        }
    }

    pub fn is_signed(self) -> bool {
        matches!(
            self,
            Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::Isize
        )
    }

    pub fn is_pointer_width(self) -> bool {
        matches!(self, Self::Usize | Self::Isize)
    }

    pub fn int_bounds(self) -> Option<(i128, i128)> {
        match self {
            Self::Bool => None,
            Self::U8 => Some((0, u8::MAX as i128)),
            Self::U16 => Some((0, u16::MAX as i128)),
            Self::U32 => Some((0, u32::MAX as i128)),
            Self::U64 | Self::Usize => Some((0, u64::MAX as i128)),
            Self::I8 => Some((i8::MIN as i128, i8::MAX as i128)),
            Self::I16 => Some((i16::MIN as i128, i16::MAX as i128)),
            Self::I32 => Some((i32::MIN as i128, i32::MAX as i128)),
            Self::I64 | Self::Isize => Some((i64::MIN as i128, i64::MAX as i128)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArgTy {
    Scalar { ty: ScalarTy },
    ByteArray { len: usize, is_ref: bool },
    ByteSlice,
}

impl ArgTy {
    pub fn rust_name(&self) -> String {
        match self {
            Self::Scalar { ty } => ty.rust_name().to_owned(),
            Self::ByteArray { len, is_ref: true } => format!("&[u8; {len}]"),
            Self::ByteArray { len, is_ref: false } => format!("[u8; {len}]"),
            Self::ByteSlice => "&[u8]".to_owned(),
        }
    }

    pub fn min_wire_width(&self) -> usize {
        match self {
            Self::Scalar { ty } => ty.wire_width(),
            Self::ByteArray { len, .. } => *len,
            Self::ByteSlice => 4,
        }
    }

    pub fn radix(&self) -> u64 {
        match self {
            Self::Scalar { ty } => ty.radix(),
            Self::ByteArray { len: 1, .. } => 256,
            Self::ByteArray { len: 2, .. } => 65536,
            Self::ByteArray { .. } | Self::ByteSlice => 65537,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RetTy {
    Scalar { ty: ScalarTy },
    Option { inner: ScalarTy },
    Result { ok: ScalarTy, err: ScalarTy },
}

impl RetTy {
    pub fn rust_name(self) -> String {
        match self {
            Self::Scalar { ty } => ty.rust_name().to_owned(),
            Self::Option { inner } => format!("Option<{}>", inner.rust_name()),
            Self::Result { ok, err } => format!("Result<{}, {}>", ok.rust_name(), err.rust_name()),
        }
    }

    pub fn scalars(self) -> Vec<ScalarTy> {
        match self {
            Self::Scalar { ty } => vec![ty],
            Self::Option { inner } => vec![inner],
            Self::Result { ok, err } => vec![ok, err],
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub is_mut: bool,
    pub ty: ArgTy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnitSig {
    pub name: String,
    pub params: Vec<Param>,
    pub ret: RetTy,
}

impl UnitSig {
    pub fn domain_size(&self) -> u64 {
        self.params
            .iter()
            .fold(1u64, |acc, p| acc.saturating_mul(p.ty.radix()))
    }

    pub fn is_exhaustive(&self) -> bool {
        self.domain_size() <= 65536
    }

    pub fn min_record_width(&self) -> usize {
        if self.params.is_empty() {
            1
        } else {
            self.params.iter().map(|p| p.ty.min_wire_width()).sum()
        }
    }

    pub fn has_bool(&self) -> bool {
        self.params
            .iter()
            .any(|p| matches!(p.ty, ArgTy::Scalar { ty: ScalarTy::Bool }))
    }

    pub fn has_slice(&self) -> bool {
        self.params.iter().any(|p| matches!(p.ty, ArgTy::ByteSlice))
    }

    pub fn needs_target_x86_64(&self) -> bool {
        self.params
            .iter()
            .any(|p| matches!(p.ty, ArgTy::Scalar { ty } if ty.is_pointer_width()))
            || self
                .ret
                .scalars()
                .into_iter()
                .any(ScalarTy::is_pointer_width)
    }

    pub fn used_read_scalars(&self) -> Vec<ScalarTy> {
        let mut out = std::collections::BTreeSet::new();
        for p in &self.params {
            if let ArgTy::Scalar { ty } = p.ty {
                out.insert(ty);
            }
            if matches!(p.ty, ArgTy::ByteSlice) {
                out.insert(ScalarTy::U32);
            }
        }
        out.into_iter().collect()
    }

    pub fn used_write_scalars(&self) -> Vec<ScalarTy> {
        let mut out = std::collections::BTreeSet::new();
        for s in self.ret.scalars() {
            out.insert(s);
        }
        out.into_iter().collect()
    }
}

pub fn check_ascii_ident(value: &str, label: &str) -> Result<(), String> {
    if value.is_empty()
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "{label} must be non-empty ASCII [A-Za-z0-9_-]: {value}"
        ));
    }
    Ok(())
}

pub fn unit_slug(unit_key: &str) -> Result<String, String> {
    let parts: Vec<&str> = unit_key.split("::").collect();
    if parts.len() < 2 {
        return Err(format!(
            "invalid unit key (expected PKG::[MOD::]FN): {unit_key}"
        ));
    }
    for part in &parts {
        check_ascii_ident(part, "unit key segment")?;
    }
    let sanitized: String = unit_key
        .replace("::", "_")
        .replace('-', "_")
        .to_ascii_lowercase();
    let prefix = if sanitized.len() > 32 {
        sanitized[..32].trim_end_matches('_')
    } else {
        sanitized.trim_end_matches('_')
    };
    let prefix = if prefix.is_empty() || prefix.as_bytes()[0].is_ascii_digit() {
        format!("u_{prefix}")
    } else {
        prefix.to_owned()
    };
    let digest = format!("{:x}", Sha256::digest(unit_key.as_bytes()));
    Ok(format!("{prefix}_{}", &digest[..8]))
}

fn parse_scalar(ty: &Type) -> Option<ScalarTy> {
    let Type::Path(p) = ty else { return None };
    if p.qself.is_some() {
        return None;
    }
    let name = p.path.get_ident()?.to_string();
    ScalarTy::from_name(&name)
}

fn parse_arg_ty(ty: &Type) -> Result<ArgTy, String> {
    if let Some(len) = crate::harness::byte_array_len(ty) {
        return Ok(ArgTy::ByteArray { len, is_ref: false });
    }
    if let Type::Reference(r) = ty {
        if r.mutability.is_some() {
            return Err("mutable reference parameter is unsupported in M14".into());
        }
        if r.lifetime.is_some() {
            return Err("explicit lifetime annotation is unsupported in M14".into());
        }
        if let Some(len) = crate::harness::byte_array_len(&r.elem) {
            return Ok(ArgTy::ByteArray { len, is_ref: true });
        }
        if let Type::Slice(s) = &*r.elem
            && parse_scalar(&s.elem) == Some(ScalarTy::U8)
        {
            return Ok(ArgTy::ByteSlice);
        }
        return Err("unsupported reference argument type (expected &[u8] or &[u8; N])".into());
    }
    parse_scalar(ty)
        .map(|ty| ArgTy::Scalar { ty })
        .ok_or_else(|| "unsupported M14 argument type (expected bool, u8..u64, usize, i8..i64, isize, &[u8], [u8; N], or &[u8; N])".into())
}

fn parse_ret_ty(ty: &Type) -> Result<RetTy, String> {
    if let Some(s) = parse_scalar(ty) {
        return Ok(RetTy::Scalar { ty: s });
    }
    let Type::Path(p) = ty else {
        return Err("unsupported M14 return type".into());
    };
    if p.qself.is_some() {
        return Err("qualified self return type is unsupported".into());
    }
    let names: Vec<_> = p
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let joined = names.join("::");
    let last = p.path.segments.last().ok_or("empty return type path")?;
    let PathArguments::AngleBracketed(args) = &last.arguments else {
        return Err("unsupported M14 return type (expected scalar, Option<scalar>, or Result<scalar, scalar>)".into());
    };
    let mut it = args.args.iter();
    match joined.as_str() {
        "Option" | "std::option::Option" | "core::option::Option" => {
            let (Some(GenericArgument::Type(inner)), None) = (it.next(), it.next()) else {
                return Err("Option return must have one scalar type argument".into());
            };
            let inner = parse_scalar(inner)
                .ok_or("Option<T> return requires a supported M14 scalar T")?;
            Ok(RetTy::Option { inner })
        }
        "Result" | "std::result::Result" | "core::result::Result" => {
            let (Some(GenericArgument::Type(ok)), Some(GenericArgument::Type(err)), None) =
                (it.next(), it.next(), it.next())
            else {
                return Err("Result return must have two scalar type arguments".into());
            };
            let ok = parse_scalar(ok).ok_or("Result<T, E> requires a supported M14 scalar T")?;
            let err = parse_scalar(err).ok_or("Result<T, E> requires a supported M14 scalar E")?;
            Ok(RetTy::Result { ok, err })
        }
        _ => Err("unsupported M14 return type (expected scalar, Option<scalar>, or Result<scalar, scalar>)".into()),
    }
}

pub fn parse_signature(sig: &Signature) -> Result<UnitSig, String> {
    if sig.asyncness.is_some()
        || sig.unsafety.is_some()
        || sig.abi.is_some()
        || sig.variadic.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
    {
        return Err("expected safe synchronous non-generic Rust function".into());
    }
    let name = sig.ident.to_string();
    check_ascii_ident(&name, "function name")?;
    if name == "main" || name.starts_with("__ra_") {
        return Err(format!(
            "function name collides with generated driver: {name}"
        ));
    }
    let ret = match &sig.output {
        ReturnType::Type(_, ty) => parse_ret_ty(ty)?,
        ReturnType::Default => return Err("unit return type () is unsupported in M14".into()),
    };
    let mut params = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for arg in &sig.inputs {
        let FnArg::Typed(pat_ty) = arg else {
            return Err("method receiver (&self) is unsupported in M14".into());
        };
        if !pat_ty.attrs.is_empty() {
            return Err("attributed parameter is unsupported in M14".into());
        }
        let Pat::Ident(pat_ident) = &*pat_ty.pat else {
            return Err(
                "parameter pattern must be a plain identifier (no wildcards or destructuring)"
                    .into(),
            );
        };
        if pat_ident.by_ref.is_some() || pat_ident.subpat.is_some() || !pat_ident.attrs.is_empty() {
            return Err(
                "unsupported parameter binding modifier (only `ident` or `mut ident` allowed)"
                    .into(),
            );
        }
        let pname = pat_ident.ident.to_string();
        check_ascii_ident(&pname, "parameter name")?;
        if RESERVED_PARAM_NAMES.contains(&pname.as_str()) || pname.starts_with("__ra_") {
            return Err(format!(
                "parameter name `{pname}` is reserved or shadows Rattle/AnTT clause identifiers"
            ));
        }
        if !seen.insert(pname.clone()) {
            return Err(format!("duplicate parameter name: {pname}"));
        }
        let ty = parse_arg_ty(&pat_ty.ty)?;
        params.push(Param {
            name: pname,
            is_mut: pat_ident.mutability.is_some(),
            ty,
        });
    }
    Ok(UnitSig { name, params, ret })
}

// --- Strict JSON witness parsing & rattle-wire-v1 encoding ---

pub fn parse_json_scalar(ty: ScalarTy, val: &serde_json::Value) -> Result<i128, String> {
    if ty == ScalarTy::Bool {
        return match val {
            serde_json::Value::Bool(b) => Ok(i128::from(*b)),
            _ => Err("expected JSON boolean for bool witness".into()),
        };
    }
    let serde_json::Value::Number(num) = val else {
        return Err(format!(
            "expected JSON integer for {} witness",
            ty.rust_name()
        ));
    };
    let n: i128 = if let Some(u) = num.as_u64() {
        i128::from(u)
    } else if let Some(i) = num.as_i64() {
        i128::from(i)
    } else {
        return Err(format!(
            "non-integer or out-of-range JSON number for {}",
            ty.rust_name()
        ));
    };
    let (lo, hi) = ty.int_bounds().unwrap();
    if n < lo || n > hi {
        return Err(format!(
            "witness value {n} out of range for {} ({lo}..={hi})",
            ty.rust_name()
        ));
    }
    Ok(n)
}

pub fn encode_scalar_le(ty: ScalarTy, n: i128, out: &mut Vec<u8>) {
    match ty {
        ScalarTy::Bool => out.push(if n != 0 { 1 } else { 0 }),
        ScalarTy::U8 => out.push(n as u8),
        ScalarTy::U16 => out.extend_from_slice(&(n as u16).to_le_bytes()),
        ScalarTy::U32 => out.extend_from_slice(&(n as u32).to_le_bytes()),
        ScalarTy::U64 | ScalarTy::Usize => out.extend_from_slice(&(n as u64).to_le_bytes()),
        ScalarTy::I8 => out.extend_from_slice(&(n as i8).to_le_bytes()),
        ScalarTy::I16 => out.extend_from_slice(&(n as i16).to_le_bytes()),
        ScalarTy::I32 => out.extend_from_slice(&(n as i32).to_le_bytes()),
        ScalarTy::I64 | ScalarTy::Isize => out.extend_from_slice(&(n as i64).to_le_bytes()),
    }
}

pub fn parse_json_bytes(
    val: &serde_json::Value,
    exact_len: Option<usize>,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    let bytes = match val {
        serde_json::Value::Array(arr) => {
            if arr.len() > max_len {
                return Err(format!(
                    "byte array length {} exceeds limit {max_len}",
                    arr.len()
                ));
            }
            let mut buf = Vec::with_capacity(arr.len());
            for item in arr {
                let b = parse_json_scalar(ScalarTy::U8, item)? as u8;
                buf.push(b);
            }
            buf
        }
        serde_json::Value::Object(obj)
            if exact_len.is_none() && obj.len() == 1 && obj.contains_key("rle") =>
        {
            let serde_json::Value::Array(runs) = &obj["rle"] else {
                return Err("rle value must be an array of [byte, count] pairs".into());
            };
            let mut buf = Vec::new();
            for run in runs {
                let serde_json::Value::Array(pair) = run else {
                    return Err("rle run must be [byte, count]".into());
                };
                if pair.len() != 2 {
                    return Err("rle run must have exactly 2 elements".into());
                }
                let byte = parse_json_scalar(ScalarTy::U8, &pair[0])? as u8;
                let count = parse_json_scalar(ScalarTy::U32, &pair[1])? as usize;
                if buf.len().saturating_add(count) > max_len {
                    return Err(format!("expanded rle slice exceeds limit {max_len}"));
                }
                buf.extend(std::iter::repeat_n(byte, count));
            }
            buf
        }
        _ => return Err("expected JSON array of bytes (or {\"rle\": ...} for &[u8])".into()),
    };
    if let Some(req) = exact_len
        && bytes.len() != req
    {
        return Err(format!(
            "expected byte array of exact length {req}, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

pub fn encode_witness_input(
    sig: &UnitSig,
    input: &serde_json::Value,
    max_slice_len: usize,
) -> Result<Vec<u8>, String> {
    let serde_json::Value::Array(items) = input else {
        return Err("witness input must be a JSON array matching parameter order".into());
    };
    if items.len() != sig.params.len() {
        return Err(format!(
            "witness input has {} elements, expected {}",
            items.len(),
            sig.params.len()
        ));
    }
    let mut out = Vec::new();
    if sig.params.is_empty() {
        out.push(0);
        return Ok(out);
    }
    for (param, val) in sig.params.iter().zip(items) {
        match &param.ty {
            ArgTy::Scalar { ty } => {
                let n = parse_json_scalar(*ty, val)?;
                encode_scalar_le(*ty, n, &mut out);
            }
            ArgTy::ByteArray { len, .. } => {
                let bytes = parse_json_bytes(val, Some(*len), *len)?;
                out.extend_from_slice(&bytes);
            }
            ArgTy::ByteSlice => {
                let bytes = parse_json_bytes(val, None, max_slice_len)?;
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(&bytes);
            }
        }
    }
    Ok(out)
}

pub fn encode_witness_ret(ret: RetTy, val: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match ret {
        RetTy::Scalar { ty } => {
            let n = parse_json_scalar(ty, val)?;
            encode_scalar_le(ty, n, &mut out);
        }
        RetTy::Option { inner } => match val {
            serde_json::Value::Null => out.push(0),
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Some") => {
                let n = parse_json_scalar(inner, &obj["Some"])?;
                out.push(1);
                encode_scalar_le(inner, n, &mut out);
            }
            _ => return Err("Option witness must be null or {\"Some\": value}".into()),
        },
        RetTy::Result { ok, err } => match val {
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Ok") => {
                let n = parse_json_scalar(ok, &obj["Ok"])?;
                out.push(0);
                encode_scalar_le(ok, n, &mut out);
            }
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Err") => {
                let n = parse_json_scalar(err, &obj["Err"])?;
                out.push(1);
                encode_scalar_le(err, n, &mut out);
            }
            _ => return Err("Result witness must be {\"Ok\": value} or {\"Err\": value}".into()),
        },
    }
    Ok(out)
}

/// Format a scalar witness value as an AnTT term in Rattle clause syntax.
pub fn antt_scalar_term(ty: ScalarTy, n: i128) -> String {
    if ty == ScalarTy::Bool {
        return if n != 0 { "true" } else { "false" }.to_owned();
    }
    if ty.is_signed() {
        if n >= 0 {
            format!("pos {n}")
        } else {
            let abs = n.unsigned_abs();
            format!("(pos 0 -ℤ pos {abs})")
        }
    } else {
        format!("{n}")
    }
}

/// Format an argument equality clause for `requires arg_k { ... }` in `<crate>_refute`.
pub fn antt_arg_constraint(
    param: &Param,
    val: &serde_json::Value,
    max_slice_len: usize,
) -> Result<String, String> {
    match &param.ty {
        ArgTy::Scalar { ty } => {
            let n = parse_json_scalar(*ty, val)?;
            Ok(format!("{} ≡ {}", param.name, antt_scalar_term(*ty, n)))
        }
        ArgTy::ByteArray { len, is_ref } => {
            let bytes = parse_json_bytes(val, Some(*len), *len)?;
            let list = antt_byte_list(&bytes);
            if *is_ref {
                Ok(format!("{}.now ≡ {list}", param.name))
            } else {
                Ok(format!("{} ≡ {list}", param.name))
            }
        }
        ArgTy::ByteSlice => {
            let bytes = parse_json_bytes(val, None, max_slice_len)?;
            let list = antt_byte_list(&bytes);
            Ok(format!("{}.now ≡ {list}", param.name))
        }
    }
}

fn antt_byte_list(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "[]".to_owned()
    } else {
        let mut s = String::new();
        for b in bytes {
            s.push_str(&format!("{b} ∷ "));
        }
        s.push_str("[]");
        format!("({s})")
    }
}

/// Format a concrete return witness value as a valid Rattle expression (used as body of `refute_<i>`).
pub fn rattle_ret_expr(ret: RetTy, val: &serde_json::Value) -> Result<String, String> {
    fn scalar_expr(ty: ScalarTy, n: i128) -> String {
        if ty == ScalarTy::Bool {
            return if n != 0 { "true" } else { "false" }.to_owned();
        }
        // Handle MIN literals without overflow in Rattle/Rust literal parsing.
        match (ty, n) {
            (ScalarTy::I8, -128) => "(-127i8 - 1)".into(),
            (ScalarTy::I16, -32768) => "(-32767i16 - 1)".into(),
            (ScalarTy::I32, -2147483648) => "(-2147483647i32 - 1)".into(),
            (ScalarTy::I64, -9223372036854775808) => "(-9223372036854775807i64 - 1)".into(),
            (ScalarTy::Isize, -9223372036854775808) => "(-9223372036854775807isize - 1)".into(),
            _ => format!("{n}{}", ty.rust_name()),
        }
    }
    match ret {
        RetTy::Scalar { ty } => Ok(scalar_expr(ty, parse_json_scalar(ty, val)?)),
        RetTy::Option { inner } => match val {
            serde_json::Value::Null => Ok("None".into()),
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Some") => {
                Ok(format!(
                    "Some({})",
                    scalar_expr(inner, parse_json_scalar(inner, &obj["Some"])?)
                ))
            }
            _ => Err("invalid Option witness".into()),
        },
        RetTy::Result { ok, err } => match val {
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Ok") => {
                Ok(format!(
                    "Ok({})",
                    scalar_expr(ok, parse_json_scalar(ok, &obj["Ok"])?)
                ))
            }
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Err") => {
                Ok(format!(
                    "Err({})",
                    scalar_expr(err, parse_json_scalar(err, &obj["Err"])?)
                ))
            }
            _ => Err("invalid Result witness".into()),
        },
    }
}
