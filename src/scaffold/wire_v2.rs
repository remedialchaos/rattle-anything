//! M20 structured value types, inherent methods, `rattle-anything/wire-v2` transport framing,
//! `rattle-anything/cases-v3` structured corpora, and Rust/Rattle codec generators.
use crate::scaffold::{
    types::{
        MAX_STREAM_BYTES, ScalarTy, check_ascii_ident, encode_scalar_le, is_reserved_param_name,
        parse_json_scalar,
    },
    validate::{BEGIN_IMPL, BEGIN_SPEC, END_IMPL, END_SPEC},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use syn::{
    Fields, FnArg, GenericArgument, Item, ItemEnum, ItemImpl, ItemStruct, Pat, PathArguments,
    ReturnType, Signature, Type,
};

pub const WIRE_V2_SCHEMA: &str = "rattle-anything/wire-v2";
pub const CASES_V3_SCHEMA: &str = "rattle-anything/cases-v3";
pub const WIRE_V2_MAGIC: &[u8; 4] = b"RAW2";
pub const WIRE_V2_VERSION: u16 = 2;
pub const MAX_WIRE_DEPTH: usize = 16;
pub const DEFAULT_MAX_STR_LEN: usize = 4096;
pub const DEFAULT_MAX_VEC_LEN: usize = 256;
pub const DEFAULT_MAX_SLICE_LEN_V2: usize = 4098;
pub const MAX_RECORDS_V2: usize = 65536;
pub const MAX_RECORD_BYTES_V2: usize = 1024 * 1024;
pub const MAX_RECORD_ALLOC_V2: usize = 256 * 1024;
pub const MAX_STREAM_ALLOC_V2: usize = 4 * 1024 * 1024;

const FORBIDDEN_IDENTITY_TYPES: &[&str] = &[
    "NonNull",
    "Rc",
    "Arc",
    "Cell",
    "RefCell",
    "UnsafeCell",
    "Mutex",
    "RwLock",
    "Box",
    "Weak",
    "Pin",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WireLimits {
    pub max_depth: usize,
    pub max_slice_len: usize,
    pub max_str_len: usize,
    pub max_vec_len: usize,
    pub max_record_bytes: usize,
    pub max_record_alloc: usize,
    pub max_stream_bytes: usize,
    pub max_stream_alloc: usize,
}

impl Default for WireLimits {
    fn default() -> Self {
        Self {
            max_depth: MAX_WIRE_DEPTH,
            max_slice_len: DEFAULT_MAX_SLICE_LEN_V2,
            max_str_len: DEFAULT_MAX_STR_LEN,
            max_vec_len: DEFAULT_MAX_VEC_LEN,
            max_record_bytes: MAX_RECORD_BYTES_V2,
            max_record_alloc: MAX_RECORD_ALLOC_V2,
            max_stream_bytes: MAX_STREAM_BYTES,
            max_stream_alloc: MAX_STREAM_ALLOC_V2,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueTy {
    Unit,
    Scalar { ty: ScalarTy },
    ByteArray { len: usize },
    ByteSlice,
    Str,
    String,
    Vec { elem: Box<ValueTy> },
    Tuple { elems: Vec<ValueTy> },
    Option { inner: Box<ValueTy> },
    Result { ok: Box<ValueTy>, err: Box<ValueTy> },
    Named { name: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FieldDef {
    pub name: Option<String>,
    pub ty: ValueTy,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StructDef {
    pub name: String,
    pub is_tuple: bool,
    #[serde(default)]
    pub is_unit: bool,
    pub fields: Vec<FieldDef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VariantFields {
    Unit,
    Tuple { elems: Vec<ValueTy> },
    Struct { fields: Vec<FieldDef> },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VariantDef {
    pub name: String,
    pub fields: VariantFields,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EnumDef {
    pub name: String,
    pub variants: Vec<VariantDef>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TypeDef {
    Struct(StructDef),
    Enum(EnumDef),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamMode {
    Owned,
    Ref,
    MutRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ParamV2 {
    pub name: String,
    pub is_mut_binding: bool,
    pub mode: ParamMode,
    pub ty: ValueTy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiverKind {
    None,
    Value,
    Ref,
    MutRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnitSigV2 {
    pub name: String,
    pub owner_type: Option<String>,
    pub receiver: ReceiverKind,
    pub params: Vec<ParamV2>,
    pub ret: ValueTy,
    pub type_defs: BTreeMap<String, TypeDef>,
    pub type_order: Vec<String>,
}

impl ValueTy {
    pub fn rattle_param_name(&self, mode: ParamMode, prefix: &str) -> String {
        match (self, mode) {
            (Self::ByteSlice, ParamMode::Ref) => "&[u8]".into(),
            (Self::Str, ParamMode::Ref) => "&str".into(),
            (ty, ParamMode::Owned) => ty.rattle_type_name(prefix),
            (ty, ParamMode::Ref) => format!("&{}", ty.rattle_type_name(prefix)),
            (ty, ParamMode::MutRef) => format!("&mut {}", ty.rattle_type_name(prefix)),
        }
    }

    pub fn rattle_type_name(&self, prefix: &str) -> String {
        match self {
            Self::Unit => "()".into(),
            Self::Scalar { ty } => ty.rust_name().into(),
            Self::ByteArray { len } => format!("[u8; {len}]"),
            Self::ByteSlice => "Vec<u8>".into(),
            Self::Str | Self::String => "String".into(),
            Self::Vec { elem } => format!("Vec<{}>", elem.rattle_type_name(prefix)),
            Self::Tuple { elems } => {
                if elems.len() == 1 {
                    format!("({},)", elems[0].rattle_type_name(prefix))
                } else {
                    format!(
                        "({})",
                        elems
                            .iter()
                            .map(|e| e.rattle_type_name(prefix))
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                }
            }
            Self::Option { inner } => format!("Option<{}>", inner.rattle_type_name(prefix)),
            Self::Result { ok, err } => format!(
                "Result<{}, {}>",
                ok.rattle_type_name(prefix),
                err.rattle_type_name(prefix)
            ),
            Self::Named { name } => {
                if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}{name}")
                }
            }
        }
    }

    pub fn contains_borrowed(&self) -> bool {
        match self {
            Self::ByteSlice | Self::Str => true,
            Self::Unit
            | Self::Scalar { .. }
            | Self::ByteArray { .. }
            | Self::String
            | Self::Named { .. } => false,
            Self::Vec { elem } | Self::Option { inner: elem } => elem.contains_borrowed(),
            Self::Tuple { elems } => elems.iter().any(Self::contains_borrowed),
            Self::Result { ok, err } => ok.contains_borrowed() || err.contains_borrowed(),
        }
    }

    pub fn needs_target_x86_64(&self, defs: &BTreeMap<String, TypeDef>) -> bool {
        match self {
            Self::Scalar { ty } => ty.is_pointer_width(),
            Self::Unit | Self::ByteArray { .. } | Self::ByteSlice | Self::Str | Self::String => {
                false
            }
            Self::Vec { elem } | Self::Option { inner: elem } => elem.needs_target_x86_64(defs),
            Self::Tuple { elems } => elems.iter().any(|e| e.needs_target_x86_64(defs)),
            Self::Result { ok, err } => {
                ok.needs_target_x86_64(defs) || err.needs_target_x86_64(defs)
            }
            Self::Named { name } => match defs.get(name) {
                Some(TypeDef::Struct(s)) => s.fields.iter().any(|f| f.ty.needs_target_x86_64(defs)),
                Some(TypeDef::Enum(e)) => e.variants.iter().any(|v| match &v.fields {
                    VariantFields::Unit => false,
                    VariantFields::Tuple { elems } => {
                        elems.iter().any(|t| t.needs_target_x86_64(defs))
                    }
                    VariantFields::Struct { fields } => {
                        fields.iter().any(|f| f.ty.needs_target_x86_64(defs))
                    }
                }),
                None => false,
            },
        }
    }
}

impl UnitSigV2 {
    pub fn input_types(&self) -> Vec<(String, ValueTy)> {
        let mut out = Vec::new();
        if let Some(owner) = &self.owner_type
            && self.receiver != ReceiverKind::None
        {
            out.push((
                "self".into(),
                ValueTy::Named {
                    name: owner.clone(),
                },
            ));
        }
        for p in &self.params {
            out.push((p.name.clone(), p.ty.clone()));
        }
        out
    }

    /// Output record layout: return value followed by post-state of `&mut self` (if any)
    /// and every `&mut` parameter in declaration order.
    pub fn output_types(&self) -> Vec<(String, ValueTy)> {
        let mut out = vec![("return".into(), self.ret.clone())];
        if let Some(owner) = &self.owner_type
            && self.receiver == ReceiverKind::MutRef
        {
            out.push((
                "self_post".into(),
                ValueTy::Named {
                    name: owner.clone(),
                },
            ));
        }
        for p in &self.params {
            if p.mode == ParamMode::MutRef {
                out.push((format!("{}_post", p.name), p.ty.clone()));
            }
        }
        out
    }

    pub fn needs_target_x86_64(&self) -> bool {
        self.input_types()
            .iter()
            .any(|(_, t)| t.needs_target_x86_64(&self.type_defs))
            || self
                .output_types()
                .iter()
                .any(|(_, t)| t.needs_target_x86_64(&self.type_defs))
    }
}

// --- Rust AST parsing and type resolution ---

fn check_forbidden_type(name: &str) -> Result<(), String> {
    if FORBIDDEN_IDENTITY_TYPES.contains(&name) {
        return Err(format!(
            "pointer/identity/interior-mutability type `{name}` is rejected in wire-v2"
        ));
    }
    Ok(())
}

fn parse_value_ty(
    ty: &Type,
    self_ty: Option<&str>,
    allow_borrowed: bool,
    depth: usize,
) -> Result<ValueTy, String> {
    if depth > MAX_WIRE_DEPTH {
        return Err(format!(
            "type nesting depth exceeds MAX_WIRE_DEPTH ({MAX_WIRE_DEPTH})"
        ));
    }
    match ty {
        Type::Ptr(_) => Err("raw pointer type (*const/*mut) is rejected in wire-v2".into()),
        Type::TraitObject(_) => {
            Err("unresolved trait object (dyn Trait) is rejected in wire-v2".into())
        }
        Type::ImplTrait(_) => Err("impl Trait is rejected in wire-v2".into()),
        Type::BareFn(_) => Err("function pointer type is rejected in wire-v2".into()),
        Type::Reference(r) => {
            if !allow_borrowed {
                return Err(
                    "borrowed type (&T / &mut T / &str / &[u8]) is forbidden in return or nested value position"
                        .into(),
                );
            }
            if r.lifetime.is_some() {
                return Err("explicit lifetime annotation is unsupported in wire-v2".into());
            }
            if r.mutability.is_some() {
                return Err("nested &mut reference is forbidden in wire-v2".into());
            }
            if let Type::Path(p) = &*r.elem
                && p.path.is_ident("str")
            {
                return Ok(ValueTy::Str);
            }
            if let Type::Slice(s) = &*r.elem
                && let Type::Path(p) = &*s.elem
                && p.path.is_ident("u8")
            {
                return Ok(ValueTy::ByteSlice);
            }
            Err(
                "unsupported borrowed type inside value (expected &str or &[u8] in param position)"
                    .into(),
            )
        }
        Type::Tuple(t) => {
            if t.elems.is_empty() {
                return Ok(ValueTy::Unit);
            }
            let mut elems = Vec::with_capacity(t.elems.len());
            for elem in &t.elems {
                elems.push(parse_value_ty(elem, self_ty, false, depth + 1)?);
            }
            Ok(ValueTy::Tuple { elems })
        }
        Type::Array(_) => {
            if let Some(len) = crate::harness::byte_array_len(ty) {
                Ok(ValueTy::ByteArray { len })
            } else {
                Err("only [u8; N] fixed arrays are supported in wire-v2".into())
            }
        }
        Type::Path(p) => {
            if p.qself.is_some() {
                return Err("qualified self path type is unsupported in wire-v2".into());
            }
            let segs: Vec<&syn::PathSegment> = p.path.segments.iter().collect();
            let last = *segs.last().ok_or("empty type path")?;
            let ident = last.ident.to_string();
            check_forbidden_type(&ident)?;
            if segs.len() == 1 && matches!(last.arguments, PathArguments::None) {
                if ident == "Self" {
                    let owner = self_ty.ok_or("Self outside inherent impl")?;
                    return Ok(ValueTy::Named {
                        name: owner.to_owned(),
                    });
                }
                if let Some(s) = ScalarTy::from_name(&ident) {
                    return Ok(ValueTy::Scalar { ty: s });
                }
                if ident == "String" {
                    return Ok(ValueTy::String);
                }
                if ident == "str" {
                    return Err("unsized str is unsupported (use &str or String)".into());
                }
                check_ascii_ident(&ident, "type name")?;
                return Ok(ValueTy::Named { name: ident });
            }
            let joined: String = segs
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            match joined.as_str() {
                "std::string::String" | "alloc::string::String" => {
                    if !matches!(last.arguments, PathArguments::None) {
                        return Err("String does not take generic arguments".into());
                    }
                    return Ok(ValueTy::String);
                }
                "Vec" | "std::vec::Vec" | "alloc::vec::Vec" => {
                    let PathArguments::AngleBracketed(args) = &last.arguments else {
                        return Err("Vec requires one type argument".into());
                    };
                    let mut it = args.args.iter();
                    let (Some(GenericArgument::Type(elem)), None) = (it.next(), it.next()) else {
                        return Err("Vec must have exactly one type argument".into());
                    };
                    let inner = parse_value_ty(elem, self_ty, false, depth + 1)?;
                    return Ok(ValueTy::Vec {
                        elem: Box::new(inner),
                    });
                }
                "Option" | "std::option::Option" | "core::option::Option" => {
                    let PathArguments::AngleBracketed(args) = &last.arguments else {
                        return Err("Option requires one type argument".into());
                    };
                    let mut it = args.args.iter();
                    let (Some(GenericArgument::Type(inner)), None) = (it.next(), it.next()) else {
                        return Err("Option must have exactly one type argument".into());
                    };
                    let inner_ty = parse_value_ty(inner, self_ty, false, depth + 1)?;
                    return Ok(ValueTy::Option {
                        inner: Box::new(inner_ty),
                    });
                }
                "Result" | "std::result::Result" | "core::result::Result" => {
                    let PathArguments::AngleBracketed(args) = &last.arguments else {
                        return Err("Result requires two type arguments".into());
                    };
                    let mut it = args.args.iter();
                    let (Some(GenericArgument::Type(ok)), Some(GenericArgument::Type(err)), None) =
                        (it.next(), it.next(), it.next())
                    else {
                        return Err("Result must have exactly two type arguments".into());
                    };
                    let ok_ty = parse_value_ty(ok, self_ty, false, depth + 1)?;
                    let err_ty = parse_value_ty(err, self_ty, false, depth + 1)?;
                    return Ok(ValueTy::Result {
                        ok: Box::new(ok_ty),
                        err: Box::new(err_ty),
                    });
                }
                _ => {}
            }
            if !matches!(last.arguments, PathArguments::None) {
                return Err(format!(
                    "generic nominal type `{joined}` is unsupported in wire-v2"
                ));
            }
            check_ascii_ident(&ident, "type name")?;
            Ok(ValueTy::Named { name: ident })
        }
        _ => Err("unsupported type syntax in wire-v2".into()),
    }
}

fn parse_param_v2(arg: &FnArg, self_ty: Option<&str>) -> Result<ParamV2, String> {
    let FnArg::Typed(pat_ty) = arg else {
        return Err("unexpected receiver in parameter list".into());
    };
    if !pat_ty.attrs.is_empty() {
        return Err("attributed parameter is unsupported in wire-v2".into());
    }
    let Pat::Ident(pat_ident) = &*pat_ty.pat else {
        return Err("parameter pattern must be a plain identifier".into());
    };
    if pat_ident.by_ref.is_some() || pat_ident.subpat.is_some() || !pat_ident.attrs.is_empty() {
        return Err("unsupported parameter binding modifier".into());
    }
    let pname = pat_ident.ident.to_string();
    check_ascii_ident(&pname, "parameter name")?;
    if is_reserved_param_name(&pname) || pname.starts_with("__ra_") {
        return Err(format!("parameter name `{pname}` is reserved"));
    }
    let (mode, ty) = match &*pat_ty.ty {
        Type::Reference(r) => {
            if r.lifetime.is_some() {
                return Err("explicit lifetime annotation is unsupported in wire-v2".into());
            }
            if r.mutability.is_some() {
                let inner = parse_value_ty(&r.elem, self_ty, false, 0)?;
                (ParamMode::MutRef, inner)
            } else if let Type::Path(p) = &*r.elem
                && p.path.is_ident("str")
            {
                (ParamMode::Ref, ValueTy::Str)
            } else if let Type::Slice(s) = &*r.elem
                && let Type::Path(p) = &*s.elem
                && p.path.is_ident("u8")
            {
                (ParamMode::Ref, ValueTy::ByteSlice)
            } else {
                let inner = parse_value_ty(&r.elem, self_ty, false, 0)?;
                (ParamMode::Ref, inner)
            }
        }
        other => (ParamMode::Owned, parse_value_ty(other, self_ty, false, 0)?),
    };
    Ok(ParamV2 {
        name: pname,
        is_mut_binding: pat_ident.mutability.is_some(),
        mode,
        ty,
    })
}

fn parse_struct_def(s: &ItemStruct) -> Result<StructDef, String> {
    if !s.generics.params.is_empty() || s.generics.where_clause.is_some() {
        return Err(format!(
            "generic struct `{}` is unsupported in wire-v2",
            s.ident
        ));
    }
    let name = s.ident.to_string();
    check_ascii_ident(&name, "struct name")?;
    match &s.fields {
        Fields::Named(named) => {
            let mut fields = Vec::with_capacity(named.named.len());
            for f in &named.named {
                let fname = f.ident.as_ref().ok_or("missing field ident")?.to_string();
                check_ascii_ident(&fname, "field name")?;
                let ty = parse_value_ty(&f.ty, None, false, 0)?;
                fields.push(FieldDef {
                    name: Some(fname),
                    ty,
                });
            }
            Ok(StructDef {
                name,
                is_tuple: false,
                is_unit: false,
                fields,
            })
        }
        Fields::Unnamed(unnamed) => {
            let mut fields = Vec::with_capacity(unnamed.unnamed.len());
            for f in &unnamed.unnamed {
                let ty = parse_value_ty(&f.ty, None, false, 0)?;
                fields.push(FieldDef { name: None, ty });
            }
            Ok(StructDef {
                name,
                is_tuple: true,
                is_unit: false,
                fields,
            })
        }
        Fields::Unit => Ok(StructDef {
            name,
            is_tuple: false,
            is_unit: true,
            fields: vec![],
        }),
    }
}

fn parse_enum_def(e: &ItemEnum) -> Result<EnumDef, String> {
    if !e.generics.params.is_empty() || e.generics.where_clause.is_some() {
        return Err(format!(
            "generic enum `{}` is unsupported in wire-v2",
            e.ident
        ));
    }
    let name = e.ident.to_string();
    check_ascii_ident(&name, "enum name")?;
    if e.variants.is_empty() {
        return Err(format!(
            "uninhabited enum `{name}` is unsupported in wire-v2"
        ));
    }
    let mut variants = Vec::with_capacity(e.variants.len());
    for v in &e.variants {
        if v.discriminant.is_some() {
            return Err(format!(
                "explicit enum discriminant on `{name}::{}` is unsupported in wire-v2",
                v.ident
            ));
        }
        let vname = v.ident.to_string();
        check_ascii_ident(&vname, "variant name")?;
        let fields = match &v.fields {
            Fields::Unit => VariantFields::Unit,
            Fields::Unnamed(u) => {
                let mut elems = Vec::with_capacity(u.unnamed.len());
                for f in &u.unnamed {
                    elems.push(parse_value_ty(&f.ty, None, false, 0)?);
                }
                VariantFields::Tuple { elems }
            }
            Fields::Named(n) => {
                let mut fields = Vec::with_capacity(n.named.len());
                for f in &n.named {
                    let fname = f.ident.as_ref().ok_or("missing variant field")?.to_string();
                    check_ascii_ident(&fname, "variant field name")?;
                    let ty = parse_value_ty(&f.ty, None, false, 0)?;
                    fields.push(FieldDef {
                        name: Some(fname),
                        ty,
                    });
                }
                VariantFields::Struct { fields }
            }
        };
        variants.push(VariantDef {
            name: vname,
            fields,
        });
    }
    Ok(EnumDef { name, variants })
}

fn collect_named_refs(ty: &ValueTy, out: &mut BTreeSet<String>) {
    match ty {
        ValueTy::Named { name } => {
            out.insert(name.clone());
        }
        ValueTy::Vec { elem } | ValueTy::Option { inner: elem } => collect_named_refs(elem, out),
        ValueTy::Tuple { elems } => {
            for e in elems {
                collect_named_refs(e, out);
            }
        }
        ValueTy::Result { ok, err } => {
            collect_named_refs(ok, out);
            collect_named_refs(err, out);
        }
        _ => {}
    }
}

fn validate_and_order_types(
    roots: &[ValueTy],
    available: &BTreeMap<String, TypeDef>,
) -> Result<(BTreeMap<String, TypeDef>, Vec<String>), String> {
    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    let mut used = BTreeMap::new();

    fn dfs(
        name: &str,
        depth: usize,
        available: &BTreeMap<String, TypeDef>,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        order: &mut Vec<String>,
        used: &mut BTreeMap<String, TypeDef>,
    ) -> Result<(), String> {
        if depth > MAX_WIRE_DEPTH {
            return Err(format!(
                "type `{name}` exceeds MAX_WIRE_DEPTH ({MAX_WIRE_DEPTH})"
            ));
        }
        if visited.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name.to_owned()) {
            return Err(format!(
                "cyclic nominal type `{name}` is unsupported in wire-v2"
            ));
        }
        let def = available
            .get(name)
            .ok_or_else(|| format!("unresolved nominal type `{name}`"))?
            .clone();
        let mut deps = BTreeSet::new();
        match &def {
            TypeDef::Struct(s) => {
                for f in &s.fields {
                    collect_named_refs(&f.ty, &mut deps);
                }
            }
            TypeDef::Enum(e) => {
                for v in &e.variants {
                    match &v.fields {
                        VariantFields::Unit => {}
                        VariantFields::Tuple { elems } => {
                            for t in elems {
                                collect_named_refs(t, &mut deps);
                            }
                        }
                        VariantFields::Struct { fields } => {
                            for f in fields {
                                collect_named_refs(&f.ty, &mut deps);
                            }
                        }
                    }
                }
            }
        }
        for dep in deps {
            dfs(&dep, depth + 1, available, visiting, visited, order, used)?;
        }
        visiting.remove(name);
        visited.insert(name.to_owned());
        order.push(name.to_owned());
        used.insert(name.to_owned(), def);
        Ok(())
    }

    let mut root_names = BTreeSet::new();
    for r in roots {
        collect_named_refs(r, &mut root_names);
    }
    for name in root_names {
        dfs(
            &name,
            0,
            available,
            &mut visiting,
            &mut visited,
            &mut order,
            &mut used,
        )?;
    }
    Ok((used, order))
}

fn parse_sig_v2(
    sig: &Signature,
    owner_type: Option<&str>,
    available: &BTreeMap<String, TypeDef>,
) -> Result<UnitSigV2, String> {
    if sig.asyncness.is_some()
        || sig.unsafety.is_some()
        || sig.abi.is_some()
        || sig.variadic.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
    {
        return Err("expected safe synchronous non-generic Rust function or method".into());
    }
    let name = sig.ident.to_string();
    check_ascii_ident(&name, "function name")?;
    if name == "main" || name.starts_with("__ra_") {
        return Err(format!(
            "function name collides with generated driver: {name}"
        ));
    }
    let ret = match &sig.output {
        ReturnType::Default => ValueTy::Unit,
        ReturnType::Type(_, ty) => parse_value_ty(ty, owner_type, false, 0)?,
    };
    if ret.contains_borrowed() {
        return Err("borrowed return type is explicitly rejected in wire-v2".into());
    }

    let mut receiver = ReceiverKind::None;
    let mut params = Vec::new();
    let mut seen = BTreeSet::new();
    for (idx, arg) in sig.inputs.iter().enumerate() {
        match arg {
            FnArg::Receiver(r) => {
                if idx != 0 || owner_type.is_none() {
                    return Err(
                        "receiver is only allowed as first parameter of inherent method".into(),
                    );
                }
                if r.colon_token.is_some() {
                    return Err(
                        "arbitrary self types (self: Box<Self>) are rejected in wire-v2".into(),
                    );
                }
                receiver = match (&r.reference, &r.mutability) {
                    (None, _) => ReceiverKind::Value,
                    (Some((_, Some(_))), _) => {
                        return Err(
                            "explicit lifetime on receiver is unsupported in wire-v2".into()
                        );
                    }
                    (Some((_, None)), None) => ReceiverKind::Ref,
                    (Some((_, None)), Some(_)) => ReceiverKind::MutRef,
                };
            }
            FnArg::Typed(_) => {
                let p = parse_param_v2(arg, owner_type)?;
                if !seen.insert(p.name.clone()) {
                    return Err(format!("duplicate parameter name: {}", p.name));
                }
                params.push(p);
            }
        }
    }

    let mut root_tys = vec![ret.clone()];
    if let Some(owner) = owner_type {
        root_tys.push(ValueTy::Named {
            name: owner.to_owned(),
        });
    }
    for p in &params {
        root_tys.push(p.ty.clone());
    }
    let (type_defs, type_order) = validate_and_order_types(&root_tys, available)?;

    Ok(UnitSigV2 {
        name,
        owner_type: owner_type.map(str::to_owned),
        receiver,
        params,
        ret,
        type_defs,
        type_order,
    })
}

/// Extract a structured function or inherent method signature (`fn_name` or `Type::method`) from Rust source.
pub fn extract_unit_v2_from_source(source: &str, target: &str) -> Result<UnitSigV2, String> {
    let ast = syn::parse_file(source).map_err(|e| format!("failed to parse Rust source: {e}"))?;
    let mut available = BTreeMap::new();
    for item in &ast.items {
        match item {
            Item::Struct(s) => {
                if let Ok(def) = parse_struct_def(s) {
                    available.insert(def.name.clone(), TypeDef::Struct(def));
                }
            }
            Item::Enum(e) => {
                if let Ok(def) = parse_enum_def(e) {
                    available.insert(def.name.clone(), TypeDef::Enum(def));
                }
            }
            _ => {}
        }
    }

    if let Some((owner, method)) = target.split_once("::") {
        for item in &ast.items {
            if let Item::Impl(ItemImpl {
                trait_: None,
                generics,
                self_ty,
                items,
                ..
            }) = item
            {
                if !generics.params.is_empty() || generics.where_clause.is_some() {
                    continue;
                }
                if let Type::Path(p) = &**self_ty
                    && p.path.is_ident(owner)
                {
                    for impl_item in items {
                        if let syn::ImplItem::Fn(m) = impl_item
                            && m.sig.ident == method
                        {
                            return parse_sig_v2(&m.sig, Some(owner), &available);
                        }
                    }
                }
            }
        }
        return Err(format!(
            "inherent method `{owner}::{method}` not found (trait impls are rejected in wire-v2)"
        ));
    }

    for item in &ast.items {
        if let Item::Fn(f) = item
            && f.sig.ident == target
        {
            return parse_sig_v2(&f.sig, None, &available);
        }
    }
    Err(format!("function `{target}` not found in source"))
}

// --- Independent wire-v2 binary encoder & decoder ---

pub fn encode_json_value_v2(
    ty: &ValueTy,
    val: &serde_json::Value,
    defs: &BTreeMap<String, TypeDef>,
    limits: WireLimits,
    depth: usize,
    alloc: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if depth > limits.max_depth {
        return Err(format!("nesting depth exceeds limit {}", limits.max_depth));
    }
    match ty {
        ValueTy::Unit => match val {
            serde_json::Value::Null => Ok(()),
            serde_json::Value::Array(a) if a.is_empty() => Ok(()),
            _ => Err("expected null or [] for ()".into()),
        },
        ValueTy::Scalar { ty } => {
            let n = parse_json_scalar(*ty, val)?;
            encode_scalar_le(*ty, n, out);
            Ok(())
        }
        ValueTy::ByteArray { len } => {
            let serde_json::Value::Array(arr) = val else {
                return Err("expected JSON array for [u8; N]".into());
            };
            if arr.len() != *len {
                return Err(format!("expected [u8; {len}], got {}", arr.len()));
            }
            for item in arr {
                out.push(parse_json_scalar(ScalarTy::U8, item)? as u8);
            }
            Ok(())
        }
        ValueTy::ByteSlice => {
            let serde_json::Value::Array(arr) = val else {
                return Err("expected JSON array for &[u8]".into());
            };
            if arr.len() > limits.max_slice_len {
                return Err(format!(
                    "slice length {} exceeds {}",
                    arr.len(),
                    limits.max_slice_len
                ));
            }
            *alloc = alloc
                .checked_add(arr.len())
                .filter(|&a| a <= limits.max_record_alloc)
                .ok_or("record allocation budget exceeded")?;
            out.extend_from_slice(&(arr.len() as u32).to_le_bytes());
            for item in arr {
                out.push(parse_json_scalar(ScalarTy::U8, item)? as u8);
            }
            Ok(())
        }
        ValueTy::Str | ValueTy::String => {
            let serde_json::Value::String(s) = val else {
                return Err("expected JSON string for String/&str".into());
            };
            let bytes = s.as_bytes();
            if bytes.len() > limits.max_str_len {
                return Err(format!(
                    "string byte length {} exceeds {}",
                    bytes.len(),
                    limits.max_str_len
                ));
            }
            *alloc = alloc
                .checked_add(bytes.len())
                .filter(|&a| a <= limits.max_record_alloc)
                .ok_or("record allocation budget exceeded")?;
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
            Ok(())
        }
        ValueTy::Vec { elem } => {
            let serde_json::Value::Array(arr) = val else {
                return Err("expected JSON array for Vec<T>".into());
            };
            if arr.len() > limits.max_vec_len {
                return Err(format!(
                    "Vec length {} exceeds {}",
                    arr.len(),
                    limits.max_vec_len
                ));
            }
            *alloc = alloc
                .checked_add(arr.len().saturating_mul(8).max(8))
                .filter(|&a| a <= limits.max_record_alloc)
                .ok_or("record allocation budget exceeded")?;
            out.extend_from_slice(&(arr.len() as u32).to_le_bytes());
            for item in arr {
                encode_json_value_v2(elem, item, defs, limits, depth + 1, alloc, out)?;
            }
            Ok(())
        }
        ValueTy::Tuple { elems } => {
            let serde_json::Value::Array(arr) = val else {
                return Err("expected JSON array for tuple".into());
            };
            if arr.len() != elems.len() {
                return Err(format!(
                    "tuple arity mismatch: expected {}, got {}",
                    elems.len(),
                    arr.len()
                ));
            }
            for (t, v) in elems.iter().zip(arr) {
                encode_json_value_v2(t, v, defs, limits, depth + 1, alloc, out)?;
            }
            Ok(())
        }
        ValueTy::Option { inner } => match val {
            serde_json::Value::Null => {
                out.push(0);
                Ok(())
            }
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Some") => {
                out.push(1);
                encode_json_value_v2(inner, &obj["Some"], defs, limits, depth + 1, alloc, out)
            }
            _ => Err("Option value must be null or {\"Some\": ...}".into()),
        },
        ValueTy::Result { ok, err } => match val {
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Ok") => {
                out.push(0);
                encode_json_value_v2(ok, &obj["Ok"], defs, limits, depth + 1, alloc, out)
            }
            serde_json::Value::Object(obj) if obj.len() == 1 && obj.contains_key("Err") => {
                out.push(1);
                encode_json_value_v2(err, &obj["Err"], defs, limits, depth + 1, alloc, out)
            }
            _ => Err("Result value must be {\"Ok\": ...} or {\"Err\": ...}".into()),
        },
        ValueTy::Named { name } => match defs.get(name) {
            Some(TypeDef::Struct(s)) => {
                if s.is_tuple {
                    let serde_json::Value::Array(arr) = val else {
                        return Err(format!("expected JSON array for tuple struct `{name}`"));
                    };
                    if arr.len() != s.fields.len() {
                        return Err(format!("tuple struct `{name}` field count mismatch"));
                    }
                    for (f, v) in s.fields.iter().zip(arr) {
                        encode_json_value_v2(&f.ty, v, defs, limits, depth + 1, alloc, out)?;
                    }
                    Ok(())
                } else {
                    let serde_json::Value::Object(obj) = val else {
                        return Err(format!("expected JSON object for struct `{name}`"));
                    };
                    if obj.len() != s.fields.len() {
                        return Err(format!("struct `{name}` field count mismatch"));
                    }
                    for f in &s.fields {
                        let fname = f.name.as_deref().unwrap();
                        let v = obj
                            .get(fname)
                            .ok_or_else(|| format!("missing field `{fname}` on struct `{name}`"))?;
                        encode_json_value_v2(&f.ty, v, defs, limits, depth + 1, alloc, out)?;
                    }
                    Ok(())
                }
            }
            Some(TypeDef::Enum(e)) => {
                let (vname, payload) = match val {
                    serde_json::Value::String(s) => (s.as_str(), None),
                    serde_json::Value::Object(obj) if obj.len() == 1 => {
                        let (k, v) = obj.iter().next().unwrap();
                        (k.as_str(), Some(v))
                    }
                    _ => return Err(format!("invalid JSON enum value for `{name}`")),
                };
                let (idx, vdef) = e
                    .variants
                    .iter()
                    .enumerate()
                    .find(|(_, v)| v.name == vname)
                    .ok_or_else(|| format!("unknown variant `{vname}` on enum `{name}`"))?;
                out.extend_from_slice(&(idx as u32).to_le_bytes());
                match (&vdef.fields, payload) {
                    (VariantFields::Unit, None) => Ok(()),
                    (VariantFields::Unit, Some(serde_json::Value::Null)) => Ok(()),
                    (VariantFields::Tuple { elems }, Some(p)) => {
                        if elems.len() == 1 {
                            encode_json_value_v2(&elems[0], p, defs, limits, depth + 1, alloc, out)
                        } else {
                            let serde_json::Value::Array(arr) = p else {
                                return Err(format!("expected array for `{name}::{vname}`"));
                            };
                            if arr.len() != elems.len() {
                                return Err(format!("arity mismatch for `{name}::{vname}`"));
                            }
                            for (t, v) in elems.iter().zip(arr) {
                                encode_json_value_v2(t, v, defs, limits, depth + 1, alloc, out)?;
                            }
                            Ok(())
                        }
                    }
                    (VariantFields::Struct { fields }, Some(serde_json::Value::Object(obj))) => {
                        if obj.len() != fields.len() {
                            return Err(format!("field count mismatch for `{name}::{vname}`"));
                        }
                        for f in fields {
                            let fname = f.name.as_deref().unwrap();
                            let v = obj.get(fname).ok_or_else(|| {
                                format!("missing field `{fname}` on `{name}::{vname}`")
                            })?;
                            encode_json_value_v2(&f.ty, v, defs, limits, depth + 1, alloc, out)?;
                        }
                        Ok(())
                    }
                    _ => Err(format!("payload shape mismatch for `{name}::{vname}`")),
                }
            }
            None => Err(format!("unknown nominal type `{name}`")),
        },
    }
}

pub fn decode_value_v2(
    ty: &ValueTy,
    data: &mut &[u8],
    defs: &BTreeMap<String, TypeDef>,
    limits: WireLimits,
    depth: usize,
    alloc: &mut usize,
) -> Result<serde_json::Value, String> {
    if depth > limits.max_depth {
        return Err(format!("nesting depth exceeds limit {}", limits.max_depth));
    }
    let take = |buf: &mut &[u8], n: usize| -> Result<Vec<u8>, String> {
        if buf.len() < n {
            return Err("truncated wire-v2 payload".into());
        }
        let (head, tail) = buf.split_at(n);
        *buf = tail;
        Ok(head.to_vec())
    };
    match ty {
        ValueTy::Unit => Ok(serde_json::Value::Null),
        ValueTy::Scalar { ty } => {
            let raw = take(data, ty.wire_width())?;
            let val = match ty {
                ScalarTy::Bool => {
                    if raw[0] > 1 {
                        return Err(format!("invalid bool tag {}", raw[0]));
                    }
                    serde_json::Value::Bool(raw[0] == 1)
                }
                ScalarTy::U8 => serde_json::json!(raw[0]),
                ScalarTy::U16 => serde_json::json!(u16::from_le_bytes(raw.try_into().unwrap())),
                ScalarTy::U32 => serde_json::json!(u32::from_le_bytes(raw.try_into().unwrap())),
                ScalarTy::U64 | ScalarTy::Usize => {
                    serde_json::json!(u64::from_le_bytes(raw.try_into().unwrap()))
                }
                ScalarTy::I8 => serde_json::json!(i8::from_le_bytes(raw.try_into().unwrap())),
                ScalarTy::I16 => serde_json::json!(i16::from_le_bytes(raw.try_into().unwrap())),
                ScalarTy::I32 => serde_json::json!(i32::from_le_bytes(raw.try_into().unwrap())),
                ScalarTy::I64 | ScalarTy::Isize => {
                    serde_json::json!(i64::from_le_bytes(raw.try_into().unwrap()))
                }
            };
            Ok(val)
        }
        ValueTy::ByteArray { len } => {
            let raw = take(data, *len)?;
            Ok(serde_json::Value::Array(
                raw.into_iter().map(|b| serde_json::json!(b)).collect(),
            ))
        }
        ValueTy::ByteSlice => {
            let raw_len = take(data, 4)?;
            let len = u32::from_le_bytes(raw_len.try_into().unwrap()) as usize;
            if len > limits.max_slice_len {
                return Err(format!(
                    "slice length {len} exceeds {}",
                    limits.max_slice_len
                ));
            }
            *alloc = alloc
                .checked_add(len)
                .filter(|&a| a <= limits.max_record_alloc)
                .ok_or("record allocation budget exceeded")?;
            let raw = take(data, len)?;
            Ok(serde_json::Value::Array(
                raw.into_iter().map(|b| serde_json::json!(b)).collect(),
            ))
        }
        ValueTy::Str | ValueTy::String => {
            let raw_len = take(data, 4)?;
            let len = u32::from_le_bytes(raw_len.try_into().unwrap()) as usize;
            if len > limits.max_str_len {
                return Err(format!(
                    "string length {len} exceeds {}",
                    limits.max_str_len
                ));
            }
            *alloc = alloc
                .checked_add(len)
                .filter(|&a| a <= limits.max_record_alloc)
                .ok_or("record allocation budget exceeded")?;
            let raw = take(data, len)?;
            let s = String::from_utf8(raw).map_err(|_| "invalid UTF-8 in wire-v2 string")?;
            Ok(serde_json::Value::String(s))
        }
        ValueTy::Vec { elem } => {
            let raw_len = take(data, 4)?;
            let len = u32::from_le_bytes(raw_len.try_into().unwrap()) as usize;
            if len > limits.max_vec_len {
                return Err(format!("Vec length {len} exceeds {}", limits.max_vec_len));
            }
            *alloc = alloc
                .checked_add(len.saturating_mul(8).max(8))
                .filter(|&a| a <= limits.max_record_alloc)
                .ok_or("record allocation budget exceeded")?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_value_v2(elem, data, defs, limits, depth + 1, alloc)?);
            }
            Ok(serde_json::Value::Array(items))
        }
        ValueTy::Tuple { elems } => {
            let mut items = Vec::with_capacity(elems.len());
            for t in elems {
                items.push(decode_value_v2(t, data, defs, limits, depth + 1, alloc)?);
            }
            Ok(serde_json::Value::Array(items))
        }
        ValueTy::Option { inner } => {
            let tag = take(data, 1)?[0];
            match tag {
                0 => Ok(serde_json::Value::Null),
                1 => {
                    let v = decode_value_v2(inner, data, defs, limits, depth + 1, alloc)?;
                    Ok(serde_json::json!({ "Some": v }))
                }
                _ => Err(format!("invalid Option tag {tag}")),
            }
        }
        ValueTy::Result { ok, err } => {
            let tag = take(data, 1)?[0];
            match tag {
                0 => {
                    let v = decode_value_v2(ok, data, defs, limits, depth + 1, alloc)?;
                    Ok(serde_json::json!({ "Ok": v }))
                }
                1 => {
                    let v = decode_value_v2(err, data, defs, limits, depth + 1, alloc)?;
                    Ok(serde_json::json!({ "Err": v }))
                }
                _ => Err(format!("invalid Result tag {tag}")),
            }
        }
        ValueTy::Named { name } => match defs.get(name) {
            Some(TypeDef::Struct(s)) => {
                if s.is_tuple {
                    let mut items = Vec::with_capacity(s.fields.len());
                    for f in &s.fields {
                        items.push(decode_value_v2(
                            &f.ty,
                            data,
                            defs,
                            limits,
                            depth + 1,
                            alloc,
                        )?);
                    }
                    Ok(serde_json::Value::Array(items))
                } else {
                    let mut obj = serde_json::Map::new();
                    for f in &s.fields {
                        let v = decode_value_v2(&f.ty, data, defs, limits, depth + 1, alloc)?;
                        obj.insert(f.name.clone().unwrap(), v);
                    }
                    Ok(serde_json::Value::Object(obj))
                }
            }
            Some(TypeDef::Enum(e)) => {
                let raw_tag = take(data, 4)?;
                let idx = u32::from_le_bytes(raw_tag.try_into().unwrap()) as usize;
                let vdef = e
                    .variants
                    .get(idx)
                    .ok_or_else(|| format!("invalid enum tag {idx} for `{name}`"))?;
                match &vdef.fields {
                    VariantFields::Unit => Ok(serde_json::Value::String(vdef.name.clone())),
                    VariantFields::Tuple { elems } => {
                        let p = if elems.len() == 1 {
                            decode_value_v2(&elems[0], data, defs, limits, depth + 1, alloc)?
                        } else {
                            let mut items = Vec::with_capacity(elems.len());
                            for t in elems {
                                items.push(decode_value_v2(
                                    t,
                                    data,
                                    defs,
                                    limits,
                                    depth + 1,
                                    alloc,
                                )?);
                            }
                            serde_json::Value::Array(items)
                        };
                        let mut obj = serde_json::Map::new();
                        obj.insert(vdef.name.clone(), p);
                        Ok(serde_json::Value::Object(obj))
                    }
                    VariantFields::Struct { fields } => {
                        let mut inner = serde_json::Map::new();
                        for f in fields {
                            let v = decode_value_v2(&f.ty, data, defs, limits, depth + 1, alloc)?;
                            inner.insert(f.name.clone().unwrap(), v);
                        }
                        let mut obj = serde_json::Map::new();
                        obj.insert(vdef.name.clone(), serde_json::Value::Object(inner));
                        Ok(serde_json::Value::Object(obj))
                    }
                }
            }
            None => Err(format!("unknown nominal type `{name}`")),
        },
    }
}

pub fn encode_stream_v2(records: &[Vec<u8>], limits: WireLimits) -> Result<Vec<u8>, String> {
    if records.len() > MAX_RECORDS_V2 {
        return Err(format!("record count exceeds {MAX_RECORDS_V2}"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(WIRE_V2_MAGIC);
    out.extend_from_slice(&WIRE_V2_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for rec in records {
        if rec.len() > limits.max_record_bytes {
            return Err("record exceeds max_record_bytes".into());
        }
        out.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        out.extend_from_slice(rec);
        if out.len() > limits.max_stream_bytes {
            return Err("stream exceeds max_stream_bytes".into());
        }
    }
    Ok(out)
}

pub fn decode_stream_v2(
    bytes: &[u8],
    types: &[(String, ValueTy)],
    defs: &BTreeMap<String, TypeDef>,
    limits: WireLimits,
) -> Result<Vec<Vec<serde_json::Value>>, String> {
    if bytes.len() > limits.max_stream_bytes {
        return Err("stream exceeds max_stream_bytes".into());
    }
    if bytes.len() < 12 {
        return Err("truncated wire-v2 stream header".into());
    }
    if &bytes[0..4] != WIRE_V2_MAGIC {
        return Err("invalid wire-v2 magic (expected RAW2)".into());
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version != WIRE_V2_VERSION {
        return Err(format!("unsupported wire version {version} (expected 2)"));
    }
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    if flags != 0 {
        return Err(format!("non-zero wire-v2 flags {flags}"));
    }
    let count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if count > MAX_RECORDS_V2 {
        return Err("record count exceeds limit".into());
    }
    let mut cursor = &bytes[12..];
    let mut stream_alloc = 0usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor.len() < 4 {
            return Err("truncated record length prefix".into());
        }
        let rlen = u32::from_le_bytes(cursor[..4].try_into().unwrap()) as usize;
        cursor = &cursor[4..];
        if rlen > limits.max_record_bytes || cursor.len() < rlen {
            return Err("malformed or truncated record payload".into());
        }
        let (mut rec_slice, rest) = cursor.split_at(rlen);
        cursor = rest;
        let mut rec_alloc = 0usize;
        let mut vals = Vec::with_capacity(types.len());
        for (_, t) in types {
            vals.push(decode_value_v2(
                t,
                &mut rec_slice,
                defs,
                limits,
                0,
                &mut rec_alloc,
            )?);
        }
        if !rec_slice.is_empty() {
            return Err("trailing bytes inside wire-v2 record".into());
        }
        stream_alloc = stream_alloc
            .checked_add(rec_alloc)
            .filter(|&a| a <= limits.max_stream_alloc)
            .ok_or("stream allocation budget exceeded")?;
        out.push(vals);
    }
    if !cursor.is_empty() {
        return Err("trailing bytes at end of wire-v2 stream".into());
    }
    Ok(out)
}

// --- Structured corpus & negative probe generator (`rattle-anything/cases-v3`) ---

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

fn sample_value_v2(
    ty: &ValueTy,
    defs: &BTreeMap<String, TypeDef>,
    limits: WireLimits,
    state: &mut u64,
    depth: usize,
) -> serde_json::Value {
    match ty {
        ValueTy::Unit => serde_json::Value::Null,
        ValueTy::Scalar { ty } => match ty {
            ScalarTy::Bool => serde_json::Value::Bool((splitmix64(state) & 1) == 1),
            ScalarTy::U8 => serde_json::json!(splitmix64(state) as u8),
            ScalarTy::U16 => serde_json::json!(splitmix64(state) as u16),
            ScalarTy::U32 => serde_json::json!(splitmix64(state) as u32),
            ScalarTy::U64 | ScalarTy::Usize => serde_json::json!(splitmix64(state)),
            ScalarTy::I8 => serde_json::json!(splitmix64(state) as i8),
            ScalarTy::I16 => serde_json::json!(splitmix64(state) as i16),
            ScalarTy::I32 => serde_json::json!(splitmix64(state) as i32),
            ScalarTy::I64 | ScalarTy::Isize => serde_json::json!(splitmix64(state) as i64),
        },
        ValueTy::ByteArray { len } => serde_json::Value::Array(
            (0..*len)
                .map(|_| serde_json::json!(splitmix64(state) as u8))
                .collect(),
        ),
        ValueTy::ByteSlice => {
            let cap = limits.max_slice_len.min(32) + 1;
            let n = (splitmix64(state) as usize) % cap;
            serde_json::Value::Array(
                (0..n)
                    .map(|_| serde_json::json!(splitmix64(state) as u8))
                    .collect(),
            )
        }
        ValueTy::Str | ValueTy::String => {
            const SAMPLES: &[&str] = &["", "a", "hello", "rattle", "αβγ", "🦀", "line1\nline2"];
            let idx = (splitmix64(state) as usize) % (SAMPLES.len() + 2);
            if idx < SAMPLES.len() {
                serde_json::Value::String(SAMPLES[idx].to_owned())
            } else {
                let n = ((splitmix64(state) as usize) % 24) + 1;
                let s: String = (0..n)
                    .map(|_| (b'a' + ((splitmix64(state) % 26) as u8)) as char)
                    .collect();
                serde_json::Value::String(s)
            }
        }
        ValueTy::Vec { elem } => {
            let cap = if depth >= 2 {
                3
            } else {
                limits.max_vec_len.min(8) + 1
            };
            let n = (splitmix64(state) as usize) % cap;
            serde_json::Value::Array(
                (0..n)
                    .map(|_| sample_value_v2(elem, defs, limits, state, depth + 1))
                    .collect(),
            )
        }
        ValueTy::Tuple { elems } => serde_json::Value::Array(
            elems
                .iter()
                .map(|t| sample_value_v2(t, defs, limits, state, depth + 1))
                .collect(),
        ),
        ValueTy::Option { inner } => {
            if (splitmix64(state) & 1) == 0 {
                serde_json::Value::Null
            } else {
                serde_json::json!({
                    "Some": sample_value_v2(inner, defs, limits, state, depth + 1)
                })
            }
        }
        ValueTy::Result { ok, err } => {
            if (splitmix64(state) & 1) == 0 {
                serde_json::json!({
                    "Ok": sample_value_v2(ok, defs, limits, state, depth + 1)
                })
            } else {
                serde_json::json!({
                    "Err": sample_value_v2(err, defs, limits, state, depth + 1)
                })
            }
        }
        ValueTy::Named { name } => match defs.get(name).unwrap() {
            TypeDef::Struct(s) => {
                if s.is_tuple {
                    serde_json::Value::Array(
                        s.fields
                            .iter()
                            .map(|f| sample_value_v2(&f.ty, defs, limits, state, depth + 1))
                            .collect(),
                    )
                } else {
                    let mut obj = serde_json::Map::new();
                    for f in &s.fields {
                        obj.insert(
                            f.name.clone().unwrap(),
                            sample_value_v2(&f.ty, defs, limits, state, depth + 1),
                        );
                    }
                    serde_json::Value::Object(obj)
                }
            }
            TypeDef::Enum(e) => {
                let v = &e.variants[(splitmix64(state) as usize) % e.variants.len()];
                match &v.fields {
                    VariantFields::Unit => serde_json::Value::String(v.name.clone()),
                    VariantFields::Tuple { elems } => {
                        let p = if elems.len() == 1 {
                            sample_value_v2(&elems[0], defs, limits, state, depth + 1)
                        } else {
                            serde_json::Value::Array(
                                elems
                                    .iter()
                                    .map(|t| sample_value_v2(t, defs, limits, state, depth + 1))
                                    .collect(),
                            )
                        };
                        let mut obj = serde_json::Map::new();
                        obj.insert(v.name.clone(), p);
                        serde_json::Value::Object(obj)
                    }
                    VariantFields::Struct { fields } => {
                        let mut inner = serde_json::Map::new();
                        for f in fields {
                            inner.insert(
                                f.name.clone().unwrap(),
                                sample_value_v2(&f.ty, defs, limits, state, depth + 1),
                            );
                        }
                        let mut obj = serde_json::Map::new();
                        obj.insert(v.name.clone(), serde_json::Value::Object(inner));
                        serde_json::Value::Object(obj)
                    }
                }
            }
        },
    }
}

fn boundary_values_v2(
    ty: &ValueTy,
    defs: &BTreeMap<String, TypeDef>,
    limits: WireLimits,
    depth: usize,
) -> Vec<serde_json::Value> {
    match ty {
        ValueTy::Unit => vec![serde_json::Value::Null],
        ValueTy::Scalar { ty } => match ty {
            ScalarTy::Bool => vec![serde_json::json!(false), serde_json::json!(true)],
            ScalarTy::U8 => vec![
                serde_json::json!(0),
                serde_json::json!(1),
                serde_json::json!(255),
            ],
            ScalarTy::U16 => vec![
                serde_json::json!(0),
                serde_json::json!(1),
                serde_json::json!(u16::MAX),
            ],
            ScalarTy::U32 => vec![
                serde_json::json!(0),
                serde_json::json!(1),
                serde_json::json!(u32::MAX),
            ],
            ScalarTy::U64 | ScalarTy::Usize => {
                vec![
                    serde_json::json!(0),
                    serde_json::json!(1),
                    serde_json::json!(u64::MAX),
                ]
            }
            ScalarTy::I8 => vec![
                serde_json::json!(i8::MIN),
                serde_json::json!(0),
                serde_json::json!(i8::MAX),
            ],
            ScalarTy::I16 => vec![
                serde_json::json!(i16::MIN),
                serde_json::json!(0),
                serde_json::json!(i16::MAX),
            ],
            ScalarTy::I32 => vec![
                serde_json::json!(i32::MIN),
                serde_json::json!(0),
                serde_json::json!(i32::MAX),
            ],
            ScalarTy::I64 | ScalarTy::Isize => {
                vec![
                    serde_json::json!(i64::MIN),
                    serde_json::json!(0),
                    serde_json::json!(i64::MAX),
                ]
            }
        },
        ValueTy::ByteArray { len } => vec![
            serde_json::Value::Array(vec![serde_json::json!(0); *len]),
            serde_json::Value::Array(vec![serde_json::json!(255); *len]),
        ],
        ValueTy::ByteSlice => vec![serde_json::json!([]), serde_json::json!([0, 1, 255])],
        ValueTy::Str | ValueTy::String => {
            let max_s = "a".repeat(limits.max_str_len.min(512));
            vec![
                serde_json::json!(""),
                serde_json::json!("x"),
                serde_json::json!("αβ🦀"),
                serde_json::json!(max_s),
            ]
        }
        ValueTy::Vec { elem } => {
            let first = boundary_values_v2(elem, defs, limits, depth + 1)
                .into_iter()
                .next()
                .unwrap_or(serde_json::Value::Null);
            let max_n = if depth == 0 {
                limits.max_vec_len.min(64)
            } else {
                2
            };
            vec![
                serde_json::json!([]),
                serde_json::Value::Array(vec![first.clone()]),
                serde_json::Value::Array(vec![first; max_n]),
            ]
        }
        ValueTy::Tuple { elems } => {
            let firsts: Vec<_> = elems
                .iter()
                .map(|t| {
                    boundary_values_v2(t, defs, limits, depth + 1)
                        .into_iter()
                        .next()
                        .unwrap()
                })
                .collect();
            let lasts: Vec<_> = elems
                .iter()
                .map(|t| {
                    boundary_values_v2(t, defs, limits, depth + 1)
                        .into_iter()
                        .last()
                        .unwrap()
                })
                .collect();
            vec![
                serde_json::Value::Array(firsts),
                serde_json::Value::Array(lasts),
            ]
        }
        ValueTy::Option { inner } => {
            let mut out = vec![serde_json::Value::Null];
            for v in boundary_values_v2(inner, defs, limits, depth + 1)
                .into_iter()
                .take(2)
            {
                out.push(serde_json::json!({ "Some": v }));
            }
            out
        }
        ValueTy::Result { ok, err } => {
            let mut out = Vec::new();
            for v in boundary_values_v2(ok, defs, limits, depth + 1)
                .into_iter()
                .take(2)
            {
                out.push(serde_json::json!({ "Ok": v }));
            }
            for v in boundary_values_v2(err, defs, limits, depth + 1)
                .into_iter()
                .take(2)
            {
                out.push(serde_json::json!({ "Err": v }));
            }
            out
        }
        ValueTy::Named { name } => match defs.get(name).unwrap() {
            TypeDef::Struct(s) => {
                let firsts: Vec<_> = s
                    .fields
                    .iter()
                    .map(|f| {
                        boundary_values_v2(&f.ty, defs, limits, depth + 1)
                            .into_iter()
                            .next()
                            .unwrap()
                    })
                    .collect();
                let lasts: Vec<_> = s
                    .fields
                    .iter()
                    .map(|f| {
                        boundary_values_v2(&f.ty, defs, limits, depth + 1)
                            .into_iter()
                            .last()
                            .unwrap()
                    })
                    .collect();
                if s.is_tuple {
                    vec![
                        serde_json::Value::Array(firsts),
                        serde_json::Value::Array(lasts),
                    ]
                } else {
                    let mk = |vals: Vec<serde_json::Value>| {
                        let mut m = serde_json::Map::new();
                        for (f, v) in s.fields.iter().zip(vals) {
                            m.insert(f.name.clone().unwrap(), v);
                        }
                        serde_json::Value::Object(m)
                    };
                    vec![mk(firsts), mk(lasts)]
                }
            }
            TypeDef::Enum(e) => {
                let mut out = Vec::new();
                for v in &e.variants {
                    match &v.fields {
                        VariantFields::Unit => out.push(serde_json::Value::String(v.name.clone())),
                        VariantFields::Tuple { elems } => {
                            let p = if elems.len() == 1 {
                                boundary_values_v2(&elems[0], defs, limits, depth + 1)
                                    .into_iter()
                                    .next()
                                    .unwrap()
                            } else {
                                serde_json::Value::Array(
                                    elems
                                        .iter()
                                        .map(|t| {
                                            boundary_values_v2(t, defs, limits, depth + 1)
                                                .into_iter()
                                                .next()
                                                .unwrap()
                                        })
                                        .collect(),
                                )
                            };
                            let mut obj = serde_json::Map::new();
                            obj.insert(v.name.clone(), p);
                            out.push(serde_json::Value::Object(obj));
                        }
                        VariantFields::Struct { fields } => {
                            let mut inner = serde_json::Map::new();
                            for f in fields {
                                inner.insert(
                                    f.name.clone().unwrap(),
                                    boundary_values_v2(&f.ty, defs, limits, depth + 1)
                                        .into_iter()
                                        .next()
                                        .unwrap(),
                                );
                            }
                            let mut obj = serde_json::Map::new();
                            obj.insert(v.name.clone(), serde_json::Value::Object(inner));
                            out.push(serde_json::Value::Object(obj));
                        }
                    }
                }
                out
            }
        },
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireProbeV2 {
    pub label: String,
    pub stdin_hex: String,
    pub expected_exit: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CasesV3Doc {
    pub schema: String,
    pub wire_schema: String,
    pub limits: WireLimits,
    pub seed: u64,
    pub total_cases: usize,
    pub stream_hex: String,
    pub stream_sha256: String,
    pub negative_probes: Vec<WireProbeV2>,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub fn generate_cases_v3(
    sig: &UnitSigV2,
    limits: WireLimits,
    seed: u64,
    random_count: usize,
    exclude_records: &BTreeSet<Vec<u8>>,
) -> Result<CasesV3Doc, String> {
    let inputs = sig.input_types();
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut seen: BTreeSet<Vec<u8>> = exclude_records.clone();

    let encode_rec = |vals: &[serde_json::Value]| -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        let mut alloc = 0usize;
        for ((_, t), v) in inputs.iter().zip(vals) {
            encode_json_value_v2(t, v, &sig.type_defs, limits, 0, &mut alloc, &mut buf)?;
        }
        Ok(buf)
    };

    // 1. Boundary combinations (vary each input independently across its boundary values)
    let base: Vec<serde_json::Value> = inputs
        .iter()
        .map(|(_, t)| {
            boundary_values_v2(t, &sig.type_defs, limits, 0)
                .into_iter()
                .next()
                .unwrap_or(serde_json::Value::Null)
        })
        .collect();
    if let Ok(rec) = encode_rec(&base)
        && seen.insert(rec.clone())
    {
        records.push(rec);
    }
    for (idx, (_, t)) in inputs.iter().enumerate() {
        for bval in boundary_values_v2(t, &sig.type_defs, limits, 0) {
            let mut row = base.clone();
            row[idx] = bval;
            if let Ok(rec) = encode_rec(&row)
                && seen.insert(rec.clone())
            {
                records.push(rec);
            }
        }
    }

    // 2. Seeded random cases
    let mut state = seed;
    let mut added = 0usize;
    let mut attempts = 0usize;
    let max_attempts = random_count.saturating_mul(16).saturating_add(64);
    while added < random_count && attempts < max_attempts {
        attempts += 1;
        let row: Vec<_> = inputs
            .iter()
            .map(|(_, t)| sample_value_v2(t, &sig.type_defs, limits, &mut state, 0))
            .collect();
        if let Ok(rec) = encode_rec(&row)
            && seen.insert(rec.clone())
        {
            records.push(rec);
            added += 1;
        }
    }

    let stream = encode_stream_v2(&records, limits)?;
    let stream_sha256 = format!("{:x}", Sha256::digest(&stream));

    // 3. Negative probes
    let sample_rec = records.first().cloned().unwrap_or_default();
    let valid_one = encode_stream_v2(std::slice::from_ref(&sample_rec), limits)?;
    let mut probes = vec![
        WireProbeV2 {
            label: "bad_magic".into(),
            stdin_hex: hex_encode(b"BAD!00000000"),
            expected_exit: 2,
        },
        WireProbeV2 {
            label: "bad_version".into(),
            stdin_hex: hex_encode(&[b'R', b'A', b'W', b'2', 1, 0, 0, 0, 0, 0, 0, 0]),
            expected_exit: 2,
        },
        WireProbeV2 {
            label: "bad_flags".into(),
            stdin_hex: hex_encode(&[b'R', b'A', b'W', b'2', 2, 0, 1, 0, 0, 0, 0, 0]),
            expected_exit: 2,
        },
        WireProbeV2 {
            label: "truncated_header".into(),
            stdin_hex: hex_encode(b"RAW2\x02\x00"),
            expected_exit: 2,
        },
        WireProbeV2 {
            label: "truncated_record_len".into(),
            stdin_hex: hex_encode(&[b'R', b'A', b'W', b'2', 2, 0, 0, 0, 1, 0, 0, 0, 0x01]),
            expected_exit: 2,
        },
    ];
    let mut trailing_eof = valid_one.clone();
    trailing_eof.push(0x00);
    probes.push(WireProbeV2 {
        label: "trailing_byte_at_eof".into(),
        stdin_hex: hex_encode(&trailing_eof),
        expected_exit: 2,
    });
    let mut bad_inner = sample_rec.clone();
    bad_inner.push(0x00);
    let trailing_inner = encode_stream_v2(&[bad_inner], limits)?;
    probes.push(WireProbeV2 {
        label: "trailing_byte_in_record".into(),
        stdin_hex: hex_encode(&trailing_inner),
        expected_exit: 2,
    });
    if !sample_rec.is_empty() {
        let trunc = encode_stream_v2(&[sample_rec[..sample_rec.len() - 1].to_vec()], limits)?;
        probes.push(WireProbeV2 {
            label: "truncated_record_payload".into(),
            stdin_hex: hex_encode(&trunc),
            expected_exit: 2,
        });
    }
    let mut oversized_len = vec![b'R', b'A', b'W', b'2', 2, 0, 0, 0, 1, 0, 0, 0];
    oversized_len.extend_from_slice(&((limits.max_record_bytes as u32) + 1).to_le_bytes());
    probes.push(WireProbeV2 {
        label: "oversized_record_len".into(),
        stdin_hex: hex_encode(&oversized_len),
        expected_exit: 2,
    });

    Ok(CasesV3Doc {
        schema: CASES_V3_SCHEMA.into(),
        wire_schema: WIRE_V2_SCHEMA.into(),
        limits,
        seed,
        total_cases: records.len(),
        stream_hex: hex_encode(&stream),
        stream_sha256,
        negative_probes: probes,
    })
}

// --- Rust reference harness generator (`rattle-anything/wire-v2`) ---

fn emit_rust_decode_type(ty: &ValueTy, depth_expr: &str, out: &mut String) {
    match ty {
        ValueTy::Unit => out.push_str("()"),
        ValueTy::Scalar { ty } => match ty {
            ScalarTy::Bool => out.push_str("__ra_dec_bool(cur)?"),
            other => out.push_str(&format!("__ra_dec_{}(cur)?", other.rust_name())),
        },
        ValueTy::ByteArray { len } => {
            out.push_str(&format!("__ra_dec_bytes::<{len}>(cur)?"));
        }
        ValueTy::ByteSlice => {
            out.push_str("__ra_dec_byte_slice(cur, alloc)?");
        }
        ValueTy::Str | ValueTy::String => {
            out.push_str("__ra_dec_string(cur, alloc)?");
        }
        ValueTy::Vec { elem } => {
            out.push_str(&format!(
                "{{ if {depth_expr} >= MAX_DEPTH {{ return Err(()); }} \
                 let __n = __ra_dec_u32(cur)? as usize; \
                 if __n > MAX_VEC_LEN {{ return Err(()); }} \
                 *alloc = alloc.checked_add(__n.saturating_mul(8).max(8)).filter(|&a| a <= MAX_RECORD_ALLOC).ok_or(())?; \
                 let mut __v = Vec::with_capacity(__n); \
                 for _ in 0..__n {{ __v.push("
            ));
            emit_rust_decode_type(elem, &format!("({depth_expr} + 1)"), out);
            out.push_str("); } __v }");
        }
        ValueTy::Tuple { elems } => {
            out.push_str("{ (");
            for (i, e) in elems.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                emit_rust_decode_type(e, &format!("({depth_expr} + 1)"), out);
            }
            if elems.len() == 1 {
                out.push(',');
            }
            out.push_str(") }");
        }
        ValueTy::Option { inner } => {
            out.push_str("{ match __ra_dec_u8(cur)? { 0 => None, 1 => Some(");
            emit_rust_decode_type(inner, &format!("({depth_expr} + 1)"), out);
            out.push_str("), _ => return Err(()) } }");
        }
        ValueTy::Result { ok, err } => {
            out.push_str("{ match __ra_dec_u8(cur)? { 0 => Ok(");
            emit_rust_decode_type(ok, &format!("({depth_expr} + 1)"), out);
            out.push_str("), 1 => Err(");
            emit_rust_decode_type(err, &format!("({depth_expr} + 1)"), out);
            out.push_str("), _ => return Err(()) } }");
        }
        ValueTy::Named { name } => {
            out.push_str(&format!(
                "__ra_dec_type_{name}(cur, alloc, {depth_expr} + 1)?"
            ));
        }
    }
}

fn emit_rust_encode_type(
    ty: &ValueTy,
    expr: &str,
    by_ref: bool,
    depth: usize,
    out: &mut String,
    indent: &str,
) {
    let val_expr = if by_ref {
        format!("*({expr})")
    } else {
        expr.to_owned()
    };
    match ty {
        ValueTy::Unit => {}
        ValueTy::Scalar { ty } => match ty {
            ScalarTy::Bool => out.push_str(&format!(
                "{indent}out.push(if {val_expr} {{ 1 }} else {{ 0 }});\n"
            )),
            ScalarTy::U8 => out.push_str(&format!("{indent}out.push({val_expr});\n")),
            ScalarTy::Usize => {
                out.push_str(&format!(
                    "{indent}out.extend_from_slice(&(({val_expr}) as u64).to_le_bytes());\n"
                ));
            }
            ScalarTy::Isize => {
                out.push_str(&format!(
                    "{indent}out.extend_from_slice(&(({val_expr}) as i64).to_le_bytes());\n"
                ));
            }
            _ => {
                out.push_str(&format!(
                    "{indent}out.extend_from_slice(&({val_expr}).to_le_bytes());\n"
                ));
            }
        },
        ValueTy::ByteArray { .. } => {
            out.push_str(&format!("{indent}out.extend_from_slice(&({val_expr}));\n"));
        }
        ValueTy::ByteSlice => {
            out.push_str(&format!(
                "{indent}let __bs = ({expr}).as_slice();\n\
                 {indent}if __bs.len() > MAX_RECORD_BYTES {{ std::process::exit(2); }}\n\
                 {indent}out.extend_from_slice(&(__bs.len() as u32).to_le_bytes());\n\
                 {indent}out.extend_from_slice(__bs);\n"
            ));
        }
        ValueTy::Str | ValueTy::String => {
            out.push_str(&format!(
                "{indent}let __b = ({expr}).as_bytes();\n\
                 {indent}if __b.len() > MAX_RECORD_BYTES {{ std::process::exit(2); }}\n\
                 {indent}out.extend_from_slice(&(__b.len() as u32).to_le_bytes());\n\
                 {indent}out.extend_from_slice(__b);\n"
            ));
        }
        ValueTy::Vec { elem } => {
            let item = format!("__item_{depth}");
            out.push_str(&format!(
                "{indent}if ({expr}).len() > MAX_RECORD_BYTES {{ std::process::exit(2); }}\n\
                 {indent}out.extend_from_slice(&(({expr}).len() as u32).to_le_bytes());\n\
                 {indent}for {item} in ({expr}).iter() {{\n"
            ));
            emit_rust_encode_type(elem, &item, true, depth + 1, out, &format!("{indent}    "));
            out.push_str(&format!("{indent}}}\n"));
        }
        ValueTy::Tuple { elems } => {
            let names: Vec<String> = (0..elems.len())
                .map(|i| format!("__t{depth}_{i}"))
                .collect();
            let pat = if elems.len() == 1 {
                format!("({},)", names[0])
            } else {
                format!("({})", names.join(", "))
            };
            out.push_str(&format!("{indent}{{\n{indent}    let {pat} = {expr};\n"));
            for (e, n) in elems.iter().zip(&names) {
                emit_rust_encode_type(e, n, by_ref, depth + 1, out, &format!("{indent}    "));
            }
            out.push_str(&format!("{indent}}}\n"));
        }
        ValueTy::Option { inner } => {
            let v = format!("__v_{depth}");
            out.push_str(&format!("{indent}match {expr} {{\n"));
            out.push_str(&format!("{indent}    None => out.push(0),\n"));
            out.push_str(&format!(
                "{indent}    Some({v}) => {{\n{indent}        out.push(1);\n"
            ));
            emit_rust_encode_type(
                inner,
                &v,
                by_ref,
                depth + 1,
                out,
                &format!("{indent}        "),
            );
            out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
        }
        ValueTy::Result { ok, err } => {
            let v = format!("__v_{depth}");
            let e = format!("__e_{depth}");
            out.push_str(&format!("{indent}match {expr} {{\n"));
            out.push_str(&format!(
                "{indent}    Ok({v}) => {{\n{indent}        out.push(0);\n"
            ));
            emit_rust_encode_type(ok, &v, by_ref, depth + 1, out, &format!("{indent}        "));
            out.push_str(&format!("{indent}    }}\n"));
            out.push_str(&format!(
                "{indent}    Err({e}) => {{\n{indent}        out.push(1);\n"
            ));
            emit_rust_encode_type(
                err,
                &e,
                by_ref,
                depth + 1,
                out,
                &format!("{indent}        "),
            );
            out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
        }
        ValueTy::Named { name } => {
            let arg = if by_ref {
                expr.to_owned()
            } else {
                format!("&({expr})")
            };
            out.push_str(&format!("{indent}__ra_enc_type_{name}({arg}, out);\n"));
        }
    }
}

pub fn generate_rust_harness_v2(
    subject_source: &str,
    sig: &UnitSigV2,
    limits: WireLimits,
) -> Result<BTreeMap<String, String>, String> {
    let mut files = BTreeMap::new();
    files.insert(
        "Cargo.toml".into(),
        "[package]\n\
         name = \"rattle-anything-ref-v2\"\n\
         version = \"0.0.0\"\n\
         edition = \"2024\"\n\
         publish = false\n\n\
         [workspace]\n"
            .into(),
    );

    let mut s = String::new();
    s.push_str(&format!(
        "// Generated M20 differential reference harness ({WIRE_V2_SCHEMA}).\n\
         #[cfg(not(panic = \"unwind\"))]\n\
         compile_error!(\"reference harness requires panic=unwind\");\n\
         use std::io::{{self, Read, Write}};\n\n\
         const MAX_DEPTH: usize = {};\n\
         const MAX_SLICE_LEN: usize = {};\n\
         const MAX_STR_LEN: usize = {};\n\
         const MAX_VEC_LEN: usize = {};\n\
         const MAX_RECORD_BYTES: usize = {};\n\
         const MAX_RECORD_ALLOC: usize = {};\n\
         const MAX_STREAM_BYTES: usize = {};\n\
         const MAX_STREAM_ALLOC: usize = {};\n\n\
         #[allow(dead_code, unused_variables, unused_mut)]\n\
         mod subject {{\n\
         {subject_source}\n\
         }}\n\n",
        limits.max_depth,
        limits.max_slice_len,
        limits.max_str_len,
        limits.max_vec_len,
        limits.max_record_bytes,
        limits.max_record_alloc,
        limits.max_stream_bytes,
        limits.max_stream_alloc,
    ));

    // Primitive decoders
    s.push_str(
        "fn __ra_take<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8], ()> {\n\
             if cur.len() < n { return Err(()); }\n\
             let (h, t) = cur.split_at(n);\n\
             *cur = t;\n\
             Ok(h)\n\
         }\n\
         fn __ra_dec_bool(cur: &mut &[u8]) -> Result<bool, ()> {\n\
             let b = __ra_take(cur, 1)?[0];\n\
             if b > 1 { return Err(()); }\n\
             Ok(b == 1)\n\
         }\n\
         fn __ra_dec_u8(cur: &mut &[u8]) -> Result<u8, ()> { Ok(__ra_take(cur, 1)?[0]) }\n\
         fn __ra_dec_i8(cur: &mut &[u8]) -> Result<i8, ()> { Ok(i8::from_le_bytes([__ra_take(cur, 1)?[0]])) }\n\
         fn __ra_dec_u16(cur: &mut &[u8]) -> Result<u16, ()> { Ok(u16::from_le_bytes(__ra_take(cur, 2)?.try_into().unwrap())) }\n\
         fn __ra_dec_i16(cur: &mut &[u8]) -> Result<i16, ()> { Ok(i16::from_le_bytes(__ra_take(cur, 2)?.try_into().unwrap())) }\n\
         fn __ra_dec_u32(cur: &mut &[u8]) -> Result<u32, ()> { Ok(u32::from_le_bytes(__ra_take(cur, 4)?.try_into().unwrap())) }\n\
         fn __ra_dec_i32(cur: &mut &[u8]) -> Result<i32, ()> { Ok(i32::from_le_bytes(__ra_take(cur, 4)?.try_into().unwrap())) }\n\
         fn __ra_dec_u64(cur: &mut &[u8]) -> Result<u64, ()> { Ok(u64::from_le_bytes(__ra_take(cur, 8)?.try_into().unwrap())) }\n\
         fn __ra_dec_i64(cur: &mut &[u8]) -> Result<i64, ()> { Ok(i64::from_le_bytes(__ra_take(cur, 8)?.try_into().unwrap())) }\n\
         fn __ra_dec_usize(cur: &mut &[u8]) -> Result<usize, ()> { Ok(__ra_dec_u64(cur)? as usize) }\n\
         fn __ra_dec_isize(cur: &mut &[u8]) -> Result<isize, ()> { Ok(__ra_dec_i64(cur)? as isize) }\n\
         fn __ra_dec_bytes<const N: usize>(cur: &mut &[u8]) -> Result<[u8; N], ()> {\n\
             Ok(__ra_take(cur, N)?.try_into().unwrap())\n\
         }\n\
         fn __ra_dec_byte_slice(cur: &mut &[u8], alloc: &mut usize) -> Result<Vec<u8>, ()> {\n\
             let n = __ra_dec_u32(cur)? as usize;\n\
             if n > MAX_SLICE_LEN { return Err(()); }\n\
             *alloc = alloc.checked_add(n).filter(|&a| a <= MAX_RECORD_ALLOC).ok_or(())?;\n\
             Ok(__ra_take(cur, n)?.to_vec())\n\
         }\n\
         fn __ra_dec_string(cur: &mut &[u8], alloc: &mut usize) -> Result<String, ()> {\n\
             let n = __ra_dec_u32(cur)? as usize;\n\
             if n > MAX_STR_LEN { return Err(()); }\n\
             *alloc = alloc.checked_add(n).filter(|&a| a <= MAX_RECORD_ALLOC).ok_or(())?;\n\
             let raw = __ra_take(cur, n)?;\n\
             std::str::from_utf8(raw).map(str::to_owned).map_err(|_| ())\n\
         }\n\n",
    );

    // Nominal type encoders & decoders
    for tname in &sig.type_order {
        let def = &sig.type_defs[tname];
        s.push_str(&format!(
            "#[allow(dead_code)]\n\
             fn __ra_dec_type_{tname}(cur: &mut &[u8], alloc: &mut usize, depth: usize) -> Result<subject::{tname}, ()> {{\n\
                 if depth > MAX_DEPTH {{ return Err(()); }}\n"
        ));
        match def {
            TypeDef::Struct(st) => {
                if st.is_unit {
                    s.push_str(&format!("    Ok(subject::{tname})\n"));
                } else if st.is_tuple {
                    s.push_str(&format!("    Ok(subject::{tname}("));
                    for (i, f) in st.fields.iter().enumerate() {
                        if i > 0 {
                            s.push_str(", ");
                        }
                        emit_rust_decode_type(&f.ty, "depth", &mut s);
                    }
                    s.push_str("))\n");
                } else {
                    s.push_str(&format!("    Ok(subject::{tname} {{\n"));
                    for f in &st.fields {
                        s.push_str(&format!("        {}: ", f.name.as_deref().unwrap()));
                        emit_rust_decode_type(&f.ty, "depth", &mut s);
                        s.push_str(",\n");
                    }
                    s.push_str("    })\n");
                }
            }
            TypeDef::Enum(en) => {
                s.push_str("    match __ra_dec_u32(cur)? {\n");
                for (vidx, v) in en.variants.iter().enumerate() {
                    s.push_str(&format!(
                        "        {vidx} => Ok(subject::{tname}::{}",
                        v.name
                    ));
                    match &v.fields {
                        VariantFields::Unit => s.push_str("),\n"),
                        VariantFields::Tuple { elems } => {
                            s.push('(');
                            for (i, t) in elems.iter().enumerate() {
                                if i > 0 {
                                    s.push_str(", ");
                                }
                                emit_rust_decode_type(t, "depth", &mut s);
                            }
                            s.push_str(")),\n");
                        }
                        VariantFields::Struct { fields } => {
                            s.push_str(" {\n");
                            for f in fields {
                                s.push_str(&format!(
                                    "            {}: ",
                                    f.name.as_deref().unwrap()
                                ));
                                emit_rust_decode_type(&f.ty, "depth", &mut s);
                                s.push_str(",\n");
                            }
                            s.push_str("        }),\n");
                        }
                    }
                }
                s.push_str("        _ => Err(()),\n    }\n");
            }
        }
        s.push_str("}\n\n");

        // Encoder
        s.push_str(&format!(
            "#[allow(dead_code)]\n\
             fn __ra_enc_type_{tname}(val: &subject::{tname}, out: &mut Vec<u8>) {{\n"
        ));
        match def {
            TypeDef::Struct(st) => {
                for (i, f) in st.fields.iter().enumerate() {
                    let field_expr = match &f.name {
                        Some(n) => format!("&val.{n}"),
                        None => format!("&val.{i}"),
                    };
                    emit_rust_encode_type(&f.ty, &field_expr, true, 0, &mut s, "    ");
                }
            }
            TypeDef::Enum(en) => {
                s.push_str("    match val {\n");
                for (vidx, v) in en.variants.iter().enumerate() {
                    match &v.fields {
                        VariantFields::Unit => {
                            s.push_str(&format!(
                                "        subject::{tname}::{} => out.extend_from_slice(&({vidx}u32).to_le_bytes()),\n",
                                v.name
                            ));
                        }
                        VariantFields::Tuple { elems } => {
                            let names: Vec<_> =
                                (0..elems.len()).map(|i| format!("__f{i}")).collect();
                            s.push_str(&format!(
                                "        subject::{tname}::{}({}) => {{\n\
                                             out.extend_from_slice(&({vidx}u32).to_le_bytes());\n",
                                v.name,
                                names.join(", ")
                            ));
                            for (t, n) in elems.iter().zip(&names) {
                                emit_rust_encode_type(t, n, true, 0, &mut s, "            ");
                            }
                            s.push_str("        }\n");
                        }
                        VariantFields::Struct { fields } => {
                            let names: Vec<_> =
                                fields.iter().map(|f| f.name.clone().unwrap()).collect();
                            s.push_str(&format!(
                                "        subject::{tname}::{} {{ {} }} => {{\n\
                                             out.extend_from_slice(&({vidx}u32).to_le_bytes());\n",
                                v.name,
                                names.join(", ")
                            ));
                            for f in fields {
                                let n = f.name.as_deref().unwrap();
                                emit_rust_encode_type(&f.ty, n, true, 0, &mut s, "            ");
                            }
                            s.push_str("        }\n");
                        }
                    }
                }
                s.push_str("    }\n");
            }
        }
        s.push_str("}\n\n");
    }

    // Main loop
    s.push_str(
        "fn main() {\n\
             std::panic::set_hook(Box::new(|_| {}));\n\
             let mut input = Vec::new();\n\
             if io::stdin().take((MAX_STREAM_BYTES + 1) as u64).read_to_end(&mut input).is_err() { std::process::exit(1); }\n\
             if input.len() > MAX_STREAM_BYTES || input.len() < 12 { std::process::exit(2); }\n\
             if &input[0..4] != b\"RAW2\" { std::process::exit(2); }\n\
             if u16::from_le_bytes([input[4], input[5]]) != 2 { std::process::exit(2); }\n\
             if u16::from_le_bytes([input[6], input[7]]) != 0 { std::process::exit(2); }\n\
             let count = u32::from_le_bytes([input[8], input[9], input[10], input[11]]) as usize;\n\
             if count > 65536 { std::process::exit(2); }\n\
             let mut cur = &input[12..];\n\
             let mut stream_alloc: usize = 0;\n\
             let mut out: Vec<u8> = Vec::new();\n\
             out.extend_from_slice(b\"RAW2\");\n\
             out.extend_from_slice(&2u16.to_le_bytes());\n\
             out.extend_from_slice(&0u16.to_le_bytes());\n\
             out.extend_from_slice(&(count as u32).to_le_bytes());\n\
             for record_index in 0..count {\n\
                 if cur.len() < 4 { std::process::exit(2); }\n\
                 let rlen = u32::from_le_bytes(cur[..4].try_into().unwrap()) as usize;\n\
                 cur = &cur[4..];\n\
                 if rlen > MAX_RECORD_BYTES || cur.len() < rlen { std::process::exit(2); }\n\
                 let (mut rec, rest) = cur.split_at(rlen);\n\
                 cur = rest;\n\
                 let mut alloc: usize = 0;\n\
                 let decoded = (|| -> Result<_, ()> {\n\
                     let cur = &mut rec;\n\
                     let alloc = &mut alloc;\n",
    );

    let mut decoded_vars = Vec::new();
    if let Some(owner) = &sig.owner_type
        && sig.receiver != ReceiverKind::None
    {
        s.push_str(&format!(
            "            let __ra_self = __ra_dec_type_{owner}(cur, alloc, 0)?;\n"
        ));
        decoded_vars.push("__ra_self".to_owned());
    }
    for (idx, p) in sig.params.iter().enumerate() {
        let v = format!("__ra_a{idx}");
        s.push_str(&format!("            let {v} = "));
        emit_rust_decode_type(&p.ty, "0", &mut s);
        s.push_str(";\n");
        decoded_vars.push(v);
    }
    s.push_str("            if !cur.is_empty() { return Err(()); }\n");
    s.push_str(&format!("            Ok(({}))\n", decoded_vars.join(", ")));
    s.push_str(
        "        })();\n\
         let Ok(decoded_tuple) = decoded else { std::process::exit(2); };\n\
         stream_alloc = match stream_alloc.checked_add(alloc) {\n\
             Some(a) if a <= MAX_STREAM_ALLOC => a,\n\
             _ => std::process::exit(2),\n\
         };\n",
    );

    let mut bind_names = Vec::new();
    if sig.owner_type.is_some() && sig.receiver != ReceiverKind::None {
        bind_names.push("mut __ra_self".to_owned());
    }
    for (idx, p) in sig.params.iter().enumerate() {
        if p.mode == ParamMode::MutRef {
            bind_names.push(format!("mut __ra_a{idx}"));
        } else {
            bind_names.push(format!("__ra_a{idx}"));
        }
    }
    s.push_str(&format!(
        "        let ({}) = decoded_tuple;\n",
        bind_names.join(", ")
    ));

    let mut call_args = Vec::new();
    for (idx, p) in sig.params.iter().enumerate() {
        let v = format!("__ra_a{idx}");
        match (&p.ty, p.mode) {
            (ValueTy::Str, ParamMode::Ref) => call_args.push(format!("{v}.as_str()")),
            (ValueTy::ByteSlice, ParamMode::Ref) => call_args.push(format!("{v}.as_slice()")),
            (_, ParamMode::Ref) => call_args.push(format!("&{v}")),
            (_, ParamMode::MutRef) => call_args.push(format!("&mut {v}")),
            (_, ParamMode::Owned) => call_args.push(v),
        }
    }
    let call_expr = match (&sig.owner_type, sig.receiver) {
        (Some(_), ReceiverKind::Value | ReceiverKind::Ref | ReceiverKind::MutRef) => {
            format!("__ra_self.{}({})", sig.name, call_args.join(", "))
        }
        (Some(owner), ReceiverKind::None) => {
            format!("subject::{owner}::{}({})", sig.name, call_args.join(", "))
        }
        (None, _) => format!("subject::{}({})", sig.name, call_args.join(", ")),
    };

    s.push_str(&format!(
        "        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{\n\
                     let __res = {call_expr};\n\
                     let mut __rec_out: Vec<u8> = Vec::new();\n\
                     let out = &mut __rec_out;\n"
    ));
    emit_rust_encode_type(&sig.ret, "__res", false, 0, &mut s, "            ");
    if let Some(owner) = &sig.owner_type
        && sig.receiver == ReceiverKind::MutRef
    {
        s.push_str(&format!(
            "            __ra_enc_type_{owner}(&__ra_self, out);\n"
        ));
    }
    for (idx, p) in sig.params.iter().enumerate() {
        if p.mode == ParamMode::MutRef {
            let v = format!("&__ra_a{idx}");
            emit_rust_encode_type(&p.ty, &v, true, 0, &mut s, "            ");
        }
    }
    s.push_str(
        "            __rec_out\n\
                 }));\n\
                 let rec_out = match outcome {\n\
                     Ok(v) => v,\n\
                     Err(_) => {\n\
                         let _ = writeln!(io::stderr(), \"panic:record={record_index}\");\n\
                         std::process::exit(3);\n\
                     }\n\
                 };\n\
                 if rec_out.len() > MAX_RECORD_BYTES || out.len().saturating_add(4 + rec_out.len()) > MAX_STREAM_BYTES { std::process::exit(2); }\n\
                 out.extend_from_slice(&(rec_out.len() as u32).to_le_bytes());\n\
                 out.extend_from_slice(&rec_out);\n\
             }\n\
             if !cur.is_empty() { std::process::exit(2); }\n\
             if io::stdout().write_all(&out).is_err() || io::stdout().flush().is_err() { std::process::exit(1); }\n\
         }\n",
    );

    files.insert("src/main.rs".into(), s);
    Ok(files)
}

// --- Rattle external Bazel scaffold & wire-v2 driver generator ---

fn emit_rattle_type_defs(sig: &UnitSigV2, out: &mut String) {
    for tname in &sig.type_order {
        match &sig.type_defs[tname] {
            TypeDef::Struct(st) => {
                out.push_str("#[derive(Drop)]\n#[total]\n");
                if st.is_unit {
                    out.push_str(&format!("pub struct {tname};\n\n"));
                } else if st.is_tuple {
                    let fields: Vec<_> = st
                        .fields
                        .iter()
                        .map(|f| format!("pub {}", f.ty.rattle_type_name("")))
                        .collect();
                    out.push_str(&format!("pub struct {tname}({});\n\n", fields.join(", ")));
                } else {
                    out.push_str(&format!("pub struct {tname} {{\n"));
                    for f in &st.fields {
                        out.push_str(&format!(
                            "    pub {}: {},\n",
                            f.name.as_deref().unwrap(),
                            f.ty.rattle_type_name("")
                        ));
                    }
                    out.push_str("}\n\n");
                }
            }
            TypeDef::Enum(en) => {
                out.push_str("#[derive(Drop)]\n#[total]\n");
                out.push_str(&format!("pub enum {tname} {{\n"));
                for v in &en.variants {
                    match &v.fields {
                        VariantFields::Unit => out.push_str(&format!("    {},\n", v.name)),
                        VariantFields::Tuple { elems } => {
                            let ts: Vec<_> = elems.iter().map(|t| t.rattle_type_name("")).collect();
                            out.push_str(&format!("    {}({}),\n", v.name, ts.join(", ")));
                        }
                        VariantFields::Struct { fields } => {
                            out.push_str(&format!("    {} {{\n", v.name));
                            for f in fields {
                                out.push_str(&format!(
                                    "        {}: {},\n",
                                    f.name.as_deref().unwrap(),
                                    f.ty.rattle_type_name("")
                                ));
                            }
                            out.push_str("    },\n");
                        }
                    }
                }
                out.push_str("}\n\n");
            }
        }
    }
}

pub fn generate_unit_rt_v2(unit_key: &str, sig: &UnitSigV2) -> String {
    let mut s = format!("// M20 structured unit: {unit_key}\n");
    emit_rattle_type_defs(sig, &mut s);
    let mut params = Vec::new();
    match sig.receiver {
        ReceiverKind::None => {}
        ReceiverKind::Value => params.push("self".into()),
        ReceiverKind::Ref => params.push("&self".into()),
        ReceiverKind::MutRef => params.push("&mut self".into()),
    }
    for p in &sig.params {
        let m = if p.is_mut_binding && p.mode == ParamMode::Owned {
            "mut "
        } else {
            ""
        };
        params.push(format!(
            "{m}{}: {}",
            p.name,
            p.ty.rattle_param_name(p.mode, "")
        ));
    }
    let ret = if sig.ret == ValueTy::Unit {
        String::new()
    } else {
        format!(" -> {}", sig.ret.rattle_type_name(""))
    };
    if let Some(owner) = &sig.owner_type {
        s.push_str(&format!(
            "impl {owner} {{\n\
             #[total]\n\
             pub fn {name}({params}){ret}\n\
             {BEGIN_SPEC}    ensures todo_replace_spec {{ result ≡ result }}\n\
             {END_SPEC}{{\n\
             {BEGIN_IMPL}    // TODO: supply the pure body\n\
             {END_IMPL}}}\n\
             }}\n",
            name = sig.name,
            params = params.join(", "),
        ));
    } else {
        s.push_str(&format!(
            "#[total]\n\
             pub fn {name}({params}){ret}\n\
             {BEGIN_SPEC}    ensures todo_replace_spec {{ result ≡ result }}\n\
             {END_SPEC}{{\n\
             {BEGIN_IMPL}    // TODO: supply the pure body\n\
             {END_IMPL}}}\n",
            name = sig.name,
            params = params.join(", "),
        ));
    }
    s
}

fn emit_rattle_dec_expr(ty: &ValueTy, depth_expr: &str, out: &mut String) {
    match ty {
        ValueTy::Unit => out.push_str("()"),
        ValueTy::Scalar { ty } => match ty {
            ScalarTy::Bool => out.push_str("__ra_dec_bool(cur)?"),
            other => out.push_str(&format!("__ra_dec_{}(cur)?", other.rust_name())),
        },
        ValueTy::ByteArray { len } => {
            out.push_str(&format!(
                "{{ if cur.len() < {len} {{ return Err(()); }} \
                 let (__raw, __rest) = cur.split_at({len}); \
                 *cur = __rest; \
                 let mut __arr = [0u8; {len}]; \
                 let mut __i: usize = 0; \
                 while __i < {len} {{ __arr[__i] = __raw[__i]; __i += 1; }} \
                 __arr }}"
            ));
        }
        ValueTy::ByteSlice => out.push_str("__ra_dec_byte_slice(cur, alloc)?"),
        ValueTy::Str | ValueTy::String => out.push_str("__ra_dec_string(cur, alloc)?"),
        ValueTy::Vec { elem } => {
            out.push_str(&format!(
                "{{ if {depth_expr} >= MAX_DEPTH {{ return Err(()); }} \
                 let __n: usize = __ra_dec_u32(cur)? as usize; \
                 if __n > MAX_VEC_LEN {{ return Err(()); }} \
                 let __cost: usize = if __n == 0 {{ 8 }} else {{ __n * 8 }}; \
                 if *alloc > MAX_RECORD_ALLOC || __cost > MAX_RECORD_ALLOC - *alloc {{ return Err(()); }} \
                 *alloc = *alloc + __cost; \
                 let mut __v = Vec::new(); \
                 let mut __i: usize = 0; \
                 while __i < __n {{ __v.push("
            ));
            emit_rattle_dec_expr(elem, &format!("({depth_expr} + 1)"), out);
            out.push_str("); __i += 1; } __v }");
        }
        ValueTy::Tuple { elems } => {
            out.push_str("{ (");
            for (i, e) in elems.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                emit_rattle_dec_expr(e, &format!("({depth_expr} + 1)"), out);
            }
            if elems.len() == 1 {
                out.push(',');
            }
            out.push_str(") }");
        }
        ValueTy::Option { inner } => {
            out.push_str("{ let __tag = __ra_dec_u8(cur)?; if __tag == 0 { None } else if __tag == 1 { Some(");
            emit_rattle_dec_expr(inner, &format!("({depth_expr} + 1)"), out);
            out.push_str(") } else { return Err(()); } }");
        }
        ValueTy::Result { ok, err } => {
            out.push_str("{ let __tag = __ra_dec_u8(cur)?; if __tag == 0 { Ok(");
            emit_rattle_dec_expr(ok, &format!("({depth_expr} + 1)"), out);
            out.push_str(") } else if __tag == 1 { Err(");
            emit_rattle_dec_expr(err, &format!("({depth_expr} + 1)"), out);
            out.push_str(") } else { return Err(()); } }");
        }
        ValueTy::Named { name } => {
            out.push_str(&format!(
                "__ra_dec_type_{name}(cur, alloc, {depth_expr} + 1)?"
            ));
        }
    }
}

fn emit_rattle_enc_stmt(
    ty: &ValueTy,
    expr: &str,
    by_ref: bool,
    depth: usize,
    out: &mut String,
    indent: &str,
) {
    let val_expr = if by_ref {
        format!("*({expr})")
    } else {
        expr.to_owned()
    };
    match ty {
        ValueTy::Unit => {}
        ValueTy::Scalar { ty } => match ty {
            ScalarTy::Bool => out.push_str(&format!(
                "{indent}out.push(if {val_expr} {{ 1 }} else {{ 0 }});\n"
            )),
            ScalarTy::U8 => out.push_str(&format!("{indent}out.push({val_expr});\n")),
            ScalarTy::I8 => out.push_str(&format!(
                "{indent}out.push(__ra_write_i8_le({val_expr}));\n"
            )),
            other => out.push_str(&format!(
                "{indent}out.extend_from_slice(&__ra_write_{}_le({val_expr}));\n",
                other.rust_name()
            )),
        },
        ValueTy::ByteArray { .. } => {
            out.push_str(&format!("{indent}out.extend_from_slice(&({val_expr}));\n"));
        }
        ValueTy::ByteSlice => {
            out.push_str(&format!(
                "{indent}let __bs = ({expr}).as_slice();\n\
                 {indent}if __bs.len() > MAX_RECORD_BYTES {{ return Err(()); }}\n\
                 {indent}out.extend_from_slice(&__ra_write_u32_le(__bs.len() as u32));\n\
                 {indent}out.extend_from_slice(__bs);\n"
            ));
        }
        ValueTy::Str | ValueTy::String => {
            out.push_str(&format!(
                "{indent}let __sb = ({expr}).as_bytes();\n\
                 {indent}if __sb.len() > MAX_RECORD_BYTES {{ return Err(()); }}\n\
                 {indent}out.extend_from_slice(&__ra_write_u32_le(__sb.len() as u32));\n\
                 {indent}out.extend_from_slice(__sb);\n"
            ));
        }
        ValueTy::Vec { elem } => {
            let vi = format!("__vi_{depth}");
            let vs = format!("__vs_{depth}");
            out.push_str(&format!(
                "{indent}let {vs} = ({expr}).as_slice();\n\
                 {indent}if {vs}.len() > MAX_RECORD_BYTES {{ return Err(()); }}\n\
                 {indent}out.extend_from_slice(&__ra_write_u32_le({vs}.len() as u32));\n\
                 {indent}let mut {vi}: usize = 0;\n\
                 {indent}while {vi} < {vs}.len() {{\n"
            ));
            let elem_expr = format!("&{vs}[{vi}]");
            emit_rattle_enc_stmt(
                elem,
                &elem_expr,
                true,
                depth + 1,
                out,
                &format!("{indent}    "),
            );
            out.push_str(&format!("{indent}    {vi} += 1;\n{indent}}}\n"));
        }
        ValueTy::Tuple { elems } => {
            let names: Vec<_> = (0..elems.len())
                .map(|i| format!("__rt{depth}_{i}"))
                .collect();
            let pat = if elems.len() == 1 {
                format!("({},)", names[0])
            } else {
                format!("({})", names.join(", "))
            };
            out.push_str(&format!("{indent}{{\n{indent}    let {pat} = {expr};\n"));
            for (e, n) in elems.iter().zip(&names) {
                emit_rattle_enc_stmt(e, n, by_ref, depth + 1, out, &format!("{indent}    "));
            }
            out.push_str(&format!("{indent}}}\n"));
        }
        ValueTy::Option { inner } => {
            let rv = format!("__rv_{depth}");
            out.push_str(&format!("{indent}match {expr} {{\n"));
            out.push_str(&format!("{indent}    None => out.push(0),\n"));
            out.push_str(&format!(
                "{indent}    Some({rv}) => {{\n{indent}        out.push(1);\n"
            ));
            emit_rattle_enc_stmt(
                inner,
                &rv,
                by_ref,
                depth + 1,
                out,
                &format!("{indent}        "),
            );
            out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
        }
        ValueTy::Result { ok, err } => {
            let rv = format!("__rv_{depth}");
            let re = format!("__re_{depth}");
            out.push_str(&format!("{indent}match {expr} {{\n"));
            out.push_str(&format!(
                "{indent}    Ok({rv}) => {{\n{indent}        out.push(0);\n"
            ));
            emit_rattle_enc_stmt(
                ok,
                &rv,
                by_ref,
                depth + 1,
                out,
                &format!("{indent}        "),
            );
            out.push_str(&format!("{indent}    }}\n"));
            out.push_str(&format!(
                "{indent}    Err({re}) => {{\n{indent}        out.push(1);\n"
            ));
            emit_rattle_enc_stmt(
                err,
                &re,
                by_ref,
                depth + 1,
                out,
                &format!("{indent}        "),
            );
            out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
        }
        ValueTy::Named { name } => {
            let arg = if by_ref {
                expr.to_owned()
            } else {
                format!("&({expr})")
            };
            out.push_str(&format!("{indent}__ra_enc_type_{name}({arg}, out)?;\n"));
        }
    }
}

pub fn generate_main_rt_v2(sig: &UnitSigV2, limits: WireLimits) -> String {
    let mut s = String::new();
    if sig.needs_target_x86_64() {
        s.push_str("#![targets(\"x86_64-linux\")]\n");
    }
    s.push_str(&format!(
        "mod unit;\n\
         use std::io::{{self, Read}};\n\n\
         const MAX_DEPTH: usize = {};\n\
         const MAX_SLICE_LEN: usize = {};\n\
         const MAX_STR_LEN: usize = {};\n\
         const MAX_VEC_LEN: usize = {};\n\
         const MAX_RECORD_BYTES: usize = {};\n\
         const MAX_RECORD_ALLOC: usize = {};\n\
         const MAX_STREAM_BYTES: usize = {};\n\
         const MAX_STREAM_ALLOC: usize = {};\n\n",
        limits.max_depth,
        limits.max_slice_len,
        limits.max_str_len,
        limits.max_vec_len,
        limits.max_record_bytes,
        limits.max_record_alloc,
        limits.max_stream_bytes,
        limits.max_stream_alloc,
    ));

    // Primitive Rattle codecs (verified safe under proved = True)
    s.push_str(
        "#[unconfined]\n\
         fn __ra_dec_u8(cur: &mut &[u8]) -> Result<u8, ()> {\n\
             if cur.len() < 1 { return Err(()); }\n\
             let (h, t) = cur.split_at(1);\n\
             *cur = t;\n\
             Ok(h[0])\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_bool(cur: &mut &[u8]) -> Result<bool, ()> {\n\
             let b = __ra_dec_u8(cur)?;\n\
             if b > 1 { return Err(()); }\n\
             Ok(b == 1)\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_i8(cur: &mut &[u8]) -> Result<i8, ()> {\n\
             let b = __ra_dec_u8(cur)?;\n\
             let low: i8 = (b % 128) as i8;\n\
             Ok(if b >= 128 { (low - 127) - 1 } else { low })\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_u16(cur: &mut &[u8]) -> Result<u16, ()> {\n\
             if cur.len() < 2 { return Err(()); }\n\
             let (h, t) = cur.split_at(2);\n\
             *cur = t;\n\
             Ok((h[0] as u16) | ((h[1] as u16) << 8))\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_i16(cur: &mut &[u8]) -> Result<i16, ()> {\n\
             if cur.len() < 2 { return Err(()); }\n\
             let (h, t) = cur.split_at(2);\n\
             *cur = t;\n\
             let low: i16 = (h[0] as i16) + ((h[1] % 128) as i16) * 256;\n\
             Ok(if h[1] >= 128 { (low - 32767) - 1 } else { low })\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_u32(cur: &mut &[u8]) -> Result<u32, ()> {\n\
             if cur.len() < 4 { return Err(()); }\n\
             let (h, t) = cur.split_at(4);\n\
             *cur = t;\n\
             Ok((h[0] as u32) | ((h[1] as u32) << 8) | ((h[2] as u32) << 16) | ((h[3] as u32) << 24))\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_i32(cur: &mut &[u8]) -> Result<i32, ()> {\n\
             if cur.len() < 4 { return Err(()); }\n\
             let (h, t) = cur.split_at(4);\n\
             *cur = t;\n\
             let low: i32 = (h[0] as i32) + (h[1] as i32) * 256 + (h[2] as i32) * 65536 + ((h[3] % 128) as i32) * 16777216;\n\
             Ok(if h[3] >= 128 { (low - 2147483647) - 1 } else { low })\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_u64(cur: &mut &[u8]) -> Result<u64, ()> {\n\
             if cur.len() < 8 { return Err(()); }\n\
             let (h, t) = cur.split_at(8);\n\
             *cur = t;\n\
             Ok((h[0] as u64) | ((h[1] as u64) << 8) | ((h[2] as u64) << 16) | ((h[3] as u64) << 24)\n\
                | ((h[4] as u64) << 32) | ((h[5] as u64) << 40) | ((h[6] as u64) << 48) | ((h[7] as u64) << 56))\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_i64(cur: &mut &[u8]) -> Result<i64, ()> {\n\
             if cur.len() < 8 { return Err(()); }\n\
             let (h, t) = cur.split_at(8);\n\
             *cur = t;\n\
             let low: i64 = (h[0] as i64) + (h[1] as i64) * 256 + (h[2] as i64) * 65536 + (h[3] as i64) * 16777216\n\
                + (h[4] as i64) * 4294967296 + (h[5] as i64) * 1099511627776 + (h[6] as i64) * 281474976710656 + ((h[7] % 128) as i64) * 72057594037927936;\n\
             Ok(if h[7] >= 128 { (low - 9223372036854775807) - 1 } else { low })\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_byte_slice(cur: &mut &[u8], alloc: &mut usize) -> Result<Vec<u8>, ()> {\n\
             let n: usize = __ra_dec_u32(cur)? as usize;\n\
             if n > MAX_SLICE_LEN || cur.len() < n { return Err(()); }\n\
             if *alloc > MAX_RECORD_ALLOC || n > MAX_RECORD_ALLOC - *alloc { return Err(()); }\n\
             *alloc = *alloc + n;\n\
             let (h, t) = cur.split_at(n);\n\
             *cur = t;\n\
             let mut v = Vec::new();\n\
             v.extend_from_slice(h);\n\
             Ok(v)\n\
         }\n\
         #[unconfined]\n\
         fn __ra_dec_string(cur: &mut &[u8], alloc: &mut usize) -> Result<String, ()> {\n\
             let n: usize = __ra_dec_u32(cur)? as usize;\n\
             if n > MAX_STR_LEN || cur.len() < n { return Err(()); }\n\
             if *alloc > MAX_RECORD_ALLOC || n > MAX_RECORD_ALLOC - *alloc { return Err(()); }\n\
             *alloc = *alloc + n;\n\
             let (h, t) = cur.split_at(n);\n\
             *cur = t;\n\
             let mut v = Vec::new();\n\
             v.extend_from_slice(h);\n\
             match String::from_utf8(v) {\n\
                 Ok(s) => Ok(s),\n\
                 Err(_) => Err(()),\n\
             }\n\
         }\n\
         #[total]\n\
         fn __ra_write_i8_le(v: i8) -> u8 {\n\
             if v >= 0 { v as u8 } else { (((v + 127) + 1) as u8) + 128 }\n\
         }\n\
         #[total]\n\
         fn __ra_write_u16_le(v: u16) -> [u8; 2] { [(v % 256) as u8, ((v >> 8) % 256) as u8] }\n\
         #[total]\n\
         fn __ra_write_i16_le(v: i16) -> [u8; 2] {\n\
             if v >= 0 { [(v % 256) as u8, (v >> 8) as u8] }\n\
             else { let l = (v + 32767) + 1; [(l % 256) as u8, ((l >> 8) as u8) + 128] }\n\
         }\n\
         #[total]\n\
         fn __ra_write_u32_le(v: u32) -> [u8; 4] {\n\
             [(v % 256) as u8, ((v >> 8) % 256) as u8, ((v >> 16) % 256) as u8, ((v >> 24) % 256) as u8]\n\
         }\n\
         #[total]\n\
         fn __ra_write_i32_le(v: i32) -> [u8; 4] {\n\
             if v >= 0 { [(v % 256) as u8, ((v >> 8) % 256) as u8, ((v >> 16) % 256) as u8, (v >> 24) as u8] }\n\
             else { let l = (v + 2147483647) + 1; [(l % 256) as u8, ((l >> 8) % 256) as u8, ((l >> 16) % 256) as u8, ((l >> 24) as u8) + 128] }\n\
         }\n\
         #[total]\n\
         fn __ra_write_u64_le(v: u64) -> [u8; 8] {\n\
             [(v % 256) as u8, ((v >> 8) % 256) as u8, ((v >> 16) % 256) as u8, ((v >> 24) % 256) as u8,\n\
              ((v >> 32) % 256) as u8, ((v >> 40) % 256) as u8, ((v >> 48) % 256) as u8, ((v >> 56) % 256) as u8]\n\
         }\n\
         #[total]\n\
         fn __ra_write_i64_le(v: i64) -> [u8; 8] {\n\
             if v >= 0 {\n\
                 [(v % 256) as u8, ((v >> 8) % 256) as u8, ((v >> 16) % 256) as u8, ((v >> 24) % 256) as u8,\n\
                  ((v >> 32) % 256) as u8, ((v >> 40) % 256) as u8, ((v >> 48) % 256) as u8, (v >> 56) as u8]\n\
             } else {\n\
                 let l = (v + 9223372036854775807) + 1;\n\
                 [(l % 256) as u8, ((l >> 8) % 256) as u8, ((l >> 16) % 256) as u8, ((l >> 24) % 256) as u8,\n\
                  ((l >> 32) % 256) as u8, ((l >> 40) % 256) as u8, ((l >> 48) % 256) as u8, ((l >> 56) as u8) + 128]\n\
             }\n\
         }\n\n",
    );

    if sig.needs_target_x86_64() {
        s.push_str(
            "#[unconfined]\n\
             fn __ra_dec_usize(cur: &mut &[u8]) -> Result<usize, ()> { Ok(__ra_dec_u64(cur)? as usize) }\n\
             #[unconfined]\n\
             fn __ra_dec_isize(cur: &mut &[u8]) -> Result<isize, ()> { Ok(__ra_dec_i64(cur)? as isize) }\n\
             #[total]\n\
             fn __ra_write_usize_le(v: usize) -> [u8; 8] { __ra_write_u64_le(v as u64) }\n\
             #[total]\n\
             fn __ra_write_isize_le(v: isize) -> [u8; 8] { __ra_write_i64_le(v as i64) }\n\n",
        );
    }

    // Nominal type decoders & encoders
    for tname in &sig.type_order {
        let def = &sig.type_defs[tname];
        s.push_str(&format!(
            "#[unconfined]\n\
             fn __ra_dec_type_{tname}(cur: &mut &[u8], alloc: &mut usize, depth: usize) -> Result<unit::{tname}, ()> {{\n\
                 if depth > MAX_DEPTH {{ return Err(()); }}\n"
        ));
        match def {
            TypeDef::Struct(st) => {
                if st.is_unit {
                    s.push_str(&format!("    Ok(unit::{tname})\n"));
                } else if st.is_tuple {
                    s.push_str(&format!("    Ok(unit::{tname}("));
                    for (i, f) in st.fields.iter().enumerate() {
                        if i > 0 {
                            s.push_str(", ");
                        }
                        emit_rattle_dec_expr(&f.ty, "depth", &mut s);
                    }
                    s.push_str("))\n");
                } else {
                    s.push_str(&format!("    Ok(unit::{tname} {{\n"));
                    for f in &st.fields {
                        s.push_str(&format!("        {}: ", f.name.as_deref().unwrap()));
                        emit_rattle_dec_expr(&f.ty, "depth", &mut s);
                        s.push_str(",\n");
                    }
                    s.push_str("    })\n");
                }
            }
            TypeDef::Enum(en) => {
                s.push_str("    let __tag = __ra_dec_u32(cur)?;\n");
                for (vidx, v) in en.variants.iter().enumerate() {
                    let kw = if vidx == 0 { "if" } else { "else if" };
                    s.push_str(&format!(
                        "    {kw} __tag == {vidx} {{\n        Ok(unit::{tname}::{}",
                        v.name
                    ));
                    match &v.fields {
                        VariantFields::Unit => s.push_str(")\n    }\n"),
                        VariantFields::Tuple { elems } => {
                            s.push('(');
                            for (i, t) in elems.iter().enumerate() {
                                if i > 0 {
                                    s.push_str(", ");
                                }
                                emit_rattle_dec_expr(t, "depth", &mut s);
                            }
                            s.push_str("))\n    }\n");
                        }
                        VariantFields::Struct { fields } => {
                            s.push_str(" {\n");
                            for f in fields {
                                s.push_str(&format!(
                                    "            {}: ",
                                    f.name.as_deref().unwrap()
                                ));
                                emit_rattle_dec_expr(&f.ty, "depth", &mut s);
                                s.push_str(",\n");
                            }
                            s.push_str("        })\n    }\n");
                        }
                    }
                }
                s.push_str("    else { Err(()) }\n");
            }
        }
        s.push_str("}\n\n");

        s.push_str(&format!(
            "#[unconfined]\n\
             fn __ra_enc_type_{tname}(val: &unit::{tname}, out: &mut Vec<u8>) -> Result<(), ()> {{\n"
        ));
        match def {
            TypeDef::Struct(st) => {
                for (i, f) in st.fields.iter().enumerate() {
                    let field_expr = match &f.name {
                        Some(n) => format!("&val.{n}"),
                        None => format!("&val.{i}"),
                    };
                    emit_rattle_enc_stmt(&f.ty, &field_expr, true, 0, &mut s, "    ");
                }
            }
            TypeDef::Enum(en) => {
                s.push_str("    match val {\n");
                for (vidx, v) in en.variants.iter().enumerate() {
                    match &v.fields {
                        VariantFields::Unit => {
                            s.push_str(&format!(
                                "        unit::{tname}::{} => out.extend_from_slice(&__ra_write_u32_le({vidx})),\n",
                                v.name
                            ));
                        }
                        VariantFields::Tuple { elems } => {
                            let names: Vec<_> =
                                (0..elems.len()).map(|i| format!("__f{i}")).collect();
                            s.push_str(&format!(
                                "        unit::{tname}::{}({}) => {{\n\
                                             out.extend_from_slice(&__ra_write_u32_le({vidx}));\n",
                                v.name,
                                names.join(", ")
                            ));
                            for (t, n) in elems.iter().zip(&names) {
                                emit_rattle_enc_stmt(t, n, true, 0, &mut s, "            ");
                            }
                            s.push_str("        }\n");
                        }
                        VariantFields::Struct { fields } => {
                            let names: Vec<_> =
                                fields.iter().map(|f| f.name.clone().unwrap()).collect();
                            s.push_str(&format!(
                                "        unit::{tname}::{} {{ {} }} => {{\n\
                                             out.extend_from_slice(&__ra_write_u32_le({vidx}));\n",
                                v.name,
                                names.join(", ")
                            ));
                            for f in fields {
                                let n = f.name.as_deref().unwrap();
                                emit_rattle_enc_stmt(&f.ty, n, true, 0, &mut s, "            ");
                            }
                            s.push_str("        }\n");
                        }
                    }
                }
                s.push_str("    }\n");
            }
        }
        s.push_str("    Ok(())\n}\n\n");
    }

    // Per-record helper
    s.push_str(
        "#[unconfined]\n\
         fn __ra_handle_record(cur: &mut &[u8], alloc: &mut usize) -> Result<Vec<u8>, ()> {\n",
    );
    if let Some(owner) = &sig.owner_type
        && sig.receiver != ReceiverKind::None
    {
        s.push_str(&format!(
            "    let mut __ra_self = __ra_dec_type_{owner}(cur, alloc, 0)?;\n"
        ));
    }
    for (idx, p) in sig.params.iter().enumerate() {
        let mut_kw = if p.mode == ParamMode::MutRef {
            "mut "
        } else {
            ""
        };
        s.push_str(&format!("    let {mut_kw}__ra_a{idx} = "));
        emit_rattle_dec_expr(&p.ty, "0", &mut s);
        s.push_str(";\n");
    }
    s.push_str("    if cur.len() != 0 { return Err(()); }\n");
    let mut call_args = Vec::new();
    for (idx, p) in sig.params.iter().enumerate() {
        let v = format!("__ra_a{idx}");
        match (&p.ty, p.mode) {
            (ValueTy::Str, ParamMode::Ref) => call_args.push(format!("{v}.as_str()")),
            (ValueTy::ByteSlice, ParamMode::Ref) => call_args.push(format!("{v}.as_slice()")),
            (_, ParamMode::Ref) => call_args.push(format!("&{v}")),
            (_, ParamMode::MutRef) => call_args.push(format!("&mut {v}")),
            (_, ParamMode::Owned) => call_args.push(v),
        }
    }
    let call_expr = match (&sig.owner_type, sig.receiver) {
        (Some(_), ReceiverKind::Value | ReceiverKind::Ref | ReceiverKind::MutRef) => {
            format!("__ra_self.{}({})", sig.name, call_args.join(", "))
        }
        (Some(owner), ReceiverKind::None) => {
            format!("unit::{owner}::{}({})", sig.name, call_args.join(", "))
        }
        (None, _) => format!("unit::{}({})", sig.name, call_args.join(", ")),
    };
    s.push_str(&format!(
        "    let __ra_res = {call_expr};\n\
         let mut __rec_out = Vec::new();\n\
         let out = &mut __rec_out;\n"
    ));
    emit_rattle_enc_stmt(&sig.ret, "__ra_res", false, 0, &mut s, "    ");
    if let Some(owner) = &sig.owner_type
        && sig.receiver == ReceiverKind::MutRef
    {
        s.push_str(&format!("    __ra_enc_type_{owner}(&__ra_self, out)?;\n"));
    }
    for (idx, p) in sig.params.iter().enumerate() {
        if p.mode == ParamMode::MutRef {
            let v = format!("&__ra_a{idx}");
            emit_rattle_enc_stmt(&p.ty, &v, true, 0, &mut s, "    ");
        }
    }
    s.push_str("    Ok(__rec_out)\n}\n\n");

    // Main stream driver
    s.push_str(
        "#[unconfined]\n\
         fn main() -> u8 {\n\
             let mut input = Vec::new();\n\
             if io::stdin().take((MAX_STREAM_BYTES + 1) as u64).read_to_end(&mut input).is_err() { return 1; }\n\
             if input.len() > MAX_STREAM_BYTES || input.len() < 12 { return 2; }\n\
             let mut data = input.as_slice();\n\
             if data[0] != 82 || data[1] != 65 || data[2] != 87 || data[3] != 50 { return 2; }\n\
             let (_, after_magic) = data.split_at(4);\n\
             data = after_magic;\n\
             let ver = match __ra_dec_u16(&mut data) { Ok(v) => v, Err(_) => return 2 };\n\
             if ver != 2 { return 2; }\n\
             let flags = match __ra_dec_u16(&mut data) { Ok(v) => v, Err(_) => return 2 };\n\
             if flags != 0 { return 2; }\n\
             let count = match __ra_dec_u32(&mut data) { Ok(v) => v as usize, Err(_) => return 2 };\n\
             if count > 65536 { return 2; }\n\
             let mut out = Vec::new();\n\
             out.push(82); out.push(65); out.push(87); out.push(50);\n\
             out.extend_from_slice(&__ra_write_u16_le(2));\n\
             out.extend_from_slice(&__ra_write_u16_le(0));\n\
             out.extend_from_slice(&__ra_write_u32_le(count as u32));\n\
             let mut stream_alloc: usize = 0;\n\
             let mut idx: usize = 0;\n\
             while idx < count {\n\
                 let rlen = match __ra_dec_u32(&mut data) { Ok(v) => v as usize, Err(_) => return 2 };\n\
                 if rlen > MAX_RECORD_BYTES || data.len() < rlen { return 2; }\n\
                 let (mut rec, rest) = data.split_at(rlen);\n\
                 data = rest;\n\
                 let mut alloc: usize = 0;\n\
                 let rec_out = match __ra_handle_record(&mut rec, &mut alloc) {\n\
                     Ok(v) => v,\n\
                     Err(_) => return 2,\n\
                 };\n\
                 if stream_alloc > MAX_STREAM_ALLOC || alloc > MAX_STREAM_ALLOC - stream_alloc { return 2; }\n\
                 stream_alloc = stream_alloc + alloc;\n\
                 if rec_out.len() > MAX_RECORD_BYTES { return 2; }\n\
                 out.extend_from_slice(&__ra_write_u32_le(rec_out.len() as u32));\n\
                 out.extend_from_slice(rec_out.as_slice());\n\
                 idx += 1;\n\
             }\n\
             if data.len() != 0 { return 2; }\n\
             match io::write_all(1, out.as_slice()) {\n\
                 Ok(()) => 0,\n\
                 Err(_) => 1,\n\
             }\n\
         }\n",
    );
    s
}

pub fn check_crate_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(format!(
            "invalid crate name `{name}` (expected ^[a-z][a-z0-9_]{{0,63}}$)"
        ));
    }
    Ok(())
}

pub fn generate_rattle_scaffold_v2(
    crate_name: &str,
    unit_key: &str,
    sig: &UnitSigV2,
    limits: WireLimits,
) -> Result<BTreeMap<String, String>, String> {
    check_crate_name(crate_name)?;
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
        generate_unit_rt_v2(unit_key, sig),
    );
    files.insert(
        format!("{crate_name}/src/main.rt"),
        generate_main_rt_v2(sig, limits),
    );
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MATRIX_SRC: &str = r#"
pub struct Point {
    pub x: i32,
    pub y: i32,
}

pub struct Pair(pub u16, pub u16);

pub enum Action {
    Noop,
    Shift(i32),
    Label { text: String, tags: Vec<u8> },
}

pub struct State {
    pub pos: Point,
    pub name: String,
    pub history: Vec<u32>,
}

impl State {
    pub fn step(
        &mut self,
        act: Action,
        extra: &mut Pair,
        note: &str,
    ) -> Result<(Option<Point>, String), u8> {
        let _ = (act, extra, note);
        Ok((Some(Point { x: self.pos.x, y: self.pos.y }), String::new()))
    }
}
"#;

    #[test]
    fn extracts_full_feature_matrix_and_roundtrips_wire_v2() {
        let sig = extract_unit_v2_from_source(MATRIX_SRC, "State::step").unwrap();
        assert_eq!(sig.owner_type.as_deref(), Some("State"));
        assert_eq!(sig.receiver, ReceiverKind::MutRef);
        assert_eq!(sig.params.len(), 3);
        assert_eq!(sig.params[1].mode, ParamMode::MutRef);
        assert_eq!(sig.output_types().len(), 3); // return + self_post + extra_post

        let limits = WireLimits::default();
        let corpus = generate_cases_v3(&sig, limits, 42, 16, &BTreeSet::new()).unwrap();
        assert_eq!(corpus.schema, CASES_V3_SCHEMA);
        assert_eq!(corpus.wire_schema, WIRE_V2_SCHEMA);
        assert!(corpus.total_cases >= 16);

        let raw = (0..corpus.stream_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&corpus.stream_hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let decoded = decode_stream_v2(&raw, &sig.input_types(), &sig.type_defs, limits).unwrap();
        assert_eq!(decoded.len(), corpus.total_cases);

        // Every negative probe must be rejected by decode_stream_v2
        for probe in &corpus.negative_probes {
            let pbytes = (0..probe.stdin_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&probe.stdin_hex[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>();
            assert!(
                decode_stream_v2(&pbytes, &sig.input_types(), &sig.type_defs, limits).is_err(),
                "probe {} must fail decoding",
                probe.label
            );
        }
    }

    #[test]
    fn rejects_borrowed_returns_pointers_traits_and_cycles() {
        for (src, target) in [
            ("pub fn f(s: &str) -> &str { s }", "f"),
            ("pub fn f(x: *const u8) -> u8 { 0 }", "f"),
            ("pub fn f(x: std::rc::Rc<u8>) -> u8 { 0 }", "f"),
            ("pub fn f(x: &dyn std::fmt::Debug) -> u8 { 0 }", "f"),
            ("pub fn f<T>(x: T) -> T { x }", "f"),
            (
                "pub struct Node { pub next: Option<Node> } pub fn f(n: Node) -> u8 { 0 }",
                "f",
            ),
            ("pub fn f(x: Option<&str>) -> u8 { 0 }", "f"),
        ] {
            assert!(
                extract_unit_v2_from_source(src, target).is_err(),
                "must reject: {src}"
            );
        }
    }

    #[test]
    fn rejects_invalid_utf8_and_alloc_overflow_in_wire_v2() {
        let src = "pub fn f(s: String, v: Vec<Vec<u8>>) -> u8 { 0 }";
        let sig = extract_unit_v2_from_source(src, "f").unwrap();
        let limits = WireLimits {
            max_record_alloc: 64,
            ..WireLimits::default()
        };
        // Invalid UTF-8 bytes [0xff, 0xfe]
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(&2u32.to_le_bytes());
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        bad_utf8.extend_from_slice(&0u32.to_le_bytes());
        let stream = encode_stream_v2(&[bad_utf8], limits).unwrap();
        assert!(decode_stream_v2(&stream, &sig.input_types(), &sig.type_defs, limits).is_err());

        // Allocation budget overflow (10 vecs * 8 = 80 > 64)
        let mut big_rec = Vec::new();
        big_rec.extend_from_slice(&0u32.to_le_bytes()); // empty string
        big_rec.extend_from_slice(&10u32.to_le_bytes()); // outer vec len 10 -> 80 > 64
        for _ in 0..10 {
            big_rec.extend_from_slice(&0u32.to_le_bytes());
        }
        let stream2 = encode_stream_v2(&[big_rec], limits).unwrap();
        assert!(decode_stream_v2(&stream2, &sig.input_types(), &sig.type_defs, limits).is_err());
    }
}
