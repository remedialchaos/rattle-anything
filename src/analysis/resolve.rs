//! Deterministic, allowlist-based multi-crate Rust resolver for `--metadata` mode.
use super::{
    metadata::{
        CfgVal, HostCfg, LoadedWorkspace, check_rel_no_symlinks, expand_attrs, norm_rel,
        read_ws_file,
    },
    *,
};
use quote::ToTokens;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use syn::{
    Attribute, BinOp, Expr, FieldPat, Fields, GenericArgument, Generics, ImplItem, Item, Lit, Pat,
    PathArguments, ReturnType, Stmt, TraitItem, Type, UnOp, UseTree, Visibility,
    spanned::Spanned,
    visit::{self, Visit},
};

type ModuleId = String;
type CanonicalId = String;
type UnitKey = String;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Vis {
    Pub,
    PubCrate(String),
    Restricted(String),
    Private(String),
}

impl Vis {
    fn from_syn(vis: &Visibility, pkg: &str, module: &str) -> Self {
        match vis {
            Visibility::Public(_) => Self::Pub,
            Visibility::Restricted(r) => {
                let p = r.path.to_token_stream().to_string().replace(' ', "");
                if p == "crate" {
                    Self::PubCrate(pkg.to_owned())
                } else if p == "self" {
                    Self::Private(module.to_owned())
                } else if p == "super" {
                    let parent = module.rsplit_once("::").map(|(a, _)| a).unwrap_or(module);
                    Self::Restricted(parent.to_owned())
                } else if let Some(rest) = p.strip_prefix("crate::") {
                    Self::Restricted(format!("{pkg}::{rest}"))
                } else {
                    Self::Private(module.to_owned())
                }
            }
            Visibility::Inherited => Self::Private(module.to_owned()),
        }
    }

    fn is_visible_from(&self, caller_pkg: &str, caller_mod: &str) -> bool {
        match self {
            Self::Pub => true,
            Self::PubCrate(p) => caller_pkg == p,
            Self::Restricted(anc) | Self::Private(anc) => {
                caller_mod == anc || caller_mod.starts_with(&format!("{anc}::"))
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Binding<T> {
    Local(T, Vis),
    Explicit(T, Vis),
    Glob(T, Vis),
    Ambiguous,
}

impl<T: Clone + Eq> Binding<T> {
    fn item(&self) -> Option<&T> {
        match self {
            Self::Local(t, _) | Self::Explicit(t, _) | Self::Glob(t, _) => Some(t),
            Self::Ambiguous => None,
        }
    }
    fn vis(&self) -> Option<&Vis> {
        match self {
            Self::Local(_, v) | Self::Explicit(_, v) | Self::Glob(_, v) => Some(v),
            Self::Ambiguous => None,
        }
    }
    fn is_glob(&self) -> bool {
        matches!(self, Self::Glob(_, _))
    }
}

fn insert_binding<T: Clone + Eq>(
    map: &mut BTreeMap<String, Binding<T>>,
    name: String,
    incoming: Binding<T>,
) -> bool {
    match map.get(&name).cloned() {
        None => {
            map.insert(name, incoming);
            true
        }
        Some(existing) => {
            let next = match (&existing, &incoming) {
                (Binding::Local(..), _) => return false,
                (_, Binding::Local(..)) => incoming,
                (Binding::Explicit(a, _), Binding::Explicit(b, _)) => {
                    if a == b {
                        return false;
                    }
                    Binding::Ambiguous
                }
                (Binding::Explicit(..), Binding::Glob(..)) => return false,
                (Binding::Glob(..), Binding::Explicit(..)) => incoming,
                (Binding::Glob(a, _), Binding::Glob(b, _)) => {
                    if a == b {
                        return false;
                    }
                    Binding::Ambiguous
                }
                (Binding::Ambiguous, _) => return false,
                (_, Binding::Ambiguous) => Binding::Ambiguous,
            };
            if next != existing {
                map.insert(name, next);
                true
            } else {
                false
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ValueItem {
    Fn(UnitKey),
    Const(CanonicalId),
    Static(CanonicalId),
    StructCtor(CanonicalId),
    EnumVariant {
        enum_id: CanonicalId,
        variant: String,
    },
    External {
        crate_name: String,
        path: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CoreWrapper {
    Option,
    Result,
    Box,
    Vec,
    String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum TypeItem {
    Mod(ModuleId),
    Struct(CanonicalId),
    Enum(CanonicalId),
    Union(CanonicalId),
    Trait(CanonicalId),
    TypeAlias(CanonicalId),
    CoreWrapper(CoreWrapper),
    CoreTrait(String),
    CoreNonTrait(String),
    External { crate_name: String, path: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum MacroItem {
    Local(String),
    External(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PrimTy {
    Bool,
    Char,
    Str,
    Unit,
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
    I8,
    I16,
    I32,
    I64,
    I128,
    Isize,
    F32,
    F64,
}

impl PrimTy {
    fn from_name(s: &str) -> Option<Self> {
        Some(match s {
            "bool" => Self::Bool,
            "char" => Self::Char,
            "str" => Self::Str,
            "u8" => Self::U8,
            "u16" => Self::U16,
            "u32" => Self::U32,
            "u64" => Self::U64,
            "u128" => Self::U128,
            "usize" => Self::Usize,
            "i8" => Self::I8,
            "i16" => Self::I16,
            "i32" => Self::I32,
            "i64" => Self::I64,
            "i128" => Self::I128,
            "isize" => Self::Isize,
            "f32" => Self::F32,
            "f64" => Self::F64,
            _ => return None,
        })
    }
    fn is_int(self) -> bool {
        matches!(
            self,
            Self::U8
                | Self::U16
                | Self::U32
                | Self::U64
                | Self::U128
                | Self::Usize
                | Self::I8
                | Self::I16
                | Self::I32
                | Self::I64
                | Self::I128
                | Self::Isize
        )
    }
    fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
    fn unsigned_counterpart(self) -> Self {
        match self {
            Self::I8 => Self::U8,
            Self::I16 => Self::U16,
            Self::I32 => Self::U32,
            Self::I64 => Self::U64,
            Self::I128 => Self::U128,
            Self::Isize => Self::Usize,
            other => other,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ResolvedType {
    Primitive(PrimTy),
    IntLiteral,
    FloatLiteral,
    Never,
    Named {
        id: CanonicalId,
        args: Vec<ResolvedType>,
    },
    CoreWrapper {
        kind: CoreWrapper,
        args: Vec<ResolvedType>,
    },
    Ref {
        mutable: bool,
        inner: Box<ResolvedType>,
    },
    Slice(Box<ResolvedType>),
    Array(Box<ResolvedType>),
    Tuple(Vec<ResolvedType>),
    Range,
    DynTrait(String),
    ImplTrait(String),
    FnPtr,
    GenericParam(String),
    TraitSelf(CanonicalId),
    ConstArg(String),
    External(String),
    Unknown,
}

impl ResolvedType {
    fn is_prim_operand(&self) -> bool {
        matches!(
            self,
            Self::Primitive(_) | Self::IntLiteral | Self::FloatLiteral
        )
    }
    fn is_prim_or_ref_prim(&self) -> bool {
        match self {
            Self::Primitive(_) | Self::IntLiteral | Self::FloatLiteral => true,
            Self::Ref { inner, .. } => inner.is_prim_or_ref_prim(),
            _ => false,
        }
    }
    fn peel_refs(&self) -> &Self {
        let mut cur = self;
        while let Self::Ref { inner, .. } = cur {
            cur = inner;
        }
        cur
    }
    fn is_concrete_no_unknown(&self) -> bool {
        match self {
            Self::Unknown
            | Self::GenericParam(_)
            | Self::TraitSelf(_)
            | Self::DynTrait(_)
            | Self::ImplTrait(_) => false,
            Self::Named { args, .. } | Self::CoreWrapper { args, .. } => {
                args.iter().all(Self::is_concrete_no_unknown)
            }
            Self::Ref { inner, .. } | Self::Slice(inner) | Self::Array(inner) => {
                inner.is_concrete_no_unknown()
            }
            Self::Tuple(elems) => elems.iter().all(Self::is_concrete_no_unknown),
            _ => true,
        }
    }
}

fn unify_types(a: &ResolvedType, b: &ResolvedType) -> ResolvedType {
    if matches!(a, ResolvedType::Never) {
        return b.clone();
    }
    if matches!(b, ResolvedType::Never) {
        return a.clone();
    }
    if a == b {
        return a.clone();
    }
    match (a, b) {
        (ResolvedType::IntLiteral, ResolvedType::Primitive(p))
        | (ResolvedType::Primitive(p), ResolvedType::IntLiteral)
            if p.is_int() =>
        {
            ResolvedType::Primitive(*p)
        }
        (ResolvedType::FloatLiteral, ResolvedType::Primitive(p))
        | (ResolvedType::Primitive(p), ResolvedType::FloatLiteral)
            if p.is_float() =>
        {
            ResolvedType::Primitive(*p)
        }
        (
            ResolvedType::CoreWrapper { kind: k1, args: a1 },
            ResolvedType::CoreWrapper { kind: k2, args: a2 },
        ) if k1 == k2 && a1.len() == a2.len() => {
            let args = a1
                .iter()
                .zip(a2.iter())
                .map(|(x, y)| {
                    if *x == ResolvedType::Unknown {
                        y.clone()
                    } else if *y == ResolvedType::Unknown {
                        x.clone()
                    } else {
                        unify_types(x, y)
                    }
                })
                .collect();
            ResolvedType::CoreWrapper { kind: *k1, args }
        }
        (
            ResolvedType::Ref {
                mutable: m1,
                inner: i1,
            },
            ResolvedType::Ref {
                mutable: m2,
                inner: i2,
            },
        ) if m1 == m2 => ResolvedType::Ref {
            mutable: *m1,
            inner: Box::new(unify_types(i1, i2)),
        },
        _ => ResolvedType::Unknown,
    }
}

fn is_prelude_trait_method(edition: &str, name: &str) -> bool {
    let base = matches!(
        name,
        "drop"
            | "call"
            | "call_mut"
            | "call_once"
            | "as_ref"
            | "as_mut"
            | "from"
            | "into"
            | "next"
            | "size_hint"
            | "count"
            | "last"
            | "advance_by"
            | "nth"
            | "step_by"
            | "chain"
            | "zip"
            | "intersperse"
            | "intersperse_with"
            | "map"
            | "for_each"
            | "filter"
            | "filter_map"
            | "enumerate"
            | "peekable"
            | "skip_while"
            | "take_while"
            | "map_while"
            | "skip"
            | "take"
            | "scan"
            | "flat_map"
            | "flatten"
            | "map_windows"
            | "fuse"
            | "inspect"
            | "by_ref"
            | "collect"
            | "try_collect"
            | "collect_into"
            | "partition"
            | "partition_in_place"
            | "is_partitioned"
            | "try_fold"
            | "try_for_each"
            | "fold"
            | "try_reduce"
            | "reduce"
            | "try_find"
            | "all"
            | "any"
            | "find"
            | "find_map"
            | "position"
            | "rposition"
            | "max"
            | "min"
            | "clamp"
            | "max_by_key"
            | "max_by"
            | "min_by_key"
            | "min_by"
            | "rev"
            | "unzip"
            | "copied"
            | "cloned"
            | "cycle"
            | "array_chunks"
            | "sum"
            | "product"
            | "cmp"
            | "cmp_by"
            | "partial_cmp"
            | "partial_cmp_by"
            | "eq"
            | "eq_by"
            | "ne"
            | "lt"
            | "le"
            | "gt"
            | "ge"
            | "is_sorted"
            | "is_sorted_by"
            | "is_sorted_by_key"
            | "next_back"
            | "advance_back_by"
            | "nth_back"
            | "try_rfold"
            | "rfold"
            | "rfind"
            | "len"
            | "is_empty"
            | "extend"
            | "extend_one"
            | "extend_reserve"
            | "into_iter"
            | "from_iter"
            | "clone"
            | "clone_from"
            | "default"
            | "to_owned"
            | "clone_into"
            | "to_string"
    );
    if base {
        return true;
    }
    if matches!(edition, "2021" | "2024") && matches!(name, "try_from" | "try_into") {
        return true;
    }
    if edition == "2024" && matches!(name, "poll" | "into_future") {
        return true;
    }
    false
}

fn is_inert_attr(attr: &Attribute) -> bool {
    let segs: Vec<String> = attr
        .path()
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    if segs.len() == 1 {
        matches!(
            segs[0].as_str(),
            "doc"
                | "allow"
                | "expect"
                | "warn"
                | "deny"
                | "forbid"
                | "inline"
                | "cold"
                | "must_use"
                | "deprecated"
                | "non_exhaustive"
                | "repr"
                | "track_caller"
                | "ignore"
                | "should_panic"
                | "automatically_derived"
                | "no_implicit_prelude"
                | "recursion_limit"
                | "type_length_limit"
                | "feature"
                | "no_std"
                | "no_main"
                | "macro_export"
                | "macro_use"
                | "derive"
        )
    } else if segs.len() == 2 && segs[0] == "diagnostic" {
        matches!(segs[1].as_str(), "on_unimplemented" | "do_not_recommend")
    } else if segs.len() == 2 && segs[0] == "rustfmt" {
        segs[1] == "skip"
    } else {
        false
    }
}

fn is_builtin_derive_name(name: &str) -> bool {
    matches!(
        name,
        "Copy" | "Clone" | "Debug" | "Default" | "PartialEq" | "Eq" | "PartialOrd" | "Ord" | "Hash"
    )
}

fn is_known_std_non_trait(path: &str) -> bool {
    let normalized = path
        .strip_prefix("std::")
        .or_else(|| path.strip_prefix("core::"))
        .or_else(|| path.strip_prefix("alloc::"))
        .unwrap_or(path);
    matches!(
        normalized,
        "option::Option"
            | "result::Result"
            | "boxed::Box"
            | "vec::Vec"
            | "string::String"
            | "time::Duration"
            | "time::Instant"
            | "time::SystemTime"
            | "collections::BTreeMap"
            | "collections::BTreeSet"
            | "collections::HashMap"
            | "collections::HashSet"
            | "collections::VecDeque"
            | "collections::BinaryHeap"
            | "path::Path"
            | "path::PathBuf"
            | "sync::Arc"
            | "sync::Mutex"
            | "sync::RwLock"
            | "sync::OnceLock"
            | "sync::LazyLock"
            | "sync::atomic::AtomicBool"
            | "sync::atomic::AtomicUsize"
            | "sync::atomic::AtomicU64"
            | "sync::atomic::Ordering"
            | "rc::Rc"
            | "cell::Cell"
            | "cell::RefCell"
            | "cell::OnceCell"
            | "borrow::Cow"
            | "marker::PhantomData"
            | "cmp::Ordering"
            | "num::NonZeroUsize"
            | "num::NonZeroU32"
            | "num::NonZeroU64"
            | "num::NonZeroU8"
            | "ffi::OsStr"
            | "ffi::OsString"
            | "ffi::CStr"
            | "ffi::CString"
            | "net::IpAddr"
            | "net::Ipv4Addr"
            | "net::Ipv6Addr"
            | "net::SocketAddr"
            | "fmt::Formatter"
            | "fmt::Result"
            | "io::Error"
            | "io::ErrorKind"
            | "io::Result"
            | "io::BufReader"
            | "io::BufWriter"
            | "fs::File"
    )
}

fn is_core_std_module_only(path: &str) -> bool {
    let normalized = path
        .strip_prefix("std::")
        .or_else(|| path.strip_prefix("core::"))
        .or_else(|| path.strip_prefix("alloc::"))
        .unwrap_or(path);
    matches!(
        normalized,
        "cmp"
            | "collections"
            | "convert"
            | "env"
            | "error"
            | "ffi"
            | "fmt"
            | "fs"
            | "hash"
            | "io"
            | "iter"
            | "marker"
            | "mem"
            | "net"
            | "num"
            | "ops"
            | "option"
            | "path"
            | "process"
            | "ptr"
            | "rc"
            | "result"
            | "slice"
            | "str"
            | "string"
            | "sync"
            | "thread"
            | "time"
            | "vec"
            | "boxed"
            | "borrow"
            | "cell"
    )
}

fn is_known_std_stmt_macro(mac: &syn::Macro) -> bool {
    let last = mac
        .path
        .segments
        .last()
        .map(|s| s.ident.to_string())
        .unwrap_or_default();
    matches!(
        last.as_str(),
        "assert"
            | "assert_eq"
            | "assert_ne"
            | "debug_assert"
            | "debug_assert_eq"
            | "debug_assert_ne"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "dbg"
            | "panic"
            | "unimplemented"
            | "todo"
            | "unreachable"
            | "write"
            | "writeln"
            | "format"
            | "format_args"
            | "vec"
            | "matches"
    )
}

fn is_io_macro(mac: &syn::Macro) -> bool {
    matches!(
        mac.path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .as_deref(),
        Some("print" | "println" | "eprint" | "eprintln" | "dbg")
    )
}

fn is_io_path(path: &str) -> bool {
    [
        "std::fs",
        "std::io",
        "std::net",
        "std::env",
        "std::process",
        "std::thread",
        "std::time",
    ]
    .iter()
    .any(|p| path.starts_with(p))
}

/// §7.4 Audited callback-free `core` inherent methods + exact return types (C1).
/// Returns `Some(return_type)` if the call `(recv, method, arg_tys)` is allowlisted.
fn match_core_method(
    recv: &ResolvedType,
    method: &str,
    arg_tys: &[ResolvedType],
) -> Option<ResolvedType> {
    let base = recv.peel_refs();
    match base {
        ResolvedType::Primitive(p) if p.is_int() => {
            if matches!(
                method,
                "min" | "max" | "clamp" | "abs" | "rem_euclid" | "div_euclid"
            ) || method.starts_with("saturating_")
                || method.starts_with("wrapping_")
                || matches!(method, "from_le_bytes" | "from_be_bytes" | "from_ne_bytes")
            {
                return Some(ResolvedType::Primitive(*p));
            }
            if method == "abs_diff" {
                return Some(ResolvedType::Primitive(p.unsigned_counterpart()));
            }
            if method.starts_with("checked_") {
                return Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![ResolvedType::Primitive(*p)],
                });
            }
            if method.starts_with("overflowing_") {
                return Some(ResolvedType::Tuple(vec![
                    ResolvedType::Primitive(*p),
                    ResolvedType::Primitive(PrimTy::Bool),
                ]));
            }
            if matches!(
                method,
                "leading_zeros" | "trailing_zeros" | "count_ones" | "count_zeros"
            ) {
                return Some(ResolvedType::Primitive(PrimTy::U32));
            }
            if method == "is_power_of_two" {
                return Some(ResolvedType::Primitive(PrimTy::Bool));
            }
            if matches!(method, "to_le_bytes" | "to_be_bytes" | "to_ne_bytes") {
                return Some(ResolvedType::Array(Box::new(ResolvedType::Primitive(
                    PrimTy::U8,
                ))));
            }
            None
        }
        ResolvedType::Primitive(PrimTy::Bool) => {
            if method == "then_some" && arg_tys.len() == 1 {
                return Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![arg_tys[0].clone()],
                });
            }
            None
        }
        ResolvedType::Primitive(PrimTy::Str) => match method {
            "len" => Some(ResolvedType::Primitive(PrimTy::Usize)),
            "is_empty" | "is_char_boundary" => Some(ResolvedType::Primitive(PrimTy::Bool)),
            "as_bytes" => Some(ResolvedType::Ref {
                mutable: false,
                inner: Box::new(ResolvedType::Slice(Box::new(ResolvedType::Primitive(
                    PrimTy::U8,
                )))),
            }),
            "starts_with" | "ends_with" | "contains" => {
                let ok_arg = arg_tys.first().is_some_and(|a| {
                    matches!(
                        a.peel_refs(),
                        ResolvedType::Primitive(PrimTy::Str | PrimTy::Char)
                    )
                });
                ok_arg.then_some(ResolvedType::Primitive(PrimTy::Bool))
            }
            _ => None,
        },
        ResolvedType::Slice(elem) | ResolvedType::Array(elem) => match method {
            "len" => Some(ResolvedType::Primitive(PrimTy::Usize)),
            "is_empty" => Some(ResolvedType::Primitive(PrimTy::Bool)),
            "first" | "last" => Some(ResolvedType::CoreWrapper {
                kind: CoreWrapper::Option,
                args: vec![ResolvedType::Ref {
                    mutable: false,
                    inner: elem.clone(),
                }],
            }),
            "get" => {
                let inner = if arg_tys
                    .first()
                    .is_some_and(|a| matches!(a, ResolvedType::Range))
                {
                    ResolvedType::Ref {
                        mutable: false,
                        inner: Box::new(ResolvedType::Slice(elem.clone())),
                    }
                } else {
                    ResolvedType::Ref {
                        mutable: false,
                        inner: elem.clone(),
                    }
                };
                Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![inner],
                })
            }
            "as_slice" => Some(ResolvedType::Ref {
                mutable: false,
                inner: Box::new(ResolvedType::Slice(elem.clone())),
            }),
            "split_at" => {
                let s = ResolvedType::Ref {
                    mutable: false,
                    inner: Box::new(ResolvedType::Slice(elem.clone())),
                };
                Some(ResolvedType::Tuple(vec![s.clone(), s]))
            }
            "split_first" | "split_last" => Some(ResolvedType::CoreWrapper {
                kind: CoreWrapper::Option,
                args: vec![ResolvedType::Tuple(vec![
                    ResolvedType::Ref {
                        mutable: false,
                        inner: elem.clone(),
                    },
                    ResolvedType::Ref {
                        mutable: false,
                        inner: Box::new(ResolvedType::Slice(elem.clone())),
                    },
                ])],
            }),
            "contains" | "starts_with" | "ends_with" => {
                matches!(elem.as_ref(), ResolvedType::Primitive(_))
                    .then_some(ResolvedType::Primitive(PrimTy::Bool))
            }
            _ => None,
        },
        ResolvedType::CoreWrapper {
            kind: CoreWrapper::Option,
            args,
        } => {
            let t = args.first().cloned().unwrap_or(ResolvedType::Unknown);
            match method {
                "is_some" | "is_none" => Some(ResolvedType::Primitive(PrimTy::Bool)),
                "as_ref" => Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![ResolvedType::Ref {
                        mutable: false,
                        inner: Box::new(t),
                    }],
                }),
                "as_mut" => Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![ResolvedType::Ref {
                        mutable: true,
                        inner: Box::new(t),
                    }],
                }),
                "unwrap" | "expect" | "unwrap_or" => Some(t),
                "ok_or" => Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Result,
                    args: vec![t, arg_tys.first().cloned().unwrap_or(ResolvedType::Unknown)],
                }),
                "copied" => match t {
                    ResolvedType::Ref { inner, .. } => Some(ResolvedType::CoreWrapper {
                        kind: CoreWrapper::Option,
                        args: vec![*inner],
                    }),
                    _ => None,
                },
                "cloned" => match t {
                    ResolvedType::Ref { inner, .. }
                        if matches!(inner.as_ref(), ResolvedType::Primitive(_)) =>
                    {
                        Some(ResolvedType::CoreWrapper {
                            kind: CoreWrapper::Option,
                            args: vec![*inner],
                        })
                    }
                    _ => None,
                },
                _ => None,
            }
        }
        ResolvedType::CoreWrapper {
            kind: CoreWrapper::Result,
            args,
        } => {
            let t = args.first().cloned().unwrap_or(ResolvedType::Unknown);
            let e = args.get(1).cloned().unwrap_or(ResolvedType::Unknown);
            match method {
                "is_ok" | "is_err" => Some(ResolvedType::Primitive(PrimTy::Bool)),
                "as_ref" => Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Result,
                    args: vec![
                        ResolvedType::Ref {
                            mutable: false,
                            inner: Box::new(t),
                        },
                        ResolvedType::Ref {
                            mutable: false,
                            inner: Box::new(e),
                        },
                    ],
                }),
                "as_mut" => Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Result,
                    args: vec![
                        ResolvedType::Ref {
                            mutable: true,
                            inner: Box::new(t),
                        },
                        ResolvedType::Ref {
                            mutable: true,
                            inner: Box::new(e),
                        },
                    ],
                }),
                "ok" => Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![t],
                }),
                "err" => Some(ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![e],
                }),
                "unwrap_or" => Some(t),
                "unwrap" | "expect" => matches!(e, ResolvedType::Primitive(_)).then_some(t),
                "unwrap_err" => matches!(t, ResolvedType::Primitive(_)).then_some(e),
                "copied" => match t {
                    ResolvedType::Ref { inner, .. } => Some(ResolvedType::CoreWrapper {
                        kind: CoreWrapper::Result,
                        args: vec![*inner, e],
                    }),
                    _ => None,
                },
                _ => None,
            }
        }
        _ => None,
    }
}

/// R4(a): True iff receiver is a primitive, `&str`, or slice/array of primitives.
fn is_r4a_primitive_receiver(recv: &ResolvedType) -> bool {
    match recv.peel_refs() {
        ResolvedType::Primitive(_) => true,
        ResolvedType::Slice(inner) | ResolvedType::Array(inner) => {
            matches!(inner.as_ref(), ResolvedType::Primitive(_))
        }
        _ => false,
    }
}

// --- Phase 1 AST records ---

#[derive(Clone)]
struct PendingUse {
    tree: UseTree,
    leading_colon: bool,
    vis: Vis,
    line: usize,
    conditional: bool,
}

#[derive(Clone)]
struct PendingDerive {
    target_type_id: Option<CanonicalId>,
    paths: Vec<syn::Path>,
    line: usize,
}

#[derive(Clone)]
struct ModuleData {
    pkg: String,
    file: String,
    no_implicit_prelude: bool,
    has_macro_use: bool,
    opaque: bool,
    opaque_reasons: Vec<(usize, &'static str, String)>,
    values: BTreeMap<String, Binding<ValueItem>>,
    types: BTreeMap<String, Binding<TypeItem>>,
    macros: BTreeMap<String, Binding<MacroItem>>,
    uses: Vec<PendingUse>,
    anon_traits: Vec<CanonicalId>,
    has_external_trait_in_scope: bool,
    pending_derives: Vec<PendingDerive>,
    extern_crates: Map<String>, // local name -> extern crate ident
}

struct StructDef {
    pkg: String,
    module: ModuleId,
    generics: Generics,
    fields: Vec<(String, Vis, Type)>,
    builtin_copy: bool,
}

struct EnumDef {
    pkg: String,
    module: ModuleId,
    generics: Generics,
    variants: BTreeMap<String, Vec<(String, Type)>>,
    builtin_copy: bool,
}

struct UnionDef {
    pkg: String,
    builtin_copy: bool,
}

struct TypeAliasDef {
    module: ModuleId,
    generics: Generics,
    ty: Type,
}

struct ConstDef {
    module: ModuleId,
    ty: Type,
    expr: Expr,
    is_static: bool,
    ambiguous: bool,
}

struct ImplDef {
    pkg: String,
    module: ModuleId,
    file: String,
    line: usize,
    generics: Generics,
    self_ty: Type,
    trait_path: Option<syn::Path>,
    methods: Vec<(String, UnitKey, Vis)>,
    assoc_types: BTreeMap<String, Type>,
}

struct TraitDef {
    methods: BTreeMap<String, Option<UnitKey>>,
    method_keys: BTreeMap<String, UnitKey>,
}

struct UnitRecord {
    pkg: String,
    module: ModuleId,
    file: String,
    line: usize,
    kind: String,
    sig: syn::Signature,
    vis: Visibility,
    attrs: Vec<Attribute>,
    unknown_cfgs: Vec<(usize, String)>,
    body: Option<syn::Block>,
    digest: String,
    exported: bool,
    conditional: bool,
    enclosing_self_ty: Option<Type>,
    enclosing_trait: Option<CanonicalId>,
    enclosing_generics: Vec<Generics>,
}

struct NonFnHazardExpr {
    module: ModuleId,
    file: String,
    line: usize,
    expr: Expr,
    label: &'static str,
    const_params: Set,
}

// --- Dispatch tables ---

#[derive(Clone, Debug)]
struct InherentCandidate {
    unit_key: UnitKey,
    vis: Vis,
    self_args: Vec<ResolvedType>,
    has_receiver: bool,
}

#[derive(Clone, Debug)]
struct TraitCandidate {
    unit_key: UnitKey,
    self_args: Vec<ResolvedType>,
    trait_args: Vec<ResolvedType>,
    default_overrides: Set,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum MethodCandidate {
    Workspace {
        unit_key: UnitKey,
        extra_deps: Vec<UnitKey>,
        ret_ty_hint: Option<String>,
        is_inherent: bool,
        exact_self_args: bool,
    },
    CoreMethod,
    OpaqueWildcard,
}

struct Resolver {
    ws: LoadedWorkspace,
    files: Map<String>,
    config_files: Map<String>,
    context: Vec<String>,
    modules: BTreeMap<ModuleId, ModuleData>,
    structs: BTreeMap<CanonicalId, StructDef>,
    enums: BTreeMap<CanonicalId, EnumDef>,
    unions: BTreeMap<CanonicalId, UnionDef>,
    type_aliases: BTreeMap<CanonicalId, TypeAliasDef>,
    consts: BTreeMap<CanonicalId, ConstDef>,
    impls: Vec<ImplDef>,
    traits: BTreeMap<CanonicalId, TraitDef>,
    units: BTreeMap<UnitKey, UnitRecord>,
    unit_ret_types: BTreeMap<UnitKey, ResolvedType>,
    non_fn_hazards: Vec<NonFnHazardExpr>,
    crate_has_opaque_impl: BTreeMap<String, bool>,
    crate_has_macro_use: BTreeMap<String, bool>,
    crate_no_implicit_prelude: BTreeMap<String, bool>,
    ambiguous_units: Set,
    // Resolved tables
    inherent_table: BTreeMap<(CanonicalId, String), Vec<InherentCandidate>>,
    trait_impl_table: BTreeMap<(CanonicalId, CanonicalId, String), Vec<TraitCandidate>>,
    trait_primitive_impls: BTreeMap<(CanonicalId, String), bool>,
    trait_blanket_impls: BTreeSet<CanonicalId>,
    assoc_type_table: BTreeMap<(CanonicalId, CanonicalId, String), ResolvedType>,
    pure_consts: Set,
    const_types: BTreeMap<CanonicalId, ResolvedType>,
    uncertain_consts: Set,
    // Counters
    pruned_cfg_items: usize,
    resolved_glob_imports: usize,
    resolved_type_aliases: usize,
    resolved_cross_crate_edges: usize,
    resolved_impl_calls: usize,
}

fn const_param_names(generics: &Generics) -> Set {
    generics
        .const_params()
        .map(|p| p.ident.to_string())
        .collect()
}

fn type_param_names(generics_list: &[Generics]) -> Set {
    let mut set = Set::new();
    for g in generics_list {
        for tp in g.type_params() {
            set.insert(tp.ident.to_string());
        }
        for cp in g.const_params() {
            set.insert(cp.ident.to_string());
        }
    }
    set
}

impl Resolver {
    fn new(ws: LoadedWorkspace) -> Self {
        let mut files = ws.extra_config_files.clone();
        let mut crate_has_opaque_impl = BTreeMap::new();
        let mut crate_has_macro_use = BTreeMap::new();
        let mut crate_no_implicit_prelude = BTreeMap::new();
        for (name, c) in &ws.crates {
            crate_has_opaque_impl.insert(name.clone(), c.has_proc_macro_self);
            crate_has_macro_use.insert(name.clone(), false);
            crate_no_implicit_prelude.insert(name.clone(), false);
            if let Ok(raw) = read_ws_file(&ws.workspace_root, Path::new(&c.manifest_rel)) {
                files.insert(c.manifest_rel.clone(), hash(raw));
            }
            if let Some(bs) = &c.build_script_rel
                && let Ok(raw) = read_ws_file(&ws.workspace_root, Path::new(bs))
            {
                files.insert(bs.clone(), hash(raw));
            }
        }
        let config_files = files.clone();
        Self {
            ws,
            files,
            config_files,
            context: Vec::new(),
            modules: BTreeMap::new(),
            structs: BTreeMap::new(),
            enums: BTreeMap::new(),
            unions: BTreeMap::new(),
            type_aliases: BTreeMap::new(),
            consts: BTreeMap::new(),
            impls: Vec::new(),
            traits: BTreeMap::new(),
            units: BTreeMap::new(),
            unit_ret_types: BTreeMap::new(),
            non_fn_hazards: Vec::new(),
            crate_has_opaque_impl,
            crate_has_macro_use,
            crate_no_implicit_prelude,
            ambiguous_units: Set::new(),
            inherent_table: BTreeMap::new(),
            trait_impl_table: BTreeMap::new(),
            trait_primitive_impls: BTreeMap::new(),
            trait_blanket_impls: BTreeSet::new(),
            assoc_type_table: BTreeMap::new(),
            pure_consts: Set::new(),
            const_types: BTreeMap::new(),
            uncertain_consts: Set::new(),
            pruned_cfg_items: 0,
            resolved_glob_imports: 0,
            resolved_type_aliases: 0,
            resolved_cross_crate_edges: 0,
            resolved_impl_calls: 0,
        }
    }

    fn record_issue(&mut self, file: &str, line: usize, rule: &str, evidence: impl Into<String>) {
        self.ws
            .issues
            .entry(file.to_owned())
            .or_default()
            .insert(Finding::new(rule, line, evidence));
    }

    fn pkg_cfg<'a>(&'a self, pkg: &str) -> (&'a HostCfg, &'a Set, &'a Set) {
        let c = &self.ws.crates[pkg];
        (&self.ws.host_cfg, &c.active_features, &c.uncertain_features)
    }

    fn collect_item_type_hazards(
        &mut self,
        module: &str,
        file: &str,
        const_params: &Set,
        visit_fn: impl FnOnce(&mut inspect::NonFnTypeCollector),
    ) {
        let mut collector = inspect::NonFnTypeCollector::new();
        visit_fn(&mut collector);
        for (line, mac) in collector.macros {
            self.record_issue(file, line, "macro", format!("type macro {mac}"));
            self.ws
                .package_wide_hazards
                .insert(format!("type_macro:{file}:{line}"));
        }
        for (line, expr, label) in collector.exprs {
            self.non_fn_hazards.push(NonFnHazardExpr {
                module: module.to_owned(),
                file: file.to_owned(),
                line,
                expr,
                label,
                const_params: const_params.clone(),
            });
        }
    }

    // --- Phase 1: Parse all loaded workspace crates with 3-valued #[cfg] pruning ---

    fn load_all_crates(&mut self) -> Result<(), String> {
        let pkg_names: Vec<String> = self.ws.crates.keys().cloned().collect();
        for pkg in pkg_names {
            let c = self.ws.crates[&pkg].clone();
            let src_path = PathBuf::from(&c.src_rel);
            let dir = src_path
                .parent()
                .unwrap_or_else(|| Path::new(""))
                .to_path_buf();
            self.load_module_file(&pkg, &pkg, &c.src_rel, &dir, c.library, false, true)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn load_module_file(
        &mut self,
        pkg: &str,
        mod_id: &str,
        file_rel: &str,
        dir_rel: &Path,
        public: bool,
        mut conditional: bool,
        is_crate_root: bool,
    ) -> Result<(), String> {
        let raw = read_ws_file(&self.ws.workspace_root, Path::new(file_rel))?;
        self.files.insert(file_rel.to_owned(), hash(&raw));
        let ast = syn::parse_file(&raw)
            .map_err(|e| format!("{file_rel}:{}: {e}", e.span().start().line))?;

        let (host, act, unc) = self.pkg_cfg(pkg);
        let exp = expand_attrs(&ast.attrs, host, act, unc);
        if exp.active == CfgVal::False {
            self.pruned_cfg_items += 1;
            return Ok(());
        }
        if exp.active == CfgVal::Unknown || !exp.unknown_cfgs.is_empty() {
            conditional = true;
            self.record_issue(file_rel, 1, "cfg", "conditional module");
            self.ws
                .package_wide_hazards
                .insert(format!("conditional_module:{mod_id}"));
        }
        let mut no_implicit_prelude = false;
        let mut has_macro_use = false;
        let mut opaque = false;
        let mut opaque_reasons = Vec::new();
        for a in &exp.attrs {
            self.context.push(a.to_token_stream().to_string());
            if a.path().is_ident("no_implicit_prelude") {
                no_implicit_prelude = true;
                if is_crate_root {
                    self.crate_no_implicit_prelude.insert(pkg.to_owned(), true);
                }
            } else if a.path().is_ident("macro_use") {
                has_macro_use = true;
                if is_crate_root {
                    self.crate_has_macro_use.insert(pkg.to_owned(), true);
                }
            } else if !is_inert_attr(a) {
                let line = a.span().start().line;
                let name = a.path().to_token_stream().to_string();
                opaque = true;
                opaque_reasons.push((line, "macro", format!("unknown module attribute {name}")));
                self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                self.ws
                    .package_wide_hazards
                    .insert(format!("module_attr_macro:{mod_id}:{name}"));
            }
        }
        self.load_module_items(
            pkg,
            mod_id,
            file_rel,
            dir_rel,
            public,
            conditional,
            no_implicit_prelude,
            has_macro_use,
            opaque,
            opaque_reasons,
            &ast.items,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn load_module_items(
        &mut self,
        pkg: &str,
        mod_id: &str,
        file_rel: &str,
        dir_rel: &Path,
        public: bool,
        conditional: bool,
        no_implicit_prelude: bool,
        has_macro_use: bool,
        opaque: bool,
        opaque_reasons: Vec<(usize, &'static str, String)>,
        items: &[Item],
    ) -> Result<(), String> {
        if mod_id.matches("::").count() > 96 {
            return Err("module nesting limit".into());
        }
        self.context.push(format!("{mod_id}@{file_rel}"));
        self.modules
            .entry(mod_id.to_owned())
            .or_insert_with(|| ModuleData {
                pkg: pkg.to_owned(),
                file: file_rel.to_owned(),
                no_implicit_prelude,
                has_macro_use,
                opaque,
                opaque_reasons,
                values: BTreeMap::new(),
                types: BTreeMap::new(),
                macros: BTreeMap::new(),
                uses: Vec::new(),
                anon_traits: Vec::new(),
                has_external_trait_in_scope: false,
                pending_derives: Vec::new(),
                extern_crates: BTreeMap::new(),
            });

        for item in items {
            let line = item.span().start().line;
            let raw_attrs = item_attrs(item);
            let (host, act, unc) = self.pkg_cfg(pkg);
            let exp = expand_attrs(raw_attrs, host, act, unc);
            if exp.active == CfgVal::False {
                self.pruned_cfg_items += 1;
                continue;
            }
            let item_cond =
                conditional || exp.active == CfgVal::Unknown || !exp.unknown_cfgs.is_empty();

            // Check non-inert attributes on non-fn items (fn items check attrs on the unit itself).
            if !matches!(item, Item::Fn(_)) {
                for a in &exp.attrs {
                    if a.path().is_ident("derive") {
                        let paths = parse_derive_paths(a);
                        let target_type_id = match item {
                            Item::Struct(s) => Some(format!("{mod_id}::{}", s.ident)),
                            Item::Enum(e) => Some(format!("{mod_id}::{}", e.ident)),
                            Item::Union(u) => Some(format!("{mod_id}::{}", u.ident)),
                            _ => None,
                        };
                        self.modules
                            .get_mut(mod_id)
                            .unwrap()
                            .pending_derives
                            .push(PendingDerive {
                                target_type_id,
                                paths,
                                line: a.span().start().line,
                            });
                    } else if a.path().is_ident("macro_use") {
                        self.modules.get_mut(mod_id).unwrap().has_macro_use = true;
                        if matches!(item, Item::ExternCrate(_)) {
                            self.crate_has_macro_use.insert(pkg.to_owned(), true);
                        }
                    } else if !is_inert_attr(a) {
                        let name = a.path().to_token_stream().to_string();
                        let md = self.modules.get_mut(mod_id).unwrap();
                        md.opaque = true;
                        md.opaque_reasons.push((
                            a.span().start().line,
                            "macro",
                            format!("unresolved attribute {name}"),
                        ));
                        self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                    }
                }
            }

            match item {
                Item::Mod(m) => {
                    let id = m.ident.to_string();
                    let stem = id.trim_start_matches("r#");
                    let child_id = format!("{mod_id}::{id}");
                    let child_vis = Vis::from_syn(&m.vis, pkg, mod_id);
                    let child_pub = public && matches!(m.vis, Visibility::Public(_));
                    self.context.push(format!(
                        "{} {} {}",
                        m.vis.to_token_stream(),
                        child_id,
                        item_cond
                    ));
                    for a in &exp.attrs {
                        self.context.push(a.to_token_stream().to_string());
                    }
                    if item_cond {
                        self.record_issue(file_rel, line, "cfg", format!("conditional {child_id}"));
                        self.ws
                            .package_wide_hazards
                            .insert(format!("conditional_module:{child_id}"));
                    }
                    let mut child_no_prelude = false;
                    let mut child_macro_use = false;
                    let mut child_opaque = false;
                    let mut child_opaque_reasons = Vec::new();
                    let mut has_path_attr = false;
                    for a in &exp.attrs {
                        if a.path().is_ident("path") {
                            has_path_attr = true;
                        } else if a.path().is_ident("no_implicit_prelude") {
                            child_no_prelude = true;
                        } else if a.path().is_ident("macro_use") {
                            child_macro_use = true;
                        } else if !is_inert_attr(a) {
                            let name = a.path().to_token_stream().to_string();
                            child_opaque = true;
                            child_opaque_reasons.push((
                                a.span().start().line,
                                "macro",
                                format!("unknown module attribute {name}"),
                            ));
                            self.ws
                                .package_wide_hazards
                                .insert(format!("module_attr_macro:{child_id}:{name}"));
                        }
                    }
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().types,
                        id.clone(),
                        Binding::Local(TypeItem::Mod(child_id.clone()), child_vis),
                    );
                    let child_dir = dir_rel.join(stem);
                    if let Some((_, sub_items)) = &m.content {
                        self.load_module_items(
                            pkg,
                            &child_id,
                            file_rel,
                            &child_dir,
                            child_pub,
                            item_cond,
                            child_no_prelude,
                            child_macro_use,
                            child_opaque,
                            child_opaque_reasons,
                            sub_items,
                        )?;
                        continue;
                    }
                    if has_path_attr {
                        self.record_issue(
                            file_rel,
                            line,
                            "module",
                            format!("custom module path: {id}"),
                        );
                        self.ws
                            .package_wide_hazards
                            .insert(format!("custom_module_path:{child_id}"));
                        continue;
                    }
                    let a_path = dir_rel.join(format!("{stem}.rs"));
                    let b_path = child_dir.join("mod.rs");
                    let a_exists = check_rel_no_symlinks(&self.ws.workspace_root, &a_path)?;
                    let b_exists = check_rel_no_symlinks(&self.ws.workspace_root, &b_path)?;
                    let chosen = match (a_exists, b_exists) {
                        (true, false) => a_path,
                        (false, true) => b_path,
                        _ => {
                            self.record_issue(
                                file_rel,
                                line,
                                "module",
                                format!("missing or ambiguous module: {id}"),
                            );
                            self.ws
                                .package_wide_hazards
                                .insert(format!("missing_module:{child_id}"));
                            continue;
                        }
                    };
                    let chosen_rel = norm_rel(&chosen)?;
                    self.load_module_file(
                        pkg,
                        &child_id,
                        &chosen_rel,
                        &child_dir,
                        child_pub,
                        item_cond,
                        false,
                    )?;
                }
                Item::Fn(f) => {
                    let vis = Vis::from_syn(&f.vis, pkg, mod_id);
                    let key = self.register_unit(
                        pkg,
                        mod_id,
                        mod_id,
                        file_rel,
                        "function",
                        &f.sig,
                        &f.vis,
                        exp.attrs,
                        exp.unknown_cfgs,
                        Some(&f.block),
                        item,
                        public && matches!(f.vis, Visibility::Public(_)),
                        item_cond,
                        None,
                        None,
                        Vec::new(),
                    );
                    let params = const_param_names(&f.sig.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                        syn::visit::visit_signature(v, &f.sig);
                    });
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().values,
                        f.sig.ident.to_string(),
                        Binding::Local(ValueItem::Fn(key), vis),
                    );
                }
                Item::Struct(s) => {
                    self.context.push(item.to_token_stream().to_string());
                    let id_str = s.ident.to_string();
                    let cid = format!("{mod_id}::{id_str}");
                    let vis = Vis::from_syn(&s.vis, pkg, mod_id);
                    let params = const_param_names(&s.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                        syn::visit::visit_item_struct(v, s);
                    });
                    let mut fields = Vec::new();
                    let is_tuple_or_unit = !matches!(s.fields, Fields::Named(_));
                    for (idx, field) in s.fields.iter().enumerate() {
                        let fname = field
                            .ident
                            .as_ref()
                            .map(|i| i.to_string())
                            .unwrap_or_else(|| idx.to_string());
                        let fvis = Vis::from_syn(&field.vis, pkg, mod_id);
                        fields.push((fname, fvis, field.ty.clone()));
                    }
                    self.structs.insert(
                        cid.clone(),
                        StructDef {
                            pkg: pkg.to_owned(),
                            module: mod_id.to_owned(),
                            generics: s.generics.clone(),
                            fields,
                            builtin_copy: false,
                        },
                    );
                    let md = self.modules.get_mut(mod_id).unwrap();
                    insert_binding(
                        &mut md.types,
                        id_str.clone(),
                        Binding::Local(TypeItem::Struct(cid.clone()), vis.clone()),
                    );
                    if is_tuple_or_unit {
                        insert_binding(
                            &mut md.values,
                            id_str,
                            Binding::Local(ValueItem::StructCtor(cid), vis),
                        );
                    }
                }
                Item::Enum(e) => {
                    self.context.push(item.to_token_stream().to_string());
                    let id_str = e.ident.to_string();
                    let cid = format!("{mod_id}::{id_str}");
                    let vis = Vis::from_syn(&e.vis, pkg, mod_id);
                    let params = const_param_names(&e.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                        syn::visit::visit_generics(v, &e.generics);
                        for var in &e.variants {
                            syn::visit::visit_fields(v, &var.fields);
                        }
                    });
                    let mut variants = BTreeMap::new();
                    for var in &e.variants {
                        if let Some((_, expr)) = &var.discriminant {
                            self.non_fn_hazards.push(NonFnHazardExpr {
                                module: mod_id.to_owned(),
                                file: file_rel.to_owned(),
                                line: expr.span().start().line,
                                expr: expr.clone(),
                                label: "enum discriminant",
                                const_params: params.clone(),
                            });
                        }
                        let mut vfields = Vec::new();
                        for (idx, field) in var.fields.iter().enumerate() {
                            let fname = field
                                .ident
                                .as_ref()
                                .map(|i| i.to_string())
                                .unwrap_or_else(|| idx.to_string());
                            vfields.push((fname, field.ty.clone()));
                        }
                        variants.insert(var.ident.to_string(), vfields);
                    }
                    self.enums.insert(
                        cid.clone(),
                        EnumDef {
                            pkg: pkg.to_owned(),
                            module: mod_id.to_owned(),
                            generics: e.generics.clone(),
                            variants,
                            builtin_copy: false,
                        },
                    );
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().types,
                        id_str,
                        Binding::Local(TypeItem::Enum(cid), vis),
                    );
                }
                Item::Union(u) => {
                    self.context.push(item.to_token_stream().to_string());
                    let id_str = u.ident.to_string();
                    let cid = format!("{mod_id}::{id_str}");
                    let vis = Vis::from_syn(&u.vis, pkg, mod_id);
                    let params = const_param_names(&u.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                        syn::visit::visit_item_union(v, u);
                    });
                    self.unions.insert(
                        cid.clone(),
                        UnionDef {
                            pkg: pkg.to_owned(),
                            builtin_copy: false,
                        },
                    );
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().types,
                        id_str,
                        Binding::Local(TypeItem::Union(cid), vis),
                    );
                }
                Item::Type(t) => {
                    self.context.push(item.to_token_stream().to_string());
                    let id_str = t.ident.to_string();
                    let cid = format!("{mod_id}::{id_str}");
                    let vis = Vis::from_syn(&t.vis, pkg, mod_id);
                    let params = const_param_names(&t.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                        syn::visit::visit_item_type(v, t);
                    });
                    self.type_aliases.insert(
                        cid.clone(),
                        TypeAliasDef {
                            module: mod_id.to_owned(),
                            generics: t.generics.clone(),
                            ty: (*t.ty).clone(),
                        },
                    );
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().types,
                        id_str,
                        Binding::Local(TypeItem::TypeAlias(cid), vis),
                    );
                }
                Item::Const(c) => {
                    self.context.push(item.to_token_stream().to_string());
                    let id_str = c.ident.to_string();
                    let cid = format!("{mod_id}::{id_str}");
                    let vis = Vis::from_syn(&c.vis, pkg, mod_id);
                    let params = const_param_names(&c.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                        syn::visit::visit_generics(v, &c.generics);
                        syn::visit::visit_type(v, &c.ty);
                    });
                    match self.consts.entry(cid.clone()) {
                        std::collections::btree_map::Entry::Vacant(e) => {
                            e.insert(ConstDef {
                                module: mod_id.to_owned(),
                                ty: (*c.ty).clone(),
                                expr: (*c.expr).clone(),
                                is_static: false,
                                ambiguous: item_cond,
                            });
                        }
                        std::collections::btree_map::Entry::Occupied(mut e) => {
                            e.get_mut().ambiguous = true;
                        }
                    }
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().values,
                        id_str,
                        Binding::Local(ValueItem::Const(cid), vis),
                    );
                }
                Item::Static(s) => {
                    self.context.push(item.to_token_stream().to_string());
                    let id_str = s.ident.to_string();
                    let cid = format!("{mod_id}::{id_str}");
                    let vis = Vis::from_syn(&s.vis, pkg, mod_id);
                    let empty = Set::new();
                    self.collect_item_type_hazards(mod_id, file_rel, &empty, |v| {
                        syn::visit::visit_type(v, &s.ty);
                    });
                    self.consts.insert(
                        cid.clone(),
                        ConstDef {
                            module: mod_id.to_owned(),
                            ty: (*s.ty).clone(),
                            expr: (*s.expr).clone(),
                            is_static: true,
                            ambiguous: true, // R3: statics are always uncertain for referencing units
                        },
                    );
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().values,
                        id_str,
                        Binding::Local(ValueItem::Static(cid), vis),
                    );
                }
                Item::Trait(t) => {
                    let id_str = t.ident.to_string();
                    let cid = format!("{mod_id}::{id_str}");
                    let vis = Vis::from_syn(&t.vis, pkg, mod_id);
                    self.context.push(format!(
                        "trait {} {} {} {} {} {} {} {}",
                        exp.attrs
                            .iter()
                            .map(|a| a.to_token_stream().to_string())
                            .collect::<Vec<_>>()
                            .join(" "),
                        t.vis.to_token_stream(),
                        t.unsafety.to_token_stream(),
                        t.auto_token.to_token_stream(),
                        t.ident,
                        t.generics.to_token_stream(),
                        t.supertraits.to_token_stream(),
                        t.generics.where_clause.to_token_stream(),
                    ));
                    let trait_params = const_param_names(&t.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &trait_params, |v| {
                        syn::visit::visit_generics(v, &t.generics);
                        for b in &t.supertraits {
                            syn::visit::visit_type_param_bound(v, b);
                        }
                    });
                    let mut methods = BTreeMap::new();
                    let mut method_keys = BTreeMap::new();
                    let scope = format!("{mod_id}::{id_str}");
                    for member in &t.items {
                        let m_attrs = trait_item_attrs(member);
                        let (host, act, unc) = self.pkg_cfg(pkg);
                        let m_exp = expand_attrs(m_attrs, host, act, unc);
                        if m_exp.active == CfgVal::False {
                            self.pruned_cfg_items += 1;
                            continue;
                        }
                        let m_cond = item_cond
                            || m_exp.active == CfgVal::Unknown
                            || !m_exp.unknown_cfgs.is_empty();
                        match member {
                            TraitItem::Fn(f) => {
                                let m_key = self.register_unit(
                                    pkg,
                                    mod_id,
                                    &scope,
                                    file_rel,
                                    "trait",
                                    &f.sig,
                                    &t.vis,
                                    m_exp.attrs,
                                    m_exp.unknown_cfgs,
                                    f.default.as_ref(),
                                    f,
                                    false,
                                    m_cond,
                                    None,
                                    Some(cid.clone()),
                                    vec![t.generics.clone()],
                                );
                                let mut fparams = trait_params.clone();
                                fparams.extend(const_param_names(&f.sig.generics));
                                self.collect_item_type_hazards(mod_id, file_rel, &fparams, |v| {
                                    syn::visit::visit_signature(v, &f.sig);
                                });
                                method_keys.insert(f.sig.ident.to_string(), m_key.clone());
                                methods.insert(
                                    f.sig.ident.to_string(),
                                    f.default.as_ref().map(|_| m_key),
                                );
                            }
                            TraitItem::Const(c) => {
                                self.context.push(c.to_token_stream().to_string());
                                let mut params = trait_params.clone();
                                params.extend(const_param_names(&c.generics));
                                self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                                    syn::visit::visit_generics(v, &c.generics);
                                    syn::visit::visit_type(v, &c.ty);
                                });
                                if let Some((_, expr)) = &c.default {
                                    self.non_fn_hazards.push(NonFnHazardExpr {
                                        module: mod_id.to_owned(),
                                        file: file_rel.to_owned(),
                                        line: expr.span().start().line,
                                        expr: expr.clone(),
                                        label: "trait associated const",
                                        const_params: params,
                                    });
                                }
                            }
                            TraitItem::Type(ty) => {
                                self.context.push(ty.to_token_stream().to_string());
                                let mut params = trait_params.clone();
                                params.extend(const_param_names(&ty.generics));
                                self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                                    syn::visit::visit_generics(v, &ty.generics);
                                    for b in &ty.bounds {
                                        syn::visit::visit_type_param_bound(v, b);
                                    }
                                    if let Some((_, def)) = &ty.default {
                                        syn::visit::visit_type(v, def);
                                    }
                                });
                            }
                            TraitItem::Macro(mac) => {
                                self.context.push(mac.to_token_stream().to_string());
                                self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                                let md = self.modules.get_mut(mod_id).unwrap();
                                md.opaque = true;
                                md.opaque_reasons.push((
                                    mac.span().start().line,
                                    "macro",
                                    "trait macro not expanded".into(),
                                ));
                            }
                            other => {
                                self.context.push(other.to_token_stream().to_string());
                                self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                            }
                        }
                    }
                    self.traits.insert(
                        cid.clone(),
                        TraitDef {
                            methods,
                            method_keys,
                        },
                    );
                    insert_binding(
                        &mut self.modules.get_mut(mod_id).unwrap().types,
                        id_str,
                        Binding::Local(TypeItem::Trait(cid), vis),
                    );
                }
                Item::Impl(i) => {
                    self.context.push(format!(
                        "impl {} {} {} {} {} {} {}",
                        exp.attrs
                            .iter()
                            .map(|a| a.to_token_stream().to_string())
                            .collect::<Vec<_>>()
                            .join(" "),
                        i.defaultness.to_token_stream(),
                        i.unsafety.to_token_stream(),
                        i.generics.to_token_stream(),
                        i.trait_
                            .as_ref()
                            .map(|(not, path, _)| format!(
                                "{} {}",
                                not.to_token_stream(),
                                path.to_token_stream()
                            ))
                            .unwrap_or_default(),
                        i.self_ty.to_token_stream(),
                        i.generics.where_clause.to_token_stream(),
                    ));
                    let impl_params = const_param_names(&i.generics);
                    self.collect_item_type_hazards(mod_id, file_rel, &impl_params, |v| {
                        syn::visit::visit_generics(v, &i.generics);
                        if let Some((_, p, _)) = &i.trait_ {
                            syn::visit::visit_path(v, p);
                        }
                        syn::visit::visit_type(v, &i.self_ty);
                    });
                    let ty_tok = i.self_ty.to_token_stream().to_string();
                    let owner = i
                        .trait_
                        .as_ref()
                        .map(|(_, tr, _)| format!("<{ty_tok} as {}>", tr.to_token_stream()))
                        .unwrap_or(ty_tok);
                    let scope = format!("{mod_id}::{owner}");
                    let mut methods = Vec::new();
                    let mut assoc_types = BTreeMap::new();
                    let is_trait_impl = i.trait_.is_some();
                    for member in &i.items {
                        let m_attrs = impl_item_attrs(member);
                        let (host, act, unc) = self.pkg_cfg(pkg);
                        let m_exp = expand_attrs(m_attrs, host, act, unc);
                        if m_exp.active == CfgVal::False {
                            self.pruned_cfg_items += 1;
                            continue;
                        }
                        let m_cond = item_cond
                            || m_exp.active == CfgVal::Unknown
                            || !m_exp.unknown_cfgs.is_empty();
                        match member {
                            ImplItem::Fn(f) => {
                                let m_vis = if is_trait_impl {
                                    Vis::Pub
                                } else {
                                    Vis::from_syn(&f.vis, pkg, mod_id)
                                };
                                let m_key = self.register_unit(
                                    pkg,
                                    mod_id,
                                    &scope,
                                    file_rel,
                                    "method",
                                    &f.sig,
                                    &f.vis,
                                    m_exp.attrs,
                                    m_exp.unknown_cfgs,
                                    Some(&f.block),
                                    f,
                                    false,
                                    m_cond,
                                    Some((*i.self_ty).clone()),
                                    None,
                                    vec![i.generics.clone()],
                                );
                                let mut fparams = impl_params.clone();
                                fparams.extend(const_param_names(&f.sig.generics));
                                self.collect_item_type_hazards(mod_id, file_rel, &fparams, |v| {
                                    syn::visit::visit_signature(v, &f.sig);
                                });
                                methods.push((f.sig.ident.to_string(), m_key, m_vis));
                            }
                            ImplItem::Const(c) => {
                                self.context.push(c.to_token_stream().to_string());
                                let mut params = impl_params.clone();
                                params.extend(const_param_names(&c.generics));
                                self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                                    syn::visit::visit_generics(v, &c.generics);
                                    syn::visit::visit_type(v, &c.ty);
                                });
                                if is_trait_impl {
                                    // R3: trait / impl Trait associated const -> package_wide_hazards if non-literal
                                    self.non_fn_hazards.push(NonFnHazardExpr {
                                        module: mod_id.to_owned(),
                                        file: file_rel.to_owned(),
                                        line: c.expr.span().start().line,
                                        expr: c.expr.clone(),
                                        label: "trait impl associated const",
                                        const_params: params,
                                    });
                                } else {
                                    let cid = format!("{scope}::{}", c.ident);
                                    self.consts.insert(
                                        cid,
                                        ConstDef {
                                            module: mod_id.to_owned(),
                                            ty: c.ty.clone(),
                                            expr: c.expr.clone(),
                                            is_static: false,
                                            ambiguous: m_cond,
                                        },
                                    );
                                }
                            }
                            ImplItem::Type(t) => {
                                self.context.push(t.to_token_stream().to_string());
                                let mut params = impl_params.clone();
                                params.extend(const_param_names(&t.generics));
                                self.collect_item_type_hazards(mod_id, file_rel, &params, |v| {
                                    syn::visit::visit_generics(v, &t.generics);
                                    syn::visit::visit_type(v, &t.ty);
                                });
                                assoc_types.insert(t.ident.to_string(), t.ty.clone());
                            }
                            ImplItem::Macro(mac) => {
                                self.context.push(mac.to_token_stream().to_string());
                                self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                                let md = self.modules.get_mut(mod_id).unwrap();
                                md.opaque = true;
                                md.opaque_reasons.push((
                                    mac.span().start().line,
                                    "macro",
                                    "impl macro not expanded".into(),
                                ));
                            }
                            other => {
                                self.context.push(other.to_token_stream().to_string());
                                self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                            }
                        }
                    }
                    self.impls.push(ImplDef {
                        pkg: pkg.to_owned(),
                        module: mod_id.to_owned(),
                        file: file_rel.to_owned(),
                        line,
                        generics: i.generics.clone(),
                        self_ty: (*i.self_ty).clone(),
                        trait_path: i.trait_.as_ref().map(|(_, p, _)| p.clone()),
                        methods,
                        assoc_types,
                    });
                }
                Item::Use(u) => {
                    self.context.push(item.to_token_stream().to_string());
                    let vis = Vis::from_syn(&u.vis, pkg, mod_id);
                    self.modules.get_mut(mod_id).unwrap().uses.push(PendingUse {
                        tree: u.tree.clone(),
                        leading_colon: u.leading_colon.is_some(),
                        vis,
                        line,
                        conditional: item_cond,
                    });
                }
                Item::ExternCrate(ec) => {
                    self.context.push(item.to_token_stream().to_string());
                    let orig = ec.ident.to_string();
                    let local = ec
                        .rename
                        .as_ref()
                        .map(|(_, r)| r.to_string())
                        .unwrap_or_else(|| orig.clone());
                    if local != "_" {
                        self.modules
                            .get_mut(mod_id)
                            .unwrap()
                            .extern_crates
                            .insert(local, orig);
                    }
                }
                Item::Macro(mac) => {
                    self.context.push(item.to_token_stream().to_string());
                    if mac.mac.path.is_ident("macro_rules") {
                        if let Some(ident) = &mac.ident {
                            insert_binding(
                                &mut self.modules.get_mut(mod_id).unwrap().macros,
                                ident.to_string(),
                                Binding::Local(
                                    MacroItem::Local(format!("{mod_id}::{ident}")),
                                    Vis::Private(mod_id.to_owned()),
                                ),
                            );
                        }
                    } else {
                        let md = self.modules.get_mut(mod_id).unwrap();
                        md.opaque = true;
                        md.opaque_reasons.push((
                            line,
                            "macro",
                            format!(
                                "item macro {}! not expanded",
                                mac.mac.path.to_token_stream()
                            ),
                        ));
                        self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                    }
                }
                Item::ForeignMod(_) => {
                    self.context.push(item.to_token_stream().to_string());
                    self.record_issue(file_rel, line, "foreign", "foreign block");
                }
                _ => {
                    self.context.push(item.to_token_stream().to_string());
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn register_unit(
        &mut self,
        pkg: &str,
        mod_id: &str,
        key_scope: &str,
        file_rel: &str,
        kind: &str,
        sig: &syn::Signature,
        vis: &Visibility,
        attrs: Vec<Attribute>,
        unknown_cfgs: Vec<(usize, String)>,
        body: Option<&syn::Block>,
        tokens: &impl ToTokens,
        exported: bool,
        conditional: bool,
        enclosing_self_ty: Option<Type>,
        enclosing_trait: Option<CanonicalId>,
        enclosing_generics: Vec<Generics>,
    ) -> UnitKey {
        let base = format!("{key_scope}::{}", sig.ident);
        let mut key = base.clone();
        let line = sig.ident.span().start().line;
        if self.units.contains_key(&key) {
            self.ambiguous_units.insert(base.clone());
            if let Some(prev) = self.units.get_mut(&base) {
                prev.conditional = true;
            }
            let mut suffix = 2;
            while self.units.contains_key(&key) {
                key = format!("{base}#{suffix}");
                suffix += 1;
            }
        }
        for a in &attrs {
            if !is_inert_attr(a) {
                self.crate_has_opaque_impl.insert(pkg.to_owned(), true);
                if let Some(md) = self.modules.get_mut(mod_id) {
                    md.opaque = true;
                    md.opaque_reasons.push((
                        a.span().start().line,
                        "macro",
                        format!("unresolved attribute {}", a.path().to_token_stream()),
                    ));
                }
            }
        }
        let rec = UnitRecord {
            pkg: pkg.to_owned(),
            module: mod_id.to_owned(),
            file: file_rel.to_owned(),
            line,
            kind: kind.to_owned(),
            sig: sig.clone(),
            vis: vis.clone(),
            attrs,
            unknown_cfgs,
            body: body.cloned(),
            digest: hash(tokens.to_token_stream().to_string()),
            exported,
            conditional: conditional || self.ambiguous_units.contains(&base),
            enclosing_self_ty,
            enclosing_trait,
            enclosing_generics,
        };
        self.units.insert(key.clone(), rec);
        key
    }

    // --- Phase 2: 3-namespace fixed-point export & glob resolution (B11, R8) ---

    fn resolve_namespaces(&mut self) {
        let mod_ids: Vec<ModuleId> = self.modules.keys().cloned().collect();
        let max_iters = (mod_ids.len() * 4).max(64);
        let mut glob_counted: BTreeSet<(ModuleId, usize, String)> = BTreeSet::new();
        let mut unresolved_globs: BTreeSet<(ModuleId, usize)> = BTreeSet::new();

        for _ in 0..max_iters {
            let mut changed = false;
            for mod_id in &mod_ids {
                let uses = self.modules[mod_id].uses.clone();
                for pu in &uses {
                    if pu.conditional {
                        let md = self.modules.get_mut(mod_id).unwrap();
                        if !md.opaque {
                            md.opaque = true;
                            changed = true;
                        }
                        md.opaque_reasons
                            .push((pu.line, "cfg", "conditional import".into()));
                    }
                    let mut leaves = Vec::new();
                    flatten_use_tree(&pu.tree, &mut Vec::new(), &mut leaves);
                    for leaf in leaves {
                        match leaf {
                            UseLeaf::Item {
                                prefix,
                                ident,
                                alias,
                            } => {
                                let mut full = prefix;
                                if ident != "self" {
                                    full.push(ident);
                                }
                                if full.is_empty() {
                                    continue;
                                }
                                let bind_name =
                                    alias.unwrap_or_else(|| full.last().unwrap().clone());
                                let is_anon = bind_name == "_";
                                let res = self.resolve_use_path(mod_id, pu.leading_colon, &full);
                                if is_anon {
                                    match res.ty {
                                        Some(TypeItem::Trait(tid)) => {
                                            let md = self.modules.get_mut(mod_id).unwrap();
                                            if !md.anon_traits.contains(&tid) {
                                                md.anon_traits.push(tid);
                                                changed = true;
                                            }
                                        }
                                        Some(TypeItem::CoreTrait(_))
                                        | Some(TypeItem::External { .. }) => {
                                            let md = self.modules.get_mut(mod_id).unwrap();
                                            if !md.has_external_trait_in_scope {
                                                md.has_external_trait_in_scope = true;
                                                changed = true;
                                            }
                                        }
                                        None if res.opaque_or_unresolved => {
                                            let md = self.modules.get_mut(mod_id).unwrap();
                                            if !md.has_external_trait_in_scope {
                                                md.has_external_trait_in_scope = true;
                                                changed = true;
                                            }
                                        }
                                        _ => {}
                                    }
                                    continue;
                                }
                                let md = self.modules.get_mut(mod_id).unwrap();
                                if let Some(v) = res.val {
                                    if matches!(v, ValueItem::External { ref crate_name, .. } if !matches!(crate_name.as_str(), "core" | "std" | "alloc"))
                                        && !md.has_external_trait_in_scope
                                    {
                                        md.has_external_trait_in_scope = true;
                                        changed = true;
                                    }
                                    if insert_binding(
                                        &mut md.values,
                                        bind_name.clone(),
                                        Binding::Explicit(v, pu.vis.clone()),
                                    ) {
                                        changed = true;
                                    }
                                }
                                if let Some(t) = res.ty {
                                    let counts_as_ext_trait = match &t {
                                        TypeItem::CoreTrait(_) => true,
                                        TypeItem::External { crate_name, path } => {
                                            if matches!(
                                                crate_name.as_str(),
                                                "core" | "std" | "alloc"
                                            ) {
                                                !is_known_std_non_trait(path)
                                                    && !is_core_std_module_only(path)
                                            } else {
                                                // C2: external import of unknown kind conservatively counts as trait in scope
                                                true
                                            }
                                        }
                                        _ => false,
                                    };
                                    if counts_as_ext_trait && !md.has_external_trait_in_scope {
                                        md.has_external_trait_in_scope = true;
                                        changed = true;
                                    }
                                    if insert_binding(
                                        &mut md.types,
                                        bind_name.clone(),
                                        Binding::Explicit(t, pu.vis.clone()),
                                    ) {
                                        changed = true;
                                    }
                                }
                                if let Some(m) = res.mac
                                    && insert_binding(
                                        &mut md.macros,
                                        bind_name,
                                        Binding::Explicit(m, pu.vis.clone()),
                                    )
                                {
                                    changed = true;
                                }
                            }
                            UseLeaf::Glob { prefix } => {
                                let res = self.resolve_use_path(mod_id, pu.leading_colon, &prefix);
                                match res.ty {
                                    Some(TypeItem::Mod(target_mod)) => {
                                        let target_opaque =
                                            self.modules.get(&target_mod).is_none_or(|m| m.opaque);
                                        if target_opaque {
                                            unresolved_globs.insert((mod_id.clone(), pu.line));
                                            let md = self.modules.get_mut(mod_id).unwrap();
                                            if !md.opaque {
                                                md.opaque = true;
                                                changed = true;
                                            }
                                            md.has_external_trait_in_scope = true;
                                            continue;
                                        }
                                        if glob_counted.insert((
                                            mod_id.clone(),
                                            pu.line,
                                            target_mod.clone(),
                                        )) {
                                            self.resolved_glob_imports += 1;
                                        }
                                        let caller_pkg = self.modules[mod_id].pkg.clone();
                                        let t_vals = self.modules[&target_mod].values.clone();
                                        let t_types = self.modules[&target_mod].types.clone();
                                        let t_macs = self.modules[&target_mod].macros.clone();
                                        let md = self.modules.get_mut(mod_id).unwrap();
                                        for (k, b) in t_vals {
                                            if let (Some(item), Some(v)) = (b.item(), b.vis())
                                                && v.is_visible_from(&caller_pkg, mod_id)
                                                && insert_binding(
                                                    &mut md.values,
                                                    k,
                                                    Binding::Glob(item.clone(), pu.vis.clone()),
                                                )
                                            {
                                                changed = true;
                                            }
                                        }
                                        for (k, b) in t_types {
                                            if let (Some(item), Some(v)) = (b.item(), b.vis())
                                                && v.is_visible_from(&caller_pkg, mod_id)
                                            {
                                                if matches!(
                                                    item,
                                                    TypeItem::CoreTrait(_)
                                                        | TypeItem::External { .. }
                                                ) && !md.has_external_trait_in_scope
                                                {
                                                    md.has_external_trait_in_scope = true;
                                                    changed = true;
                                                }
                                                if insert_binding(
                                                    &mut md.types,
                                                    k,
                                                    Binding::Glob(item.clone(), pu.vis.clone()),
                                                ) {
                                                    changed = true;
                                                }
                                            }
                                        }
                                        for (k, b) in t_macs {
                                            if let (Some(item), Some(v)) = (b.item(), b.vis())
                                                && v.is_visible_from(&caller_pkg, mod_id)
                                                && insert_binding(
                                                    &mut md.macros,
                                                    k,
                                                    Binding::Glob(item.clone(), pu.vis.clone()),
                                                )
                                            {
                                                changed = true;
                                            }
                                        }
                                    }
                                    Some(TypeItem::Enum(enum_id)) => {
                                        if let Some(edef) = self.enums.get(&enum_id) {
                                            if glob_counted.insert((
                                                mod_id.clone(),
                                                pu.line,
                                                enum_id.clone(),
                                            )) {
                                                self.resolved_glob_imports += 1;
                                            }
                                            let vars: Vec<String> =
                                                edef.variants.keys().cloned().collect();
                                            let md = self.modules.get_mut(mod_id).unwrap();
                                            for var in vars {
                                                if insert_binding(
                                                    &mut md.values,
                                                    var.clone(),
                                                    Binding::Glob(
                                                        ValueItem::EnumVariant {
                                                            enum_id: enum_id.clone(),
                                                            variant: var,
                                                        },
                                                        pu.vis.clone(),
                                                    ),
                                                ) {
                                                    changed = true;
                                                }
                                            }
                                        }
                                    }
                                    _ => {
                                        unresolved_globs.insert((mod_id.clone(), pu.line));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Finalize any glob imports that remained unresolved after fixed point.
        for (mod_id, line) in unresolved_globs {
            let md = self.modules.get_mut(&mod_id).unwrap();
            let already_resolved = glob_counted
                .iter()
                .any(|(m, l, _)| *m == mod_id && *l == line);
            if !already_resolved {
                md.opaque = true;
                md.has_external_trait_in_scope = true;
                md.opaque_reasons.push((
                    line,
                    "unresolved",
                    "external or opaque glob import".into(),
                ));
            }
        }

        // Fixed-point propagation of non-builtin derive opacity AND transitive glob opacity (R8, B11):
        // If module B becomes opaque (via unresolved glob, non-builtin derive, or transitive glob),
        // any module A that glob-imported B (`pub use B::*;`) also becomes opaque, and A's derives
        // are re-evaluated so shadowed/opaque `#[derive(Copy)]` never stays trusted!
        loop {
            let mut prop_changed = false;
            let mut copy_ok_types: Set = Set::new();

            // 1. Evaluate pending derives against current module opacity.
            for mod_id in &mod_ids {
                let derives = self.modules[mod_id].pending_derives.clone();
                let pkg = self.modules[mod_id].pkg.clone();
                let mod_opaque = self.modules[mod_id].opaque;
                let no_prelude = self.modules[mod_id].no_implicit_prelude
                    || *self.crate_no_implicit_prelude.get(&pkg).unwrap_or(&false);
                let macro_use = self.modules[mod_id].has_macro_use
                    || *self.crate_has_macro_use.get(&pkg).unwrap_or(&false);

                for pd in &derives {
                    for path in &pd.paths {
                        let builtin_name = classify_builtin_derive(
                            path,
                            &self.modules[mod_id],
                            mod_opaque,
                            no_prelude,
                            macro_use,
                        );
                        match builtin_name {
                            Some("Copy") => {
                                if let Some(tid) = &pd.target_type_id {
                                    copy_ok_types.insert(tid.clone());
                                }
                            }
                            Some(_) => {}
                            None => {
                                let md = self.modules.get_mut(mod_id).unwrap();
                                if !md.opaque {
                                    md.opaque = true;
                                    prop_changed = true;
                                }
                                let reason = (
                                    pd.line,
                                    "macro",
                                    format!("non-builtin derive {}", path.to_token_stream()),
                                );
                                if !md.opaque_reasons.contains(&reason) {
                                    md.opaque_reasons.push(reason);
                                }
                                self.crate_has_opaque_impl.insert(pkg.clone(), true);
                            }
                        }
                    }
                }
            }
            for (tid, s) in &mut self.structs {
                s.builtin_copy = copy_ok_types.contains(tid) && !self.modules[&s.module].opaque;
            }
            for (tid, e) in &mut self.enums {
                e.builtin_copy = copy_ok_types.contains(tid) && !self.modules[&e.module].opaque;
            }
            for (tid, u) in &mut self.unions {
                let mod_id = tid.rsplit_once("::").map(|(m, _)| m).unwrap_or("");
                let is_opaque = self.modules.get(mod_id).is_none_or(|m| m.opaque);
                u.builtin_copy = copy_ok_types.contains(tid) && !is_opaque;
            }

            // 2. Propagate opacity transitively across every glob import `importer <- target_mod`.
            for (importer, line, target) in &glob_counted {
                let target_opaque = self.modules.get(target).is_some_and(|m| m.opaque);
                if target_opaque {
                    let md = self.modules.get_mut(importer).unwrap();
                    if !md.opaque {
                        md.opaque = true;
                        prop_changed = true;
                    }
                    if !md.has_external_trait_in_scope {
                        md.has_external_trait_in_scope = true;
                        prop_changed = true;
                    }
                    let reason = (
                        *line,
                        "unresolved",
                        format!("transitive glob import from opaque module {target}"),
                    );
                    if !md.opaque_reasons.contains(&reason) {
                        md.opaque_reasons.push(reason);
                    }
                }
            }
            if !prop_changed {
                break;
            }
        }
    }

    fn lookup_in_module_type(
        &self,
        target_mod: &str,
        name: &str,
        caller_pkg: &str,
        caller_mod: &str,
    ) -> LookupRes<TypeItem> {
        let Some(md) = self.modules.get(target_mod) else {
            return LookupRes::Missing;
        };
        let Some(b) = md.types.get(name) else {
            return if md.opaque {
                LookupRes::Opaque
            } else {
                LookupRes::Missing
            };
        };
        // R8: glob binding in an opaque module MUST yield unresolved for every importer!
        if md.opaque && b.is_glob() {
            return LookupRes::Opaque;
        }
        match (b.item(), b.vis()) {
            (Some(item), Some(vis)) if vis.is_visible_from(caller_pkg, caller_mod) => {
                LookupRes::Found(item.clone())
            }
            (None, _) => LookupRes::Opaque,
            _ => LookupRes::Missing,
        }
    }

    fn lookup_in_module_value(
        &self,
        target_mod: &str,
        name: &str,
        caller_pkg: &str,
        caller_mod: &str,
    ) -> LookupRes<ValueItem> {
        let Some(md) = self.modules.get(target_mod) else {
            return LookupRes::Missing;
        };
        let Some(b) = md.values.get(name) else {
            return if md.opaque {
                LookupRes::Opaque
            } else {
                LookupRes::Missing
            };
        };
        // R8: glob binding in an opaque module MUST yield unresolved for every importer!
        if md.opaque && b.is_glob() {
            return LookupRes::Opaque;
        }
        match (b.item(), b.vis()) {
            (Some(item), Some(vis)) if vis.is_visible_from(caller_pkg, caller_mod) => {
                LookupRes::Found(item.clone())
            }
            (None, _) => LookupRes::Opaque,
            _ => LookupRes::Missing,
        }
    }

    fn resolve_extern_root(&self, mod_id: &str, ident: &str) -> Option<TypeItem> {
        let md = &self.modules[mod_id];
        let crate_info = &self.ws.crates[&md.pkg];
        let real_ident = md
            .extern_crates
            .get(ident)
            .map(String::as_str)
            .unwrap_or(ident);
        if real_ident == crate_info.crate_ident {
            return Some(TypeItem::Mod(md.pkg.clone()));
        }
        if let Some(ws_pkg) = crate_info.workspace_externs.get(real_ident) {
            return Some(TypeItem::Mod(ws_pkg.clone()));
        }
        if matches!(real_ident, "core" | "std" | "alloc") {
            return Some(TypeItem::External {
                crate_name: real_ident.to_owned(),
                path: real_ident.to_owned(),
            });
        }
        if let Some(ext_pkg) = crate_info.external_externs.get(real_ident) {
            return Some(TypeItem::External {
                crate_name: ext_pkg.clone(),
                path: real_ident.to_owned(),
            });
        }
        None
    }

    fn resolve_use_path(&self, mod_id: &str, leading_colon: bool, segs: &[String]) -> PathRes {
        if segs.is_empty() {
            return PathRes::empty();
        }
        let md = &self.modules[mod_id];
        let pkg = &md.pkg;
        let edition = self.ws.crates[pkg].edition.as_str();

        // Determine starting point.
        let (mut cur_mod, start_idx, ext_prefix): (
            Option<ModuleId>,
            usize,
            Option<(String, String)>,
        ) = if leading_colon {
            match self.resolve_extern_root(mod_id, &segs[0]) {
                Some(TypeItem::Mod(m)) => (Some(m), 1, None),
                Some(TypeItem::External { crate_name, path }) => {
                    (None, 1, Some((crate_name, path)))
                }
                _ => return PathRes::unresolved(),
            }
        } else {
            match segs[0].as_str() {
                "crate" => (Some(pkg.clone()), 1, None),
                "self" => (Some(mod_id.to_owned()), 1, None),
                "super" => {
                    let mut base = mod_id;
                    let mut idx = 0;
                    while idx < segs.len() && segs[idx] == "super" {
                        match base.rsplit_once("::") {
                            Some((parent, _)) => base = parent,
                            None => return PathRes::unresolved(),
                        }
                        idx += 1;
                    }
                    (Some(base.to_owned()), idx, None)
                }
                first => {
                    // Try extern crate table first (for 2018+ `use dep::...`), or local module/type, or 2015 crate root.
                    if let Some(root) = self.resolve_extern_root(mod_id, first) {
                        match root {
                            TypeItem::Mod(m) => (Some(m), 1, None),
                            TypeItem::External { crate_name, path } => {
                                (None, 1, Some((crate_name, path)))
                            }
                            _ => return PathRes::unresolved(),
                        }
                    } else if let LookupRes::Found(TypeItem::Mod(m)) =
                        self.lookup_in_module_type(mod_id, first, pkg, mod_id)
                    {
                        (Some(m), 1, None)
                    } else if let LookupRes::Found(TypeItem::Enum(eid)) =
                        self.lookup_in_module_type(mod_id, first, pkg, mod_id)
                    {
                        if segs.len() == 1 {
                            return PathRes {
                                ty: Some(TypeItem::Enum(eid)),
                                val: None,
                                mac: None,
                                opaque_or_unresolved: false,
                            };
                        } else if segs.len() == 2 {
                            let var = &segs[1];
                            if self
                                .enums
                                .get(&eid)
                                .is_some_and(|e| e.variants.contains_key(var))
                            {
                                return PathRes {
                                    ty: None,
                                    val: Some(ValueItem::EnumVariant {
                                        enum_id: eid,
                                        variant: var.clone(),
                                    }),
                                    mac: None,
                                    opaque_or_unresolved: false,
                                };
                            }
                            return PathRes::unresolved();
                        } else {
                            return PathRes::unresolved();
                        }
                    } else if edition == "2015" {
                        (Some(pkg.clone()), 0, None)
                    } else if segs.len() == 1 {
                        (Some(mod_id.to_owned()), 0, None)
                    } else {
                        return PathRes::unresolved();
                    }
                }
            }
        };

        if let Some((crate_name, mut path)) = ext_prefix {
            for s in &segs[start_idx..] {
                path.push_str("::");
                path.push_str(s);
            }
            let ty = classify_core_std_type(&crate_name, &path);
            let val = Some(ValueItem::External {
                crate_name: crate_name.clone(),
                path: path.clone(),
            });
            let mac = Some(MacroItem::External(path));
            return PathRes {
                ty: Some(ty),
                val,
                mac,
                opaque_or_unresolved: false,
            };
        }

        // Walk intermediate segments.
        for i in start_idx..segs.len() {
            let Some(m) = cur_mod.clone() else {
                return PathRes::unresolved();
            };
            let seg = &segs[i];
            let is_last = i + 1 == segs.len();
            if is_last {
                let mut res = PathRes::empty();
                match self.lookup_in_module_type(&m, seg, pkg, mod_id) {
                    LookupRes::Found(t) => res.ty = Some(t),
                    LookupRes::Opaque => res.opaque_or_unresolved = true,
                    LookupRes::Missing => {}
                }
                match self.lookup_in_module_value(&m, seg, pkg, mod_id) {
                    LookupRes::Found(v) => res.val = Some(v),
                    LookupRes::Opaque => res.opaque_or_unresolved = true,
                    LookupRes::Missing => {}
                }
                if let Some(mdata) = self.modules.get(&m)
                    && let Some(mb) = mdata.macros.get(seg)
                    && !(mdata.opaque && mb.is_glob())
                    && let (Some(mi), Some(mv)) = (mb.item(), mb.vis())
                    && mv.is_visible_from(pkg, mod_id)
                {
                    res.mac = Some(mi.clone());
                }
                return res;
            }
            match self.lookup_in_module_type(&m, seg, pkg, mod_id) {
                LookupRes::Found(TypeItem::Mod(next_m)) => cur_mod = Some(next_m),
                LookupRes::Found(TypeItem::Enum(eid)) if i + 2 == segs.len() => {
                    let var = &segs[i + 1];
                    if self
                        .enums
                        .get(&eid)
                        .is_some_and(|e| e.variants.contains_key(var))
                    {
                        return PathRes {
                            ty: None,
                            val: Some(ValueItem::EnumVariant {
                                enum_id: eid,
                                variant: var.clone(),
                            }),
                            mac: None,
                            opaque_or_unresolved: false,
                        };
                    }
                    return PathRes::unresolved();
                }
                LookupRes::Found(TypeItem::External {
                    crate_name,
                    mut path,
                }) => {
                    for s in &segs[i + 1..] {
                        path.push_str("::");
                        path.push_str(s);
                    }
                    let ty = classify_core_std_type(&crate_name, &path);
                    return PathRes {
                        ty: Some(ty),
                        val: Some(ValueItem::External {
                            crate_name,
                            path: path.clone(),
                        }),
                        mac: Some(MacroItem::External(path)),
                        opaque_or_unresolved: false,
                    };
                }
                _ => return PathRes::unresolved(),
            }
        }

        // If segs ended directly on a module (e.g. `use crate::foo::self;` or `use super;` or `use crate::*;`).
        if let Some(m) = cur_mod {
            PathRes {
                ty: Some(TypeItem::Mod(m)),
                val: None,
                mac: None,
                opaque_or_unresolved: false,
            }
        } else {
            PathRes::unresolved()
        }
    }

    /// Resolve a path in type position (respecting generic params -> Self -> M.types -> prelude -> primitives, B11).
    fn resolve_type_path(
        &self,
        mod_id: &str,
        path: &syn::Path,
        generic_params: &Set,
        self_ty: Option<&ResolvedType>,
    ) -> TypePathLookup {
        let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if segs.is_empty() {
            return TypePathLookup::Unknown;
        }
        let md = &self.modules[mod_id];
        let pkg = &md.pkg;

        if path.leading_colon.is_none() && segs.len() == 1 {
            let name = &segs[0];
            // 1. Enclosing generic type/const parameters (B11)
            if generic_params.contains(name) {
                return TypePathLookup::GenericParam(name.clone());
            }
            // 2. Self inside impl/trait
            if name == "Self" {
                if let Some(st) = self_ty {
                    return TypePathLookup::DirectType(st.clone());
                }
                return TypePathLookup::Unknown;
            }
            // 3. M.types (respecting R8 opaque-module glob rule)
            match self.lookup_in_module_type(mod_id, name, pkg, mod_id) {
                LookupRes::Found(ti) => return TypePathLookup::Item(ti),
                LookupRes::Opaque => return TypePathLookup::Unknown,
                LookupRes::Missing => {}
            }
            // 4. Unshadowed core/std/alloc prelude types (ONLY if !no_implicit_prelude && !md.opaque)
            let no_prelude = md.no_implicit_prelude
                || *self.crate_no_implicit_prelude.get(pkg).unwrap_or(&false);
            if !no_prelude && !md.opaque {
                match name.as_str() {
                    "Option" => {
                        return TypePathLookup::Item(TypeItem::CoreWrapper(CoreWrapper::Option));
                    }
                    "Result" => {
                        return TypePathLookup::Item(TypeItem::CoreWrapper(CoreWrapper::Result));
                    }
                    "Box" => return TypePathLookup::Item(TypeItem::CoreWrapper(CoreWrapper::Box)),
                    "Vec" => return TypePathLookup::Item(TypeItem::CoreWrapper(CoreWrapper::Vec)),
                    "String" => {
                        return TypePathLookup::Item(TypeItem::CoreWrapper(CoreWrapper::String));
                    }
                    "Drop" => {
                        return TypePathLookup::Item(TypeItem::CoreTrait("core::ops::Drop".into()));
                    }
                    "Deref" => {
                        return TypePathLookup::Item(TypeItem::CoreTrait(
                            "core::ops::Deref".into(),
                        ));
                    }
                    "DerefMut" => {
                        return TypePathLookup::Item(TypeItem::CoreTrait(
                            "core::ops::DerefMut".into(),
                        ));
                    }
                    "From" => {
                        return TypePathLookup::Item(TypeItem::CoreTrait(
                            "core::convert::From".into(),
                        ));
                    }
                    "Into" => {
                        return TypePathLookup::Item(TypeItem::CoreTrait(
                            "core::convert::Into".into(),
                        ));
                    }
                    "Default" => {
                        return TypePathLookup::Item(TypeItem::CoreTrait(
                            "core::default::Default".into(),
                        ));
                    }
                    "Copy" | "Clone" | "Debug" | "PartialEq" | "Eq" | "PartialOrd" | "Ord"
                    | "Hash" | "Send" | "Sync" | "Sized" | "Unpin" | "Fn" | "FnMut" | "FnOnce"
                    | "Iterator" | "IntoIterator" | "Extend" | "AsRef" | "AsMut" | "ToOwned"
                    | "ToString" | "TryFrom" | "TryInto" | "Future" | "IntoFuture" => {
                        return TypePathLookup::Item(TypeItem::CoreTrait(format!(
                            "core::prelude::{name}"
                        )));
                    }
                    _ => {}
                }
            }
            // 5. Built-in Rust primitives
            if let Some(p) = PrimTy::from_name(name) {
                return TypePathLookup::Primitive(p);
            }
            return TypePathLookup::Unknown;
        }

        // Multi-segment or leading `::` path.
        // Handle `Self::Assoc` (handled by caller via QSelf / assoc expansion).
        let res = self.resolve_use_path(mod_id, path.leading_colon.is_some(), &segs);
        match res.ty {
            Some(ti) => TypePathLookup::Item(ti),
            None => TypePathLookup::Unknown,
        }
    }

    /// Resolve a `syn::Type` into a canonical `ResolvedType` with transitive alias + assoc-type expansion.
    fn resolve_syn_type(
        &mut self,
        mod_id: &str,
        ty: &Type,
        generic_params: &Set,
        self_ty: Option<&ResolvedType>,
        subst: &BTreeMap<String, ResolvedType>,
        alias_stack: &mut Vec<CanonicalId>,
    ) -> ResolvedType {
        if alias_stack.len() > 32 {
            return ResolvedType::Unknown;
        }
        match ty {
            Type::Group(g) => {
                self.resolve_syn_type(mod_id, &g.elem, generic_params, self_ty, subst, alias_stack)
            }
            Type::Paren(p) => {
                self.resolve_syn_type(mod_id, &p.elem, generic_params, self_ty, subst, alias_stack)
            }
            Type::Reference(r) => {
                let inner = self.resolve_syn_type(
                    mod_id,
                    &r.elem,
                    generic_params,
                    self_ty,
                    subst,
                    alias_stack,
                );
                ResolvedType::Ref {
                    mutable: r.mutability.is_some(),
                    inner: Box::new(inner),
                }
            }
            Type::Slice(s) => {
                let inner = self.resolve_syn_type(
                    mod_id,
                    &s.elem,
                    generic_params,
                    self_ty,
                    subst,
                    alias_stack,
                );
                ResolvedType::Slice(Box::new(inner))
            }
            Type::Array(a) => {
                let inner = self.resolve_syn_type(
                    mod_id,
                    &a.elem,
                    generic_params,
                    self_ty,
                    subst,
                    alias_stack,
                );
                ResolvedType::Array(Box::new(inner))
            }
            Type::Tuple(t) => {
                if t.elems.is_empty() {
                    ResolvedType::Primitive(PrimTy::Unit)
                } else {
                    let elems = t
                        .elems
                        .iter()
                        .map(|e| {
                            self.resolve_syn_type(
                                mod_id,
                                e,
                                generic_params,
                                self_ty,
                                subst,
                                alias_stack,
                            )
                        })
                        .collect();
                    ResolvedType::Tuple(elems)
                }
            }
            Type::Never(_) => ResolvedType::Never,
            Type::TraitObject(to) => ResolvedType::DynTrait(to.to_token_stream().to_string()),
            Type::ImplTrait(it) => ResolvedType::ImplTrait(it.to_token_stream().to_string()),
            Type::BareFn(_) => ResolvedType::FnPtr,
            Type::Path(tp) => {
                // Qualified associated type `<ConcreteTy as ConcreteTrait>::Assoc`
                if let Some(qself) = &tp.qself {
                    let base = self.resolve_syn_type(
                        mod_id,
                        &qself.ty,
                        generic_params,
                        self_ty,
                        subst,
                        alias_stack,
                    );
                    if qself.position > 0 && qself.position < tp.path.segments.len() {
                        let mut trait_path = syn::Path {
                            leading_colon: tp.path.leading_colon,
                            segments: syn::punctuated::Punctuated::new(),
                        };
                        for seg in tp.path.segments.iter().take(qself.position) {
                            trait_path.segments.push(seg.clone());
                        }
                        let assoc_name = tp.path.segments[qself.position].ident.to_string();
                        if let (
                            ResolvedType::Named { id: ty_id, .. },
                            TypePathLookup::Item(TypeItem::Trait(tr_id)),
                        ) = (
                            &base,
                            self.resolve_type_path(mod_id, &trait_path, generic_params, self_ty),
                        ) && let Some(rhs) = self
                            .assoc_type_table
                            .get(&(ty_id.clone(), tr_id, assoc_name))
                            .cloned()
                        {
                            self.resolved_type_aliases += 1;
                            return rhs;
                        }
                    }
                    return ResolvedType::Unknown;
                }
                // `Self::Assoc` inside impl
                if tp.path.leading_colon.is_none()
                    && tp.path.segments.len() == 2
                    && tp.path.segments[0].ident == "Self"
                {
                    let assoc = tp.path.segments[1].ident.to_string();
                    if let Some(ResolvedType::Named { id: ty_id, .. }) = self_ty {
                        let matches: Vec<ResolvedType> = self
                            .assoc_type_table
                            .iter()
                            .filter(|((tid, _, aname), _)| tid == ty_id && aname == &assoc)
                            .map(|(_, v)| v.clone())
                            .collect();
                        if matches.len() == 1 {
                            self.resolved_type_aliases += 1;
                            return matches[0].clone();
                        }
                    }
                    return ResolvedType::Unknown;
                }

                // Collect generic type and const arguments on the final segment (C3: include const args!).
                let last_seg = tp.path.segments.last();
                let mut resolved_args = Vec::new();
                if let Some(seg) = last_seg
                    && let PathArguments::AngleBracketed(ab) = &seg.arguments
                {
                    for arg in &ab.args {
                        match arg {
                            GenericArgument::Type(t) => {
                                resolved_args.push(self.resolve_syn_type(
                                    mod_id,
                                    t,
                                    generic_params,
                                    self_ty,
                                    subst,
                                    alias_stack,
                                ));
                            }
                            GenericArgument::Const(expr) => {
                                if let Expr::Lit(lit) = expr {
                                    resolved_args.push(ResolvedType::ConstArg(
                                        lit.to_token_stream().to_string(),
                                    ));
                                } else {
                                    resolved_args.push(ResolvedType::Unknown);
                                }
                            }
                            _ => {}
                        }
                    }
                }

                // Substitution check first (for type alias expansion).
                if tp.path.leading_colon.is_none()
                    && tp.path.segments.len() == 1
                    && let Some(sub) = subst.get(&tp.path.segments[0].ident.to_string())
                {
                    return sub.clone();
                }

                match self.resolve_type_path(mod_id, &tp.path, generic_params, self_ty) {
                    TypePathLookup::Primitive(p) => ResolvedType::Primitive(p),
                    TypePathLookup::GenericParam(name) => ResolvedType::GenericParam(name),
                    TypePathLookup::DirectType(rt) => rt,
                    TypePathLookup::Item(TypeItem::Struct(id))
                    | TypePathLookup::Item(TypeItem::Enum(id))
                    | TypePathLookup::Item(TypeItem::Union(id)) => ResolvedType::Named {
                        id,
                        args: resolved_args,
                    },
                    TypePathLookup::Item(TypeItem::CoreWrapper(kind)) => {
                        ResolvedType::CoreWrapper {
                            kind,
                            args: resolved_args,
                        }
                    }
                    TypePathLookup::Item(TypeItem::TypeAlias(aid)) => {
                        if alias_stack.contains(&aid) {
                            return ResolvedType::Unknown;
                        }
                        let Some(adef) = self.type_aliases.get(&aid) else {
                            return ResolvedType::Unknown;
                        };
                        let amod = adef.module.clone();
                        let aty = adef.ty.clone();
                        let agenerics = adef.generics.clone();
                        let mut new_subst = BTreeMap::new();
                        let mut ag_params = Set::new();
                        for (idx, tp_param) in agenerics.type_params().enumerate() {
                            let pname = tp_param.ident.to_string();
                            ag_params.insert(pname.clone());
                            if let Some(arg_ty) = resolved_args.get(idx) {
                                new_subst.insert(pname, arg_ty.clone());
                            }
                        }
                        alias_stack.push(aid);
                        let expanded = self.resolve_syn_type(
                            &amod,
                            &aty,
                            &ag_params,
                            None,
                            &new_subst,
                            alias_stack,
                        );
                        alias_stack.pop();
                        self.resolved_type_aliases += 1;
                        expanded
                    }
                    TypePathLookup::Item(TypeItem::CoreNonTrait(p))
                    | TypePathLookup::Item(TypeItem::External { path: p, .. }) => {
                        ResolvedType::External(p)
                    }
                    _ => ResolvedType::Unknown,
                }
            }
            _ => ResolvedType::Unknown,
        }
    }

    // --- Phase 3: Pre-scan unit bodies, dispatch tables, Drop/Deref hazards, consts/statics, transitive Drop ---

    /// Pre-scan every active unit body BEFORE `inspect_all_units` so `crate_has_opaque_impl`
    /// and `package_wide_hazards` (block-local `impl Drop`/`Deref`/`DerefMut`) are completely
    /// order-independent across unit keys!
    fn pre_scan_unit_bodies(&mut self) {
        let unit_bodies: Vec<(String, syn::Block)> = self
            .units
            .values()
            .filter_map(|u| u.body.as_ref().map(|b| (u.pkg.clone(), b.clone())))
            .collect();
        for (pkg, block) in unit_bodies {
            let (host, act, unc) = {
                let c = &self.ws.crates[&pkg];
                (
                    self.ws.host_cfg.clone(),
                    c.active_features.clone(),
                    c.uncertain_features.clone(),
                )
            };
            let mut scanner = BodyPreScanner {
                pkg: &pkg,
                host: &host,
                act: &act,
                unc: &unc,
                opaque_impl: false,
                hazards: Vec::new(),
            };
            scanner.visit_block(&block);
            if scanner.opaque_impl {
                self.crate_has_opaque_impl.insert(pkg.clone(), true);
            }
            for h in scanner.hazards {
                self.ws.package_wide_hazards.insert(h);
            }
        }
    }

    fn build_tables_and_hazards(&mut self) {
        self.pre_scan_unit_bodies();
        // 1. Pre-pass: resolve trait impls' associated types so `<T as Tr>::Assoc` can expand.
        let impl_count = self.impls.len();
        for idx in 0..impl_count {
            let (pkg, mod_id, file, line, generics, self_ty_syn, trait_path, assoc_types) = {
                let imp = &self.impls[idx];
                (
                    imp.pkg.clone(),
                    imp.module.clone(),
                    imp.file.clone(),
                    imp.line,
                    imp.generics.clone(),
                    imp.self_ty.clone(),
                    imp.trait_path.clone(),
                    imp.assoc_types.clone(),
                )
            };
            let gparams = type_param_names(std::slice::from_ref(&generics));
            let resolved_self = self.resolve_syn_type(
                &mod_id,
                &self_ty_syn,
                &gparams,
                None,
                &BTreeMap::new(),
                &mut Vec::new(),
            );

            // Check Drop / Deref / DerefMut hazard on trait impls (package-wide hazard!).
            if let Some(tp) = &trait_path {
                let tr_lookup = self.resolve_type_path(&mod_id, tp, &gparams, None);
                let last_ident = tp
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .unwrap_or_default();
                let is_drop_or_deref = match &tr_lookup {
                    TypePathLookup::Item(TypeItem::CoreTrait(ct)) => {
                        matches!(
                            ct.as_str(),
                            "core::ops::Drop" | "core::ops::Deref" | "core::ops::DerefMut"
                        )
                    }
                    TypePathLookup::Unknown | TypePathLookup::Item(TypeItem::External { .. }) => {
                        matches!(last_ident.as_str(), "Drop" | "Deref" | "DerefMut")
                    }
                    _ => false,
                };
                if is_drop_or_deref {
                    self.record_issue(
                        &file,
                        line,
                        "dispatch",
                        format!(
                            "impl {} introduces implicit Drop/Deref hook",
                            tp.to_token_stream()
                        ),
                    );
                    self.ws
                        .package_wide_hazards
                        .insert(format!("impl_{last_ident}:{pkg}:{line}"));
                }

                // Check blanket / unresolved trait impls -> crate_has_opaque_impl.
                match (&tr_lookup, &resolved_self) {
                    (
                        TypePathLookup::Item(TypeItem::Trait(tr_id)),
                        ResolvedType::Named { id: ty_id, .. },
                    ) => {
                        for (aname, aty) in assoc_types {
                            let resolved_assoc = self.resolve_syn_type(
                                &mod_id,
                                &aty,
                                &gparams,
                                Some(&resolved_self),
                                &BTreeMap::new(),
                                &mut Vec::new(),
                            );
                            self.assoc_type_table
                                .insert((ty_id.clone(), tr_id.clone(), aname), resolved_assoc);
                        }
                    }
                    (
                        TypePathLookup::Item(TypeItem::Trait(tr_id)),
                        ResolvedType::GenericParam(_),
                    ) => {
                        self.trait_blanket_impls.insert(tr_id.clone());
                        self.crate_has_opaque_impl.insert(pkg.clone(), true);
                    }
                    (
                        TypePathLookup::Item(TypeItem::Trait(tr_id)),
                        ResolvedType::Primitive(_)
                        | ResolvedType::Slice(_)
                        | ResolvedType::Array(_)
                        | ResolvedType::Tuple(_)
                        | ResolvedType::Ref { .. }
                        | ResolvedType::CoreWrapper { .. },
                    ) => {
                        for (mname, _, _) in &self.impls[idx].methods {
                            self.trait_primitive_impls
                                .insert((tr_id.clone(), mname.clone()), true);
                        }
                        // Also include trait default methods!
                        if let Some(tdef) = self.traits.get(tr_id) {
                            for mname in tdef.methods.keys() {
                                self.trait_primitive_impls
                                    .insert((tr_id.clone(), mname.clone()), true);
                            }
                        }
                    }
                    (TypePathLookup::Item(TypeItem::CoreTrait(_)), _) => {
                        // Standard library trait impl (Display, Debug, Default, From, etc.)
                        // Track workspace `impl From<E1> for E2` cleanly? We handle `From` via trait_impl_table below!
                    }
                    (TypePathLookup::Unknown, _) | (_, ResolvedType::Unknown) => {
                        self.crate_has_opaque_impl.insert(pkg.clone(), true);
                    }
                    _ => {}
                }
            } else if matches!(
                resolved_self,
                ResolvedType::Unknown | ResolvedType::GenericParam(_)
            ) {
                self.crate_has_opaque_impl.insert(pkg.clone(), true);
            }
        }

        // 2. Populate inherent_table and trait_impl_table (including trait default self-override tracing).
        for idx in 0..impl_count {
            let (mod_id, generics, self_ty_syn, trait_path, methods) = {
                let imp = &self.impls[idx];
                (
                    imp.module.clone(),
                    imp.generics.clone(),
                    imp.self_ty.clone(),
                    imp.trait_path.clone(),
                    imp.methods.clone(),
                )
            };
            let gparams = type_param_names(std::slice::from_ref(&generics));
            let resolved_self = self.resolve_syn_type(
                &mod_id,
                &self_ty_syn,
                &gparams,
                None,
                &BTreeMap::new(),
                &mut Vec::new(),
            );
            let ResolvedType::Named {
                id: ty_id,
                args: self_args,
            } = resolved_self
            else {
                continue;
            };

            if let Some(tp) = trait_path {
                let tr_lookup = self.resolve_type_path(&mod_id, &tp, &gparams, None);
                let trait_args = tp
                    .segments
                    .last()
                    .and_then(|s| match &s.arguments {
                        PathArguments::AngleBracketed(ab) => Some(
                            ab.args
                                .iter()
                                .filter_map(|a| match a {
                                    GenericArgument::Type(t) => Some(self.resolve_syn_type(
                                        &mod_id,
                                        t,
                                        &gparams,
                                        None,
                                        &BTreeMap::new(),
                                        &mut Vec::new(),
                                    )),
                                    _ => None,
                                })
                                .collect::<Vec<_>>(),
                        ),
                        _ => None,
                    })
                    .unwrap_or_default();

                let trait_id = match tr_lookup {
                    TypePathLookup::Item(TypeItem::Trait(tid)) => tid,
                    TypePathLookup::Item(TypeItem::CoreTrait(ct)) => ct,
                    _ => continue,
                };

                // Record explicit method overrides from this impl.
                let mut override_map: BTreeMap<String, UnitKey> = BTreeMap::new();
                for (mname, ukey, _) in &methods {
                    override_map.insert(mname.clone(), ukey.clone());
                    self.trait_impl_table
                        .entry((trait_id.clone(), ty_id.clone(), mname.clone()))
                        .or_default()
                        .push(TraitCandidate {
                            unit_key: ukey.clone(),
                            self_args: self_args.clone(),
                            trait_args: trait_args.clone(),
                            default_overrides: Set::new(),
                        });
                }

                // For workspace traits, also register trait default methods not overridden by this impl,
                // tracing direct `self.m()` / `Self::m(...)` calls transitively!
                if let Some(tdef) = self.traits.get(&trait_id) {
                    let t_methods = tdef.methods.clone();
                    for (mname, default_ukey) in &t_methods {
                        if override_map.contains_key(mname) {
                            continue;
                        }
                        if let Some(dukey) = default_ukey {
                            let overrides = self.trace_trait_default_self_calls(
                                dukey,
                                &t_methods,
                                &override_map,
                            );
                            self.trait_impl_table
                                .entry((trait_id.clone(), ty_id.clone(), mname.clone()))
                                .or_default()
                                .push(TraitCandidate {
                                    unit_key: dukey.clone(),
                                    self_args: self_args.clone(),
                                    trait_args: trait_args.clone(),
                                    default_overrides: overrides,
                                });
                        }
                    }
                }
            } else {
                for (mname, ukey, vis) in methods {
                    let has_receiver = self.units.get(&ukey).is_some_and(|u| {
                        matches!(u.sig.inputs.first(), Some(syn::FnArg::Receiver(_)))
                    });
                    self.inherent_table
                        .entry((ty_id.clone(), mname))
                        .or_default()
                        .push(InherentCandidate {
                            unit_key: ukey,
                            vis,
                            self_args: self_args.clone(),
                            has_receiver,
                        });
                }
            }
        }

        // 3. Pre-compute return types for all units (used by lexical Env during body walking).
        let unit_keys: Vec<UnitKey> = self.units.keys().cloned().collect();
        for ukey in unit_keys {
            let (mod_id, ret_syn, gparams, self_ty_syn, enc_gens) = {
                let u = &self.units[&ukey];
                let mut all_g = u.enclosing_generics.clone();
                all_g.push(u.sig.generics.clone());
                (
                    u.module.clone(),
                    u.sig.output.clone(),
                    type_param_names(&all_g),
                    u.enclosing_self_ty.clone(),
                    u.enclosing_generics.clone(),
                )
            };
            let self_rt = self_ty_syn.map(|st| {
                let eg = type_param_names(&enc_gens);
                self.resolve_syn_type(&mod_id, &st, &eg, None, &BTreeMap::new(), &mut Vec::new())
            });
            let ret_rt = match &ret_syn {
                ReturnType::Default => ResolvedType::Primitive(PrimTy::Unit),
                ReturnType::Type(_, ty) => self.resolve_syn_type(
                    &mod_id,
                    ty,
                    &gparams,
                    self_rt.as_ref(),
                    &BTreeMap::new(),
                    &mut Vec::new(),
                ),
            };
            self.unit_ret_types.insert(ukey, ret_rt);
        }

        // 4. Compute pure literal consts, const types, and uncertain consts/statics (R3, T2),
        //    plus check item-level non-fn hazard expressions (C4 -> package_wide_hazards).
        let const_ids: Vec<CanonicalId> = self.consts.keys().cloned().collect();
        for cid in &const_ids {
            let (mod_id, ty_syn) = {
                let c = &self.consts[cid];
                (c.module.clone(), c.ty.clone())
            };
            let rt = self.resolve_syn_type(
                &mod_id,
                &ty_syn,
                &Set::new(),
                None,
                &BTreeMap::new(),
                &mut Vec::new(),
            );
            self.const_types.insert(cid.clone(), rt);
        }

        let empty = Set::new();
        loop {
            let mut changed = false;
            for cid in &const_ids {
                let c = &self.consts[cid];
                if c.is_static || c.ambiguous || self.pure_consts.contains(cid) {
                    continue;
                }
                if self.is_pure_literal_expr_resolved(&c.expr, &c.module, &empty) {
                    self.pure_consts.insert(cid.clone());
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        // R3: Any const/static NOT in pure_consts enters uncertain_consts (unit-level uncertainty, NOT package_wide_hazards!).
        for cid in &const_ids {
            if !self.pure_consts.contains(cid) {
                self.uncertain_consts.insert(cid.clone());
            }
        }
        // C4: Check item-level non-fn hazard exprs (array len, enum discriminant, item-level const generic arg, trait assoc const).
        let hazards = std::mem::take(&mut self.non_fn_hazards);
        for h in hazards {
            if !self.is_pure_literal_expr_resolved(&h.expr, &h.module, &h.const_params) {
                self.record_issue(
                    &h.file,
                    h.line,
                    "unresolved",
                    format!("non-literal {}", h.label),
                );
                self.ws
                    .package_wide_hazards
                    .insert(format!("non_literal_item_expr:{}:{}", h.file, h.line));
            }
        }
    }

    fn is_pure_literal_expr_resolved(&self, expr: &Expr, mod_id: &str, const_params: &Set) -> bool {
        match expr {
            Expr::Lit(_) => true,
            Expr::Paren(p) => self.is_pure_literal_expr_resolved(&p.expr, mod_id, const_params),
            Expr::Group(g) => self.is_pure_literal_expr_resolved(&g.expr, mod_id, const_params),
            Expr::Block(b)
                if b.label.is_none() && b.attrs.is_empty() && b.block.stmts.len() == 1 =>
            {
                matches!(
                    &b.block.stmts[0],
                    Stmt::Expr(inner, None)
                        if self.is_pure_literal_expr_resolved(inner, mod_id, const_params)
                )
            }
            Expr::Unary(u) if matches!(u.op, UnOp::Neg(_) | UnOp::Not(_)) => {
                self.is_pure_literal_expr_resolved(&u.expr, mod_id, const_params)
            }
            Expr::Binary(b)
                if matches!(
                    b.op,
                    BinOp::Add(_)
                        | BinOp::Sub(_)
                        | BinOp::Mul(_)
                        | BinOp::Div(_)
                        | BinOp::Rem(_)
                        | BinOp::BitAnd(_)
                        | BinOp::BitOr(_)
                        | BinOp::BitXor(_)
                        | BinOp::Shl(_)
                        | BinOp::Shr(_)
                        | BinOp::Eq(_)
                        | BinOp::Ne(_)
                        | BinOp::Lt(_)
                        | BinOp::Gt(_)
                        | BinOp::Le(_)
                        | BinOp::Ge(_)
                        | BinOp::And(_)
                        | BinOp::Or(_)
                ) =>
            {
                self.is_pure_literal_expr_resolved(&b.left, mod_id, const_params)
                    && self.is_pure_literal_expr_resolved(&b.right, mod_id, const_params)
            }
            Expr::Cast(c) => {
                let is_prim = matches!(
                    &*c.ty,
                    Type::Path(p)
                        if p.qself.is_none()
                            && p.path.leading_colon.is_none()
                            && p.path
                                .get_ident()
                                .is_some_and(|i| PrimTy::from_name(&i.to_string()).is_some())
                );
                is_prim && self.is_pure_literal_expr_resolved(&c.expr, mod_id, const_params)
            }
            Expr::Tuple(t) => t
                .elems
                .iter()
                .all(|e| self.is_pure_literal_expr_resolved(e, mod_id, const_params)),
            Expr::Array(a) => a
                .elems
                .iter()
                .all(|e| self.is_pure_literal_expr_resolved(e, mod_id, const_params)),
            Expr::Repeat(r) => {
                self.is_pure_literal_expr_resolved(&r.expr, mod_id, const_params)
                    && self.is_pure_literal_expr_resolved(&r.len, mod_id, const_params)
            }
            Expr::Path(p)
                if p.qself.is_none()
                    && p.path
                        .segments
                        .iter()
                        .all(|s| matches!(s.arguments, PathArguments::None)) =>
            {
                if p.path.leading_colon.is_none()
                    && let Some(id) = p.path.get_ident()
                    && const_params.contains(&id.to_string())
                {
                    return true;
                }
                let segs: Vec<String> = p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                let res = self.resolve_use_path(mod_id, p.path.leading_colon.is_some(), &segs);
                matches!(res.val, Some(ValueItem::Const(cid)) if self.pure_consts.contains(&cid))
            }
            _ => false,
        }
    }

    fn trace_trait_default_self_calls(
        &self,
        start_key: &str,
        trait_methods: &BTreeMap<String, Option<UnitKey>>,
        overrides: &BTreeMap<String, UnitKey>,
    ) -> Set {
        let mut out = Set::new();
        let mut visited_defaults = Set::new();
        let mut stack = vec![start_key.to_owned()];
        while let Some(cur) = stack.pop() {
            if !visited_defaults.insert(cur.clone()) {
                continue;
            }
            let Some(u) = self.units.get(&cur) else {
                continue;
            };
            let Some(body) = &u.body else {
                continue;
            };
            let mut finder = SelfMethodCallFinder { calls: Set::new() };
            finder.visit_block(body);
            for mname in finder.calls {
                if let Some(ov_key) = overrides.get(&mname) {
                    out.insert(ov_key.clone());
                } else if let Some(Some(def_key)) = trait_methods.get(&mname) {
                    out.insert(def_key.clone());
                    stack.push(def_key.clone());
                }
            }
        }
        out
    }

    /// R7: Transitive opaque-Drop predicate `may_drop_in_opaque_crate(T)`.
    fn may_drop_in_opaque_crate(&mut self, ty: &ResolvedType, visited: &mut Set) -> bool {
        match ty {
            ResolvedType::Primitive(_)
            | ResolvedType::IntLiteral
            | ResolvedType::FloatLiteral
            | ResolvedType::Never
            | ResolvedType::Range
            | ResolvedType::Ref { .. }
            | ResolvedType::FnPtr
            | ResolvedType::ConstArg(_) => false,
            ResolvedType::DynTrait(_)
            | ResolvedType::ImplTrait(_)
            | ResolvedType::GenericParam(_)
            | ResolvedType::TraitSelf(_)
            | ResolvedType::External(_)
            | ResolvedType::Unknown => true,
            ResolvedType::Slice(inner) | ResolvedType::Array(inner) => {
                self.may_drop_in_opaque_crate(inner, visited)
            }
            ResolvedType::Tuple(elems) => elems
                .iter()
                .any(|e| self.may_drop_in_opaque_crate(e, visited)),
            ResolvedType::CoreWrapper { kind, args } => {
                if matches!(kind, CoreWrapper::String) {
                    return false; // std::string::String Drop is stdlib, not opaque workspace crate
                }
                args.iter()
                    .any(|a| self.may_drop_in_opaque_crate(a, visited))
            }
            ResolvedType::Named { id, args } => {
                if !visited.insert(id.clone()) {
                    return false;
                }
                if args
                    .iter()
                    .any(|a| self.may_drop_in_opaque_crate(a, visited))
                {
                    visited.remove(id);
                    return true;
                }
                if let Some(s) = self.structs.get(id) {
                    if s.builtin_copy {
                        visited.remove(id);
                        return false;
                    }
                    if *self.crate_has_opaque_impl.get(&s.pkg).unwrap_or(&false) {
                        visited.remove(id);
                        return true;
                    }
                    let mod_id = s.module.clone();
                    let g = s.generics.clone();
                    let fields: Vec<Type> = s.fields.iter().map(|(_, _, t)| t.clone()).collect();
                    let mut subst = BTreeMap::new();
                    let mut gp = Set::new();
                    for (idx, tp) in g.type_params().enumerate() {
                        let n = tp.ident.to_string();
                        gp.insert(n.clone());
                        if let Some(a) = args.get(idx) {
                            subst.insert(n, a.clone());
                        }
                    }
                    for ft in fields {
                        let rft =
                            self.resolve_syn_type(&mod_id, &ft, &gp, None, &subst, &mut Vec::new());
                        if self.may_drop_in_opaque_crate(&rft, visited) {
                            visited.remove(id);
                            return true;
                        }
                    }
                    visited.remove(id);
                    return false;
                }
                if let Some(e) = self.enums.get(id) {
                    if e.builtin_copy {
                        visited.remove(id);
                        return false;
                    }
                    if *self.crate_has_opaque_impl.get(&e.pkg).unwrap_or(&false) {
                        visited.remove(id);
                        return true;
                    }
                    let mod_id = e.module.clone();
                    let g = e.generics.clone();
                    let vtypes: Vec<Type> = e
                        .variants
                        .values()
                        .flat_map(|v| v.iter().map(|(_, t)| t.clone()))
                        .collect();
                    let mut subst = BTreeMap::new();
                    let mut gp = Set::new();
                    for (idx, tp) in g.type_params().enumerate() {
                        let n = tp.ident.to_string();
                        gp.insert(n.clone());
                        if let Some(a) = args.get(idx) {
                            subst.insert(n, a.clone());
                        }
                    }
                    for ft in vtypes {
                        let rft =
                            self.resolve_syn_type(&mod_id, &ft, &gp, None, &subst, &mut Vec::new());
                        if self.may_drop_in_opaque_crate(&rft, visited) {
                            visited.remove(id);
                            return true;
                        }
                    }
                    visited.remove(id);
                    return false;
                }
                if let Some(u) = self.unions.get(id) {
                    if u.builtin_copy {
                        visited.remove(id);
                        return false;
                    }
                    if *self.crate_has_opaque_impl.get(&u.pkg).unwrap_or(&false) {
                        visited.remove(id);
                        return true;
                    }
                    visited.remove(id);
                    return false;
                }
                visited.remove(id);
                true
            }
        }
    }

    fn any_crate_has_opaque_impl(&self) -> bool {
        self.crate_has_opaque_impl.values().any(|&b| b)
    }

    fn in_scope_workspace_traits(&self, mod_id: &str) -> Set {
        let mut out = Set::new();
        let md = &self.modules[mod_id];
        for tid in &md.anon_traits {
            out.insert(tid.clone());
        }
        for b in md.types.values() {
            if md.opaque && b.is_glob() {
                continue;
            }
            if let Some(TypeItem::Trait(tid)) = b.item() {
                out.insert(tid.clone());
            }
        }
        out
    }

    // --- Phase 4: Allowlist-based unit inspection ---

    fn inspect_all_units(&mut self) -> BTreeMap<UnitKey, Unit> {
        let keys: Vec<UnitKey> = self.units.keys().cloned().collect();
        let catalog = catalog::catalog();
        let mut built_units: BTreeMap<UnitKey, Unit> = BTreeMap::new();

        for key in keys {
            let rec = &self.units[&key];
            let pkg = rec.pkg.clone();
            let mod_id = rec.module.clone();
            let file = rec.file.clone();
            let line = rec.line;
            let kind = rec.kind.clone();
            let sig = rec.sig.clone();
            let vis_str = rec.vis.to_token_stream().to_string();
            let attrs = rec.attrs.clone();
            let unknown_cfgs = rec.unknown_cfgs.clone();
            let body = rec.body.clone();
            let digest = rec.digest.clone();
            let exported = rec.exported;
            let conditional = rec.conditional;
            let enclosing_self_ty = rec.enclosing_self_ty.clone();
            let enclosing_trait = rec.enclosing_trait.clone();
            let enclosing_generics = rec.enclosing_generics.clone();

            let mut findings: BTreeSet<Finding> = BTreeSet::new();
            let mut dependencies: Set = Set::new();

            if sig.unsafety.is_some() {
                findings.insert(Finding::new("unsafe", line, "unsafe function"));
                findings.insert(Finding::new(
                    "dispatch",
                    line,
                    "unsafe function may hide calls",
                ));
            }
            if sig.asyncness.is_some() {
                findings.insert(Finding::new("async", line, "async function"));
            }
            if sig.abi.is_some() {
                findings.insert(Finding::new("foreign", line, "extern ABI"));
            }
            if conditional {
                findings.insert(Finding::new(
                    "cfg",
                    line,
                    "conditional or ambiguous definition",
                ));
            }
            for (cline, cev) in &unknown_cfgs {
                findings.insert(Finding::new("cfg", *cline, cev.clone()));
            }
            if let Err(msg) = crate::harness::signature_types(&sig) {
                findings.insert(Finding::new("shape", line, msg));
            }
            for a in &attrs {
                if !is_inert_attr(a) {
                    findings.insert(Finding::new(
                        "macro",
                        a.span().start().line,
                        format!("unresolved attribute {}", a.path().to_token_stream()),
                    ));
                }
            }
            // If this unit lives in an opaque module (directly contains item macro / non-builtin derive / opaque glob),
            // propagate unit-level uncertainty (R4 / §6.2 rule 1).
            if self.modules[&mod_id].opaque {
                for (oline, orule, oev) in &self.modules[&mod_id].opaque_reasons {
                    findings.insert(Finding::new(orule, *oline, oev.clone()));
                }
                if self.modules[&mod_id].opaque_reasons.is_empty() {
                    findings.insert(Finding::new("unresolved", line, "opaque module"));
                }
            }

            // Compute Self type and generic params for this unit.
            let mut all_g = enclosing_generics.clone();
            all_g.push(sig.generics.clone());
            let gparams = type_param_names(&all_g);
            let self_rt = if let Some(st) = enclosing_self_ty.as_ref() {
                let eg = type_param_names(&enclosing_generics);
                Some(self.resolve_syn_type(
                    &mod_id,
                    st,
                    &eg,
                    None,
                    &BTreeMap::new(),
                    &mut Vec::new(),
                ))
            } else {
                enclosing_trait.map(ResolvedType::TraitSelf)
            };
            let ret_rt = self
                .unit_ret_types
                .get(&key)
                .cloned()
                .unwrap_or(ResolvedType::Unknown);

            // Inspect signature types (detect trait object / impl Trait / fn ptr / float / raw ptr / opaque-Drop params).
            let mut sig_type_findings = BTreeSet::new();
            let mut stv = SigTypeVisitor {
                findings: &mut sig_type_findings,
            };
            stv.visit_signature(&sig);
            findings.extend(sig_type_findings);

            // Prepare lexical Env with function parameters (applying body-level 3-valued #[cfg] on params, E1!).
            let mut env: Vec<BTreeMap<String, ResolvedType>> = vec![BTreeMap::new()];
            let mut param_drop_check_types = Vec::new();
            for input in &sig.inputs {
                let pattrs = match input {
                    syn::FnArg::Receiver(r) => &r.attrs,
                    syn::FnArg::Typed(pt) => &pt.attrs,
                };
                let (host, act, unc) = self.pkg_cfg(&pkg);
                let pexp = expand_attrs(pattrs, host, act, unc);
                if pexp.active == CfgVal::False {
                    self.pruned_cfg_items += 1;
                    continue;
                }
                for (cl, ce) in &pexp.unknown_cfgs {
                    findings.insert(Finding::new("cfg", *cl, ce.clone()));
                }
                for a in &pexp.attrs {
                    if !is_inert_attr(a) {
                        findings.insert(Finding::new(
                            "macro",
                            a.span().start().line,
                            format!(
                                "unresolved parameter attribute {}",
                                a.path().to_token_stream()
                            ),
                        ));
                    }
                }
                match input {
                    syn::FnArg::Receiver(r) => {
                        let rty = if let Some(ref base) = self_rt {
                            if let Some((_, _)) = &r.reference {
                                ResolvedType::Ref {
                                    mutable: r.mutability.is_some(),
                                    inner: Box::new(base.clone()),
                                }
                            } else {
                                param_drop_check_types.push((r.span().start().line, base.clone()));
                                base.clone()
                            }
                        } else {
                            ResolvedType::Unknown
                        };
                        env.last_mut().unwrap().insert("self".into(), rty);
                    }
                    syn::FnArg::Typed(pt) => {
                        let pty = self.resolve_syn_type(
                            &mod_id,
                            &pt.ty,
                            &gparams,
                            self_rt.as_ref(),
                            &BTreeMap::new(),
                            &mut Vec::new(),
                        );
                        param_drop_check_types.push((pt.span().start().line, pty.clone()));
                        let edition = self.ws.crates[&pkg].edition.clone();
                        let mut ctx = BodyCtx {
                            resolver: self,
                            pkg: &pkg,
                            mod_id: &mod_id,
                            edition,
                            gparams: &gparams,
                            self_rt: self_rt.as_ref(),
                            env: &mut env,
                            ret_stack: vec![Some(ret_rt.clone())],
                            findings: &mut findings,
                            dependencies: &mut dependencies,
                        };
                        ctx.bind_pat(&pt.pat, &pty);
                    }
                }
            }

            if self.any_crate_has_opaque_impl() {
                for (pline, pty) in param_drop_check_types {
                    if self.may_drop_in_opaque_crate(&pty, &mut Set::new()) {
                        findings.insert(Finding::new(
                            "dispatch",
                            pline,
                            "by-value parameter may run Drop in opaque crate",
                        ));
                    }
                }
            }

            if let Some(block) = &body {
                let edition = self.ws.crates[&pkg].edition.clone();
                let mut ctx = BodyCtx {
                    resolver: self,
                    pkg: &pkg,
                    mod_id: &mod_id,
                    edition,
                    gparams: &gparams,
                    self_rt: self_rt.as_ref(),
                    env: &mut env,
                    ret_stack: vec![Some(ret_rt.clone())],
                    findings: &mut findings,
                    dependencies: &mut dependencies,
                };
                ctx.walk_block(block);
            }

            // Do not add self-edges on non-recursive paths accidentally? Wait: recursive self-calls ARE real edges!
            if findings.is_empty() {
                findings.insert(Finding::new(
                    "direct",
                    line,
                    "simple signature and no observed blockers",
                ));
            }
            let mut status = Status::Supported;
            for f in &findings {
                let sev = catalog[f.rule.as_str()].severity;
                status = status.max(sev);
            }

            built_units.insert(
                key,
                Unit {
                    file,
                    line,
                    kind,
                    signature: sig.to_token_stream().to_string(),
                    visibility: vis_str,
                    exported,
                    test: false,
                    conditional,
                    digest,
                    dependencies,
                    tested_by: Set::new(),
                    findings,
                    status,
                },
            );
        }

        built_units
    }

    fn finish(mut self) -> Result<(Inventory, ResolutionSummary), String> {
        self.load_all_crates()?;
        self.resolve_namespaces();
        self.build_tables_and_hazards();
        let units = self.inspect_all_units();

        let catalog = catalog::catalog();
        let uncertain_units = units
            .values()
            .filter(|u| {
                u.findings
                    .iter()
                    .any(|f| catalog[f.rule.as_str()].severity == Status::Unknown)
            })
            .count();

        let incomplete = !self.ws.package_wide_hazards.is_empty()
            || !self.ws.issues.is_empty()
            || uncertain_units > 0;

        // If incomplete, fingerprint any unparsed `.rs` files under each loaded workspace crate's `src/`.
        if incomplete {
            let dirs: Vec<PathBuf> = self
                .ws
                .crates
                .values()
                .map(|c| c.manifest_dir_rel.join("src"))
                .collect();
            for src_rel in dirs {
                if check_rel_no_symlinks(&self.ws.workspace_root, &src_rel)?
                    && self.ws.workspace_root.join(&src_rel).is_dir()
                {
                    fingerprint_ws_rs_files(&self.ws.workspace_root, &src_rel, &mut self.files)?;
                }
            }
        }

        // Build configuration hash (B7, S3): manifests, lockfile, workspace configs, build hooks, rustc cfg, features, and non-function AST items.
        let mut config_payload: Vec<String> = Vec::new();
        config_payload.push(identity(&self.config_files));
        config_payload.push(self.ws.host_cfg.host_triple.clone());
        config_payload.extend(self.ws.host_cfg.raw_lines.clone());
        config_payload.push(self.ws.lockfile_mode.clone());
        config_payload.push(self.ws.default_features.to_string());
        for (pname, c) in &self.ws.crates {
            config_payload.push(format!(
                "crate:{pname}:{}:{:?}:{:?}",
                c.edition, c.active_features, c.uncertain_features
            ));
        }
        config_payload.extend(self.context);
        let configuration = identity(&config_payload);

        let selected_crate = &self.ws.crates[&self.ws.selected_pkg];
        let modules: Map<String> = self
            .modules
            .iter()
            .map(|(k, v)| (k.clone(), v.file.clone()))
            .collect();
        let workspace_packages: Set = self.ws.crates.keys().cloned().collect();

        let scope_note = if self.ws.unanalyzed_workspace_dependents.is_empty()
            && self.ws.unanalyzed_sibling_targets.is_empty()
        {
            format!(
                "Analyzed normal target closure for `{}` ({} workspace crate(s)); no unanalyzed workspace dependents or sibling targets.",
                selected_crate.pkg_name,
                workspace_packages.len()
            )
        } else {
            format!(
                "Analyzed normal target closure for `{}` ({} workspace crate(s)); {} unanalyzed workspace dependent(s), {} unanalyzed sibling target(s).",
                selected_crate.pkg_name,
                workspace_packages.len(),
                self.ws.unanalyzed_workspace_dependents.len(),
                self.ws.unanalyzed_sibling_targets.len()
            )
        };

        let revision = identity(&self.files);
        let features = selected_crate.active_features.clone();
        let feature_id = identity(&features);

        let inv = Inventory {
            schema: SCHEMA.into(),
            package: selected_crate.pkg_name.clone(),
            edition: selected_crate.edition.clone(),
            target: self.ws.selected_target_pkg_rel,
            library: selected_crate.library,
            revision,
            features,
            default_features: self.ws.default_features,
            feature_id,
            configuration,
            files: self.files,
            dependencies: self.ws.selected_dependencies,
            modules,
            issues: self.ws.issues,
            units,
            incomplete,
        };

        let summary = ResolutionSummary {
            workspace_packages,
            unanalyzed_workspace_dependents: self.ws.unanalyzed_workspace_dependents,
            unanalyzed_sibling_targets: self.ws.unanalyzed_sibling_targets,
            scope_note,
            host_target: self.ws.host_cfg.host_triple,
            lockfile_mode: self.ws.lockfile_mode,
            workspace_root_above_input: self.ws.workspace_root_above_input,
            package_wide_hazards: self.ws.package_wide_hazards,
            uncertain_units,
            resolved_cross_crate_edges: self.resolved_cross_crate_edges,
            resolved_glob_imports: self.resolved_glob_imports,
            resolved_type_aliases: self.resolved_type_aliases,
            resolved_impl_calls: self.resolved_impl_calls,
            pruned_cfg_items: self.pruned_cfg_items,
        };

        Ok((inv, summary))
    }
}

// --- Body walker implementing §7.3 allowlists (E1, E2, B1-B6, R1-R8, C1-C3, T4) ---

struct BodyCtx<'a> {
    resolver: &'a mut Resolver,
    pkg: &'a str,
    mod_id: &'a str,
    edition: String,
    gparams: &'a Set,
    self_rt: Option<&'a ResolvedType>,
    env: &'a mut Vec<BTreeMap<String, ResolvedType>>,
    ret_stack: Vec<Option<ResolvedType>>,
    findings: &'a mut BTreeSet<Finding>,
    dependencies: &'a mut Set,
}

impl<'a> BodyCtx<'a> {
    fn note(&mut self, rule: &str, line: usize, evidence: impl Into<String>) {
        self.findings.insert(Finding::new(rule, line, evidence));
    }

    fn record_edge(&mut self, target_key: &str, is_impl_call: bool) {
        if self.dependencies.insert(target_key.to_owned()) {
            let target_pkg = target_key.split("::").next().unwrap_or("");
            if target_pkg != self.pkg {
                self.resolver.resolved_cross_crate_edges += 1;
            }
            if is_impl_call {
                self.resolver.resolved_impl_calls += 1;
            }
        }
    }

    fn lookup_local(&self, name: &str) -> Option<&ResolvedType> {
        for scope in self.env.iter().rev() {
            if let Some(ty) = scope.get(name) {
                return Some(ty);
            }
        }
        None
    }

    fn check_attrs(&mut self, attrs: &[Attribute]) -> bool {
        let (host, act, unc) = self.resolver.pkg_cfg(self.pkg);
        let exp = expand_attrs(attrs, host, act, unc);
        if exp.active == CfgVal::False {
            self.resolver.pruned_cfg_items += 1;
            return false;
        }
        for (cl, ce) in &exp.unknown_cfgs {
            self.note("cfg", *cl, ce.clone());
        }
        for a in &exp.attrs {
            if !is_inert_attr(a) {
                self.note(
                    "macro",
                    a.span().start().line,
                    format!("unresolved attribute {}", a.path().to_token_stream()),
                );
            }
        }
        true
    }

    fn check_owned_drop(&mut self, line: usize, ty: &ResolvedType) {
        if self.resolver.any_crate_has_opaque_impl()
            && self.resolver.may_drop_in_opaque_crate(ty, &mut Set::new())
        {
            self.note("dispatch", line, "owned value may run Drop in opaque crate");
        }
    }

    fn walk_block(&mut self, block: &syn::Block) -> ResolvedType {
        self.env.push(BTreeMap::new());
        let mut last_ty = ResolvedType::Primitive(PrimTy::Unit);
        for stmt in &block.stmts {
            last_ty = self.walk_stmt(stmt);
        }
        self.env.pop();
        last_ty
    }

    /// E1: `syn::Stmt` allowlist with 3-valued `#[cfg]`/`#[cfg_attr]`.
    fn walk_stmt(&mut self, stmt: &Stmt) -> ResolvedType {
        match stmt {
            Stmt::Local(local) => {
                if !self.check_attrs(&local.attrs) {
                    return ResolvedType::Primitive(PrimTy::Unit);
                }
                let init_ty = if let Some(init) = &local.init {
                    let ty = self.walk_expr(&init.expr);
                    if let Some((_, diverge)) = &init.diverge {
                        self.walk_expr(diverge);
                    }
                    ty
                } else {
                    ResolvedType::Unknown
                };
                self.bind_pat(&local.pat, &init_ty);
                self.check_owned_drop(local.span().start().line, &init_ty);
                ResolvedType::Primitive(PrimTy::Unit)
            }
            Stmt::Expr(expr, semi) => {
                let ty = self.walk_expr(expr);
                if semi.is_some() {
                    self.check_owned_drop(expr.span().start().line, &ty);
                    ResolvedType::Primitive(PrimTy::Unit)
                } else {
                    ty
                }
            }
            Stmt::Item(item) => {
                let line = item.span().start().line;
                self.note("unresolved", line, "block-local item or import");
                // Insert opaque local shadow names so they NEVER resolve to outer module items (E1).
                let mut shadow_names = Vec::new();
                collect_local_item_names(item, &mut shadow_names);
                for n in shadow_names {
                    self.env
                        .last_mut()
                        .unwrap()
                        .insert(n, ResolvedType::Unknown);
                }
                if matches!(item, Item::Impl(_) | Item::Macro(_) | Item::Mod(_)) {
                    self.resolver
                        .crate_has_opaque_impl
                        .insert(self.pkg.to_owned(), true);
                }
                if let Item::Impl(i) = item {
                    self.resolver
                        .crate_has_opaque_impl
                        .insert(self.pkg.to_owned(), true);
                    if let Some((_, tp, _)) = &i.trait_ {
                        let last = tp
                            .segments
                            .last()
                            .map(|s| s.ident.to_string())
                            .unwrap_or_default();
                        if matches!(last.as_str(), "Drop" | "Deref" | "DerefMut") {
                            self.resolver
                                .ws
                                .package_wide_hazards
                                .insert(format!("block_local_impl_{last}:{}:{line}", self.pkg));
                        }
                    }
                }
                ResolvedType::Primitive(PrimTy::Unit)
            }
            Stmt::Macro(sm) => {
                let line = sm.span().start().line;
                if is_io_macro(&sm.mac) {
                    self.note("io", line, format!("{}!", sm.mac.path.to_token_stream()));
                }
                self.note("macro", line, format!("{}!", sm.mac.path.to_token_stream()));
                if !is_known_std_stmt_macro(&sm.mac) {
                    self.resolver
                        .crate_has_opaque_impl
                        .insert(self.pkg.to_owned(), true);
                }
                ResolvedType::Primitive(PrimTy::Unit)
            }
        }
    }

    /// T4: `syn::Pat` allowlist.
    fn bind_pat(&mut self, pat: &Pat, expected_ty: &ResolvedType) {
        let line = pat.span().start().line;
        match pat {
            Pat::Wild(_) | Pat::Rest(_) => {}
            Pat::Type(pt) => {
                let annotated = self.resolver.resolve_syn_type(
                    self.mod_id,
                    &pt.ty,
                    self.gparams,
                    self.self_rt,
                    &BTreeMap::new(),
                    &mut Vec::new(),
                );
                self.walk_type_for_const_args(&pt.ty);
                let unified = if annotated == ResolvedType::Unknown {
                    expected_ty.clone()
                } else {
                    annotated
                };
                self.bind_pat(&pt.pat, &unified);
            }
            Pat::Paren(p) => self.bind_pat(&p.pat, expected_ty),
            Pat::Reference(r) => {
                let inner = match expected_ty {
                    ResolvedType::Ref { inner, .. } => inner.as_ref().clone(),
                    _ => ResolvedType::Unknown,
                };
                self.bind_pat(&r.pat, &inner);
            }
            Pat::Tuple(t) => {
                for (idx, elem) in t.elems.iter().enumerate() {
                    let ety = match expected_ty.peel_refs() {
                        ResolvedType::Tuple(v) => {
                            v.get(idx).cloned().unwrap_or(ResolvedType::Unknown)
                        }
                        _ => ResolvedType::Unknown,
                    };
                    self.bind_pat(elem, &ety);
                }
            }
            Pat::Slice(s) => {
                let elem_ty = match expected_ty.peel_refs() {
                    ResolvedType::Slice(i) | ResolvedType::Array(i) => i.as_ref().clone(),
                    _ => ResolvedType::Unknown,
                };
                for p in &s.elems {
                    self.bind_pat(p, &elem_ty);
                }
            }
            Pat::Or(o) => {
                for case in &o.cases {
                    self.bind_pat(case, expected_ty);
                }
            }
            Pat::Lit(l) => {
                if !matches!(
                    l.lit,
                    Lit::Bool(_)
                        | Lit::Char(_)
                        | Lit::Int(_)
                        | Lit::Float(_)
                        | Lit::Str(_)
                        | Lit::Byte(_)
                ) {
                    self.note("dispatch", line, "non-primitive literal pattern");
                }
            }
            Pat::Range(r) => {
                for bound in [&r.start, &r.end].into_iter().flatten() {
                    if !self.resolver.is_pure_literal_expr_resolved(
                        bound,
                        self.mod_id,
                        self.gparams,
                    ) {
                        self.note(
                            "unresolved",
                            bound.span().start().line,
                            "non-literal range pattern",
                        );
                    }
                }
            }
            Pat::Ident(pi) => {
                let name = pi.ident.to_string();
                let is_bare = pi.by_ref.is_none() && pi.mutability.is_none() && pi.subpat.is_none();
                if is_bare {
                    // Check prelude `None`
                    let md = &self.resolver.modules[self.mod_id];
                    let no_prelude = md.no_implicit_prelude
                        || *self
                            .resolver
                            .crate_no_implicit_prelude
                            .get(self.pkg)
                            .unwrap_or(&false);
                    if name == "None"
                        && !no_prelude
                        && !md.opaque
                        && !md.values.contains_key("None")
                    {
                        return;
                    }
                    // Check module values (B6: const / unit struct / enum variant)
                    match self.resolver.lookup_in_module_value(
                        self.mod_id,
                        &name,
                        self.pkg,
                        self.mod_id,
                    ) {
                        LookupRes::Found(ValueItem::Const(cid)) => {
                            if self.resolver.uncertain_consts.contains(&cid) {
                                self.note(
                                    "unresolved",
                                    line,
                                    format!("uncertain const pattern {name}"),
                                );
                            }
                            return;
                        }
                        LookupRes::Found(ValueItem::StructCtor(_))
                        | LookupRes::Found(ValueItem::EnumVariant { .. }) => {
                            return;
                        }
                        LookupRes::Found(ValueItem::External { .. }) => {
                            self.note("unresolved", line, format!("external pattern {name}"));
                            return;
                        }
                        LookupRes::Found(ValueItem::Fn(_))
                        | LookupRes::Found(ValueItem::Static(_))
                        | LookupRes::Missing => {}
                        LookupRes::Opaque => {
                            // Opaque module: bare ident in match could match a macro-generated const!
                            // (Unit already has opaque-module finding.)
                        }
                    }
                }
                let bound_ty = if pi.by_ref.is_some() {
                    ResolvedType::Ref {
                        mutable: pi.mutability.is_some(),
                        inner: Box::new(expected_ty.clone()),
                    }
                } else {
                    expected_ty.clone()
                };
                self.env.last_mut().unwrap().insert(name, bound_ty);
                if let Some((_, sub)) = &pi.subpat {
                    self.bind_pat(sub, expected_ty);
                }
            }
            Pat::Path(pp) => {
                self.walk_expr_path_const_args(pp);
                if pp.qself.is_some() {
                    self.note("unresolved", line, "qualified path pattern");
                    return;
                }
                let segs: Vec<String> = pp
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                let res = self.resolver.resolve_use_path(
                    self.mod_id,
                    pp.path.leading_colon.is_some(),
                    &segs,
                );
                match res.val {
                    Some(ValueItem::Const(cid)) => {
                        if self.resolver.uncertain_consts.contains(&cid) {
                            self.note(
                                "unresolved",
                                line,
                                format!("uncertain const pattern {}", pp.to_token_stream()),
                            );
                        }
                    }
                    Some(ValueItem::StructCtor(_)) | Some(ValueItem::EnumVariant { .. }) => {}
                    _ => {
                        if !is_unshadowed_prelude_ctor(
                            &segs,
                            &self.resolver.modules[self.mod_id],
                            self.resolver
                                .crate_no_implicit_prelude
                                .get(self.pkg)
                                .copied()
                                .unwrap_or(false),
                        ) {
                            self.note(
                                "unresolved",
                                line,
                                format!("unresolved path pattern {}", pp.to_token_stream()),
                            );
                        }
                    }
                }
            }
            Pat::Struct(ps) => {
                self.walk_path_const_args(&ps.path);
                let struct_id = self.resolve_struct_or_variant_path(&ps.path, line);
                for fp in &ps.fields {
                    if !self.check_attrs(&fp.attrs) {
                        continue;
                    }
                    let fty = self.lookup_field_type_for_pat(struct_id.as_ref(), fp, expected_ty);
                    self.bind_pat(&fp.pat, &fty);
                }
            }
            Pat::TupleStruct(pts) => {
                self.walk_path_const_args(&pts.path);
                let segs: Vec<String> = pts
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect();
                let is_prelude = is_unshadowed_prelude_ctor(
                    &segs,
                    &self.resolver.modules[self.mod_id],
                    self.resolver
                        .crate_no_implicit_prelude
                        .get(self.pkg)
                        .copied()
                        .unwrap_or(false),
                );
                if is_prelude {
                    let last = segs.last().map(String::as_str).unwrap_or("");
                    let inner_ty = match (last, expected_ty.peel_refs()) {
                        (
                            "Some",
                            ResolvedType::CoreWrapper {
                                kind: CoreWrapper::Option,
                                args,
                            },
                        ) => args.first().cloned().unwrap_or(ResolvedType::Unknown),
                        (
                            "Ok",
                            ResolvedType::CoreWrapper {
                                kind: CoreWrapper::Result,
                                args,
                            },
                        ) => args.first().cloned().unwrap_or(ResolvedType::Unknown),
                        (
                            "Err",
                            ResolvedType::CoreWrapper {
                                kind: CoreWrapper::Result,
                                args,
                            },
                        ) => args.get(1).cloned().unwrap_or(ResolvedType::Unknown),
                        _ => ResolvedType::Unknown,
                    };
                    for elem in &pts.elems {
                        self.bind_pat(elem, &inner_ty);
                    }
                    return;
                }
                let target = self.resolve_struct_or_variant_path(&pts.path, line);
                for (idx, elem) in pts.elems.iter().enumerate() {
                    let fty = match &target {
                        Some(StructOrVariant::Struct(sid)) => {
                            self.resolve_struct_field_ty(sid, &idx.to_string(), expected_ty)
                        }
                        Some(StructOrVariant::Variant(eid, var)) => {
                            self.resolve_variant_field_ty(eid, var, &idx.to_string(), expected_ty)
                        }
                        None => ResolvedType::Unknown,
                    };
                    self.bind_pat(elem, &fty);
                }
            }
            Pat::Macro(pm) => {
                self.note("macro", line, format!("{}!", pm.mac.path.to_token_stream()));
            }
            Pat::Const(_) => {
                self.note("unresolved", line, "inline const pattern");
            }
            _ => {
                self.note("unresolved", line, "unsupported pattern form");
            }
        }
    }

    fn lookup_field_type_for_pat(
        &mut self,
        target: Option<&StructOrVariant>,
        fp: &FieldPat,
        expected_ty: &ResolvedType,
    ) -> ResolvedType {
        let fname = match &fp.member {
            syn::Member::Named(i) => i.to_string(),
            syn::Member::Unnamed(u) => u.index.to_string(),
        };
        match target {
            Some(StructOrVariant::Struct(sid)) => {
                self.resolve_struct_field_ty(sid, &fname, expected_ty)
            }
            Some(StructOrVariant::Variant(eid, var)) => {
                self.resolve_variant_field_ty(eid, var, &fname, expected_ty)
            }
            None => ResolvedType::Unknown,
        }
    }

    fn resolve_struct_or_variant_path(
        &mut self,
        path: &syn::Path,
        line: usize,
    ) -> Option<StructOrVariant> {
        if path.leading_colon.is_none()
            && path.segments.len() == 1
            && path.segments[0].ident == "Self"
            && let Some(ResolvedType::Named { id, .. }) = self.self_rt
            && self.resolver.structs.contains_key(id)
        {
            return Some(StructOrVariant::Struct(id.clone()));
        }
        let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        let res = self
            .resolver
            .resolve_use_path(self.mod_id, path.leading_colon.is_some(), &segs);
        if let Some(TypeItem::Struct(sid)) = res.ty {
            return Some(StructOrVariant::Struct(sid));
        }
        if let Some(ValueItem::StructCtor(sid)) = res.val {
            return Some(StructOrVariant::Struct(sid));
        }
        if let Some(ValueItem::EnumVariant { enum_id, variant }) = res.val {
            return Some(StructOrVariant::Variant(enum_id, variant));
        }
        if let Some(TypeItem::TypeAlias(aid)) = res.ty {
            let expanded = self.resolver.resolve_syn_type(
                self.mod_id,
                &Type::Path(syn::TypePath {
                    qself: None,
                    path: path.clone(),
                }),
                self.gparams,
                self.self_rt,
                &BTreeMap::new(),
                &mut Vec::new(),
            );
            if let ResolvedType::Named { id, .. } = expanded
                && self.resolver.structs.contains_key(&id)
            {
                return Some(StructOrVariant::Struct(id));
            }
            let _ = aid;
        }
        self.note(
            "unresolved",
            line,
            format!("unresolved struct/variant {}", path.to_token_stream()),
        );
        None
    }

    fn resolve_struct_field_ty(
        &mut self,
        sid: &str,
        fname: &str,
        recv_ty: &ResolvedType,
    ) -> ResolvedType {
        let Some(sdef) = self.resolver.structs.get(sid) else {
            return ResolvedType::Unknown;
        };
        let smod = sdef.module.clone();
        let sg = sdef.generics.clone();
        let fty = sdef
            .fields
            .iter()
            .find(|(n, _, _)| n == fname)
            .map(|(_, _, t)| t.clone());
        let Some(ft) = fty else {
            return ResolvedType::Unknown;
        };
        let mut subst = BTreeMap::new();
        let mut gp = Set::new();
        let args = match recv_ty.peel_refs() {
            ResolvedType::Named { args, .. } => args.as_slice(),
            _ => &[],
        };
        for (idx, tp) in sg.type_params().enumerate() {
            let n = tp.ident.to_string();
            gp.insert(n.clone());
            if let Some(a) = args.get(idx) {
                subst.insert(n, a.clone());
            }
        }
        self.resolver
            .resolve_syn_type(&smod, &ft, &gp, None, &subst, &mut Vec::new())
    }

    fn resolve_variant_field_ty(
        &mut self,
        eid: &str,
        var: &str,
        fname: &str,
        recv_ty: &ResolvedType,
    ) -> ResolvedType {
        let Some(edef) = self.resolver.enums.get(eid) else {
            return ResolvedType::Unknown;
        };
        let emod = edef.module.clone();
        let eg = edef.generics.clone();
        let fty = edef
            .variants
            .get(var)
            .and_then(|fs| fs.iter().find(|(n, _)| n == fname))
            .map(|(_, t)| t.clone());
        let Some(ft) = fty else {
            return ResolvedType::Unknown;
        };
        let mut subst = BTreeMap::new();
        let mut gp = Set::new();
        let args = match recv_ty.peel_refs() {
            ResolvedType::Named { args, .. } => args.as_slice(),
            _ => &[],
        };
        for (idx, tp) in eg.type_params().enumerate() {
            let n = tp.ident.to_string();
            gp.insert(n.clone());
            if let Some(a) = args.get(idx) {
                subst.insert(n, a.clone());
            }
        }
        self.resolver
            .resolve_syn_type(&emod, &ft, &gp, None, &subst, &mut Vec::new())
    }

    fn walk_path_const_args(&mut self, path: &syn::Path) {
        for seg in &path.segments {
            if let PathArguments::AngleBracketed(ab) = &seg.arguments {
                for arg in &ab.args {
                    match arg {
                        GenericArgument::Const(expr) => {
                            self.walk_expr(expr);
                        }
                        GenericArgument::Type(t) => {
                            self.walk_type_for_const_args(t);
                        }
                        GenericArgument::AssocConst(ac) => {
                            self.walk_expr(&ac.value);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn walk_expr_path_const_args(&mut self, ep: &syn::ExprPath) {
        if let Some(q) = &ep.qself {
            self.walk_type_for_const_args(&q.ty);
        }
        self.walk_path_const_args(&ep.path);
    }

    fn walk_type_for_const_args(&mut self, ty: &Type) {
        let mut collector = inspect::NonFnTypeCollector::new();
        syn::visit::visit_type(&mut collector, ty);
        for (line, mac) in collector.macros {
            self.note("macro", line, format!("type macro {mac}"));
        }
        for (_, expr, _) in collector.exprs {
            self.walk_expr(&expr);
        }
    }

    /// §7.3 `syn::Expr` Allowlist.
    fn walk_expr(&mut self, expr: &Expr) -> ResolvedType {
        let line = expr.span().start().line;
        if !self.check_attrs(expr_attrs(expr)) {
            return ResolvedType::Primitive(PrimTy::Unit);
        }
        match expr {
            Expr::Lit(l) => match &l.lit {
                Lit::Bool(_) => ResolvedType::Primitive(PrimTy::Bool),
                Lit::Char(_) => ResolvedType::Primitive(PrimTy::Char),
                Lit::Byte(_) => ResolvedType::Primitive(PrimTy::U8),
                Lit::Str(_) => ResolvedType::Ref {
                    mutable: false,
                    inner: Box::new(ResolvedType::Primitive(PrimTy::Str)),
                },
                Lit::ByteStr(_) => ResolvedType::Ref {
                    mutable: false,
                    inner: Box::new(ResolvedType::Array(Box::new(ResolvedType::Primitive(
                        PrimTy::U8,
                    )))),
                },
                Lit::Int(li) => match PrimTy::from_name(li.suffix()) {
                    Some(p) => ResolvedType::Primitive(p),
                    None => ResolvedType::IntLiteral,
                },
                Lit::Float(lf) => {
                    self.note("float", line, "float literal");
                    match PrimTy::from_name(lf.suffix()) {
                        Some(p) => ResolvedType::Primitive(p),
                        None => ResolvedType::FloatLiteral,
                    }
                }
                _ => ResolvedType::Unknown,
            },
            Expr::Paren(p) => self.walk_expr(&p.expr),
            Expr::Group(g) => self.walk_expr(&g.expr),
            Expr::Block(b) => self.walk_block(&b.block),
            Expr::Break(b) => {
                if let Some(e) = &b.expr {
                    let ty = self.walk_expr(e);
                    self.check_owned_drop(line, &ty);
                }
                ResolvedType::Never
            }
            Expr::Continue(_) => ResolvedType::Never,
            Expr::Return(r) => {
                if let Some(e) = &r.expr {
                    self.walk_expr(e);
                }
                ResolvedType::Never
            }
            Expr::Loop(l) => {
                self.walk_block(&l.body);
                ResolvedType::Unknown
            }
            Expr::While(w) => {
                self.env.push(BTreeMap::new());
                self.walk_expr(&w.cond);
                self.walk_block(&w.body);
                self.env.pop();
                ResolvedType::Primitive(PrimTy::Unit)
            }
            Expr::Let(el) => {
                let rhs = self.walk_expr(&el.expr);
                self.bind_pat(&el.pat, &rhs);
                ResolvedType::Primitive(PrimTy::Bool)
            }
            Expr::If(ei) => {
                self.env.push(BTreeMap::new());
                self.walk_expr(&ei.cond);
                let then_ty = self.walk_block(&ei.then_branch);
                self.env.pop();
                if let Some((_, else_expr)) = &ei.else_branch {
                    let else_ty = self.walk_expr(else_expr);
                    unify_types(&then_ty, &else_ty)
                } else {
                    ResolvedType::Primitive(PrimTy::Unit)
                }
            }
            Expr::Match(em) => {
                let scrut = self.walk_expr(&em.expr);
                self.check_owned_drop(line, &scrut);
                let mut arm_ty: Option<ResolvedType> = None;
                for arm in &em.arms {
                    if !self.check_attrs(&arm.attrs) {
                        continue;
                    }
                    self.env.push(BTreeMap::new());
                    self.bind_pat(&arm.pat, &scrut);
                    if let Some((_, guard)) = &arm.guard {
                        self.walk_expr(guard);
                    }
                    let ty = self.walk_expr(&arm.body);
                    self.env.pop();
                    arm_ty = Some(match arm_ty {
                        None => ty,
                        Some(prev) => unify_types(&prev, &ty),
                    });
                }
                arm_ty.unwrap_or(ResolvedType::Never)
            }
            Expr::Reference(r) => {
                let inner = self.walk_expr(&r.expr);
                ResolvedType::Ref {
                    mutable: r.mutability.is_some(),
                    inner: Box::new(inner),
                }
            }
            Expr::Tuple(t) => {
                if t.elems.is_empty() {
                    ResolvedType::Primitive(PrimTy::Unit)
                } else {
                    let elems = t.elems.iter().map(|e| self.walk_expr(e)).collect();
                    ResolvedType::Tuple(elems)
                }
            }
            Expr::Array(a) => {
                let mut elem_ty: Option<ResolvedType> = None;
                for e in &a.elems {
                    let t = self.walk_expr(e);
                    elem_ty = Some(match elem_ty {
                        None => t,
                        Some(prev) => unify_types(&prev, &t),
                    });
                }
                ResolvedType::Array(Box::new(elem_ty.unwrap_or(ResolvedType::Unknown)))
            }
            Expr::Repeat(r) => {
                let et = self.walk_expr(&r.expr);
                self.walk_expr(&r.len);
                ResolvedType::Array(Box::new(et))
            }
            Expr::Range(r) => {
                if let Some(s) = &r.start {
                    self.walk_expr(s);
                }
                if let Some(e) = &r.end {
                    self.walk_expr(e);
                }
                ResolvedType::Range
            }
            Expr::Struct(es) => {
                self.walk_path_const_args(&es.path);
                let target = self.resolve_struct_or_variant_path(&es.path, line);
                for fv in &es.fields {
                    if !self.check_attrs(&fv.attrs) {
                        continue;
                    }
                    self.walk_expr(&fv.expr);
                }
                if let Some(rest) = &es.rest {
                    self.walk_expr(rest);
                }
                let ty = match target {
                    Some(StructOrVariant::Struct(sid)) => ResolvedType::Named {
                        id: sid,
                        args: Vec::new(),
                    },
                    Some(StructOrVariant::Variant(eid, _)) => ResolvedType::Named {
                        id: eid,
                        args: Vec::new(),
                    },
                    None => ResolvedType::Unknown,
                };
                self.check_owned_drop(line, &ty);
                ty
            }
            Expr::Field(ef) => {
                let base_ty = self.walk_expr(&ef.base);
                let peeled = base_ty.peel_refs().clone();
                match (&ef.member, peeled) {
                    (syn::Member::Unnamed(idx), ResolvedType::Tuple(elems)) => {
                        elems.get(idx.index as usize).cloned().unwrap_or_else(|| {
                            self.note("dispatch", line, "unknown tuple index");
                            ResolvedType::Unknown
                        })
                    }
                    (member, ResolvedType::Named { id, args }) => {
                        let fname = match member {
                            syn::Member::Named(i) => i.to_string(),
                            syn::Member::Unnamed(u) => u.index.to_string(),
                        };
                        let field_vis_ok = self.resolver.structs.get(&id).is_some_and(|s| {
                            s.fields.iter().any(|(n, vis, _)| {
                                n == &fname && vis.is_visible_from(self.pkg, self.mod_id)
                            })
                        });
                        if field_vis_ok {
                            self.resolve_struct_field_ty(
                                &id,
                                &fname,
                                &ResolvedType::Named {
                                    id: id.clone(),
                                    args,
                                },
                            )
                        } else {
                            self.note("dispatch", line, format!("unresolved field .{fname}"));
                            ResolvedType::Unknown
                        }
                    }
                    _ => {
                        self.note("dispatch", line, "field access on unknown receiver");
                        ResolvedType::Unknown
                    }
                }
            }
            Expr::Cast(c) => {
                self.note("numeric", line, "index or cast");
                let src_ty = self.walk_expr(&c.expr);
                self.walk_type_for_const_args(&c.ty);
                let dst_ty = self.resolver.resolve_syn_type(
                    self.mod_id,
                    &c.ty,
                    self.gparams,
                    self.self_rt,
                    &BTreeMap::new(),
                    &mut Vec::new(),
                );
                if !(src_ty.is_prim_operand() && dst_ty.is_prim_operand()) {
                    self.note("dispatch", line, "non-primitive cast");
                }
                dst_ty
            }
            Expr::Assign(a) => {
                let lhs_ty = self.walk_expr(&a.left);
                let rhs_ty = self.walk_expr(&a.right);
                self.check_owned_drop(line, &lhs_ty);
                self.check_owned_drop(line, &rhs_ty);
                ResolvedType::Primitive(PrimTy::Unit)
            }
            Expr::Unary(u) => {
                let inner = self.walk_expr(&u.expr);
                match u.op {
                    UnOp::Neg(_) => {
                        self.note("numeric", line, "negation");
                        if !inner.is_prim_operand() {
                            self.note("dispatch", line, "non-primitive negation");
                        }
                        inner
                    }
                    UnOp::Not(_) => {
                        if !inner.is_prim_operand() {
                            self.note("dispatch", line, "non-primitive not");
                        }
                        inner
                    }
                    UnOp::Deref(_) => match inner {
                        ResolvedType::Ref { inner: target, .. } => *target,
                        _ => {
                            self.note("dispatch", line, "non-reference deref");
                            ResolvedType::Unknown
                        }
                    },
                    _ => {
                        self.note("dispatch", line, "unsupported unary operator");
                        ResolvedType::Unknown
                    }
                }
            }
            Expr::Binary(b) => {
                let is_cmp = matches!(
                    b.op,
                    BinOp::Eq(_)
                        | BinOp::Ne(_)
                        | BinOp::Lt(_)
                        | BinOp::Gt(_)
                        | BinOp::Le(_)
                        | BinOp::Ge(_)
                );
                let is_logic = matches!(b.op, BinOp::And(_) | BinOp::Or(_));
                let is_shift = matches!(b.op, BinOp::Shl(_) | BinOp::Shr(_));
                let is_assign_op = matches!(
                    b.op,
                    BinOp::AddAssign(_)
                        | BinOp::SubAssign(_)
                        | BinOp::MulAssign(_)
                        | BinOp::DivAssign(_)
                        | BinOp::RemAssign(_)
                        | BinOp::BitAndAssign(_)
                        | BinOp::BitOrAssign(_)
                        | BinOp::BitXorAssign(_)
                        | BinOp::ShlAssign(_)
                        | BinOp::ShrAssign(_)
                );
                if !is_cmp
                    && !is_logic
                    && !matches!(b.op, BinOp::BitAnd(_) | BinOp::BitOr(_) | BinOp::BitXor(_))
                {
                    self.note("numeric", line, b.op.to_token_stream().to_string());
                }
                let lt = self.walk_expr(&b.left);
                let rt = self.walk_expr(&b.right);
                // B5 + R2: ALL operands must be provably primitive (or Ref to primitive for comparisons).
                let ok = if is_cmp {
                    lt.is_prim_or_ref_prim() && rt.is_prim_or_ref_prim()
                } else {
                    lt.is_prim_operand() && rt.is_prim_operand()
                };
                if !ok {
                    self.note(
                        "dispatch",
                        line,
                        format!(
                            "operator {} on non-primitive operand",
                            b.op.to_token_stream()
                        ),
                    );
                }
                if is_cmp || is_logic {
                    ResolvedType::Primitive(PrimTy::Bool)
                } else if is_assign_op {
                    ResolvedType::Primitive(PrimTy::Unit)
                } else if is_shift {
                    lt
                } else {
                    unify_types(&lt, &rt)
                }
            }
            Expr::Index(idx) => {
                self.note("numeric", line, "index or cast");
                let base = self.walk_expr(&idx.expr);
                let index = self.walk_expr(&idx.index);
                let ok_index = matches!(
                    index,
                    ResolvedType::Primitive(PrimTy::Usize)
                        | ResolvedType::IntLiteral
                        | ResolvedType::Range
                );
                match (base.peel_refs(), ok_index) {
                    (ResolvedType::Slice(elem) | ResolvedType::Array(elem), true) => {
                        if matches!(index, ResolvedType::Range) {
                            ResolvedType::Slice(elem.clone())
                        } else {
                            elem.as_ref().clone()
                        }
                    }
                    _ => {
                        self.note("dispatch", line, "indexing non-slice or non-usize index");
                        ResolvedType::Unknown
                    }
                }
            }
            Expr::Try(t) => {
                let inner = self.walk_expr(&t.expr);
                // R6: Check top of return-type stack (closures without explicit return type -> None -> dispatch!).
                let expected_ret = self.ret_stack.last().cloned().flatten();
                match (inner, expected_ret) {
                    (
                        ResolvedType::CoreWrapper {
                            kind: CoreWrapper::Option,
                            args,
                        },
                        Some(ResolvedType::CoreWrapper {
                            kind: CoreWrapper::Option,
                            ..
                        }),
                    ) => args.first().cloned().unwrap_or(ResolvedType::Unknown),
                    (
                        ResolvedType::CoreWrapper {
                            kind: CoreWrapper::Result,
                            args: in_args,
                        },
                        Some(ResolvedType::CoreWrapper {
                            kind: CoreWrapper::Result,
                            args: ret_args,
                        }),
                    ) => {
                        let ok_ty = in_args.first().cloned().unwrap_or(ResolvedType::Unknown);
                        let e1 = in_args.get(1).cloned().unwrap_or(ResolvedType::Unknown);
                        let e2 = ret_args.get(1).cloned().unwrap_or(ResolvedType::Unknown);
                        if e1 == e2 && e1.is_concrete_no_unknown() {
                            ok_ty
                        } else if let ResolvedType::Named { id: e2_id, .. } = &e2 {
                            // Check unique workspace `impl From<E1> for E2`
                            let cands: Vec<TraitCandidate> = self
                                .resolver
                                .trait_impl_table
                                .get(&("core::convert::From".into(), e2_id.clone(), "from".into()))
                                .cloned()
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|c| c.trait_args.first() == Some(&e1))
                                .collect();
                            if cands.len() == 1 && !self.resolver.any_crate_has_opaque_impl() {
                                self.record_edge(&cands[0].unit_key, true);
                                ok_ty
                            } else {
                                if cands.len() == 1 {
                                    self.record_edge(&cands[0].unit_key, true);
                                }
                                self.note("dispatch", line, "? From::from conversion");
                                ok_ty
                            }
                        } else {
                            self.note("dispatch", line, "? error conversion unresolved");
                            ok_ty
                        }
                    }
                    _ => {
                        self.note(
                            "dispatch",
                            line,
                            "? conversion on unresolved type or closure",
                        );
                        ResolvedType::Unknown
                    }
                }
            }
            Expr::Await(aw) => {
                self.note("async", line, "async block or suspension");
                let mut direct_async_ws = false;
                if let Expr::Call(c) = &*aw.base
                    && let Expr::Path(ep) = &*c.func
                    && let Some(ukey) = self.peek_direct_ws_fn(ep)
                    && self
                        .resolver
                        .units
                        .get(&ukey)
                        .is_some_and(|u| u.sig.asyncness.is_some())
                {
                    direct_async_ws = true;
                }
                let ty = self.walk_expr(&aw.base);
                if !direct_async_ws {
                    // B3: .await on user Future runs user poll!
                    self.note("dispatch", line, ".await on non-direct Future");
                }
                ty
            }
            Expr::ForLoop(fl) => {
                let iter_ty = self.walk_expr(&fl.expr);
                let elem_ty = match iter_ty {
                    ResolvedType::Range => ResolvedType::IntLiteral,
                    ResolvedType::Ref { inner, .. } => match *inner {
                        ResolvedType::Slice(e) | ResolvedType::Array(e)
                            if matches!(e.as_ref(), ResolvedType::Primitive(_)) =>
                        {
                            ResolvedType::Ref {
                                mutable: false,
                                inner: e,
                            }
                        }
                        _ => {
                            self.note("dispatch", line, "for loop over non-primitive iterator");
                            ResolvedType::Unknown
                        }
                    },
                    _ => {
                        self.note("dispatch", line, "for loop IntoIterator/Iterator::next");
                        ResolvedType::Unknown
                    }
                };
                self.env.push(BTreeMap::new());
                self.bind_pat(&fl.pat, &elem_ty);
                self.walk_block(&fl.body);
                self.env.pop();
                ResolvedType::Primitive(PrimTy::Unit)
            }
            Expr::Closure(cl) => {
                // R6: Push explicit return type or None (NEVER inherit enclosing function's return type!).
                let explicit_ret = match &cl.output {
                    ReturnType::Default => None,
                    ReturnType::Type(_, ty) => {
                        self.walk_type_for_const_args(ty);
                        Some(self.resolver.resolve_syn_type(
                            self.mod_id,
                            ty,
                            self.gparams,
                            self.self_rt,
                            &BTreeMap::new(),
                            &mut Vec::new(),
                        ))
                    }
                };
                self.ret_stack.push(explicit_ret);
                self.env.push(BTreeMap::new());
                for pat in &cl.inputs {
                    self.bind_pat(pat, &ResolvedType::Unknown);
                }
                self.walk_expr(&cl.body);
                self.env.pop();
                self.ret_stack.pop();
                ResolvedType::FnPtr
            }
            Expr::Path(ep) => self.walk_expr_path(ep, false),
            Expr::Call(ec) => self.walk_expr_call(ec),
            Expr::MethodCall(mc) => self.walk_expr_method_call(mc),
            Expr::Macro(em) => {
                if is_io_macro(&em.mac) {
                    self.note("io", line, format!("{}!", em.mac.path.to_token_stream()));
                }
                self.note("macro", line, format!("{}!", em.mac.path.to_token_stream()));
                if !is_known_std_stmt_macro(&em.mac) {
                    self.resolver
                        .crate_has_opaque_impl
                        .insert(self.pkg.to_owned(), true);
                }
                ResolvedType::Unknown
            }
            Expr::Unsafe(eu) => {
                // B3: Unsafe emits both unsafe (Blocked) AND dispatch (Unknown).
                self.note("unsafe", line, "unsafe block");
                self.note("dispatch", line, "unsafe block may hide calls");
                self.walk_block(&eu.block)
            }
            Expr::Async(ea) => {
                self.note("async", line, "async block or suspension");
                self.note("dispatch", line, "async block future");
                self.walk_block(&ea.block);
                ResolvedType::Unknown
            }
            _ => {
                self.note("unresolved", line, "unsupported expression form");
                ResolvedType::Unknown
            }
        }
    }

    fn peek_direct_ws_fn(&self, ep: &syn::ExprPath) -> Option<UnitKey> {
        if ep.qself.is_some() {
            return None;
        }
        let segs: Vec<String> = ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if ep.path.leading_colon.is_none()
            && segs.len() == 1
            && self.lookup_local(&segs[0]).is_some()
        {
            return None;
        }
        let res =
            self.resolver
                .resolve_use_path(self.mod_id, ep.path.leading_colon.is_some(), &segs);
        match res.val {
            Some(ValueItem::Fn(ukey)) => Some(ukey),
            _ => None,
        }
    }

    fn walk_expr_path(&mut self, ep: &syn::ExprPath, is_callee: bool) -> ResolvedType {
        let line = ep.span().start().line;
        self.walk_expr_path_const_args(ep);

        // Qualified path `<Type as Trait>::item` (UFCS)
        if let Some(qself) = &ep.qself {
            if qself.position > 0 && qself.position < ep.path.segments.len() {
                let mut trait_path = syn::Path {
                    leading_colon: ep.path.leading_colon,
                    segments: syn::punctuated::Punctuated::new(),
                };
                for seg in ep.path.segments.iter().take(qself.position) {
                    trait_path.segments.push(seg.clone());
                }
                let item_name = ep.path.segments[qself.position].ident.to_string();
                let base_ty = self.resolver.resolve_syn_type(
                    self.mod_id,
                    &qself.ty,
                    self.gparams,
                    self.self_rt,
                    &BTreeMap::new(),
                    &mut Vec::new(),
                );
                let tr_lookup = self.resolver.resolve_type_path(
                    self.mod_id,
                    &trait_path,
                    self.gparams,
                    self.self_rt,
                );
                let tr_id = match tr_lookup {
                    TypePathLookup::Item(TypeItem::Trait(tid)) => Some(tid),
                    TypePathLookup::Item(TypeItem::CoreTrait(ct)) => Some(ct),
                    _ => None,
                };
                if let (
                    ResolvedType::Named {
                        id: ty_id,
                        args: call_args,
                    },
                    Some(tr_id),
                ) = (&base_ty, tr_id)
                {
                    let cands: Vec<TraitCandidate> = self
                        .resolver
                        .trait_impl_table
                        .get(&(tr_id, ty_id.clone(), item_name))
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|c| args_compatible(&c.self_args, call_args))
                        .collect();
                    if cands.len() == 1 {
                        self.record_edge(&cands[0].unit_key, true);
                        for ov in &cands[0].default_overrides {
                            self.record_edge(ov, true);
                        }
                        if self.resolver.any_crate_has_opaque_impl() {
                            self.note("dispatch", line, "UFCS trait call with opaque crate impl");
                        }
                        return self
                            .resolver
                            .unit_ret_types
                            .get(&cands[0].unit_key)
                            .cloned()
                            .unwrap_or(ResolvedType::Unknown);
                    }
                }
            }
            self.note(
                "dispatch",
                line,
                format!("unresolved UFCS {}", ep.to_token_stream()),
            );
            return ResolvedType::Unknown;
        }

        let segs: Vec<String> = ep
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if segs.is_empty() {
            return ResolvedType::Unknown;
        }

        // Single-segment value lookup (B11): (1) lexical locals -> (2) M.values -> (3) prelude constructors
        if ep.path.leading_colon.is_none() && segs.len() == 1 {
            let name = &segs[0];
            if let Some(lty) = self.lookup_local(name).cloned() {
                if is_callee {
                    // Calling a local variable (function pointer or closure) is indirect dispatch!
                    self.note(
                        "dispatch",
                        line,
                        format!("indirect call via local `{name}`"),
                    );
                    return ResolvedType::Unknown;
                }
                return lty;
            }
            match self
                .resolver
                .lookup_in_module_value(self.mod_id, name, self.pkg, self.mod_id)
            {
                LookupRes::Found(vi) => return self.handle_value_item(vi, name, line, is_callee),
                LookupRes::Opaque => {
                    self.note("unresolved", line, format!("opaque module lookup {name}"));
                    return ResolvedType::Unknown;
                }
                LookupRes::Missing => {}
            }
            let md = &self.resolver.modules[self.mod_id];
            let no_prelude = md.no_implicit_prelude
                || *self
                    .resolver
                    .crate_no_implicit_prelude
                    .get(self.pkg)
                    .unwrap_or(&false);
            if !no_prelude && !md.opaque {
                match name.as_str() {
                    "Some" | "None" => {
                        return ResolvedType::CoreWrapper {
                            kind: CoreWrapper::Option,
                            args: vec![ResolvedType::Unknown],
                        };
                    }
                    "Ok" | "Err" => {
                        return ResolvedType::CoreWrapper {
                            kind: CoreWrapper::Result,
                            args: vec![ResolvedType::Unknown, ResolvedType::Unknown],
                        };
                    }
                    _ => {}
                }
            }
            self.note("unresolved", line, name.clone());
            return ResolvedType::Unknown;
        }

        // Multi-segment path:
        // (A) Check unshadowed prelude Option::Some / Result::Ok etc.
        let no_prelude = self.resolver.modules[self.mod_id].no_implicit_prelude
            || *self
                .resolver
                .crate_no_implicit_prelude
                .get(self.pkg)
                .unwrap_or(&false);
        if is_unshadowed_prelude_ctor(&segs, &self.resolver.modules[self.mod_id], no_prelude) {
            let last = segs.last().map(String::as_str).unwrap_or("");
            return match last {
                "Some" | "None" => ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option,
                    args: vec![ResolvedType::Unknown],
                },
                _ => ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Result,
                    args: vec![ResolvedType::Unknown, ResolvedType::Unknown],
                },
            };
        }

        // (B) Try direct value lookup (module::fn, module::CONST, Enum::Variant, external::fn)
        let res =
            self.resolver
                .resolve_use_path(self.mod_id, ep.path.leading_colon.is_some(), &segs);
        if let Some(vi) = res.val {
            return self.handle_value_item(vi, &segs.join("::"), line, is_callee);
        }

        // (C) Try associated item call `Type::assoc` or `Trait::assoc` or `Self::assoc`!
        if segs.len() >= 2 {
            let assoc_name = segs.last().unwrap().clone();
            let mut prefix_path = syn::Path {
                leading_colon: ep.path.leading_colon,
                segments: syn::punctuated::Punctuated::new(),
            };
            for seg in ep.path.segments.iter().take(segs.len() - 1) {
                prefix_path.segments.push(seg.clone());
            }
            // Extract concrete type args on the type prefix if any (e.g. `W::<u8>::new`).
            let prefix_type = Type::Path(syn::TypePath {
                qself: None,
                path: prefix_path.clone(),
            });
            let resolved_prefix = self.resolver.resolve_syn_type(
                self.mod_id,
                &prefix_type,
                self.gparams,
                self.self_rt,
                &BTreeMap::new(),
                &mut Vec::new(),
            );
            match resolved_prefix {
                ResolvedType::Named {
                    id: ty_id,
                    args: call_args,
                } => {
                    // Check enum variant first (e.g. via type alias `type MyE = E; MyE::Var`).
                    if let Some(edef) = self.resolver.enums.get(&ty_id)
                        && edef.variants.contains_key(&assoc_name)
                    {
                        return ResolvedType::Named {
                            id: ty_id,
                            args: call_args,
                        };
                    }
                    // Look up visible inherent candidates on `(ty_id, assoc_name)`.
                    let cands: Vec<InherentCandidate> = self
                        .resolver
                        .inherent_table
                        .get(&(ty_id.clone(), assoc_name.clone()))
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|c| c.vis.is_visible_from(self.pkg, self.mod_id))
                        .filter(|c| args_compatible(&c.self_args, &call_args))
                        .collect();
                    if cands.len() == 1 {
                        let cand = &cands[0];
                        // Record edge even if uncertain (R5)!
                        self.record_edge(&cand.unit_key, true);
                        // R4(b) + C3: When any crate has opaque impl, exempt ONLY if self_args match call_args EXACTLY!
                        let exact_match = cand.self_args == call_args
                            && cand
                                .self_args
                                .iter()
                                .all(ResolvedType::is_concrete_no_unknown);
                        if self.resolver.any_crate_has_opaque_impl() && !exact_match {
                            self.note(
                                "dispatch",
                                line,
                                format!("associated call {}::{assoc_name} with non-exact self_args in opaque crate", ty_id),
                            );
                        }
                        return self
                            .resolver
                            .unit_ret_types
                            .get(&cand.unit_key)
                            .cloned()
                            .unwrap_or(ResolvedType::Unknown);
                    }
                    // Check associated inherent const (`Type::CONST`)
                    let const_key = format!("{ty_id}::{assoc_name}");
                    if self.resolver.consts.contains_key(&const_key) {
                        if self.resolver.uncertain_consts.contains(&const_key) {
                            self.note(
                                "unresolved",
                                line,
                                format!("uncertain assoc const {const_key}"),
                            );
                        }
                        return self
                            .resolver
                            .const_types
                            .get(&const_key)
                            .cloned()
                            .unwrap_or(ResolvedType::Unknown);
                    }
                    self.note(
                        "dispatch",
                        line,
                        format!("unresolved associated item {}", ep.to_token_stream()),
                    );
                    return ResolvedType::Unknown;
                }
                ResolvedType::GenericParam(gp) => {
                    self.note(
                        "dispatch",
                        line,
                        format!("generic associated call {gp}::{assoc_name}"),
                    );
                    return ResolvedType::Unknown;
                }
                ResolvedType::Primitive(p) if p.is_int() => {
                    if let Some(rt) =
                        match_core_method(&ResolvedType::Primitive(p), &assoc_name, &[])
                    {
                        return rt;
                    }
                    if matches!(assoc_name.as_str(), "MIN" | "MAX" | "BITS") {
                        return if assoc_name == "BITS" {
                            ResolvedType::Primitive(PrimTy::U32)
                        } else {
                            ResolvedType::Primitive(p)
                        };
                    }
                    self.note(
                        "dispatch",
                        line,
                        format!(
                            "unresolved primitive assoc {}::{assoc_name}",
                            segs.join("::")
                        ),
                    );
                    return ResolvedType::Unknown;
                }
                _ => {
                    // Check `Trait::method` (e.g. `Scale::scale(&x)` inside trait default or UFCS)
                    if let TypePathLookup::Item(TypeItem::Trait(_)) = self
                        .resolver
                        .resolve_type_path(self.mod_id, &prefix_path, self.gparams, self.self_rt)
                    {
                        self.note(
                            "dispatch",
                            line,
                            format!("unqualified trait call {}", ep.to_token_stream()),
                        );
                        return ResolvedType::Unknown;
                    }
                }
            }
        }

        let joined = segs.join("::");
        if is_io_path(&joined) {
            self.note("io", line, joined.clone());
        }
        self.note("unresolved", line, joined);
        ResolvedType::Unknown
    }

    fn handle_value_item(
        &mut self,
        vi: ValueItem,
        raw_name: &str,
        line: usize,
        _is_callee: bool,
    ) -> ResolvedType {
        match vi {
            ValueItem::Fn(ukey) => {
                if self.resolver.ambiguous_units.contains(&ukey) {
                    self.note("cfg", line, format!("ambiguous callee {ukey}"));
                    return ResolvedType::Unknown;
                }
                self.record_edge(&ukey, false);
                self.resolver
                    .unit_ret_types
                    .get(&ukey)
                    .cloned()
                    .unwrap_or(ResolvedType::Unknown)
            }
            ValueItem::Const(cid) => {
                if self.resolver.uncertain_consts.contains(&cid) {
                    self.note("unresolved", line, format!("uncertain const {raw_name}"));
                }
                self.resolver
                    .const_types
                    .get(&cid)
                    .cloned()
                    .unwrap_or(ResolvedType::Unknown)
            }
            ValueItem::Static(cid) => {
                self.note("unresolved", line, format!("static reference {cid}"));
                self.resolver
                    .const_types
                    .get(&cid)
                    .cloned()
                    .unwrap_or(ResolvedType::Unknown)
            }
            ValueItem::StructCtor(sid) => {
                let ty = ResolvedType::Named {
                    id: sid,
                    args: Vec::new(),
                };
                self.check_owned_drop(line, &ty);
                ty
            }
            ValueItem::EnumVariant { enum_id, .. } => {
                let ty = ResolvedType::Named {
                    id: enum_id,
                    args: Vec::new(),
                };
                self.check_owned_drop(line, &ty);
                ty
            }
            ValueItem::External { crate_name, path } => {
                if matches!(crate_name.as_str(), "core" | "std" | "alloc") {
                    if is_io_path(&path) {
                        self.note("io", line, path.clone());
                    }
                    self.note("unresolved", line, path);
                } else {
                    self.note("dependency", line, format!("{crate_name}: {path}"));
                }
                ResolvedType::Unknown
            }
        }
    }

    fn walk_expr_call(&mut self, ec: &syn::ExprCall) -> ResolvedType {
        let line = ec.span().start().line;
        let arg_tys: Vec<ResolvedType> = ec.args.iter().map(|a| self.walk_expr(a)).collect();
        for aty in &arg_tys {
            self.check_owned_drop(line, aty);
        }
        if let Expr::Path(ep) = &*ec.func {
            let base_ret = self.walk_expr_path(ep, true);
            // Refine Some(x) / Ok(x) / Err(e) return types with argument type!
            if let ResolvedType::CoreWrapper { kind, .. } = &base_ret
                && let Some(last) = ep.path.segments.last().map(|s| s.ident.to_string())
            {
                match (kind, last.as_str(), arg_tys.first()) {
                    (CoreWrapper::Option, "Some", Some(a)) => ResolvedType::CoreWrapper {
                        kind: CoreWrapper::Option,
                        args: vec![a.clone()],
                    },
                    (CoreWrapper::Result, "Ok", Some(a)) => ResolvedType::CoreWrapper {
                        kind: CoreWrapper::Result,
                        args: vec![a.clone(), ResolvedType::Unknown],
                    },
                    (CoreWrapper::Result, "Err", Some(a)) => ResolvedType::CoreWrapper {
                        kind: CoreWrapper::Result,
                        args: vec![ResolvedType::Unknown, a.clone()],
                    },
                    _ => base_ret,
                }
            } else {
                base_ret
            }
        } else {
            self.note("dispatch", line, "indirect function value");
            self.walk_expr(&ec.func);
            ResolvedType::Unknown
        }
    }

    /// B1 + R1 + R4 + R5 + E2: Candidate-union-size-1 method dispatch resolver.
    fn walk_expr_method_call(&mut self, mc: &syn::ExprMethodCall) -> ResolvedType {
        let line = mc.span().start().line;
        if let Some(tf) = &mc.turbofish {
            for arg in &tf.args {
                if let GenericArgument::Const(expr) = arg {
                    self.walk_expr(expr);
                } else if let GenericArgument::Type(ty) = arg {
                    self.walk_type_for_const_args(ty);
                }
            }
        }
        let recv_ty = self.walk_expr(&mc.receiver);
        let arg_tys: Vec<ResolvedType> = mc.args.iter().map(|a| self.walk_expr(a)).collect();
        for aty in &arg_tys {
            self.check_owned_drop(line, aty);
        }
        let mname = mc.method.to_string();

        // R2: unsuffixed IntLiteral / FloatLiteral are NOT valid method receivers!
        if matches!(
            recv_ty.peel_refs(),
            ResolvedType::IntLiteral | ResolvedType::FloatLiteral | ResolvedType::Unknown
        ) {
            self.note(
                "dispatch",
                line,
                format!("receiver of .{mname}() is unresolved or unsuffixed literal"),
            );
            return ResolvedType::Unknown;
        }
        // Inside a trait default method, `self.<m>(...)` calling a method of the enclosing trait
        // is already wired from every concrete caller to the concrete override via `trace_trait_default_self_calls`.
        if let ResolvedType::TraitSelf(tr_id) = recv_ty.peel_refs() {
            if let Some(mkey) = self
                .resolver
                .traits
                .get(tr_id)
                .and_then(|t| t.method_keys.get(&mname))
                .cloned()
            {
                let has_ext = self.resolver.modules[self.mod_id].has_external_trait_in_scope;
                let prelude_clash = is_prelude_trait_method(&self.edition, &mname);
                let in_scope = self.resolver.in_scope_workspace_traits(self.mod_id);
                let other_trait_clash = in_scope.iter().any(|other| {
                    other != tr_id
                        && self
                            .resolver
                            .traits
                            .get(other)
                            .is_some_and(|t| t.methods.contains_key(&mname))
                });
                if has_ext
                    || prelude_clash
                    || other_trait_clash
                    || self.resolver.any_crate_has_opaque_impl()
                {
                    self.note(
                        "dispatch",
                        line,
                        format!("trait default self.{mname}() shadowed or opaque"),
                    );
                }
                return self
                    .resolver
                    .unit_ret_types
                    .get(&mkey)
                    .cloned()
                    .unwrap_or(ResolvedType::Unknown);
            }
            self.note(
                "dispatch",
                line,
                format!("trait default call .{mname}() outside enclosing trait"),
            );
            return ResolvedType::Unknown;
        }
        if matches!(
            recv_ty.peel_refs(),
            ResolvedType::DynTrait(_)
                | ResolvedType::ImplTrait(_)
                | ResolvedType::GenericParam(_)
                | ResolvedType::External(_)
        ) {
            self.note(
                "dispatch",
                line,
                format!("receiver of .{mname}() is abstract or external"),
            );
            return ResolvedType::Unknown;
        }

        // Collect ALL candidates across:
        // (a) visible inherent impls on R and peeled R
        // (b) ALL in-scope workspace traits implemented for R, peeled R, &R, &mut R
        // (c) §7.4 audited core allowlist
        let mut candidates: Vec<MethodCandidate> = Vec::new();
        let mut core_ret: Option<ResolvedType> = None;

        // (a) Inherent candidates on Named receiver (or peeled Named receiver).
        if let ResolvedType::Named {
            id: ty_id,
            args: recv_args,
        } = recv_ty.peel_refs()
            && let Some(list) = self
                .resolver
                .inherent_table
                .get(&(ty_id.clone(), mname.clone()))
        {
            for cand in list {
                if !cand.has_receiver {
                    continue;
                }
                if !cand.vis.is_visible_from(self.pkg, self.mod_id) {
                    continue;
                }
                if !args_compatible(&cand.self_args, recv_args) {
                    continue;
                }
                let exact = cand.self_args == *recv_args
                    && cand
                        .self_args
                        .iter()
                        .all(ResolvedType::is_concrete_no_unknown);
                candidates.push(MethodCandidate::Workspace {
                    unit_key: cand.unit_key.clone(),
                    extra_deps: Vec::new(),
                    ret_ty_hint: Some(cand.unit_key.clone()),
                    is_inherent: true,
                    exact_self_args: exact,
                });
            }
        }

        // (b) In-scope workspace traits.
        let in_scope_traits = self.resolver.in_scope_workspace_traits(self.mod_id);
        let mut same_named_ws_trait_in_scope = false;
        for tr_id in &in_scope_traits {
            let has_method = self
                .resolver
                .traits
                .get(tr_id)
                .is_some_and(|t| t.methods.contains_key(&mname));
            if !has_method {
                continue;
            }
            same_named_ws_trait_in_scope = true;
            if self.resolver.trait_blanket_impls.contains(tr_id) {
                candidates.push(MethodCandidate::OpaqueWildcard);
                continue;
            }
            match recv_ty.peel_refs() {
                ResolvedType::Named {
                    id: ty_id,
                    args: recv_args,
                } => {
                    if let Some(list) = self.resolver.trait_impl_table.get(&(
                        tr_id.clone(),
                        ty_id.clone(),
                        mname.clone(),
                    )) {
                        for cand in list {
                            if !args_compatible(&cand.self_args, recv_args) {
                                continue;
                            }
                            candidates.push(MethodCandidate::Workspace {
                                unit_key: cand.unit_key.clone(),
                                extra_deps: cand.default_overrides.iter().cloned().collect(),
                                ret_ty_hint: Some(cand.unit_key.clone()),
                                is_inherent: false,
                                exact_self_args: false,
                            });
                        }
                    }
                    // Also check if trait is implemented for `&T` / `&mut T` (recorded in trait_primitive_impls!).
                    if self
                        .resolver
                        .trait_primitive_impls
                        .contains_key(&(tr_id.clone(), mname.clone()))
                    {
                        candidates.push(MethodCandidate::OpaqueWildcard);
                    }
                }
                _ => {
                    if self
                        .resolver
                        .trait_primitive_impls
                        .contains_key(&(tr_id.clone(), mname.clone()))
                    {
                        candidates.push(MethodCandidate::OpaqueWildcard);
                    }
                }
            }
        }

        // (c) §7.4 audited core allowlist.
        if let Some(rt) = match_core_method(&recv_ty, &mname, &arg_tys) {
            core_ret = Some(rt);
            candidates.push(MethodCandidate::CoreMethod);
        }

        // Deduplicate candidates (in case same unit key appeared twice).
        candidates.sort();
        candidates.dedup();

        // Check uncertainty conditions (B1, R1, R4, E2, C2):
        let has_ext_trait = self.resolver.modules[self.mod_id].has_external_trait_in_scope;
        let prelude_clash = !matches!(
            recv_ty.peel_refs(),
            ResolvedType::Primitive(_)
                | ResolvedType::Slice(_)
                | ResolvedType::Array(_)
                | ResolvedType::CoreWrapper {
                    kind: CoreWrapper::Option | CoreWrapper::Result,
                    ..
                }
        ) && is_prelude_trait_method(&self.edition, &mname);

        let r4a_exempt = is_r4a_primitive_receiver(&recv_ty)
            && core_ret.is_some()
            && !has_ext_trait
            && !same_named_ws_trait_in_scope;

        let opaque_crate_blocks = self.resolver.any_crate_has_opaque_impl() && !r4a_exempt;

        // R5: Even if uncertain, if there is a UNIQUE workspace candidate, STILL record its resolved edge!
        let ws_cands: Vec<&MethodCandidate> = candidates
            .iter()
            .filter(|c| matches!(c, MethodCandidate::Workspace { .. }))
            .collect();
        if ws_cands.len() == 1
            && let MethodCandidate::Workspace {
                unit_key,
                extra_deps,
                ..
            } = ws_cands[0]
        {
            self.record_edge(unit_key, true);
            for dep in extra_deps {
                self.record_edge(dep, true);
            }
        }

        if has_ext_trait || prelude_clash || opaque_crate_blocks || candidates.len() != 1 {
            self.note(
                "dispatch",
                line,
                format!("method .{mname}() dispatch unresolved or shadowed"),
            );
            // Still return best-effort return type for downstream chain edge discovery (R5)!
            if ws_cands.len() == 1
                && let MethodCandidate::Workspace { unit_key, .. } = ws_cands[0]
            {
                return self
                    .resolver
                    .unit_ret_types
                    .get(unit_key)
                    .cloned()
                    .unwrap_or(ResolvedType::Unknown);
            }
            return core_ret.unwrap_or(ResolvedType::Unknown);
        }

        match &candidates[0] {
            MethodCandidate::Workspace { unit_key, .. } => self
                .resolver
                .unit_ret_types
                .get(unit_key)
                .cloned()
                .unwrap_or(ResolvedType::Unknown),
            MethodCandidate::CoreMethod => core_ret.unwrap_or(ResolvedType::Unknown),
            MethodCandidate::OpaqueWildcard => {
                self.note("dispatch", line, format!("opaque impl for .{mname}()"));
                ResolvedType::Unknown
            }
        }
    }
}

// --- Helper types & functions ---

enum LookupRes<T> {
    Found(T),
    Opaque,
    Missing,
}

struct PathRes {
    ty: Option<TypeItem>,
    val: Option<ValueItem>,
    mac: Option<MacroItem>,
    opaque_or_unresolved: bool,
}

impl PathRes {
    fn empty() -> Self {
        Self {
            ty: None,
            val: None,
            mac: None,
            opaque_or_unresolved: false,
        }
    }
    fn unresolved() -> Self {
        Self {
            ty: None,
            val: None,
            mac: None,
            opaque_or_unresolved: true,
        }
    }
}

enum TypePathLookup {
    Primitive(PrimTy),
    GenericParam(String),
    DirectType(ResolvedType),
    Item(TypeItem),
    Unknown,
}

enum StructOrVariant {
    Struct(CanonicalId),
    Variant(CanonicalId, String),
}

enum UseLeaf {
    Item {
        prefix: Vec<String>,
        ident: String,
        alias: Option<String>,
    },
    Glob {
        prefix: Vec<String>,
    },
}

fn flatten_use_tree(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<UseLeaf>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use_tree(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix, out);
            }
        }
        UseTree::Name(n) => out.push(UseLeaf::Item {
            prefix: prefix.clone(),
            ident: n.ident.to_string(),
            alias: None,
        }),
        UseTree::Rename(r) => out.push(UseLeaf::Item {
            prefix: prefix.clone(),
            ident: r.ident.to_string(),
            alias: Some(r.rename.to_string()),
        }),
        UseTree::Glob(_) => out.push(UseLeaf::Glob {
            prefix: prefix.clone(),
        }),
    }
}

fn classify_core_std_type(crate_name: &str, path: &str) -> TypeItem {
    if matches!(crate_name, "core" | "std" | "alloc") {
        let rest = path
            .strip_prefix("std::")
            .or_else(|| path.strip_prefix("core::"))
            .or_else(|| path.strip_prefix("alloc::"))
            .unwrap_or(path);
        match rest {
            "option::Option" => return TypeItem::CoreWrapper(CoreWrapper::Option),
            "result::Result" => return TypeItem::CoreWrapper(CoreWrapper::Result),
            "boxed::Box" => return TypeItem::CoreWrapper(CoreWrapper::Box),
            "vec::Vec" => return TypeItem::CoreWrapper(CoreWrapper::Vec),
            "string::String" => return TypeItem::CoreWrapper(CoreWrapper::String),
            "ops::Drop" | "ops::drop::Drop" => {
                return TypeItem::CoreTrait("core::ops::Drop".into());
            }
            "ops::Deref" => return TypeItem::CoreTrait("core::ops::Deref".into()),
            "ops::DerefMut" => return TypeItem::CoreTrait("core::ops::DerefMut".into()),
            "convert::From" => return TypeItem::CoreTrait("core::convert::From".into()),
            "convert::Into" => return TypeItem::CoreTrait("core::convert::Into".into()),
            "default::Default" => return TypeItem::CoreTrait("core::default::Default".into()),
            _ if is_known_std_non_trait(path) => return TypeItem::CoreNonTrait(path.to_owned()),
            _ => {}
        }
    }
    TypeItem::External {
        crate_name: crate_name.to_owned(),
        path: path.to_owned(),
    }
}

fn classify_builtin_derive(
    path: &syn::Path,
    md: &ModuleData,
    mod_opaque: bool,
    no_prelude: bool,
    macro_use: bool,
) -> Option<&'static str> {
    let segs: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    if segs.len() == 1 && path.leading_colon.is_none() {
        let name = segs[0].as_str();
        if !is_builtin_derive_name(name) {
            return None;
        }
        // B11: Only built-in if unshadowed in macros/types, no #[macro_use], non-opaque, !no_implicit_prelude!
        if no_prelude
            || mod_opaque
            || macro_use
            || md.macros.contains_key(name)
            || md.types.contains_key(name)
        {
            return None;
        }
        return builtin_derive_static(name);
    }
    if segs.len() >= 2 && matches!(segs[0].as_str(), "core" | "std") {
        let last = segs.last().map(String::as_str).unwrap_or("");
        let rest = segs[1..].join("::");
        let ok = matches!(
            rest.as_str(),
            "marker::Copy"
                | "clone::Clone"
                | "fmt::Debug"
                | "default::Default"
                | "cmp::PartialEq"
                | "cmp::Eq"
                | "cmp::PartialOrd"
                | "cmp::Ord"
                | "hash::Hash"
                | "prelude::v1::Copy"
                | "prelude::v1::Clone"
                | "prelude::v1::Debug"
                | "prelude::v1::Default"
                | "prelude::v1::PartialEq"
                | "prelude::v1::Eq"
                | "prelude::v1::PartialOrd"
                | "prelude::v1::Ord"
                | "prelude::v1::Hash"
        );
        if ok {
            return builtin_derive_static(last);
        }
    }
    None
}

fn builtin_derive_static(name: &str) -> Option<&'static str> {
    Some(match name {
        "Copy" => "Copy",
        "Clone" => "Clone",
        "Debug" => "Debug",
        "Default" => "Default",
        "PartialEq" => "PartialEq",
        "Eq" => "Eq",
        "PartialOrd" => "PartialOrd",
        "Ord" => "Ord",
        "Hash" => "Hash",
        _ => return None,
    })
}

fn parse_derive_paths(attr: &Attribute) -> Vec<syn::Path> {
    let mut paths = Vec::new();
    let _ = attr.parse_nested_meta(|meta| {
        paths.push(meta.path);
        Ok(())
    });
    paths
}

fn is_unshadowed_prelude_ctor(segs: &[String], md: &ModuleData, crate_no_prelude: bool) -> bool {
    let joined = segs.join("::");
    let is_ctor = matches!(
        joined.as_str(),
        "Some"
            | "None"
            | "Ok"
            | "Err"
            | "Option::Some"
            | "Option::None"
            | "Result::Ok"
            | "Result::Err"
            | "core::option::Option::Some"
            | "core::option::Option::None"
            | "std::option::Option::Some"
            | "std::option::Option::None"
            | "core::result::Result::Ok"
            | "core::result::Result::Err"
            | "std::result::Result::Ok"
            | "std::result::Result::Err"
    );
    if !is_ctor {
        return false;
    }
    if matches!(segs[0].as_str(), "core" | "std") {
        return true;
    }
    if md.no_implicit_prelude || crate_no_prelude || md.opaque {
        return false;
    }
    !md.values.contains_key(&segs[0]) && !md.types.contains_key(&segs[0])
}

fn args_compatible(impl_args: &[ResolvedType], call_args: &[ResolvedType]) -> bool {
    if impl_args.is_empty() || call_args.is_empty() {
        return true;
    }
    if impl_args.len() != call_args.len() {
        return false;
    }
    impl_args.iter().zip(call_args.iter()).all(|(ia, ca)| {
        matches!(ia, ResolvedType::GenericParam(_) | ResolvedType::Unknown)
            || matches!(ca, ResolvedType::GenericParam(_) | ResolvedType::Unknown)
            || ia == ca
    })
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

fn impl_item_attrs(item: &ImplItem) -> &[Attribute] {
    match item {
        ImplItem::Const(i) => &i.attrs,
        ImplItem::Fn(i) => &i.attrs,
        ImplItem::Type(i) => &i.attrs,
        ImplItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn trait_item_attrs(item: &TraitItem) -> &[Attribute] {
    match item {
        TraitItem::Const(i) => &i.attrs,
        TraitItem::Fn(i) => &i.attrs,
        TraitItem::Type(i) => &i.attrs,
        TraitItem::Macro(i) => &i.attrs,
        _ => &[],
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

fn collect_local_item_names(item: &Item, out: &mut Vec<String>) {
    match item {
        Item::Fn(f) => out.push(f.sig.ident.to_string()),
        Item::Const(c) => out.push(c.ident.to_string()),
        Item::Static(s) => out.push(s.ident.to_string()),
        Item::Struct(s) => out.push(s.ident.to_string()),
        Item::Enum(e) => out.push(e.ident.to_string()),
        Item::Union(u) => out.push(u.ident.to_string()),
        Item::Type(t) => out.push(t.ident.to_string()),
        Item::Trait(t) => out.push(t.ident.to_string()),
        Item::Mod(m) => out.push(m.ident.to_string()),
        Item::Use(u) => {
            let mut leaves = Vec::new();
            flatten_use_tree(&u.tree, &mut Vec::new(), &mut leaves);
            for leaf in leaves {
                if let UseLeaf::Item { ident, alias, .. } = leaf {
                    let name = alias.unwrap_or(ident);
                    if name != "_" && name != "self" {
                        out.push(name);
                    }
                }
            }
        }
        _ => {}
    }
}

struct BodyPreScanner<'a> {
    pkg: &'a str,
    host: &'a HostCfg,
    act: &'a Set,
    unc: &'a Set,
    opaque_impl: bool,
    hazards: Vec<String>,
}

impl<'ast> Visit<'ast> for BodyPreScanner<'_> {
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        match stmt {
            Stmt::Local(l) => {
                if expand_attrs(&l.attrs, self.host, self.act, self.unc).active == CfgVal::False {
                    return;
                }
                visit::visit_stmt(self, stmt);
            }
            Stmt::Expr(e, _) => {
                if expand_attrs(expr_attrs(e), self.host, self.act, self.unc).active
                    == CfgVal::False
                {
                    return;
                }
                visit::visit_stmt(self, stmt);
            }
            Stmt::Item(item) => {
                let line = item.span().start().line;
                if matches!(item, Item::Impl(_) | Item::Macro(_) | Item::Mod(_)) {
                    self.opaque_impl = true;
                }
                if let Item::Impl(i) = item
                    && let Some((_, tp, _)) = &i.trait_
                {
                    let last = tp
                        .segments
                        .last()
                        .map(|s| s.ident.to_string())
                        .unwrap_or_default();
                    if matches!(last.as_str(), "Drop" | "Deref" | "DerefMut") {
                        self.hazards
                            .push(format!("block_local_impl_{last}:{}:{line}", self.pkg));
                    }
                }
            }
            Stmt::Macro(sm) => {
                if !is_known_std_stmt_macro(&sm.mac) {
                    self.opaque_impl = true;
                }
            }
        }
    }
    fn visit_expr(&mut self, expr: &'ast Expr) {
        if expand_attrs(expr_attrs(expr), self.host, self.act, self.unc).active == CfgVal::False {
            return;
        }
        if let Expr::Macro(em) = expr
            && !is_known_std_stmt_macro(&em.mac)
        {
            self.opaque_impl = true;
        }
        visit::visit_expr(self, expr);
    }
    fn visit_pat(&mut self, pat: &'ast Pat) {
        if matches!(pat, Pat::Macro(_)) {
            self.opaque_impl = true;
        }
        visit::visit_pat(self, pat);
    }
    fn visit_type_macro(&mut self, _: &'ast syn::TypeMacro) {
        self.opaque_impl = true;
    }
}

struct SelfMethodCallFinder {
    calls: Set,
}

impl<'ast> Visit<'ast> for SelfMethodCallFinder {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if let Expr::Path(p) = &*node.receiver
            && p.qself.is_none()
            && p.path.is_ident("self")
        {
            self.calls.insert(node.method.to_string());
        }
        visit::visit_expr_method_call(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*node.func
            && p.qself.is_none()
            && p.path.leading_colon.is_none()
            && p.path.segments.len() == 2
            && p.path.segments[0].ident == "Self"
        {
            self.calls.insert(p.path.segments[1].ident.to_string());
        }
        visit::visit_expr_call(self, node);
    }
}

struct SigTypeVisitor<'a> {
    findings: &'a mut BTreeSet<Finding>,
}

impl<'ast> Visit<'ast> for SigTypeVisitor<'_> {
    fn visit_type(&mut self, t: &'ast Type) {
        let line = t.span().start().line;
        match t {
            Type::TraitObject(_) | Type::ImplTrait(_) | Type::BareFn(_) => {
                self.findings.insert(Finding::new(
                    "dispatch",
                    line,
                    "abstract receiver or function pointer",
                ));
            }
            Type::Path(p) if p.path.is_ident("f32") || p.path.is_ident("f64") => {
                self.findings
                    .insert(Finding::new("float", line, "floating point type"));
            }
            Type::Ptr(_) => {
                self.findings
                    .insert(Finding::new("unsafe", line, "raw pointer"));
            }
            _ => {}
        }
        visit::visit_type(self, t);
    }
}

fn fingerprint_ws_rs_files(
    ws_root: &Path,
    rel_dir: &Path,
    files: &mut Map<String>,
) -> Result<(), String> {
    let mut dirs = vec![rel_dir.to_path_buf()];
    while let Some(dir_rel) = dirs.pop() {
        let abs = ws_root.join(&dir_rel);
        for entry in fs::read_dir(&abs).map_err(|e| format!("{}: {e}", abs.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let child_rel = dir_rel.join(entry.file_name());
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            if kind.is_symlink() {
                return Err(format!("source symlink: {}", child_rel.display()));
            }
            if kind.is_dir() {
                dirs.push(child_rel);
                continue;
            }
            if !kind.is_file() || child_rel.extension().is_none_or(|s| s != "rs") {
                continue;
            }
            let key = norm_rel(&child_rel)?;
            if let std::collections::btree_map::Entry::Vacant(e) = files.entry(key) {
                let bytes = fs::read(ws_root.join(&child_rel))
                    .map_err(|e| format!("{}: {e}", child_rel.display()))?;
                e.insert(hash(bytes));
            }
        }
    }
    Ok(())
}

pub(super) fn resolve_workspace(
    ws: LoadedWorkspace,
) -> Result<(Inventory, ResolutionSummary), String> {
    Resolver::new(ws).finish()
}
