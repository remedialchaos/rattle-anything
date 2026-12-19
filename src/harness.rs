//! Static M2 driver generation. Only the emitted program invokes the subject.
use syn::{FnArg, GenericArgument, PathArguments, ReturnType, Signature, Type};

fn scalar(ty: &Type) -> Option<String> {
    let Type::Path(p) = ty else { return None };
    let name = p.path.get_ident()?.to_string();
    match name.as_str() {
        "bool" | "u8" | "u16" | "u32" | "u64" | "u128" | "usize" | "i8" | "i16" | "i32" | "i64"
        | "i128" | "isize" => Some(name),
        _ => None,
    }
}

fn output(ty: &Type) -> Option<String> {
    if let Some(name) = scalar(ty) {
        return Some(name);
    }
    let Type::Path(p) = ty else { return None };
    let last = p.path.segments.last()?;
    let names: Vec<_> = p
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    if p.qself.is_some()
        || !matches!(
            names.join("::").as_str(),
            "Result" | "std::result::Result" | "core::result::Result"
        )
    {
        return None;
    }
    let PathArguments::AngleBracketed(args) = &last.arguments else {
        return None;
    };
    let mut args = args.args.iter();
    let (Some(GenericArgument::Type(ok)), Some(GenericArgument::Type(err)), None) =
        (args.next(), args.next(), args.next())
    else {
        return None;
    };
    Some(format!("Result<{}, {}>", scalar(ok)?, scalar(err)?))
}

fn argument(ty: &Type) -> Result<String, String> {
    if let Type::Reference(r) = ty
        && r.mutability.is_none()
        && r.lifetime.is_none()
        && let Type::Slice(s) = &*r.elem
        && scalar(&s.elem).as_deref() == Some("u8")
    {
        return Ok("&[u8]".into());
    }
    scalar(ty).ok_or_else(|| "expected integer, bool or &[u8] argument".into())
}

// A sentinel larger than the exhaustive budget forces sampling without needing
// to know the target pointer width or represent the full u128 domain size.
fn radix(name: &str) -> u64 {
    match name {
        "bool" => 2,
        "u8" | "i8" => 256,
        "u16" | "i16" => 65536,
        _ => 65537,
    }
}

fn sample(name: &str) -> String {
    match name {
        "bool" => {
            "match index { 0 | 2 => false, 1 | 3 | 4 => true, _ => next(&mut state) & 1 != 0 }"
                .into()
        }
        "&[u8]" => "&match index {
            0 => vec![], 1 => vec![255; 64], 2 => vec![0], 3 => vec![255], 4 => vec![0; 64],
            _ => (0..next(&mut state) % 65).map(|_| next(&mut state) as u8).collect(),
        }"
        .into(),
        _ => format!(
            "match index {{
            0 => {name}::MIN, 1 => {name}::MAX, 2 => 0, 3 => 1, 4 => {name}::MAX - 1,
            _ => ((u128::from(next(&mut state)) << 64) | u128::from(next(&mut state))) as {name},
        }}"
        ),
    }
}

pub fn signature_types(sig: &Signature) -> Result<(Vec<String>, String), String> {
    if sig.asyncness.is_some()
        || sig.unsafety.is_some()
        || sig.abi.is_some()
        || sig.variadic.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
    {
        return Err("expected safe synchronous non-generic Rust function".into());
    }
    let ret = match &sig.output {
        ReturnType::Type(_, ty) => output(ty),
        _ => None,
    }
    .ok_or("expected scalar or Result<scalar, scalar> output")?;
    let types = sig
        .inputs
        .iter()
        .map(|arg| match arg {
            FnArg::Typed(t) if t.attrs.is_empty() => argument(&t.ty),
            _ => Err("receiver or attributed parameter is unsupported".into()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((types, ret))
}

pub enum Batch {
    Public(u64),
    Holdout { digest: String, seed: u64 },
}

impl Batch {
    /// Bind a fresh sample to already selected bytes. No candidate is executed.
    pub fn after_freeze(path: &std::path::Path) -> Result<Self, String> {
        use sha2::{Digest, Sha256};
        use std::{
            fs::{File, symlink_metadata},
            io::{self, Read},
        };
        let meta = symlink_metadata(path).map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.len() == 0 {
            return Err("expected a nonempty frozen regular file".into());
        }
        let mut file = File::open(path).map_err(|e| e.to_string())?;
        let mut hash = Sha256::new();
        let size = io::copy(&mut file, &mut hash).map_err(|e| e.to_string())?;
        if size != meta.len() {
            return Err("frozen artifact changed".into());
        }
        let digest = format!("{:x}", hash.finalize());
        let mut bytes = [0; 8];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|e| e.to_string())?;
        Ok(Self::Holdout {
            digest,
            seed: u64::from_le_bytes(bytes),
        })
    }
}

/// Emit a Rust 2024 binary. Compile both crates with overflow checks and unwind.
pub fn generate(sig: &Signature, path: &str, batch: Batch) -> Result<String, String> {
    let path = syn::parse_str::<syn::Path>(path).map_err(|_| "invalid function path")?;
    if path.segments.iter().any(|s| !s.arguments.is_empty())
        || !path.segments.last().is_some_and(|s| s.ident == sig.ident)
    {
        return Err("expected plain path to selected function".into());
    }
    let path = path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::");
    let (types, ret) = signature_types(sig)?;
    let size = types.iter().fold(1u64, |n, ty| n.saturating_mul(radix(ty)));
    let exhaustive = size <= 65536;
    let (start, count, seed_code) = match batch {
        Batch::Public(seed) => (
            0,
            if exhaustive { size } else { 5 + 128 },
            format!(
                r#"let mut seeds = std::env::args().skip(1);
    let seed = seeds.next().map_or({seed}u64, |s| s.parse().expect("expected decimal u64"));
    assert!(seeds.next().is_none(), "expected at most one seed");"#
            ),
        ),
        Batch::Holdout { .. } if exhaustive => return Err("domain is already exhaustive".into()),
        Batch::Holdout { digest, seed } => (
            5,
            5 + 32,
            format!(
                r#"// Private holdout for candidate SHA-256 {digest}
    assert_eq!(std::env::args().len(), 1, "holdout does not accept a seed override");
    let seed = {seed}u64;"#
            ),
        ),
    };
    let mut bindings = String::new();
    let mut args = String::new();
    let mut stride = 1;
    for (i, ty) in types.iter().enumerate() {
        let value = if exhaustive {
            let base = radix(ty);
            let digit = format!("(index / {stride}) % {base}");
            stride *= base;
            if ty == "bool" {
                format!("{digit} != 0")
            } else {
                format!("({digit}) as {ty}")
            }
        } else {
            sample(ty)
        };
        bindings.push_str(&format!("        let a{i}: {ty} = {value};\n"));
        args.push_str(&format!("a{i}, "));
    }
    let rng = if exhaustive { "" } else { RNG };
    let state = if exhaustive {
        ""
    } else {
        "let mut state = seed;"
    };
    let tuple = match types.len() {
        0 => "()".into(),
        1 => "({:?},)".into(),
        n => format!("({})", vec!["{:?}"; n].join(", ")),
    };
    Ok(format!(
        r#"// M2 v1: compile driver AND subject with -C overflow-checks=yes -C panic=unwind.
#[cfg(not(panic = "unwind"))]
compile_error!("runner requires unwinding");
{rng}
fn main() {{
    {seed_code}
    std::panic::set_hook(Box::new(|_| {{}}));
    {state}
    for index in {start}u64..{count} {{
{bindings}        let outcome = std::panic::catch_unwind(|| -> {ret} {{ {path}({args}) }});
        let value = match outcome {{
            Ok(v) => format!("{{v:?}}"),
            Err(_) => "Panic".to_owned(),
        }};
        println!("{{seed}}:{{index}}\t{tuple}\t{{value}}", {args});
    }}
}}
"#
    ))
}

// SplitMix64, with explicit modular arithmetic even in checked builds.
const RNG: &str = r#"
fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_signatures_outside_the_driver_contract() {
        for text in [
            "unsafe fn f() -> bool",
            "async fn f() -> u8",
            "fn f<T>(x: T) -> i64",
            "fn f(&self) -> u16",
            "fn f(x: &mut [u8]) -> bool",
            "fn f(x: &[i8]) -> bool",
            "fn f() -> Result<bool, String>",
            "fn f()",
        ] {
            let sig = syn::parse_str(text).unwrap();
            assert!(
                generate(&sig, "subject::f", Batch::Public(0)).is_err(),
                "{text}"
            );
        }
    }
}
