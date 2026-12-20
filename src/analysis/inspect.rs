use super::*;
use quote::ToTokens;
use syn::{
    BinOp, Expr, Type,
    spanned::Spanned,
    visit::{self, Visit},
};

#[derive(Default)]
pub(super) struct Calls {
    module: String,
    locals: Set,
    bare_pat_idents: BTreeSet<(String, usize)>,
    names: BTreeSet<(String, usize)>,
    local_import: bool,
}
struct Visitor<'a> {
    unit: &'a mut Unit,
    calls: Calls,
}
impl Visitor<'_> {
    fn note(&mut self, rule: &str, node: &impl Spanned, evidence: impl Into<String>) {
        self.unit
            .findings
            .insert(Finding::new(rule, node.span().start().line, evidence));
    }
    fn path(&mut self, p: &syn::ExprPath) {
        let name = p
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if p.qself.is_some() || p.path.leading_colon.is_some() {
            self.note("unresolved", p, name);
            return;
        }
        self.calls.names.insert((name, p.span().start().line));
    }
}

impl<'ast> Visit<'ast> for Visitor<'_> {
    fn visit_pat_ident(&mut self, i: &'ast syn::PatIdent) {
        if i.by_ref.is_none() && i.mutability.is_none() && i.subpat.is_none() {
            self.calls
                .bare_pat_idents
                .insert((i.ident.to_string(), i.span().start().line));
        }
        self.calls.locals.insert(i.ident.to_string());
        visit::visit_pat_ident(self, i);
    }
    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*c.func {
            self.path(p);
            visit::visit_expr_path(self, p);
        } else {
            self.note("dispatch", c, "indirect function value");
            self.visit_expr(&c.func);
        }
        for arg in &c.args {
            self.visit_expr(arg)
        }
    }
    fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
        // A reference to a function can escape without call syntax.
        if p.path
            .get_ident()
            .is_none_or(|i| !self.calls.locals.contains(&i.to_string()))
        {
            self.path(p)
        }
        visit::visit_expr_path(self, p);
    }
    fn visit_expr_method_call(&mut self, c: &'ast syn::ExprMethodCall) {
        self.note(
            "dispatch",
            c,
            format!("receiver of .{}() not inferred", c.method),
        );
        visit::visit_expr_method_call(self, c);
    }
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        let name = m.path.to_token_stream().to_string();
        if matches!(
            m.path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .as_deref(),
            Some("print" | "println" | "eprint" | "eprintln" | "dbg")
        ) {
            self.note("io", m, format!("{name}!"));
        }
        self.note("macro", m, format!("{name}!"));
    }
    fn visit_attribute(&mut self, a: &'ast syn::Attribute) {
        let name = a.path().to_token_stream().to_string();
        match name.as_str() {
            "test" | "inline" | "must_use" | "allow" | "expect" | "warn" | "deny" | "forbid"
            | "doc" | "cold" | "deprecated" | "should_panic" | "ignore" => {}
            "cfg" | "cfg_attr" => self.note("cfg", a, a.to_token_stream().to_string()),
            _ => self.note("macro", a, format!("unresolved attribute {name}")),
        }
    }
    fn visit_type(&mut self, t: &'ast Type) {
        match t {
            Type::TraitObject(_) | Type::ImplTrait(_) | Type::BareFn(_) => {
                self.note("dispatch", t, "abstract receiver or function pointer")
            }
            Type::Path(p) if p.path.is_ident("f32") || p.path.is_ident("f64") => {
                self.note("float", t, "floating point type")
            }
            Type::Ptr(_) => self.note("unsafe", t, "raw pointer"),
            _ => {}
        }
        visit::visit_type(self, t)
    }
    fn visit_item(&mut self, i: &'ast syn::Item) {
        self.note("unresolved", i, "block-local item or import");
        // An inner use can shadow a same-named item in the surrounding module.
        if matches!(i, syn::Item::Use(_) | syn::Item::Mod(_)) {
            self.calls.local_import = true;
        }
        if let syn::Item::Fn(f) = i {
            self.calls.locals.insert(f.sig.ident.to_string());
        }
    }
    fn visit_expr(&mut self, e: &'ast Expr) {
        match e {
            Expr::Unsafe(_) => self.note("unsafe", e, "unsafe block"),
            Expr::Async(_) | Expr::Await(_) => self.note("async", e, "async block or suspension"),
            Expr::Index(_) | Expr::Cast(_) => self.note("numeric", e, "index or cast"),
            Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_)) => {
                self.note("numeric", e, "negation")
            }
            Expr::Binary(b)
                if !matches!(
                    b.op,
                    BinOp::Eq(_)
                        | BinOp::Ne(_)
                        | BinOp::Lt(_)
                        | BinOp::Gt(_)
                        | BinOp::Le(_)
                        | BinOp::Ge(_)
                        | BinOp::And(_)
                        | BinOp::Or(_)
                        | BinOp::BitAnd(_)
                        | BinOp::BitOr(_)
                        | BinOp::BitXor(_)
                ) =>
            {
                self.note("numeric", e, b.op.to_token_stream().to_string())
            }
            Expr::Lit(l) if matches!(l.lit, syn::Lit::Float(_)) => {
                self.note("float", e, "float literal")
            }
            _ => {}
        }
        visit::visit_expr(self, e)
    }
}

pub(super) fn inspect(
    unit: &mut Unit,
    module: &str,
    sig: &syn::Signature,
    attrs: &[syn::Attribute],
    body: Option<&syn::Block>,
) -> Calls {
    let mut v = Visitor {
        unit,
        calls: Calls {
            module: module.into(),
            ..Default::default()
        },
    };
    if sig.unsafety.is_some() {
        v.note("unsafe", sig, "unsafe function")
    }
    if sig.asyncness.is_some() {
        v.note("async", sig, "async function")
    }
    if sig.abi.is_some() {
        v.note("foreign", sig, "extern ABI")
    }
    if v.unit.conditional {
        v.note("cfg", sig, "conditional definition or module")
    }
    if v.unit.kind != "function" {
        v.note("dispatch", sig, "method or trait item")
    }
    if let Err(msg) = crate::harness::signature_types(sig) {
        v.note("shape", sig, msg)
    }
    for a in attrs {
        v.visit_attribute(a)
    }
    v.visit_signature(sig);
    if let Some(body) = body {
        v.visit_block(body)
    }
    v.calls
}

pub(super) fn qualify(
    package: &str,
    module: &str,
    name: &str,
    imports: &Map<Map<String>>,
) -> Option<String> {
    let (first, rest) = name.split_once("::").unwrap_or((name, ""));
    let import = imports.get(module).and_then(|m| m.get(first));
    let path = match import {
        Some(s) if s.is_empty() => return None,
        Some(s) if !rest.is_empty() => format!("{s}::{rest}"),
        Some(s) => s.clone(),
        None => name.to_owned(),
    };
    let mut parts = path.split("::").peekable();
    let mut base = match *parts.peek()? {
        "crate" => {
            parts.next();
            package
        }
        "self" => {
            parts.next();
            module
        }
        "super" => module,
        _ if import.is_some() => package,
        _ => module,
    };
    while parts.peek() == Some(&"super") {
        parts.next();
        base = base.rsplit_once("::")?.0;
    }
    Some(format!("{base}::{}", parts.collect::<Vec<_>>().join("::")))
}

fn is_prelude_constructor(name: &str) -> bool {
    matches!(
        name,
        "Ok" | "Err"
            | "Some"
            | "None"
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
    )
}

fn is_primitive_type(ty: &Type) -> bool {
    let Type::Path(p) = ty else {
        return false;
    };
    if p.qself.is_some() || p.path.leading_colon.is_some() {
        return false;
    }
    p.path.get_ident().is_some_and(|id| {
        matches!(
            id.to_string().as_str(),
            "bool"
                | "char"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "f32"
                | "f64"
        )
    })
}

pub(super) fn is_pure_literal_expr(
    expr: &Expr,
    package: &str,
    module: &str,
    imports: &Map<Map<String>>,
    pure_consts: &Set,
    const_params: &Set,
) -> bool {
    match expr {
        Expr::Lit(_) => true,
        Expr::Paren(p) => {
            is_pure_literal_expr(&p.expr, package, module, imports, pure_consts, const_params)
        }
        Expr::Group(g) => {
            is_pure_literal_expr(&g.expr, package, module, imports, pure_consts, const_params)
        }
        Expr::Block(b) if b.label.is_none() && b.attrs.is_empty() && b.block.stmts.len() == 1 => {
            matches!(
                &b.block.stmts[0],
                syn::Stmt::Expr(inner, None)
                    if is_pure_literal_expr(inner, package, module, imports, pure_consts, const_params)
            )
        }
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Neg(_) | syn::UnOp::Not(_)) => {
            is_pure_literal_expr(&u.expr, package, module, imports, pure_consts, const_params)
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
            is_pure_literal_expr(&b.left, package, module, imports, pure_consts, const_params)
                && is_pure_literal_expr(
                    &b.right,
                    package,
                    module,
                    imports,
                    pure_consts,
                    const_params,
                )
        }
        Expr::Cast(c) if is_primitive_type(&c.ty) => {
            is_pure_literal_expr(&c.expr, package, module, imports, pure_consts, const_params)
        }
        Expr::Tuple(t) => t
            .elems
            .iter()
            .all(|e| is_pure_literal_expr(e, package, module, imports, pure_consts, const_params)),
        Expr::Array(a) => a
            .elems
            .iter()
            .all(|e| is_pure_literal_expr(e, package, module, imports, pure_consts, const_params)),
        Expr::Repeat(r) => {
            is_pure_literal_expr(&r.expr, package, module, imports, pure_consts, const_params)
                && is_pure_literal_expr(&r.len, package, module, imports, pure_consts, const_params)
        }
        Expr::Path(p)
            if p.qself.is_none()
                && p.path.leading_colon.is_none()
                && p.path
                    .segments
                    .iter()
                    .all(|s| matches!(s.arguments, syn::PathArguments::None)) =>
        {
            if let Some(ident) = p.path.get_ident()
                && const_params.contains(&ident.to_string())
            {
                return true;
            }
            let name = p
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            qualify(package, module, &name, imports)
                .is_some_and(|target| pure_consts.contains(&target))
        }
        _ => false,
    }
}

pub(super) struct NonFnTypeCollector {
    pub(super) exprs: Vec<(usize, Expr, &'static str)>,
    pub(super) macros: Vec<(usize, String)>,
}

impl NonFnTypeCollector {
    pub(super) fn new() -> Self {
        Self {
            exprs: Vec::new(),
            macros: Vec::new(),
        }
    }
}

impl<'ast> Visit<'ast> for NonFnTypeCollector {
    fn visit_type_array(&mut self, a: &'ast syn::TypeArray) {
        self.exprs
            .push((a.len.span().start().line, a.len.clone(), "array length"));
        self.visit_type(&a.elem);
    }
    fn visit_generic_argument(&mut self, arg: &'ast syn::GenericArgument) {
        match arg {
            syn::GenericArgument::Const(expr) => {
                self.exprs.push((
                    expr.span().start().line,
                    expr.clone(),
                    "const generic argument",
                ));
            }
            syn::GenericArgument::AssocConst(assoc) => {
                self.exprs.push((
                    assoc.value.span().start().line,
                    assoc.value.clone(),
                    "associated const argument",
                ));
                if let Some(g) = &assoc.generics {
                    visit::visit_angle_bracketed_generic_arguments(self, g);
                }
            }
            _ => visit::visit_generic_argument(self, arg),
        }
    }
    fn visit_type_macro(&mut self, m: &'ast syn::TypeMacro) {
        self.macros.push((
            m.span().start().line,
            format!("{}!", m.mac.path.to_token_stream()),
        ));
    }
    fn visit_const_param(&mut self, p: &'ast syn::ConstParam) {
        self.visit_type(&p.ty);
        if let Some(default) = &p.default {
            self.exprs.push((
                default.span().start().line,
                default.clone(),
                "const generic default",
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve(
    inv: &mut Inventory,
    calls: Map<Calls>,
    imports: &Map<Map<String>>,
    ambiguous: &Set,
    module_items: &Map<Set>,
    module_consts: &Map<Set>,
    pure_consts: &Set,
    opaque_modules: &Set,
    no_implicit_prelude: bool,
) {
    let catalog = catalog::catalog();
    let keys: Set = inv.units.keys().cloned().collect();
    let mut tested = Vec::new();
    for (key, call) in calls {
        let unit = inv.units.get_mut(&key).unwrap();
        if unit.conditional {
            unit.findings.insert(Finding::new(
                "cfg",
                unit.line,
                "conditional or ambiguous definition",
            ));
        }
        let mod_items = module_items.get(&call.module);
        let mod_consts = module_consts.get(&call.module);
        let mod_imports = imports.get(&call.module);
        let mod_opaque = opaque_modules.contains(&call.module);
        for (pat_ident, line) in call.bare_pat_idents {
            if mod_consts.is_some_and(|cs| cs.contains(&pat_ident)) {
                let qual = format!("{}::{pat_ident}", call.module);
                if !pure_consts.contains(&qual) {
                    unit.findings
                        .insert(Finding::new("unresolved", line, pat_ident));
                }
            } else if mod_imports.is_some_and(|im| im.contains_key(&pat_ident)) {
                let target = qualify(&inv.package, &call.module, &pat_ident, imports);
                if !target
                    .as_ref()
                    .is_some_and(|t| pure_consts.contains(t) || keys.contains(t))
                {
                    unit.findings
                        .insert(Finding::new("unresolved", line, pat_ident));
                }
            }
        }
        for (name, line) in call.names {
            let first = name.split("::").next().unwrap();
            let path = qualify(&inv.package, &call.module, &name, imports);
            if let Some(target) = path.filter(|p| {
                keys.contains(p)
                    && !ambiguous.contains(p)
                    && !call.locals.contains(first)
                    && (!call.local_import || matches!(first, "crate" | "super" | "self"))
            }) {
                if unit.test {
                    tested.push((target.clone(), key.clone()));
                }
                unit.dependencies.insert(target);
            } else if is_prelude_constructor(&name)
                && !no_implicit_prelude
                && !call.local_import
                && !mod_opaque
                && !call.locals.contains(first)
                && !mod_items.is_some_and(|items| items.contains(first))
                && !mod_imports.is_some_and(|im| im.contains_key(first))
            {
                // Built-in prelude Option/Result constructors are safe value constructors
                // when guaranteed unshadowed by locals, module items, imports, macros, or
                // #![no_implicit_prelude].
            } else {
                let alias = imports
                    .get(&call.module)
                    .and_then(|m| m.get(first))
                    .map(String::as_str)
                    .unwrap_or(&name);
                if [
                    "std::fs",
                    "std::io",
                    "std::net",
                    "std::env",
                    "std::process",
                    "std::thread",
                    "std::time",
                ]
                .iter()
                .any(|s| alias.starts_with(s))
                {
                    unit.findings.insert(Finding::new("io", line, name.clone()));
                }
                unit.findings.insert(Finding::new("unresolved", line, name));
            }
        }
        if unit.findings.is_empty() {
            unit.findings.insert(Finding::new(
                "direct",
                unit.line,
                "simple signature and no observed blockers",
            ));
        }
        for finding in &unit.findings {
            let severity = catalog[finding.rule.as_str()].severity;
            unit.status = unit.status.max(severity);
            if severity == Status::Unknown {
                inv.incomplete = true;
            }
        }
    }
    for (target, test) in tested {
        inv.units.get_mut(&target).unwrap().tested_by.insert(test);
    }
}
