use std::collections::HashMap;

use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{AbiParam, InstBuilder, Value, types};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use cranelift_jit::{JITBuilder, JITModule};
use cranelift_module::{Linkage, Module};
use syn::{BinOp, Block, Expr, FnArg, ItemFn, Lit, Pat, ReturnType, Stmt, Type, UnOp};

/// Cached compiled native function entry in the Cranelift per-function cache.
#[derive(Debug, Clone)]
pub struct CachedFn {
    pub ptr: usize,
}

#[derive(Debug, Clone)]
pub struct CompileOutcome {
    pub entry: CachedFn,
    #[cfg(test)]
    pub cache_hit: bool,
}

/// Supported scalar value types in the Cranelift fast-path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValType {
    I64,
    I32,
    U64,
    Bool,
}

impl ValType {
    fn from_syn(ty: &Type) -> Result<Self, String> {
        if let Type::Path(tp) = ty
            && tp.qself.is_none()
        {
            if tp.path.is_ident("i64") {
                return Ok(Self::I64);
            }
            if tp.path.is_ident("i32") {
                return Ok(Self::I32);
            }
            if tp.path.is_ident("u64") {
                return Ok(Self::U64);
            }
            if tp.path.is_ident("bool") {
                return Ok(Self::Bool);
            }
        }
        Err("cranelift fast-path requires i64, i32, u64, or bool types".into())
    }

    fn clif_type(self) -> types::Type {
        match self {
            Self::I64 | Self::U64 => types::I64,
            Self::I32 => types::I32,
            Self::Bool => types::I8,
        }
    }

    fn is_int(self) -> bool {
        matches!(self, Self::I64 | Self::I32 | Self::U64)
    }

    fn is_signed(self) -> bool {
        matches!(self, Self::I64 | Self::I32)
    }
}

/// Resident per-function memoized Cranelift JIT codegen cache.
pub struct CraneliftCache {
    module: JITModule,
    fb_ctx: FunctionBuilderContext,
    /// Keyed by `(qualified_fn_name, signature_key, body_hash)` so ABI changes never collide.
    entries: HashMap<(String, String, String), CachedFn>,
    pub hits: u64,
    pub misses: u64,
    symbol_seq: u64,
}

impl CraneliftCache {
    pub fn new() -> Result<Self, String> {
        let mut flag_builder = settings::builder();
        flag_builder
            .set("opt_level", "speed")
            .map_err(|e| format!("cranelift flag: {e}"))?;
        flag_builder
            .set("use_colocated_libcalls", "false")
            .map_err(|e| format!("cranelift flag: {e}"))?;
        flag_builder
            .set("is_pic", "false")
            .map_err(|e| format!("cranelift flag: {e}"))?;
        let isa_builder = cranelift_native::builder().map_err(|e| format!("host isa: {e}"))?;
        let isa = isa_builder
            .finish(settings::Flags::new(flag_builder))
            .map_err(|e| format!("finish isa: {e}"))?;
        let builder = JITBuilder::with_isa(isa, cranelift_module::default_libcall_names());
        let module = JITModule::new(builder);

        Ok(Self {
            module,
            fb_ctx: FunctionBuilderContext::new(),
            entries: HashMap::new(),
            hits: 0,
            misses: 0,
            symbol_seq: 0,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Compile or fetch from memoized cache a private Rust function with supported scalar signature.
    pub fn compile_or_get(
        &mut self,
        qual_name: &str,
        body_hash: &str,
        item_fn: &ItemFn,
    ) -> Result<CompileOutcome, String> {
        if crate::test_purity::block_shadows_scalar_primitives(&item_fn.block) {
            return Err("cranelift fast-path rejects shadowed primitive scalar type names".into());
        }
        let (params, ret_ty) = extract_signature(item_fn)?;
        let sig_key = format!(
            "({})->{:?}",
            params
                .iter()
                .map(|(n, t)| format!("{n}:{t:?}"))
                .collect::<Vec<_>>()
                .join(","),
            ret_ty
        );
        let key = (qual_name.to_string(), sig_key, body_hash.to_string());
        if let Some(entry) = self.entries.get(&key).cloned() {
            self.hits += 1;
            return Ok(CompileOutcome {
                entry,
                #[cfg(test)]
                cache_hit: true,
            });
        }

        let mut ctx = self.module.make_context();
        for (_, pty) in &params {
            ctx.func
                .signature
                .params
                .push(AbiParam::new(pty.clif_type()));
        }
        ctx.func
            .signature
            .returns
            .push(AbiParam::new(ret_ty.clif_type()));

        let build_res = {
            let mut builder = FunctionBuilder::new(&mut ctx.func, &mut self.fb_ctx);
            let entry_block = builder.create_block();
            builder.append_block_params_for_function_params(entry_block);
            builder.switch_to_block(entry_block);
            builder.seal_block(entry_block);

            let mut root_scope: HashMap<String, (Variable, ValType)> = HashMap::new();
            let mut next_var = 0u32;
            for (idx, (pname, pty)) in params.iter().enumerate() {
                let var = Variable::from_u32(next_var);
                next_var += 1;
                builder.declare_var(var, pty.clif_type());
                let val = builder.block_params(entry_block)[idx];
                builder.def_var(var, val);
                root_scope.insert(pname.clone(), (var, *pty));
            }

            let lowered = {
                let mut lowerer = Lowerer {
                    builder: &mut builder,
                    scopes: vec![root_scope],
                    next_var: &mut next_var,
                };
                lowerer.lower_block(&item_fn.block, Some(ret_ty))
            };
            match lowered {
                Ok((ret_val, actual_ret_ty)) if actual_ret_ty == ret_ty => {
                    builder.ins().return_(&[ret_val]);
                    builder.finalize();
                    Ok(())
                }
                Ok((_, actual_ret_ty)) => Err(format!(
                    "return type mismatch: expected {ret_ty:?}, got {actual_ret_ty:?}"
                )),
                Err(e) => Err(e),
            }
        };
        if let Err(e) = build_res {
            self.fb_ctx = FunctionBuilderContext::new();
            return Err(e);
        }

        self.symbol_seq += 1;
        let sym_name = format!("carnage_clif_{}_{}", sanitize_sym(qual_name), self.symbol_seq);
        let id = self
            .module
            .declare_function(&sym_name, Linkage::Local, &ctx.func.signature)
            .map_err(|e| format!("declare cranelift fn: {e}"))?;
        self.module
            .define_function(id, &mut ctx)
            .map_err(|e| format!("define cranelift fn: {e}"))?;
        self.module.clear_context(&mut ctx);
        self.module
            .finalize_definitions()
            .map_err(|e| format!("finalize cranelift fn: {e}"))?;

        let ptr = self.module.get_finalized_function(id) as usize;

        let entry = CachedFn { ptr };
        self.misses += 1;
        self.entries.insert(key, entry.clone());

        Ok(CompileOutcome {
            entry,
            #[cfg(test)]
            cache_hit: false,
        })
    }

    /// Invoke a compiled 1-arg `fn(i64) -> i64` natively.
    #[cfg(test)]
    unsafe fn call_i64_1(ptr: usize, a: i64) -> i64 {
        let f: extern "C" fn(i64) -> i64 = unsafe { std::mem::transmute(ptr) };
        f(a)
    }

    /// Invoke a compiled 2-arg `fn(i64, i64) -> i64` natively.
    #[cfg(test)]
    unsafe fn call_i64_2(ptr: usize, a: i64, b: i64) -> i64 {
        let f: extern "C" fn(i64, i64) -> i64 = unsafe { std::mem::transmute(ptr) };
        f(a, b)
    }

    #[cfg(test)]
    unsafe fn call_i32_2(ptr: usize, a: i32, b: i32) -> i32 {
        let f: extern "C" fn(i32, i32) -> i32 = unsafe { std::mem::transmute(ptr) };
        f(a, b)
    }

    #[cfg(test)]
    unsafe fn call_u64_2(ptr: usize, a: u64, b: u64) -> u64 {
        let f: extern "C" fn(u64, u64) -> u64 = unsafe { std::mem::transmute(ptr) };
        f(a, b)
    }

    #[cfg(test)]
    unsafe fn call_i64_to_bool(ptr: usize, a: i64) -> bool {
        let f: extern "C" fn(i64) -> bool = unsafe { std::mem::transmute(ptr) };
        f(a)
    }

    #[cfg(test)]
    unsafe fn call_bool_i32_2(ptr: usize, flag: bool, a: i32, b: i32) -> i32 {
        let f: extern "C" fn(bool, i32, i32) -> i32 = unsafe { std::mem::transmute(ptr) };
        f(flag, a, b)
    }
}

fn sanitize_sym(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn unraw_ident(id: &syn::Ident) -> String {
    let raw = id.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_string()
}

fn is_benign_fn_attr(attr: &syn::Attribute) -> bool {
    let path = attr.path();
    if path.is_ident("doc")
        || path.is_ident("allow")
        || path.is_ident("expect")
        || path.is_ident("warn")
        || path.is_ident("must_use")
        || path.is_ident("cold")
        || path.is_ident("deprecated")
    {
        return true;
    }
    if path.is_ident("inline") {
        return attr
            .parse_args::<syn::Ident>()
            .is_ok_and(|id| id == "never");
    }
    false
}

fn extract_signature(item_fn: &ItemFn) -> Result<(Vec<(String, ValType)>, ValType), String> {
    if item_fn.attrs.iter().any(|a| !is_benign_fn_attr(a)) {
        return Err("cranelift fast-path rejects functions with semantic attributes".into());
    }
    if item_fn.sig.constness.is_some()
        || item_fn.sig.asyncness.is_some()
        || item_fn.sig.unsafety.is_some()
        || item_fn.sig.abi.is_some()
        || item_fn.sig.variadic.is_some()
        || !item_fn.sig.generics.params.is_empty()
        || item_fn.sig.generics.where_clause.is_some()
    {
        return Err(
            "cranelift fast-path rejects const, async, unsafe, extern, variadic, or generic functions"
                .into(),
        );
    }
    let ret_ty = match &item_fn.sig.output {
        ReturnType::Type(_, ty) => ValType::from_syn(ty)?,
        ReturnType::Default => {
            return Err("cranelift fast-path requires an explicit scalar return type".into());
        }
    };
    let mut params = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    for input in &item_fn.sig.inputs {
        match input {
            FnArg::Typed(pat_ty) => {
                if !pat_ty.attrs.is_empty() {
                    return Err("cranelift fast-path rejects attributed params".into());
                }
                let pty = ValType::from_syn(&pat_ty.ty)?;
                if let Pat::Ident(pi) = pat_ty.pat.as_ref() {
                    if !pi.attrs.is_empty() || pi.by_ref.is_some() || pi.subpat.is_some() {
                        return Err(
                            "cranelift fast-path rejects by-ref, attributed, or subpattern params"
                                .into(),
                        );
                    }
                    let name = unraw_ident(&pi.ident);
                    if !seen_names.insert(name.clone()) {
                        return Err(format!("duplicate param name: {name}"));
                    }
                    params.push((name, pty));
                } else {
                    return Err("cranelift fast-path requires simple ident params".into());
                }
            }
            _ => return Err("cranelift fast-path rejects receiver params".into()),
        }
    }
    Ok((params, ret_ty))
}

fn suffix_to_val_type(suffix: &str) -> Result<Option<ValType>, String> {
    match suffix {
        "" => Ok(None),
        "i64" => Ok(Some(ValType::I64)),
        "i32" => Ok(Some(ValType::I32)),
        "u64" => Ok(Some(ValType::U64)),
        other => Err(format!("unsupported integer literal suffix: {other}")),
    }
}

fn is_unsuffixed_int_lit(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(ep) if ep.attrs.is_empty() => is_unsuffixed_int_lit(&ep.expr),
        Expr::Unary(eu) if eu.attrs.is_empty() && matches!(eu.op, UnOp::Neg(_)) => {
            is_unsuffixed_int_lit(&eu.expr)
        }
        Expr::Lit(el) if el.attrs.is_empty() => {
            matches!(&el.lit, Lit::Int(li) if li.suffix().is_empty())
        }
        _ => false,
    }
}

fn fits_val_type(val: i128, ty: ValType) -> Option<i64> {
    match ty {
        ValType::I64 => i64::try_from(val).ok(),
        ValType::I32 => i32::try_from(val).ok().map(i64::from),
        ValType::U64 => u64::try_from(val).ok().map(|u| u as i64),
        ValType::Bool => None,
    }
}

/// Evaluate a pure compile-time integer constant expression (literals, parens, negation,
/// and checked `+`/`-`/`*`) for `ty`, returning `None` if non-constant or on any overflow.
fn eval_const_int_expr(expr: &Expr, ty: ValType) -> Option<i128> {
    if !ty.is_int() {
        return None;
    }
    match expr {
        Expr::Paren(ep) if ep.attrs.is_empty() => eval_const_int_expr(&ep.expr, ty),
        Expr::Lit(el) if el.attrs.is_empty() => match &el.lit {
            Lit::Int(li) => {
                let suff = suffix_to_val_type(li.suffix()).ok()?;
                if let Some(st) = suff
                    && st != ty
                {
                    return None;
                }
                let v = li.base10_parse::<i128>().ok()?;
                fits_val_type(v, ty)?;
                Some(v)
            }
            _ => None,
        },
        Expr::Unary(eu) if eu.attrs.is_empty() && matches!(eu.op, UnOp::Neg(_)) && ty.is_signed() => {
            // Handle `-9223372036854775808i64` / `-2147483648i32` directly before range-checking the positive literal.
            if let Expr::Lit(el) = eu.expr.as_ref()
                && el.attrs.is_empty()
                && let Lit::Int(li) = &el.lit
            {
                let suff = suffix_to_val_type(li.suffix()).ok()?;
                if let Some(st) = suff
                    && st != ty
                {
                    return None;
                }
                let v = li.base10_parse::<i128>().ok()?.checked_neg()?;
                fits_val_type(v, ty)?;
                return Some(v);
            }
            let v = eval_const_int_expr(&eu.expr, ty)?.checked_neg()?;
            fits_val_type(v, ty)?;
            Some(v)
        }
        Expr::Binary(eb) if eb.attrs.is_empty() => {
            let l = eval_const_int_expr(&eb.left, ty)?;
            let r = eval_const_int_expr(&eb.right, ty)?;
            let res = match eb.op {
                BinOp::Add(_) => l.checked_add(r)?,
                BinOp::Sub(_) => l.checked_sub(r)?,
                BinOp::Mul(_) => l.checked_mul(r)?,
                _ => return None,
            };
            fits_val_type(res, ty)?;
            Some(res)
        }
        _ => None,
    }
}

fn eval_const_int_divisor(expr: &Expr, ty: ValType) -> Option<i128> {
    eval_const_int_expr(expr, ty)
}

fn expr_has_attrs(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(e) => !e.attrs.is_empty(),
        Expr::Path(e) => !e.attrs.is_empty(),
        Expr::Paren(e) => !e.attrs.is_empty(),
        Expr::Unary(e) => !e.attrs.is_empty(),
        Expr::Binary(e) => !e.attrs.is_empty(),
        Expr::MethodCall(e) => !e.attrs.is_empty(),
        Expr::If(e) => !e.attrs.is_empty(),
        Expr::Block(e) => !e.attrs.is_empty(),
        _ => false,
    }
}

struct Lowerer<'a, 'b> {
    builder: &'a mut FunctionBuilder<'b>,
    scopes: Vec<HashMap<String, (Variable, ValType)>>,
    next_var: &'a mut u32,
}

impl<'a, 'b> Lowerer<'a, 'b> {
    fn lookup_var(&self, name: &str) -> Option<(Variable, ValType)> {
        for scope in self.scopes.iter().rev() {
            if let Some(&entry) = scope.get(name) {
                return Some(entry);
            }
        }
        None
    }

    fn define_var(&mut self, name: String, val: Value, ty: ValType) {
        let var = Variable::from_u32(*self.next_var);
        *self.next_var += 1;
        self.builder.declare_var(var, ty.clif_type());
        self.builder.def_var(var, val);
        self.scopes
            .last_mut()
            .expect("scope stack non-empty")
            .insert(name, (var, ty));
    }

    fn lower_block(
        &mut self,
        block: &Block,
        expected: Option<ValType>,
    ) -> Result<(Value, ValType), String> {
        self.scopes.push(HashMap::new());
        let res = self.lower_block_body(block, expected);
        self.scopes.pop();
        res
    }

    fn lower_block_body(
        &mut self,
        block: &Block,
        expected: Option<ValType>,
    ) -> Result<(Value, ValType), String> {
        let mut last = None;
        for (idx, stmt) in block.stmts.iter().enumerate() {
            let is_last = idx + 1 == block.stmts.len();
            match stmt {
                Stmt::Local(local) => {
                    if !local.attrs.is_empty() {
                        return Err("attributed let statement unsupported".into());
                    }
                    let (ident, ann_ty) = match &local.pat {
                        Pat::Ident(pi) => {
                            if !pi.attrs.is_empty() || pi.by_ref.is_some() || pi.subpat.is_some() {
                                return Err("unsupported let pattern".into());
                            }
                            (unraw_ident(&pi.ident), None)
                        }
                        Pat::Type(pt) => {
                            if !pt.attrs.is_empty() {
                                return Err("attributed let type pattern unsupported".into());
                            }
                            let ty = ValType::from_syn(&pt.ty)?;
                            match pt.pat.as_ref() {
                                Pat::Ident(pi)
                                    if pi.attrs.is_empty()
                                        && pi.by_ref.is_none()
                                        && pi.subpat.is_none() =>
                                {
                                    (unraw_ident(&pi.ident), Some(ty))
                                }
                                _ => return Err("unsupported let pattern".into()),
                            }
                        }
                        _ => return Err("unsupported let pattern".into()),
                    };
                    let init = local
                        .init
                        .as_ref()
                        .ok_or_else(|| "uninitialized let unsupported".to_string())?;
                    if init.diverge.is_some() {
                        return Err("let-else unsupported".into());
                    }
                    let (val, val_ty) = self.lower_expr(&init.expr, ann_ty)?;
                    if let Some(expected_ty) = ann_ty
                        && val_ty != expected_ty
                    {
                        return Err(format!(
                            "let binding type mismatch: expected {expected_ty:?}, got {val_ty:?}"
                        ));
                    }
                    self.define_var(ident, val, val_ty);
                }
                Stmt::Expr(expr, semi) => {
                    if semi.is_none() {
                        if !is_last {
                            return Err("non-terminal expression without semicolon unsupported".into());
                        }
                        let v = self.lower_expr(expr, expected)?;
                        last = Some(v);
                    } else {
                        let _ = self.lower_expr(expr, None)?;
                    }
                }
                _ => return Err("unsupported statement in cranelift fast-path".into()),
            }
        }
        last.ok_or_else(|| "block must yield a value".into())
    }

    fn lower_int_lit_i128(
        &mut self,
        val: i128,
        suffix_ty: Option<ValType>,
        expected: Option<ValType>,
    ) -> Result<(Value, ValType), String> {
        let ty = match (suffix_ty, expected) {
            (Some(s), Some(e)) if s != e => {
                return Err(format!("literal type mismatch: expected {e:?}, got {s:?}"));
            }
            (Some(s), _) => s,
            (None, Some(ValType::Bool)) => {
                return Err("integer literal cannot have bool type".into());
            }
            (None, Some(e)) => e,
            (None, None) => {
                return Err(
                    "unsuffixed integer literal without explicit type context fails closed".into(),
                );
            }
        };
        let imm = fits_val_type(val, ty)
            .ok_or_else(|| format!("{ty:?} literal out of range: {val}"))?;
        Ok((self.builder.ins().iconst(ty.clif_type(), imm), ty))
    }

    fn lower_expr(
        &mut self,
        expr: &Expr,
        expected: Option<ValType>,
    ) -> Result<(Value, ValType), String> {
        if expr_has_attrs(expr) {
            return Err("attributed expression unsupported in cranelift fast-path".into());
        }
        match expr {
            Expr::Lit(el) => match &el.lit {
                Lit::Int(li) => {
                    let suff = suffix_to_val_type(li.suffix())?;
                    let v: i128 = li.base10_parse().map_err(|e| format!("int lit: {e}"))?;
                    self.lower_int_lit_i128(v, suff, expected)
                }
                Lit::Bool(lb) => {
                    if let Some(exp) = expected
                        && exp != ValType::Bool
                    {
                        return Err(format!("bool literal where {exp:?} expected"));
                    }
                    let v = self
                        .builder
                        .ins()
                        .iconst(types::I8, if lb.value { 1 } else { 0 });
                    Ok((v, ValType::Bool))
                }
                _ => Err("only integer and bool literals supported".into()),
            },
            Expr::Path(ep) => {
                if ep.qself.is_some() {
                    return Err("qualified path unsupported".into());
                }
                if let Some(ident) = ep.path.get_ident() {
                    let name = unraw_ident(ident);
                    let (var, ty) = self
                        .lookup_var(&name)
                        .ok_or_else(|| format!("unknown var: {name}"))?;
                    if let Some(exp) = expected
                        && exp != ty
                    {
                        return Err(format!("var {name} type mismatch: expected {exp:?}, got {ty:?}"));
                    }
                    Ok((self.builder.use_var(var), ty))
                } else {
                    Err("complex path unsupported".into())
                }
            }
            Expr::Paren(ep) => self.lower_expr(&ep.expr, expected),
            Expr::Unary(eu) => match eu.op {
                UnOp::Neg(_) => {
                    if let Expr::Lit(el) = eu.expr.as_ref()
                        && el.attrs.is_empty()
                        && let Lit::Int(li) = &el.lit
                    {
                        let suff = suffix_to_val_type(li.suffix())?;
                        let v: i128 = li.base10_parse().map_err(|e| format!("int lit: {e}"))?;
                        let neg = v
                            .checked_neg()
                            .ok_or_else(|| "negated literal overflow".to_string())?;
                        let (val, ty) = self.lower_int_lit_i128(neg, suff, expected)?;
                        if !ty.is_signed() {
                            return Err("unary negation requires signed integer".into());
                        }
                        return Ok((val, ty));
                    }
                    if let Some(exp) = expected
                        && exp.is_signed()
                        && let Some(val) = eval_const_int_expr(expr, exp)
                    {
                        return self.lower_int_lit_i128(val, Some(exp), Some(exp));
                    }
                    Err("runtime unary negation may overflow in dev profile; failing closed".into())
                }
                UnOp::Not(_) => {
                    let (v, ty) = self.lower_expr(&eu.expr, expected)?;
                    match ty {
                        ValType::Bool => Ok((self.builder.ins().bxor_imm(v, 1), ValType::Bool)),
                        ValType::I64 | ValType::I32 | ValType::U64 => {
                            Ok((self.builder.ins().bnot(v), ty))
                        }
                    }
                }
                _ => Err("unsupported unary op".into()),
            },
            Expr::Binary(eb) => self.lower_binary(eb, expected),
            Expr::MethodCall(mc) => {
                if mc.turbofish.is_some() {
                    return Err("turbofish method call unsupported".into());
                }
                let method = mc.method.to_string();
                if mc.args.len() != 1 {
                    return Err(format!("unsupported method arity: {method}"));
                }
                let (recv, ty) = self.lower_expr(&mc.receiver, expected)?;
                if !ty.is_int() {
                    return Err(format!("method {method} requires integer receiver"));
                }
                let (arg, arg_ty) = self.lower_expr(&mc.args[0], Some(ty))?;
                if arg_ty != ty {
                    return Err(format!(
                        "method {method} argument type mismatch: expected {ty:?}, got {arg_ty:?}"
                    ));
                }
                let res = match method.as_str() {
                    "wrapping_add" => self.builder.ins().iadd(recv, arg),
                    "wrapping_sub" => self.builder.ins().isub(recv, arg),
                    "wrapping_mul" => self.builder.ins().imul(recv, arg),
                    "saturating_add" => self.lower_saturating_add(recv, arg, ty),
                    "saturating_sub" => self.lower_saturating_sub(recv, arg, ty),
                    "saturating_mul" => self.lower_saturating_mul(recv, arg, ty),
                    "max" => {
                        if ty.is_signed() {
                            self.builder.ins().smax(recv, arg)
                        } else {
                            self.builder.ins().umax(recv, arg)
                        }
                    }
                    "min" => {
                        if ty.is_signed() {
                            self.builder.ins().smin(recv, arg)
                        } else {
                            self.builder.ins().umin(recv, arg)
                        }
                    }
                    other => return Err(format!("unsupported method: {other}")),
                };
                Ok((res, ty))
            }
            Expr::If(eif) => {
                let (cond_val, cond_ty) = self.lower_expr(&eif.cond, Some(ValType::Bool))?;
                if cond_ty != ValType::Bool {
                    return Err("if condition must be bool".into());
                }
                let then_blk = self.builder.create_block();
                let else_blk = self.builder.create_block();
                let merge_blk = self.builder.create_block();

                self.builder
                    .ins()
                    .brif(cond_val, then_blk, &[], else_blk, &[]);

                self.builder.switch_to_block(then_blk);
                self.builder.seal_block(then_blk);
                let (then_v, then_ty) = self.lower_block(&eif.then_branch, expected)?;
                if let Some(exp) = expected
                    && then_ty != exp
                {
                    return Err(format!(
                        "if branch type mismatch: expected {exp:?}, got {then_ty:?}"
                    ));
                }
                self.builder
                    .append_block_param(merge_blk, then_ty.clif_type());
                self.builder.ins().jump(merge_blk, &[then_v]);

                self.builder.switch_to_block(else_blk);
                self.builder.seal_block(else_blk);
                let (else_v, else_ty) = match &eif.else_branch {
                    Some((_, eb)) => self.lower_expr(eb, Some(then_ty))?,
                    None => return Err("if without else unsupported".into()),
                };
                if else_ty != then_ty {
                    return Err(format!(
                        "if/else branch type mismatch: {then_ty:?} vs {else_ty:?}"
                    ));
                }
                self.builder.ins().jump(merge_blk, &[else_v]);

                self.builder.switch_to_block(merge_blk);
                self.builder.seal_block(merge_blk);
                Ok((self.builder.block_params(merge_blk)[0], then_ty))
            }
            Expr::Block(eb) => {
                if eb.label.is_some() {
                    return Err("labeled block unsupported".into());
                }
                self.lower_block(&eb.block, expected)
            }
            _ => Err("unsupported expression in cranelift fast-path".into()),
        }
    }

    fn lower_binary(
        &mut self,
        eb: &syn::ExprBinary,
        expected: Option<ValType>,
    ) -> Result<(Value, ValType), String> {
        let is_cmp = matches!(
            eb.op,
            BinOp::Lt(_)
                | BinOp::Le(_)
                | BinOp::Gt(_)
                | BinOp::Ge(_)
                | BinOp::Eq(_)
                | BinOp::Ne(_)
        );

        if is_cmp
            && let Some(exp) = expected
            && exp != ValType::Bool
        {
            return Err(format!("comparison yields bool, expected {exp:?}"));
        }

        // Pure constant `+`/`-`/`*` (e.g. `1 - 0`) folds with exact checked arithmetic.
        if matches!(eb.op, BinOp::Add(_) | BinOp::Sub(_) | BinOp::Mul(_)) {
            if let Some(exp) = expected
                && exp.is_int()
                && let Some(val) = eval_const_int_expr(&Expr::Binary(eb.clone()), exp)
            {
                return self.lower_int_lit_i128(val, Some(exp), Some(exp));
            }
            return Err(
                "unchecked runtime arithmetic may overflow in dev profile; failing closed".into(),
            );
        }

        let operand_expected = if is_cmp { None } else { expected };

        let (lhs, rhs, ty) =
            if is_unsuffixed_int_lit(&eb.left) && !is_unsuffixed_int_lit(&eb.right) {
                let (r, rty) = self.lower_expr(&eb.right, operand_expected)?;
                let (l, lty) = self.lower_expr(&eb.left, Some(rty))?;
                if lty != rty {
                    return Err(format!("binary op type mismatch: {lty:?} vs {rty:?}"));
                }
                (l, r, rty)
            } else {
                let (l, lty) = self.lower_expr(&eb.left, operand_expected)?;
                let (r, rty) = self.lower_expr(&eb.right, Some(lty))?;
                if lty != rty {
                    return Err(format!("binary op type mismatch: {lty:?} vs {rty:?}"));
                }
                (l, r, lty)
            };

        if is_cmp {
            let cc = match (eb.op, ty.is_signed()) {
                (BinOp::Lt(_), true) => IntCC::SignedLessThan,
                (BinOp::Le(_), true) => IntCC::SignedLessThanOrEqual,
                (BinOp::Gt(_), true) => IntCC::SignedGreaterThan,
                (BinOp::Ge(_), true) => IntCC::SignedGreaterThanOrEqual,
                (BinOp::Lt(_), false) => IntCC::UnsignedLessThan,
                (BinOp::Le(_), false) => IntCC::UnsignedLessThanOrEqual,
                (BinOp::Gt(_), false) => IntCC::UnsignedGreaterThan,
                (BinOp::Ge(_), false) => IntCC::UnsignedGreaterThanOrEqual,
                (BinOp::Eq(_), _) => IntCC::Equal,
                (BinOp::Ne(_), _) => IntCC::NotEqual,
                _ => return Err("unsupported comparison op".into()),
            };
            return Ok((self.builder.ins().icmp(cc, lhs, rhs), ValType::Bool));
        }

        match eb.op {
            BinOp::BitXor(_) => Ok((self.builder.ins().bxor(lhs, rhs), ty)),
            BinOp::BitAnd(_) => Ok((self.builder.ins().band(lhs, rhs), ty)),
            BinOp::BitOr(_) => Ok((self.builder.ins().bor(lhs, rhs), ty)),
            BinOp::Div(_) | BinOp::Rem(_) if ty.is_int() => {
                let Some(d) = eval_const_int_divisor(&eb.right, ty) else {
                    return Err(
                        "division/remainder requires proven non-zero constant divisor".into(),
                    );
                };
                if d == 0 {
                    return Err("division/remainder by zero fails closed".into());
                }
                if ty.is_signed() && d == -1 {
                    return Err(
                        "signed division/remainder by -1 fails closed (INT_MIN overflow)".into(),
                    );
                }
                let res = match (eb.op, ty.is_signed()) {
                    (BinOp::Div(_), true) => self.builder.ins().sdiv(lhs, rhs),
                    (BinOp::Div(_), false) => self.builder.ins().udiv(lhs, rhs),
                    (BinOp::Rem(_), true) => self.builder.ins().srem(lhs, rhs),
                    (BinOp::Rem(_), false) => self.builder.ins().urem(lhs, rhs),
                    _ => unreachable!(),
                };
                Ok((res, ty))
            }
            _ => Err("unsupported binary op".into()),
        }
    }

    fn lower_saturating_add(&mut self, a: Value, b: Value, ty: ValType) -> Value {
        match ty {
            ValType::I64 | ValType::I32 => {
                let cty = ty.clif_type();
                let (min_c, max_c) = if ty == ValType::I64 {
                    (i64::MIN, i64::MAX)
                } else {
                    (i32::MIN as i64, i32::MAX as i64)
                };
                let sum = self.builder.ins().iadd(a, b);
                let xor_a = self.builder.ins().bxor(a, sum);
                let xor_b = self.builder.ins().bxor(b, sum);
                let both_diff = self.builder.ins().band(xor_a, xor_b);
                let zero = self.builder.ins().iconst(cty, 0);
                let overflow = self
                    .builder
                    .ins()
                    .icmp(IntCC::SignedLessThan, both_diff, zero);
                let is_neg = self.builder.ins().icmp(IntCC::SignedLessThan, a, zero);
                let min_v = self.builder.ins().iconst(cty, min_c);
                let max_v = self.builder.ins().iconst(cty, max_c);
                let sat = self.builder.ins().select(is_neg, min_v, max_v);
                self.builder.ins().select(overflow, sat, sum)
            }
            ValType::U64 => {
                let sum = self.builder.ins().iadd(a, b);
                let overflow = self.builder.ins().icmp(IntCC::UnsignedLessThan, sum, a);
                let max_v = self.builder.ins().iconst(types::I64, u64::MAX as i64);
                self.builder.ins().select(overflow, max_v, sum)
            }
            ValType::Bool => unreachable!("checked by caller"),
        }
    }

    fn lower_saturating_sub(&mut self, a: Value, b: Value, ty: ValType) -> Value {
        match ty {
            ValType::I64 | ValType::I32 => {
                let cty = ty.clif_type();
                let (min_c, max_c) = if ty == ValType::I64 {
                    (i64::MIN, i64::MAX)
                } else {
                    (i32::MIN as i64, i32::MAX as i64)
                };
                let diff = self.builder.ins().isub(a, b);
                let xor_ab = self.builder.ins().bxor(a, b);
                let xor_ad = self.builder.ins().bxor(a, diff);
                let both_diff = self.builder.ins().band(xor_ab, xor_ad);
                let zero = self.builder.ins().iconst(cty, 0);
                let overflow = self
                    .builder
                    .ins()
                    .icmp(IntCC::SignedLessThan, both_diff, zero);
                let is_neg = self.builder.ins().icmp(IntCC::SignedLessThan, a, zero);
                let min_v = self.builder.ins().iconst(cty, min_c);
                let max_v = self.builder.ins().iconst(cty, max_c);
                let sat = self.builder.ins().select(is_neg, min_v, max_v);
                self.builder.ins().select(overflow, sat, diff)
            }
            ValType::U64 => {
                let diff = self.builder.ins().isub(a, b);
                let underflow = self.builder.ins().icmp(IntCC::UnsignedLessThan, a, b);
                let zero = self.builder.ins().iconst(types::I64, 0);
                self.builder.ins().select(underflow, zero, diff)
            }
            ValType::Bool => unreachable!("checked by caller"),
        }
    }

    fn lower_saturating_mul(&mut self, a: Value, b: Value, ty: ValType) -> Value {
        match ty {
            ValType::I32 => {
                let a64 = self.builder.ins().sextend(types::I64, a);
                let b64 = self.builder.ins().sextend(types::I64, b);
                let prod = self.builder.ins().imul(a64, b64);
                let min_v = self.builder.ins().iconst(types::I64, i32::MIN as i64);
                let max_v = self.builder.ins().iconst(types::I64, i32::MAX as i64);
                let clamped_lo = self.builder.ins().smax(prod, min_v);
                let clamped = self.builder.ins().smin(clamped_lo, max_v);
                self.builder.ins().ireduce(types::I32, clamped)
            }
            ValType::I64 => {
                let lo = self.builder.ins().imul(a, b);
                let hi = self.builder.ins().smulhi(a, b);
                let expected_hi = self.builder.ins().sshr_imm(lo, 63);
                let overflow = self.builder.ins().icmp(IntCC::NotEqual, hi, expected_hi);
                let sign = self.builder.ins().bxor(a, b);
                let zero = self.builder.ins().iconst(types::I64, 0);
                let is_neg = self.builder.ins().icmp(IntCC::SignedLessThan, sign, zero);
                let min_v = self.builder.ins().iconst(types::I64, i64::MIN);
                let max_v = self.builder.ins().iconst(types::I64, i64::MAX);
                let sat = self.builder.ins().select(is_neg, min_v, max_v);
                self.builder.ins().select(overflow, sat, lo)
            }
            ValType::U64 => {
                let lo = self.builder.ins().imul(a, b);
                let hi = self.builder.ins().umulhi(a, b);
                let zero = self.builder.ins().iconst(types::I64, 0);
                let overflow = self.builder.ins().icmp(IntCC::NotEqual, hi, zero);
                let max_v = self.builder.ins().iconst(types::I64, u64::MAX as i64);
                self.builder.ins().select(overflow, max_v, lo)
            }
            ValType::Bool => unreachable!("checked by caller"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_executes_compute_score_inner_and_caches() {
        let mut cache = CraneliftCache::new().unwrap();
        let src = r#"
            fn compute_score_inner(x: i64, y: i64) -> i64 {
                let base = x.wrapping_mul(3).wrapping_add(y.wrapping_mul(2));
                base.wrapping_add(1)
            }
        "#;
        let item_fn: ItemFn = syn::parse_str(src).unwrap();
        let out1 = cache
            .compile_or_get("bench_core::compute_score_inner", "hash_v1", &item_fn)
            .unwrap();
        assert!(!out1.cache_hit);
        let val1 = unsafe { CraneliftCache::call_i64_2(out1.entry.ptr, 10, 5) };
        assert_eq!(val1, 41);

        // Second call with same body hash MUST be a cache hit!
        let out2 = cache
            .compile_or_get("bench_core::compute_score_inner", "hash_v1", &item_fn)
            .unwrap();
        assert!(out2.cache_hit);
        assert_eq!(out2.entry.ptr, out1.entry.ptr);

        // Edited body compiles to new native code with updated result!
        let src2 = r#"
            fn compute_score_inner(x: i64, y: i64) -> i64 {
                let base = x.wrapping_mul(3).wrapping_add(y.wrapping_mul(2));
                base.wrapping_add(10)
            }
        "#;
        let item_fn2: ItemFn = syn::parse_str(src2).unwrap();
        let out3 = cache
            .compile_or_get("bench_core::compute_score_inner", "hash_v2", &item_fn2)
            .unwrap();
        assert!(!out3.cache_hit);
        let val3 = unsafe { CraneliftCache::call_i64_2(out3.entry.ptr, 10, 5) };
        assert_eq!(val3, 50);
    }

    #[test]
    fn compiles_branching_normalize_weight() {
        let mut cache = CraneliftCache::new().unwrap();
        let src = r#"
            fn normalize_weight(raw: i64) -> i64 {
                if raw < 0 {
                    0
                } else if raw > 10_000 {
                    10_000
                } else {
                    raw
                }
            }
        "#;
        let item_fn: ItemFn = syn::parse_str(src).unwrap();
        let out = cache
            .compile_or_get("bench_core::normalize_weight", "h1", &item_fn)
            .unwrap();
        assert_eq!(unsafe { CraneliftCache::call_i64_1(out.entry.ptr, -5) }, 0);
        assert_eq!(unsafe { CraneliftCache::call_i64_1(out.entry.ptr, 42) }, 42);
        assert_eq!(
            unsafe { CraneliftCache::call_i64_1(out.entry.ptr, 99999) },
            10_000
        );
    }

    #[test]
    fn scoped_let_shadowing_does_not_leak_out_of_inner_block() {
        let mut cache = CraneliftCache::new().unwrap();
        let src = r#"
            fn scoped_shadow(x: i64) -> i64 {
                let a = x.wrapping_add(1);
                let inner = {
                    let a = a.wrapping_mul(10);
                    let only_inner = a.wrapping_add(5);
                    only_inner
                };
                // Outer `a` must still be x + 1, not the inner shadowed `a`.
                inner.wrapping_add(a)
            }
        "#;
        let item_fn: ItemFn = syn::parse_str(src).unwrap();
        let out = cache
            .compile_or_get("test::scoped_shadow", "h1", &item_fn)
            .unwrap();
        // x = 2 => outer a = 3, inner a = 30, only_inner = 35, result = 35 + 3 = 38.
        assert_eq!(unsafe { CraneliftCache::call_i64_1(out.entry.ptr, 2) }, 38);

        // Referencing an inner-block binding after the block MUST fail closed.
        let leak_src = r#"
            fn leak_check(x: i64) -> i64 {
                let _y = {
                    let secret = x.wrapping_add(1);
                    secret
                };
                secret
            }
        "#;
        let leak_fn: ItemFn = syn::parse_str(leak_src).unwrap();
        assert!(
            cache
                .compile_or_get("test::leak_check", "h1", &leak_fn)
                .is_err()
        );
    }

    #[test]
    fn saturating_mul_add_sub_saturate_exactly_on_i64_i32_u64() {
        let mut cache = CraneliftCache::new().unwrap();

        let mul_i64: ItemFn =
            syn::parse_str("fn f(a: i64, b: i64) -> i64 { a.saturating_mul(b) }").unwrap();
        let out = cache.compile_or_get("test::smul_i64", "h1", &mul_i64).unwrap();
        for (a, b) in [
            (i64::MAX, 2),
            (i64::MAX, -2),
            (i64::MIN, -1),
            (i64::MIN, 2),
            (i64::MIN, i64::MIN),
            (i64::MAX, 1),
            (i64::MIN, 1),
            (0, i64::MIN),
            (1_000_000_000, 1_000_000_000),
            (-1_000_000_000, 1_000_000_000),
            (7, -6),
        ] {
            assert_eq!(
                unsafe { CraneliftCache::call_i64_2(out.entry.ptr, a, b) },
                a.saturating_mul(b),
                "i64 saturating_mul({a}, {b})"
            );
        }

        let add_i64: ItemFn =
            syn::parse_str("fn f(a: i64, b: i64) -> i64 { a.saturating_add(b) }").unwrap();
        let out = cache.compile_or_get("test::sadd_i64", "h1", &add_i64).unwrap();
        for (a, b) in [
            (i64::MAX, 1),
            (i64::MAX, i64::MAX),
            (i64::MIN, -1),
            (i64::MIN, i64::MIN),
            (i64::MIN, i64::MAX),
            (0, i64::MIN),
            (10, -3),
        ] {
            assert_eq!(
                unsafe { CraneliftCache::call_i64_2(out.entry.ptr, a, b) },
                a.saturating_add(b),
                "i64 saturating_add({a}, {b})"
            );
        }

        let sub_i64: ItemFn =
            syn::parse_str("fn f(a: i64, b: i64) -> i64 { a.saturating_sub(b) }").unwrap();
        let out = cache.compile_or_get("test::ssub_i64", "h1", &sub_i64).unwrap();
        for (a, b) in [
            (i64::MAX, -1),
            (i64::MIN, 1),
            (0, i64::MIN),
            (-1, i64::MIN),
            (i64::MIN, i64::MIN),
            (i64::MIN, i64::MAX),
            (5, 9),
        ] {
            assert_eq!(
                unsafe { CraneliftCache::call_i64_2(out.entry.ptr, a, b) },
                a.saturating_sub(b),
                "i64 saturating_sub({a}, {b})"
            );
        }

        let mul_i32: ItemFn =
            syn::parse_str("fn f(a: i32, b: i32) -> i32 { a.saturating_mul(b) }").unwrap();
        let out = cache.compile_or_get("test::smul_i32", "h1", &mul_i32).unwrap();
        for (a, b) in [
            (i32::MAX, 2),
            (i32::MIN, -1),
            (i32::MIN, 2),
            (50_000, 50_000),
            (-50_000, 50_000),
            (12, -3),
        ] {
            assert_eq!(
                unsafe { CraneliftCache::call_i32_2(out.entry.ptr, a, b) },
                a.saturating_mul(b),
                "i32 saturating_mul({a}, {b})"
            );
        }

        let u64_ops: ItemFn = syn::parse_str(
            "fn f(a: u64, b: u64) -> u64 { a.saturating_mul(b).saturating_sub(1) }",
        )
        .unwrap();
        let out = cache.compile_or_get("test::u64_sat", "h1", &u64_ops).unwrap();
        assert_eq!(
            unsafe { CraneliftCache::call_u64_2(out.entry.ptr, u64::MAX, 2) },
            u64::MAX - 1
        );
        assert_eq!(
            unsafe { CraneliftCache::call_u64_2(out.entry.ptr, 0, 10) },
            0
        );
    }

    #[test]
    fn div_and_rem_fail_closed_unless_proven_safe_constant() {
        let mut cache = CraneliftCache::new().unwrap();

        for (name, src) in [
            ("var_div", "fn f(a: i64, b: i64) -> i64 { a / b }"),
            ("var_rem", "fn f(a: i64, b: i64) -> i64 { a % b }"),
            ("zero_div", "fn f(a: i64) -> i64 { a / 0 }"),
            ("zero_rem", "fn f(a: i64) -> i64 { a % (0) }"),
            ("neg_one_div", "fn f(a: i64) -> i64 { a / -1 }"),
            ("neg_one_rem", "fn f(a: i64) -> i64 { a % -1 }"),
        ] {
            let item_fn: ItemFn = syn::parse_str(src).unwrap();
            assert!(
                cache.compile_or_get(name, "h1", &item_fn).is_err(),
                "{name} must fail closed"
            );
        }

        // Proven non-zero (and != -1 for signed) constant divisors succeed.
        let safe_div: ItemFn =
            syn::parse_str("fn f(a: i64) -> i64 { (a / 3).wrapping_add(a % 3) }").unwrap();
        let out = cache.compile_or_get("safe_div", "h1", &safe_div).unwrap();
        assert_eq!(unsafe { CraneliftCache::call_i64_1(out.entry.ptr, 10) }, 4);
        assert_eq!(
            unsafe { CraneliftCache::call_i64_1(out.entry.ptr, -10) },
            -4
        );
    }

    #[test]
    fn fails_closed_on_unchecked_overflow_ambiguous_literals_and_unsupported_sigs() {
        let mut cache = CraneliftCache::new().unwrap();

        let must_fail = [
            // Runtime unchecked arithmetic can panic in dev profile (`overflow-checks = true`).
            ("unchecked_add", "fn f(a: i64, b: i64) -> i64 { a + b }"),
            ("unchecked_sub", "fn f(a: u64, b: u64) -> u64 { a - b }"),
            ("unchecked_mul", "fn f(a: i32, b: i32) -> i32 { a * b }"),
            ("unchecked_neg", "fn f(a: i64) -> i64 { -a }"),
            // Constant expression that overflows its target type.
            (
                "const_overflow",
                "fn f(a: i64) -> i64 { a.wrapping_add(9223372036854775807 + 1) }",
            ),
            // Unsuffixed literals without explicit type context must never guess `u64`/`i64`
            // where Rust falls back to `i32` or unifies from later usage.
            (
                "ambiguous_u64_lit",
                "fn f(x: u64) -> u64 { if 0.wrapping_sub(1) < 0 { x } else { 0 } }",
            ),
            (
                "ambiguous_let_lit",
                "fn f(x: i64) -> i64 { let y = 1; x.wrapping_add(y) }",
            ),
            // By-ref, unsafe, const, extern, where, semantic attrs, turbofish, labeled blocks.
            ("by_ref_param", "fn f(ref x: i64) -> i64 { *x }"),
            ("by_ref_let", "fn f(x: i64) -> i64 { let ref y = x; x }"),
            ("unsafe_fn", "unsafe fn f(x: i64) -> i64 { x }"),
            ("const_fn", "const fn f(x: i64) -> i64 { x }"),
            ("extern_fn", "extern \"C\" fn f(x: i64) -> i64 { x }"),
            ("where_fn", "fn f(x: i64) -> i64 where i64: Copy { x }"),
            ("cfg_fn", "#[cfg(unix)] fn f(x: i64) -> i64 { x }"),
            ("cfg_let", "fn f(x: i64) -> i64 { #[cfg(unix)] let y: i64 = 1; x }"),
            ("labeled_blk", "fn f(x: i64) -> i64 { 'a: { x } }"),
            ("dup_param", "fn f(x: i64, x: i64) -> i64 { x }"),
        ];
        for (name, src) in must_fail {
            let item_fn: ItemFn = syn::parse_str(src).unwrap();
            assert!(
                cache.compile_or_get(name, "h1", &item_fn).is_err(),
                "{name} must fail closed: {src}"
            );
        }

        // Pure checked constant subexpression (`1 - 0`, used by bench.rs) still compiles.
        let const_fold: ItemFn =
            syn::parse_str("fn f(x: i64) -> i64 { x.wrapping_add(2 - 1) }").unwrap();
        let out = cache.compile_or_get("const_fold", "h1", &const_fold).unwrap();
        assert_eq!(unsafe { CraneliftCache::call_i64_1(out.entry.ptr, 41) }, 42);

        // Raw identifier `r#x` must shadow plain `x` identically to Rust.
        let raw_id: ItemFn =
            syn::parse_str("fn f(x: i64) -> i64 { let r#x: i64 = 2i64; x }").unwrap();
        let out = cache.compile_or_get("raw_id", "h1", &raw_id).unwrap();
        assert_eq!(unsafe { CraneliftCache::call_i64_1(out.entry.ptr, 99) }, 2);
    }

    #[test]
    fn differential_oracle_matches_rust_on_boundary_inputs() {
        let mut cache = CraneliftCache::new().unwrap();
        let src = r#"
            fn oracle_fn(a: i64, b: i64) -> i64 {
                let c = a.wrapping_mul(3).wrapping_sub(b.saturating_add(7));
                let d = (a / 3).wrapping_add(b % -5);
                if (c ^ d) < 0 {
                    c.max(d).saturating_mul(2)
                } else {
                    c.min(d).wrapping_add(!b)
                }
            }
        "#;
        let rust_ref = |a: i64, b: i64| -> i64 {
            let c = a.wrapping_mul(3).wrapping_sub(b.saturating_add(7));
            let d = (a / 3).wrapping_add(b % -5);
            if (c ^ d) < 0 {
                c.max(d).saturating_mul(2)
            } else {
                c.min(d).wrapping_add(!b)
            }
        };
        let item_fn: ItemFn = syn::parse_str(src).unwrap();
        let out = cache.compile_or_get("oracle::i64", "h1", &item_fn).unwrap();
        let edge_vals = [i64::MIN, i64::MIN + 1, -100, -1, 0, 1, 7, 100, i64::MAX - 1, i64::MAX];
        for &a in &edge_vals {
            for &b in &edge_vals {
                let got = unsafe { CraneliftCache::call_i64_2(out.entry.ptr, a, b) };
                assert_eq!(got, rust_ref(a, b), "oracle mismatch for ({a}, {b})");
            }
        }
    }

    #[test]
    fn supports_wrapping_sub_and_i32_u64_bool_patterns() {
        let mut cache = CraneliftCache::new().unwrap();

        let wsub: ItemFn =
            syn::parse_str("fn f(a: i32, b: i32) -> i32 { a.wrapping_sub(b) }").unwrap();
        let out = cache.compile_or_get("test::wsub_i32", "h1", &wsub).unwrap();
        assert_eq!(
            unsafe { CraneliftCache::call_i32_2(out.entry.ptr, i32::MIN, 1) },
            i32::MAX
        );

        let pred: ItemFn = syn::parse_str(
            r#"
            fn is_valid(x: i64) -> bool {
                if x < 0 {
                    false
                } else {
                    x <= 100
                }
            }
        "#,
        )
        .unwrap();
        let out = cache.compile_or_get("test::is_valid", "h1", &pred).unwrap();
        assert!(!unsafe { CraneliftCache::call_i64_to_bool(out.entry.ptr, -1) });
        assert!(unsafe { CraneliftCache::call_i64_to_bool(out.entry.ptr, 0) });
        assert!(unsafe { CraneliftCache::call_i64_to_bool(out.entry.ptr, 100) });
        assert!(!unsafe { CraneliftCache::call_i64_to_bool(out.entry.ptr, 101) });

        let choose: ItemFn = syn::parse_str(
            r#"
            fn choose(flag: bool, a: i32, b: i32) -> i32 {
                if !flag {
                    b.wrapping_sub(1i32)
                } else {
                    a.wrapping_add(1i32)
                }
            }
        "#,
        )
        .unwrap();
        let out = cache.compile_or_get("test::choose", "h1", &choose).unwrap();
        assert_eq!(
            unsafe { CraneliftCache::call_bool_i32_2(out.entry.ptr, true, 10, 20) },
            11
        );
        assert_eq!(
            unsafe { CraneliftCache::call_bool_i32_2(out.entry.ptr, false, 10, 20) },
            19
        );

        let u64_sub: ItemFn = syn::parse_str(
            "fn f(a: u64, b: u64) -> u64 { if a < b { b.wrapping_sub(a) } else { a.wrapping_sub(b) } }",
        )
        .unwrap();
        let out = cache.compile_or_get("test::u64_diff", "h1", &u64_sub).unwrap();
        assert_eq!(
            unsafe { CraneliftCache::call_u64_2(out.entry.ptr, 5, u64::MAX) },
            u64::MAX - 5
        );
    }
}
