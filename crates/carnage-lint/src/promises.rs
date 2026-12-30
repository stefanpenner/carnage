//! Workspace promises and metric label checks over in-memory inputs.
use crate::analyze::is_test_attr;
use crate::toml_fields::{split_outside_quotes, string_value};
use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;
use serde::Serialize;
use std::collections::BTreeSet;
use syn::visit::{self, Visit};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PromiseSpec {
    pub id: String,
    pub crates: Vec<String>,
    pub latency: String,
    pub traffic: String,
    pub errors: String,
    pub saturation: String,
}

pub fn parse_workspace_promises(cargo_toml: &str) -> Vec<PromiseSpec> {
    let mut specs = Vec::new();
    let mut active = None;
    let mut in_array = false;
    for raw in cargo_toml.lines() {
        let line = split_outside_quotes(raw, '#').0.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_array = false;
            active = None;
            if let Some(id) = line
                .strip_prefix("[workspace.metadata.carnage.promises.")
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim)
                .filter(|s| !s.is_empty() && split_outside_quotes(s, '.').1.is_none())
            {
                specs.push(PromiseSpec {
                    id: string_value(id).unwrap_or_else(|| id.to_owned()),
                    ..PromiseSpec::default()
                });
                active = specs.last_mut();
            }
            continue;
        }
        let Some(spec) = active.as_deref_mut() else {
            continue;
        };
        if in_array {
            in_array = parse_crates(line, &mut spec.crates);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        let field = match key.trim() {
            "latency" => &mut spec.latency,
            "traffic" => &mut spec.traffic,
            "errors" => &mut spec.errors,
            "saturation" => &mut spec.saturation,
            "crates" => {
                let Some(rest) = value.strip_prefix('[') else {
                    continue;
                };
                in_array = parse_crates(rest, &mut spec.crates);
                continue;
            }
            _ => continue,
        };
        if let Some(text) = string_value(value) {
            *field = text;
        }
    }
    specs
}

fn parse_crates(line: &str, crates: &mut Vec<String>) -> bool {
    let (entries, end) = split_outside_quotes(line, ']');
    let mut rest = Some(entries);
    while let Some(entry) = rest {
        let (name, next) = split_outside_quotes(entry, ',');
        if let Some(name) = string_value(name) {
            crates.push(name);
        }
        rest = next;
    }
    end.is_none()
}

pub fn audit_workspace_promises(
    promises: &[PromiseSpec],
    workspace_crates: &[String],
) -> BTreeSet<String> {
    let mut findings = BTreeSet::new();
    if promises.is_empty() {
        findings.insert("promise workspace::STOP_INST::missing_promises".into());
    } else if promises.len() > 7 {
        findings.insert("promise workspace::too_many_roots".into());
    }
    let workspace: BTreeSet<_> = workspace_crates.iter().collect();
    let mut owned = BTreeSet::new();
    for spec in promises {
        let id = &spec.id;
        for (signal, value) in [
            ("latency", &spec.latency),
            ("traffic", &spec.traffic),
            ("errors", &spec.errors),
            ("saturation", &spec.saturation),
        ] {
            if value.trim().is_empty() {
                findings.insert(format!("promise {id}::STOP_INST::{signal}"));
            }
        }
        if spec.crates.is_empty() {
            findings.insert(format!("promise {id}::empty_crates"));
        }
        for name in &spec.crates {
            if workspace.contains(name) {
                owned.insert(name);
            } else {
                findings.insert(format!("promise {id}::unknown_crate::{name}"));
            }
        }
    }
    for name in workspace.difference(&owned) {
        findings.insert(format!("promise workspace::unowned_crate::{name}"));
    }
    findings
}

#[derive(Default)]
struct MetricReferences(bool);

impl<'ast> Visit<'ast> for MetricReferences {
    fn visit_ident(&mut self, id: &'ast syn::Ident) {
        self.0 |= id == "metrics" || id == "prometheus";
    }
}

fn metric_receiver(expr: &syn::Expr) -> bool {
    let mentions_metric = |id: &syn::Ident| {
        let name = id.to_string().to_ascii_lowercase();
        ["counter", "gauge", "histogram", "metric"]
            .iter()
            .any(|word| name.contains(word))
    };
    match expr {
        syn::Expr::Path(p) => p.path.segments.iter().any(|s| mentions_metric(&s.ident)),
        syn::Expr::Call(c) => metric_receiver(&c.func),
        syn::Expr::MethodCall(m) => mentions_metric(&m.method) || metric_receiver(&m.receiver),
        syn::Expr::Field(f) => {
            matches!(&f.member, syn::Member::Named(id) if mentions_metric(id))
                || metric_receiver(&f.base)
        }
        syn::Expr::Paren(p) => metric_receiver(&p.expr),
        syn::Expr::Reference(r) => metric_receiver(&r.expr),
        syn::Expr::Try(t) => metric_receiver(&t.expr),
        syn::Expr::Await(a) => metric_receiver(&a.base),
        syn::Expr::Macro(m) => m
            .mac
            .path
            .segments
            .iter()
            .any(|s| mentions_metric(&s.ident)),
        _ => false,
    }
}

struct MetricAudit<'a> {
    parsed: &'a syn::File,
    references_metrics: Option<bool>,
    file: &'a str,
    function: String,
    findings: BTreeSet<String>,
}

impl MetricAudit<'_> {
    fn check_key(&mut self, token: &TokenTree) {
        let Ok(key) = syn::parse2::<syn::LitStr>(TokenStream::from(token.clone())) else {
            return;
        };
        let key = key.value();
        if matches!(
            key.as_str(),
            "user"
                | "username"
                | "user_id"
                | "name"
                | "token"
                | "ip"
                | "session_id"
                | "game_id"
                | "email"
                | "path"
                | "url"
                | "request_id"
        ) {
            self.findings.insert(format!(
                "promise {}::{}::high_cardinality_label::{key}",
                self.file, self.function
            ));
        }
    }

    // Macro arguments are opaque to syn. Inspect literal keys in key => value
    // and (key, value) pairs without treating arbitrary values as keys.
    fn labels(&mut self, tokens: TokenStream, positional_keys: bool) {
        let tokens: Vec<_> = tokens.into_iter().collect();
        for (i, token) in tokens.iter().enumerate() {
            let rest = &tokens[i + 1..];
            match token {
                TokenTree::Group(group) => {
                    let stream = group.stream();
                    if group.delimiter() == Delimiter::Parenthesis {
                        let mut pair = stream.clone().into_iter();
                        if let (Some(key @ TokenTree::Literal(_)), Some(TokenTree::Punct(comma))) =
                            (pair.next(), pair.next())
                            && comma.as_char() == ','
                        {
                            self.check_key(&key);
                        }
                    }
                    self.labels(
                        stream,
                        positional_keys && group.delimiter() == Delimiter::Bracket,
                    );
                }
                TokenTree::Ident(id)
                    if id == "format"
                        && matches!(rest, [TokenTree::Punct(p), ..] if p.as_char() == '!') =>
                {
                    self.findings.insert(format!(
                        "promise {}::{}::dynamic_metric_label",
                        self.file, self.function
                    ));
                }
                TokenTree::Literal(_)
                    if positional_keys
                        || matches!(rest, [TokenTree::Punct(eq), TokenTree::Punct(gt), ..]
                        if eq.as_char() == '=' && gt.as_char() == '>') =>
                {
                    self.check_key(token);
                }
                _ => {}
            }
        }
    }

    fn body(&mut self, attrs: &[syn::Attribute], sig: &syn::Signature, block: &syn::Block) {
        if !is_test_attr(attrs) {
            let previous = std::mem::replace(&mut self.function, sig.ident.to_string());
            self.visit_block(block);
            self.function = previous;
        }
    }
}

impl<'ast> Visit<'ast> for MetricAudit<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if !is_test_attr(&item.attrs) {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !is_test_attr(&item.attrs) {
            visit::visit_item_impl(self, item);
        }
    }

    fn visit_item_trait(&mut self, item: &'ast syn::ItemTrait) {
        if !is_test_attr(&item.attrs) {
            visit::visit_item_trait(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.body(&item.attrs, &item.sig, &item.block);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        self.body(&item.attrs, &item.sig, &item.block);
    }

    fn visit_trait_item_fn(&mut self, item: &'ast syn::TraitItemFn) {
        if let Some(block) = &item.default {
            self.body(&item.attrs, &item.sig, block);
        }
    }

    fn visit_stmt_macro(&mut self, stmt: &'ast syn::StmtMacro) {
        if !is_test_attr(&stmt.attrs) {
            self.visit_macro(&stmt.mac);
        }
    }

    fn visit_expr_macro(&mut self, expr: &'ast syn::ExprMacro) {
        if !is_test_attr(&expr.attrs) {
            self.visit_macro(&expr.mac);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let segments = &mac.path.segments;
        if self.function.is_empty()
            || !(segments.iter().any(|s| s.ident == "metrics")
                || segments.last().is_some_and(|s| {
                    matches!(
                        s.ident.to_string().as_str(),
                        "counter" | "gauge" | "histogram" | "increment_counter" | "decrement_gauge"
                    )
                }))
        {
            return;
        }
        // The first argument names the metric.
        let mut args = mac.tokens.clone().into_iter();
        args.find(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ','));
        self.labels(args.collect(), false);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if is_test_attr(&call.attrs) {
            return;
        }
        if !self.function.is_empty()
            && (call.method == "with_label_values"
                || (call.method == "label"
                    && call.args.len() == 2
                    && (metric_receiver(&call.receiver)
                        || *self.references_metrics.get_or_insert_with(|| {
                            let mut refs = MetricReferences::default();
                            refs.visit_file(self.parsed);
                            refs.0
                        }))))
        {
            for (i, arg) in call.args.iter().enumerate() {
                self.labels(arg.to_token_stream(), i == 0);
            }
        }
        visit::visit_expr_method_call(self, call);
    }
}

pub fn audit_metric_labels_file(rel_file: &str, parsed: &syn::File) -> BTreeSet<String> {
    let mut audit = MetricAudit {
        parsed,
        references_metrics: None,
        file: rel_file,
        function: String::new(),
        findings: BTreeSet::new(),
    };
    if !is_test_attr(&parsed.attrs) {
        audit.visit_file(parsed);
    }
    audit.findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_dotted_id_is_one_key() {
        let specs = parse_workspace_promises(
            r#"[workspace.metadata.carnage.promises."api.v1"]
crates = ["api"]"#,
        );
        assert_eq!(specs[0].id, "api.v1");
        assert_eq!(specs[0].crates, ["api"]);
    }

    #[test]
    fn valid_tree_preserves_quoted_comments_and_ignores_other_tables() {
        let specs = parse_workspace_promises(
            r#"
[workspace.metadata.carnage.promises.check] # first
crates = [
    'core', # ] "fake"
    "cli",
]
latency = "p99 #1 \"cold\" < 5 ms" # ignored
traffic = '10 #/s'
errors = "0"
saturation = '2 cores'
[workspace.metadata.carnage.promises.check.extra]
errors = ""
[package.metadata.carnage.promises.skip]
crates = ["fake"]
[workspace.metadata.carnage.promises.run]
crates = ['runner']
latency = '1ms'
traffic = '5/s'
errors = '0'
saturation = '50%'
"#,
        );
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].id, "check");
        assert_eq!(specs[0].latency, "p99 #1 \"cold\" < 5 ms");
        assert_eq!(specs[0].traffic, "10 #/s");
        assert!(
            audit_workspace_promises(&specs, &["core".into(), "cli".into(), "runner".into()])
                .is_empty()
        );
    }

    #[test]
    fn root_limits() {
        assert_eq!(
            audit_workspace_promises(&[], &[]),
            BTreeSet::from(["promise workspace::STOP_INST::missing_promises".into()])
        );
        let specs: Vec<_> = (0..8)
            .map(|i| PromiseSpec {
                id: i.to_string(),
                crates: vec!["api".into()],
                latency: "1ms".into(),
                traffic: "1/s".into(),
                errors: "0".into(),
                saturation: "1".into(),
            })
            .collect();
        let names = ["api".into()];
        assert!(audit_workspace_promises(&specs[..7], &names).is_empty());
        assert_eq!(
            audit_workspace_promises(&specs, &names),
            BTreeSet::from(["promise workspace::too_many_roots".into()])
        );
    }

    #[test]
    fn blank_signals_and_incomplete_ownership() {
        let specs = parse_workspace_promises(
            "[workspace.metadata.carnage.promises.api]\ncrates=['fake']\nerrors='   '",
        );
        let mut keys = audit_workspace_promises(&specs, &["actual".into()]);
        for signal in ["latency", "traffic", "errors", "saturation"] {
            assert!(keys.remove(&format!("promise api::STOP_INST::{signal}")));
        }
        assert_eq!(
            keys,
            BTreeSet::from([
                "promise api::unknown_crate::fake".into(),
                "promise workspace::unowned_crate::actual".into()
            ])
        );
        assert!(
            audit_workspace_promises(&[PromiseSpec::default()], &[])
                .contains("promise ::empty_crates")
        );
    }

    fn metrics(src: &str) -> BTreeSet<String> {
        audit_metric_labels_file("lib.rs", &syn::parse_file(src).unwrap())
    }

    #[test]
    fn metric_keys_and_nested_dynamic_labels() {
        let keys = metrics(
            r#"
            impl Api {
                fn emit(&self) {
                    counter!("hits", "user" => id, "username" => id);
                    gauge!("size", "user_id" => id, "name" => id);
                    histogram!("time", "token" => id, "ip" => id);
                    increment_counter!("count", "session_id" => id);
                    decrement_gauge!("count", "game_id" => id);
                    metrics::record!("request", &[("email", id), ("path", id)]);
                    m.label("url", id).label("request_id", id);
                    m.with_label_values(&[&format!("{id}")]);
                }
            }
            fn label() { metrics::counter!("hits", "kind" => format!("{id}")); }
        "#,
        );
        let mut expected: BTreeSet<_> = [
            "user",
            "username",
            "user_id",
            "name",
            "token",
            "ip",
            "session_id",
            "game_id",
            "email",
            "path",
            "url",
            "request_id",
        ]
        .map(|key| format!("promise lib.rs::emit::high_cardinality_label::{key}"))
        .into();
        expected.insert("promise lib.rs::emit::dynamic_metric_label".into());
        expected.insert("promise lib.rs::label::dynamic_metric_label".into());
        assert_eq!(keys, expected);
    }

    #[test]
    fn bounded_values_and_test_code_are_excluded() {
        assert!(
            metrics(
                r#"
            #[cfg(test)] mod cases { fn test() { gauge!("size", "name" => id); } }
            #[cfg(test)] fn helper() { m.label("user", id); }
            #[cfg(test)] impl Api { fn test() { m.label("user", id); } }
            fn bounded() {
                #[cfg(test)] counter!("test", "user" => id);
                metrics::counter!("user", "role" => "user");
                metrics::counter!("hits", &[("role", "user")]);
                m.label("kind", "name").with_label_values(&["ok"]);
                ui_gauge.label(format!("{pct}%"));
                unrelated!("user" => format!("{id}"));
                histogram!(format!("metric_{n}"), "code" => "ok");
            }
        "#
            )
            .is_empty()
        );
    }

    #[test]
    fn labels_need_metric_context() {
        for (receiver, suffix, count) in [
            ("workspace", "", 0),
            ("workspace", "use metrics::Counter;", 1),
            ("m", "use prometheus::Registry;", 1),
            ("self.request_counter", "", 1),
            ("registry.gauge().clone()", "", 1),
            ("Histogram::new()", "", 1),
            ("my_metric", "", 1),
        ] {
            let src =
                format!(r#"fn f() {{ {receiver}.label("name", format!("{{id}}")); }} {suffix}"#);
            assert_eq!(metrics(&src).len(), count * 2, "{src}");
        }
    }

    #[test]
    fn explicit_metrics_need_no_import() {
        let keys = metrics(
            r#"fn emit() {
            counter!("hits","name" => id);
            gauge!("size","email" => id);
            histogram!("time","token" => id);
            m.with_label_values(&[&format!("{id}")]);
        }"#,
        );
        assert_eq!(keys.len(), 4);
    }
}
