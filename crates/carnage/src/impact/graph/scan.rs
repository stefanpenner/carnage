//! Sound AST boundary scanners for `impact::graph`: hidden nested `impl` detection
//! (inside blocks, expressions, const/fn/type array lengths, and macro arguments) and
//! non-ASCII identifier detection (`#![forbid(unsafe_code)]`).
#![forbid(unsafe_code)]

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::Visit;
use syn::{File, ItemImpl};

struct FileHiddenImplFinder {
    in_expr_or_block: bool,
    hit_line: Option<usize>,
}

fn token_stream_has_impl_kw(stream: TokenStream) -> Option<usize> {
    for tt in stream {
        match tt {
            TokenTree::Ident(id) if id == "impl" => return Some(id.span().start().line),
            TokenTree::Group(g) => {
                if let Some(line) = token_stream_has_impl_kw(g.stream()) {
                    return Some(line);
                }
            }
            _ => {}
        }
    }
    None
}

impl<'ast> Visit<'ast> for FileHiddenImplFinder {
    fn visit_block(&mut self, node: &'ast syn::Block) {
        if self.hit_line.is_some() {
            return;
        }
        let prev = self.in_expr_or_block;
        self.in_expr_or_block = true;
        syn::visit::visit_block(self, node);
        self.in_expr_or_block = prev;
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        if self.hit_line.is_some() {
            return;
        }
        let prev = self.in_expr_or_block;
        self.in_expr_or_block = true;
        syn::visit::visit_expr(self, node);
        self.in_expr_or_block = prev;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if self.hit_line.is_some() {
            return;
        }
        if self.in_expr_or_block {
            self.hit_line = Some(node.impl_token.span.start().line);
            return;
        }
        syn::visit::visit_item_impl(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if self.hit_line.is_some() {
            return;
        }
        // `macro_rules!` definitions are handled separately by `macro_body_is_opaque`.
        if node.ident.is_some() {
            return;
        }
        if let Some(line) = token_stream_has_impl_kw(node.mac.tokens.clone()) {
            self.hit_line = Some(line);
        }
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if self.hit_line.is_some() {
            return;
        }
        // Catch `impl` inside macro invocations in ANY position (expr, stmt, or type alias `type T = arr!({ impl S ... })`).
        if let Some(line) = token_stream_has_impl_kw(node.tokens.clone()) {
            self.hit_line = Some(line);
            return;
        }
        syn::visit::visit_macro(self, node);
    }
}

pub(super) fn file_has_hidden_nested_impl(file: &File) -> Option<usize> {
    let mut f = FileHiddenImplFinder {
        in_expr_or_block: false,
        hit_line: None,
    };
    f.visit_file(file);
    f.hit_line
}

pub(super) fn token_stream_has_non_ascii_ident(stream: TokenStream) -> Option<(String, usize)> {
    for tt in stream {
        match tt {
            TokenTree::Ident(id) => {
                let s = id.to_string();
                if !s.is_ascii() {
                    return Some((s, id.span().start().line));
                }
            }
            TokenTree::Group(g) => {
                if let Some(hit) = token_stream_has_non_ascii_ident(g.stream()) {
                    return Some(hit);
                }
            }
            _ => {}
        }
    }
    None
}
