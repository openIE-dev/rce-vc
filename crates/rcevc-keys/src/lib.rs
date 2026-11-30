//! Structural content units and cross-file dependency closure for real source files.
//!
//! This crate splits Rust, Python, TypeScript, and C files into top-level items
//! and gives each item a name-free id. The id is a core unit key
//! ([`rcevc_core::State::key`]): it covers a normalized token body and the keys
//! of dependencies, not the slot name. Whitespace and comment extras are not
//! tokens, so they do not change those ids. The exact source is kept beside the
//! draft, and [`project`] concatenates it byte-for-byte.
//!
//! Single-file [`split`] points dependency edges at unambiguous items that start
//! earlier in the same file, keeping every file draft acyclic. Workspace-level
//! [`split_workspace`] extends resolution across files in deterministic
//! topological dependency order so cross-file callers track the Merkle keys of
//! imported/referenced definitions while independent edits across files commute
//! at `G1` without coordination.
//!
//! Rust and Python use vendored Tree-sitter grammars; TypeScript (`.ts`, `.tsx`,
//! `.mts`) and C (`.c`, `.h`) use a deterministic, `unsafe`-free structural
//! lexer/balancer so `cargo test --locked --offline` builds with zero external
//! network fetches.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};

use rcevc_core::{Draft, Slot, Unit};
use tree_sitter::{Language, Node, Parser, Tree};

/// Which language parser split a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceLanguage {
    /// Rust (`.rs`).
    Rust,
    /// Python (`.py`).
    Python,
    /// TypeScript / TSX (`.ts`, `.tsx`, `.mts`).
    TypeScript,
    /// C source and headers (`.c`, `.h`).
    C,
}

impl SourceLanguage {
    /// Language implied by a file name, if supported by this crate.
    pub fn from_path(path: &str) -> Option<Self> {
        let file = path.rsplit('/').next().unwrap_or(path);
        if file.ends_with(".rs") {
            Some(SourceLanguage::Rust)
        } else if file.ends_with(".py") {
            Some(SourceLanguage::Python)
        } else if file.ends_with(".ts") || file.ends_with(".tsx") || file.ends_with(".mts") {
            Some(SourceLanguage::TypeScript)
        } else if file.ends_with(".c") || file.ends_with(".h") {
            Some(SourceLanguage::C)
        } else {
            None
        }
    }

    fn grammar(self) -> Option<Language> {
        match self {
            SourceLanguage::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
            SourceLanguage::Python => Some(tree_sitter_python::LANGUAGE.into()),
            SourceLanguage::TypeScript | SourceLanguage::C => None,
        }
    }
}

/// One exact slice of the file, in source order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// Item slot, or `None` for bytes that are not a top-level item.
    pub slot: Option<Slot>,
    /// Bytes of this slice, copied from the source.
    pub exact: String,
}

/// A split file.
///
/// [`Split::draft`] is the name-free projection. [`project`] rebuilds the
/// source from [`Split::parts`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split {
    /// Language used, or `None` when the path selected the leaf fallback.
    pub language: Option<SourceLanguage>,
    /// The file was not split into items.
    pub fallback: bool,
    /// Exact slices whose concatenation is the source.
    pub parts: Vec<Part>,
    /// Name-free units. The file slot is `path`. An item slot is
    /// `{path}::{name}` or `{path}::{kind}@{byte}`.
    pub draft: Draft,
}

/// A multi-file workspace split with cross-file symbol dependency closure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceSplit {
    /// Per-file exact byte projections keyed by path.
    pub files: BTreeMap<String, Split>,
    /// Unified acyclic repository [`Draft`] containing all file and item units,
    /// with cross-file top-level symbol references wired in topological order.
    pub draft: Draft,
}

/// Split `source` at `path`.
///
/// Source text never panics this function. A parse error or unknown extension
/// falls back to one leaf over the exact original bytes.
pub fn split(path: &str, source: &str) -> Split {
    split_with_globals(path, source, &BTreeMap::new(), &BTreeSet::new()).0
}

/// Concatenate the exact slices of a [`Split`].
pub fn project(split: &Split) -> String {
    split.parts.iter().map(|part| part.exact.as_str()).collect()
}

/// Split a multi-file workspace (`(path, source)` pairs) and wire cross-file
/// top-level symbol dependency edges in deterministic topological file order.
///
/// Guarantees that the unified [`WorkspaceSplit::draft`] is strictly acyclic
/// (`draft.seal()` succeeds) while cross-file callers depend on the content
/// keys of unambiguous top-level definitions in provider modules.
pub fn split_workspace(inputs: &[(&str, &str)]) -> WorkspaceSplit {
    // Pass 1: discover each file's defined top-level item names and referenced identifiers.
    let mut defs_by_file: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut refs_by_file: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut sources: BTreeMap<String, String> = BTreeMap::new();

    for &(path, src) in inputs {
        sources.insert(path.to_string(), src.to_string());
        let (_, file_defs, file_refs, _) =
            split_with_globals(path, src, &BTreeMap::new(), &BTreeSet::new());
        defs_by_file.insert(path.to_string(), file_defs);
        refs_by_file.insert(path.to_string(), file_refs);
    }

    // Count global symbol occurrences across files to mark ambiguous global names.
    let mut sym_providers: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for (fpath, defs) in &defs_by_file {
        for (sym, slot) in defs {
            sym_providers
                .entry(sym.clone())
                .or_default()
                .push((fpath.clone(), slot.clone()));
        }
    }
    let mut global_ambiguous: BTreeSet<String> = BTreeSet::new();
    let mut unique_provider_file: BTreeMap<String, String> = BTreeMap::new();
    for (sym, provs) in &sym_providers {
        if provs.len() == 1 {
            unique_provider_file.insert(sym.clone(), provs[0].0.clone());
        } else {
            global_ambiguous.insert(sym.clone());
        }
    }

    // Build file-level provider -> consumer graph (`u` must precede `v` if `v` references a unique sym in `u`).
    let all_paths: Vec<String> = sources.keys().cloned().collect();
    let mut prereqs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in &all_paths {
        let mut req = BTreeSet::new();
        if let Some(rs) = refs_by_file.get(p) {
            for ident in rs {
                if let Some(prov_file) = unique_provider_file.get(ident)
                    && prov_file != p
                {
                    req.insert(prov_file.clone());
                }
            }
        }
        prereqs.insert(p.clone(), req);
    }

    // Deterministic Kahn topological order (ties & cycles broken lexicographically by path).
    let mut ordered_paths: Vec<String> = Vec::with_capacity(all_paths.len());
    let mut placed: BTreeSet<String> = BTreeSet::new();
    while ordered_paths.len() < all_paths.len() {
        let next = all_paths
            .iter()
            .find(|p| {
                !placed.contains(*p)
                    && prereqs
                        .get(*p)
                        .map(|rs| rs.iter().all(|r| placed.contains(r)))
                        .unwrap_or(true)
            })
            .or_else(|| all_paths.iter().find(|p| !placed.contains(*p)))
            .cloned();
        let Some(chosen) = next else {
            break;
        };
        placed.insert(chosen.clone());
        ordered_paths.push(chosen);
    }

    // Pass 2: split files in topological order, accumulating unambiguous cross-file symbol -> slot bindings.
    let mut exported_earlier: BTreeMap<String, String> = BTreeMap::new();
    let mut files_out: BTreeMap<String, Split> = BTreeMap::new();
    let mut unified = Draft::new();

    for path in &ordered_paths {
        let Some(src) = sources.get(path) else {
            continue;
        };
        let (sp, file_defs, _, raw_units) =
            split_with_globals(path, src, &exported_earlier, &global_ambiguous);
        for (slot, unit) in raw_units {
            unified.put(slot, unit);
        }
        for (sym, slot) in file_defs {
            if !global_ambiguous.contains(&sym) {
                exported_earlier.insert(sym, slot);
            }
        }
        files_out.insert(path.clone(), sp);
    }

    WorkspaceSplit {
        files: files_out,
        draft: unified,
    }
}

type SplitInternal = (
    Split,
    Vec<(String, String)>,
    BTreeSet<String>,
    Vec<(Slot, Unit)>,
);

fn split_with_globals(
    path: &str,
    source: &str,
    global_earlier: &BTreeMap<String, String>,
    global_ambiguous: &BTreeSet<String>,
) -> SplitInternal {
    match SourceLanguage::from_path(path) {
        Some(language @ (SourceLanguage::Rust | SourceLanguage::Python)) => {
            split_treesitter(language, path, source, global_earlier, global_ambiguous)
        }
        Some(language @ (SourceLanguage::TypeScript | SourceLanguage::C)) => {
            split_brace_language(language, path, source, global_earlier, global_ambiguous)
        }
        None => {
            let u = Unit::new(source, &[]);
            (
                leaf(None, path, source),
                Vec::new(),
                BTreeSet::new(),
                vec![(path.to_string(), u)],
            )
        }
    }
}

fn split_treesitter(
    language: SourceLanguage,
    path: &str,
    source: &str,
    global_earlier: &BTreeMap<String, String>,
    global_ambiguous: &BTreeSet<String>,
) -> SplitInternal {
    let fallback_ret = || {
        let u = Unit::new(source, &[]);
        (
            leaf(Some(language), path, source),
            Vec::new(),
            BTreeSet::new(),
            vec![(path.to_string(), u)],
        )
    };
    let Some(grammar) = language.grammar() else {
        return fallback_ret();
    };
    let mut parser = Parser::new();
    if parser.set_language(&grammar).is_err() {
        return fallback_ret();
    }
    let Some(tree) = parser.parse(source, None) else {
        return fallback_ret();
    };
    if tree.root_node().has_error() {
        return fallback_ret();
    }
    split_tree(language, path, source, &tree, global_earlier, global_ambiguous)
}

fn leaf(language: Option<SourceLanguage>, path: &str, source: &str) -> Split {
    let mut draft = Draft::new();
    draft.put(path, Unit::new(source, &[]));
    Split {
        language,
        fallback: true,
        parts: vec![Part {
            slot: Some(path.to_string()),
            exact: source.to_string(),
        }],
        draft,
    }
}

fn split_tree(
    language: SourceLanguage,
    path: &str,
    source: &str,
    tree: &Tree,
    global_earlier: &BTreeMap<String, String>,
    global_ambiguous: &BTreeSet<String>,
) -> SplitInternal {
    let root = tree.root_node();
    let bytes = source.as_bytes();
    let mut parts: Vec<Part> = Vec::new();
    let mut nodes: Vec<Node> = Vec::new();
    let mut cursor = 0usize;
    for i in 0..root.named_child_count() {
        let Some(child) = root.named_child(i as u32) else {
            continue;
        };
        if child.is_extra() {
            continue;
        }
        let start = child.start_byte();
        let end = child.end_byte();
        if start < cursor || end > bytes.len() || start > end {
            let u = Unit::new(source, &[]);
            return (
                leaf(Some(language), path, source),
                Vec::new(),
                BTreeSet::new(),
                vec![(path.to_string(), u)],
            );
        }
        if start > cursor {
            parts.push(Part {
                slot: None,
                exact: source[cursor..start].to_string(),
            });
        }
        parts.push(Part {
            slot: Some(String::new()),
            exact: source[start..end].to_string(),
        });
        nodes.push(child);
        cursor = end;
    }
    if cursor < source.len() {
        parts.push(Part {
            slot: None,
            exact: source[cursor..].to_string(),
        });
    }

    let mut used = BTreeSet::new();
    let mut item_slots = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let raw = item_slot(path, node, bytes);
        item_slots.push(unique_slot(&raw, &mut used));
    }
    let mut n = 0;
    for part in &mut parts {
        if part.slot.is_some() {
            part.slot = Some(item_slots[n].clone());
            n += 1;
        }
    }

    let mut draft = Draft::new();
    let mut raw_units: Vec<(Slot, Unit)> = Vec::new();
    let mut earlier: BTreeMap<String, String> = global_earlier.clone();
    let mut ambiguous: BTreeSet<String> = global_ambiguous.clone();
    let mut defined: Vec<(String, String)> = Vec::new();
    let mut all_refs: BTreeSet<String> = BTreeSet::new();

    for (node, slot) in nodes.iter().zip(item_slots.iter()) {
        let own = item_name(node, bytes);
        let name_at = definition_name(node).map(|n| (n.start_byte(), n.end_byte()));
        let (body, deps, seen_idents) = normalize(
            node,
            bytes,
            name_at,
            own.as_deref(),
            &earlier,
            &ambiguous,
        );
        for id in seen_idents {
            all_refs.insert(id);
        }
        let dep_refs: Vec<&str> = deps.iter().map(String::as_str).collect();
        let u = Unit::new(body, &dep_refs);
        draft.put(slot.clone(), u.clone());
        raw_units.push((slot.clone(), u));
        if let Some(name) = own {
            defined.push((name.clone(), slot.clone()));
            if earlier.contains_key(&name) || ambiguous.contains(&name) {
                if global_earlier.contains_key(&name) {
                    // Local definition shadows unambiguous imported name for subsequent items
                    earlier.insert(name, slot.clone());
                } else {
                    earlier.remove(&name);
                    ambiguous.insert(name);
                }
            } else {
                earlier.insert(name, slot.clone());
            }
        }
    }
    let file_deps: Vec<&str> = item_slots.iter().map(String::as_str).collect();
    let mut file_body = String::new();
    for index in 0..item_slots.len() {
        file_body.push('$');
        file_body.push_str(&index.to_string());
    }
    let fu = Unit::new(file_body, &file_deps);
    draft.put(path, fu.clone());
    raw_units.push((path.to_string(), fu));
    (
        Split {
            language: Some(language),
            fallback: false,
            parts,
            draft,
        },
        defined,
        all_refs,
        raw_units,
    )
}

fn unique_slot(slot: &str, used: &mut BTreeSet<String>) -> String {
    if used.insert(slot.to_string()) {
        return slot.to_string();
    }
    let mut n = 2u32;
    loop {
        let next = format!("{slot}#{n}");
        if used.insert(next.clone()) {
            return next;
        }
        n += 1;
    }
}

fn item_slot(path: &str, node: &Node, bytes: &[u8]) -> String {
    if let Some(name) = item_name(node, bytes) {
        format!("{path}::{name}")
    } else {
        format!("{path}::{}@{}", node.kind(), node.start_byte())
    }
}

fn definition_name<'a>(node: &Node<'a>) -> Option<Node<'a>> {
    if let Some(name) = node.child_by_field_name("name") {
        return Some(name);
    }
    let last = node.named_child_count().saturating_sub(1);
    let inner = node.named_child(last as u32)?;
    if inner.kind() == "function_definition" || inner.kind() == "class_definition" {
        return inner.child_by_field_name("name");
    }
    None
}

fn item_name(node: &Node, bytes: &[u8]) -> Option<String> {
    definition_name(node)?
        .utf8_text(bytes)
        .ok()
        .map(str::to_string)
}

fn normalize(
    node: &Node,
    bytes: &[u8],
    name_at: Option<(usize, usize)>,
    own: Option<&str>,
    earlier: &BTreeMap<String, String>,
    ambiguous: &BTreeSet<String>,
) -> (String, Vec<Slot>, BTreeSet<String>) {
    let mut body = String::new();
    body.push_str("kind:");
    body.push_str(node.kind());
    body.push('\n');
    let mut deps = Vec::new();
    let mut seen_idents = BTreeSet::new();
    let mut walk = Walk {
        bytes,
        name_at,
        own,
        earlier,
        ambiguous,
        body: &mut body,
        deps: &mut deps,
        seen_idents: &mut seen_idents,
    };
    walk.go(*node);
    (body, deps, seen_idents)
}

struct Walk<'a> {
    bytes: &'a [u8],
    name_at: Option<(usize, usize)>,
    own: Option<&'a str>,
    earlier: &'a BTreeMap<String, String>,
    ambiguous: &'a BTreeSet<String>,
    body: &'a mut String,
    deps: &'a mut Vec<Slot>,
    seen_idents: &'a mut BTreeSet<String>,
}

impl Walk<'_> {
    fn go(&mut self, node: Node) {
        if node.is_extra() {
            return;
        }
        if self.name_at == Some((node.start_byte(), node.end_byte())) {
            self.body.push_str("~name~\n");
            return;
        }
        if node.child_count() == 0 {
            let text = node.utf8_text(self.bytes).unwrap_or("");
            if is_name_token(node.kind()) {
                if self.own == Some(text) {
                    self.body.push_str("~self~\n");
                    return;
                }
                self.seen_idents.insert(text.to_string());
                if !self.ambiguous.contains(text)
                    && let Some(slot) = self.earlier.get(text)
                {
                    let index = match self.deps.iter().position(|dep| dep == slot) {
                        Some(pos) => pos,
                        None => {
                            self.deps.push(slot.clone());
                            self.deps.len() - 1
                        }
                    };
                    self.body.push('$');
                    self.body.push_str(&index.to_string());
                    self.body.push('\n');
                    return;
                }
            }
            self.body.push_str(node.kind());
            self.body.push(':');
            push_escaped(self.body, text);
            self.body.push('\n');
            return;
        }
        for i in 0..node.child_count() {
            if let Some(child) = node.child(i) {
                self.go(child);
            }
        }
    }
}

fn is_name_token(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "type_identifier" | "field_identifier" | "shorthand_field_identifier"
    )
}

fn push_escaped(out: &mut String, text: &str) {
    for ch in text.chars() {
        if ch == '$' {
            out.push_str("$$");
        } else {
            out.push(ch);
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic lexical + structural item splitter for TypeScript and C
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct LexTok {
    kind: &'static str,
    start: usize,
    end: usize,
    line: usize,
}

const TS_KEYWORDS: &[&str] = &[
    "export", "import", "from", "as", "default", "async", "await", "function", "class",
    "interface", "type", "enum", "const", "let", "var", "return", "if", "else", "while", "for",
    "of", "in", "switch", "case", "break", "continue", "new", "true", "false", "null",
    "undefined", "void", "number", "string", "boolean", "bigint", "any", "unknown", "never",
    "readonly", "public", "private", "protected", "static", "implements", "extends", "typeof",
    "keyof", "try", "catch", "finally", "throw",
];

const C_KEYWORDS: &[&str] = &[
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
    "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register",
    "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
    "union", "unsigned", "void", "volatile", "while", "bool", "true", "false", "NULL", "size_t",
    "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t",
    "int64_t", "uintptr_t", "intptr_t",
];

fn is_ident_start(b: u8, allow_dollar: bool) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || (allow_dollar && b == b'$')
}

fn is_ident_cont(b: u8, allow_dollar: bool) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || (allow_dollar && b == b'$')
}

fn lex_brace_source(language: SourceLanguage, source: &str) -> Result<Vec<LexTok>, ()> {
    let b = source.as_bytes();
    let allow_dollar = language == SourceLanguage::TypeScript;
    let mut toks = Vec::new();
    let mut delim_stack: Vec<u8> = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comments
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comments (unclosed -> syntax error -> leaf fallback)
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            let mut closed = false;
            while i + 1 < b.len() {
                if b[i] == b'\n' {
                    line += 1;
                }
                if b[i] == b'*' && b[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            continue;
        }
        // C preprocessor line (`#include ...`, `#define ...`, `#pragma ...`)
        if language == SourceLanguage::C && c == b'#' && delim_stack.is_empty() {
            let start = i;
            let start_line = line;
            while i < b.len() {
                if b[i] == b'\\' && i + 1 < b.len() && b[i + 1] == b'\n' {
                    line += 1;
                    i += 2;
                    continue;
                }
                if b[i] == b'\n' {
                    break;
                }
                i += 1;
            }
            toks.push(LexTok {
                kind: "preproc",
                start,
                end: i,
                line: start_line,
            });
            continue;
        }
        // String / char / template literals
        if c == b'"' || c == b'\'' || (language == SourceLanguage::TypeScript && c == b'`') {
            let quote = c;
            let start = i;
            let start_line = line;
            i += 1;
            let mut closed = false;
            while i < b.len() {
                let ch = b[i];
                if ch == b'\\' {
                    if i + 1 >= b.len() {
                        return Err(());
                    }
                    if b[i + 1] == b'\n' {
                        line += 1;
                    }
                    i += 2;
                    continue;
                }
                if ch == b'\n' {
                    if quote != b'`' {
                        return Err(());
                    }
                    line += 1;
                }
                if ch == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(());
            }
            toks.push(LexTok {
                kind: "string",
                start,
                end: i,
                line: start_line,
            });
            continue;
        }
        // Numbers
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < b.len()
                && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.')
            {
                i += 1;
            }
            toks.push(LexTok {
                kind: "number",
                start,
                end: i,
                line,
            });
            continue;
        }
        // Identifiers & keywords
        if is_ident_start(c, allow_dollar) {
            let start = i;
            i += 1;
            while i < b.len() && is_ident_cont(b[i], allow_dollar) {
                i += 1;
            }
            let text = &source[start..i];
            let kw = match language {
                SourceLanguage::TypeScript => TS_KEYWORDS.contains(&text),
                SourceLanguage::C => C_KEYWORDS.contains(&text),
                _ => false,
            };
            toks.push(LexTok {
                kind: if kw { "keyword" } else { "identifier" },
                start,
                end: i,
                line,
            });
            continue;
        }
        // Balanced delimiters
        if matches!(c, b'(' | b'[' | b'{') {
            delim_stack.push(c);
            toks.push(LexTok {
                kind: "punct",
                start: i,
                end: i + 1,
                line,
            });
            i += 1;
            continue;
        }
        if matches!(c, b')' | b']' | b'}') {
            let want = match c {
                b')' => b'(',
                b']' => b'[',
                _ => b'{',
            };
            if delim_stack.pop() != Some(want) {
                return Err(());
            }
            toks.push(LexTok {
                kind: "punct",
                start: i,
                end: i + 1,
                line,
            });
            i += 1;
            continue;
        }
        // Multi-char operators
        let rem = &source[i..];
        let mut op_len = 1usize;
        for cand in ["===", "!==", ">>>", "<<=", ">>=", "...", "==", "!=", "<=", ">=", "=>", "&&", "||", "->", "::", "+=", "-=", "*=", "/=", "%=", "++", "--", "<<", ">>", "??", "?."] {
            if rem.starts_with(cand) {
                op_len = cand.len();
                break;
            }
        }
        // Reject non-UTF8 char boundary splits (ASCII operators all align cleanly)
        if !source.is_char_boundary(i + op_len) {
            return Err(());
        }
        toks.push(LexTok {
            kind: "punct",
            start: i,
            end: i + op_len,
            line,
        });
        i += op_len;
    }

    if !delim_stack.is_empty() {
        return Err(());
    }
    Ok(toks)
}

#[derive(Clone, Debug)]
struct BraceItem {
    kind: &'static str,
    tok_start: usize,
    tok_end: usize, // inclusive
    own_tok: Option<usize>,
}

fn is_ts_item_starter(text: &str) -> bool {
    matches!(
        text,
        "export" | "import" | "async" | "function" | "class" | "interface" | "type" | "enum" | "const" | "let" | "var"
    )
}

fn classify_ts_item(toks: &[LexTok], source: &str, s: usize, e: usize) -> (&'static str, Option<usize>) {
    let mut k = s;
    while k <= e {
        let txt = &source[toks[k].start..toks[k].end];
        if matches!(txt, "export" | "default" | "async" | "declare") {
            k += 1;
            continue;
        }
        break;
    }
    if k > e {
        return ("statement", None);
    }
    let head = &source[toks[k].start..toks[k].end];
    match head {
        "import" => ("import_statement", None),
        "function" => {
            let mut p = k + 1;
            if p <= e && &source[toks[p].start..toks[p].end] == "*" {
                p += 1;
            }
            if p <= e && toks[p].kind == "identifier" {
                ("function_declaration", Some(p))
            } else {
                ("function_declaration", None)
            }
        }
        "class" => {
            if k < e && toks[k + 1].kind == "identifier" {
                ("class_declaration", Some(k + 1))
            } else {
                ("class_declaration", None)
            }
        }
        "interface" => {
            if k < e && toks[k + 1].kind == "identifier" {
                ("interface_declaration", Some(k + 1))
            } else {
                ("interface_declaration", None)
            }
        }
        "type" => {
            if k < e && toks[k + 1].kind == "identifier" {
                ("type_alias_declaration", Some(k + 1))
            } else {
                ("type_alias_declaration", None)
            }
        }
        "enum" => {
            if k < e && toks[k + 1].kind == "identifier" {
                ("enum_declaration", Some(k + 1))
            } else {
                ("enum_declaration", None)
            }
        }
        "const" | "let" | "var" => {
            if k < e && toks[k + 1].kind == "identifier" {
                ("lexical_declaration", Some(k + 1))
            } else {
                ("lexical_declaration", None)
            }
        }
        _ => ("statement", None),
    }
}

fn classify_c_item(toks: &[LexTok], source: &str, s: usize, e: usize) -> (&'static str, Option<usize>) {
    if toks[s].kind == "preproc" {
        return ("preproc_include", None);
    }
    let first_txt = &source[toks[s].start..toks[s].end];
    if first_txt == "typedef" {
        // typedef ... Name; -> last identifier at depth 0 before ';'
        let mut depth = 0i32;
        let mut last_id = None;
        for idx in s + 1..=e {
            let t = &source[toks[idx].start..toks[idx].end];
            match t {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => depth -= 1,
                _ if depth == 0 && toks[idx].kind == "identifier" => last_id = Some(idx),
                _ => {}
            }
        }
        return ("type_definition", last_id);
    }
    if matches!(first_txt, "struct" | "enum" | "union") && s < e && toks[s + 1].kind == "identifier" {
        // Check if this is `struct Foo { ... };` vs `struct Foo bar(...) { ... }`
        if s + 2 <= e && &source[toks[s + 2].start..toks[s + 2].end] == "{" {
            return ("struct_specifier", Some(s + 1));
        }
    }
    // Function definition or prototype/global variable: find first '(' or '=' or ';' at depth 0
    let mut depth = 0i32;
    let ends_brace = &source[toks[e].start..toks[e].end] == "}";
    for idx in s..=e {
        let t = &source[toks[idx].start..toks[idx].end];
        if depth == 0 && t == "(" && idx > s && toks[idx - 1].kind == "identifier" {
            return (
                if ends_brace { "function_definition" } else { "declaration" },
                Some(idx - 1),
            );
        }
        if depth == 0 && (t == "=" || t == ";" || t == "[") && idx > s && toks[idx - 1].kind == "identifier" {
            return ("declaration", Some(idx - 1));
        }
        match t {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => depth -= 1,
            _ => {}
        }
    }
    ("declaration", None)
}

fn segment_brace_items(language: SourceLanguage, toks: &[LexTok], source: &str) -> Result<Vec<BraceItem>, ()> {
    let mut items = Vec::new();
    let mut idx = 0usize;

    while idx < toks.len() {
        if toks[idx].kind == "preproc" {
            items.push(BraceItem {
                kind: "preproc_include",
                tok_start: idx,
                tok_end: idx,
                own_tok: None,
            });
            idx += 1;
            continue;
        }

        let start = idx;
        let first_txt = &source[toks[start].start..toks[start].end];
        // Reject stray top-level punctuation like lone `;`? Skip empty `;`? Wait: keep `;` or reject lone operators.
        if first_txt == ";" {
            items.push(BraceItem {
                kind: "empty_statement",
                tok_start: start,
                tok_end: start,
                own_tok: None,
            });
            idx += 1;
            continue;
        }

        let mut depth = 0i32;
        let mut saw_brace_block = false;
        let is_typedef_or_record = language == SourceLanguage::C
            && matches!(first_txt, "typedef" | "struct" | "enum" | "union");
        let is_ts_assign_decl = language == SourceLanguage::TypeScript && {
            let mut k = start;
            while k < toks.len() && matches!(&source[toks[k].start..toks[k].end], "export" | "declare") {
                k += 1;
            }
            k < toks.len() && matches!(&source[toks[k].start..toks[k].end], "const" | "let" | "var" | "type" | "import")
        };

        let mut end = None;
        let mut j = start;
        while j < toks.len() {
            let txt = &source[toks[j].start..toks[j].end];
            match txt {
                "(" | "[" => depth += 1,
                "{" => {
                    if depth == 0 {
                        saw_brace_block = true;
                    }
                    depth += 1;
                }
                ")" | "]" => depth -= 1,
                "}" => {
                    depth -= 1;
                    if depth == 0 && saw_brace_block && !is_typedef_or_record && !is_ts_assign_decl {
                        // Function / class / interface / enum block closes at depth 0
                        end = Some(j);
                        break;
                    }
                }
                ";" if depth == 0 => {
                    end = Some(j);
                    break;
                }
                _ => {}
            }
            // TypeScript ASI (automatic semicolon insertion) at top-level newline before next item starter
            if language == SourceLanguage::TypeScript
                && depth == 0
                && j > start
                && j + 1 < toks.len()
                && toks[j + 1].line > toks[j].line
                && is_ts_item_starter(&source[toks[j + 1].start..toks[j + 1].end])
                && !matches!(txt, "=" | ":" | "," | "+" | "-" | "*" | "/" | "=>" | "from")
            {
                end = Some(j);
                break;
            }
            j += 1;
        }

        let end_idx = match end {
            Some(e) => e,
            None if depth == 0 && language == SourceLanguage::TypeScript && j == toks.len() => {
                toks.len() - 1
            }
            None => return Err(()),
        };

        // Sanity check for C: a top-level non-preproc item must have an identifier (reject e.g. `123;`)
        if language == SourceLanguage::C
            && !toks[start..=end_idx].iter().any(|tk| tk.kind == "identifier")
        {
            return Err(());
        }

        let (kind, own_tok) = match language {
            SourceLanguage::TypeScript => classify_ts_item(toks, source, start, end_idx),
            SourceLanguage::C => classify_c_item(toks, source, start, end_idx),
            _ => ("item", None),
        };

        items.push(BraceItem {
            kind,
            tok_start: start,
            tok_end: end_idx,
            own_tok,
        });
        idx = end_idx + 1;
    }

    Ok(items)
}

fn split_brace_language(
    language: SourceLanguage,
    path: &str,
    source: &str,
    global_earlier: &BTreeMap<String, String>,
    global_ambiguous: &BTreeSet<String>,
) -> SplitInternal {
    let fallback_ret = || {
        let u = Unit::new(source, &[]);
        (
            leaf(Some(language), path, source),
            Vec::new(),
            BTreeSet::new(),
            vec![(path.to_string(), u)],
        )
    };
    let Ok(toks) = lex_brace_source(language, source) else {
        return fallback_ret();
    };
    let Ok(items) = segment_brace_items(language, &toks, source) else {
        return fallback_ret();
    };

    let mut parts: Vec<Part> = Vec::new();
    let mut cursor = 0usize;
    for it in &items {
        let start = toks[it.tok_start].start;
        let end = toks[it.tok_end].end;
        if start > cursor {
            parts.push(Part {
                slot: None,
                exact: source[cursor..start].to_string(),
            });
        }
        parts.push(Part {
            slot: Some(String::new()),
            exact: source[start..end].to_string(),
        });
        cursor = end;
    }
    if cursor < source.len() {
        parts.push(Part {
            slot: None,
            exact: source[cursor..].to_string(),
        });
    }

    let mut used = BTreeSet::new();
    let mut item_slots = Vec::with_capacity(items.len());
    for it in &items {
        let raw = if let Some(ot) = it.own_tok {
            let name = &source[toks[ot].start..toks[ot].end];
            format!("{path}::{name}")
        } else {
            format!("{path}::{}@{}", it.kind, toks[it.tok_start].start)
        };
        item_slots.push(unique_slot(&raw, &mut used));
    }

    let mut n = 0;
    for part in &mut parts {
        if part.slot.is_some() {
            part.slot = Some(item_slots[n].clone());
            n += 1;
        }
    }

    let mut draft = Draft::new();
    let mut raw_units: Vec<(Slot, Unit)> = Vec::new();
    let mut earlier: BTreeMap<String, String> = global_earlier.clone();
    let mut ambiguous: BTreeSet<String> = global_ambiguous.clone();
    let mut defined: Vec<(String, String)> = Vec::new();
    let mut all_refs: BTreeSet<String> = BTreeSet::new();

    for (it, slot) in items.iter().zip(item_slots.iter()) {
        let own_name = it.own_tok.map(|ot| source[toks[ot].start..toks[ot].end].to_string());
        let mut body = String::new();
        body.push_str("kind:");
        body.push_str(it.kind);
        body.push('\n');
        let mut deps: Vec<Slot> = Vec::new();

        // Skip wiring cross-file `$0` inside pure `import { foo } from "./a"` headers so renaming
        // `foo` in both files leaves the caller's executable body id invariant.
        let is_import_hdr = it.kind == "import_statement";

        for (tidx, tk) in toks.iter().enumerate().take(it.tok_end + 1).skip(it.tok_start) {
            let text = &source[tk.start..tk.end];
            if Some(tidx) == it.own_tok {
                body.push_str("~name~\n");
                continue;
            }
            if tk.kind == "identifier" {
                if own_name.as_deref() == Some(text) {
                    body.push_str("~self~\n");
                    continue;
                }
                if !is_import_hdr {
                    all_refs.insert(text.to_string());
                    if !ambiguous.contains(text)
                        && let Some(dep_slot) = earlier.get(text)
                    {
                        let pos = match deps.iter().position(|d| d == dep_slot) {
                            Some(p) => p,
                            None => {
                                deps.push(dep_slot.clone());
                                deps.len() - 1
                            }
                        };
                        body.push('$');
                        body.push_str(&pos.to_string());
                        body.push('\n');
                        continue;
                    }
                }
            }
            body.push_str(tk.kind);
            body.push(':');
            push_escaped(&mut body, text);
            body.push('\n');
        }

        let dep_refs: Vec<&str> = deps.iter().map(String::as_str).collect();
        let u = Unit::new(body, &dep_refs);
        draft.put(slot.clone(), u.clone());
        raw_units.push((slot.clone(), u));

        if let Some(name) = own_name {
            defined.push((name.clone(), slot.clone()));
            if earlier.contains_key(&name) || ambiguous.contains(&name) {
                if global_earlier.contains_key(&name) {
                    earlier.insert(name, slot.clone());
                } else {
                    earlier.remove(&name);
                    ambiguous.insert(name);
                }
            } else {
                earlier.insert(name, slot.clone());
            }
        }
    }

    let file_deps: Vec<&str> = item_slots.iter().map(String::as_str).collect();
    let mut file_body = String::new();
    for index in 0..item_slots.len() {
        file_body.push('$');
        file_body.push_str(&index.to_string());
    }
    let fu = Unit::new(file_body, &file_deps);
    draft.put(path, fu.clone());
    raw_units.push((path.to_string(), fu));

    (
        Split {
            language: Some(language),
            fallback: false,
            parts,
            draft,
        },
        defined,
        all_refs,
        raw_units,
    )
}
