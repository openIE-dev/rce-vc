//! Rename, move, edit, whitespace, and unparsable fallback.

use rcevc_core::{Change, Gate, Level, Repo, diff};
use rcevc_keys::{SourceLanguage, project, split, split_workspace};

fn keys_of(path: &str, source: &str) -> (bool, Vec<(String, String)>) {
    let split = split(path, source);
    assert_eq!(project(&split), source);
    let state = split.draft.seal().expect("split draft is acyclic");
    let mut rows = Vec::new();
    for slot in state.slots() {
        rows.push((slot.clone(), state.key(slot).unwrap().hex()));
    }
    (split.fallback, rows)
}

fn key_at(path: &str, source: &str, slot: &str) -> String {
    let (_, rows) = keys_of(path, source);
    rows.into_iter().find(|(s, _)| s == slot).expect(slot).1
}

#[test]
fn rust_python_typescript_and_c_are_the_detected_languages() {
    assert_eq!(
        SourceLanguage::from_path("src/lib.rs"),
        Some(SourceLanguage::Rust)
    );
    assert_eq!(
        SourceLanguage::from_path("pkg/mod.py"),
        Some(SourceLanguage::Python)
    );
    assert_eq!(
        SourceLanguage::from_path("web/app.ts"),
        Some(SourceLanguage::TypeScript)
    );
    assert_eq!(
        SourceLanguage::from_path("web/view.tsx"),
        Some(SourceLanguage::TypeScript)
    );
    assert_eq!(
        SourceLanguage::from_path("kern/ring.c"),
        Some(SourceLanguage::C)
    );
    assert_eq!(
        SourceLanguage::from_path("include/ring.h"),
        Some(SourceLanguage::C)
    );
    assert_eq!(SourceLanguage::from_path("README.md"), None);
}

#[test]
fn split_is_deterministic_and_projects_the_exact_bytes() {
    let source = "// head\n\nfn foo() {\n    // inside\n    1\n}\n\nfn bar() {\n    foo()\n}\n";
    let once = split("src/lib.rs", source);
    let twice = split("src/lib.rs", source);
    assert!(!once.fallback);
    assert_eq!(once, twice);
    assert_eq!(project(&once), source);
    assert!(once.draft.seal().unwrap().key("src/lib.rs::foo").is_some());
    assert!(once.draft.seal().unwrap().key("src/lib.rs::bar").is_some());
    let slots: Vec<_> = once.parts.iter().filter_map(|p| p.slot.clone()).collect();
    assert!(
        !slots.iter().any(|s| s.contains("inner")),
        "nested fn is not its own item"
    );
}

#[test]
fn whitespace_and_comment_extras_do_not_change_rust_ids() {
    let tight = "fn foo(){1}\nfn bar(){foo()}\n";
    let loose = "fn foo() { 1 }\n\nfn bar() {\n    foo()\n}\n";
    let commented = "fn foo() { /* c */ 1 }\nfn bar() { foo() }\n";
    assert_eq!(
        key_at("a.rs", tight, "a.rs::foo"),
        key_at("a.rs", loose, "a.rs::foo")
    );
    assert_eq!(
        key_at("a.rs", tight, "a.rs::bar"),
        key_at("a.rs", loose, "a.rs::bar")
    );
    assert_eq!(
        key_at("a.rs", tight, "a.rs::foo"),
        key_at("a.rs", commented, "a.rs::foo")
    );
    assert_eq!(key_at("a.rs", tight, "a.rs"), key_at("a.rs", loose, "a.rs"));
    let spaced = "fn foo(){\"a b\"}\n";
    let tight_str = "fn foo(){\"ab\"}\n";
    assert_ne!(
        key_at("a.rs", spaced, "a.rs::foo"),
        key_at("a.rs", tight_str, "a.rs::foo")
    );
}

#[test]
fn python_whitespace_follows_the_grammar_tokens() {
    let base = "def foo():\n    return 1\n";
    let spaces = "def foo():\n    return  1\n";
    let deeper = "def foo():\n        return 1\n";
    assert_eq!(
        key_at("m.py", base, "m.py::foo"),
        key_at("m.py", spaces, "m.py::foo")
    );
    // This grammar does not emit an indent token for a one-statement block.
    assert_eq!(
        key_at("m.py", base, "m.py::foo"),
        key_at("m.py", deeper, "m.py::foo")
    );
    let spaced = "def foo():\n    return \"a b\"\n";
    let tight = "def foo():\n    return \"ab\"\n";
    assert_ne!(
        key_at("m.py", spaced, "m.py::foo"),
        key_at("m.py", tight, "m.py::foo")
    );
}

#[test]
fn rename_keeps_ids_and_is_name_only_for_the_kernel() {
    let before = "fn foo() -> i32 { 1 }\nfn bar() -> i32 { foo() }\n";
    let after = "fn qux() -> i32 { 1 }\nfn bar() -> i32 { qux() }\n";
    assert_eq!(
        key_at("a.rs", before, "a.rs::foo"),
        key_at("a.rs", after, "a.rs::qux")
    );
    assert_eq!(
        key_at("a.rs", before, "a.rs::bar"),
        key_at("a.rs", after, "a.rs::bar")
    );
    assert_eq!(
        key_at("a.rs", before, "a.rs"),
        key_at("a.rs", after, "a.rs")
    );

    let split = split("a.rs", before);
    let mut repo = Repo::new(Gate::new(), split.draft).unwrap();
    let base = repo.head_root();
    let outcome =
        repo.submit(Change::new("w", base, Level::NameOnly).rename("a.rs::foo", "a.rs::qux"));
    assert!(outcome.is_accepted(), "{outcome:?}");
    assert!(repo.head().key("a.rs::qux").is_some());
    assert!(repo.head().key("a.rs::foo").is_none());
}

#[test]
fn move_keeps_the_content_id_and_changes_the_slot() {
    let source = "fn foo() -> i32 { 1 }\nfn bar() -> i32 { foo() }\n";
    let here = key_at("src/a.rs", source, "src/a.rs::foo");
    let there = key_at("src/b.rs", source, "src/b.rs::foo");
    assert_eq!(here, there);
    assert_ne!(
        keys_of("src/a.rs", source)
            .1
            .iter()
            .map(|(s, _)| s.clone())
            .collect::<Vec<_>>(),
        keys_of("src/b.rs", source)
            .1
            .iter()
            .map(|(s, _)| s.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn an_edit_changes_that_item_and_later_dependents_only() {
    let before = "fn foo() -> i32 { 1 }\nfn bar() -> i32 { foo() }\nfn baz() -> i32 { 0 }\n";
    let after = "fn foo() -> i32 { 2 }\nfn bar() -> i32 { foo() }\nfn baz() -> i32 { 0 }\n";
    assert_ne!(
        key_at("a.rs", before, "a.rs::foo"),
        key_at("a.rs", after, "a.rs::foo")
    );
    assert_ne!(
        key_at("a.rs", before, "a.rs::bar"),
        key_at("a.rs", after, "a.rs::bar")
    );
    assert_eq!(
        key_at("a.rs", before, "a.rs::baz"),
        key_at("a.rs", after, "a.rs::baz")
    );
}

#[test]
fn unparsable_and_unknown_files_fall_back_to_one_leaf() {
    let broken = "fn foo( {\n";
    let split_broken = split("src/lib.rs", broken);
    assert!(split_broken.fallback);
    assert_eq!(project(&split_broken), broken);
    let state = split_broken.draft.seal().unwrap();
    assert_eq!(state.slots(), vec!["src/lib.rs"]);
    assert_eq!(state.get("src/lib.rs").unwrap().body, broken);

    let notes = "not source\n";
    let split_notes = split("README.md", notes);
    assert!(split_notes.fallback);
    assert!(split_notes.language.is_none());
    assert_eq!(project(&split_notes), notes);
}

#[test]
fn typescript_and_c_items_preserve_bytes_ignore_comments_and_rename_invariantly() {
    // TypeScript: comments/whitespace ignored, string spaces preserved, rename preserves keys.
    let ts_tight = "export function scale(x: number): number { return x * 2; }\nexport function run(v: number): number { return scale(v) + 1; }\n";
    let ts_commented = "// banner\nexport function scale( x: number ) : number {\n  /* inline */ return x * 2;\n}\n\nexport function run(v: number): number {\n  return scale(v) + 1;\n}\n";
    let ts_renamed = "export function doubleVal(x: number): number { return x * 2; }\nexport function run(v: number): number { return doubleVal(v) + 1; }\n";

    assert_eq!(project(&split("src/m.ts", ts_commented)), ts_commented);
    assert_eq!(
        key_at("src/m.ts", ts_tight, "src/m.ts::scale"),
        key_at("src/m.ts", ts_commented, "src/m.ts::scale")
    );
    assert_eq!(
        key_at("src/m.ts", ts_tight, "src/m.ts::scale"),
        key_at("src/m.ts", ts_renamed, "src/m.ts::doubleVal")
    );
    assert_eq!(
        key_at("src/m.ts", ts_tight, "src/m.ts::run"),
        key_at("src/m.ts", ts_renamed, "src/m.ts::run")
    );
    assert_ne!(
        key_at("src/m.ts", "export const msg = \"a b\";\n", "src/m.ts::msg"),
        key_at("src/m.ts", "export const msg = \"ab\";\n", "src/m.ts::msg")
    );

    // Broken TS falls back cleanly to one leaf
    let ts_broken = "export function broken(x: number {\n";
    let sp_broken = split("src/m.ts", ts_broken);
    assert!(sp_broken.fallback);
    assert_eq!(project(&sp_broken), ts_broken);

    // C: structs, prototypes, functions, comments, and rename invariance
    let c_before = "#include \"ring.h\"\n\ntypedef struct { int cap; } RingCfg;\n\nlong step_one(long a) {\n    /* fast path */\n    return a + 4;\n}\n\nlong step_two(long b) {\n    return step_one(b) * 3;\n}\n";
    let c_after = "#include \"ring.h\"\n\ntypedef struct { int cap; } RingCfg;\n\nlong advance_one(long a) {\n    return a + 4;\n}\n\nlong step_two(long b) {\n    return advance_one(b) * 3;\n}\n";
    assert_eq!(project(&split("kern/ring.c", c_before)), c_before);
    assert_eq!(
        key_at("kern/ring.c", c_before, "kern/ring.c::step_one"),
        key_at("kern/ring.c", c_after, "kern/ring.c::advance_one")
    );
    assert_eq!(
        key_at("kern/ring.c", c_before, "kern/ring.c::step_two"),
        key_at("kern/ring.c", c_after, "kern/ring.c::step_two")
    );
}

#[test]
fn cross_file_workspace_dependencies_commute_at_g1_and_propagate_callee_keys() {
    // Pass consumer BEFORE provider in slice order to verify automatic topological ordering!
    let base_ws = split_workspace(&[
        (
            "src/app.ts",
            "export function handle(x: number): number { return norm(x) + 10; }\nexport function health(): number { return 200; }\n",
        ),
        (
            "src/math.ts",
            "export function norm(v: number): number { return v * 2; }\nexport function clamp0(v: number): number { if (v < 0) { return 0; } return v; }\n",
        ),
    ]);
    let base_state = base_ws.draft.clone().seal().expect("workspace DAG is acyclic");

    // 1. Cross-file rename (`norm` -> `twice` in both `math.ts` and `app.ts`) preserves BOTH item digests!
    let renamed_ws = split_workspace(&[
        (
            "src/app.ts",
            "export function handle(x: number): number { return twice(x) + 10; }\nexport function health(): number { return 200; }\n",
        ),
        (
            "src/math.ts",
            "export function twice(v: number): number { return v * 2; }\nexport function clamp0(v: number): number { if (v < 0) { return 0; } return v; }\n",
        ),
    ]);
    let renamed_state = renamed_ws.draft.seal().unwrap();
    assert_eq!(
        base_state.key("src/math.ts::norm"),
        renamed_state.key("src/math.ts::twice")
    );
    assert_eq!(
        base_state.key("src/app.ts::handle"),
        renamed_state.key("src/app.ts::handle"),
        "caller content key is invariant under cross-file callee rename"
    );

    // 2. Editing `math.ts::norm` body changes `app.ts::handle`'s transitive Merkle key, while `app.ts::health` stays untouched!
    let edited_callee_ws = split_workspace(&[
        (
            "src/app.ts",
            "export function handle(x: number): number { return norm(x) + 10; }\nexport function health(): number { return 200; }\n",
        ),
        (
            "src/math.ts",
            "export function norm(v: number): number { return v * 3; }\nexport function clamp0(v: number): number { if (v < 0) { return 0; } return v; }\n",
        ),
    ]);
    let edited_callee_state = edited_callee_ws.draft.seal().unwrap();
    assert_ne!(
        base_state.key("src/app.ts::handle"),
        edited_callee_state.key("src/app.ts::handle"),
        "callee body change must propagate to cross-file caller Merkle key"
    );
    assert_eq!(
        base_state.key("src/app.ts::health"),
        edited_callee_state.key("src/app.ts::health")
    );

    // 3. Concurrent multi-agent edits to disjoint items (`math.ts::clamp0` vs `app.ts::health`) integrate at G1!
    let mut repo = Repo::new(Gate::new(), base_ws.draft).unwrap();
    let head0 = repo.head_root();

    let agent_a_ws = split_workspace(&[
        (
            "src/app.ts",
            "export function handle(x: number): number { return norm(x) + 10; }\nexport function health(): number { return 200; }\n",
        ),
        (
            "src/math.ts",
            "export function norm(v: number): number { return v * 2; }\nexport function clamp0(v: number): number { if (v <= 0) { return 0; } return v; }\n",
        ),
    ]);
    let agent_b_ws = split_workspace(&[
        (
            "src/app.ts",
            "export function handle(x: number): number { return norm(x) + 10; }\nexport function health(): number { return 204; }\n",
        ),
        (
            "src/math.ts",
            "export function norm(v: number): number { return v * 2; }\nexport function clamp0(v: number): number { if (v < 0) { return 0; } return v; }\n",
        ),
    ]);

    let state_a = agent_a_ws.draft.seal().unwrap();
    let state_b = agent_b_ws.draft.seal().unwrap();

    let mut ch_a = Change::new("agent-a", head0, Level::MeaningChange);
    for slot in diff(&base_state, &state_a) {
        if slot != "src/math.ts"
            && let Some(u) = state_a.get(&slot)
        {
            ch_a = ch_a.put(slot, u.clone());
        }
    }
    let mut ch_b = Change::new("agent-b", head0, Level::MeaningChange);
    for slot in diff(&base_state, &state_b) {
        if slot != "src/app.ts"
            && let Some(u) = state_b.get(&slot)
        {
            ch_b = ch_b.put(slot, u.clone());
        }
    }

    let out_a = repo.submit(ch_a);
    assert!(out_a.is_accepted(), "agent A accepted: {out_a:?}");
    let out_b = repo.submit(ch_b);
    assert!(out_b.is_accepted(), "agent B against stale base must commute at G1: {out_b:?}");
    assert!(
        out_b.path().contains(&rcevc_core::Gear::G1Commute),
        "expected G1Commute in path: {:?}",
        out_b.path()
    );
}
