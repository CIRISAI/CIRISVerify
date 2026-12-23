//! The tree a pipeline lists, read back from disk: `emit_file_manifest`
//! (this crate's walk) against `edition2::file_tree::check_file_tree`
//! (verify's comparison). The two walks are separate code, so each checks
//! the other.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

use ciris_build_tool::edition2::emit_file_manifest;
use ciris_verify_core::edition2::file_manifest;
use ciris_verify_core::edition2::file_tree::{check_file_tree, TreeVerdict, TreeWalk};
use ciris_verify_core::security::build_manifest::ExemptRules;

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

/// A wheel's two folders as they are unpacked.
fn wheel() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    write(r, "ciris_server/__init__.py", b"from ._native import *\n");
    write(r, "ciris_server/cli.py", b"def main():\n    pass\n");
    write(r, "ciris_server/py.typed", b"");
    write(
        r,
        "ciris_server/_native.abi3.so",
        &[0x7f, b'E', b'L', b'F', 0, 1, 2, 3],
    );
    write(r, "ciris_server.libs/libz-1a2b3c.so.1", &[9; 4096]);
    dir
}

fn rules(include: &[&str], dirs: &[&str], exts: &[&str]) -> ExemptRules {
    let own = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect();
    ExemptRules {
        include_roots: own(include),
        exempt_dirs: own(dirs),
        exempt_extensions: own(exts),
    }
}

#[test]
fn the_tree_the_pipeline_listed_reads_equal() {
    let dir = wheel();
    let (m, bytes) = emit_file_manifest(
        dir.path(),
        &rules(&[], &[], &[]),
        "ciris-server",
        "0.7.7",
        "x86_64-unknown-linux-gnu",
    )
    .unwrap();
    assert_eq!(m.files.len(), 5);
    // The reader's side holds the blob, not the pipeline's value.
    let read = file_manifest::decode(&bytes).unwrap();
    for walk in [TreeWalk::WholeRoot, TreeWalk::ListedDirectories] {
        let r = check_file_tree(&read, dir.path(), walk);
        assert_eq!(r.verdict, TreeVerdict::Equal, "{r}");
        assert_eq!((r.listed, r.matched), (5, 5));
    }
}

#[test]
fn installed_beside_other_packages_with_caches() {
    let dir = wheel();
    let (_, bytes) = emit_file_manifest(
        dir.path(),
        &rules(&["ciris_server", "ciris_server.libs"], &[], &[]),
        "ciris-server",
        "0.7.7",
        "x86_64-unknown-linux-gnu",
    )
    .unwrap();
    let m = file_manifest::decode(&bytes).unwrap();
    // What an installer adds around and inside the tree.
    let r = dir.path();
    write(
        r,
        "ciris_server-0.7.7.dist-info/RECORD",
        b"rewritten at install",
    );
    write(r, "ciris_server-0.7.7.dist-info/INSTALLER", b"pip\n");
    write(r, "requests/__init__.py", b"another package");
    write(r, "ciris_server/__pycache__/__init__.cpython-312.pyc", b"c");
    write(r, "ciris_server/__pycache__/cli.cpython-312.pyc", b"c");

    // The caches an installer compiles are unlisted files (CC 3.1.2.1): the
    // tree is not equal while they stand, and they are counted apart.
    let shared = check_file_tree(&m, r, TreeWalk::ListedDirectories);
    assert_eq!(shared.verdict, TreeVerdict::NotEqual, "{shared}");
    assert_eq!((shared.matched, shared.unlisted.count), (5, 0));
    assert_eq!(shared.unlisted_cache_files, 2);
    assert!(shared.root_entries_not_walked);

    // Without them the installed tree is the listed tree.
    fs::remove_dir_all(r.join("ciris_server/__pycache__")).unwrap();
    let shared = check_file_tree(&m, r, TreeWalk::ListedDirectories);
    assert_eq!(shared.verdict, TreeVerdict::Equal, "{shared}");

    // The same directory read as the tree's alone is not the tree.
    let whole = check_file_tree(&m, r, TreeWalk::WholeRoot);
    assert_eq!(whole.verdict, TreeVerdict::NotEqual);
    assert_eq!(whole.unlisted.count, 3);
}

#[test]
fn every_single_change_to_a_listed_file_is_seen() {
    let dir = wheel();
    let (m, _) = emit_file_manifest(
        dir.path(),
        &rules(&[], &[], &[]),
        "ciris-server",
        "0.7.7",
        "x86_64-unknown-linux-gnu",
    )
    .unwrap();
    for f in &m.files {
        let p = dir.path().join(&f.path);
        let was = fs::read(&p).unwrap();

        // One bit, same length (an empty file gains a byte).
        let mut other = was.clone();
        match other.first_mut() {
            Some(b) => *b ^= 1,
            None => other.push(b'\n'),
        }
        fs::write(&p, &other).unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::NotEqual, "{}", f.path);
        assert_eq!(r.mismatched.paths, core::slice::from_ref(&f.path));

        fs::remove_file(&p).unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.missing.paths, core::slice::from_ref(&f.path));

        fs::write(&p, &was).unwrap();
        let r = check_file_tree(&m, dir.path(), TreeWalk::WholeRoot);
        assert_eq!(r.verdict, TreeVerdict::Equal, "{}", f.path);
    }
}

/// The blob carries no walk rules, so the comparison has none to repeat: a
/// file the pipeline's rules left out of the list, and that the build still
/// installs, is an unlisted file on disk. A `.pyc` in a `__pycache__`
/// directory is unlisted too, and counted apart.
#[test]
fn a_file_the_pipeline_exempted_and_still_installs_is_unlisted() {
    let dir = wheel();
    let r = dir.path();
    write(r, "ciris_server/notes.md", b"left out by extension");
    write(r, "ciris_server/__pycache__/cli.cpython-312.pyc", b"c");
    let (m, _) = emit_file_manifest(
        r,
        &rules(&[], &["__pycache__"], &["md"]),
        "ciris-server",
        "0.7.7",
        "x86_64-unknown-linux-gnu",
    )
    .unwrap();
    assert_eq!(m.files.len(), 5);
    let reading = check_file_tree(&m, r, TreeWalk::WholeRoot);
    assert_eq!(reading.verdict, TreeVerdict::NotEqual);
    assert_eq!(reading.unlisted.paths, ["ciris_server/notes.md"]);
    assert_eq!(reading.unlisted_cache_files, 1);
}
