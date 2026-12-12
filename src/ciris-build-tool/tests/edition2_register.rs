//! `ciris-build-sign`'s edition-2 rows (CIRISVerify#384): the tree blob, the
//! row payload, the signed statement and its check, which need no server;
//! and the provisional registration over HTTP against
//! `tests/fixtures/edition2_routes.json` and a scripted server. The fixture
//! was written by hand from the server branch's route list; nothing here
//! was recorded from a live server.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::type_complexity)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;

use ciris_build_tool::edition2::routes::{self, register, HttpTransport, Reply, Transport};
use ciris_build_tool::edition2::{
    assemble_statement, blob_bound, check_binary_blob, check_statement, emit_file_manifest,
    mint_statement, pipeline_of, row_payload, sign_given, RowRequest, DEFAULT_MAX_SKEW_MS,
    REPLICATION_LIMIT, TOOL,
};
use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_manifest::{self, BinaryManifest, FunctionLeaf};
use ciris_verify_core::edition2::build_standing::{
    read_approval_row, read_manifest_row, ManifestKind, Reading,
};
use ciris_verify_core::edition2::file_manifest;
use ciris_verify_core::edition2::{
    hash_digest_value, row_ref, sig_structure, sign_row_statement, thumbprint, Digest32,
};
use ciris_verify_core::security::build_manifest::ExemptRules;
use sha2::{Digest as _, Sha256};

const HEAD: Digest32 = [0x11; 32];
const ACCEPTANCE: Digest32 = [0x22; 32];
const BUILD_ROW: Digest32 = [0x33; 32];
const AT: u64 = 1_765_400_000_000;
const FIXTURE: &str = include_str!("fixtures/edition2_routes.json");

fn pipeline_key() -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[5; 32], &[105; 32])
}

fn keys_of(k: &CompositeSigningKey) -> BTreeMap<Digest32, CompositePublicKey> {
    let pk = k.public_key();
    core::iter::once((thumbprint(pk), pk.clone())).collect()
}

/// A tree of five files (one under an exempt directory, one with an exempt
/// extension) and its blob.
fn tree() -> (tempfile::TempDir, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    fs::create_dir_all(r.join("ciris_engine/logic")).unwrap();
    fs::create_dir_all(r.join("__pycache__")).unwrap();
    fs::write(r.join("main.py"), b"print('hi')\n").unwrap();
    fs::write(r.join("ciris_engine/__init__.py"), b"").unwrap();
    fs::write(r.join("ciris_engine/logic/core.py"), b"x = 1\n").unwrap();
    fs::write(r.join("ciris_engine/logic/core.pyc"), b"\x00").unwrap();
    fs::write(r.join("__pycache__/main.cpython-312.pyc"), b"\x00").unwrap();
    let rules = ExemptRules {
        include_roots: vec![],
        exempt_dirs: vec!["__pycache__".into()],
        exempt_extensions: vec!["pyc".into()],
    };
    let (_, bytes) =
        emit_file_manifest(r, &rules, "ciris-agent", "2.9.0", "python-source-tree").unwrap();
    (dir, bytes)
}

fn binary_blob() -> Vec<u8> {
    let m = BinaryManifest::new(
        "ciris-verify",
        "23.16.0",
        "x86_64-unknown-linux-gnu",
        [7; 32],
        vec![FunctionLeaf {
            name: "ciris_verify_init".into(),
            offset: 0,
            size: 16,
            hash: [1; 32],
        }],
        true,
        "ciris-manifest-tool/23.16.0",
    )
    .unwrap();
    build_manifest::encode(&m).unwrap()
}

fn request<'a>(kind: ManifestKind, blob: &'a [u8], cites: &'a [Digest32]) -> RowRequest<'a> {
    let (project, version, target) = match kind {
        ManifestKind::Build => ("ciris-verify", "23.16.0", "x86_64-unknown-linux-gnu"),
        _ => ("ciris-agent", "2.9.0", "python-source-tree"),
    };
    RowRequest {
        kind,
        project,
        version,
        target,
        blob,
        head: HEAD,
        stands_on: ACCEPTANCE,
        cites,
        asserted_at: AT,
    }
}

/// The protected header and payload bytes of a statement.
fn parts(statement: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let Value::Tag(18, inner) = cde::decode(statement).unwrap() else {
        panic!("not COSE_Sign1")
    };
    let Value::Array(a) = *inner else {
        panic!("not an array")
    };
    match (&a[0], &a[2]) {
        (Value::Bytes(p), Value::Bytes(q)) => (p.clone(), q.clone()),
        _ => panic!("not bytes"),
    }
}

// =============================================================================
// Without a server
// =============================================================================

#[test]
fn the_tree_blob_lists_the_installed_files_sorted() {
    let (_d, bytes) = tree();
    let m = file_manifest::decode(&bytes).unwrap();
    let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "ciris_engine/__init__.py",
            "ciris_engine/logic/core.py",
            "main.py"
        ]
    );
    assert_eq!(m.files[2].size, 12);
    assert_eq!(
        m.files[2].sha256,
        <[u8; 32]>::from(Sha256::digest(b"print('hi')\n"))
    );
    assert_eq!(m.tool, TOOL);
    assert_eq!(m.target, "python-source-tree");
    // The same tree gives the same bytes.
    assert_eq!(tree().1, bytes);
}

/// A build row and a tree row, minted and read back by Verify's reader as
/// the standing reads them.
#[test]
fn build_and_tree_rows_mint_and_read_back() {
    let key = pipeline_key();
    let (_d, tree_blob) = tree();
    let bin = binary_blob();
    for (kind, blob) in [
        (ManifestKind::Build, bin.as_slice()),
        (ManifestKind::FileTree, tree_blob.as_slice()),
    ] {
        let cites = [BUILD_ROW];
        let req = request(kind, blob, &cites);
        let (statement, row_id) = mint_statement(&key, &req).unwrap();
        let Reading::Valid(row) = read_manifest_row(kind, &statement, &keys_of(&key)) else {
            panic!("{kind:?} does not read")
        };
        assert_eq!(*row.row_id(), row_id);
        assert_eq!(row.pipeline(), pipeline_of(&key));
        assert_eq!(
            (
                row.project.as_str(),
                row.version.as_str(),
                row.target.as_str()
            ),
            (req.project, req.version, req.target)
        );
        let digest: Digest32 = Sha256::digest(blob).into();
        assert_eq!(row.manifest_hash, digest);
        assert_eq!(row.manifest_size, blob.len() as u64);
        assert_eq!(row.evidence_refs, vec![digest]);
        assert_eq!(row.head, HEAD);
        assert_eq!(row.stands_on, Some(ACCEPTANCE));
        assert_eq!(row.cites, vec![BUILD_ROW]);
        let p = row_payload(&req, &pipeline_of(&key)).unwrap();
        assert_eq!(
            p.get_text("cohort_scope").and_then(Value::as_text),
            Some("federation")
        );
        // The other family's reader refuses it.
        let other = if kind == ManifestKind::Build {
            ManifestKind::FileTree
        } else {
            ManifestKind::Build
        };
        assert!(!matches!(
            read_manifest_row(other, &statement, &keys_of(&key)),
            Reading::Valid(_)
        ));
    }
}

#[test]
fn an_approval_mints_and_cites_its_build() {
    let key = pipeline_key();
    let (_d, blob) = tree();
    let cites = [BUILD_ROW];
    let req = request(ManifestKind::Approval, &blob, &cites);
    let (statement, row_id) = mint_statement(&key, &req).unwrap();
    let Reading::Valid(row) = read_approval_row(&statement, &keys_of(&key)) else {
        panic!("the approval does not read")
    };
    assert_eq!(*row.row_id(), row_id);
    assert_eq!(row.target, "python-source-tree");
    assert_eq!(row.cites, vec![BUILD_ROW]);
    assert_eq!(
        row.evidence_refs,
        vec![<[u8; 32]>::from(Sha256::digest(&blob))]
    );
    let p = row_payload(&req, &pipeline_of(&key)).unwrap();
    for absent in ["build", "tree", "score", "subject_key_ids"] {
        assert!(p.get_text(absent).is_none(), "{absent}");
    }
    // An approval citing no row is not minted.
    let e = mint_statement(&key, &request(ManifestKind::Approval, &blob, &[]))
        .unwrap_err()
        .to_string();
    assert!(e.contains("--cites"), "{e}");
}

/// A draft as a canonical would hand it in: a statement of `kind` signed
/// with `row_type` over `payload`, split into its header and payload.
fn draft(kind: ManifestKind, row_type: &str, payload: &Value) -> (Vec<u8>, Vec<u8>) {
    let key = pipeline_key();
    let iss = pipeline_of(&key);
    let st = sign_row_statement(
        &key,
        &iss,
        &iss,
        row_type,
        kind.family(),
        payload,
        Vec::new(),
    )
    .unwrap();
    parts(&st)
}

fn honest_payload(req: &RowRequest<'_>) -> Value {
    row_payload(req, &pipeline_of(&pipeline_key())).unwrap()
}

/// `payload` with member `k` set to `v` (added when absent).
fn set(payload: &Value, k: &str, v: Value) -> Value {
    let Value::Map(m) = payload else { panic!() };
    let mut m: Vec<(Value, Value)> = m
        .iter()
        .filter(|(key, _)| key.as_text() != Some(k))
        .cloned()
        .collect();
    m.push((Value::Text(k.into()), v));
    Value::Map(m)
}

/// Sign the draft for `req` at `AT`, the default skew.
fn sign_draft(req: &RowRequest<'_>, protected: &[u8], payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    sign_given(
        &pipeline_key(),
        req,
        protected,
        payload,
        &sig_structure(protected, payload),
        AT,
        DEFAULT_MAX_SKEW_MS,
    )
}

#[test]
fn an_honest_draft_is_signed_and_checks() {
    let key = pipeline_key();
    let (_d, blob) = tree();
    let req = request(ManifestKind::FileTree, &blob, &[]);
    // The drafter fills head, stands_on and the instant; the tool's own
    // request names other ones, and the draft's are taken.
    let drafted = RowRequest {
        head: [0x44; 32],
        stands_on: [0x55; 32],
        asserted_at: AT + 60_000,
        ..req
    };
    let (protected, payload) = draft(ManifestKind::FileTree, "scores", &honest_payload(&drafted));
    let signed = sign_draft(&req, &protected, &payload).unwrap();
    let row_id = check_statement(&key, &drafted, &signed).unwrap();
    let Reading::Valid(row) = read_manifest_row(ManifestKind::FileTree, &signed, &keys_of(&key))
    else {
        panic!()
    };
    assert_eq!(
        (*row.row_id(), row.head, row.stands_on),
        (row_id, [0x44; 32], Some([0x55; 32]))
    );
    // A Sig_structure over another payload: not signed.
    let mut other = payload.clone();
    other.push(0);
    let e = sign_given(
        &key,
        &req,
        &protected,
        &payload,
        &sig_structure(&protected, &other),
        AT,
        DEFAULT_MAX_SKEW_MS,
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("not signed"), "{e}");
    // A signature by another key over the same bytes does not check.
    let stranger = CompositeSigningKey::from_seeds(&[9; 32], &[109; 32]);
    let sig = stranger.sign(&sig_structure(&protected, &payload)).unwrap();
    assert!(check_statement(&key, &req, &assemble_statement(&protected, &payload, &sig)).is_err());
}

/// The review's drafts (CIRISVerify#384): each is refused before signing.
#[test]
fn a_draft_that_is_not_this_build_is_not_signed() {
    let (_d, blob) = tree();
    let req = request(ManifestKind::FileTree, &blob, &[]);
    let honest = honest_payload(&req);
    let tree_of = |p: &Value| p.get_text("tree").unwrap().clone();
    let tree_with = |k: &str, v: Value| set(&honest, "tree", set(&tree_of(&honest), k, v));
    let other_cites = [BUILD_ROW];
    let mut drafts: Vec<(&str, (Vec<u8>, Vec<u8>))> = vec![
        (
            "version",
            draft(
                ManifestKind::FileTree,
                "scores",
                &tree_with("version", Value::Text("2.9.1".into())),
            ),
        ),
        (
            "target",
            draft(
                ManifestKind::FileTree,
                "scores",
                &honest_payload(&RowRequest {
                    target: "py3-none-any",
                    ..req
                }),
            ),
        ),
        (
            "size",
            draft(
                ManifestKind::FileTree,
                "scores",
                &tree_with("manifest_size", Value::Uint(blob.len() as u64 + 1)),
            ),
        ),
        (
            "added cites",
            draft(
                ManifestKind::FileTree,
                "scores",
                &honest_payload(&RowRequest {
                    cites: &other_cites,
                    ..req
                }),
            ),
        ),
        (
            "extra evidence",
            draft(
                ManifestKind::FileTree,
                "scores",
                &set(
                    &honest,
                    "evidence_refs",
                    Value::Array(vec![
                        hash_digest_value(&<[u8; 32]>::from(Sha256::digest(&blob))),
                        hash_digest_value(&[0x66; 32]),
                    ]),
                ),
            ),
        ),
        (
            "extra member",
            draft(
                ManifestKind::FileTree,
                "scores",
                &set(&honest, "note", Value::Text("x".into())),
            ),
        ),
        (
            "another placement",
            draft(
                ManifestKind::FileTree,
                "scores",
                &set(&honest, "cohort_scope", Value::Text("self".into())),
            ),
        ),
    ];
    // A supersedes naming an earlier row of the pipeline.
    let Value::Map(refs) = honest.get_text("refs").unwrap().clone() else {
        panic!()
    };
    let mut refs = refs;
    refs.push((Value::Text("target".into()), row_ref(&[0x77; 32])));
    drafts.push((
        "supersedes",
        draft(
            ManifestKind::FileTree,
            "supersedes",
            &set(&honest, "refs", Value::Map(refs)),
        ),
    ));
    // Backdated an hour.
    drafts.push((
        "backdated",
        draft(
            ManifestKind::FileTree,
            "scores",
            &honest_payload(&RowRequest {
                asserted_at: AT - 3_600_000,
                ..req
            }),
        ),
    ));
    for (what, (protected, payload)) in drafts {
        let r = sign_draft(&req, &protected, &payload);
        assert!(r.is_err(), "{what}: signed");
        assert!(r.unwrap_err().to_string().contains("not signed"), "{what}");
    }
}

#[test]
fn a_build_blob_must_name_the_build() {
    let bin = binary_blob();
    check_binary_blob(&bin, "ciris-verify", "23.16.0", "x86_64-unknown-linux-gnu").unwrap();
    for (p, v, t) in [
        ("ciris-agent", "23.16.0", "x86_64-unknown-linux-gnu"),
        ("ciris-verify", "23.15.0", "x86_64-unknown-linux-gnu"),
        ("ciris-verify", "23.16.0", "aarch64-unknown-linux-gnu"),
    ] {
        assert!(check_binary_blob(&bin, p, v, t).is_err(), "{p} {v} {t}");
    }
}

/// The file-manifest walk refuses what would make `files` wrong.
#[cfg(unix)]
#[test]
fn the_tree_walk_refuses_links_and_bad_include_roots() {
    use std::os::unix::fs::symlink;
    let walk = |dir: &std::path::Path, include: &[&str], exts: &[&str]| {
        let rules = ExemptRules {
            include_roots: include.iter().map(|s| (*s).to_owned()).collect(),
            exempt_dirs: vec![],
            exempt_extensions: exts.iter().map(|s| (*s).to_owned()).collect(),
        };
        emit_file_manifest(dir, &rules, "ciris-agent", "2.9.0", "python-source-tree")
            .map(|(m, _)| m.files.len())
            .map_err(|e| e.to_string())
    };
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.py"), b"x").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    fs::create_dir_all(r.join("pkg")).unwrap();
    fs::write(r.join("pkg/a.py"), b"a").unwrap();
    assert_eq!(walk(r, &[], &[]), Ok(1));
    // A link to a file: refused, naming it; exempted by extension: skipped.
    symlink(r.join("pkg/a.py"), r.join("pkg/b.lnk")).unwrap();
    let e = walk(r, &[], &[]).unwrap_err();
    assert!(
        e.contains("pkg/b.lnk") && e.contains("symbolic link"),
        "{e}"
    );
    assert_eq!(walk(r, &[], &["lnk"]), Ok(1));
    fs::remove_file(r.join("pkg/b.lnk")).unwrap();
    // An include root that is a link to a directory outside the tree.
    symlink(outside.path(), r.join("ext")).unwrap();
    let e = walk(r, &["ext"], &[]).unwrap_err();
    assert!(e.contains("ext") && e.contains("symbolic link"), "{e}");
    fs::remove_file(r.join("ext")).unwrap();
    // An include root that resolves outside the tree.
    let up = format!(
        "../{}",
        outside.path().file_name().unwrap().to_string_lossy()
    );
    let e = walk(r, &[&up], &[]).unwrap_err();
    assert!(e.contains("outside the tree"), "{e}");
    // A missing include root.
    let e = walk(r, &["pkg", "missing"], &[]).unwrap_err();
    assert!(
        e.contains("missing") && e.contains("not in the tree"),
        "{e}"
    );
    assert_eq!(walk(r, &["pkg"], &[]), Ok(1));
}

#[test]
fn a_statement_for_another_build_does_not_check() {
    let key = pipeline_key();
    let (_d, blob) = tree();
    let req = request(ManifestKind::FileTree, &blob, &[]);
    let (statement, _) = mint_statement(&key, &req).unwrap();
    let mut longer = blob.clone();
    longer.push(0);
    for (what, other) in [
        (
            "evidence_refs",
            request(ManifestKind::FileTree, &longer, &[]),
        ),
        (
            "project",
            RowRequest {
                project: "ciris-lens",
                ..request(ManifestKind::FileTree, &blob, &[])
            },
        ),
        (
            "version",
            RowRequest {
                version: "2.9.1",
                ..request(ManifestKind::FileTree, &blob, &[])
            },
        ),
        (
            "target",
            RowRequest {
                target: "py3-none-any",
                ..request(ManifestKind::FileTree, &blob, &[])
            },
        ),
    ] {
        let e = check_statement(&key, &other, &statement)
            .unwrap_err()
            .to_string();
        assert!(e.contains(what), "{what}: {e}");
    }
    // Signed by a key the request does not name.
    let stranger = CompositeSigningKey::from_seeds(&[9; 32], &[109; 32]);
    assert!(check_statement(&stranger, &req, &statement).is_err());
}

#[test]
fn the_blob_bound_warns_at_one_mib_and_refuses_over_eight() {
    assert_eq!(blob_bound(REPLICATION_LIMIT).unwrap(), None);
    let w = blob_bound(REPLICATION_LIMIT + 1).unwrap().unwrap();
    assert!(w.contains("CIRISEdge#1070"), "{w}");
    assert!(blob_bound(file_manifest::MAX_BLOB_LEN).unwrap().is_some());
    let e = blob_bound(file_manifest::MAX_BLOB_LEN + 1)
        .unwrap_err()
        .to_string();
    assert!(e.contains("8 MiB"), "{e}");
    assert_eq!(REPLICATION_LIMIT, 1 << 20);
    assert_eq!(file_manifest::MAX_BLOB_LEN, 8 << 20);
}

// =============================================================================
// The provisional routes
// =============================================================================

fn fixture() -> serde_json::Value {
    serde_json::from_str(FIXTURE).unwrap()
}

#[test]
fn the_routes_are_the_fixtures() {
    let f = fixture();
    let i = &f["inputs"];
    let hash: Digest32 = hex::decode(i["manifest_hash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let statement = hex::decode(i["statement_hex"].as_str().unwrap()).unwrap();
    let blob = hex::decode(i["blob_hex"].as_str().unwrap()).unwrap();
    assert_eq!(f["register"]["method"], "POST");
    assert_eq!(routes::REGISTER, f["register"]["path"]);
    assert_eq!(
        routes::register_body(&statement, &blob),
        f["register"]["body"]
    );
    assert_eq!(
        routes::by_version(i["version"].as_str().unwrap()),
        f["by_version"]["path"]
    );
    assert_eq!(routes::by_hash(&hash), f["by_hash"]["path"]);
    assert_eq!(
        routes::manifest_by_hash(&hash),
        f["manifest_by_hash"]["path"]
    );
}

/// What the scripted server does wrong, if anything.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Script {
    Honest,
    /// Answers 403 to the registration, with a terminal escape in the body.
    Refuse,
    /// Answers 202 waiting to the registration.
    Waiting,
    /// Reads back the row as not standing.
    NotStanding,
    /// Reads back another row standing, and not the one posted.
    OtherRow,
    /// Does not hold the blob.
    BlobMissing,
    /// Serves other bytes for the blob.
    BlobOther,
}

/// A server scripted on the fixture's routes: it reads each posted statement
/// through Verify's reader (a tree row or an approval) and keeps the blob
/// and the rows over it.
struct Server {
    script: Script,
    key: CompositeSigningKey,
    log: RefCell<Vec<String>>,
    held: RefCell<BTreeMap<Digest32, (Vec<u8>, Vec<Digest32>)>>,
}

impl Server {
    fn new(script: Script) -> Self {
        Self {
            script,
            key: pipeline_key(),
            log: RefCell::new(Vec::new()),
            held: RefCell::new(BTreeMap::new()),
        }
    }

    fn reply(status: u16, body: &serde_json::Value) -> Reply {
        Reply {
            status,
            body: serde_json::to_vec(body).unwrap(),
        }
    }

    /// The flow's calls, named as the fixture's `flow`.
    fn flow(&self) -> Vec<String> {
        self.log.borrow().clone()
    }
}

impl Transport for Server {
    fn post_json(&self, path: &str, body: &serde_json::Value) -> anyhow::Result<Reply> {
        assert_eq!(path, routes::REGISTER);
        self.log.borrow_mut().push("POST register".into());
        let mut members: Vec<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(members, ["manifest", "statement"]);
        let statement = hex::decode(body["statement"].as_str().unwrap()).unwrap();
        let blob = hex::decode(body["manifest"].as_str().unwrap()).unwrap();
        let digest: Digest32 = Sha256::digest(&blob).into();
        let keys = keys_of(&self.key);
        let row = [ManifestKind::FileTree, ManifestKind::Approval]
            .into_iter()
            .find_map(|k| match read_manifest_row(k, &statement, &keys) {
                Reading::Valid(r) => Some(r),
                _ => None,
            });
        let Some(row) = row else {
            return Ok(Self::reply(
                400,
                &serde_json::json!({"refusal": "statement_invalid"}),
            ));
        };
        assert!(row.evidence_refs.contains(&digest), "the blob is the row's");
        match self.script {
            Script::Refuse => {
                return Ok(Self::reply(
                    403,
                    &serde_json::json!({"refusal": "build_manifest_scope_not_granted\u{1b}[2J"}),
                ))
            },
            Script::Waiting => {
                return Ok(Self::reply(202, &serde_json::json!({"lacks": ["voice"]})))
            },
            _ => {},
        }
        let mut held = self.held.borrow_mut();
        let e = held.entry(digest).or_insert_with(|| (blob, Vec::new()));
        e.1.push(*row.row_id());
        Ok(Self::reply(
            201,
            &serde_json::json!({"row_id": hex::encode(row.row_id())}),
        ))
    }

    fn get(&self, path: &str) -> anyhow::Result<Reply> {
        let held = self.held.borrow();
        let (digest, (blob, rows)) = held.iter().next().unwrap();
        if path == routes::by_hash(digest) {
            self.log.borrow_mut().push("GET by_hash".into());
            let rows: Vec<serde_json::Value> = match self.script {
                Script::OtherRow => vec![serde_json::json!({"row_id": hex::encode([0x99; 32]), "stands": true})],
                s => rows
                    .iter()
                    .map(|r| serde_json::json!({"row_id": hex::encode(r), "stands": s != Script::NotStanding}))
                    .collect(),
            };
            return Ok(Self::reply(200, &serde_json::json!({ "rows": rows })));
        }
        if path == routes::manifest_by_hash(digest) {
            self.log.borrow_mut().push("GET manifest_by_hash".into());
            return Ok(match self.script {
                Script::BlobMissing => Self::reply(404, &serde_json::Value::Null),
                Script::BlobOther => Reply {
                    status: 200,
                    body: b"other bytes".to_vec(),
                },
                _ => Reply {
                    status: 200,
                    body: blob.clone(),
                },
            });
        }
        panic!("unexpected GET {path}");
    }
}

fn run(script: Script) -> (Server, anyhow::Result<routes::Registered>) {
    let key = pipeline_key();
    let (_d, blob) = tree();
    let req = request(ManifestKind::FileTree, &blob, &[]);
    let (statement, row_id) = mint_statement(&key, &req).unwrap();
    let server = Server::new(script);
    let r = register(&server, &statement, &row_id, &blob);
    (server, r)
}

#[test]
fn a_tree_registers_on_the_fixture_routes() {
    let (server, r) = run(Script::Honest);
    let done = r.unwrap();
    assert_eq!(done.read_back["rows"][0]["stands"], true);
    let flow: Vec<String> = fixture()["flow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(server.flow(), flow);
}

/// The tool's second signing: the approval over the same blob, citing the
/// tree row, registered after it.
#[test]
fn a_tree_and_its_approval_register() {
    let key = pipeline_key();
    let (_d, blob) = tree();
    let req = request(ManifestKind::FileTree, &blob, &[]);
    let (statement, row_id) = mint_statement(&key, &req).unwrap();
    let cites = [row_id];
    let areq = RowRequest {
        kind: ManifestKind::Approval,
        cites: &cites,
        ..req
    };
    let (approval, a_id) = mint_statement(&key, &areq).unwrap();
    let server = Server::new(Script::Honest);
    register(&server, &statement, &row_id, &blob).unwrap();
    let done = register(&server, &approval, &a_id, &blob).unwrap();
    assert_eq!(done.read_back["rows"].as_array().unwrap().len(), 2);
    let Reading::Valid(row) = read_approval_row(&approval, &keys_of(&key)) else {
        panic!()
    };
    assert_eq!(row.cites, vec![row_id]);
}

fn fails(script: Script, needle: &str, calls: usize) -> String {
    let (server, r) = run(script);
    let e = format!("{:#}", r.unwrap_err());
    assert!(e.contains(needle), "{script:?}: {e}");
    assert_eq!(
        server.flow().len(),
        calls,
        "{script:?}: {:?}",
        server.flow()
    );
    e
}

#[test]
fn a_refusal_stops_the_run_and_is_echoed_clean() {
    let e = fails(Script::Refuse, "build_manifest_scope_not_granted", 1);
    assert!(!e.chars().any(char::is_control), "{e:?}");
}

#[test]
fn waiting_fails_the_run() {
    fails(Script::Waiting, "202 waiting", 1);
}

#[test]
fn a_row_that_does_not_stand_fails() {
    fails(Script::NotStanding, "does not say row", 2);
}

#[test]
fn a_read_back_about_another_row_fails() {
    fails(Script::OtherRow, "does not list row", 2);
}

#[test]
fn a_blob_not_held_fails() {
    fails(Script::BlobMissing, "the blob is not held", 3);
}

#[test]
fn a_blob_served_as_other_bytes_fails() {
    fails(Script::BlobOther, "other bytes", 3);
}

#[test]
fn a_bearer_token_needs_https() {
    let t = || Some("token".to_owned());
    let e = HttpTransport::new("http://registry.example", t(), false)
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("not https"), "{e}");
    assert!(HttpTransport::new("http://registry.example", t(), true).is_ok());
    assert!(HttpTransport::new("https://registry.example", t(), false).is_ok());
    assert!(HttpTransport::new("http://registry.example", None, false).is_ok());
}
