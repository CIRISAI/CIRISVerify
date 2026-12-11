//! `register-edition2` against a scripted server (CIRISVerify#384).
//!
//! No server 0.7.0 exists yet. The server here is scripted from the issue's
//! description of the flow. It drafts the row as the edition-2 payload table
//! states it (CC 2.6.1.4, the build manifest's and the file-tree manifest's
//! rows), reads each posted statement through Verify's row reader, and
//! answers as the issue says the server answers. The fixtures are built by
//! this test; none was recorded from a live server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;

use ciris_build_tool::edition2::{
    emit_file_manifest, register, Draft, Edition2Request, Reply, Transport, TOOL,
};
use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_manifest::{self, BinaryManifest, FunctionLeaf};
use ciris_verify_core::edition2::build_standing::{read_manifest_row, ManifestKind, Reading};
use ciris_verify_core::edition2::file_manifest;
use ciris_verify_core::edition2::{
    hash_digest_value, identity_ref, row_ref, sig_structure, sign_row_statement, thumbprint,
    Digest32,
};
use ciris_verify_core::security::build_manifest::ExemptRules;
use sha2::{Digest as _, Sha256};

const HEAD: [u8; 32] = [0x11; 32];
const ACCEPTANCE: [u8; 32] = [0x22; 32];
const AT: u64 = 1_765_400_000_000;

fn pipeline_key() -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[5; 32], &[105; 32])
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// What the scripted server does wrong, if anything.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Script {
    Honest,
    /// Drafts a descriptor whose manifest_hash is another blob's.
    OtherDigest,
    /// Drafts another project.
    OtherProject,
    /// Drafts another signer (`author` and `sub`): a key the tool does not
    /// hold.
    OtherSigner,
    /// Drafts the row under the other manifest family.
    OtherFamily,
    /// Answers a sig_structure over another payload.
    OtherSigStructure,
    /// Answers 403 to the statement.
    Refuse,
    /// Answers 202 waiting to the statement.
    Waiting,
    /// Reads back a row that stands with its blob not held.
    BlobNotHeld,
}

struct Server {
    script: Script,
    key: CompositeSigningKey,
    log: RefCell<Vec<(String, String, Vec<u8>)>>,
    posted_row: RefCell<Option<Digest32>>,
}

impl Server {
    fn new(script: Script) -> Self {
        Self {
            script,
            key: pipeline_key(),
            log: RefCell::new(Vec::new()),
            posted_row: RefCell::new(None),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.log
            .borrow()
            .iter()
            .map(|(m, p, _)| format!("{m} {p}"))
            .collect()
    }

    /// The draft as a canonical would build it, from the request.
    fn draft(&self, body: &serde_json::Value) -> serde_json::Value {
        let s = |k: &str| body[k].as_str().unwrap().to_owned();
        let tree = body.get("family").and_then(|f| f.as_str()) == Some("provenance:file_manifest");
        let tree = if self.script == Script::OtherFamily {
            !tree
        } else {
            tree
        };
        let (family, stem, member) = if tree {
            (
                "provenance:file_manifest:.target",
                "provenance:file_manifest",
                "tree",
            )
        } else {
            (
                "provenance:build_manifest:.target",
                "provenance:build_manifest",
                "build",
            )
        };
        let mut digest: [u8; 32] = hex::decode(s("manifest_hash")).unwrap().try_into().unwrap();
        if self.script == Script::OtherDigest {
            digest = Sha256::digest(b"another blob").into();
        }
        let project = if self.script == Script::OtherProject {
            "ciris-lens".to_owned()
        } else {
            s("project")
        };
        let signer = if self.script == Script::OtherSigner {
            CompositeSigningKey::from_seeds(&[9; 32], &[109; 32])
        } else {
            CompositeSigningKey::from_seeds(&[5; 32], &[105; 32])
        };
        let iss = identity_ref(&thumbprint(signer.public_key()));
        if self.script != Script::OtherSigner {
            assert_eq!(s("pipeline_key_id"), iss, "the tool names its own key");
        }
        let payload = Value::Map(vec![
            (t("author"), t(&iss)),
            (t("dimension"), t(&format!("{stem}:{}:v1", s("target")))),
            (
                t(member),
                Value::Map(vec![
                    (t("project"), t(&project)),
                    (t("version"), t(&s("version"))),
                    (t("manifest_hash"), hash_digest_value(&digest)),
                    (
                        t("manifest_size"),
                        Value::Uint(body["manifest_size"].as_u64().unwrap()),
                    ),
                ]),
            ),
            (
                t("evidence_refs"),
                Value::Array(vec![hash_digest_value(&digest)]),
            ),
            (t("cohort_scope"), t("federation")),
            (
                t("refs"),
                Value::Map(vec![
                    (t("head"), row_ref(&HEAD)),
                    (
                        t("also"),
                        Value::Map(vec![(
                            t("stands_on"),
                            Value::Array(vec![row_ref(&ACCEPTANCE)]),
                        )]),
                    ),
                ]),
            ),
            (t("asserted_at"), Value::Uint(AT)),
        ]);
        // The protected header and payload as the statement signer writes
        // them; the server holds no private key, and this signature is
        // discarded.
        let st =
            sign_row_statement(&signer, &iss, &iss, "scores", family, &payload, vec![]).unwrap();
        let Value::Tag(18, inner) = cde::decode(&st).unwrap() else {
            panic!("not a COSE_Sign1")
        };
        let a = inner.as_array().unwrap();
        let protected = a[0].as_bytes().unwrap().to_vec();
        let payload = a[2].as_bytes().unwrap().to_vec();
        let ss = if self.script == Script::OtherSigStructure {
            sig_structure(&protected, b"another payload")
        } else {
            sig_structure(&protected, &payload)
        };
        serde_json::json!({
            "protected": hex::encode(protected),
            "payload": hex::encode(payload),
            "sig_structure": hex::encode(ss),
        })
    }

    fn keys(&self) -> BTreeMap<Digest32, CompositePublicKey> {
        let pk = self.key.public_key();
        core::iter::once((thumbprint(pk), pk.clone())).collect()
    }
}

impl Transport for Server {
    fn post_json(&self, path: &str, body: &serde_json::Value) -> anyhow::Result<Reply> {
        self.log.borrow_mut().push((
            "POST".into(),
            path.into(),
            serde_json::to_vec(body).unwrap(),
        ));
        match path {
            "/v1/builds/draft" => Ok(Reply {
                status: 200,
                body: self.draft(body),
            }),
            "/v1/builds" => {
                let st = hex::decode(body["statement"].as_str().unwrap()).unwrap();
                // The statement must read Valid as one family or the other.
                let row = [ManifestKind::FileTree, ManifestKind::Build]
                    .into_iter()
                    .find_map(|k| match read_manifest_row(k, &st, &self.keys()) {
                        Reading::Valid(r) => Some(r),
                        _ => None,
                    })
                    .expect("the posted statement reads Valid");
                *self.posted_row.borrow_mut() = Some(*row.row_id());
                match self.script {
                    Script::Refuse => Ok(Reply {
                        status: 403,
                        body: serde_json::json!({"refusal": "build_manifest_scope_not_granted"}),
                    }),
                    Script::Waiting => Ok(Reply {
                        status: 202,
                        body: serde_json::json!({"state": "waiting", "lacks": ["voice"]}),
                    }),
                    _ => Ok(Reply {
                        status: 201,
                        body: serde_json::json!({"row_id": hex::encode(row.row_id())}),
                    }),
                }
            },
            _ => panic!("POST {path}"),
        }
    }

    fn put_bytes(&self, path: &str, body: &[u8]) -> anyhow::Result<Reply> {
        self.log
            .borrow_mut()
            .push(("PUT".into(), path.into(), body.to_vec()));
        let row = self.posted_row.borrow().expect("PUT after POST");
        assert_eq!(path, format!("/v1/builds/{}/manifest", hex::encode(row)));
        Ok(Reply {
            status: 200,
            body: serde_json::Value::Null,
        })
    }

    fn get(&self, path: &str) -> anyhow::Result<Reply> {
        self.log
            .borrow_mut()
            .push(("GET".into(), path.into(), Vec::new()));
        Ok(Reply {
            status: 200,
            body: serde_json::json!({
                "stands": true,
                "blob_held": self.script != Script::BlobNotHeld,
            }),
        })
    }
}

/// A tree of four files (one under an exempt directory, one with an exempt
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

fn tree_request<'a>(blob: &'a [u8], key: &'a CompositeSigningKey) -> Edition2Request<'a> {
    Edition2Request {
        kind: ManifestKind::FileTree,
        project: "ciris-agent",
        version: "2.9.0",
        target: "python-source-tree",
        blob,
        key,
    }
}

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

#[test]
fn a_tree_registers_end_to_end() {
    let (_d, blob) = tree();
    let key = pipeline_key();
    let server = Server::new(Script::Honest);
    let req = tree_request(&blob, &key);
    let done = register(&server, &req).unwrap();
    assert_eq!(
        server.calls(),
        [
            "POST /v1/builds/draft",
            "POST /v1/builds",
            &format!("PUT /v1/builds/{}/manifest", hex::encode(done.row_id)),
            "GET /v1/builds/ciris-agent/2.9.0?target=python-source-tree",
        ]
    );
    let log = server.log.borrow();
    let draft: serde_json::Value = serde_json::from_slice(&log[0].2).unwrap();
    assert_eq!(
        draft,
        serde_json::json!({
            "project": "ciris-agent",
            "version": "2.9.0",
            "target": "python-source-tree",
            "manifest_hash": hex::encode(Sha256::digest(&blob)),
            "manifest_size": blob.len(),
            "pipeline_key_id": identity_ref(&thumbprint(key.public_key())),
            "family": "provenance:file_manifest",
        })
    );
    // The bytes uploaded are the blob.
    assert_eq!(log[2].2, blob);
    // The posted statement is a file-tree row, signed by the pipeline, over
    // the server's protected header and payload.
    let posted: serde_json::Value = serde_json::from_slice(&log[1].2).unwrap();
    let st = hex::decode(posted["statement"].as_str().unwrap()).unwrap();
    let Reading::Valid(row) = read_manifest_row(ManifestKind::FileTree, &st, &server.keys()) else {
        panic!("posted statement")
    };
    assert_eq!(*row.row_id(), done.row_id);
    assert_eq!(row.target, "python-source-tree");
    let d = Draft::from_json(&server.draft(&draft)).unwrap();
    let Value::Tag(18, inner) = cde::decode(&st).unwrap() else {
        panic!()
    };
    let a = inner.as_array().unwrap();
    assert_eq!(a[0].as_bytes().unwrap(), d.protected.as_slice());
    assert_eq!(a[1], Value::Map(vec![]));
    assert_eq!(a[2].as_bytes().unwrap(), d.payload.as_slice());
}

#[test]
fn a_build_manifest_registers_end_to_end() {
    let blob = binary_blob();
    let key = pipeline_key();
    let server = Server::new(Script::Honest);
    let req = Edition2Request {
        kind: ManifestKind::Build,
        project: "ciris-verify",
        version: "23.16.0",
        target: "x86_64-unknown-linux-gnu",
        blob: &blob,
        key: &key,
    };
    register(&server, &req).unwrap();
    let log = server.log.borrow();
    let draft: serde_json::Value = serde_json::from_slice(&log[0].2).unwrap();
    // A build draft keeps the issue's six members.
    assert_eq!(draft.as_object().unwrap().len(), 6);
    assert!(draft.get("family").is_none());
    let posted: serde_json::Value = serde_json::from_slice(&log[1].2).unwrap();
    let st = hex::decode(posted["statement"].as_str().unwrap()).unwrap();
    assert!(matches!(
        read_manifest_row(ManifestKind::Build, &st, &server.keys()),
        Reading::Valid(_)
    ));
}

/// A draft the tool must not sign: it stops after the draft, and posts
/// nothing.
fn refused_draft(script: Script, needle: &str) {
    let (_d, blob) = tree();
    let key = pipeline_key();
    let server = Server::new(script);
    let err = register(&server, &tree_request(&blob, &key)).unwrap_err();
    assert!(
        format!("{err:#}").contains(needle),
        "{script:?}: {err:#} lacks {needle:?}"
    );
    assert_eq!(server.calls(), ["POST /v1/builds/draft"], "{script:?}");
}

#[test]
fn a_draft_over_another_blob_is_not_signed() {
    refused_draft(Script::OtherDigest, "manifest_hash");
}

#[test]
fn a_draft_for_another_project_is_not_signed() {
    refused_draft(Script::OtherProject, "project");
}

#[test]
fn a_draft_for_another_signer_is_not_signed() {
    // The tool's key does not verify a statement whose kid is another key's.
    refused_draft(Script::OtherSigner, "does not read");
}

#[test]
fn a_draft_under_the_other_family_is_not_signed() {
    refused_draft(Script::OtherFamily, "build_row_wrong_row");
}

#[test]
fn a_draft_whose_sig_structure_is_not_its_own_is_not_signed() {
    refused_draft(Script::OtherSigStructure, "sig_structure");
}

#[test]
fn a_refusal_stops_before_the_upload() {
    let (_d, blob) = tree();
    let key = pipeline_key();
    let server = Server::new(Script::Refuse);
    let err = register(&server, &tree_request(&blob, &key)).unwrap_err();
    assert!(format!("{err:#}").contains("build_manifest_scope_not_granted"));
    assert_eq!(server.calls().len(), 2);
}

#[test]
fn waiting_uploads_the_blob_and_fails() {
    let (_d, blob) = tree();
    let key = pipeline_key();
    let server = Server::new(Script::Waiting);
    let err = register(&server, &tree_request(&blob, &key)).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("202") && msg.contains("voice"), "{msg}");
    let calls = server.calls();
    assert_eq!(calls.len(), 3);
    assert!(calls[2].starts_with("PUT "));
}

#[test]
fn a_row_whose_blob_is_not_held_fails() {
    let (_d, blob) = tree();
    let key = pipeline_key();
    let server = Server::new(Script::BlobNotHeld);
    let err = register(&server, &tree_request(&blob, &key)).unwrap_err();
    assert!(format!("{err:#}").contains("blob is held"));
    assert_eq!(server.calls().len(), 4);
}
