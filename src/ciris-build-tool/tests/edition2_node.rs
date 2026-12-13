//! `register-edition2` against a server 0.7.0 node (CIRISVerify#384,
//! 23.16.1): the draft, the statement, the blob PUT and the read-back,
//! through the tool's own HTTP transport against an in-process HTTP node.
//!
//! The node drafts each row the way persist v62.9.0's producers do
//! (`ask::produce::{build_manifest, file_manifest, build_approval}`), written
//! here by hand from Verify's constants rather than through the tool's own
//! row builder, and reads every statement it is sent through Verify's
//! edition-2 row reader under the pipeline's key and every blob through
//! Verify's blob checks. Nothing here has run against a live server 0.7.0.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::type_complexity)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ciris_build_tool::edition2::routes::{
    self, register_drafted, HttpTransport, Registered, Transport, Wait,
};
use ciris_build_tool::edition2::{
    check_tree_blob, emit_file_manifest, kind_of_token, kind_token, load_key, pipeline_of,
    sign_draft, statement_parts, BuildSubject, ServerDraft, SignedDraft, DEFAULT_MAX_SKEW_MS,
};
use ciris_crypto::composite::{
    assemble_composite, CompositePublicKey, CompositeSigningKey, MLDSA65_SIG_LEN,
};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_manifest::{self, BinaryManifest, FunctionLeaf};
use ciris_verify_core::edition2::build_standing::{
    check_blob, check_file_blob, read_manifest_row, BuildRow, ManifestKind, Reading,
};
use ciris_verify_core::edition2::file_manifest::{self, FileEntry, FileManifest};
use ciris_verify_core::edition2::{
    hash_digest_value, identity_ref_thumbprint, row_ref, sig_structure, thumbprint, Digest32,
    EDITION, ROW_CTY, ROW_TYP,
};
use ciris_verify_core::security::build_manifest::ExemptRules;
use sha2::{Digest as _, Sha256};

const HEAD: Digest32 = [0x11; 32];
const ACCEPTANCE: Digest32 = [0x22; 32];
const FIXTURE: &str = include_str!("fixtures/edition2_node_routes.json");
const CONTEXT_KATS: &str =
    include_str!("../../ciris-crypto/tests/vectors/composite/composite_context_v1.json");
const DRAFT_KATS: &str =
    include_str!("../../ciris-crypto/tests/vectors/composite/mldsa65_ed25519_draft_kats.json");

fn pipeline_key() -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[5; 32], &[105; 32])
}

fn keys_of(k: &CompositePublicKey) -> BTreeMap<Digest32, CompositePublicKey> {
    core::iter::once((thumbprint(k), k.clone())).collect()
}

fn now() -> u64 {
    routes::now_ms().unwrap()
}

/// A tree of three files the build installs, one exempt directory and one
/// exempt extension, and its blob.
fn tree() -> (tempfile::TempDir, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    std::fs::create_dir_all(r.join("ciris_engine/logic")).unwrap();
    std::fs::create_dir_all(r.join("__pycache__")).unwrap();
    std::fs::write(r.join("main.py"), b"print('hi')\n").unwrap();
    std::fs::write(r.join("ciris_engine/__init__.py"), b"").unwrap();
    std::fs::write(r.join("ciris_engine/logic/core.py"), b"x = 1\n").unwrap();
    std::fs::write(r.join("ciris_engine/logic/core.pyc"), b"\x00").unwrap();
    std::fs::write(r.join("__pycache__/main.cpython-312.pyc"), b"\x00").unwrap();
    let (_, bytes) =
        emit_file_manifest(r, &rules(), "ciris-agent", "2.9.0", "python-source-tree").unwrap();
    (dir, bytes)
}

fn rules() -> ExemptRules {
    ExemptRules {
        include_roots: vec![],
        exempt_dirs: vec!["__pycache__".into()],
        exempt_extensions: vec!["pyc".into()],
    }
}

fn binary_blob() -> Vec<u8> {
    let m = BinaryManifest::new(
        "ciris-verify",
        "23.16.1",
        "x86_64-unknown-linux-gnu",
        [7; 32],
        vec![FunctionLeaf {
            name: "ciris_verify_init".into(),
            offset: 0,
            size: 16,
            hash: [1; 32],
        }],
        true,
        "ciris-manifest-tool/23.16.1",
    )
    .unwrap();
    build_manifest::encode(&m).unwrap()
}

fn subject<'a>(kind: ManifestKind, blob: &'a [u8], cites: &'a [Digest32]) -> BuildSubject<'a> {
    let (project, version, target) = match kind {
        ManifestKind::Build => ("ciris-verify", "23.16.1", "x86_64-unknown-linux-gnu"),
        _ => ("ciris-agent", "2.9.0", "python-source-tree"),
    };
    BuildSubject {
        kind,
        project,
        version,
        target,
        blob,
        cites,
    }
}

// =============================================================================
// The node's drafter: persist v62.9.0's producers, by hand
// =============================================================================

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// What a draft request asks for, as the node reads it.
#[derive(Clone, Debug)]
struct Ask {
    kind: ManifestKind,
    project: String,
    version: String,
    target: String,
    manifest_hash: Digest32,
    manifest_size: u64,
    pipeline_key_id: String,
    cites: Vec<Digest32>,
}

fn digest_of(s: &str) -> Digest32 {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn read_ask(body: &serde_json::Value) -> Ask {
    let mut members: Vec<&str> = body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "cites",
            "kind",
            "manifest_hash",
            "manifest_size",
            "pipeline_key_id",
            "project",
            "target",
            "version"
        ]
    );
    let s = |k: &str| body[k].as_str().unwrap().to_owned();
    Ask {
        kind: kind_of_token(body["kind"].as_str().unwrap()).unwrap(),
        project: s("project"),
        version: s("version"),
        target: s("target"),
        manifest_hash: digest_of(body["manifest_hash"].as_str().unwrap()),
        manifest_size: body["manifest_size"].as_u64().unwrap(),
        pipeline_key_id: s("pipeline_key_id"),
        cites: body["cites"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| digest_of(c.as_str().unwrap()))
            .collect(),
    }
}

/// How the node bends a draft, for the refusal tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bend {
    None,
    /// `cohort_scope` another placement.
    Placement,
    /// A member the tool does not write.
    ExtraMember,
    /// Another version in the descriptor.
    Version,
    /// `asserted_at` an hour back.
    Backdated,
    /// A `sig_structure` over other bytes.
    SigStructure,
    /// No `refs.also.stands_on`.
    NoAcceptance,
}

/// The draft of `ask`'s row as persist's producer writes it: the members
/// sorted (the CDE encoder sorts in any case), `refs` built as persist's
/// `Refs::value` builds it, the header as `row_protected` writes it.
fn persist_draft(ask: &Ask, asserted_at: u64, bend: Bend) -> serde_json::Value {
    let kid = identity_ref_thumbprint(&ask.pipeline_key_id).expect("an identity ref");
    let iss = ask.pipeline_key_id.as_str();
    let asserted_at = if bend == Bend::Backdated {
        asserted_at - 3_600_000
    } else {
        asserted_at
    };
    let stem = match ask.kind {
        ManifestKind::Build => "provenance:build_manifest",
        ManifestKind::FileTree => "provenance:file_manifest",
        ManifestKind::Approval => "agent_files:build",
    };
    let digest = hash_digest_value(&ask.manifest_hash);
    let mut also: Vec<(Value, Value)> = Vec::new();
    if !ask.cites.is_empty() {
        let mut c: Vec<Value> = ask.cites.iter().map(row_ref).collect();
        c.sort_by_key(cde::encode);
        also.push((t("cites"), Value::Array(c)));
    }
    if bend != Bend::NoAcceptance {
        also.push((t("stands_on"), Value::Array(vec![row_ref(&ACCEPTANCE)])));
    }
    let mut refs = vec![(t("head"), row_ref(&HEAD))];
    if !also.is_empty() {
        refs.push((t("also"), Value::Map(also)));
    }
    let mut m = vec![
        (t("author"), t(iss)),
        (t("dimension"), t(&format!("{stem}:{}:v1", ask.target))),
        (t("evidence_refs"), Value::Array(vec![digest.clone()])),
        (
            t("cohort_scope"),
            t(if bend == Bend::Placement {
                "community"
            } else {
                "federation"
            }),
        ),
        (t("asserted_at"), Value::Uint(asserted_at)),
        (t("refs"), Value::Map(refs)),
    ];
    if ask.kind != ManifestKind::Approval {
        let member = if ask.kind == ManifestKind::Build {
            "build"
        } else {
            "tree"
        };
        let version = if bend == Bend::Version {
            "9.9.9"
        } else {
            ask.version.as_str()
        };
        m.push((
            t(member),
            Value::Map(vec![
                (t("project"), t(&ask.project)),
                (t("version"), t(version)),
                (t("manifest_hash"), digest),
                (t("manifest_size"), Value::Uint(ask.manifest_size)),
            ]),
        ));
    }
    if bend == Bend::ExtraMember {
        m.push((t("note"), t("added by the node")));
    }
    let payload = Value::Map(m);
    // persist `row_protected`: alg, cty, kid, the CWT claims (iss, sub, iat
    // in seconds, edition), typ, row type, family.
    let protected = cde::encode(&Value::Map(vec![
        (Value::int(1), Value::int(ciris_crypto::composite::COSE_ALG)),
        (Value::int(3), t(ROW_CTY)),
        (Value::int(4), Value::Bytes(kid.to_vec())),
        (
            Value::int(15),
            Value::Map(vec![
                (Value::int(1), t(iss)),
                (Value::int(2), t(iss)),
                (Value::int(6), Value::Uint(asserted_at / 1000)),
                (Value::int(-70003), Value::Uint(EDITION)),
            ]),
        ),
        (Value::int(16), t(ROW_TYP)),
        (Value::int(-70001), t("scores")),
        (Value::int(-70002), t(ask.kind.family())),
    ]));
    let payload = cde::encode(&payload);
    let sig = if bend == Bend::SigStructure {
        sig_structure(&protected, b"other")
    } else {
        sig_structure(&protected, &payload)
    };
    serde_json::json!({
        "protected": hex::encode(&protected),
        "payload": hex::encode(&payload),
        "sig_structure": hex::encode(&sig),
    })
}

// =============================================================================
// The in-process HTTP node
// =============================================================================

/// How the node answers.
#[derive(Clone, Debug)]
struct Plan {
    /// 202s before the draft.
    draft_waits: usize,
    /// 403 to the draft with this refusal.
    draft_refusal: Option<String>,
    bend: Bend,
    /// The statement's status: 201, 202 or 403.
    statement_status: u16,
    /// Read-backs that list the row with `lacks` before it stands.
    read_waits: usize,
    /// After the waits: the row stands (else `stands: false`, no lacks).
    stands: bool,
    /// The read-back lists the row with a refusal.
    read_refusal: Option<String>,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            draft_waits: 0,
            draft_refusal: None,
            bend: Bend::None,
            statement_status: 201,
            read_waits: 0,
            stands: true,
            read_refusal: None,
        }
    }
}

#[derive(Default)]
struct Held {
    /// `METHOD name` per call, as the fixture's `flow`.
    calls: Vec<String>,
    /// The last draft request, and the draft answered.
    asked: Option<Ask>,
    drafts: Vec<ServerDraft>,
    /// Rows admitted: row id → (kind, row).
    rows: BTreeMap<String, (ManifestKind, BuildRow)>,
    /// Blobs held, by row id.
    blobs: BTreeMap<String, Vec<u8>>,
    draft_asks: usize,
    reads: usize,
}

struct Node {
    plan: Plan,
    key: CompositePublicKey,
    held: Mutex<Held>,
}

struct Request {
    method: String,
    path: String,
    content_type: Option<String>,
    authorization: Option<String>,
    body: Vec<u8>,
}

fn read_request(s: &mut std::net::TcpStream) -> Option<Request> {
    let mut r = BufReader::new(s.try_clone().ok()?);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let (mut len, mut content_type, mut authorization) = (0usize, None, None);
    loop {
        let mut h = String::new();
        r.read_line(&mut h).ok()?;
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':')?;
        match k.to_ascii_lowercase().as_str() {
            "content-length" => len = v.trim().parse().ok()?,
            "content-type" => content_type = Some(v.trim().to_owned()),
            "authorization" => authorization = Some(v.trim().to_owned()),
            _ => {},
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).ok()?;
    Some(Request {
        method,
        path,
        content_type,
        authorization,
        body,
    })
}

fn respond(s: &mut std::net::TcpStream, status: u16, body: &serde_json::Value) {
    let b = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        b.len()
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(&b);
    let _ = s.flush();
}

impl Node {
    fn start(plan: Plan) -> (Arc<Self>, String) {
        let node = Arc::new(Self {
            plan,
            key: pipeline_key().public_key().clone(),
            held: Mutex::new(Held::default()),
        });
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let n = Arc::clone(&node);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { break };
                if let Some(req) = read_request(&mut s) {
                    let (status, body) = n.answer(&req);
                    respond(&mut s, status, &body);
                }
            }
        });
        (node, base)
    }

    fn calls(&self) -> Vec<String> {
        self.held.lock().unwrap().calls.clone()
    }

    fn answer(&self, req: &Request) -> (u16, serde_json::Value) {
        let mut h = self.held.lock().unwrap();
        assert_eq!(req.authorization, None, "no bearer token was set");
        let json = || serde_json::from_slice::<serde_json::Value>(&req.body).unwrap();
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", routes::DRAFT) => {
                h.calls.push("POST draft".into());
                let ask = read_ask(&json());
                h.draft_asks += 1;
                if let Some(r) = &self.plan.draft_refusal {
                    return (403, serde_json::json!({ "refusal": r }));
                }
                if h.draft_asks <= self.plan.draft_waits {
                    return (
                        202,
                        serde_json::json!({"waiting": true, "lacks": ["grant_voices"]}),
                    );
                }
                let d = persist_draft(&ask, now(), self.plan.bend);
                h.drafts.push(ServerDraft::from_json(&d).unwrap());
                h.asked = Some(ask);
                (200, d)
            },
            ("POST", routes::REGISTER) => {
                h.calls.push("POST statement".into());
                let body = json();
                assert_eq!(body.as_object().unwrap().len(), 1, "{{statement}} only");
                let statement = hex::decode(body["statement"].as_str().unwrap()).unwrap();
                let ask = h.asked.clone().expect("a draft first");
                // The statement is the draft, signed: Verify's row reader
                // under the pipeline's key reads it Valid.
                let (p, q) = statement_parts(&statement).unwrap();
                let d = h.drafts.last().unwrap();
                assert_eq!((&p, &q), (&d.protected, &d.payload), "the draft as drafted");
                let row = match read_manifest_row(ask.kind, &statement, &keys_of(&self.key)) {
                    Reading::Valid(r) => r,
                    other => return (400, serde_json::json!({"refusal": other.token()})),
                };
                let id = hex::encode(row.row_id());
                h.rows.insert(id.clone(), (ask.kind, row));
                match self.plan.statement_status {
                    403 => (
                        403,
                        serde_json::json!({"refusal": "build_manifest_scope_not_granted\u{1b}[2J"}),
                    ),
                    202 => (
                        202,
                        serde_json::json!({"waiting": true, "lacks": ["grant_acceptance"]}),
                    ),
                    s => (s, serde_json::json!({ "row_id": id })),
                }
            },
            ("PUT", p) if p.starts_with("/v1/builds/") && p.ends_with("/manifest") => {
                h.calls.push("PUT manifest".into());
                assert_eq!(
                    req.content_type.as_deref(),
                    Some("application/octet-stream")
                );
                let id = p
                    .trim_start_matches("/v1/builds/")
                    .trim_end_matches("/manifest")
                    .to_owned();
                let Some((kind, row)) = h.rows.get(&id) else {
                    return (404, serde_json::json!({"refusal": "no such row"}));
                };
                // The blob as Verify checks it against its row.
                let ok = match kind {
                    ManifestKind::Build => check_blob(row, &req.body).map(|_| ()),
                    ManifestKind::FileTree => check_file_blob(row, &req.body).map(|_| ()),
                    ManifestKind::Approval => Ok(()),
                };
                if let Err(e) = ok {
                    return (403, serde_json::json!({"refusal": e.token()}));
                }
                if *kind == ManifestKind::Approval {
                    file_manifest::decode(&req.body).unwrap();
                    let d: Digest32 = Sha256::digest(&req.body).into();
                    assert!(row.evidence_refs.contains(&d));
                }
                h.blobs.insert(id, req.body.clone());
                (204, serde_json::Value::Null)
            },
            ("GET", p) => {
                h.calls.push("GET read_back".into());
                let ask = h.asked.clone().unwrap();
                assert_eq!(
                    p,
                    routes::read_back(&ask.project, &ask.version, &ask.target)
                );
                h.reads += 1;
                let waiting = h.reads <= self.plan.read_waits;
                let rows: Vec<serde_json::Value> = h
                    .rows
                    .keys()
                    .map(|id| {
                        let held = h.blobs.contains_key(id);
                        if let Some(r) = &self.plan.read_refusal {
                            serde_json::json!({"row_id": id, "stands": false, "blob_held": held, "refusal": r})
                        } else if waiting {
                            serde_json::json!({"row_id": id, "stands": false, "blob_held": held, "lacks": ["grant_voices"]})
                        } else {
                            serde_json::json!({"row_id": id, "stands": self.plan.stands, "blob_held": held})
                        }
                    })
                    .collect();
                (200, serde_json::json!({ "rows": rows }))
            },
            (m, p) => panic!("unexpected {m} {p}"),
        }
    }
}

fn quick() -> Wait {
    Wait {
        deadline: Duration::from_secs(5),
        interval: Duration::from_millis(20),
    }
}

fn run_with(
    plan: Plan,
    kind: ManifestKind,
    blob: &[u8],
    cites: &[Digest32],
    wait: Wait,
) -> (Arc<Node>, anyhow::Result<(SignedDraft, Registered)>) {
    let (node, base) = Node::start(plan);
    let t = HttpTransport::new(&base, None, false).unwrap();
    let r = register_drafted(
        &t,
        &pipeline_key(),
        &subject(kind, blob, cites),
        now(),
        DEFAULT_MAX_SKEW_MS,
        wait,
    );
    (node, r)
}

fn flow() -> Vec<String> {
    let f: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    f["flow"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_owned())
        .collect()
}

// =============================================================================
// The routes
// =============================================================================

#[test]
fn the_routes_are_the_fixtures() {
    let f: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    let i = &f["inputs"];
    let blob = hex::decode(i["blob_hex"].as_str().unwrap()).unwrap();
    let cites: Vec<Digest32> = i["cites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| digest_of(c.as_str().unwrap()))
        .collect();
    let s = BuildSubject {
        kind: kind_of_token(i["kind"].as_str().unwrap()).unwrap(),
        project: i["project"].as_str().unwrap(),
        version: i["version"].as_str().unwrap(),
        target: i["target"].as_str().unwrap(),
        blob: &blob,
        cites: &cites,
    };
    assert_eq!(f["draft"]["method"], "POST");
    assert_eq!(routes::DRAFT, f["draft"]["path"]);
    assert_eq!(
        routes::draft_body(&s, i["pipeline_key_id"].as_str().unwrap()),
        f["draft"]["body"]
    );
    assert_eq!(f["statement"]["method"], "POST");
    assert_eq!(routes::REGISTER, f["statement"]["path"]);
    let statement = hex::decode(i["statement_hex"].as_str().unwrap()).unwrap();
    assert_eq!(routes::statement_body(&statement), f["statement"]["body"]);
    assert_eq!(f["manifest"]["method"], "PUT");
    assert_eq!(
        routes::manifest_put(&digest_of(i["row_id"].as_str().unwrap())),
        f["manifest"]["path"]
    );
    assert_eq!(
        routes::read_back(s.project, s.version, s.target),
        f["read_back"]["path"]
    );
    for k in f["_meta"]["kinds"].as_array().unwrap() {
        let k = k.as_str().unwrap();
        assert_eq!(kind_token(kind_of_token(k).unwrap()), k);
    }
}

// =============================================================================
// The composite signature
// =============================================================================

fn seed_files(dir: &std::path::Path, ml: &[u8], ed: &[u8]) -> CompositeSigningKey {
    std::fs::write(dir.join("ml.seed"), ml).unwrap();
    std::fs::write(dir.join("ed.seed"), ed).unwrap();
    load_key(&dir.join("ml.seed"), &dir.join("ed.seed")).unwrap()
}

/// The key the tool loads from two seed files signs a fixed message to the
/// exact bytes of CIRISVerify#326's empty-context known answer, and its
/// Ed25519 half over the JOSE draft's `Sig_structure` is the draft's own
/// (the ML-DSA half of that draft is hedged, so only its validity is
/// compared).
#[test]
fn the_loaded_key_signs_the_326_known_answers() {
    let dir = tempfile::tempdir().unwrap();
    let f: serde_json::Value = serde_json::from_str(CONTEXT_KATS).unwrap();
    let c = f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "empty_context_same_key")
        .unwrap();
    let h = |k: &str| hex::decode(c[k].as_str().unwrap()).unwrap();
    assert!(h("ctx_hex").is_empty());
    let key = seed_files(dir.path(), &h("mldsa_seed_hex"), &h("ed25519_seed_hex"));
    assert_eq!(key.public_key().as_bytes().as_slice(), h("pk_hex"));
    assert_eq!(key.sign(&h("m_hex")).unwrap(), h("s_hex"));

    let j: serde_json::Value = serde_json::from_str(DRAFT_KATS).unwrap();
    let j = &j["jose_06"];
    let h = |k: &str| hex::decode(j[k].as_str().unwrap()).unwrap();
    let key = seed_files(dir.path(), &h("mldsa_seed_hex"), &h("ed25519_seed_hex"));
    assert_eq!(key.public_key().as_bytes().as_slice(), h("pub_hex"));
    let kid = h("kid_hex");
    let payload = h("payload_hex");
    let mut prot = vec![0xa2, 0x01, 0x38, 0x3a, 0x04, 0x40 | kid.len() as u8];
    prot.extend_from_slice(&kid);
    let m = sig_structure(&prot, &payload);
    let ours = key.sign(&m).unwrap();
    let theirs = h("signature_hex");
    key.public_key().verify(&m, &ours).unwrap();
    key.public_key().verify(&m, &theirs).unwrap();
    assert_eq!(ours[MLDSA65_SIG_LEN..], theirs[MLDSA65_SIG_LEN..]);
}

/// For each family, the statement the tool signs over a node's draft
/// carries the bound-hybrid composite `assemble_composite` builds from its
/// two halves over the draft's `sig_structure`, and reads Valid through
/// Verify's row reader under the pipeline's key.
#[test]
fn the_statement_over_a_draft_is_the_bound_composite() {
    let key = pipeline_key();
    let (_d, tree_blob) = tree();
    let bin = binary_blob();
    let tree_row = [[0x44; 32]];
    for (kind, blob, cites) in [
        (ManifestKind::Build, bin.as_slice(), &[][..]),
        (ManifestKind::FileTree, tree_blob.as_slice(), &[][..]),
        (ManifestKind::Approval, tree_blob.as_slice(), &tree_row[..]),
    ] {
        let s = subject(kind, blob, cites);
        let ask = read_ask(&routes::draft_body(&s, &pipeline_of(&key)));
        let at = now();
        let draft = ServerDraft::from_json(&persist_draft(&ask, at, Bend::None)).unwrap();
        let signed = sign_draft(&key, &s, &draft, at, DEFAULT_MAX_SKEW_MS).unwrap();
        assert_eq!(signed.refs.head, HEAD);
        assert_eq!(signed.refs.stands_on, ACCEPTANCE);
        assert_eq!(signed.refs.asserted_at, at);
        let Value::Tag(18, inner) = cde::decode(&signed.statement).unwrap() else {
            panic!()
        };
        let Some([Value::Bytes(p), Value::Map(u), Value::Bytes(q), Value::Bytes(sig)]) =
            inner.as_array()
        else {
            panic!("{kind:?}: not a COSE_Sign1")
        };
        assert!(u.is_empty());
        assert_eq!((p, q), (&draft.protected, &draft.payload));
        let ed: [u8; 64] = sig[MLDSA65_SIG_LEN..].try_into().unwrap();
        let assembled = assemble_composite(
            key.public_key(),
            &draft.sig_structure,
            &sig[..MLDSA65_SIG_LEN],
            &ed,
        )
        .unwrap();
        assert_eq!(&assembled, sig, "{kind:?}");
        let Reading::Valid(row) =
            read_manifest_row(kind, &signed.statement, &keys_of(key.public_key()))
        else {
            panic!("{kind:?} does not read")
        };
        assert_eq!(*row.row_id(), signed.row_id);
        assert_eq!(row.cites, cites.to_vec());
        // Another key's reader refuses it.
        let other = CompositeSigningKey::from_seeds(&[6; 32], &[106; 32]);
        assert!(!matches!(
            read_manifest_row(kind, &signed.statement, &keys_of(other.public_key())),
            Reading::Valid(_)
        ));
    }
}

/// A draft is signed only if it is the row the tool writes itself.
#[test]
fn a_bent_draft_is_not_signed() {
    let key = pipeline_key();
    let (_d, blob) = tree();
    let s = subject(ManifestKind::FileTree, &blob, &[]);
    let ask = read_ask(&routes::draft_body(&s, &pipeline_of(&key)));
    let at = now();
    for (bend, needle) in [
        (Bend::Placement, "cohort_scope differs"),
        (Bend::ExtraMember, "note is added"),
        (Bend::Version, "tree differs"),
        (Bend::Backdated, "asserted_at"),
        (Bend::SigStructure, "sig_structure"),
        (Bend::NoAcceptance, "stands_on"),
    ] {
        let draft = ServerDraft::from_json(&persist_draft(&ask, at, bend)).unwrap();
        let e = format!(
            "{:#}",
            sign_draft(&key, &s, &draft, at, DEFAULT_MAX_SKEW_MS).unwrap_err()
        );
        assert!(e.contains(needle), "{bend:?}: {e}");
    }
    // A draft for another pipeline's key: its header names another kid.
    let other = CompositeSigningKey::from_seeds(&[6; 32], &[106; 32]);
    let mut ask2 = ask.clone();
    ask2.pipeline_key_id = pipeline_of(&other);
    let draft = ServerDraft::from_json(&persist_draft(&ask2, at, Bend::None)).unwrap();
    assert!(sign_draft(&key, &s, &draft, at, DEFAULT_MAX_SKEW_MS).is_err());
    // A draft that cites what the build does not.
    let mut ask3 = ask;
    ask3.cites = vec![[0x55; 32]];
    let draft = ServerDraft::from_json(&persist_draft(&ask3, at, Bend::None)).unwrap();
    let e = format!(
        "{:#}",
        sign_draft(&key, &s, &draft, at, DEFAULT_MAX_SKEW_MS).unwrap_err()
    );
    assert!(e.contains("cites"), "{e}");
}

// =============================================================================
// The tree blob
// =============================================================================

#[test]
fn the_tree_blob_round_trips_through_verify() {
    let (dir, bytes) = tree();
    let m = file_manifest::decode(&bytes).unwrap();
    assert_eq!(file_manifest::encode(&m).unwrap(), bytes);
    let paths: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "ciris_engine/__init__.py",
            "ciris_engine/logic/core.py",
            "main.py"
        ]
    );
    // The same tree walked again gives the same bytes.
    let (_, again) = emit_file_manifest(
        dir.path(),
        &rules(),
        "ciris-agent",
        "2.9.0",
        "python-source-tree",
    )
    .unwrap();
    assert_eq!(again, bytes);
    check_tree_blob(&bytes, "ciris-agent", "2.9.0", "python-source-tree").unwrap();
    // And Verify's blob check against the tool's own row passes.
    let key = pipeline_key();
    let s = subject(ManifestKind::FileTree, &bytes, &[]);
    let (statement, _) =
        ciris_build_tool::edition2::mint_statement(&key, &s.with_refs(HEAD, ACCEPTANCE, now()))
            .unwrap();
    let Reading::Valid(row) = read_manifest_row(
        ManifestKind::FileTree,
        &statement,
        &keys_of(key.public_key()),
    ) else {
        panic!()
    };
    check_file_blob(&row, &bytes).unwrap();
}

#[test]
fn a_malformed_or_oversized_tree_is_refused_locally() {
    let (_d, bytes) = tree();
    // Another project, version or target.
    for (p, v, tg) in [
        ("other", "2.9.0", "python-source-tree"),
        ("ciris-agent", "2.9.1", "python-source-tree"),
        ("ciris-agent", "2.9.0", "x86_64-unknown-linux-gnu"),
    ] {
        assert!(check_tree_blob(&bytes, p, v, tg).is_err());
    }
    // Not a file manifest at all, and a truncated one: Verify's codec's
    // refusal tokens.
    let e = check_tree_blob(&binary_blob(), "ciris-agent", "2.9.0", "python-source-tree")
        .unwrap_err()
        .to_string();
    assert!(e.contains("file_manifest_"), "{e}");
    let e = check_tree_blob(
        &bytes[..bytes.len() - 1],
        "ciris-agent",
        "2.9.0",
        "python-source-tree",
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("file_manifest_"), "{e}");
    // A blob over 8 MiB is refused before decoding.
    let big = vec![0u8; file_manifest::MAX_BLOB_LEN + 1];
    let e = check_tree_blob(&big, "ciris-agent", "2.9.0", "python-source-tree")
        .unwrap_err()
        .to_string();
    assert!(e.contains("8 MiB"), "{e}");
    // A tree whose listing is over 8 MiB is refused by the builder.
    let files: Vec<FileEntry> = (0..120_000)
        .map(|i| FileEntry {
            path: format!("pkg/module_{i:08}_with_a_long_name_to_fill_the_listing.py"),
            size: 1,
            sha256: [0; 32],
        })
        .collect();
    let refused = FileManifest::new("ciris-agent", "2.9.0", "python-source-tree", "t", files)
        .and_then(|m| file_manifest::encode(&m));
    assert!(refused.is_err());
    // A statement over a blob the row does not describe is not sent.
    let key = pipeline_key();
    let s = subject(ManifestKind::FileTree, &bytes, &[]);
    let at = now();
    let ask = read_ask(&routes::draft_body(&s, &pipeline_of(&key)));
    let draft = ServerDraft::from_json(&persist_draft(&ask, at, Bend::None)).unwrap();
    let bad = subject(ManifestKind::FileTree, b"not a tree", &[]);
    assert!(sign_draft(&key, &bad, &draft, at, DEFAULT_MAX_SKEW_MS).is_err());
}

// =============================================================================
// The flow against the node
// =============================================================================

#[test]
fn a_tree_registers_with_the_node() {
    let (_d, blob) = tree();
    let (node, r) = run_with(Plan::default(), ManifestKind::FileTree, &blob, &[], quick());
    let (signed, reg) = r.unwrap();
    assert_eq!(node.calls(), flow());
    assert_eq!(reg.read_back["row_id"], hex::encode(signed.row_id));
    assert_eq!(reg.read_back["stands"], true);
    assert_eq!(reg.read_back["blob_held"], true);
    let h = node.held.lock().unwrap();
    assert_eq!(h.blobs[&hex::encode(signed.row_id)], blob);
}

#[test]
fn a_build_registers_with_the_node() {
    let bin = binary_blob();
    let cites = [[0x66; 32]];
    let (node, r) = run_with(Plan::default(), ManifestKind::Build, &bin, &cites, quick());
    let (signed, _) = r.unwrap();
    assert_eq!(node.calls(), flow());
    let h = node.held.lock().unwrap();
    let (kind, row) = &h.rows[&hex::encode(signed.row_id)];
    assert_eq!(*kind, ManifestKind::Build);
    assert_eq!(row.cites, cites.to_vec());
    assert_eq!(h.asked.as_ref().unwrap().cites, cites.to_vec());
}

#[test]
fn a_tree_and_its_approval_register_with_the_node() {
    let (_d, blob) = tree();
    let (node, base) = Node::start(Plan::default());
    let t = HttpTransport::new(&base, None, false).unwrap();
    let key = pipeline_key();
    let (tree_signed, _) = register_drafted(
        &t,
        &key,
        &subject(ManifestKind::FileTree, &blob, &[]),
        now(),
        DEFAULT_MAX_SKEW_MS,
        quick(),
    )
    .unwrap();
    let cites = [tree_signed.row_id];
    let (a, reg) = register_drafted(
        &t,
        &key,
        &subject(ManifestKind::Approval, &blob, &cites),
        now(),
        DEFAULT_MAX_SKEW_MS,
        quick(),
    )
    .unwrap();
    assert_eq!(reg.read_back["stands"], true);
    let h = node.held.lock().unwrap();
    assert_eq!(h.rows.len(), 2);
    assert_eq!(
        h.rows[&hex::encode(a.row_id)].1.cites,
        vec![tree_signed.row_id]
    );
}

fn fails(plan: Plan, wait: Wait, needle: &str, calls: &[&str]) -> String {
    let (_d, blob) = tree();
    let (node, r) = run_with(plan.clone(), ManifestKind::FileTree, &blob, &[], wait);
    let e = format!("{:#}", r.unwrap_err());
    assert!(e.contains(needle), "{plan:?}: {e}");
    assert!(!e.chars().any(char::is_control), "{e:?}");
    let got = node.calls();
    let mut want: Vec<String> = calls.iter().map(|c| (*c).to_owned()).collect();
    // Polled calls are counted once each in `calls`.
    want.dedup();
    let mut seen = got.clone();
    seen.dedup();
    assert_eq!(seen, want, "{plan:?}: {got:?}");
    e
}

#[test]
fn a_draft_refusal_is_surfaced() {
    fails(
        Plan {
            draft_refusal: Some("build_manifest_scope_not_granted".into()),
            ..Plan::default()
        },
        quick(),
        "refused: build_manifest_scope_not_granted",
        &["POST draft"],
    );
}

#[test]
fn a_statement_refusal_is_surfaced() {
    fails(
        Plan {
            statement_status: 403,
            ..Plan::default()
        },
        quick(),
        "refused: build_manifest_scope_not_granted",
        &["POST draft", "POST statement"],
    );
}

#[test]
fn waiting_then_standing_passes() {
    let (_d, blob) = tree();
    let plan = Plan {
        draft_waits: 2,
        statement_status: 202,
        read_waits: 3,
        ..Plan::default()
    };
    let (node, r) = run_with(plan, ManifestKind::FileTree, &blob, &[], quick());
    r.unwrap();
    let h = node.held.lock().unwrap();
    assert_eq!(h.draft_asks, 3);
    assert_eq!(h.reads, 4);
}

#[test]
fn waiting_past_the_deadline_fails() {
    let e = fails(
        Plan {
            read_waits: usize::MAX,
            ..Plan::default()
        },
        Wait {
            deadline: Duration::from_millis(300),
            interval: Duration::from_millis(50),
        },
        "still waiting",
        &[
            "POST draft",
            "POST statement",
            "PUT manifest",
            "GET read_back",
        ],
    );
    assert!(e.contains("grant_voices"), "{e}");
    let e = fails(
        Plan {
            draft_waits: usize::MAX,
            ..Plan::default()
        },
        Wait {
            deadline: Duration::from_millis(300),
            interval: Duration::from_millis(50),
        },
        "still waiting",
        &["POST draft"],
    );
    assert!(e.contains("grant_voices"), "{e}");
}

#[test]
fn a_row_that_does_not_stand_fails() {
    fails(
        Plan {
            stands: false,
            ..Plan::default()
        },
        quick(),
        "does not stand",
        &[
            "POST draft",
            "POST statement",
            "PUT manifest",
            "GET read_back",
        ],
    );
    fails(
        Plan {
            read_refusal: Some("build_row_stands_on_nothing".into()),
            ..Plan::default()
        },
        quick(),
        "is refused: build_row_stands_on_nothing",
        &[
            "POST draft",
            "POST statement",
            "PUT manifest",
            "GET read_back",
        ],
    );
}

#[test]
fn a_bent_draft_stops_before_anything_is_posted() {
    fails(
        Plan {
            bend: Bend::ExtraMember,
            ..Plan::default()
        },
        quick(),
        "not the row this tool writes",
        &["POST draft"],
    );
}

// =============================================================================
// The binary
// =============================================================================

fn cli(base: &str, tree: &std::path::Path, keys: &std::path::Path) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_ciris-build-sign"))
        .args(["register-edition2", "--server", base])
        .args(["--project", "ciris-agent", "--version", "2.9.0"])
        .args(["--target", "python-source-tree", "--tree"])
        .arg(tree)
        .args([
            "--tree-exempt-dir",
            "__pycache__",
            "--tree-exempt-ext",
            "pyc",
        ])
        .arg("--ed25519-seed")
        .arg(keys.join("ed.seed"))
        .arg("--mldsa-secret")
        .arg(keys.join("ml.seed"))
        .args(["--wait-secs", "5", "--poll-secs", "1"])
        .env_remove("REGISTRY_ADMIN_TOKEN")
        .env_remove("REGISTRY_URL")
        .output()
        .unwrap()
}

#[test]
fn the_binary_registers_and_exits_non_zero_on_a_refusal() {
    let (d, _) = tree();
    let keys = tempfile::tempdir().unwrap();
    std::fs::write(keys.path().join("ml.seed"), [5u8; 32]).unwrap();
    std::fs::write(keys.path().join("ed.seed"), [105u8; 32]).unwrap();

    let (node, base) = Node::start(Plan::default());
    let out = cli(&base, d.path(), keys.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("stands"), "{err}");
    assert_eq!(node.calls(), flow());

    let (node, base) = Node::start(Plan {
        statement_status: 403,
        ..Plan::default()
    });
    let out = cli(&base, d.path(), keys.path());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("build_manifest_scope_not_granted"), "{err}");
    assert_eq!(node.calls(), ["POST draft", "POST statement"]);
}

/// A transport written for 23.16.0 (no `put_bytes`) still builds, and the
/// 0.7.0 flow refuses to run on it at the PUT.
#[test]
fn an_old_transport_cannot_put() {
    struct Old;
    impl Transport for Old {
        fn post_json(&self, _: &str, _: &serde_json::Value) -> anyhow::Result<routes::Reply> {
            unreachable!()
        }
        fn get(&self, _: &str) -> anyhow::Result<routes::Reply> {
            unreachable!()
        }
    }
    assert!(Old.put_bytes("/v1/builds/x/manifest", b"x").is_err());
}
