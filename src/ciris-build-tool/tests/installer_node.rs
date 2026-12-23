//! `register-installer` against a node that keeps the contract agreed with the
//! server (CIRISVerify#412, CIRISServer#1102): one row, its file list, then the
//! chunks of a standing row.
//!
//! The node drafts the row by hand from Verify's constants, not through the
//! tool's own writer, reads what it is sent through Verify's reader and checks,
//! and joins the chunks itself. Nothing here has run against a live server.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Result};
use ciris_build_tool::edition2::installer::{
    chunk_path, chunks_path, cut, draft_body, mint, send, sign_draft, CutInstaller,
    InstallerSubject, Pace, RowRefs, Sent,
};
use ciris_build_tool::edition2::routes::{self, Reply, Transport, Wait};
use ciris_build_tool::edition2::{pipeline_of, ServerDraft, DEFAULT_MAX_SKEW_MS};
use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::build_standing::{Reading, AGENT_FILES_FAMILY};
use ciris_verify_core::edition2::chunk_manifest::{ChunkManifest, CHUNK_LEN};
use ciris_verify_core::edition2::installer::{
    check_chunk_manifest, check_installer_blob, read_installer_row, FileCheck, InstallerFile,
    InstallerRow,
};
use ciris_verify_core::edition2::{
    hash_digest_value, identity_ref_thumbprint, row_ref, sig_structure, thumbprint, Digest32,
    EDITION, ROW_CTY, ROW_TYP,
};
use serde_json::{json, Value as J};
use sha2::{Digest as _, Sha256};

const HEAD: Digest32 = [0x11; 32];
const ACCEPTANCE: Digest32 = [0x22; 32];
const CITED: [Digest32; 2] = [[0x44; 32], [0x33; 32]];
const EARLIER: Digest32 = [0x55; 32];

fn key() -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[5; 32], &[105; 32])
}

fn pace() -> Pace {
    Pace {
        wait: Wait {
            deadline: Duration::from_millis(400),
            interval: Duration::from_millis(1),
        },
        tries: 3,
        pause: Duration::from_millis(1),
    }
}

/// `len` bytes that differ from chunk to chunk.
fn installer_file(dir: &tempfile::TempDir, len: usize) -> PathBuf {
    let path = dir.path().join("ciris-agent-3.1.1-linux-x86_64.bin");
    let mut f = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    let mut left = len;
    let mut n = 0u64;
    while left > 0 {
        let block = Sha256::digest(n.to_le_bytes()).repeat(32);
        let take = left.min(block.len());
        f.write_all(&block[..take]).unwrap();
        left -= take;
        n += 1;
    }
    f.into_inner().unwrap();
    path
}

fn cut_it(path: &std::path::Path) -> CutInstaller {
    cut(path, "ciris-agent", "3.1.1", "linux-x86_64").unwrap()
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The draft a store writes for the request, by hand.
fn draft(ask: &J, asserted_at: u64, swapped: bool) -> ServerDraft {
    let s = |k: &str| ask[k].as_str().unwrap();
    let digest = |v: &J| -> Digest32 {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let iss = s("pipeline_key_id");
    let mut cites: Vec<Value> = ask["cites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| row_ref(&digest(c)))
        .collect();
    cites.sort_by_key(cde::encode);
    let mut refs = vec![
        (t("head"), row_ref(&HEAD)),
        (
            t("also"),
            Value::Map(vec![
                (t("cites"), Value::Array(cites)),
                (t("stands_on"), Value::Array(vec![row_ref(&ACCEPTANCE)])),
            ]),
        ),
    ];
    let mut row_type = "scores";
    if !ask["supersedes"].is_null() {
        refs.push((t("target"), row_ref(&digest(&ask["supersedes"]))));
        row_type = "supersedes";
    }
    let mut evidence = vec![
        hash_digest_value(&digest(&ask["manifest_hash"])),
        hash_digest_value(&digest(&ask["installer_digest"])),
    ];
    if swapped {
        evidence.reverse();
    }
    let payload = cde::encode(&Value::Map(vec![
        (t("author"), t(iss)),
        (
            t("dimension"),
            t(&format!("agent_files:installer:{}:v1", s("target"))),
        ),
        (t("evidence_refs"), Value::Array(evidence)),
        (t("cohort_scope"), t("federation")),
        (t("asserted_at"), Value::Uint(asserted_at)),
        (t("refs"), Value::Map(refs)),
    ]));
    let protected = cde::encode(&Value::Map(vec![
        (Value::int(1), Value::int(ciris_crypto::composite::COSE_ALG)),
        (Value::int(3), t(ROW_CTY)),
        (
            Value::int(4),
            Value::Bytes(identity_ref_thumbprint(iss).unwrap().to_vec()),
        ),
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
        (Value::int(-70001), t(row_type)),
        (Value::int(-70002), t(AGENT_FILES_FAMILY)),
    ]));
    ServerDraft {
        sig_structure: sig_structure(&protected, &payload),
        protected,
        payload,
    }
}

/// What goes wrong, once each unless said otherwise.
#[derive(Default)]
struct Trouble {
    /// The connection breaks at this chunk PUT, and every one after it.
    breaks_at: Option<usize>,
    /// This chunk PUT answers 429 with `Retry-After: 0`.
    slow_at: Option<usize>,
    /// This chunk PUT answers 503.
    down_at: Option<usize>,
    /// Every chunk PUT is refused by this name.
    refuses: Option<(u16, &'static str)>,
    /// The node forgets the chunks once, after they were all sent.
    forgets: bool,
    /// `GET chunks` names a chunk that is not the installer's.
    asks_for_other: bool,
}

#[derive(Default)]
struct State {
    row: Option<InstallerRow>,
    statements: BTreeSet<Vec<u8>>,
    file: Option<InstallerFile>,
    manifest: Option<ChunkManifest>,
    chunks: BTreeMap<Digest32, Vec<u8>>,
    puts: usize,
    read_backs: usize,
}

struct Node {
    keys: BTreeMap<Digest32, CompositePublicKey>,
    trouble: RefCell<Trouble>,
    state: RefCell<State>,
}

fn reply(status: u16, body: &J) -> Reply {
    Reply {
        status,
        body: serde_json::to_vec(body).unwrap(),
        retry_after: None,
    }
}

impl Node {
    fn new(trouble: Trouble) -> Self {
        let k = key();
        Self {
            keys: core::iter::once((thumbprint(k.public_key()), k.public_key().clone())).collect(),
            trouble: RefCell::new(trouble),
            state: RefCell::default(),
        }
    }

    fn holds_the_file(&self) -> bool {
        let s = self.state.borrow();
        let (Some(file), Some(manifest)) = (&s.file, &s.manifest) else {
            return false;
        };
        let mut check = FileCheck::new(file);
        manifest
            .chunks()
            .iter()
            .all(|c| s.chunks.get(&c.sha256).is_some_and(|b| check.update(b)))
            && check.finish()
    }
}

impl Transport for Node {
    fn post_json(&self, path: &str, body: &J) -> Result<Reply> {
        assert_eq!(path, routes::REGISTER);
        let statement = hex::decode(body["statement"].as_str().unwrap()).unwrap();
        let Reading::Valid(row) = read_installer_row(&statement, &self.keys) else {
            return Ok(reply(403, &json!({ "refusal": "build_row_malformed" })));
        };
        let id = hex::encode(row.row_id());
        let mut s = self.state.borrow_mut();
        s.statements.insert(statement);
        s.row = Some(row);
        Ok(reply(201, &json!({ "row_id": id })))
    }

    fn put_bytes(&self, path: &str, body: &[u8]) -> Result<Reply> {
        let mut s = self.state.borrow_mut();
        let id = *s.row.as_ref().unwrap().row_id();
        if path == routes::manifest_put(&id) {
            let file = check_installer_blob(s.row.as_ref().unwrap(), body).unwrap();
            s.file = Some(file);
            return Ok(reply(200, &J::Null));
        }
        // Bytes only for a row that stands.
        let Some(file) = s.file.clone().filter(|_| s.read_backs >= 2) else {
            return Ok(reply(403, &json!({ "refusal": "builds.row_not_standing" })));
        };
        if path == chunks_path(&id) {
            s.manifest = Some(check_chunk_manifest(&file, body).unwrap());
            return Ok(reply(200, &J::Null));
        }
        let mut trouble = self.trouble.borrow_mut();
        let n = s.puts;
        s.puts += 1;
        if trouble.breaks_at.is_some_and(|at| n >= at) {
            bail!("connection reset");
        }
        if trouble.slow_at.take_if(|at| *at == n).is_some() {
            return Ok(Reply {
                retry_after: Some(0),
                ..reply(429, &J::Null)
            });
        }
        if trouble.down_at.take_if(|at| *at == n).is_some() {
            return Ok(reply(503, &J::Null));
        }
        if let Some((status, name)) = trouble.refuses {
            return Ok(reply(status, &json!({ "refusal": name })));
        }
        let digest: Digest32 = Sha256::digest(body).into();
        assert_eq!(path, chunk_path(&id, &digest));
        assert!(body.len() <= CHUNK_LEN);
        let listed = s.manifest.as_ref().unwrap();
        assert!(listed.chunks().iter().any(|c| c.sha256 == digest));
        assert!(
            s.chunks.insert(digest, body.to_vec()).is_none(),
            "a chunk the node held was sent again"
        );
        Ok(reply(201, &J::Null))
    }

    fn get(&self, path: &str) -> Result<Reply> {
        let whole = self.holds_the_file();
        let mut s = self.state.borrow_mut();
        let id = *s.row.as_ref().unwrap().row_id();
        if path == chunks_path(&id) {
            let mut trouble = self.trouble.borrow_mut();
            if whole && core::mem::take(&mut trouble.forgets) {
                s.chunks.clear();
            }
            let listed = s.manifest.as_ref().unwrap().chunks();
            let mut missing: BTreeSet<String> = listed
                .iter()
                .filter(|c| !s.chunks.contains_key(&c.sha256))
                .map(|c| hex::encode(c.sha256))
                .collect();
            if trouble.asks_for_other {
                missing.insert("ab".repeat(32));
            }
            return Ok(reply(
                200,
                &json!({ "missing": missing, "total": listed.len() }),
            ));
        }
        assert_eq!(path, "/v1/builds/ciris-agent/3.1.1?target=linux-x86_64");
        // The first read-back still waits.
        s.read_backs += 1;
        let stands = s.read_backs >= 2;
        let mut entry = json!({
            "row_id": hex::encode(id), "stands": stands, "blob_held": s.file.is_some(),
            "bytes_held": whole,
        });
        if !stands {
            entry["lacks"] = json!(["grant"]);
        }
        Ok(reply(200, &json!({ "rows": [entry] })))
    }
}

struct Signed {
    installer: CutInstaller,
    statement: Vec<u8>,
    row_id: Digest32,
}

fn signed(path: &std::path::Path) -> Signed {
    let installer = cut_it(path);
    let (statement, row_id) = mint(
        &key(),
        &InstallerSubject {
            installer: &installer,
            cites: &CITED,
            supersedes: Some(EARLIER),
        },
        &RowRefs {
            head: HEAD,
            stands_on: ACCEPTANCE,
            asserted_at: 1_766_500_000_123,
        },
    )
    .unwrap();
    Signed {
        installer,
        statement,
        row_id,
    }
}

impl Signed {
    fn to(&self, node: &Node) -> Result<Sent> {
        send(node, &self.installer, &self.statement, &self.row_id, pace())
    }
}

const FIVE_CHUNKS: usize = 4 * CHUNK_LEN + 77;

#[test]
fn a_file_is_cut_once_and_listed_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = installer_file(&dir, FIVE_CHUNKS);
    let c = cut_it(&path);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(c.file().path, "ciris-agent-3.1.1-linux-x86_64.bin");
    assert_eq!(c.file().size, FIVE_CHUNKS as u64);
    assert_eq!(c.file().sha256, <Digest32>::from(Sha256::digest(&bytes)));
    let cut_here: Vec<(Digest32, usize)> = bytes
        .chunks(CHUNK_LEN)
        .map(|b| (Sha256::digest(b).into(), b.len()))
        .collect();
    let listed: Vec<(Digest32, usize)> = c
        .chunks
        .chunks()
        .iter()
        .map(|k| (k.sha256, k.size as usize))
        .collect();
    assert_eq!(listed, cut_here);

    std::fs::write(dir.path().join("empty"), b"").unwrap();
    assert!(cut(&dir.path().join("empty"), "p", "1", "x").is_err());
    assert!(cut(dir.path(), "p", "1", "x").is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&path, dir.path().join("link")).unwrap();
        assert!(cut(&dir.path().join("link"), "p", "1", "x").is_err());
    }
}

#[test]
fn only_the_draft_the_tool_writes_itself_is_signed() {
    let dir = tempfile::tempdir().unwrap();
    let installer = cut_it(&installer_file(&dir, 3000));
    let k = key();
    let now = 1_766_500_000_123;
    for supersedes in [None, Some(EARLIER)] {
        let subject = InstallerSubject {
            installer: &installer,
            cites: &CITED,
            supersedes,
        };
        let ask = draft_body(&subject, &pipeline_of(&k));
        assert_eq!(ask["kind"], "installer");
        let good = draft(&ask, now, false);
        let s = sign_draft(&k, &subject, &good, now, DEFAULT_MAX_SKEW_MS).unwrap();
        let keys = core::iter::once((thumbprint(k.public_key()), k.public_key().clone()))
            .collect::<BTreeMap<_, _>>();
        let Reading::Valid(row) = read_installer_row(&s.statement, &keys) else {
            panic!("the signed row does not read");
        };
        assert_eq!(row.superseding, supersedes);

        // The digests in the other order, another earlier row, and none named
        // where the request named one or the reverse.
        let other = |edit: &dyn Fn(&mut J)| {
            let mut ask = ask.clone();
            edit(&mut ask);
            draft(&ask, now, false)
        };
        let bent = [
            draft(&ask, now, true),
            other(&|a| a["supersedes"] = json!("66".repeat(32))),
            other(&|a| {
                a["supersedes"] = if supersedes.is_some() {
                    J::Null
                } else {
                    json!(hex::encode(EARLIER))
                };
            }),
            other(&|a| a["target"] = json!("macos-arm64")),
            other(&|a| a["cites"] = json!([hex::encode(CITED[0])])),
        ];
        for (i, d) in bent.iter().enumerate() {
            let r = sign_draft(&k, &subject, d, now, DEFAULT_MAX_SKEW_MS);
            assert!(r.is_err(), "bent draft {i} was signed");
        }
    }
    let none = InstallerSubject {
        installer: &installer,
        cites: &[],
        supersedes: None,
    };
    let refs = RowRefs {
        head: HEAD,
        stands_on: ACCEPTANCE,
        asserted_at: now,
    };
    assert!(mint(&k, &none, &refs).is_err(), "no build is cited");
}

#[test]
fn two_nodes_hold_the_same_row_and_the_whole_file() {
    let dir = tempfile::tempdir().unwrap();
    let s = signed(&installer_file(&dir, FIVE_CHUNKS));
    let (a, b) = (Node::new(Trouble::default()), Node::new(Trouble::default()));
    for node in [&a, &b] {
        assert_eq!(s.to(node).unwrap(), Sent { sent: 5, held: 0 });
        assert!(node.holds_the_file());
    }
    assert_eq!(a.state.borrow().statements, b.state.borrow().statements);
    // Sent again, the row and the file are there and nothing is sent.
    assert_eq!(s.to(&a).unwrap(), Sent { sent: 0, held: 5 });
}

#[test]
fn an_interrupted_upload_continues_where_it_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let path = installer_file(&dir, FIVE_CHUNKS);
    let node = Node::new(Trouble {
        breaks_at: Some(2),
        ..Trouble::default()
    });
    let e = signed(&path).to(&node).unwrap_err();
    assert!(format!("{e:#}").contains("continues from here"), "{e:#}");
    assert_eq!(node.state.borrow().chunks.len(), 2);
    node.trouble.borrow_mut().breaks_at = None;
    // A new run cuts and signs again; the same refs give the same row.
    assert_eq!(signed(&path).to(&node).unwrap(), Sent { sent: 3, held: 2 });
    assert_eq!(node.state.borrow().statements.len(), 1);
    assert!(node.holds_the_file());
}

#[test]
fn a_busy_node_is_waited_for_and_a_forgetful_one_sent_again() {
    let dir = tempfile::tempdir().unwrap();
    let s = signed(&installer_file(&dir, FIVE_CHUNKS));
    let busy = Node::new(Trouble {
        slow_at: Some(1),
        down_at: Some(3),
        ..Trouble::default()
    });
    assert_eq!(s.to(&busy).unwrap(), Sent { sent: 5, held: 0 });
    let forgetful = Node::new(Trouble {
        forgets: true,
        ..Trouble::default()
    });
    assert_eq!(s.to(&forgetful).unwrap(), Sent { sent: 10, held: 0 });
    assert!(forgetful.holds_the_file());
}

#[test]
fn refusals_come_back_by_name_and_end_the_run() {
    let dir = tempfile::tempdir().unwrap();
    let s = signed(&installer_file(&dir, FIVE_CHUNKS));
    for (status, name) in [
        (403, "builds.chunk_not_listed"),
        (507, "builds.disk_full"),
        (413, "builds.installer_too_large"),
    ] {
        let node = Node::new(Trouble {
            refuses: Some((status, name)),
            ..Trouble::default()
        });
        let e = format!("{:#}", s.to(&node).unwrap_err());
        assert!(e.contains(name), "{e}");
        assert_eq!(node.state.borrow().puts, 1, "{name} was tried again");
    }
    let other = Node::new(Trouble {
        asks_for_other: true,
        ..Trouble::default()
    });
    let e = format!("{:#}", s.to(&other).unwrap_err());
    assert!(e.contains("not this installer's"), "{e}");
    assert_eq!(other.state.borrow().puts, 0);
}

#[test]
fn a_file_changed_after_it_was_signed_is_not_sent() {
    let dir = tempfile::tempdir().unwrap();
    let path = installer_file(&dir, FIVE_CHUNKS);
    let s = signed(&path);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[CHUNK_LEN + 5] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let node = Node::new(Trouble::default());
    let e = format!("{:#}", s.to(&node).unwrap_err());
    assert!(e.contains("changed since it was cut"), "{e}");
    assert_eq!(node.state.borrow().chunks.len(), 1);
}

/// The issue's own measure: an installer of over 100 MB, signed, sent with an
/// interruption, and whole at the other end.
#[test]
#[ignore = "writes and hashes 120 MB; run it in release"]
fn an_installer_of_over_100_mb() {
    let dir = tempfile::tempdir().unwrap();
    let path = installer_file(&dir, 120_000_000);
    let s = signed(&path);
    let node = Node::new(Trouble {
        breaks_at: Some(100),
        ..Trouble::default()
    });
    assert!(s.to(&node).is_err());
    node.trouble.borrow_mut().breaks_at = None;
    assert_eq!(
        s.to(&node).unwrap(),
        Sent {
            sent: 129,
            held: 100
        }
    );
    assert!(node.holds_the_file());
}
