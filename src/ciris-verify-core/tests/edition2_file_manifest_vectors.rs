//! Replays `tests/vectors/edition2/file_manifest/file_manifest_v1_vectors.json`
//! (`gen_file_manifest_v1.py`, independent of verify): the
//! `ciris-file-manifest/1` tree blob of CC 3.1.2.1 ("The file-tree manifest",
//! CIRISConstitution rc24), its valid trees, and its refusals by CC's twelve
//! tokens.
#![cfg(feature = "pqc")]

use ciris_verify_core::edition2::file_manifest::{
    decode, encode, FileBlobError, FileEntry, FileManifest, FORMAT, MAX_BLOB_LEN,
};
use serde_json::Value as J;

const FILE: &str = include_str!("vectors/edition2/file_manifest/file_manifest_v1_vectors.json");
/// SHA-256 of the file, pinned so a regeneration is a visible change.
const FILE_SHA256: &str = "a10c9d221a6467c2892d13642eb9467a44a10d108adb195391758f0799d6fca8";

fn file() -> J {
    serde_json::from_str(FILE).unwrap()
}

fn hx(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn entry(f: &J) -> FileEntry {
    FileEntry {
        path: f["path"].as_str().unwrap().to_owned(),
        size: f["size"].as_u64().unwrap(),
        sha256: hx(&f["sha256_hex"]).try_into().unwrap(),
    }
}

fn bytes_of(c: &J) -> Vec<u8> {
    if let Some(h) = c.get("blob_hex") {
        return hx(h);
    }
    let b = &c["blob"];
    let mut out = hx(&b["head_hex"]);
    let byte = hx(&b["run_byte_hex"])[0];
    out.resize(
        out.len() + usize::try_from(b["run_len"].as_u64().unwrap()).unwrap(),
        byte,
    );
    out.extend(hx(&b["tail_hex"]));
    out
}

#[test]
fn file_is_pinned() {
    use sha2::Digest as _;
    assert_eq!(
        hex::encode(sha2::Sha256::digest(FILE.as_bytes())),
        FILE_SHA256
    );
    let f = file();
    assert_eq!(f["format"], FORMAT);
    assert_eq!(f["max_blob_len"].as_u64().unwrap(), MAX_BLOB_LEN as u64);
    // CC constants.tsv: file_manifest_max_bytes is 8,388,608.
    assert_eq!(MAX_BLOB_LEN, 8_388_608);
}

#[test]
fn valid_trees_decode_and_re_encode() {
    use sha2::Digest as _;
    let f = file();
    let cases = f["valid"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let bytes = bytes_of(c);
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&bytes)),
            c["blob_sha256_hex"].as_str().unwrap(),
            "{id}"
        );
        let m = decode(&bytes).unwrap_or_else(|e| panic!("{id}: {e}"));
        let e = &c["expect"];
        assert_eq!(m.project, e["project"].as_str().unwrap(), "{id}");
        assert_eq!(m.version, e["version"].as_str().unwrap(), "{id}");
        assert_eq!(m.target, e["target"].as_str().unwrap(), "{id}");
        assert_eq!(m.tool, e["tool"].as_str().unwrap(), "{id}");
        let want: Vec<FileEntry> = e["files"].as_array().unwrap().iter().map(entry).collect();
        assert_eq!(m.files, want, "{id}");
        assert_eq!(encode(&m).unwrap(), bytes, "{id}: re-encode");
        // The producer path gives the same bytes from the entries in any
        // order.
        let mut rev = want.clone();
        rev.reverse();
        let built = FileManifest::new(&m.project, &m.version, &m.target, &m.tool, rev).unwrap();
        assert_eq!(encode(&built).unwrap(), bytes, "{id}: producer");
    }
}

#[test]
fn refusals_by_token() {
    let f = file();
    let cases = f["refusals"].as_array().unwrap();
    assert_eq!(cases.len(), 75);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let err = decode(&bytes_of(c)).expect_err(id);
        assert_eq!(err.token(), c["expect"].as_str().unwrap(), "{id}: {err:?}");
        assert_eq!(
            err.detail(),
            c.get("detail").and_then(J::as_str),
            "{id}: {err:?}"
        );
    }
    // One case at least for each of CC 3.1.2.1's twelve refusals.
    let mut tokens: Vec<&str> = cases
        .iter()
        .map(|c| c["expect"].as_str().unwrap())
        .collect();
    tokens.sort_unstable();
    tokens.dedup();
    let mut cc: Vec<&str> = f["refusal_tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    cc.sort_unstable();
    assert_eq!(tokens, cc);
    assert_eq!(cc.len(), 12);
}

/// Every token this codec names is CC's, with the kind CC gives it
/// (`tests/vectors/cc/refusal_tokens.tsv`, rc24).
#[test]
fn the_tokens_are_ccs() {
    let tsv = include_str!("vectors/cc/refusal_tokens.tsv");
    let all = [
        FileBlobError::Oversize,
        FileBlobError::NotDeterministic(ciris_verify_core::cde::CdeError::Truncated),
        FileBlobError::Float,
        FileBlobError::NotAMap,
        FileBlobError::WrongFormat,
        FileBlobError::UnknownMember { within: "blob" },
        FileBlobError::MissingMember { member: "files" },
        FileBlobError::Malformed { member: "path" },
        FileBlobError::EmptyFiles,
        FileBlobError::DuplicatePath,
        FileBlobError::PathNotRelative,
        FileBlobError::Unsorted,
    ];
    for e in all {
        assert!(
            tsv.lines()
                .skip(1)
                .any(|l| l.split('\t').next() == Some(e.token())),
            "{} is not in CC's refusal table",
            e.token()
        );
    }
}

#[test]
fn error_display_carries_token() {
    let e = FileBlobError::MissingMember { member: "sha256" };
    assert_eq!(e.to_string(), "file_manifest_missing_member: sha256");
}
