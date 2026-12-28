//! Replays the installer cases of `gen_installer_v1.py` (CC 3.1.2.1, "An
//! installer"; CC 3.1.3.4): the row, the blob it cites, its chunk manifest and
//! the joined bytes. The generator shares no code with this crate.
//!
//! `installer_standing_v1.json` says whether a row stands, which is the
//! Kernel's to answer. Here only its facts are checked: that each is what this
//! crate's reader finds in the signed statement and in the blob.

use std::collections::BTreeMap;

use ciris_verify_core::edition2::build_standing::Reading;
use ciris_verify_core::edition2::chunk_manifest::{self, ChunkManifestError, CHUNK_LEN};
use ciris_verify_core::edition2::installer::{
    check_chunk_manifest, check_installer_blob, read_installer_row, ChunksRefusal, FileCheck,
    InstallerBytes,
};
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use serde_json::Value as J;
use sha2::{Digest as _, Sha256};

const ROWS: &str = include_str!("vectors/edition2/installer/installer_rows_v1.json");
const MANIFESTS: &str = include_str!("vectors/edition2/installer/chunk_manifest_v1.json");
const STANDING: &str = include_str!("vectors/edition2/installer/installer_standing_v1.json");
const POOL: &str = include_str!("vectors/edition2/installer/installer_pool_v1.json");
/// The statements the build-standing pools hold already.
const STANDING_POOLS: [&str; 7] = [
    include_str!("vectors/edition2/build_standing/build_standing_pool_v1_0.json"),
    include_str!("vectors/edition2/build_standing/build_standing_pool_v1_1.json"),
    include_str!("vectors/edition2/build_standing/build_standing_pool_v2_0.json"),
    include_str!("vectors/edition2/build_standing/build_standing_pool_v3_0.json"),
    include_str!("vectors/edition2/build_standing/build_standing_pool_v3_1.json"),
    include_str!("vectors/edition2/build_standing/build_standing_pool_v4_0.json"),
    include_str!("vectors/edition2/build_standing/build_standing_pool_fm1_0.json"),
];

/// SHA-256 of each file, pinned so a regeneration is a visible change. Persist
/// and the Kernel replay the same bytes.
const PINS: [(&str, &str); 4] = [
    (
        ROWS,
        "a4929c29dd6b8c025110676324fd5fc709491eb44a5b0a7e13bbc50f7bd20d1f",
    ),
    (
        MANIFESTS,
        "3aa517e745b549ec4fd75f3e0794d0fe210136834f2dc4b9997f393139a05484",
    ),
    (
        STANDING,
        "f57a6250ff3c250689fa187608e357792986efeb1096cbf6175e936fa3a52524",
    ),
    (
        POOL,
        "b736a349bc6225517ba21ec07e236c99a1cb9d3f00b34a84e7467aca820813d3",
    ),
];

fn pool() -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    for p in STANDING_POOLS.iter().chain([&POOL]) {
        let j: J = serde_json::from_str(p).unwrap();
        for (k, v) in j["statements"].as_object().unwrap() {
            out.insert(k.clone(), hex::decode(v.as_str().unwrap()).unwrap());
        }
    }
    out
}

fn keys(file: &J, pool: &BTreeMap<String, Vec<u8>>) -> KeyRecordDirectory {
    let mut keys = KeyRecordDirectory::new();
    for r in file["key_records"].as_array().unwrap() {
        keys.insert(pool[r.as_str().unwrap()].clone()).unwrap();
    }
    keys
}

fn manifest_error(e: ChunkManifestError) -> &'static str {
    match e {
        ChunkManifestError::Oversize => "oversize",
        ChunkManifestError::Malformed => "malformed",
        ChunkManifestError::Version(_) => "version",
        ChunkManifestError::NoChunks => "no_chunks",
        ChunkManifestError::EmptyChunk => "empty_chunk",
        ChunkManifestError::TotalSize => "total_size",
        ChunkManifestError::NotCanonical => "not_canonical",
        other => panic!("{other}"),
    }
}

fn chunks_refusal(e: ChunksRefusal) -> String {
    assert_eq!(e.token(), "build_manifest_descriptor_mismatch");
    match e {
        ChunksRefusal::NotChunked => "not_chunked".into(),
        ChunksRefusal::Digest => "digest".into(),
        ChunksRefusal::Manifest(m) => format!("manifest:{}", manifest_error(m)),
        ChunksRefusal::Size => "size".into(),
        other => panic!("{other}"),
    }
}

#[test]
fn files_are_pinned() {
    for (i, (file, pin)) in PINS.iter().enumerate() {
        assert_eq!(
            hex::encode(Sha256::digest(file.as_bytes())),
            *pin,
            "file {i}"
        );
    }
}

#[test]
fn rows_blobs_and_chunk_manifests() {
    let f: J = serde_json::from_str(ROWS).unwrap();
    let pool = pool();
    let keys = keys(&f, &pool);
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let read = read_installer_row(&pool[c["statement"].as_str().unwrap()], &keys);
        assert_eq!(read.token(), c["reads"].as_str().unwrap(), "{id}");
        let Reading::Valid(row) = read else { continue };
        assert_eq!(row.pipeline(), f["pipeline"].as_str().unwrap(), "{id}");
        assert_eq!(row.superseding.is_some(), id == "supersedes", "{id}");
        let Some(blob) = c["blob_hex"].as_str() else {
            continue;
        };
        let checked = check_installer_blob(&row, &hex::decode(blob).unwrap());
        let file = match checked {
            Ok(file) => {
                assert_eq!(c["blob"], "ok", "{id}");
                file
            },
            Err(e) => {
                assert_eq!(e.token(), c["blob"].as_str().unwrap(), "{id}");
                if let Some(d) = c["detail"].as_str() {
                    assert_eq!(e.detail(), Some(d), "{id}");
                }
                continue;
            },
        };
        if let Some(e) = c["file"].as_object() {
            let (named, digest) = match file.bytes {
                InstallerBytes::Whole => ("whole", J::Null),
                InstallerBytes::Chunked(d) => ("chunked", hex::encode(d).into()),
            };
            let got = serde_json::json!({
                "project": file.project, "version": file.version, "platform": file.platform,
                "path": file.path, "size": file.size, "sha256": hex::encode(file.sha256),
                "bytes": named, "digest": digest,
            });
            assert_eq!(got.as_object().unwrap(), e, "{id}");
        }
        if let Some(m) = c["chunk_manifest"].as_str() {
            let got = check_chunk_manifest(&file, m.as_bytes())
                .map_or_else(chunks_refusal, |_| "ok".to_owned());
            assert_eq!(got, c["chunks"].as_str().unwrap(), "{id}");
        }
    }
}

#[test]
fn chunk_manifests_alone() {
    let f: J = serde_json::from_str(MANIFESTS).unwrap();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 16);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let bytes = c["bytes"].as_str().unwrap().as_bytes();
        match chunk_manifest::decode(bytes) {
            Ok(m) => {
                assert_eq!(c["reads"], "valid", "{id}");
                assert_eq!(m.encode(), bytes, "{id}");
                assert_eq!(hex::encode(m.digest()), c["sha256"], "{id}");
                assert_eq!(m.total_size(), c["total_size"].as_u64().unwrap(), "{id}");
                assert_eq!(
                    m.chunks().len() as u64,
                    c["chunks"].as_u64().unwrap(),
                    "{id}"
                );
            },
            Err(e) => assert_eq!(manifest_error(e), c["reads"].as_str().unwrap(), "{id}"),
        }
    }
}

/// The bytes the generator describes, cut as the cited manifest lists them,
/// are the file; a chunk moved, changed, left out or added makes them none.
#[test]
fn the_joined_chunks_are_the_file() {
    let f: J = serde_json::from_str(ROWS).unwrap();
    let pool = pool();
    let keys = keys(&f, &pool);
    let size = usize::try_from(f["installer_size"].as_u64().unwrap()).unwrap();
    let installer: Vec<u8> = (0..size)
        .map(|i| u8::try_from((i * 7 + i / 251) % 256).unwrap())
        .collect();
    assert_eq!(
        hex::encode(Sha256::digest(&installer)),
        f["installer_sha256"]
    );
    let c = f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "chunked")
        .unwrap();
    let Reading::Valid(row) = read_installer_row(&pool[c["statement"].as_str().unwrap()], &keys)
    else {
        panic!("the chunked row does not read");
    };
    let file =
        check_installer_blob(&row, &hex::decode(c["blob_hex"].as_str().unwrap()).unwrap()).unwrap();
    let manifest =
        check_chunk_manifest(&file, c["chunk_manifest"].as_str().unwrap().as_bytes()).unwrap();
    let chunks: Vec<&[u8]> = installer.chunks(CHUNK_LEN).collect();
    assert_eq!(chunks.len(), manifest.chunks().len());
    for (bytes, listed) in chunks.iter().zip(manifest.chunks()) {
        assert_eq!(<[u8; 32]>::from(Sha256::digest(bytes)), listed.sha256);
        assert_eq!(bytes.len(), listed.size as usize);
    }
    let joined = |pieces: &[&[u8]]| {
        let mut check = FileCheck::new(&file);
        pieces.iter().all(|p| check.update(p)) && check.finish()
    };
    assert!(joined(&chunks));
    assert!(!joined(&[chunks[1], chunks[0], chunks[2]]));
    assert!(!joined(&chunks[..2]));
    assert!(!joined(&[chunks[0], chunks[1], chunks[2], b"x"]));
    let mut changed = chunks[2].to_vec();
    changed[0] ^= 1;
    assert!(!joined(&[chunks[0], chunks[1], &changed]));
}

/// The facts of each standing case are what the signed bytes say.
#[test]
fn standing_facts_are_the_statements() {
    let f: J = serde_json::from_str(STANDING).unwrap();
    let pool = pool();
    let keys = keys(&f, &pool);
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 18);
    let hexes = |ids: &[[u8; 32]]| -> J { ids.iter().map(hex::encode).collect() };
    let mut read = 0;
    for c in cases {
        let id = c["id"].as_str().unwrap();
        for r in core::iter::once(&c["row"]).chain(c["slot"].as_array().unwrap()) {
            let row = match read_installer_row(&pool[r["statement"].as_str().unwrap()], &keys) {
                Reading::Valid(row) => row,
                other => {
                    // The two a reader refuses before anything is judged.
                    assert!(matches!(id, "one_digest" | "no_cites"), "{id}");
                    assert_eq!(c["expect"]["verdict"], "refused:edition2_payload_invalid");
                    assert!(other.token().contains(":edition2_payload_invalid:"), "{id}");
                    continue;
                },
            };
            read += 1;
            assert_eq!(hex::encode(row.row_id()), r["row"], "{id}");
            assert_eq!(row.pipeline(), r["signer"], "{id}");
            assert_eq!(row.platform, r["target"], "{id}");
            assert_eq!(hex::encode(row.head), r["head"], "{id}");
            assert_eq!(hex::encode(row.stands_on.unwrap()), r["stands_on"], "{id}");
            assert_eq!(hexes(&row.cites), r["cites"], "{id}");
            assert_eq!(
                hexes(&[row.manifest_hash, row.installer_digest]),
                r["evidence_refs"],
                "{id}"
            );
            assert_eq!(
                row.superseding.map(hex::encode).map_or(J::Null, J::from),
                r["supersedes"],
                "{id}"
            );
            // Every case but one names a chunk manifest, not the file.
            if let Some(file) = r["blob"]["file_digest"].as_str() {
                let whole = hex::encode(row.installer_digest) == file;
                assert_eq!(whole, id == "stands_whole", "{id}");
            }
        }
    }
    assert_eq!(read, 21);
}
