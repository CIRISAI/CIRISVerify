//! CIRISKernel's reference cases for what a reader acts on at the tips of a
//! trust root's lineage, replayed through `edition2::root_fold`.
//!
//! `tests/vectors/edition2/genesis/kernel_root_reader.json` is CIRISKernel's
//! `crates/ciris-kernel/tests/fixtures/root_reader.json` at kernel-v0.6.13
//! (fc76a2bf; the fold by holder identity, CIRISKernel#63, with `rotates` a
//! set of pairs exported per bundle, and each revocation's signer `by`; 29
//! cases), byte for byte, written by its model `models/trust_root/root.py`.
//! `kernel_root.json` is the same tag's `root.json` (246 cases), of which
//! this test replays the bundle counts of the cases the Constitution's
//! ruling of 2026-12-02 adds to the count and the join (R2: only a key's
//! own revocation counts; R3: the floor of min(2, seats) voices). Its grant
//! (R5) and settle (R6) cases read a reader-side grant standing and bounded
//! settlers, which `root_fold` does not port.
//! The model names keys and bundles by short names; here each name is its
//! SHA-256. Each bundle's own count (the model's `counted`) is restated in
//! this test, since `root_fold` reads bundles whose count another reader has
//! concluded; its `meets` is the module's.

use std::collections::{BTreeMap, BTreeSet};

use ciris_verify_core::edition2::root_fold::{
    KeyRevocation, Lineage, Reader, ReaderAnchor, RootBundle,
};
use ciris_verify_core::edition2::Digest32;
use serde_json::Value as J;
use sha2::Digest as _;

const FILE: &str = include_str!("vectors/edition2/genesis/kernel_root_reader.json");
const FILE_SHA256: &str = "4818a40b7119f39b87652d6360b1c95f8e93ee0bcf37646dcfe585461b33d5ee";
const ROOT: &str = include_str!("vectors/edition2/genesis/kernel_root.json");
const ROOT_SHA256: &str = "ab6947d89f0755a26172317030636c9ce3ea065d5ba4c6def822c04a596ba370";

fn id(name: &str) -> Digest32 {
    sha2::Sha256::digest(name.as_bytes()).into()
}

/// A case's revocations; `by` absent is the key's own.
fn revocations(v: &J) -> Vec<KeyRevocation> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| {
            let key = id(r["key"].as_str().unwrap());
            KeyRevocation {
                key,
                by: r["by"].as_str().map_or(key, id),
                bound: r["bound"].as_str().map(id),
            }
        })
        .collect()
}

/// A holder is one voice whatever key it signs with: its key, its recovery
/// key, and the key a recovery seats.
fn owners_of(ns: &[Named<'_>]) -> BTreeMap<Digest32, Digest32> {
    let mut owners: BTreeMap<Digest32, Digest32> = BTreeMap::new();
    for n in ns {
        if let Some((h, new)) = n.recovers {
            owners.insert(id(new), id(h));
            owners.insert(id(&format!("r:{h}")), id(h));
        }
    }
    owners
}

fn names(v: &J) -> Vec<&str> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect()
}

fn ids(v: &J) -> BTreeSet<Digest32> {
    names(v).into_iter().map(id).collect()
}

/// The model's bundle, by name.
struct Named<'a> {
    name: &'a str,
    prev: Vec<&'a str>,
    version: u64,
    family: &'a str,
    holders: BTreeSet<&'a str>,
    seats: BTreeSet<&'a str>,
    charter: &'a str,
    recovers: Option<(&'a str, &'a str)>,
    /// The routine rotations, as the file carries them (WIRE_MAP G43).
    rotates: Vec<(&'a str, &'a str)>,
    /// The keys whose statement carries the bundle's `iat`.
    stmts: BTreeSet<String>,
}

fn named(b: &J) -> Named<'_> {
    let iat = &b["iat"];
    Named {
        name: b["id"].as_str().unwrap(),
        prev: names(&b["prev"]),
        version: b["version"].as_u64().unwrap(),
        family: b["family"].as_str().unwrap(),
        holders: names(&b["holders"]).into_iter().collect(),
        seats: names(&b["seats"]).into_iter().collect(),
        charter: b["charter"].as_str().unwrap(),
        recovers: b["recovers"]
            .as_array()
            .map(|r| (r[0].as_str().unwrap(), r[1].as_str().unwrap())),
        rotates: b["rotates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r[0].as_str().unwrap(), r[1].as_str().unwrap()))
            .collect(),
        stmts: b["stmts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s[1] == *iat)
            .map(|s| s[0].as_str().unwrap().to_owned())
            .collect(),
    }
}

fn root_bundle(n: &Named<'_>, concluded: bool) -> RootBundle {
    RootBundle {
        id: id(n.name),
        prev: n.prev.iter().map(|p| id(p)).collect(),
        version: u32::try_from(n.version).unwrap(),
        holders: n.holders.iter().map(|k| id(k)).collect(),
        seats: n.seats.iter().map(|k| id(k)).collect(),
        regime: n.charter.as_bytes().to_vec(),
        voices: n.stmts.iter().map(|k| id(k)).collect(),
        recovers: n.recovers.map(|(a, b)| (id(a), id(b))),
        rotates: n.rotates.iter().map(|(a, b)| (id(a), id(b))).collect(),
        concluded,
    }
}

/// The model's `past`, by name.
fn past<'a>(by: &BTreeMap<&'a str, &Named<'a>>, i: &str, out: &mut BTreeSet<&'a str>) {
    for p in &by[i].prev {
        if by.contains_key(p) && out.insert(p) {
            past(by, p, out);
        }
    }
}

/// The model's `consistent` and `recovery_ok`, and its count through the
/// module's `meets`: each bundle's own conclusion, predecessors first.
fn conclude<'a>(
    ns: &[Named<'a>],
    revokes: &[KeyRevocation],
    owners: &BTreeMap<Digest32, Digest32>,
) -> BTreeSet<&'a str> {
    let by: BTreeMap<&str, &Named<'_>> = ns.iter().map(|n| (n.name, n)).collect();
    let raw: Vec<RootBundle> = ns.iter().map(|n| root_bundle(n, false)).collect();
    let lineage = Lineage::new(&raw, revokes, owners);
    let mut done: BTreeMap<&str, bool> = BTreeMap::new();
    while done.len() < ns.len() {
        let before = done.len();
        for (n, rb) in ns.iter().zip(&raw) {
            if done.contains_key(n.name) {
                continue;
            }
            if n.prev.iter().any(|p| !by.contains_key(p)) {
                done.insert(n.name, false);
                continue;
            }
            if n.prev.iter().any(|p| !done.contains_key(p)) {
                continue;
            }
            let ps: Vec<&Named<'_>> = n.prev.iter().map(|p| by[p]).collect();
            let mut pasts = BTreeSet::new();
            past(&by, n.name, &mut pasts);
            let consistent = ps.is_empty()
                || (n.version == ps.iter().map(|p| p.version).max().unwrap() + 1
                    && ps.iter().all(|p| p.family == n.family)
                    && (ps.len() < 2 || {
                        let first = ps
                            .iter()
                            .min_by_key(|p| (std::cmp::Reverse(p.version), p.name))
                            .unwrap()
                            .name;
                        let in_anothers_past = n.prev.iter().any(|a| {
                            n.prev.iter().any(|c| {
                                let mut pc = BTreeSet::new();
                                past(&by, c, &mut pc);
                                pc.contains(a)
                            })
                        });
                        n.prev[0] == first && !in_anothers_past
                    }));
            let ok = if !consistent || n.prev.iter().any(|p| !done[p]) {
                false
            } else if ps.is_empty() {
                !n.holders.is_empty() && n.holders.iter().all(|h| n.stmts.contains(*h))
            } else if let Some((h, new)) = n.recovers {
                // A holder's own recovery: under its recovery key, changing
                // only its own seat, its commitment not spent in its past.
                let p = ps[0];
                let want: BTreeSet<&str> = p
                    .holders
                    .iter()
                    .map(|k| if *k == h { new } else { *k })
                    .collect();
                ps.len() == 1
                    && n.stmts.contains(&format!("r:{h}"))
                    && n.holders == want
                    && n.seats == p.seats
                    && n.charter == p.charter
                    && !pasts
                        .iter()
                        .any(|x| by[x].recovers.is_some_and(|r| r.0 == h))
            } else {
                lineage.meets(rb, &lineage.voices(rb), None)
            };
            done.insert(n.name, ok);
        }
        assert!(done.len() > before, "a cycle in the fixture");
    }
    done.into_iter()
        .filter(|(_, v)| *v)
        .map(|(k, _)| k)
        .collect()
}

#[test]
fn kernel_root_reader_cases() {
    assert_eq!(
        hex::encode(sha2::Sha256::digest(FILE.as_bytes())),
        FILE_SHA256
    );
    let f: J = serde_json::from_str(FILE).unwrap();
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 29);
    let mut bad = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let revokes = revocations(&c["revokes"]);
        let ns: Vec<Named<'_>> = c["bundles"].as_array().unwrap().iter().map(named).collect();
        let owners = owners_of(&ns);
        let concluded = conclude(&ns, &revokes, &owners);
        let bundles: Vec<RootBundle> = ns
            .iter()
            .map(|n| root_bundle(n, concluded.contains(n.name)))
            .collect();
        let lineage = Lineage::new(&bundles, &revokes, &owners);
        let reader = Reader {
            anchor: c["reader"]["anchor"]
                .as_str()
                .map(|a| ReaderAnchor::Bundle(id(a))),
            acks: names(&c["reader"]["acks"]).into_iter().map(id).collect(),
        };
        let Some(got) = lineage.in_force(&reader) else {
            bad.push(format!("{name}: rooted on nothing"));
            continue;
        };
        let heads: BTreeSet<Digest32> = got.heads.iter().copied().collect();
        if heads != ids(&c["tips"]) {
            bad.push(format!("{name}: tips"));
        }
        if got.holders != ids(&c["holders"]) {
            let back: Vec<&str> = ns
                .iter()
                .flat_map(|n| n.holders.iter().copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|k| got.holders.contains(&id(k)))
                .collect();
            bad.push(format!("{name}: holders, got {back:?}"));
        }
        if got.seats != ids(&c["seats"]) {
            bad.push(format!("{name}: seats"));
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}

/// The count and join cases of the Constitution's ruling of 2026-12-02 in
/// Kernel's `root.json`: each bundle's own conclusion, read through
/// `Lineage::meets` with only each key's own revocation counted.
#[test]
fn kernel_root_floor_and_own_revocation() {
    assert_eq!(
        hex::encode(sha2::Sha256::digest(ROOT.as_bytes())),
        ROOT_SHA256
    );
    let f: J = serde_json::from_str(ROOT).unwrap();
    let cases: Vec<&J> = f["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            let n = c["name"].as_str().unwrap();
            n.starts_with("count: R2 ") || n.starts_with("count: R3 ") || n.starts_with("join: R3 ")
        })
        .collect();
    assert_eq!(cases.len(), 9);
    let mut bad = Vec::new();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let revokes = revocations(&c["revokes"]);
        let ns: Vec<Named<'_>> = c["bundles"].as_array().unwrap().iter().map(named).collect();
        let owners = owners_of(&ns);
        let concluded = conclude(&ns, &revokes, &owners);
        for (b, want) in c["concluded"].as_object().unwrap() {
            if concluded.contains(b.as_str()) != want.as_bool().unwrap() {
                bad.push(format!(
                    "{name}: {b} concluded {}",
                    !want.as_bool().unwrap()
                ));
            }
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}
