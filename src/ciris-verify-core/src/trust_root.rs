//! The trust root on edition 2 (CC 5.3.4, CC 2.6.1.11).
//!
//! A reader's trust root is the genesis bundle its anchor names. This build's
//! anchor is the three accord holders' composite-key thumbprints
//! ([`BAKED_HOLDER_THUMBPRINTS`]), and the build carries the genesis those
//! holders signed ([`BAKED_GENESIS`], minted 2026-11-21). So the root is read
//! with no network: one statement by each holder over the bundle, the key
//! record each names, and each record's custody chain to the baked Yubico
//! root ([`crate::edition2::genesis::read_genesis_bundles`]).
//!
//! Statements a host serves are read the same way, on their own
//! ([`read_source`]). Serving them proves nothing about the host, since they
//! are public. What a source can show is a second genesis by the same
//! holders: two Valid first bundles under one thumbprint anchor are a fork,
//! and a fork selects nothing (CC 3.2 T8(ii); [`select`]).
//!
//! A later bundle of the lineage is read and reported and never acted on
//! here: this module acts on the first bundle its anchor names. That is a
//! limit of this reader and no rule (CC 3.2: a later bundle that is counted
//! needs no acknowledgement of its own). A host that follows the lineage does
//! so with its own trust root.
//!
//! No clock, no randomness, no I/O: the caller fetches.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::cde::{self, Value};
use crate::edition2::genesis::{
    in_force, read_genesis_bundles, ActOn, Anchor, GenesisInput, GenesisPlacement, GenesisVerdict,
    Predecessor, GENESIS_BUNDLE_TYP,
};
use crate::edition2::{object_id, row_id, Digest32, ROW_TYP};
use crate::trust_anchor_store::TrustAnchorStore;

/// The HUMANITY_ACCORD genesis as its ceremony signed it (2026-11-21, package
/// `ciris-genesis-2026-11-21-public`): a deterministic-CBOR array of eight
/// statements. Five are the rows the bundle names (the three holders' key
/// records, the serve seat's key record and its occurrence binding) and
/// three are the holders' statements over the bundle. Only the array framing
/// is not the ceremony's.
pub const BAKED_GENESIS: &[u8] = include_bytes!("genesis/humanity-accord-genesis-v1.cbor");

/// SHA-256 of [`BAKED_GENESIS`].
pub const BAKED_GENESIS_SHA256: Digest32 = [
    0x4b, 0xd2, 0x59, 0xf1, 0xd1, 0xdf, 0x85, 0x13, 0xde, 0x21, 0x0b, 0xca, 0x4b, 0xc1, 0x54, 0x4f,
    0x8f, 0xdc, 0xb5, 0x48, 0xf4, 0xf9, 0x64, 0xb3, 0x33, 0x55, 0x41, 0x2b, 0x8d, 0xf5, 0x0e, 0x95,
];

/// The object id of the bundle [`BAKED_GENESIS`] carries. It is what the
/// reader computes from the bytes, recorded here so a test holds the two
/// equal; the anchor is [`BAKED_HOLDER_THUMBPRINTS`], not this.
pub const BAKED_GENESIS_OBJECT_ID: Digest32 = [
    0xcb, 0x9a, 0xda, 0x31, 0xfb, 0xce, 0x34, 0x10, 0x3a, 0x8b, 0x01, 0xac, 0xec, 0xc6, 0x7b, 0xbb,
    0x8c, 0xb0, 0xe9, 0x6c, 0x12, 0x10, 0xbb, 0x83, 0xe4, 0x0c, 0x5f, 0x34, 0xd8, 0xe6, 0xde, 0xb5,
];

/// This build's anchor: the RFC 9679 thumbprints of the three accord
/// holders' composite keys, sorted. Each key's Ed25519 half is the holder's
/// hardware key (A1, B1, C1); its ML-DSA-65 half was made at the 2026-11-21
/// ceremony.
pub const BAKED_HOLDER_THUMBPRINTS: [Digest32; 3] = [
    [
        0x96, 0xee, 0x04, 0xf7, 0x37, 0xc2, 0xad, 0xa5, 0xb1, 0x64, 0x05, 0x29, 0xe9, 0xa9, 0x2b,
        0xcb, 0x73, 0xf3, 0x30, 0x98, 0xc6, 0x48, 0x05, 0xfd, 0xc6, 0xfb, 0xfe, 0x8a, 0x4b, 0x5f,
        0xaa, 0x39,
    ],
    [
        0x9a, 0x40, 0x01, 0x7f, 0x2d, 0xc4, 0xe1, 0x66, 0x8d, 0xc6, 0x6e, 0x75, 0x83, 0x4d, 0x9c,
        0xe3, 0x76, 0x4e, 0x0e, 0x14, 0x77, 0x10, 0x0c, 0x5a, 0x3f, 0x1a, 0x67, 0x64, 0x64, 0xa9,
        0x32, 0xdd,
    ],
    [
        0xb7, 0x6d, 0x98, 0x34, 0x0f, 0x88, 0x08, 0xa6, 0x0a, 0x5b, 0x2c, 0x98, 0x27, 0xc7, 0x25,
        0x9e, 0x7b, 0x9f, 0xab, 0x29, 0xd8, 0x83, 0x52, 0x85, 0xa1, 0x6d, 0x08, 0x56, 0xc4, 0xeb,
        0xb8, 0x0a,
    ],
];

/// The most statements read from one source. Those past it are not read.
pub const MAX_SOURCE_STATEMENTS: usize = 256;

/// The longest statement read, in bytes. The genesis's longest is 8,929.
pub const MAX_STATEMENT_LEN: usize = 65_536;

/// The most bundles read from one source.
pub const MAX_SOURCE_BUNDLES: usize = 32;

/// This build's anchor ([`BAKED_HOLDER_THUMBPRINTS`]).
#[must_use]
pub fn baked_anchor() -> Anchor {
    Anchor::Thumbprints(BAKED_HOLDER_THUMBPRINTS.iter().copied().collect())
}

/// The statements of [`BAKED_GENESIS`], each as signed. Empty if the bytes
/// are not an array of byte strings.
#[must_use]
pub fn baked_statements() -> Vec<Vec<u8>> {
    match cde::decode(BAKED_GENESIS) {
        Ok(Value::Array(elements)) => elements
            .iter()
            .filter_map(|e| e.as_bytes().map(<[u8]>::to_vec))
            .collect(),
        _ => Vec::new(),
    }
}

/// The custody gate's roots: the attestation roots this build carries
/// ([`crate::trust_anchor_store::baked::default_store`]), built once.
#[must_use]
pub fn custody_roots() -> &'static TrustAnchorStore {
    static ROOTS: OnceLock<TrustAnchorStore> = OnceLock::new();
    ROOTS.get_or_init(crate::trust_anchor_store::baked::default_store)
}

/// [`BAKED_GENESIS`] read under [`baked_anchor`] and [`custody_roots`]. Read
/// once in a process: the inputs are constants.
#[must_use]
pub fn baked_reading() -> &'static SourceReading {
    static READING: OnceLock<SourceReading> = OnceLock::new();
    READING.get_or_init(|| read_source(&baked_statements(), &baked_anchor(), custody_roots()))
}

/// What one source's statements give, read on their own under an anchor.
#[derive(Debug, Clone, Default)]
pub struct SourceReading {
    /// Every bundle that read Valid, each after the bundles it names.
    pub valid: Vec<GenesisPlacement>,
    /// Why the first bundle that did not read Valid did not: the reader's
    /// token, with its reason or detail after a colon where it gives one.
    pub fault: Option<String>,
    /// Statements not read: past a bound, or neither a row nor a genesis
    /// bundle's statement.
    pub skipped: usize,
}

impl SourceReading {
    /// The Valid first bundles (those that name no predecessor), by object
    /// id, sorted.
    #[must_use]
    pub fn first_bundles(&self) -> Vec<Digest32> {
        let mut ids: Vec<Digest32> = self
            .valid
            .iter()
            .filter(|p| is_first(p))
            .map(|p| p.object_id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Whether the bundle `object_id` read Valid here.
    #[must_use]
    pub fn serves(&self, object_id: &Digest32) -> bool {
        self.valid.iter().any(|p| p.object_id == *object_id)
    }
}

fn is_first(p: &GenesisPlacement) -> bool {
    p.prev.is_none() && p.further_prev.is_empty()
}

/// What a statement is, by its headers alone.
enum Peek {
    /// A row statement, by row id.
    Row(Digest32),
    /// A genesis bundle's statement, by the bundle's object id.
    Voice(Digest32),
}

/// Sort one statement by its headers. Nothing is verified here: the reader
/// verifies every statement it counts, and it computes these ids again from
/// the same bytes.
fn peek(statement: &[u8]) -> Option<Peek> {
    // Protected labels: 15 CWT claims (2 sub), 16 typ, -70001 row type,
    // -70002 family (CC 2.6.1.3).
    let Ok(Value::Tag(18, inner)) = cde::decode(statement) else {
        return None;
    };
    let parts = inner.as_array()?;
    let protected = cde::decode(parts.first()?.as_bytes()?).ok()?;
    let payload_bytes = parts.get(2)?.as_bytes()?;
    let payload = cde::decode(payload_bytes).ok()?;
    let author = payload.get_text("author").and_then(Value::as_text);
    let typ = protected.get_int(16)?.as_text()?;
    if typ == GENESIS_BUNDLE_TYP {
        return Some(Peek::Voice(object_id(
            GENESIS_BUNDLE_TYP,
            author,
            payload_bytes,
        )));
    }
    if typ != ROW_TYP {
        return None;
    }
    let sub = protected.get_int(15)?.get_int(2)?.as_text()?;
    let row_type = protected.get_int(-70001)?.as_text()?;
    let family = protected.get_int(-70002)?.as_text()?;
    Some(Peek::Row(row_id(
        row_type,
        family,
        sub,
        author,
        payload_bytes,
    )))
}

/// Read the genesis lineage `statements` carry, on their own, under
/// `anchor`: each bundle by [`read_genesis_bundles`], a later bundle after
/// the bundles it names.
///
/// The statements are untrusted. At most [`MAX_SOURCE_STATEMENTS`] are read,
/// none longer than [`MAX_STATEMENT_LEN`], over at most
/// [`MAX_SOURCE_BUNDLES`] bundles; the rest are counted in
/// [`SourceReading::skipped`]. A bundle is read once per round until it
/// concludes, and every round concludes at least one bundle or is the last.
#[must_use]
pub fn read_source(
    statements: &[Vec<u8>],
    anchor: &Anchor,
    roots: &TrustAnchorStore,
) -> SourceReading {
    let mut out = SourceReading::default();
    let mut rows: BTreeMap<Digest32, Vec<u8>> = BTreeMap::new();
    let mut voices: BTreeMap<Digest32, Vec<Vec<u8>>> = BTreeMap::new();
    for (n, statement) in statements.iter().enumerate() {
        if n >= MAX_SOURCE_STATEMENTS || statement.len() > MAX_STATEMENT_LEN {
            out.skipped += 1;
            continue;
        }
        match peek(statement) {
            Some(Peek::Row(id)) => {
                rows.entry(id).or_insert_with(|| statement.clone());
            },
            Some(Peek::Voice(id)) => {
                if voices.len() >= MAX_SOURCE_BUNDLES && !voices.contains_key(&id) {
                    out.skipped += 1;
                    continue;
                }
                let held = voices.entry(id).or_default();
                if !held.contains(statement) {
                    held.push(statement.clone());
                }
            },
            None => out.skipped += 1,
        }
    }

    // `Some`: Valid. `None`: read, and not Valid.
    let mut concluded: BTreeMap<Digest32, Option<GenesisPlacement>> = BTreeMap::new();
    let mut order: Vec<Digest32> = Vec::new();
    loop {
        let pending: Vec<Vec<u8>> = voices
            .iter()
            .filter(|(id, _)| !concluded.contains_key(*id))
            .flat_map(|(_, held)| held.iter().cloned())
            .collect();
        if pending.is_empty() {
            break;
        }
        let reading = {
            let predecessors: Vec<Predecessor<'_>> = concluded
                .iter()
                .map(|(id, placement)| match placement {
                    Some(p) => Predecessor::Valid(p),
                    None => Predecessor::NotValid(*id),
                })
                .collect();
            read_genesis_bundles(&GenesisInput {
                statements: &pending,
                rows: &rows,
                anchor: Some(anchor),
                predecessors: &predecessors,
                attestation_roots: roots,
            })
        };
        let mut progressed = false;
        for bundle in reading.bundles {
            let placement = match bundle.verdict {
                GenesisVerdict::Valid(p) => Some(*p),
                GenesisVerdict::Invalid(m) => {
                    out.fault
                        .get_or_insert_with(|| format!("genesis_bundle_malformed:{}", m.reason()));
                    None
                },
                GenesisVerdict::Nothing(i) => {
                    out.fault.get_or_insert_with(|| match i.detail() {
                        Some(detail) => format!("{}:{detail}", i.token()),
                        None => i.token().to_owned(),
                    });
                    None
                },
                // It may read once a bundle it names has been read.
                GenesisVerdict::Waiting(_) => continue,
            };
            if placement.is_some() {
                order.push(bundle.object_id);
            }
            concluded.insert(bundle.object_id, placement);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    if out.fault.is_none() && voices.keys().any(|id| !concluded.contains_key(id)) {
        out.fault = Some("waiting".to_owned());
    }
    out.valid = order
        .iter()
        .filter_map(|id| concluded.remove(id).flatten())
        .collect();
    out
}

/// The root a reader selected.
#[derive(Debug, Clone)]
pub struct TrustRoot {
    /// The bundle in force for this reader: the first bundle its anchor
    /// names.
    pub bundle: GenesisPlacement,
    /// The holders and seats the reader acts on.
    pub act_on: ActOn,
    /// The Valid later bundles of the lineage that were read, by object id,
    /// sorted. Reported, never acted on (see the module docs).
    pub later: Vec<Digest32>,
}

impl TrustRoot {
    /// The root's name on the wire: `sha256:` and the bundle's object id in
    /// lowercase hex.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.bundle.object_id)
    }
}

/// `sha256:` and `object_id` in lowercase hex.
#[must_use]
pub fn fingerprint(object_id: &Digest32) -> String {
    format!("sha256:{}", hex::encode(object_id))
}

/// What a reader selects from every bundle that read Valid.
#[derive(Debug, Clone)]
pub enum Selection {
    /// One root.
    Root(Box<TrustRoot>),
    /// Two or more Valid first bundles under the anchor, by object id,
    /// sorted: a fork of the genesis. No root.
    Fork(Vec<Digest32>),
    /// No Valid first bundle.
    None,
}

/// Select the root from `valid`, the Valid bundles of every source (a bundle
/// two sources both gave counts once).
#[must_use]
pub fn select(valid: &[&GenesisPlacement], anchor: &Anchor) -> Selection {
    let by: BTreeMap<Digest32, &GenesisPlacement> =
        valid.iter().map(|p| (p.object_id, *p)).collect();
    let firsts: Vec<Digest32> = by
        .values()
        .filter(|p| is_first(p))
        .map(|p| p.object_id)
        .collect();
    let held: Vec<&GenesisPlacement> = by.values().copied().collect();
    let Some(act_on) = in_force(&held, anchor, &[]) else {
        return if firsts.len() > 1 {
            Selection::Fork(firsts)
        } else {
            Selection::None
        };
    };
    let Some(bundle) = act_on.heads.first().and_then(|head| by.get(head)) else {
        return Selection::None;
    };
    let later = by
        .values()
        .filter(|p| !is_first(p))
        .map(|p| p.object_id)
        .collect();
    Selection::Root(Box::new(TrustRoot {
        bundle: (*bundle).clone(),
        act_on,
        later,
    }))
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;

    /// A1, B1 and C1's Ed25519 keys, as every release from 6.11.0 to 23.x
    /// baked them (`genesis/founder_pubkeys.json`, removed in 24.0.0). The
    /// edition-2 genesis is by the same hardware keys.
    const HARDWARE_KEYS: [&str; 3] = [
        "1ccc40eca960c149f9a16425b9f07869e168b939851ac4c82cda617b41372a53",
        "3f243c85ef564d7ae14538cfccfee4a5104aafe8412b73ded3eaaf69291f3e0e",
        "2e3f7e9184e11980538ff889e82284d66c1e3080eea1e5b756bae999143591f4",
    ];

    #[test]
    fn the_baked_bytes_are_the_pinned_bytes() {
        let digest: Digest32 = Sha256::digest(BAKED_GENESIS).into();
        assert_eq!(digest, BAKED_GENESIS_SHA256);
        assert_eq!(baked_statements().len(), 8);
    }

    #[test]
    fn the_baked_genesis_reads_valid_under_the_baked_anchor() {
        let reading = baked_reading();
        assert_eq!(reading.fault, None);
        assert_eq!(reading.skipped, 0);
        assert_eq!(reading.first_bundles(), vec![BAKED_GENESIS_OBJECT_ID]);
        let bundle = &reading.valid[0];
        assert_eq!(bundle.version, 1);
        assert_eq!(bundle.family_key_id, "humanity-accord");
        assert_eq!(bundle.holders.len(), 3);
        assert_eq!(bundle.counted.len(), 3);
        assert_eq!(bundle.seats.len(), 1);
        let mut kids: Vec<Digest32> = bundle.holders.iter().map(|h| h.kid).collect();
        kids.sort_unstable();
        assert_eq!(kids, BAKED_HOLDER_THUMBPRINTS);
        for holder in &bundle.holders {
            assert_eq!(holder.hardware_class, "YubiKey_5_FIPS");
        }
    }

    #[test]
    fn each_holder_key_ends_in_its_hardware_key() {
        let reading = baked_reading();
        let mut halves: Vec<String> = reading.valid[0]
            .holders
            .iter()
            .map(|h| hex::encode(h.key.ed25519_half()))
            .collect();
        halves.sort();
        let mut want: Vec<String> = HARDWARE_KEYS.iter().map(|k| (*k).to_owned()).collect();
        want.sort();
        assert_eq!(halves, want);
    }

    #[test]
    fn the_baked_genesis_alone_selects_itself() {
        let reading = baked_reading();
        let valid: Vec<&GenesisPlacement> = reading.valid.iter().collect();
        let Selection::Root(root) = select(&valid, &baked_anchor()) else {
            panic!("no root selected");
        };
        assert_eq!(root.bundle.object_id, BAKED_GENESIS_OBJECT_ID);
        assert_eq!(root.act_on.heads, vec![BAKED_GENESIS_OBJECT_ID]);
        assert_eq!(root.act_on.holders.len(), 3);
        assert_eq!(root.act_on.seats.len(), 1);
        assert!(root.later.is_empty());
        assert_eq!(
            root.fingerprint(),
            format!("sha256:{}", hex::encode(BAKED_GENESIS_OBJECT_ID))
        );
    }

    #[test]
    fn the_same_genesis_from_two_sources_is_one_root() {
        let a = baked_reading();
        let b = read_source(&baked_statements(), &baked_anchor(), custody_roots());
        let valid: Vec<&GenesisPlacement> = a.valid.iter().chain(b.valid.iter()).collect();
        assert!(matches!(
            select(&valid, &baked_anchor()),
            Selection::Root(_)
        ));
    }

    /// A second bundle by the same holders, as a reader would hold it once
    /// it read Valid: the baked placement under another object id.
    fn second_bundle(id_byte: u8) -> GenesisPlacement {
        let mut other = baked_reading().valid[0].clone();
        other.object_id = [id_byte; 32];
        other
    }

    #[test]
    fn two_first_bundles_by_the_same_holders_are_a_fork() {
        let first = &baked_reading().valid[0];
        let second = second_bundle(0x5a);
        let Selection::Fork(ids) = select(&[first, &second], &baked_anchor()) else {
            panic!("a fork selects no root");
        };
        let mut want = vec![BAKED_GENESIS_OBJECT_ID, [0x5a; 32]];
        want.sort_unstable();
        assert_eq!(ids, want);
    }

    #[test]
    fn a_later_bundle_is_reported_and_not_acted_on() {
        let first = &baked_reading().valid[0];
        let mut later = second_bundle(0x6b);
        later.version = 2;
        later.prev = Some(BAKED_GENESIS_OBJECT_ID);
        later.past = [BAKED_GENESIS_OBJECT_ID].into_iter().collect();
        let Selection::Root(root) = select(&[first, &later], &baked_anchor()) else {
            panic!("no root selected");
        };
        assert_eq!(root.bundle.object_id, BAKED_GENESIS_OBJECT_ID);
        assert_eq!(root.act_on.heads, vec![BAKED_GENESIS_OBJECT_ID]);
        assert_eq!(root.later, vec![[0x6b; 32]]);
    }

    #[test]
    fn another_anchor_roots_nothing() {
        let other = Anchor::Thumbprints([[7u8; 32], [8u8; 32], [9u8; 32]].into_iter().collect());
        let reading = read_source(&baked_statements(), &other, custody_roots());
        assert!(reading.valid.is_empty());
        assert_eq!(
            reading.fault.as_deref(),
            Some("genesis_bundle_not_anchored")
        );
        assert!(matches!(select(&[], &other), Selection::None));
    }

    #[test]
    fn a_missing_voice_or_row_leaves_no_root() {
        let all = baked_statements();
        // The three voices are the last three statements; without one the
        // count over the holders is not met.
        let reading = read_source(&all[..7], &baked_anchor(), custody_roots());
        assert!(reading.valid.is_empty());
        // Without the first holder's key record the bundle waits on a row.
        let reading = read_source(&all[1..], &baked_anchor(), custody_roots());
        assert!(reading.valid.is_empty());
        assert_eq!(reading.fault.as_deref(), Some("waiting"));
    }

    #[test]
    fn a_changed_statement_leaves_no_root() {
        let mut all = baked_statements();
        let last = all.len() - 1;
        let end = all[last].len() - 1;
        all[last][end] ^= 0x01;
        let reading = read_source(&all, &baked_anchor(), custody_roots());
        assert!(reading.valid.is_empty());
    }

    #[test]
    fn junk_and_oversize_statements_are_skipped() {
        let mut all = baked_statements();
        all.push(vec![0xff; 12]);
        all.push(vec![0u8; MAX_STATEMENT_LEN + 1]);
        let reading = read_source(&all, &baked_anchor(), custody_roots());
        assert_eq!(reading.skipped, 2);
        assert_eq!(reading.first_bundles(), vec![BAKED_GENESIS_OBJECT_ID]);
    }

    #[test]
    fn statements_past_the_bound_are_not_read() {
        let mut all = vec![vec![0xffu8; 4]; MAX_SOURCE_STATEMENTS];
        all.extend(baked_statements());
        let reading = read_source(&all, &baked_anchor(), custody_roots());
        assert!(reading.valid.is_empty());
        assert_eq!(reading.skipped, all.len());
    }

    #[test]
    fn no_statements_read_as_nothing() {
        let reading = read_source(&[], &baked_anchor(), custody_roots());
        assert!(reading.valid.is_empty());
        assert_eq!(reading.fault, None);
        assert_eq!(reading.skipped, 0);
    }
}
