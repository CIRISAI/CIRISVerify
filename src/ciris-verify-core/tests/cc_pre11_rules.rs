//! The rules of CIRISConstitution v1.0-rc23-pre11 (c43bf0a) that a row
//! statement's reader applies with no other row held, each with a statement
//! it admits and one it refuses:
//!
//! - CC 2.6.1.10 / 2.7.1: a row that carries clear a member its family
//!   blinds is refused, `blind_member_sealed` (the family model's blind
//!   column, `data/cc/family_blind.json`);
//! - CC 3.1.3.4: a file of at most 16,384 bytes carries its bytes in its
//!   row, checked against `digest` and `size`; a larger one and a chunked
//!   one carry none (`edition2_payload_invalid`);
//! - CC 2.6.1.4: the payload tables of `membership:resignation`, the reply's
//!   placement, `trust:confers`, `consent:replication`, the consent leaf and
//!   `config:{scope}`, each stating `cohort_scope` and its group id pair;
//! - CC 3.3.4 / CC 4.5.4: a roster's members are closed entries, and
//!   `duty_holders` stands only on a community's founding record;
//! - CC 5.4.6 / CC 3.3.7: a node's announcement is its owner-binding placed
//!   at `federation`;
//! - CC 2.6.1.8 step 8: an occurrence that does not cover the statement
//!   refutes nothing, and an eviction is no input to the key check (rc24
//!   f4b36c48).
//!
//! And the vendored manifests are the pinned ones, each refusal token this
//! reader names is CC's (`tests/vectors/cc/refusal_tokens.tsv`), and
//! `further_prev_not_newest` is a detail (CIRISVerify#363).
#![cfg(feature = "pqc")]

use std::collections::BTreeMap;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::group::derive_group_id;
use ciris_verify_core::edition2::keys::KeyRecordDirectory;
use ciris_verify_core::edition2::{
    cose_key, identity_ref, row_id, sign_row_statement, thumbprint, verify_row_statement, Digest32,
    Invalid, Verdict,
};
use sha2::{Digest as _, Sha256};

const T0: u64 = 1_764_000_000_000;

fn key(n: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[n; 32], &[n.wrapping_add(100); 32])
}

fn iss(k: &CompositeSigningKey) -> String {
    identity_ref(&thumbprint(k.public_key()))
}

fn t(s: &str) -> Value {
    Value::Text(s.into())
}

fn m(members: Vec<(&str, Value)>) -> Value {
    Value::Map(members.into_iter().map(|(k, v)| (t(k), v)).collect())
}

fn rref(d: Digest32) -> Value {
    Value::Array(vec![
        Value::Uint(2),
        Value::Array(vec![Value::int(-16), Value::Bytes(d.to_vec())]),
    ])
}

fn group(n: u8) -> String {
    ciris_verify_core::edition2::group::group_ref(&[n; 32])
}

fn held(keys: &[&CompositeSigningKey]) -> BTreeMap<Digest32, CompositePublicKey> {
    keys.iter()
        .map(|k| (thumbprint(k.public_key()), k.public_key().clone()))
        .collect()
}

/// Sign `payload` as `signer` (its own `iss`) and read it back.
fn read(
    signer: &CompositeSigningKey,
    sub: &str,
    row_type: &str,
    family: &str,
    p: &Value,
) -> String {
    let st = sign_row_statement(signer, &iss(signer), sub, row_type, family, p, vec![]).unwrap();
    label(&verify_row_statement(&st, &held(&[signer])))
}

fn label(v: &Verdict) -> String {
    match v {
        Verdict::Valid(_) => "valid".into(),
        Verdict::Invalid(Invalid::BlindMemberSealed { member }) => {
            format!("blind_member_sealed:{member}")
        },
        Verdict::Invalid(Invalid::PayloadInvalid { member }) => {
            format!("edition2_payload_invalid:{member}")
        },
        Verdict::Invalid(Invalid::SetOrder { member }) => format!("set_order:{member}"),
        Verdict::Invalid(Invalid::Malformed { member }) => format!("malformed:{member}"),
        Verdict::Invalid(i) => i.token().map_or_else(|| format!("{i:?}"), str::to_owned),
        Verdict::Waiting { .. } => "waiting".into(),
    }
}

fn with(p: &Value, k: &str, v: Value) -> Value {
    let mut out: Vec<(Value, Value)> = p
        .as_map()
        .unwrap()
        .iter()
        .filter(|(n, _)| n.as_text() != Some(k))
        .cloned()
        .collect();
    out.push((t(k), v));
    Value::Map(out)
}

fn without(p: &Value, k: &str) -> Value {
    Value::Map(
        p.as_map()
            .unwrap()
            .iter()
            .filter(|(n, _)| n.as_text() != Some(k))
            .cloned()
            .collect(),
    )
}

// ---- the vendored manifests ------------------------------------------------------------------------------------

const REFUSAL_TOKENS: &str = include_str!("vectors/cc/refusal_tokens.tsv");
const REFUSAL_TOKENS_SHA256: &str =
    "67cd0bcc6ce7fccdcbc3f4d6b704ca8754bd0cad998c07aba83f2aa2fdd7e5ba";

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

#[test]
fn the_vendored_manifests_are_pre11() {
    use ciris_verify_core::edition2::{blind, family};
    use ciris_verify_core::namespace_match;
    assert_eq!(sha(REFUSAL_TOKENS.as_bytes()), REFUSAL_TOKENS_SHA256);
    // 409 rows under the header (v1.0-rc24, c44b7c1).
    assert_eq!(REFUSAL_TOKENS.lines().count(), 410);
    assert_eq!(
        namespace_match::NAMESPACE_REGISTRY_CC_COMMIT,
        "c44b7c16fb0153c7462585fc3b3ae73b111bbe5a"
    );
    assert_eq!(
        sha(namespace_match::NAMESPACE_REGISTRY_JSON.as_bytes()),
        "017f8e2b6eae27f4666264a1bd391eae2a785391b93d953a9a41b8977a809f2d"
    );
    assert_eq!(
        sha(family::FAMILY_AUTHORSHIP_JSON.as_bytes()),
        "c57068365107dff30699657e9b5ca5e64ea47d5350779e5bc75d3a322eea4b70"
    );
    assert_eq!(
        family::FAMILY_MODEL_SHA256,
        "9042a4ae7f1439f5f51c77370144916fa138ddf6634a02320df094e5a6882881"
    );
    assert_eq!(
        sha(blind::FAMILY_BLIND_JSON.as_bytes()),
        "fae0b1cd2c9576d8860cc1829c190543d31a5a19c10d2ec64f742b62bc4c02dd"
    );
}

/// CC 2.6.1.12 at pre10 pins the verifier's genesis suites file and its pool
/// at v23.10.0 by SHA-256 (the seventeenth and sixteenth files): this release
/// keeps them byte for byte. Their 30 cases, the CC 2.6.1.13 set rule among
/// them (two `federation_set_semantics_unsorted`), are replayed by
/// `genesis_bundle_v6_vectors.rs`.
#[test]
fn the_genesis_suites_files_cc_pins_are_kept() {
    assert_eq!(
        sha(include_bytes!(
            "vectors/edition2/genesis/genesis_suites_v2.json"
        )),
        "9935afbc6b91b0f8f33bc503ee5af0ec408d06207d06741540b20c63aad8f886"
    );
    assert_eq!(
        sha(include_bytes!(
            "vectors/edition2/genesis/pool_suites_v2.json"
        )),
        "b42711b5c167755cd758bb55d8b5d2256cbc97f8af85f7399f76e4a9cf2296fd"
    );
}

/// `(token, kind, section)` rows of CC's refusal-token table.
fn tokens() -> Vec<(&'static str, &'static str, &'static str)> {
    REFUSAL_TOKENS
        .lines()
        .skip(1)
        .map(|l| {
            let mut f = l.split('\t');
            (f.next().unwrap(), f.next().unwrap(), f.next().unwrap())
        })
        .collect()
}

#[test]
fn the_tokens_named_here_are_ccs() {
    let rows = tokens();
    let kinds = |tok: &str| -> Vec<(&str, &str)> {
        rows.iter()
            .filter(|(t, _, _)| *t == tok)
            .map(|(_, k, s)| (*k, *s))
            .collect()
    };
    // The refusals this release names, each a refusal of the section CC cites.
    for (tok, section) in [
        ("blind_member_sealed", "2.6.1.10"),
        ("edition2_payload_invalid", "2.6.1.4"),
        ("kid_not_of_iss", "2.6.1.7"),
        ("federation_set_semantics_unsorted", "2.6.1.2"),
        ("bytes_in_row", "3.1.3.3"),
    ] {
        assert!(
            kinds(tok).contains(&("refusal", section)),
            "{tok}: {:?}",
            kinds(tok)
        );
    }
    // CIRISVerify#363: a join that names a predecessor behind another is a
    // detail under genesis_bundle_malformed, never a token of its own.
    assert_eq!(
        kinds("further_prev_not_newest"),
        vec![("detail", "2.6.1.11")]
    );
    assert!(kinds("genesis_bundle_malformed").contains(&("refusal", "2.6.1.11")));
    assert_eq!(
        ciris_verify_core::edition2::genesis::Malformed::FurtherPrevNotNewest.reason(),
        "further_prev_not_newest"
    );
    // Every token `Invalid::token` gives for the new arms is in the table.
    for i in [
        Invalid::BlindMemberSealed {
            member: "body.note",
        },
        Invalid::PayloadInvalid { member: "bytes" },
    ] {
        let tok = i.token().unwrap();
        assert!(!kinds(tok).is_empty(), "{tok}");
    }
}

// ---- CC 2.6.1.10: the blind column -----------------------------------------------------------------------------

#[test]
fn a_member_its_family_blinds_is_never_carried_clear() {
    let a = key(1);
    let base = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("chat:message:v1")),
        ("cohort_scope", t("self")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    // `chat:*` blinds body.note: absent and blind admit, clear refuses.
    assert_eq!(read(&a, "subject-1", "scores", "chat:.", &base), "valid");
    let blind_body = Value::Map(vec![(
        Value::Simple(59),
        Value::Array(vec![Value::Bytes(vec![7; 32])]),
    )]);
    assert_eq!(
        read(
            &a,
            "subject-1",
            "scores",
            "chat:.",
            &with(&base, "body", blind_body)
        ),
        "valid"
    );
    let clear = m(vec![("note", t("said in the room"))]);
    assert_eq!(
        read(
            &a,
            "subject-1",
            "scores",
            "chat:.",
            &with(&base, "body", clear.clone())
        ),
        "blind_member_sealed:body.note"
    );
    // Another member of the body is not blinded.
    assert_eq!(
        read(
            &a,
            "subject-1",
            "scores",
            "chat:.",
            &with(&base, "body", m(vec![("kind", t("text"))]))
        ),
        "valid"
    );
    // `key:revocation` blinds nothing (its route is none): a clear note stands.
    let rev = m(vec![
        ("author", t(&iss(&a))),
        ("body", clear),
        ("cohort_scope", t("self")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    assert_eq!(
        read(&a, &iss(&a), "scores", "key:revocation", &rev),
        "valid"
    );
}

// ---- CC 3.1.3.4: a small file in its row -----------------------------------------------------------------------

fn file_row(body: Value) -> Value {
    m(vec![
        ("author", t(&iss(&key(1)))),
        ("dimension", t("file:v1")),
        ("cohort_scope", t("self")),
        ("body", body),
        ("asserted_at", Value::Uint(T0)),
    ])
}

fn file_body(bytes: Option<&[u8]>, size: u64, digest_of: &[u8]) -> Value {
    let mut b = vec![
        (
            "digest",
            Value::Array(vec![
                Value::int(-16),
                Value::Bytes(Sha256::digest(digest_of).to_vec()),
            ]),
        ),
        ("size", Value::Uint(size)),
    ];
    if let Some(x) = bytes {
        b.push(("bytes", Value::Bytes(x.to_vec())));
    }
    m(b)
}

#[test]
fn a_small_file_carries_its_bytes_and_a_large_one_none() {
    let a = key(1);
    let f = |body| read(&a, &iss(&a), "scores", "file:.version", &file_row(body));
    let small = vec![0x5a; 16_384];
    let large = vec![0x5a; 16_385];
    // At the bound, in the row, against its digest and size.
    assert_eq!(f(file_body(Some(&small), 16_384, &small)), "valid");
    // The digest may be written `sha256:` and lowercase hex.
    let hexed = m(vec![
        ("digest", t(&format!("sha256:{}", sha(b"hi")))),
        ("size", Value::Uint(2)),
        ("bytes", Value::Bytes(b"hi".to_vec())),
    ]);
    assert_eq!(f(hexed), "valid");
    // At or below the bound without its bytes.
    assert_eq!(
        f(file_body(None, 16_384, &small)),
        "edition2_payload_invalid:bytes"
    );
    // Above the bound: none, and with them refused.
    assert_eq!(f(file_body(None, 16_385, &large)), "valid");
    assert_eq!(
        f(file_body(Some(&large), 16_385, &large)),
        "edition2_payload_invalid:bytes"
    );
    // Length and digest disagree.
    assert_eq!(
        f(file_body(Some(&small[..100]), 101, &small[..100])),
        "edition2_payload_invalid:bytes"
    );
    assert_eq!(
        f(file_body(Some(&small[..100]), 100, &small[..99])),
        "edition2_payload_invalid:digest"
    );
    // A chunked file names its stream and never carries bytes.
    let chunked = |bytes: bool| {
        let mut b = file_body(if bytes { Some(b"hi") } else { None }, 2, b"hi");
        b = with(&b, "stream_id", t("file-00"));
        b
    };
    assert_eq!(f(chunked(false)), "valid");
    assert_eq!(f(chunked(true)), "edition2_payload_invalid:bytes");
}

// ---- CC 2.6.1.4: the payload tables added at pre10 / pre11 -----------------------------------------------------

#[test]
fn a_resignation_is_the_members_own_row() {
    let a = key(1);
    let me = iss(&a);
    let p = m(vec![
        ("author", t(&me)),
        ("dimension", t("membership:resignation:v1")),
        ("group_kind", t("community")),
        ("group", t(&group(5))),
        ("member", t(&me)),
        ("reason", Value::Uint(3)),
        ("cohort_scope", t("community")),
        ("community_id", t(&group(5))),
        ("refs", m(vec![("head", rref([9; 32]))])),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value, sub: &str| read(&a, sub, "scores", "membership:.stage", p);
    assert_eq!(r(&p, &me), "valid");
    // author = member = sub.
    assert_eq!(r(&p, &iss(&key(2))), "edition2_payload_invalid:sub");
    assert_eq!(
        r(&with(&p, "member", t(&iss(&key(2)))), &me),
        "edition2_payload_invalid:member"
    );
    // The roster head it acts from, and no target.
    assert_eq!(
        r(&with(&p, "refs", m(vec![("target", rref([9; 32]))])), &me),
        "edition2_payload_invalid:refs"
    );
    // cohort_scope and the group id pair it asks.
    assert_eq!(
        r(&without(&p, "cohort_scope"), &me),
        "edition2_payload_invalid:cohort_scope"
    );
    assert_eq!(
        r(&without(&p, "community_id"), &me),
        "edition2_payload_invalid:community_id"
    );
    assert_eq!(
        r(&with(&p, "family_id", t(&group(6))), &me),
        "edition2_payload_invalid:family_id"
    );
    assert_eq!(
        r(&with(&p, "group_kind", t("room")), &me),
        "edition2_payload_invalid:group_kind"
    );
}

#[test]
fn a_reply_states_its_placement_and_the_door_reads_nothing_of_what_it_answers() {
    let owner = key(1);
    let grantee = iss(&key(2));
    let reply = m(vec![
        ("author", t(&iss(&owner))),
        ("dimension", t("membership:acceptance:v1")),
        ("cohort_scope", t("federation")),
        ("refs", m(vec![("answers", rref([4; 32]))])),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value, sub: &str| read(&owner, sub, "scores", "membership:.stage", p);
    assert_eq!(r(&reply, &grantee), "valid");
    // What the reply answers is the walk's (CC 2.6.1.4 as CIRISConstitution
    // ruled for pre12): a holder's own acceptance of a duty conferral, author
    // = sub, with no group, at federation or where the conferral is placed.
    assert_eq!(r(&reply, &iss(&owner)), "valid");
    let conferral_reply = with(
        &with(&reply, "cohort_scope", t("community")),
        "community_id",
        t(&group(5)),
    );
    assert_eq!(r(&conferral_reply, &iss(&owner)), "valid");
    assert_eq!(
        r(&without(&conferral_reply, "community_id"), &iss(&owner)),
        "edition2_payload_invalid:community_id"
    );
    assert_eq!(
        r(&without(&reply, "cohort_scope"), &grantee),
        "edition2_payload_invalid:cohort_scope"
    );
    // A reply to a membership proposal names its group and is placed there.
    let to_proposal = with(
        &with(
            &with(
                &with(&reply, "group_kind", t("family")),
                "group",
                t(&group(3)),
            ),
            "cohort_scope",
            t("family"),
        ),
        "family_id",
        t(&group(3)),
    );
    assert_eq!(r(&to_proposal, &iss(&owner)), "valid");
    assert_eq!(
        r(&without(&to_proposal, "family_id"), &iss(&owner)),
        "edition2_payload_invalid:family_id"
    );
}

#[test]
fn a_roots_grant_is_placed_at_federation() {
    let h = key(1);
    let grant = m(vec![
        ("dimension", t("trust:confers:v1")),
        ("scope", Value::Array(vec![t("infra:attest")])),
        ("cohort_scope", t("federation")),
        ("refs", m(vec![("head", rref([8; 32]))])),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value| read(&h, &iss(&key(2)), "delegates_to", "trust:.job:.version", p);
    assert_eq!(r(&grant), "valid");
    assert_eq!(
        r(&with(&grant, "cohort_scope", t("self"))),
        "edition2_payload_invalid:cohort_scope"
    );
    assert_eq!(
        r(&without(&grant, "cohort_scope")),
        "edition2_payload_invalid:cohort_scope"
    );
}

#[test]
fn a_replication_grant_names_its_peer_and_cites_both_bindings_at_federation() {
    let node = key(1);
    let peer = iss(&key(2));
    let grant = m(vec![
        ("author", t(&iss(&node))),
        ("dimension", t("consent:replication:v1")),
        ("subject_kind", t("consent_replication")),
        ("grants", t("replication")),
        (
            "attestation_prefixes",
            Value::Array(vec![t("file:"), t("capacity:")]),
        ),
        ("subject_key_ids", Value::Array(vec![t(&peer)])),
        ("cohort_scope", t("federation")),
        (
            "refs",
            m(vec![(
                "also",
                m(vec![(
                    "cites",
                    Value::Array(vec![rref([1; 32]), rref([2; 32])]),
                )]),
            )]),
        ),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value, sub: &str| read(&node, sub, "scores", "consent:replication:.version", p);
    assert_eq!(r(&grant, &peer), "valid");
    // The one recipient peer, equal to sub.
    assert_eq!(
        r(&grant, &iss(&key(3))),
        "edition2_payload_invalid:subject_key_ids"
    );
    assert_eq!(
        r(
            &with(
                &grant,
                "subject_key_ids",
                Value::Array(vec![t(&peer), t(&peer)])
            ),
            &peer
        ),
        "edition2_payload_invalid:subject_key_ids"
    );
    assert_eq!(
        r(&with(&grant, "grants", t("everything")), &peer),
        "edition2_payload_invalid:grants"
    );
    assert_eq!(
        r(
            &with(&grant, "attestation_prefixes", Value::Array(vec![])),
            &peer
        ),
        "edition2_payload_invalid:attestation_prefixes"
    );
    assert_eq!(
        r(
            &with(
                &grant,
                "attestation_prefixes",
                Value::Array(vec![t("capacity:"), t("file:")])
            ),
            &peer
        ),
        "set_order:attestation_prefixes"
    );
    // At federation it cites the bindings; without them it is not placed there.
    assert_eq!(
        r(&without(&grant, "refs"), &peer),
        "edition2_payload_invalid:refs"
    );
    // Placed at self (an unannounced node's), it needs none.
    let at_self = with(&without(&grant, "refs"), "cohort_scope", t("self"));
    assert_eq!(r(&at_self, &peer), "valid");
    assert_eq!(
        r(
            &with(
                &with(&at_self, "cohort_scope", t("community")),
                "community_id",
                t(&group(1))
            ),
            &peer
        ),
        "edition2_payload_invalid:cohort_scope"
    );
    // An owner's grant names its node in for_key_id, and only it carries cohorts.
    let cohorts = Value::Array(vec![
        m(vec![("scope", t("self"))]),
        m(vec![("scope", t("family")), ("target", t(&group(4)))]),
    ]);
    let owners = with(
        &with(&at_self, "for_key_id", t(&iss(&key(9)))),
        "cohorts",
        cohorts.clone(),
    );
    assert_eq!(r(&owners, &peer), "valid");
    assert_eq!(
        r(&without(&owners, "for_key_id"), &peer),
        "edition2_payload_invalid:cohorts"
    );
    for bad in [
        m(vec![("scope", t("self")), ("target", t(&group(4)))]),
        m(vec![("scope", t("family"))]),
        m(vec![("scope", t("federation"))]),
        m(vec![("scope", t("self")), ("extra", Value::Uint(1))]),
    ] {
        assert_eq!(
            r(&with(&owners, "cohorts", Value::Array(vec![bad])), &peer),
            "edition2_payload_invalid:cohorts"
        );
    }
}

#[test]
fn scope_is_on_a_granted_consent_and_on_no_other_leaf() {
    let a = key(1);
    let granted = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("consent:state:granted:v1")),
        ("scope", Value::Array(vec![t("a"), t("b")])),
        ("cohort_scope", t("self")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value, fam: &str| read(&a, "subject-1", "scores", fam, p);
    assert_eq!(r(&granted, "consent:state:.stance"), "valid");
    assert_eq!(
        r(&with(&granted, "scope", t("a")), "consent:state:.stance"),
        "valid"
    );
    assert_eq!(
        r(&without(&granted, "scope"), "consent:state:.stance"),
        "edition2_payload_invalid:scope"
    );
    assert_eq!(
        r(
            &with(&granted, "scope", Value::Array(vec![t("b"), t("a")])),
            "consent:state:.stance"
        ),
        "set_order:scope"
    );
    let revoked = with(&granted, "dimension", t("consent:state:revoked:v1"));
    assert_eq!(
        r(&revoked, "consent:state:.stance"),
        "edition2_payload_invalid:scope"
    );
    assert_eq!(
        r(&without(&revoked, "scope"), "consent:state:.stance"),
        "valid"
    );
    // Any other consent leaf states its placement.
    let partnership = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("consent:partnership_grant:v1")),
        ("cohort_scope", t("family")),
        ("family_id", t(&group(2))),
        ("asserted_at", Value::Uint(T0)),
    ]);
    assert_eq!(r(&partnership, "consent:partnership_grant"), "valid");
    assert_eq!(
        r(
            &without(&partnership, "cohort_scope"),
            "consent:partnership_grant"
        ),
        "edition2_payload_invalid:cohort_scope"
    );
    assert_eq!(
        r(
            &with(&partnership, "scope", t("a")),
            "consent:partnership_grant"
        ),
        "edition2_payload_invalid:scope"
    );
}

#[test]
fn a_nodes_own_config_names_no_head_and_its_owners_names_the_binding() {
    let node = key(1);
    let owner = key(2);
    let own = m(vec![
        ("author", t(&iss(&node))),
        ("dimension", t("config:mesh:v1")),
        ("body", m(vec![("value", Value::Uint(1))])),
        ("cohort_scope", t("self")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |k: &CompositeSigningKey, p: &Value| read(k, &iss(&node), "scores", "config:.scope", p);
    assert_eq!(r(&node, &own), "valid");
    assert_eq!(
        r(&node, &with(&own, "refs", m(vec![("head", rref([3; 32]))]))),
        "edition2_payload_invalid:refs"
    );
    assert_eq!(
        r(&node, &without(&own, "body")),
        "edition2_payload_invalid:body"
    );
    assert_eq!(
        r(&node, &without(&own, "cohort_scope")),
        "edition2_payload_invalid:cohort_scope"
    );
    let owners = with(
        &with(&own, "author", t(&iss(&owner))),
        "refs",
        m(vec![("head", rref([3; 32]))]),
    );
    assert_eq!(r(&owner, &owners), "valid");
    assert_eq!(
        r(&owner, &without(&owners, "refs")),
        "edition2_payload_invalid:refs"
    );
}

/// `config:refused_peer` carries exactly one member, `refused_peer`, an
/// identity reference (CC 3.4, `config-row`, rc24 c31dc103).
#[test]
fn a_refused_peer_config_names_exactly_one_peer() {
    let node = key(1);
    let peer = key(9);
    let row = m(vec![
        ("author", t(&iss(&node))),
        ("dimension", t("config:refused_peer:v1")),
        ("body", m(vec![("refused_peer", t(&iss(&peer)))])),
        ("cohort_scope", t("self")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value| read(&node, &iss(&node), "scores", "config:.scope", p);
    assert_eq!(r(&row), "valid");
    for body in [
        m(vec![]),
        m(vec![("refused_peer", t("not-an-identity"))]),
        m(vec![("refused_peers", t(&iss(&peer)))]),
        m(vec![
            ("refused_peer", t(&iss(&peer))),
            ("reason", t("spam")),
        ]),
        m(vec![("refused_peer", Value::Array(vec![t(&iss(&peer))]))]),
    ] {
        assert_eq!(
            r(&with(&row, "body", body)),
            "edition2_payload_invalid:body"
        );
    }
}

// ---- CC 3.3.4: the roster's members and its duty map -----------------------------------------------------------

fn roster(kind: &str, founders: &[&CompositeSigningKey], duty: Option<Value>) -> Value {
    let keys: Vec<String> = founders.iter().map(|k| iss(k)).collect();
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let nonce = [5u8; 32];
    let id = derive_group_id(kind, &refs, T0, &nonce);
    let members = Value::Array(
        keys.iter()
            .map(|k| {
                m(vec![
                    ("key", t(k)),
                    ("joined_at", Value::Uint(T0)),
                    ("role", t("founder")),
                ])
            })
            .collect(),
    );
    let mut p = vec![
        ("group_kind", t(kind)),
        ("group", t(&id)),
        ("name", t("a room")),
        ("version", Value::Uint(1)),
        ("members", members),
        ("founded_at", Value::Uint(T0)),
        ("nonce", Value::Bytes(nonce.to_vec())),
        ("consensus_protocol", t("founder_only")),
        // Every roster version states its MLS group (rc23 977c8c46).
        (
            "mls",
            m(vec![("gen", Value::Uint(0)), ("suite", Value::Uint(77))]),
        ),
        // A roster is placed in the group it names (CC 2.1).
        ("cohort_scope", t(kind)),
        (
            if kind == "family" {
                "family_id"
            } else {
                "community_id"
            },
            t(&id),
        ),
        ("asserted_at", Value::Uint(T0)),
    ];
    if let Some(d) = duty {
        p.push(("duty_holders", d));
    }
    m(p)
}

#[test]
fn founders_are_members_and_only_a_communitys_founding_record_holds_duties() {
    let a = key(1);
    let r = |p: &Value| {
        let sub = p.get_text("group").unwrap().as_text().unwrap().to_owned();
        read(&a, &sub, "scores", "group:roster", p)
    };
    let duty = |k: &str| m(vec![("moderate", Value::Array(vec![t(k)]))]);
    assert_eq!(r(&roster("family", &[&a], None)), "valid");
    assert_eq!(
        r(&roster("community", &[&a], Some(duty(&iss(&a))))),
        "valid"
    );
    // A family record carries no duty_holders.
    assert_eq!(
        r(&roster("family", &[&a], Some(duty(&iss(&a))))),
        "edition2_payload_invalid:duty_holders"
    );
    // A holder is a member the record lists.
    assert_eq!(
        r(&roster("community", &[&a], Some(duty(&iss(&key(2)))))),
        "edition2_payload_invalid:duty_holders"
    );
    // A later version carries none.
    let later = with(
        &without(&roster("community", &[&a], Some(duty(&iss(&a)))), "nonce"),
        "refs",
        m(vec![("head", rref([1; 32]))]),
    );
    assert_eq!(r(&later), "edition2_payload_invalid:duty_holders");
    // A member entry is a closed map.
    let extra = {
        let p = roster("family", &[&a], None);
        let members = Value::Array(vec![m(vec![
            ("key", t(&iss(&a))),
            ("joined_at", Value::Uint(T0)),
            ("founder", Value::Bool(true)),
        ])]);
        with(&p, "members", members)
    };
    assert_eq!(r(&extra), "edition2_payload_invalid:members");
}

// ---- CC 5.4.6 / CC 3.3.7: the announcement is the owner-binding at federation ----------------------------------

#[test]
fn a_nodes_announcement_is_its_owner_binding_at_federation() {
    let owner = key(1);
    let node = iss(&key(2));
    let binding = m(vec![
        ("author", t(&iss(&owner))),
        ("dimension", t("ownership:responsible_party:node:v1")),
        ("delegation_purpose", t("owner_binding")),
        ("cohort_scope", t("federation")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let fam = "ownership:.relation:.target_kind:.version";
    assert_eq!(read(&owner, &node, "delegates_to", fam, &binding), "valid");
    assert_eq!(
        read(
            &owner,
            &node,
            "delegates_to",
            fam,
            &with(&binding, "cohort_scope", t("everyone"))
        ),
        "edition2_payload_invalid:cohort_scope"
    );
    // A binding that states no scope is refused under the same token, as a
    // row of any table is (CC 2.1).
    assert_eq!(
        read(
            &owner,
            &node,
            "delegates_to",
            fam,
            &without(&binding, "cohort_scope")
        ),
        "edition2_payload_invalid:cohort_scope"
    );
}

// ---- CC 2.6.1.8 step 8: the occurrence arms --------------------------------------------------------------------

const KR: &str = "key:record";
const OCC: &str = "identity:occurrence";

fn signed(
    k: &CompositeSigningKey,
    iss_of: &CompositeSigningKey,
    sub: &str,
    fam: &str,
    p: &Value,
) -> Vec<u8> {
    sign_row_statement(k, &iss(iss_of), sub, "scores", fam, p, vec![]).unwrap()
}

fn record(k: &CompositeSigningKey) -> (Vec<u8>, Digest32) {
    let p = m(vec![
        ("key", cose_key(k.public_key())),
        ("identity_type", Value::Array(vec![t("user")])),
        ("cohort_scope", t("federation")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let id = row_id("scores", KR, &iss(k), None, &cde::encode(&p));
    (signed(k, k, &iss(k), KR, &p), id)
}

/// The identity `a` binds the device key `d` from `from` (until `until`):
/// the statements by the identity and by the device as itself.
fn occurrence(
    a: &CompositeSigningKey,
    d: &CompositeSigningKey,
    head: Digest32,
    from: u64,
    until: Option<u64>,
) -> [Vec<u8>; 2] {
    let mut p = vec![
        ("author", t(&iss(a))),
        ("identity_key_id", t(&iss(a))),
        ("occurrence_key_id", t(&iss(d))),
        ("device_class", t("phone")),
        ("refs", m(vec![("head", rref(head))])),
        ("cohort_scope", t("federation")),
        ("asserted_at", Value::Uint(from)),
    ];
    if let Some(u) = until {
        p.push(("valid_until", Value::Uint(u)));
    }
    let p = m(p);
    [
        signed(a, a, &iss(d), OCC, &p),
        signed(d, d, &iss(d), OCC, &p),
    ]
}

/// A statement by the device key `d` as the identity `a` at `at`, read under
/// a directory holding both keys' records and the occurrences.
fn step8(occurrences: &[[Vec<u8>; 2]], at: u64) -> String {
    step8_held(true, occurrences, at)
}

fn step8_held(device_record: bool, occurrences: &[[Vec<u8>; 2]], at: u64) -> String {
    let (a, d) = (key(40), key(41));
    let (rec_a, _) = record(&a);
    let (rec_d, _) = record(&d);
    let mut dir = KeyRecordDirectory::new();
    dir.insert(rec_a).unwrap();
    if device_record {
        dir.insert(rec_d).unwrap();
    }
    for o in occurrences {
        for s in o {
            dir.insert_occurrence(s.clone()).unwrap();
        }
    }
    let p = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("chat:message:v1")),
        ("cohort_scope", t("self")),
        ("asserted_at", Value::Uint(at)),
    ]);
    let st = signed(&d, &a, "subject-1", "chat:.", &p);
    label(&verify_row_statement(&st, &dir))
}

#[test]
fn step_8_occurrence_arms() {
    let (a, d) = (key(40), key(41));
    let (_, head) = record(&a);
    let first = occurrence(&a, &d, head, T0, None);
    // A live occurrence covering the instant binds the key.
    assert_eq!(step8(std::slice::from_ref(&first), T0 + 10), "valid");
    // No occurrence held, and nothing held disproves: Waiting, whether or not
    // the device key's own record is held (it links the key to nothing).
    assert_eq!(step8_held(false, &[], T0 + 10), "waiting");
    assert_eq!(step8(&[], T0 + 10), "waiting");
    // Held and not covering the statement, before or after its span: Waiting.
    assert_eq!(step8(std::slice::from_ref(&first), T0 - 10), "waiting");
    let ended = occurrence(&a, &d, head, T0, Some(T0 + 5));
    assert_eq!(step8(&[ended], T0 + 10), "waiting");
    // An eviction is no input here (CC 2.6.1.8 step 8, rc24 f4b36c48): it
    // ends authority, which is the caller's to read, and not authorship. A
    // later occurrence beside the first: each binds where it covers.
    let later = occurrence(&a, &d, head, T0 + 40, None);
    assert_eq!(step8(&[first.clone(), later.clone()], T0 + 30), "valid");
    assert_eq!(step8(&[first, later], T0 + 50), "valid");
}
