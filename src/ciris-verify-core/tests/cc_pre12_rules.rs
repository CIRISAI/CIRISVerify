//! The rules of CIRISConstitution v1.0-rc23-pre12 (8bf8e0d) that a row reader
//! and a joiner apply, beyond the every-row placement (CC 2.1) the published
//! vectors carry:
//!
//! - the MLS rows `mls:key_package:v1`, `mls:commit:v1` and `mls:welcome:v1`
//!   (CC 5.1, CC 3.1.4, CC 5.4.4) and `view_consent:{class}` (CC 4.5.13);
//! - the Welcome's HPKE seal: `info` `["CEG-mls-welcome/2", group_id,
//!   joiner]`, `aad` the cited Commit's row id; one that does not open is
//!   `mls_welcome_unopened` at its joiner and leaves the row Valid;
//! - an accord invocation or lifecycle row states no `cohort_scope` and is
//!   read (CC 2.6.1.11); the root's pre-signed halt payload shape is read.
#![cfg(feature = "pqc")]

use std::collections::BTreeMap;

use ciris_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use ciris_crypto::xwing::XWingSecretKey;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::room::{
    mls_welcome_info, mls_welcome_parts, open_mls_welcome, seal_mls_welcome_with_rng,
    MLS_WELCOME_UNOPENED,
};
use ciris_verify_core::edition2::{
    identity_ref, sign_row_statement, thumbprint, verify_row_statement, Digest32, Invalid, Verdict,
};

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
fn digest(d: Digest32) -> Value {
    Value::Array(vec![Value::int(-16), Value::Bytes(d.to_vec())])
}
fn mls(gen: u64, suite: u64) -> Value {
    m(vec![
        ("gen", Value::Uint(gen)),
        ("suite", Value::Uint(suite)),
    ])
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
fn held(keys: &[&CompositeSigningKey]) -> BTreeMap<Digest32, CompositePublicKey> {
    keys.iter()
        .map(|k| (thumbprint(k.public_key()), k.public_key().clone()))
        .collect()
}
fn read(signer: &CompositeSigningKey, sub: &str, family: &str, p: &Value) -> String {
    let st = sign_row_statement(signer, &iss(signer), sub, "scores", family, p, vec![]).unwrap();
    match verify_row_statement(&st, &held(&[signer])) {
        Verdict::Valid(_) => "valid".into(),
        Verdict::Invalid(Invalid::PayloadInvalid { member }) => {
            format!("edition2_payload_invalid:{member}")
        },
        Verdict::Invalid(Invalid::Malformed { member }) => format!("malformed:{member}"),
        Verdict::Invalid(i) => i.token().map_or_else(|| format!("{i:?}"), str::to_owned),
        Verdict::Waiting { .. } => "waiting".into(),
    }
}
fn also(role: &str, rows: &[Digest32]) -> Value {
    m(vec![(
        "also",
        m(vec![(
            role,
            Value::Array(rows.iter().map(|d| rref(*d)).collect()),
        )]),
    )])
}

/// A deterministic RNG for the seal's encapsulation.
struct Counter(u8);
impl rand_core::RngCore for Counter {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        for x in d {
            self.0 = self.0.wrapping_add(1);
            *x = self.0;
        }
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(d);
        Ok(())
    }
}
impl rand_core::CryptoRng for Counter {}

// ---- CC 5.1, CC 3.1.4: the MLS rows -----------------------------------------------------------

#[test]
fn a_key_package_carries_its_message_and_names_a_voice_head_and_its_join() {
    let a = key(1);
    let p = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("mls:key_package:v1")),
        ("message", Value::Bytes(vec![1, 2, 3])),
        ("suite", Value::Uint(77)),
        ("cohort_scope", t("self")),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value| read(&a, &iss(&a), "mls:key_package", p);
    assert_eq!(r(&p), "valid");
    // CC ruling M9: `suite` 77 or 61517, always carried.
    assert_eq!(r(&with(&p, "suite", Value::Uint(61517))), "valid");
    for bad in [
        Value::Uint(76),
        Value::Uint(0xFE4D),
        t("77"),
        Value::int(-1),
    ] {
        assert_eq!(r(&with(&p, "suite", bad)), "edition2_payload_invalid:suite");
    }
    assert_eq!(r(&without(&p, "suite")), "edition2_payload_invalid:suite");
    // CC ruling M12: `last_resort` is the literal true where carried.
    assert_eq!(r(&with(&p, "last_resort", Value::Bool(true))), "valid");
    for bad in [Value::Bool(false), Value::Uint(1), t("true")] {
        assert_eq!(
            r(&with(&p, "last_resort", bad)),
            "edition2_payload_invalid:last_resort"
        );
    }
    assert_eq!(r(&with(&p, "refs", also("voice", &[[7; 32]]))), "valid");
    // CC pre15: the one Commit its signer joined at, under `cites`, alone or
    // beside `voice`; two, or any other role, refused.
    assert_eq!(r(&with(&p, "refs", also("cites", &[[7; 32]]))), "valid");
    let both = m(vec![(
        "also",
        m(vec![
            ("voice", Value::Array(vec![rref([6; 32])])),
            ("cites", Value::Array(vec![rref([7; 32])])),
        ]),
    )]);
    assert_eq!(r(&with(&p, "refs", both)), "valid");
    assert_eq!(
        r(&with(&p, "refs", also("cites", &[[7; 32], [8; 32]]))),
        "edition2_payload_invalid:refs"
    );
    assert_eq!(
        r(&with(&p, "refs", also("under", &[[7; 32]]))),
        "edition2_payload_invalid:refs"
    );
    assert_eq!(
        r(&with(&p, "message", t("text"))),
        "edition2_payload_invalid:message"
    );
    assert_eq!(
        r(&without(&p, "message")),
        "edition2_payload_invalid:message"
    );
}

#[test]
fn a_commit_names_its_head_and_cites_what_it_spends() {
    let a = key(1);
    let refs = m(vec![
        ("head", rref([1; 32])),
        (
            "also",
            m(vec![(
                "cites",
                Value::Array(vec![rref([2; 32]), rref([3; 32])]),
            )]),
        ),
    ]);
    let p = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("mls:commit:v1")),
        ("message", Value::Bytes(vec![9; 40])),
        ("mls", mls(0, 77)),
        ("cohort_scope", t("self")),
        ("refs", refs),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value| read(&a, "group-room", "mls:commit", p);
    assert_eq!(r(&p), "valid");
    // CC ruling M9: `mls = { gen, suite }` always; `call` 32 bytes, on a call
    // group's Commit; `evidence_refs` (the tree blob) only under 61517, then
    // exactly one digest, and not required; no `group`.
    let composite = with(&p, "mls", mls(1, 61517));
    let tree = Value::Array(vec![digest([8; 32])]);
    for (case, ok) in [
        ("composite", composite.clone()),
        (
            "composite_tree",
            with(&composite, "evidence_refs", tree.clone()),
        ),
        ("call", with(&p, "call", Value::Bytes(vec![3; 32]))),
        // CC ruling M10: a roster key names its voice roster's head.
        (
            "voice",
            with(
                &p,
                "refs",
                m(vec![
                    ("head", rref([1; 32])),
                    (
                        "also",
                        m(vec![
                            ("cites", Value::Array(vec![rref([2; 32])])),
                            ("voice", Value::Array(vec![rref([5; 32])])),
                        ]),
                    ),
                ]),
            ),
        ),
    ] {
        assert_eq!(r(&ok), "valid", "{case}");
    }
    for (case, bad, want) in [
        ("no_mls", without(&p, "mls"), "mls"),
        ("mls_suite_76", with(&p, "mls", mls(0, 76)), "mls"),
        ("mls_scheme", with(&p, "mls", mls(0, 0xFE4D)), "mls"),
        (
            "mls_open",
            with(
                &p,
                "mls",
                m(vec![
                    ("gen", Value::Uint(0)),
                    ("suite", Value::Uint(77)),
                    ("epoch", Value::Uint(0)),
                ]),
            ),
            "mls",
        ),
        (
            "call_short",
            with(&p, "call", Value::Bytes(vec![3; 31])),
            "call",
        ),
        ("call_text", with(&p, "call", t("call")), "call"),
        (
            "classical_tree",
            with(&p, "evidence_refs", tree.clone()),
            "evidence_refs",
        ),
        (
            "two_trees",
            with(
                &composite,
                "evidence_refs",
                Value::Array(vec![digest([8; 32]), digest([9; 32])]),
            ),
            "evidence_refs",
        ),
        ("group", with(&p, "group", t("group-room")), "group"),
        (
            "voice_two",
            with(
                &p,
                "refs",
                m(vec![
                    ("head", rref([1; 32])),
                    (
                        "also",
                        m(vec![(
                            "voice",
                            Value::Array(vec![rref([5; 32]), rref([6; 32])]),
                        )]),
                    ),
                ]),
            ),
            "malformed:voice",
        ),
    ] {
        assert_eq!(
            r(&bad),
            if want.contains(':') {
                want.to_owned()
            } else {
                format!("edition2_payload_invalid:{want}")
            },
            "{case}"
        );
    }
    assert_eq!(
        r(&with(&p, "refs", also("cites", &[[2; 32]]))),
        "edition2_payload_invalid:refs"
    );
    assert_eq!(r(&without(&p, "refs")), "edition2_payload_invalid:refs");
}

fn welcome_message(enc_len: usize) -> Vec<u8> {
    cde::encode(&Value::Array(vec![
        Value::Bytes(vec![5; enc_len]),
        Value::Bytes(vec![6; 48]),
    ]))
}

#[test]
fn a_welcome_is_placed_at_self_and_cites_one_commit() {
    let a = key(1);
    let joiner = iss(&key(2));
    let p = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("mls:welcome:v1")),
        ("message", Value::Bytes(welcome_message(1120))),
        ("cohort_scope", t("self")),
        ("refs", also("cites", &[[4; 32]])),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value| read(&a, &joiner, "mls:welcome", p);
    assert_eq!(r(&p), "valid");
    // CC ruling M10: beside its one Commit, the signer's voice roster head.
    let voiced = with(
        &p,
        "refs",
        m(vec![(
            "also",
            m(vec![
                ("cites", Value::Array(vec![rref([4; 32])])),
                ("voice", Value::Array(vec![rref([5; 32])])),
            ]),
        )]),
    );
    assert_eq!(r(&voiced), "valid");
    assert_eq!(
        r(&with(&p, "refs", also("voice", &[[5; 32]]))),
        "edition2_payload_invalid:refs"
    );
    for (case, bad, want) in [
        (
            "enc_short",
            with(&p, "message", Value::Bytes(welcome_message(1119))),
            "message",
        ),
        (
            "not_an_array",
            with(&p, "message", Value::Bytes(vec![1, 2])),
            "message",
        ),
        (
            "two_commits",
            with(&p, "refs", also("cites", &[[4; 32], [5; 32]])),
            "refs",
        ),
        ("no_commit", without(&p, "refs"), "refs"),
        (
            "with_head",
            with(
                &p,
                "refs",
                m(vec![
                    ("head", rref([1; 32])),
                    (
                        "also",
                        m(vec![("cites", Value::Array(vec![rref([4; 32])]))]),
                    ),
                ]),
            ),
            "refs",
        ),
        (
            "at_federation",
            with(&p, "cohort_scope", t("federation")),
            "cohort_scope",
        ),
    ] {
        assert_eq!(
            r(&bad),
            format!("edition2_payload_invalid:{want}"),
            "{case}"
        );
    }
}

// ---- CC 5.4.4: the Welcome's seal at the joiner ------------------------------------------------

#[test]
fn a_welcome_opens_at_its_joiner_under_its_own_rows_info_and_aad() {
    let joiner_sk = XWingSecretKey::from_seed([3; 32]);
    let joiner_pk = joiner_sk.public_key();
    let joiner = iss(&key(2));
    let (group, commit) = ([8u8; 32], [9u8; 32]);
    let welcome = b"an MLS Welcome";
    let message = seal_mls_welcome_with_rng(
        joiner_pk.as_bytes(),
        &group,
        &joiner,
        &commit,
        welcome,
        &mut Counter(0),
    )
    .unwrap();
    let (enc, _) = mls_welcome_parts(&message).unwrap();
    assert_eq!(enc.len(), 1120);
    assert_eq!(
        mls_welcome_info(&group, &joiner),
        cde::encode(&Value::Array(vec![
            t("CEG-mls-welcome/2"),
            Value::Bytes(group.to_vec()),
            t(&joiner)
        ]))
    );
    let open = |g: &[u8; 32], j: &str, c: &[u8; 32], sk: &XWingSecretKey, msg: &[u8]| {
        open_mls_welcome(sk, g, j, c, msg).map(|p| p.to_vec())
    };
    assert_eq!(
        open(&group, &joiner, &commit, &joiner_sk, &message).unwrap(),
        welcome
    );
    // Another group, joiner, Commit or key: unopened, the joiner's own outcome.
    for (case, got) in [
        (
            "other_group",
            open(&[0; 32], &joiner, &commit, &joiner_sk, &message),
        ),
        (
            "other_joiner",
            open(&group, &iss(&key(5)), &commit, &joiner_sk, &message),
        ),
        (
            "other_commit",
            open(&group, &joiner, &[0; 32], &joiner_sk, &message),
        ),
        (
            "other_key",
            open(
                &group,
                &joiner,
                &commit,
                &XWingSecretKey::from_seed([4; 32]),
                &message,
            ),
        ),
        (
            "malformed",
            open(&group, &joiner, &commit, &joiner_sk, &[0x80]),
        ),
    ] {
        let e = got.unwrap_err();
        assert_eq!(e.token(), MLS_WELCOME_UNOPENED, "{case}");
    }
}

// ---- CC 4.5.13: view_consent -------------------------------------------------------------------

#[test]
fn a_view_consent_cites_its_one_item() {
    let a = key(1);
    let p = m(vec![
        ("author", t(&iss(&a))),
        ("dimension", t("view_consent:sensitive:v1")),
        ("cohort_scope", t("self")),
        ("refs", also("cites", &[[4; 32]])),
        ("asserted_at", Value::Uint(T0)),
    ]);
    let r = |p: &Value| read(&a, &iss(&a), "view_consent:.class", p);
    assert_eq!(r(&p), "valid");
    assert_eq!(
        r(&with(&p, "refs", also("cites", &[[4; 32], [5; 32]]))),
        "edition2_payload_invalid:refs"
    );
    assert_eq!(r(&without(&p, "refs")), "edition2_payload_invalid:refs");
}

// ---- CC 2.6.1.11: accord rows state no placement ----------------------------------------------

#[test]
fn the_roots_presigned_halt_shape_is_read_without_a_placement() {
    // The members of the three halts the minted root carries pre-signed
    // (genesis/humanity-accord-v1/package trace.json, per CC): accord_root,
    // asserted_at, author, invocation_id, nonce, valid_until; no cohort_scope.
    let a = key(1);
    let p = m(vec![
        ("nonce", Value::Bytes(vec![0x78; 32])),
        ("author", t(&iss(&a))),
        ("accord_root", t("humanity-accord")),
        ("asserted_at", Value::Uint(T0)),
        ("valid_until", Value::Uint(T0 + 86_400_000)),
        ("invocation_id", t("halt-1")),
    ]);
    for fam in [
        "accord:invoke:constitutional:.halt_id",
        "accord:invoke:notify:.notify_id",
        "accord:invoke:drill:.drill_id",
    ] {
        let st =
            sign_row_statement(&a, &iss(&a), "humanity-accord", "scores", fam, &p, vec![]).unwrap();
        assert!(
            !matches!(
                verify_row_statement(&st, &held(&[&a])),
                Verdict::Invalid(Invalid::PayloadInvalid {
                    member: "cohort_scope"
                })
            ),
            "{fam}"
        );
    }
}
