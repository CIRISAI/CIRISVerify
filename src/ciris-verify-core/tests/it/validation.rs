//! Property tests for trust-root selection (CC 5.3.4).
//!
//! The rule under test is `validation::select_trust_root`: the root is read
//! from the genesis this build carries; a host adds availability and can
//! only take the root away by showing a second genesis by the same holders.

use std::sync::OnceLock;

use ciris_verify_core::https::TrustRootAnswer;
use ciris_verify_core::trust_root::{
    baked_statements, fingerprint, SourceReading, BAKED_GENESIS_OBJECT_ID,
};
use ciris_verify_core::types::ValidationStatus;
use ciris_verify_core::validation::{
    select_trust_root, source_report_from_answer, RefusalKind, SourceOutcome, SourceReport,
};
use proptest::prelude::*;

/// What a host did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Host {
    /// Served the genesis.
    Serves,
    /// Did not answer.
    Down,
    /// Answered, and does not serve this format.
    EarlierFormat,
    /// Serves the route and holds no root.
    NoRoot,
    /// Served statements that do not verify.
    Garbage,
    /// Served a second genesis by the same holders.
    Fork,
}

/// One report of a host serving the genesis, read once: every `Serves` host
/// is a clone of it.
fn serving_report() -> &'static SourceReport {
    static REPORT: OnceLock<SourceReport> = OnceLock::new();
    REPORT.get_or_init(|| {
        source_report_from_answer(
            String::new(),
            Ok(TrustRootAnswer::Statements(baked_statements())),
        )
    })
}

fn report(n: usize, host: Host) -> SourceReport {
    let endpoint = format!("https://h{n}");
    let mut out = match host {
        Host::Serves => serving_report().clone(),
        Host::Down => source_report_from_answer(String::new(), Err("timeout".into())),
        Host::EarlierFormat => source_report_from_answer(
            String::new(),
            Ok(TrustRootAnswer::NotServed("HTTP 404".into())),
        ),
        Host::NoRoot => {
            source_report_from_answer(String::new(), Ok(TrustRootAnswer::Statements(Vec::new())))
        },
        Host::Garbage => source_report_from_answer(
            String::new(),
            Ok(TrustRootAnswer::Statements(vec![vec![0xd2, 0x84, 0x40]])),
        ),
        Host::Fork => {
            let mut other = serving_report()
                .verified()
                .expect("the genesis reads Valid")
                .valid[0]
                .clone();
            other.object_id = [0x5a; 32];
            SourceReport {
                endpoint: String::new(),
                outcome: SourceOutcome::Verified(Box::new(SourceReading {
                    valid: vec![other],
                    fault: None,
                    skipped: 0,
                })),
            }
        },
    };
    out.endpoint = endpoint;
    out
}

fn host_strategy() -> impl Strategy<Value = Host> {
    prop_oneof![
        3 => Just(Host::Serves),
        2 => Just(Host::Down),
        2 => Just(Host::EarlierFormat),
        1 => Just(Host::NoRoot),
        1 => Just(Host::Garbage),
        1 => Just(Host::Fork),
    ]
}

proptest! {
    #[test]
    fn selection_follows_the_rule(hosts in prop::collection::vec(host_strategy(), 0..6)) {
        let reports: Vec<SourceReport> =
            hosts.iter().enumerate().map(|(n, h)| report(n, *h)).collect();
        let result = select_trust_root(reports);
        let forked = hosts.contains(&Host::Fork);
        let serving = hosts.iter().filter(|h| **h == Host::Serves).count();

        // One report per host, in order.
        prop_assert_eq!(result.sources.len(), hosts.len());
        for (n, source) in result.sources.iter().enumerate() {
            prop_assert_eq!(&source.endpoint, &format!("https://h{n}"));
            prop_assert_eq!(source.reachable(), hosts[n] != Host::Down);
        }

        if forked {
            // A second genesis by the same holders: no root, whatever else.
            prop_assert_eq!(result.status, ValidationStatus::SourcesDisagree);
            prop_assert!(!result.has_trust_root());
            prop_assert!(result.is_security_alert());
            prop_assert_eq!(result.agreeing_count(), 0);
        } else {
            // Otherwise the root is the build's own genesis, always.
            let root = result.trust_root.as_ref().expect("a root");
            prop_assert_eq!(root.bundle.object_id, BAKED_GENESIS_OBJECT_ID);
            prop_assert!(result.baked);
            prop_assert!(!result.is_security_alert());
            prop_assert_eq!(result.agreeing_count(), serving);
            let all = !hosts.is_empty() && serving == hosts.len();
            prop_assert_eq!(
                result.status,
                if all {
                    ValidationStatus::AllSourcesAgree
                } else {
                    ValidationStatus::PartialAgreement
                }
            );
        }
    }

    /// A host that serves no second genesis never changes which root is
    /// selected.
    #[test]
    fn a_failing_host_never_moves_the_root(
        hosts in prop::collection::vec(
            prop_oneof![
                Just(Host::Down),
                Just(Host::EarlierFormat),
                Just(Host::NoRoot),
                Just(Host::Garbage),
            ],
            0..6,
        ),
    ) {
        let reports: Vec<SourceReport> =
            hosts.iter().enumerate().map(|(n, h)| report(n, *h)).collect();
        let result = select_trust_root(reports);
        let summary = result.summary().expect("a root");
        prop_assert_eq!(
            summary.bundle_fingerprint,
            fingerprint(&BAKED_GENESIS_OBJECT_ID)
        );
        prop_assert_eq!(result.status, ValidationStatus::PartialAgreement);
        for source in &result.sources {
            prop_assert!(source.verified().is_none());
            prop_assert_eq!(source.fingerprint(), None);
        }
    }
}

#[test]
fn each_host_outcome_has_its_refusal_kind() {
    let kinds = [
        (Host::EarlierFormat, RefusalKind::EarlierFormat),
        (Host::NoRoot, RefusalKind::NoTrustRoot),
        (Host::Garbage, RefusalKind::VerificationFailed),
    ];
    for (host, kind) in kinds {
        match report(0, host).outcome {
            SourceOutcome::Refused(got, _) => assert_eq!(got, kind),
            other => panic!("{host:?} gave {other:?}"),
        }
    }
}

// ------------------------------------------------------------ wire states

/// The published wire states: for each named state, the `sources` block of
/// `run_attestation` and the `validation` block of `get_status`, as this
/// build emits them. Consumers pin the file.
const WIRE_STATES: &str = "tests/vectors/trust_root/wire_states_v1.json";

const HOSTS: [&str; 3] = [
    "https://api.registry.ciris-services-1.ai",
    "https://us.registry.ciris-services-1.ai",
    "https://eu.registry.ciris-services-1.ai",
];

fn named(hosts: [Host; 3]) -> Vec<SourceReport> {
    hosts
        .iter()
        .zip(HOSTS)
        .enumerate()
        .map(|(n, (host, endpoint))| {
            let mut r = report(n, *host);
            r.endpoint = endpoint.to_owned();
            r
        })
        .collect()
}

/// A host that served the genesis with one statement changed: its
/// statements are read and none verifies.
fn changed_genesis(endpoint: &str) -> SourceReport {
    let mut statements = baked_statements();
    let last = statements.len() - 1;
    let end = statements[last].len() - 1;
    statements[last][end] ^= 0x01;
    source_report_from_answer(
        endpoint.to_owned(),
        Ok(TrustRootAnswer::Statements(statements)),
    )
}

fn wire_states() -> serde_json::Value {
    use ciris_verify_core::unified::SourceCheckResult;
    use Host::{Down, EarlierFormat, Fork, NoRoot, Serves};

    let mut one_failed = named([EarlierFormat, EarlierFormat, EarlierFormat]);
    one_failed[1] = changed_genesis(HOSTS[1]);
    let states: Vec<(&str, &str, Vec<SourceReport>)> = vec![
        (
            "every_host_earlier_format",
            "The root is read from the build's own genesis. No host serves the current format.",
            named([EarlierFormat, EarlierFormat, EarlierFormat]),
        ),
        (
            "one_host_verification_failed",
            "As above, and one host served statements of which none verifies. The root stands: \
             that host is reported, and it showed no second genesis.",
            one_failed,
        ),
        (
            "fork",
            "One host served a second genesis by the same holders that reads Valid. No root is \
             selected. (The second genesis here is the build's own under another object id: the \
             holders signed no second one.)",
            named([EarlierFormat, Fork, EarlierFormat]),
        ),
        (
            "one_host_unreachable",
            "One host did not answer; the others do not serve the current format.",
            named([Down, EarlierFormat, EarlierFormat]),
        ),
        (
            "every_host_serves_the_root",
            "Every host serves the genesis the build carries.",
            named([Serves, Serves, Serves]),
        ),
        (
            "one_host_holds_no_root",
            "One host serves the route and holds no root; the others serve the root.",
            named([Serves, NoRoot, Serves]),
        ),
    ];
    let states: Vec<serde_json::Value> = states
        .into_iter()
        .map(|(name, what, reports)| {
            let result = select_trust_root(reports);
            serde_json::json!({
                "state": name,
                "what": what,
                "sources_agreeing": result.agreeing_count(),
                "run_attestation.sources": SourceCheckResult::from(&result),
                "get_status.validation": result.to_validation_results(0),
            })
        })
        .collect();
    serde_json::json!({
        "schema": "ciris.verify.trust_root_wire_states.v1",
        "description": "Trust-root results as CIRISVerify 24 emits them, one per state: the \
                        `sources` block of run_attestation and the `validation` block of \
                        get_status. `checked_at` is 0 here; on a device it is the time of the \
                        check. `trust_root_verified` is true exactly when a root is selected.",
        "states": states,
    })
}

/// The file is what this build emits. Regenerate with
/// `CIRIS_TRUST_ROOT_VECTORS_REGENERATE=1`.
#[test]
fn the_wire_states_are_the_published_ones() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(WIRE_STATES);
    let mut text = serde_json::to_string_pretty(&wire_states()).expect("json");
    text.push('\n');
    if std::env::var_os("CIRIS_TRUST_ROOT_VECTORS_REGENERATE").is_some() {
        std::fs::write(&path, &text).expect("write the wire states");
    }
    let published = std::fs::read_to_string(&path).expect("the wire states file");
    assert_eq!(
        published, text,
        "the wire states drifted from {WIRE_STATES}"
    );
}
