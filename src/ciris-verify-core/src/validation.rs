//! Trust-root validation: the root this node trusts, and which hosts serve
//! it (CC 5.3.4).
//!
//! The root is read from the genesis this build carries, against the accord
//! holders' thumbprints baked beside it ([`crate::trust_root`]). No host is
//! needed for that.
//!
//! Every configured HTTPS host is then asked for its trust-root statements,
//! and each answer is read on its own under the same anchor. The rule over
//! the build's own reading and the hosts' ([`select_over`]):
//!
//! 1. a bundle counts only if it reads Valid;
//! 2. one Valid first bundle is the root, whoever supplied it;
//! 3. two Valid first bundles are a fork of the genesis: fail closed and
//!    trust neither (CC 3.2 T8(ii)).
//!
//! A host that is down, holds no root, or does not serve this format takes
//! nothing away: the statements are public, so a host adds availability and
//! not trust. What a host can do is show a second genesis by the same
//! holders, and that is rule 3. DNS is not a source, and there is no single
//! "steward key".

use std::time::Duration;

use tracing::{debug, error, info, instrument, warn};

use crate::edition2::genesis::{Anchor, GenesisPlacement};
use crate::https::{query_trust_root, TrustRootAnswer};
use crate::trust_root::{self, Selection, SourceReading, TrustRoot};
use crate::types::ValidationStatus;

/// Fetches the hosts' statements and selects the trust root.
pub struct TrustRootValidator {
    endpoints: Vec<String>,
    timeout: Duration,
    /// Last reported posture, so an alert fires on a **transition** rather
    /// than once per verification cycle (CIRISVerify#223, CIRIS Logging
    /// Standard #265). `0` = not yet observed.
    last_posture: std::sync::atomic::AtomicU8,
}

/// The posture an alert is keyed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsensusPosture {
    /// A trust root was selected and every host served it.
    Healthy = 1,
    /// A trust root was selected and some host did not serve it; or none
    /// was selected.
    Degraded = 2,
    /// Two Valid first bundles: a fork of the genesis.
    Conflict = 3,
}

/// Why a host that answered served no root this reader takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalKind {
    /// The host does not serve the edition-2 trust root: nothing at the
    /// path, or a body with no `statements` array.
    EarlierFormat,
    /// The host serves the route and holds no root.
    NoTrustRoot,
    /// The host served statements, and no genesis among them reads Valid
    /// under this build's anchor.
    VerificationFailed,
    /// The body is not what the route promises.
    ResponseMalformed,
}

impl RefusalKind {
    /// The category a caller shows (`error_category` on the wire).
    #[must_use]
    pub const fn category(self) -> &'static str {
        match self {
            Self::EarlierFormat => "earlier_format",
            Self::NoTrustRoot => "no_trust_root",
            Self::VerificationFailed => "verification_failed",
            Self::ResponseMalformed => "response_malformed",
        }
    }
}

/// What one host returned.
#[derive(Debug, Clone)]
pub enum SourceOutcome {
    /// The host could not be reached or did not answer usably.
    Unreachable(String),
    /// The host answered, and served no root this reader takes.
    Refused(RefusalKind, String),
    /// The host served a genesis that reads Valid under this build's anchor.
    Verified(Box<SourceReading>),
}

/// One host's report, as surfaced to callers.
#[derive(Debug, Clone)]
pub struct SourceReport {
    /// The host's base URL.
    pub endpoint: String,
    /// What it returned.
    pub outcome: SourceOutcome,
}

impl SourceReport {
    /// Did the host answer at all?
    #[must_use]
    pub fn reachable(&self) -> bool {
        !matches!(self.outcome, SourceOutcome::Unreachable(_))
    }

    /// What the host's statements read as, if a genesis among them reads
    /// Valid.
    #[must_use]
    pub fn verified(&self) -> Option<&SourceReading> {
        match &self.outcome {
            SourceOutcome::Verified(reading) => Some(reading),
            _ => None,
        }
    }

    /// The failure message, if any.
    #[must_use]
    pub fn error(&self) -> Option<&str> {
        match &self.outcome {
            SourceOutcome::Unreachable(e) | SourceOutcome::Refused(_, e) => Some(e),
            SourceOutcome::Verified(_) => None,
        }
    }

    /// The failure's category and its sanitized detail, if any: a
    /// [`RefusalKind::category`] for a host that answered, a network
    /// category ([`categorize_error`]) for one that did not.
    #[must_use]
    pub fn error_category(&self) -> (Option<String>, Option<String>) {
        match &self.outcome {
            SourceOutcome::Verified(_) => (None, None),
            SourceOutcome::Unreachable(e) => categorize_error(&Some(e.clone())),
            SourceOutcome::Refused(kind, e) => {
                let (_, details) = categorize_error(&Some(e.clone()));
                (Some(kind.category().to_owned()), details)
            },
        }
    }

    /// `sha256:` and the object id of the genesis the host served, when one
    /// reads Valid. Equal to the selected root's
    /// [`TrustRoot::fingerprint`] when the host serves that root.
    #[must_use]
    pub fn fingerprint(&self) -> Option<String> {
        self.verified()
            .and_then(|r| r.first_bundles().first().map(trust_root::fingerprint))
    }
}

/// Result of trust-root validation.
#[derive(Debug, Clone)]
pub struct ValidationResult {
    /// Overall status.
    pub status: ValidationStatus,
    /// The selected trust root, when one was selected.
    pub trust_root: Option<TrustRoot>,
    /// The selected root is the genesis this build carries, read with no
    /// host.
    pub baked: bool,
    /// The Valid first bundles of a fork, by object id, sorted. Empty unless
    /// the status is [`ValidationStatus::SourcesDisagree`].
    pub fork: Vec<crate::edition2::Digest32>,
    /// One report per configured host, in configuration order.
    pub sources: Vec<SourceReport>,
}

impl ValidationResult {
    /// A trust root was selected.
    #[must_use]
    pub fn has_trust_root(&self) -> bool {
        self.trust_root.is_some()
    }

    /// Should this raise a security alert?
    #[must_use]
    pub fn is_security_alert(&self) -> bool {
        matches!(self.status, ValidationStatus::SourcesDisagree)
    }

    /// Degraded or offline?
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        !matches!(self.status, ValidationStatus::AllSourcesAgree)
    }

    /// How many hosts answered.
    #[must_use]
    pub fn reachable_count(&self) -> usize {
        self.sources.iter().filter(|s| s.reachable()).count()
    }

    /// How many hosts served the selected trust root.
    #[must_use]
    pub fn agreeing_count(&self) -> usize {
        let Some(root) = &self.trust_root else {
            return 0;
        };
        self.sources
            .iter()
            .filter(|s| {
                s.verified()
                    .is_some_and(|r| r.serves(&root.bundle.object_id))
            })
            .count()
    }

    /// The fork's bundles in their wire form (`sha256:` and the object id),
    /// sorted. Empty unless two Valid first bundles were read.
    #[must_use]
    pub fn forked_fingerprints(&self) -> Vec<String> {
        self.fork.iter().map(trust_root::fingerprint).collect()
    }

    /// The selected root in its wire form.
    #[must_use]
    pub fn summary(&self) -> Option<crate::types::TrustRootSummary> {
        let root = self.trust_root.as_ref()?;
        Some(crate::types::TrustRootSummary {
            version: root.bundle.version,
            family_key_id: root.bundle.family_key_id.clone(),
            authorized_by: root.bundle.counted.clone(),
            // A first bundle counts only where every holder signed it.
            threshold: root.bundle.holders.len(),
            bundle_fingerprint: root.fingerprint(),
            serve_node_key_ids: root
                .act_on
                .seats
                .iter()
                .map(|s| s.identity_ref.clone())
                .collect(),
            baked: self.baked,
        })
    }

    /// The wire form ([`crate::types::ValidationResults`]): one entry per
    /// host plus the selected root.
    #[must_use]
    pub fn to_validation_results(&self, checked_at: i64) -> crate::types::ValidationResults {
        crate::types::ValidationResults {
            sources: self
                .sources
                .iter()
                .map(|s| {
                    let (error_category, error_details) = s.error_category();
                    crate::types::SourceResult {
                        source: s.endpoint.clone(),
                        reachable: s.reachable(),
                        valid: s.verified().is_some(),
                        checked_at,
                        error: s.error().map(str::to_string),
                        error_category,
                        error_details,
                        bundle_fingerprint: s.fingerprint(),
                    }
                })
                .collect(),
            overall: self.status,
            trust_root: self.summary(),
            trust_root_verified: self.has_trust_root(),
            forked_bundle_fingerprints: self.forked_fingerprints(),
        }
    }
}

/// `text` in lower case without the addresses in it. A host's name or port says
/// nothing of why a request failed, and may hold `tls`, `dns` or `404`.
fn without_addresses(text: &str) -> String {
    let is_address = |word: &str| {
        word.contains("://")
            || word
                .trim_matches(|c: char| !c.is_alphanumeric())
                .contains('.')
    };
    text.to_lowercase()
        .split_whitespace()
        .filter(|word| !is_address(word))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Categorize and sanitize error messages for client visibility.
///
/// Returns (error_category, error_details) where:
/// - error_category: Short category like "timeout", "dns_resolution", "tls_error"
/// - error_details: Sanitized message suitable for client display
pub fn categorize_error(error: &Option<String>) -> (Option<String>, Option<String>) {
    let Some(err) = error else {
        return (None, None);
    };

    let said = without_addresses(err);
    let says = |any: &[&str]| any.iter().any(|phrase| said.contains(phrase));
    // A status is a number of its own, never digits inside another.
    let status = |any: &[&str]| {
        said.split(|c: char| !c.is_alphanumeric())
            .any(|word| any.contains(&word))
    };

    let category = if says(&["timeout", "timed out"]) {
        "timeout"
    } else if says(&["dns", "resolve", "no such host"]) {
        "dns_resolution"
    } else if says(&["tls", "ssl", "certificate"]) {
        "tls_error"
    } else if says(&["connection refused", "connrefused"]) {
        "connection_refused"
    } else if says(&["connection reset", "connreset"]) {
        "connection_reset"
    } else if says(&["network", "unreachable"]) {
        "network_unreachable"
    } else if status(&["404"]) || says(&["not found"]) {
        "not_found"
    } else if status(&["401", "403"]) || says(&["unauthorized", "forbidden"]) {
        "auth_error"
    } else if status(&["500", "502", "503", "504"]) {
        "server_error"
    } else {
        "unknown"
    };

    // Sanitize details - remove potential sensitive info but keep diagnostic value
    let details = if err.chars().count() > 200 {
        format!("{}...", err.chars().take(200).collect::<String>())
    } else {
        err.clone()
    };

    (Some(category.to_string()), Some(details))
}

/// Build one host's report from what a caller's own fetch returned: `Err` is
/// the host being unreachable, `Ok` is what it answered. For callers that
/// cannot use [`TrustRootValidator`]'s async fetch (the mobile blocking
/// paths); reading and selection are the same.
#[must_use]
pub fn source_report_from_answer(
    endpoint: String,
    fetched: Result<TrustRootAnswer, String>,
) -> SourceReport {
    let outcome = match fetched {
        Err(e) => SourceOutcome::Unreachable(e),
        Ok(answer) => outcome_of_answer(
            answer,
            &trust_root::baked_anchor(),
            trust_root::custody_roots(),
        ),
    };
    SourceReport { endpoint, outcome }
}

/// Read one host's answer under `anchor`.
#[must_use]
pub fn outcome_of_answer(
    answer: TrustRootAnswer,
    anchor: &Anchor,
    roots: &crate::trust_anchor_store::TrustAnchorStore,
) -> SourceOutcome {
    match answer {
        TrustRootAnswer::NotServed(detail) => {
            SourceOutcome::Refused(RefusalKind::EarlierFormat, detail)
        },
        TrustRootAnswer::Malformed(detail) => {
            SourceOutcome::Refused(RefusalKind::ResponseMalformed, detail)
        },
        TrustRootAnswer::Statements(statements) if statements.is_empty() => SourceOutcome::Refused(
            RefusalKind::NoTrustRoot,
            "the host holds no trust root".to_owned(),
        ),
        TrustRootAnswer::Statements(statements) => {
            let reading = trust_root::read_source(&statements, anchor, roots);
            if reading.first_bundles().is_empty() {
                SourceOutcome::Refused(
                    RefusalKind::VerificationFailed,
                    format!(
                        "no genesis the host served reads Valid under this build's anchor ({})",
                        reading
                            .fault
                            .as_deref()
                            .unwrap_or("it served no genesis bundle statement")
                    ),
                )
            } else {
                SourceOutcome::Verified(Box::new(reading))
            }
        },
    }
}

impl TrustRootValidator {
    /// A validator over `endpoints` (base URLs, queried in parallel).
    #[must_use]
    pub fn new(endpoints: Vec<String>, timeout: Duration) -> Self {
        Self {
            endpoints,
            timeout,
            last_posture: std::sync::atomic::AtomicU8::new(0),
        }
    }

    /// The configured hosts.
    #[must_use]
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }

    /// Ask every host for its statements, read each answer, and select the
    /// trust root.
    pub async fn validate_trust_root(&self) -> ValidationResult {
        self.validate_trust_root_within(None).await
    }

    /// As [`Self::validate_trust_root`], with no host waited on longer than
    /// `budget` where one is given. A host with no answer by then is
    /// reported as timed out and the root is selected from the answers
    /// held, so a bundle that host would have served is not seen in this
    /// call.
    #[instrument(skip(self))]
    pub async fn validate_trust_root_within(&self, budget: Option<Duration>) -> ValidationResult {
        let timeout = budget.map_or(self.timeout, |b| b.min(self.timeout));
        let fetches = self.endpoints.iter().map(|ep| {
            let ep = ep.clone();
            async move {
                let fetched = tokio::time::timeout(timeout, query_trust_root(&ep, timeout)).await;
                let fetched = match fetched {
                    Err(_) => Err("timeout".to_string()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Ok(Ok(answer)) => Ok(answer),
                };
                source_report_from_answer(ep, fetched)
            }
        });
        let sources = futures::future::join_all(fetches).await;
        let result = select_trust_root(sources);
        self.report_posture(&result);
        result
    }

    /// Select the trust root with no host asked: the build's own genesis
    /// alone. For a caller with no network.
    #[must_use]
    pub fn validate_offline(&self) -> ValidationResult {
        select_trust_root(Vec::new())
    }

    fn report_posture(&self, result: &ValidationResult) -> bool {
        use std::sync::atomic::Ordering;
        let posture = match result.status {
            ValidationStatus::SourcesDisagree => ConsensusPosture::Conflict,
            ValidationStatus::AllSourcesAgree => ConsensusPosture::Healthy,
            _ => ConsensusPosture::Degraded,
        };
        let prev = self.last_posture.swap(posture as u8, Ordering::Relaxed);
        if prev == posture as u8 {
            debug!(?posture, status = ?result.status, "trust-root posture unchanged");
            return false;
        }
        let root = result
            .trust_root
            .as_ref()
            .map_or_else(|| "none".to_owned(), TrustRoot::fingerprint);
        match posture {
            ConsensusPosture::Conflict => error!(
                status = ?result.status,
                "SECURITY ALERT: two genesis bundles by the accord holders read Valid (a fork \
                 of the genesis) — trusting neither"
            ),
            ConsensusPosture::Degraded if result.has_trust_root() => info!(
                status = ?result.status,
                reachable = result.reachable_count(),
                agreeing = result.agreeing_count(),
                configured = result.sources.len(),
                trust_root = %root,
                baked = result.baked,
                "trust root selected; not every host serves it"
            ),
            ConsensusPosture::Degraded => warn!(
                status = ?result.status,
                reachable = result.reachable_count(),
                configured = result.sources.len(),
                "no trust root selected"
            ),
            ConsensusPosture::Healthy => info!(
                trust_root = %root,
                sources = result.sources.len(),
                "trust-root validation healthy"
            ),
        }
        true
    }
}

/// The selection rule over this build's own genesis and the hosts' reports
/// (see the module docs).
#[must_use]
pub fn select_trust_root(sources: Vec<SourceReport>) -> ValidationResult {
    select_over(
        trust_root::baked_reading(),
        &trust_root::baked_anchor(),
        sources,
    )
}

/// The selection rule over `own` (what the reader holds itself) and the
/// hosts' reports, under `anchor`. Pure.
#[must_use]
pub fn select_over(
    own: &SourceReading,
    anchor: &Anchor,
    sources: Vec<SourceReport>,
) -> ValidationResult {
    let selection = {
        let valid: Vec<&GenesisPlacement> = own
            .valid
            .iter()
            .chain(
                sources
                    .iter()
                    .filter_map(SourceReport::verified)
                    .flat_map(|r| r.valid.iter()),
            )
            .collect();
        trust_root::select(&valid, anchor)
    };
    match selection {
        Selection::Root(root) => {
            let id = root.bundle.object_id;
            let every_host_served_it = !sources.is_empty()
                && sources
                    .iter()
                    .all(|s| s.verified().is_some_and(|r| r.serves(&id)));
            ValidationResult {
                status: if every_host_served_it {
                    ValidationStatus::AllSourcesAgree
                } else {
                    ValidationStatus::PartialAgreement
                },
                baked: own.serves(&id),
                trust_root: Some(*root),
                fork: Vec::new(),
                sources,
            }
        },
        Selection::Fork(fork) => ValidationResult {
            status: ValidationStatus::SourcesDisagree,
            trust_root: None,
            baked: false,
            fork,
            sources,
        },
        Selection::None => {
            let reachable = sources.iter().filter(|s| s.reachable()).count();
            ValidationResult {
                status: if reachable == 0 {
                    ValidationStatus::NoSourcesReachable
                } else {
                    ValidationStatus::ValidationError
                },
                trust_root: None,
                baked: false,
                fork: Vec::new(),
                sources,
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_root::{
        baked_anchor, baked_reading, baked_statements, custody_roots, BAKED_GENESIS_OBJECT_ID,
    };

    fn report(endpoint: &str, answer: TrustRootAnswer) -> SourceReport {
        source_report_from_answer(endpoint.to_owned(), Ok(answer))
    }

    fn serving(endpoint: &str) -> SourceReport {
        report(endpoint, TrustRootAnswer::Statements(baked_statements()))
    }

    fn down(endpoint: &str) -> SourceReport {
        source_report_from_answer(endpoint.to_owned(), Err("connection refused".to_owned()))
    }

    fn earlier(endpoint: &str) -> SourceReport {
        report(
            endpoint,
            TrustRootAnswer::NotServed("HTTP 404 Not Found".to_owned()),
        )
    }

    /// A host that accepts a connection and never answers is waited on no
    /// longer than the budget, reads as timed out, and takes nothing away.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_host_is_not_waited_on_past_the_budget() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let validator = TrustRootValidator::new(vec![endpoint.clone()], Duration::from_secs(10));

        let start = std::time::Instant::now();
        let r = validator
            .validate_trust_root_within(Some(Duration::from_millis(200)))
            .await;
        let elapsed = start.elapsed();

        // Under its own limits the host is waited on for 8 seconds.
        assert!(elapsed < Duration::from_secs(4), "took {elapsed:?}");
        assert_eq!(r.sources.len(), 1);
        assert_eq!(r.sources[0].endpoint, endpoint);
        assert!(!r.sources[0].reachable());
        assert_eq!(r.sources[0].error_category().0.as_deref(), Some("timeout"));
        assert_eq!(r.reachable_count(), 0);
        assert!(r.has_trust_root(), "the build's own genesis is the root");
        assert!(r.baked);
    }

    #[test]
    fn the_baked_genesis_is_the_root_with_no_host() {
        let r = select_trust_root(Vec::new());
        assert_eq!(r.status, ValidationStatus::PartialAgreement);
        assert!(r.baked);
        assert_eq!(r.agreeing_count(), 0);
        let summary = r.summary().expect("a root");
        assert_eq!(summary.version, 1);
        assert_eq!(summary.family_key_id, "humanity-accord");
        assert_eq!(summary.authorized_by.len(), 3);
        assert_eq!(summary.threshold, 3);
        assert_eq!(summary.serve_node_key_ids.len(), 1);
        assert!(summary.baked);
        assert_eq!(
            summary.bundle_fingerprint,
            format!("sha256:{}", hex::encode(BAKED_GENESIS_OBJECT_ID))
        );
    }

    #[test]
    fn every_host_serving_the_root_is_all_agree() {
        let r = select_trust_root(vec![serving("a"), serving("b")]);
        assert_eq!(r.status, ValidationStatus::AllSourcesAgree);
        assert_eq!(r.agreeing_count(), 2);
        assert!(r.baked);
        // A host's fingerprint is the root's, as a string.
        let root = r.summary().expect("a root").bundle_fingerprint;
        for s in &r.sources {
            assert_eq!(s.fingerprint().as_deref(), Some(root.as_str()));
        }
    }

    #[test]
    fn a_host_down_or_on_the_earlier_format_takes_nothing_away() {
        let r = select_trust_root(vec![earlier("a"), down("b"), serving("c")]);
        assert_eq!(r.status, ValidationStatus::PartialAgreement);
        assert!(r.has_trust_root());
        assert_eq!(r.reachable_count(), 2);
        assert_eq!(r.agreeing_count(), 1);

        let r = select_trust_root(vec![earlier("a"), earlier("b"), earlier("c")]);
        assert_eq!(r.status, ValidationStatus::PartialAgreement);
        assert!(r.has_trust_root());
        assert_eq!(r.agreeing_count(), 0);

        let r = select_trust_root(vec![down("a"), down("b")]);
        assert_eq!(r.status, ValidationStatus::PartialAgreement);
        assert!(r.has_trust_root());
    }

    /// What a host is called says nothing of why it failed.
    #[test]
    fn an_address_in_a_message_picks_no_category() {
        let category = |text: &str| categorize_error(&Some(text.to_owned())).0.unwrap();
        for (text, expected) in [
            (
                "HTTPS error: HTTP 503 from https://tls.dns-404.example:5000/v1",
                "server_error",
            ),
            (
                "HTTPS error: HTTP error: 404 (https://node-500.example/v1/builds/4.0.3)",
                "not_found",
            ),
            (
                "Request failed: http://10.0.0.1:50404/: Connection refused (os error 111)",
                "connection_refused",
            ),
            (
                "no answer from node-403.example (tls.example:443)",
                "unknown",
            ),
            ("the body ends after 15040 bytes", "unknown"),
            (
                "HTTP status client error (401 Unauthorized) for url (https://a.b/)",
                "auth_error",
            ),
            (
                "dns error: failed to lookup address information",
                "dns_resolution",
            ),
            ("invalid peer certificate: Expired", "tls_error"),
        ] {
            assert_eq!(category(text), expected, "{text}");
        }
    }

    #[test]
    fn each_refusal_has_its_category() {
        let cases = [
            (earlier("a"), "earlier_format"),
            (
                report("a", TrustRootAnswer::Statements(Vec::new())),
                "no_trust_root",
            ),
            (
                report("a", TrustRootAnswer::Statements(vec![vec![0xff; 8]])),
                "verification_failed",
            ),
            (
                report("a", TrustRootAnswer::Malformed("not JSON".to_owned())),
                "response_malformed",
            ),
        ];
        for (source, category) in cases {
            assert!(source.reachable());
            assert!(source.verified().is_none());
            assert_eq!(source.error_category().0.as_deref(), Some(category));
            assert_eq!(source.fingerprint(), None);
        }
        assert_eq!(
            down("a").error_category().0.as_deref(),
            Some("connection_refused")
        );
        assert!(!down("a").reachable());
    }

    #[test]
    fn statements_that_do_not_verify_are_a_refusal_not_a_root() {
        let mut statements = baked_statements();
        let last = statements.len() - 1;
        let end = statements[last].len() - 1;
        statements[last][end] ^= 0x01;
        let source = report("a", TrustRootAnswer::Statements(statements));
        assert!(matches!(
            source.outcome,
            SourceOutcome::Refused(RefusalKind::VerificationFailed, _)
        ));
        // The build's own genesis still selects the root.
        let r = select_trust_root(vec![source]);
        assert_eq!(r.status, ValidationStatus::PartialAgreement);
        assert!(r.baked);
    }

    #[test]
    fn with_no_genesis_of_its_own_a_reader_takes_a_hosts() {
        let none = SourceReading::default();
        let r = select_over(&none, &baked_anchor(), vec![serving("a"), down("b")]);
        assert_eq!(r.status, ValidationStatus::PartialAgreement);
        assert!(r.has_trust_root());
        assert!(!r.baked);

        let r = select_over(&none, &baked_anchor(), vec![earlier("a"), down("b")]);
        assert_eq!(r.status, ValidationStatus::ValidationError);
        assert!(!r.has_trust_root());

        let r = select_over(&none, &baked_anchor(), vec![down("a"), down("b")]);
        assert_eq!(r.status, ValidationStatus::NoSourcesReachable);
        assert!(!r.has_trust_root());
    }

    /// A host whose statements gave a second genesis by the same holders,
    /// as the reader would hold it once it read Valid.
    fn serving_another_genesis(endpoint: &str) -> SourceReport {
        let mut other = baked_reading().valid[0].clone();
        other.object_id = [0x5a; 32];
        SourceReport {
            endpoint: endpoint.to_owned(),
            outcome: SourceOutcome::Verified(Box::new(SourceReading {
                valid: vec![other],
                fault: None,
                skipped: 0,
            })),
        }
    }

    #[test]
    fn a_second_genesis_by_the_same_holders_selects_nothing() {
        let r = select_trust_root(vec![serving("a"), serving_another_genesis("b")]);
        assert_eq!(r.status, ValidationStatus::SourcesDisagree);
        assert!(!r.has_trust_root());
        assert!(!r.baked);
        assert!(r.is_security_alert());
        assert_eq!(r.agreeing_count(), 0);
        assert_eq!(r.summary(), None);
        let mut both = vec![
            format!("sha256:{}", hex::encode(BAKED_GENESIS_OBJECT_ID)),
            format!("sha256:{}", hex::encode([0x5a; 32])),
        ];
        both.sort();
        assert_eq!(r.forked_fingerprints(), both);
        let wire = r.to_validation_results(0);
        assert!(!wire.trust_root_verified);
        assert_eq!(wire.forked_bundle_fingerprints, both);
        // Each host still names what it served.
        assert_eq!(
            r.sources[1].fingerprint().as_deref(),
            Some(format!("sha256:{}", hex::encode([0x5a; 32])).as_str())
        );
        // One host is enough to show the fork: the build's own genesis is
        // the other side of it.
        let r = select_trust_root(vec![serving_another_genesis("b")]);
        assert_eq!(r.status, ValidationStatus::SourcesDisagree);
        assert!(!r.has_trust_root());
    }

    #[test]
    fn the_wire_form_carries_each_host_and_the_root() {
        let r = select_trust_root(vec![serving("a"), earlier("b"), down("c")]);
        let wire = r.to_validation_results(7);
        assert_eq!(wire.sources.len(), 3);
        assert!(wire.sources[0].valid && wire.sources[0].reachable);
        assert_eq!(
            wire.sources[0].bundle_fingerprint,
            wire.trust_root
                .as_ref()
                .map(|t| t.bundle_fingerprint.clone())
        );
        assert!(!wire.sources[1].valid && wire.sources[1].reachable);
        assert_eq!(
            wire.sources[1].error_category.as_deref(),
            Some("earlier_format")
        );
        assert!(!wire.sources[2].valid && !wire.sources[2].reachable);
        assert_eq!(wire.sources[2].checked_at, 7);
        assert_eq!(wire.overall, ValidationStatus::PartialAgreement);
        assert!(wire.trust_root_verified);
        assert!(wire.forked_bundle_fingerprints.is_empty());
    }

    #[test]
    fn posture_is_reported_on_transitions_only() {
        let v = TrustRootValidator::new(vec![], Duration::from_secs(1));
        let healthy = select_trust_root(vec![serving("a")]);
        assert!(v.report_posture(&healthy));
        assert!(!v.report_posture(&healthy));
        let degraded = v.validate_offline();
        assert!(v.report_posture(&degraded));
        assert!(!v.report_posture(&degraded));
    }

    #[test]
    fn the_own_reading_is_the_baked_one() {
        assert!(baked_reading().serves(&BAKED_GENESIS_OBJECT_ID));
        let again = trust_root::read_source(&baked_statements(), &baked_anchor(), custody_roots());
        assert_eq!(again.first_bundles(), baked_reading().first_bundles());
    }
}
