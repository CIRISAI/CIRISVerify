//! Blocking trust-root validation for the iOS and Android sync paths
//! (CC 5.3.4).
//!
//! Those paths cannot run tokio, so they fetch with `ureq` on plain threads.
//! Everything after the fetch is the core's: each host's answer is read by
//! [`source_report_from_answer`] under the build's anchor, and the root is
//! chosen by [`select_trust_root`] over the build's own genesis and the
//! hosts' reports, exactly as on desktop.

use std::time::Duration;

use ciris_verify_core::config::VerifyConfig;
use ciris_verify_core::https::fetch_trust_root_blocking;
use ciris_verify_core::mobile_http::create_tls_agent;
use ciris_verify_core::validation::{
    select_trust_root, source_report_from_answer, SourceOutcome, SourceReport, ValidationResult,
};
use tracing::{info, warn};

/// Query every configured trust-root host in parallel and select the root.
pub(crate) fn validate_trust_root_blocking(
    timeout: Duration,
    tag: &'static str,
) -> ValidationResult {
    let hosts = VerifyConfig::default().trust_root_endpoints();
    let agent = create_tls_agent(timeout).map_err(|e| e.to_string());
    let handles: Vec<_> = hosts
        .iter()
        .cloned()
        .map(|host| {
            let agent = agent.clone();
            std::thread::spawn(move || {
                let fetched = agent.and_then(|agent| {
                    fetch_trust_root_blocking(&agent, &host).map_err(|e| e.to_string())
                });
                source_report_from_answer(host, fetched)
            })
        })
        .collect();
    let reports: Vec<SourceReport> = handles
        .into_iter()
        .zip(hosts)
        .map(|(h, host)| {
            h.join().unwrap_or_else(|_| {
                warn!("{tag}: trust-root fetch thread panicked for {host}");
                SourceReport {
                    endpoint: host,
                    outcome: SourceOutcome::Unreachable("thread panic".to_string()),
                }
            })
        })
        .collect();
    let result = select_trust_root(reports);
    info!(
        "{tag}: trust-root validation {:?} ({}/{} hosts reachable, {} serve the root, root {})",
        result.status,
        result.reachable_count(),
        result.sources.len(),
        result.agreeing_count(),
        if result.has_trust_root() {
            "selected"
        } else {
            "NOT selected"
        }
    );
    result
}
