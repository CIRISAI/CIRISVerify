//! One walk over an attestation certificate chain, for every vendor.
//!
//! Android Key Attestation, Apple App Attest, a TPM's EK certificate and a
//! YubiKey's PIV attestation differ in what the leaf says. What makes the chain
//! above it good is the same for all: each certificate is signed by the one
//! above it, the last by the pinned root, and each one above the leaf may issue
//! ([`check_issuers`]).
//!
//! Two more questions need something no certificate holds: the time, and a list
//! of revoked certificates. A verifier here reads no clock and no network, so
//! both are inputs ([`ChainInputs`]). One that is not given is not checked, and
//! the result says so ([`Anchored`]).

use std::collections::BTreeSet;

use x509_parser::prelude::*;

use crate::trust_anchor_store::{check_issuers, AnchorProvenance, IssuerRule};

/// What the caller knows about a chain beyond its certificates.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChainInputs<'a> {
    /// The caller's clock, in seconds since 1970. With it, every certificate
    /// below the root must be within its dates. The root is pinned for its key,
    /// and its dates are not read.
    ///
    /// Whether to give it is the caller's policy: a device made years ago may
    /// carry a genuine chain that has expired since.
    pub now_unix_secs: Option<i64>,
    /// Certificates known to be revoked. With it, no certificate below the root
    /// may be among them.
    pub revoked: Option<&'a RevokedSerials>,
}

/// The serial numbers of revoked certificates.
///
/// A serial number names a certificate only together with who issued it, so a
/// list belongs to one vendor's chains: do not join the lists of two vendors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevokedSerials(BTreeSet<String>);

/// A list of revoked certificates that could not be read. Nothing may be
/// concluded from it, least of all that nothing is revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableRevocationList {
    /// What is wrong with it.
    pub detail: String,
}

impl std::fmt::Display for UnreadableRevocationList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the revocation list cannot be read: {}", self.detail)
    }
}

impl std::error::Error for UnreadableRevocationList {}

impl RevokedSerials {
    /// The list of `serials`, each written in hexadecimal or in decimal.
    ///
    /// # Errors
    /// An entry is neither.
    pub fn new<S: AsRef<str>>(
        serials: impl IntoIterator<Item = S>,
    ) -> Result<Self, UnreadableRevocationList> {
        serials
            .into_iter()
            .map(|serial| {
                let serial = serial.as_ref();
                if serial.is_empty() || !serial.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(UnreadableRevocationList {
                        detail: format!("{serial:?} is no serial number"),
                    });
                }
                Ok(plain(serial))
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Google's list of Android attestation certificates, as served at
    /// `https://android.googleapis.com/attestation/status`:
    /// `{"entries": {"<serial>": {"status": …}}}`. An entry counts whatever its
    /// status is: the list names only certificates not to be trusted.
    ///
    /// # Errors
    /// The bytes are not that list.
    pub fn from_google_status_list(json: &[u8]) -> Result<Self, UnreadableRevocationList> {
        let unreadable = |detail: String| UnreadableRevocationList { detail };
        let list: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| unreadable(e.to_string()))?;
        let entries = list
            .get("entries")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| unreadable("it has no `entries`".to_string()))?;
        Self::new(entries.keys())
    }

    /// How many certificates are named.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether none is named.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `cert` is named. Google's list holds serials of both spellings
    /// (997 of its 1,827 entries were decimal on 2027-01-01, though its
    /// documentation says hexadecimal), so both are looked for.
    fn names(&self, cert: &X509Certificate<'_>) -> bool {
        self.0.contains(&cert.serial.to_str_radix(16))
            || self.0.contains(&cert.serial.to_str_radix(10))
    }
}

/// A serial as it is compared: lower case, without leading zeros.
fn plain(serial: &str) -> String {
    let digits = serial.trim_start_matches('0');
    if digits.is_empty() { "0" } else { digits }.to_ascii_lowercase()
}

/// A verdict, and what the chain behind it was checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Anchored<V> {
    /// What the chain measured.
    pub verdict: V,
    /// SHA-256 of the root certificate the chain ends at.
    pub root_sha256: [u8; 32],
    /// How that root reached this store.
    pub root_provenance: AnchorProvenance,
    /// Whether the dates of the certificates were checked.
    pub dates_checked: bool,
    /// Whether the certificates were looked up in a revocation list.
    pub revocation_checked: bool,
}

/// Why a chain is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChainFault {
    /// A certificate does not parse.
    CertParse {
        /// Which, in the caller's words.
        which: &'static str,
    },
    /// The chain does not hold.
    Invalid {
        /// Which link, and why.
        detail: String,
    },
}

/// Give an error type its two chain variants from a [`ChainFault`].
macro_rules! from_chain_fault {
    ($($error:ty),+) => {$(
        impl From<$crate::attestation_chain::ChainFault> for $error {
            fn from(fault: $crate::attestation_chain::ChainFault) -> Self {
                use $crate::attestation_chain::ChainFault;
                match fault {
                    ChainFault::CertParse { which } => Self::CertParse { which },
                    ChainFault::Invalid { detail } => Self::ChainInvalid { detail },
                }
            }
        }
    )+};
}
pub(crate) use from_chain_fault;

/// What an error calls the leaf, a certificate between, and the root.
pub(crate) type Names = [&'static str; 3];

/// A chain that holds: the leaf, and the certificates between it and the root
/// from the leaf's side.
pub(crate) struct Chain<'a> {
    pub(crate) leaf: X509Certificate<'a>,
    pub(crate) issuers: Vec<X509Certificate<'a>>,
}

/// Parse a chain and check it up to `root`: who may issue, what `inputs` allow
/// to be asked, and every signature.
///
/// What does not depend on the root comes first, so that a caller trying
/// several roots hears of an expired certificate and not of the last root's
/// signature.
pub(crate) fn walk<'a>(
    leaf: &'a [u8],
    issuers: &[&'a [u8]],
    root: &[u8],
    names: Names,
    rule: IssuerRule,
    inputs: &ChainInputs<'_>,
) -> Result<Chain<'a>, ChainFault> {
    fn parse<'a>(der: &'a [u8], which: &'static str) -> Result<X509Certificate<'a>, ChainFault> {
        X509Certificate::from_der(der)
            .map(|(_, cert)| cert)
            .map_err(|_| ChainFault::CertParse { which })
    }
    let invalid = |detail: String| ChainFault::Invalid { detail };

    let leaf = parse(leaf, names[0])?;
    let issuers = issuers
        .iter()
        .map(|der| parse(der, names[1]))
        .collect::<Result<Vec<_>, _>>()?;
    let root = parse(root, names[2])?;

    check_issuers(&issuers, rule).map_err(|e| invalid(e.to_string()))?;
    let below_root = || std::iter::once(&leaf).chain(&issuers).enumerate();
    for (i, cert) in below_root() {
        if let Some(now) = inputs.now_unix_secs {
            if now < cert.validity().not_before.timestamp() {
                return Err(invalid(format!("certificate {i} is not valid yet")));
            }
            if now > cert.validity().not_after.timestamp() {
                return Err(invalid(format!("certificate {i} has expired")));
            }
        }
        if inputs.revoked.is_some_and(|list| list.names(cert)) {
            return Err(invalid(format!("certificate {i} is revoked")));
        }
    }
    for (i, cert) in below_root() {
        let above = issuers.get(i).unwrap_or(&root);
        cert.verify_signature(Some(above.public_key()))
            .map_err(|e| {
                invalid(format!(
                    "certificate {i} is not signed by the one above it: {e:?}"
                ))
            })?;
    }
    Ok(Chain { leaf, issuers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, IsCa, KeyPair, SerialNumber, PKCS_ED25519,
    };

    const NAMES: Names = ["leaf", "issuer", "root"];
    /// 2024-01-01 and 2030-01-01.
    const START: i64 = 1_704_067_200;
    const END: i64 = 1_893_456_000;
    /// A 64-bit serial, whose decimal spelling Google's list uses.
    const LEAF_SERIAL: u64 = 6_681_152_659_205_225_093;

    /// leaf ← issuer ← root, both below the root good from `START` to `END`;
    /// the root's own dates are over.
    fn chain() -> [Vec<u8>; 3] {
        let key = || KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let params = |serial: u64, ca: bool, from: i32, to: i32| {
            let mut p = CertificateParams::default();
            p.serial_number = Some(SerialNumber::from(serial));
            p.not_before = rcgen::date_time_ymd(from, 1, 1);
            p.not_after = rcgen::date_time_ymd(to, 1, 1);
            if ca {
                p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }
            p
        };
        let (root_key, issuer_key, leaf_key) = (key(), key(), key());
        let root = params(1, true, 1970, 1971).self_signed(&root_key).unwrap();
        let issuer = params(0xC357_47A0, true, 2024, 2030)
            .signed_by(&issuer_key, &root, &root_key)
            .unwrap();
        let leaf = params(LEAF_SERIAL, false, 2024, 2030)
            .signed_by(&leaf_key, &issuer, &issuer_key)
            .unwrap();
        [leaf, issuer, root].map(|c: Certificate| c.der().to_vec())
    }

    fn walked([leaf, issuer, root]: &[Vec<u8>; 3], inputs: &ChainInputs<'_>) -> Result<(), String> {
        walk(leaf, &[issuer], root, NAMES, IssuerRule::RequireCa, inputs)
            .map(|_| ())
            .map_err(|e| match e {
                ChainFault::Invalid { detail } => detail,
                ChainFault::CertParse { which } => which.to_string(),
            })
    }

    #[test]
    fn dates_are_checked_where_a_clock_is_given() {
        let chain = chain();
        let at = |now| {
            walked(
                &chain,
                &ChainInputs {
                    now_unix_secs: now,
                    revoked: None,
                },
            )
        };
        // No clock: nothing is asked. The root's dates are over in every case.
        assert_eq!(at(None), Ok(()));
        for now in [START, START + 1, END] {
            assert_eq!(at(Some(now)), Ok(()), "{now}");
        }
        assert_eq!(
            at(Some(START - 1)),
            Err("certificate 0 is not valid yet".into())
        );
        assert_eq!(at(Some(END + 1)), Err("certificate 0 has expired".into()));
    }

    #[test]
    fn a_revoked_certificate_is_found_in_either_spelling() {
        let chain = chain();
        let with = |serials: &[&str]| {
            let list = RevokedSerials::new(serials).unwrap();
            walked(
                &chain,
                &ChainInputs {
                    now_unix_secs: None,
                    revoked: Some(&list),
                },
            )
        };
        assert_eq!(with(&[]), Ok(()));
        assert_eq!(with(&["2c8cdddfd5e03bfc", "1"]), Ok(()), "the root is not");
        for leaf in [
            "6681152659205225093",
            "5cb838f1fe157a85",
            "005CB838F1FE157A85",
        ] {
            assert_eq!(
                with(&["77", leaf]),
                Err("certificate 0 is revoked".into()),
                "{leaf}"
            );
        }
        assert_eq!(with(&["c35747a0"]), Err("certificate 1 is revoked".into()));
    }

    #[test]
    fn a_list_that_cannot_be_read_is_no_empty_list() {
        let google = br#"{"entries": {
            "6681152659205225093": {"status": "REVOKED", "reason": "KEY_COMPROMISE"},
            "c35747a084470c3135aeefe2b8d40cd6": {"status": "SUSPENDED"}}}"#;
        let list = RevokedSerials::from_google_status_list(google).unwrap();
        assert_eq!(list.len(), 2);
        assert!(!list.is_empty());
        for bad in [
            &b"<html>"[..],
            b"{}",
            b"[]",
            br#"{"entries": []}"#,
            br#"{"entries": {"": {}}}"#,
            br#"{"entries": {"0xc35": {}}}"#,
        ] {
            assert!(
                RevokedSerials::from_google_status_list(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn a_link_that_is_broken_is_named() {
        let [leaf, issuer, _] = chain();
        let [_, _, other_root] = chain();
        let err = walked(
            &[leaf.clone(), issuer.clone(), other_root.clone()],
            &ChainInputs::default(),
        );
        assert!(err.unwrap_err().starts_with("certificate 1 is not signed"));
        let [other_leaf, _, _] = chain();
        let err = walked(&[other_leaf, issuer, other_root], &ChainInputs::default());
        assert!(err.unwrap_err().starts_with("certificate 0 is not signed"));
        let err = walked(&[leaf, vec![1, 2], vec![3]], &ChainInputs::default());
        assert_eq!(err, Err("issuer".into()));
    }
}
