//! The blind column of the family model (CC 2.6.1.10, CC 2.7.1).
//!
//! Which members of a family's rows are minted blind is a column of the
//! family model (CC 3.1). A row that carries one of them clear is refused at
//! the door, `blind_member_sealed`. A blind member is absent from its map,
//! and the digest of its disclosure stands in that map's
//! `redacted_claim_keys` ([`super::disclosure`]); absent and blind are both
//! admitted.
//!
//! The cells are CC's, cut from `manifests/family_model.json` by
//! `scripts/revendor_cc.py` into `data/cc/family_blind.json` (the model's
//! `blind` cell of every family, keyed by the family's registry prefix).

#[allow(unused_imports)]
use crate::prelude::*;

use super::{Invalid, Value};

/// The vendored blind cells: `{"_meta": …, "families": {prefix: [member]}}`.
pub const FAMILY_BLIND_JSON: &str = include_str!("../../data/cc/family_blind.json");
/// SHA-256 (lowercase hex) of the vendored blind cells, LF line endings.
pub const FAMILY_BLIND_SHA256: &str =
    "9a337e3029df8afe49848daadfdd657a105a6330da154cd6c788e3bedd916f6f";
/// The refusal token of a row that carries clear a member its family blinds.
pub const BLIND_MEMBER_SEALED: &str = "blind_member_sealed";

fn load(json: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let j: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let fams = j["families"]
        .as_object()
        .ok_or_else(|| "families".to_owned())?;
    let mut out = BTreeMap::new();
    for (prefix, cell) in fams {
        let members = cell
            .as_array()
            .ok_or_else(|| format!("{prefix}: blind cell"))?
            .iter()
            .map(|m| {
                m.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("{prefix}: blind member"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        out.insert(crate::namespace_match::family_id(prefix), members);
    }
    Ok(out)
}

fn cells() -> &'static BTreeMap<String, Vec<String>> {
    static V: once_cell::race::OnceBox<BTreeMap<String, Vec<String>>> =
        once_cell::race::OnceBox::new();
    // A compile-time asset whose load the tests exercise.
    V.get_or_init(|| Box::new(load(FAMILY_BLIND_JSON).expect("vendored blind cells")))
}

/// The members `family_id` (`membership:.stage`) blinds, as dotted paths
/// (`body.note`); `None` where the model lists no such family.
#[must_use]
pub fn blinded_members(family_id: &str) -> Option<&'static [String]> {
    cells().get(family_id).map(Vec::as_slice)
}

/// Whether `payload` carries the member at the dotted `path` clear: present
/// in its map, not blinded into `redacted_claim_keys`. A member whose value
/// is a sequence of blinded elements (each a redacted-element, CC 2.6.1.10;
/// `mls:leaf_vouch`'s `leaves`) is blind element by element and is not
/// clear; a sequence holding any clear element is.
fn carries_clear(payload: &Value, path: &str) -> bool {
    let mut at = payload;
    for seg in path.split('.') {
        match at.get_text(seg) {
            Some(v) => at = v,
            None => return false,
        }
    }
    let blinded = |e: &Value| {
        matches!(e, Value::Tag(super::TAG_REDACTED_ELEMENT, d)
            if d.as_bytes().is_some_and(|b| b.len() == 32))
    };
    !at.as_array()
        .is_some_and(|a| !a.is_empty() && a.iter().all(blinded))
}

/// The door's blind check (CC 2.6.1.10): a row of `family_id` that carries
/// clear a member its family blinds is refused.
///
/// # Errors
///
/// [`Invalid::BlindMemberSealed`] naming the member (token
/// `blind_member_sealed`).
pub fn check_blind(family_id: &str, payload: &Value) -> Result<(), Invalid> {
    for member in blinded_members(family_id).unwrap_or(&[]) {
        if carries_clear(payload, member) {
            return Err(Invalid::BlindMemberSealed {
                member: member.as_str(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_vendored_cells_load_and_are_pinned() {
        assert_eq!(
            hex::encode(Sha256::digest(FAMILY_BLIND_JSON.as_bytes())),
            FAMILY_BLIND_SHA256
        );
        let j: serde_json::Value = serde_json::from_str(FAMILY_BLIND_JSON).unwrap();
        assert_eq!(
            j["_meta"]["source_sha256"],
            super::super::family::FAMILY_MODEL_SHA256
        );
        // Every family of the model has its cell, and the registry's ids match.
        assert_eq!(cells().len(), 195);
        for id in cells().keys() {
            assert!(crate::namespace_match::is_registered_family_id(id), "{id}");
        }
        assert_eq!(
            blinded_members("membership:.stage"),
            Some(&["body.note".to_owned()][..])
        );
        assert_eq!(blinded_members("key:revocation"), Some(&[][..]));
    }
}
