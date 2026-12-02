//! Edge's transit surface, named with its signature so a change to one fails
//! to compile here (CIRISVerify#376 item 3: kept as at 23.10, itself
//! unchanged from 23.9).
#![cfg(feature = "transit")]

use ciris_crypto::transit::{
    seal_frame, FrameOpener, Lane, Role, SessionKeys, LINK_ID_LEN, SEAL_OVERHEAD, SESSION_KEY_LEN,
};

#[test]
fn transit_surface_signatures() {
    let _: fn(&[u8; SESSION_KEY_LEN], &[u8; LINK_ID_LEN], Lane, u8, u64, &[u8]) -> Vec<u8> =
        seal_frame;
    let _: fn(
        Role,
        &[u8; SESSION_KEY_LEN],
        &[u8; SESSION_KEY_LEN],
        &[u8; LINK_ID_LEN],
    ) -> FrameOpener = FrameOpener::new;
    let _: fn(Role, &SessionKeys, &[u8; LINK_ID_LEN]) -> FrameOpener =
        FrameOpener::from_session_keys;
    let _: usize = SEAL_OVERHEAD;
}
