//! Edge's transit surface, named with its signature so a change to one fails
//! to compile here (CIRISVerify#376 item 3: kept as at 23.10, itself
//! unchanged from 23.9).
#![cfg(feature = "transit")]

use ciris_crypto::transit::link_stream::{
    link_carrier_key, link_carrier_key_from_session_keys, LinkStreamAccept, LinkStreamAcceptor,
    LinkStreamError, LinkStreamOpener, LinkStreamSealer, LinkStreamSender, LABEL_LINK_CARRIER,
    LINK_CARRIER_KEY_LEN, LINK_STREAM_HEAD_LEN, LINK_STREAM_META_MAX, LINK_STREAM_META_OVERHEAD,
    LINK_STREAM_RECORD_OVERHEAD, LINK_STREAM_UNIT_MAX, LINK_STREAM_WINDOW,
};
use ciris_crypto::transit::{
    seal_frame, FrameOpener, Lane, Role, SessionKeys, LINK_ID_LEN, SEAL_OVERHEAD, SESSION_KEY_LEN,
};
use zeroize::Zeroizing;

#[test]
#[allow(clippy::type_complexity)]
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

/// Edge's link-stream surface (CC 5.3.3.10 E1, the seal of a stream on a link).
#[test]
#[allow(clippy::type_complexity)]
fn link_stream_surface_signatures() {
    type Sealed = Result<(LinkStreamSealer, Vec<u8>), LinkStreamError>;
    let _: fn(&[u8; SESSION_KEY_LEN], &[u8; LINK_ID_LEN], u8, u64, &[u8]) -> Sealed =
        LinkStreamSealer::open;
    let _: fn(&mut LinkStreamSealer, &[u8], bool) -> Result<Vec<u8>, LinkStreamError> =
        LinkStreamSealer::seal;
    let _: fn(
        Role,
        &[u8; SESSION_KEY_LEN],
        &[u8; SESSION_KEY_LEN],
        &[u8; LINK_ID_LEN],
    ) -> LinkStreamAcceptor = LinkStreamAcceptor::new;
    let _: fn(Role, &SessionKeys, &[u8; LINK_ID_LEN]) -> LinkStreamAcceptor =
        LinkStreamAcceptor::from_session_keys;
    let _: fn(
        &mut LinkStreamAcceptor,
        &[u8; SESSION_KEY_LEN],
        &[u8; SESSION_KEY_LEN],
    ) -> Result<(), LinkStreamError> = LinkStreamAcceptor::promote;
    let _: fn(&mut LinkStreamAcceptor) = LinkStreamAcceptor::retire_phase0;
    let _: fn(&mut LinkStreamAcceptor, u64, &[u8]) -> Result<LinkStreamAccept, LinkStreamError> =
        LinkStreamAcceptor::accept;
    let _: fn([u8; LINK_STREAM_HEAD_LEN]) -> Result<(usize, bool), LinkStreamError> =
        LinkStreamOpener::record_len;
    let _: fn(
        &mut LinkStreamOpener,
        [u8; LINK_STREAM_HEAD_LEN],
        &[u8],
    ) -> Result<(Vec<u8>, bool), LinkStreamError> = LinkStreamOpener::open;
    let _: fn(&LinkStreamOpener, usize) -> Result<(), LinkStreamError> = LinkStreamOpener::end;
    let _: fn(
        Role,
        &[u8; SESSION_KEY_LEN],
        &[u8; SESSION_KEY_LEN],
        &[u8; LINK_ID_LEN],
    ) -> LinkStreamSender = LinkStreamSender::new;
    let _: fn(Role, &SessionKeys, &[u8; LINK_ID_LEN]) -> LinkStreamSender =
        LinkStreamSender::from_session_keys;
    let _: fn(
        &mut LinkStreamSender,
        &[u8; SESSION_KEY_LEN],
        &[u8; SESSION_KEY_LEN],
    ) -> Result<(), LinkStreamError> = LinkStreamSender::promote;
    let _: fn(&mut LinkStreamSender, u64, &[u8]) -> Sealed = LinkStreamSender::open;
    let _: fn(
        &[u8; SESSION_KEY_LEN],
        &[u8; SESSION_KEY_LEN],
        &[u8; LINK_ID_LEN],
    ) -> Zeroizing<[u8; LINK_CARRIER_KEY_LEN]> = link_carrier_key;
    let _: fn(&SessionKeys, &[u8; LINK_ID_LEN]) -> Zeroizing<[u8; LINK_CARRIER_KEY_LEN]> =
        link_carrier_key_from_session_keys;
    let _: [u8; 32] = [0; LINK_CARRIER_KEY_LEN];
    let _: &[u8] = LABEL_LINK_CARRIER;
    let _: fn(LinkStreamError) -> bool = LinkStreamError::closes_link;
    let _: fn(LinkStreamError) -> &'static str = LinkStreamError::code;
    let _: [usize; 4] = [
        LINK_STREAM_META_OVERHEAD,
        LINK_STREAM_META_MAX,
        LINK_STREAM_RECORD_OVERHEAD,
        LINK_STREAM_UNIT_MAX,
    ];
    let _: u64 = LINK_STREAM_WINDOW;
}
