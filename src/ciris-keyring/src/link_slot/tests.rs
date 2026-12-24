//! Tests of the slot (FSD-009 §10): a stop at each point of a write, a second
//! hold, a store that fails, storage that does not keep the promise of §5.2,
//! and sessions through two stores. The tests that start a second process are
//! in `tests/link_slot_processes.rs`, their own test binary: a child forked
//! from this one would hold every store's lock for a moment (see the module's
//! documentation), and the tests here drop a store and open it again.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;

use super::*;
use crate::error::KeyringError;
use crate::storage::durable::fault::{self, Kind, Point};
use crate::storage::SoftwareSecureBlobStorage;

const ALIAS: &str = "link";
const ALICE: &str = "alice";
const BOB: &str = "bob";
const X: [u8; 32] = [0xc0; 32];
const REST: &[u8] = b"caller part";
const POINTS: [Point; 5] = [
    Point::Create,
    Point::Write,
    Point::FlushFile,
    Point::Rename,
    Point::FlushDir,
];

// ------------------------------------------------------------------- helpers

/// Whether a removal or a new directory is flushed here: not on Windows.
const FLUSHES: bool = durable::FLUSHES_DIRECTORIES;

fn software(dir: &Path) -> Box<dyn SecureBlobStorage> {
    Box::new(SoftwareSecureBlobStorage::new(ALIAS, dir).unwrap())
}

fn open(dir: &Path, name: &str) -> LinkSlots {
    LinkSlots::open_with_storage(ALIAS, dir, name, software(dir)).unwrap()
}

/// The stored state of `dir`'s slot for `peer`, read past the store.
fn stored(dir: &Path, peer: &str) -> Vec<u8> {
    SoftwareSecureBlobStorage::new(ALIAS, dir)
        .unwrap()
        .load(&slot_name(peer).unwrap())
        .unwrap()
}

fn blob_path(dir: &Path, peer: &str) -> PathBuf {
    dir.join(format!("{ALIAS}.{}.blob", slot_name(peer).unwrap()))
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn no_leftovers(dir: &Path) -> bool {
    file_names(dir)
        .iter()
        .all(|n| !n.ends_with(".tmp") && !n.starts_with(durable::PROBE_PREFIX))
}

/// Two stores, alice's and bob's, on two temporary directories.
struct Pair {
    a: LinkSlots,
    b: LinkSlots,
    a_dir: TempDir,
    b_dir: TempDir,
}

fn pair() -> Pair {
    let (a_dir, b_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let a = open(a_dir.path(), ALICE);
    let b = open(b_dir.path(), BOB);
    Pair { a, b, a_dir, b_dir }
}

/// The trade of FSD-009 §6.4, steps 1 and 2.
fn trade(a: &LinkSlots, a_name: &str, b: &LinkSlots, b_name: &str) {
    let ha = a.trade_begin().unwrap();
    let hb = b.trade_begin().unwrap();
    let (sa, sb) = (*ha.as_bytes(), *hb.as_bytes());
    a.trade_complete(b_name, ha, &sb).unwrap();
    b.trade_complete(a_name, hb, &sa).unwrap();
}

fn traded() -> Pair {
    let p = pair();
    trade(&p.a, ALICE, &p.b, BOB);
    p
}

/// Which messages of FSD-009 §4.4 are lost.
#[derive(Clone, Copy, Default)]
struct Lose {
    msg4: bool,
    msg5: bool,
}

/// What each step of one handshake gave.
#[derive(Debug, PartialEq, Eq)]
struct Run {
    /// The initiator's `settle` on `msg2`'s proof.
    step3: &'static str,
    /// The responder's `settle` on `msg4`'s proof; empty when `msg4` was lost.
    step4: &'static str,
    /// The initiator's `settle` on `msg5`'s proof; empty when none came.
    step5: &'static str,
    /// Which ends took a key, and whether the two agree.
    keys: &'static str,
}

const fn outcome(s: &Settled) -> &'static str {
    match s {
        Settled::Done { .. } => "done",
        Settled::Moved { .. } => "moved",
        Settled::Wait(_) => "wait",
        Settled::Closed => "closed",
    }
}

/// One handshake, FSD-009 §4.4, from `i` (named `i_name`) to `r`.
fn handshake(i: &LinkSlots, i_name: &str, r: &LinkSlots, r_name: &str, lose: Lose) -> Run {
    // 1. The initiator offers.
    let offer = i.hold(r_name).unwrap().expect("a slot").offer().unwrap();
    // 2. The responder answers.
    let mut answer = r
        .hold_to_answer(i_name)
        .unwrap()
        .into_slot()
        .expect("a slot");
    let f_r = answer.fresh().unwrap();
    let (r_attempt, proof_r) = answer.answer(offer.fresh(), &X, REST).unwrap();
    // 3. The initiator opens its offer and settles on proof_r.
    let (i_attempt, proof_i) = offer.open(&f_r, &X, REST).unwrap();
    let settled = i_attempt.settle(&proof_r).unwrap();
    let step3 = outcome(&settled);
    let (mut i_key, mut waiting) = (None, None);
    let msg4 = match settled {
        Settled::Done { key } => {
            i_key = Some(key);
            proof_i
        },
        Settled::Moved { key, reply } => {
            i_key = Some(key);
            reply
        },
        Settled::Wait(a) => {
            waiting = Some(a);
            proof_i
        },
        Settled::Closed => panic!("one proof cannot close an attempt"),
    };
    // 4. The responder settles on msg4.
    let (mut r_key, mut msg5, mut step4) = (None, None, "");
    if lose.msg4 {
        drop(r_attempt);
    } else {
        let settled = r_attempt.settle(&msg4).unwrap();
        step4 = outcome(&settled);
        match settled {
            Settled::Done { key } => r_key = Some(key),
            Settled::Moved { key, reply } => {
                r_key = Some(key);
                msg5 = Some(reply);
            },
            // A responder with no match closes the link.
            Settled::Wait(a) => drop(a),
            Settled::Closed => {},
        }
    }
    // 5. The initiator, if it was waiting, settles on msg5.
    let mut step5 = "";
    if let Some(a) = waiting {
        match msg5 {
            Some(p) if !lose.msg5 => {
                let settled = a.settle(&p).unwrap();
                step5 = outcome(&settled);
                match settled {
                    Settled::Done { key } | Settled::Moved { key, .. } => i_key = Some(key),
                    _ => {},
                }
            },
            _ => drop(a),
        }
    }
    let keys = match (&i_key, &r_key) {
        (Some(a), Some(b)) if a.as_bytes() == b.as_bytes() => "agree",
        (Some(_), Some(_)) => "differ",
        (Some(_), None) => "initiator only",
        (None, Some(_)) => "responder only",
        (None, None) => "none",
    };
    Run {
        step3,
        step4,
        step5,
        keys,
    }
}

/// `remove` of a slot that existed, flushed.
const REMOVED: SlotRemoved = SlotRemoved {
    existed: true,
    flushed: FLUSHES,
};

/// `remove` where there was no slot.
const NO_SLOT: SlotRemoved = SlotRemoved {
    existed: false,
    flushed: FLUSHES,
};

const IN_STEP: Run = Run {
    step3: "done",
    step4: "done",
    step5: "",
    keys: "agree",
};

/// A storage the test can make fail, or make not keep the promise of §5.2.
#[derive(Default)]
struct Switches {
    fail_writes: AtomicBool,
    not_durable: AtomicBool,
}

struct Flaky {
    inner: SoftwareSecureBlobStorage,
    switches: Arc<Switches>,
}

fn flaky(dir: &Path, switches: &Arc<Switches>) -> Box<dyn SecureBlobStorage> {
    Box::new(Flaky {
        inner: SoftwareSecureBlobStorage::new(ALIAS, dir).unwrap(),
        switches: Arc::clone(switches),
    })
}

impl SecureBlobStorage for Flaky {
    fn store(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        self.inner.store(key_id, data)
    }
    fn load(&self, key_id: &str) -> Result<Vec<u8>, KeyringError> {
        self.inner.load(key_id)
    }
    fn exists(&self, key_id: &str) -> bool {
        self.inner.exists(key_id)
    }
    fn delete(&self, key_id: &str) -> Result<(), KeyringError> {
        self.inner.delete(key_id)
    }
    fn list_keys(&self) -> Result<Vec<String>, KeyringError> {
        self.inner.list_keys()
    }
    fn is_hardware_backed(&self) -> bool {
        false
    }
    fn diagnostics(&self) -> String {
        "Flaky".to_string()
    }
    fn store_durable(&self, key_id: &str, data: &[u8]) -> Result<(), KeyringError> {
        if self.switches.fail_writes.load(Ordering::SeqCst) {
            return Err(KeyringError::StorageFailed {
                reason: "injected".to_string(),
            });
        }
        self.inner.store_durable(key_id, data)
    }
    fn check_durable(&self) -> Result<(), KeyringError> {
        if self.switches.not_durable.load(Ordering::SeqCst) {
            return Err(KeyringError::NotSupported {
                operation: "injected".to_string(),
            });
        }
        self.inner.check_durable()
    }
}

// --------------------------------------------------------------------- names

/// Known answers, from Python's `hashlib` over
/// `b"ciris-link-slot/1" + len(name).to_bytes(2, "big") + name`.
#[test]
fn slot_names_are_known_answers() {
    assert_eq!(
        slot_name("bob").unwrap(),
        "4dd264bf474258cfd4a212c5793a23d0553768da4ed2ade35c68947c07cc9257"
    );
    assert_eq!(
        slot_name("alice").unwrap(),
        "98a815ee3991b157eb6a51262f90a9b5b6000f7fe8a60e355a3a76360a379551"
    );
    assert_eq!(
        slot_name("device-\u{e9}").unwrap(),
        "940ffdbe2f14a845aac3b76ae1ff1ca1fdf912afdf493dbbdabb6009ec67e93a"
    );
    assert_eq!(slot_name(""), None);
    assert!(slot_name(&"n".repeat(usize::from(u16::MAX))).is_some());
    assert_eq!(slot_name(&"n".repeat(usize::from(u16::MAX) + 1)), None);
}

/// FSD-009 §6.3: by bytes from the first; a name that is the start of a
/// longer one sorts first; the end whose name sorts second gives way.
#[test]
fn the_end_whose_name_sorts_second_gives_way() {
    assert!(gives_way("bob", "alice"));
    assert!(!gives_way("alice", "bob"));
    assert!(gives_way("anna", "ann"));
    assert!(!gives_way("ann", "anna"));
    // Bytes, not letters: 'B' (0x42) sorts before 'a' (0x61), and a UTF-8
    // lead byte (0xc3) after 'z' (0x7a).
    assert!(gives_way("a", "B"));
    assert!(gives_way("\u{e9}", "z"));
}

#[test]
fn no_file_name_shows_a_name_and_no_file_holds_the_state() {
    let p = traded();
    let state = stored(p.a_dir.path(), BOB);
    assert_eq!(state.len(), link::STATE);
    for dir in [p.a_dir.path(), p.b_dir.path()] {
        for name in file_names(dir) {
            assert!(!name.contains(ALICE) && !name.contains(BOB), "{name}");
            if name == LOCK_FILE {
                // Held under the store's lock, which Windows enforces on
                // reads; it is never written.
                assert_eq!(std::fs::metadata(dir.join(&name)).unwrap().len(), 0);
                continue;
            }
            let bytes = std::fs::read(dir.join(&name)).unwrap();
            assert!(!bytes.windows(state.len()).any(|w| w == state.as_slice()));
        }
    }
    assert!(
        file_names(p.a_dir.path()).contains(&format!("{ALIAS}.{}.blob", slot_name(BOB).unwrap()))
    );
}

#[test]
fn names_out_of_bounds_are_refused() {
    let p = pair();
    assert_eq!(p.a.hold("").err(), Some(LinkSlotError::InvalidName));
    assert_eq!(p.a.hold(ALICE).err(), Some(LinkSlotError::InvalidName));
    let half = p.a.trade_begin().unwrap();
    assert_eq!(
        p.a.trade_complete(ALICE, half, &[7; 32]),
        Err(LinkSlotError::InvalidName)
    );
    let dir = TempDir::new().unwrap();
    let long = "a".repeat(MAX_ALIAS_LEN + 1);
    for alias in ["", "a.b", "a/b", long.as_str()] {
        assert_eq!(
            LinkSlots::open(alias, dir.path(), ALICE).err(),
            Some(OpenRefused::InvalidName)
        );
        assert_eq!(
            LinkSlots::remove_store(alias, dir.path()),
            Err(LinkSlotError::InvalidName)
        );
    }
    assert_eq!(
        LinkSlots::open(ALIAS, dir.path(), "").err(),
        Some(OpenRefused::InvalidName)
    );
}

// -------------------------------------------------------------------- trades

#[test]
fn a_trade_is_stored_and_never_replaced() {
    let p = traded();
    for (s, peer) in [(&p.a, BOB), (&p.b, ALICE)] {
        let r = s.slot_report(peer).unwrap();
        assert_eq!(
            r,
            SlotReport {
                exists: true,
                proven: Some(false),
                strong: Some(true),
                held: false,
                load_refused: None,
            }
        );
        assert_eq!(
            s.report().unwrap(),
            StoreReport {
                hardware_backed: false,
                durable: true,
                slots: 1,
                local_name_recorded: true,
            }
        );
    }
    // Both ends hold the same state.
    assert_eq!(stored(p.a_dir.path(), BOB), stored(p.b_dir.path(), ALICE));
    let before = stored(p.a_dir.path(), BOB);
    let half = p.a.trade_begin().unwrap();
    assert_eq!(
        p.a.trade_complete(BOB, half, &[7; 32]),
        Err(LinkSlotError::SlotExists)
    );
    assert_eq!(stored(p.a_dir.path(), BOB), before);
    assert!(no_leftovers(p.a_dir.path()));
}

/// FSD-009 §5.2 on this system: every directory a trade's files depend on
/// is flushed.
#[test]
fn a_trade_reports_its_directories_flushed() {
    let p = pair();
    let ha = p.a.trade_begin().unwrap();
    let hb = p.b.trade_begin().unwrap();
    let sb = *hb.as_bytes();
    assert_eq!(
        p.a.trade_complete(BOB, ha, &sb),
        Ok(Traded {
            directories_flushed: FLUSHES,
        })
    );
}

#[test]
fn equal_trade_strings_are_refused_and_store_nothing() {
    let p = pair();
    let half = p.a.trade_begin().unwrap();
    let same = *half.as_bytes();
    assert_eq!(
        p.a.trade_complete(BOB, half, &same),
        Err(LinkSlotError::Link(LinkError::Malformed))
    );
    assert!(!p.a.has_slot(BOB).unwrap());
    assert_eq!(p.a.report().unwrap().slots, 0);
}

/// A stop at each point of the first trade's two writes (the local name, then
/// the slot) leaves the old state whole or the new one whole, and the store
/// opens again either way.
#[test]
fn a_stop_at_each_point_of_a_trades_writes() {
    for skip in [0_u32, 1] {
        for at in POINTS {
            let dir = TempDir::new().unwrap();
            let a = open(dir.path(), ALICE);
            let half = a.trade_begin().unwrap();
            fault::arm_after(skip, at, Kind::Stop);
            let r = a.trade_complete(BOB, half, &[0x5a; 32]);
            fault::disarm();
            assert!(
                matches!(r, Err(LinkSlotError::WriteFailed { .. })),
                "{skip} {at:?}"
            );
            let renamed = at == Point::FlushDir;
            let slot_left = skip == 1 && renamed;
            // The process stops.
            assert_eq!(a.has_slot(BOB).unwrap(), slot_left, "{skip} {at:?}");
            drop(a);
            let a = open(dir.path(), ALICE);
            assert!(no_leftovers(dir.path()), "{skip} {at:?}");
            let report = a.report().unwrap();
            assert_eq!(
                report.local_name_recorded,
                skip == 1 || renamed,
                "{skip} {at:?}"
            );
            assert_eq!(report.slots, usize::from(slot_left), "{skip} {at:?}");
            if slot_left {
                // The new state whole: it loads.
                assert_eq!(a.slot_report(BOB).unwrap().proven, Some(false));
                assert!(a.hold(BOB).unwrap().is_some());
            } else {
                // No slot: the trade is run again.
                assert!(a.hold(BOB).unwrap().is_none());
                let half = a.trade_begin().unwrap();
                a.trade_complete(BOB, half, &[0x5a; 32]).unwrap();
            }
        }
    }
}

// ------------------------------------------------------------------ sessions

/// A full trade and sessions through two stores: in step, each end moved
/// (a reply from `settle`), a wait, and a lost `msg4` and `msg5` repaired by
/// the next session.
#[test]
fn sessions_in_step_moved_waiting_and_repaired() {
    let p = traded();
    let (a, b) = (&p.a, &p.b);
    assert_eq!(handshake(a, ALICE, b, BOB, Lose::default()), IN_STEP);
    assert_eq!(a.slot_report(BOB).unwrap().proven, Some(true));
    assert_eq!(b.slot_report(ALICE).unwrap().proven, Some(true));
    assert_eq!(stored(p.a_dir.path(), BOB), stored(p.b_dir.path(), ALICE));

    // msg4 lost: the initiator finished, the responder did not.
    let lose4 = Lose {
        msg4: true,
        ..Lose::default()
    };
    assert_eq!(
        handshake(a, ALICE, b, BOB, lose4),
        Run {
            step3: "done",
            step4: "",
            step5: "",
            keys: "initiator only",
        }
    );
    // The responder is behind: it moves, and settle hands it a reply (msg5),
    // which the initiator waiting takes.
    assert_eq!(
        handshake(a, ALICE, b, BOB, Lose::default()),
        Run {
            step3: "wait",
            step4: "moved",
            step5: "done",
            keys: "agree",
        }
    );
    assert_eq!(stored(p.a_dir.path(), BOB), stored(p.b_dir.path(), ALICE));

    // msg4 lost, then msg5 lost: the responder moved and finished; the
    // initiator, waiting, did not.
    assert_eq!(handshake(a, ALICE, b, BOB, lose4).keys, "initiator only");
    let lose5 = Lose {
        msg5: true,
        ..Lose::default()
    };
    assert_eq!(
        handshake(a, ALICE, b, BOB, lose5),
        Run {
            step3: "wait",
            step4: "moved",
            step5: "",
            keys: "responder only",
        }
    );
    // The initiator is behind: it moves, and settle hands it a reply (msg4).
    assert_eq!(
        handshake(a, ALICE, b, BOB, Lose::default()),
        Run {
            step3: "moved",
            step4: "done",
            step5: "",
            keys: "agree",
        }
    );
    // Roles swapped.
    assert_eq!(handshake(b, BOB, a, ALICE, Lose::default()), IN_STEP);
    assert_eq!(stored(p.a_dir.path(), BOB), stored(p.b_dir.path(), ALICE));

    // Both stores restart; the state is the one stored.
    let Pair { a, b, a_dir, b_dir } = p;
    drop((a, b));
    let a = open(a_dir.path(), ALICE);
    let b = open(b_dir.path(), BOB);
    assert_eq!(a.slot_report(BOB).unwrap().proven, Some(true));
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);
}

/// Four different proofs refused close the attempt, and the slot is
/// unchanged: it can be held again and the next session is in step.
#[test]
fn four_bad_proofs_close_the_attempt() {
    let p = traded();
    let before = stored(p.a_dir.path(), BOB);
    let offer = p.a.hold(BOB).unwrap().unwrap().offer().unwrap();
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    let f_r = answer.fresh().unwrap();
    let (r_attempt, _) = answer.answer(offer.fresh(), &X, REST).unwrap();
    let (mut attempt, _) = offer.open(&f_r, &X, REST).unwrap();
    for bad in 0..3_u8 {
        attempt = match attempt.settle(&[bad; 32]).unwrap() {
            Settled::Wait(a) => a,
            other => panic!("{}", outcome(&other)),
        };
        // A proof refused once is refused again, and counts once.
        attempt = match attempt.settle(&[bad; 32]).unwrap() {
            Settled::Wait(a) => a,
            other => panic!("{}", outcome(&other)),
        };
    }
    assert!(matches!(attempt.settle(&[9; 32]), Ok(Settled::Closed)));
    let r = p.a.slot_report(BOB).unwrap();
    assert!(!r.held);
    assert_eq!(r.proven, Some(false));
    assert_eq!(stored(p.a_dir.path(), BOB), before);
    drop(r_attempt);
    assert_eq!(handshake(&p.a, ALICE, &p.b, BOB, Lose::default()), IN_STEP);
}

/// Caller rule 7: the token for answering without the link (transit's
/// `ResponderOpened::answer`) is given only where this end holds no slot for
/// the peer, whether `msg1` offered or not.
#[test]
fn the_no_slot_token_is_given_only_without_a_slot() {
    let p = pair();
    assert!(matches!(
        p.b.hold_to_answer(ALICE),
        Ok(Answering::NoSlot(_))
    ));
    assert!(p.b.no_slot(ALICE).unwrap().is_some());

    // Dropped answers hold nothing back.
    trade(&p.a, ALICE, &p.b, BOB);
    assert!(p.b.no_slot(ALICE).unwrap().is_none());
    let answer = p.b.hold_to_answer(ALICE).unwrap();
    assert!(matches!(answer, Answering::Slot(_)));
    // A slot that is held still gives no token.
    assert!(p.b.no_slot(ALICE).unwrap().is_none());
    drop(answer);

    // An initiator's own hold out: still no token.
    let hold = p.b.hold(ALICE).unwrap().unwrap();
    assert!(p.b.no_slot(ALICE).unwrap().is_none());
    drop(hold);

    // Removed on the person's act: the peer has no slot again.
    p.b.remove(ALICE).unwrap();
    assert!(p.b.no_slot(ALICE).unwrap().is_some());
    assert!(matches!(
        p.b.hold_to_answer(ALICE),
        Ok(Answering::NoSlot(_))
    ));
}

/// A session being answered without the link holds the peer: no trade with
/// that peer completes until every such answer has returned, so none is given
/// after a slot exists (caller rule 7).
#[test]
fn a_trade_waits_for_an_answer_without_the_link() {
    let p = pair();
    let theirs = p.a.trade_begin().unwrap();
    let theirs: [u8; VALUE_LEN] = *theirs.as_bytes();
    let trade = || {
        let half = p.b.trade_begin().unwrap();
        p.b.trade_complete(ALICE, half, &theirs)
    };
    let first = p.b.no_slot(ALICE).unwrap().unwrap();
    let Answering::NoSlot(second) = p.b.hold_to_answer(ALICE).unwrap() else {
        panic!("no slot yet");
    };
    // The trade is tried from inside the answer, as another thread's would be.
    let tried = first.answer(|_token| trade().err());
    assert_eq!(tried, Some(LinkSlotError::Busy));
    // One answer is still out, and another peer's trade is not held back.
    assert_eq!(trade().err(), Some(LinkSlotError::Busy));
    let half = p.b.trade_begin().unwrap();
    assert!(p.b.trade_complete("carol", half, &theirs).is_ok());
    drop(second);
    assert!(trade().is_ok());
    assert!(p.b.no_slot(ALICE).unwrap().is_none());
}

/// The store's directory renamed while it is open: every write is refused
/// rather than made where the lock is not (FSD-009 §5.4).
#[cfg(unix)]
#[test]
fn a_store_whose_directory_moved_writes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("slots");
    let store = LinkSlots::open("links", &dir, ALICE).unwrap();
    let theirs = [7u8; VALUE_LEN];
    let half = store.trade_begin().unwrap();
    store.trade_complete(BOB, half, &theirs).unwrap();

    let moved = root.path().join("moved");
    std::fs::rename(&dir, &moved).unwrap();
    let refused = |s: &LinkSlots| {
        let half = s.trade_begin().unwrap();
        assert_eq!(
            s.trade_complete("carol", half, &theirs).err(),
            Some(LinkSlotError::StoreMoved)
        );
        assert_eq!(s.remove(BOB).err(), Some(LinkSlotError::StoreMoved));
    };
    // Gone from its path, and then another directory in its place, where a
    // second store opens.
    refused(&store);
    std::fs::create_dir(&dir).unwrap();
    refused(&store);
    let other = LinkSlots::open("links", &dir, ALICE).unwrap();
    refused(&store);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "the lock file");
    drop(other);

    // Back at its path, the store is whole.
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::rename(&moved, &dir).unwrap();
    let half = store.trade_begin().unwrap();
    assert!(store.trade_complete("carol", half, &theirs).is_ok());
    assert!(store.remove(BOB).unwrap().existed);
}

/// A session that settles while its store's directory is elsewhere releases no
/// key and stores nothing; back at its path the pair is in step.
#[cfg(unix)]
#[test]
fn a_session_settling_in_a_moved_store_releases_nothing() {
    let p = traded();
    let offer = p.a.hold(BOB).unwrap().unwrap().offer().unwrap();
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    let f_r = answer.fresh().unwrap();
    let (r_attempt, proof_r) = answer.answer(offer.fresh(), &X, REST).unwrap();
    let (i_attempt, _proof_i) = offer.open(&f_r, &X, REST).unwrap();

    let before = file_names(p.a_dir.path());
    let moved = p.a_dir.path().with_extension("moved");
    std::fs::rename(p.a_dir.path(), &moved).unwrap();
    assert_eq!(
        i_attempt.settle(&proof_r).err(),
        Some(LinkSlotError::StoreMoved)
    );
    assert!(!p.a_dir.path().exists());
    std::fs::rename(&moved, p.a_dir.path()).unwrap();
    assert_eq!(file_names(p.a_dir.path()), before);

    drop(r_attempt);
    assert_eq!(handshake(&p.a, ALICE, &p.b, BOB, Lose::default()), IN_STEP);
}

/// A slot gives out one hold at a time (FSD-009 §5.4), and a removal waits
/// for none.
#[test]
fn a_second_hold_is_busy() {
    let p = traded();
    let hold = p.a.hold(BOB).unwrap().unwrap();
    assert_eq!(p.a.hold(BOB).err(), Some(LinkSlotError::Busy));
    assert_eq!(p.a.remove(BOB), Err(LinkSlotError::Busy));
    assert!(p.a.slot_report(BOB).unwrap().held);
    drop(hold);
    assert!(!p.a.slot_report(BOB).unwrap().held);

    // A responder's hold: a second answer and an offer are both refused.
    let answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    assert_eq!(p.b.hold_to_answer(ALICE).err(), Some(LinkSlotError::Busy));
    assert_eq!(p.b.hold(ALICE).err(), Some(LinkSlotError::Busy));
    drop(answer);

    // An initiator whose offer was answered and opened does not give way,
    // even where its name sorts second.
    let offer = p.b.hold(ALICE).unwrap().unwrap().offer().unwrap();
    let mut answer = p.a.hold_to_answer(BOB).unwrap().into_slot().unwrap();
    let f_r = answer.fresh().unwrap();
    let (_r_attempt, _) = answer.answer(offer.fresh(), &X, REST).unwrap();
    let (_attempt, _) = offer.open(&f_r, &X, REST).unwrap();
    assert_eq!(p.b.hold_to_answer(ALICE).err(), Some(LinkSlotError::Busy));
}

/// FSD-009 §6.3: two ends that offer at once.
#[test]
fn two_offers_at_once() {
    let p = traded();
    let a_offer = p.a.hold(BOB).unwrap().unwrap().offer().unwrap();
    let b_offer = p.b.hold(ALICE).unwrap().unwrap().offer().unwrap();
    // "alice" sorts first: it keeps its offer and refuses to answer.
    assert_eq!(p.a.hold_to_answer(BOB).err(), Some(LinkSlotError::Busy));
    // "bob" sorts second: it gives its offer up and answers alice's.
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    let f_r = answer.fresh().unwrap();
    let (r_attempt, proof_r) = answer.answer(a_offer.fresh(), &X, REST).unwrap();
    // A reply that comes for bob's offer finds nothing to open.
    assert_eq!(
        b_offer.open(&[0x11; 32], &X, REST).err(),
        Some(LinkSlotError::GaveWay)
    );
    // Alice's offer goes through.
    let (i_attempt, proof_i) = a_offer.open(&f_r, &X, REST).unwrap();
    let Settled::Done { key: ka } = i_attempt.settle(&proof_r).unwrap() else {
        panic!("in step")
    };
    let Settled::Done { key: kb } = r_attempt.settle(&proof_i).unwrap() else {
        panic!("in step")
    };
    assert_eq!(ka.as_bytes(), kb.as_bytes());

    // A hold not yet made into an offer gives way too.
    let b_hold = p.b.hold(ALICE).unwrap().unwrap();
    let answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    assert_eq!(b_hold.offer().err(), Some(LinkSlotError::GaveWay));
    drop(answer);
    assert_eq!(handshake(&p.a, ALICE, &p.b, BOB, Lose::default()), IN_STEP);
}

/// Caller rule 2: a slot answers a given offer's fresh bytes once while it
/// remembers them, and forgets them after its memory.
#[test]
fn an_offer_is_answered_once() {
    let p = traded();
    let f_i = [0x42; 32];
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    answer.fresh().unwrap();
    let (attempt, _) = answer.answer(&f_i, &X, REST).unwrap();
    drop(attempt);
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    answer.fresh().unwrap();
    assert_eq!(
        answer.answer(&f_i, &X, REST).err(),
        Some(LinkSlotError::AlreadyAnswered)
    );
    // The refusal gave the hold up.
    assert!(!p.b.slot_report(ALICE).unwrap().held);
    // Other fresh bytes are answered.
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    answer.fresh().unwrap();
    drop(answer.answer(&[0x43; 32], &X, REST).unwrap());
    // Memory over: answered again.
    p.b.set_answer_memory(Duration::ZERO);
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    answer.fresh().unwrap();
    assert!(answer.answer(&f_i, &X, REST).is_ok());
}

/// Caller rule 1: fresh bytes are drawn by the keyring, once.
#[test]
fn fresh_bytes_are_drawn_once_and_first() {
    let p = traded();
    let answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    assert_eq!(
        answer.answer(&[0x42; 32], &X, REST).err(),
        Some(LinkSlotError::FreshNotDrawn)
    );
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    let first = answer.fresh().unwrap();
    assert_eq!(answer.fresh().err(), Some(LinkSlotError::FreshTaken));
    drop(answer);
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    assert_ne!(answer.fresh().unwrap(), first);
    let o1 = p.a.hold(BOB).unwrap().unwrap().offer().unwrap();
    let f1 = *o1.fresh();
    drop(o1);
    let o2 = p.a.hold(BOB).unwrap().unwrap().offer().unwrap();
    assert_ne!(*o2.fresh(), f1);
    // Bytes too short are refused, and the hold given up.
    assert_eq!(
        o2.open(&[1; 15], &X, REST).err(),
        Some(LinkSlotError::Link(LinkError::Malformed))
    );
    assert!(!p.a.slot_report(BOB).unwrap().held);
}

#[test]
fn no_slot_is_none() {
    let p = traded();
    assert!(p.a.hold("carol").unwrap().is_none());
    assert!(p.a.hold_to_answer("carol").unwrap().into_slot().is_none());
    assert!(!p.a.has_slot("carol").unwrap());
    assert_eq!(p.a.remove("carol"), Ok(NO_SLOT));
    let r = p.a.slot_report("carol").unwrap();
    assert!(!r.exists && r.proven.is_none() && r.load_refused.is_none());
    // A temporary file is no slot: removing it says there was none.
    let temp = p
        .a_dir
        .path()
        .join(format!("{ALIAS}.{}.blob.tmp", slot_name("carol").unwrap()));
    std::fs::write(&temp, b"x").unwrap();
    assert_eq!(p.a.remove("carol"), Ok(NO_SLOT));
    assert!(!temp.exists());
}

// ------------------------------------------------------- writes that fail

/// A stop or a failure at each point of the durable write inside the
/// responder's `settle`. Nothing is released; the state on disk is the old
/// one whole (before the rename) or the new one whole (after it); the store
/// opens again; the next session repairs the pair.
#[test]
fn a_stop_or_a_failure_at_each_point_of_settles_write() {
    for at in POINTS {
        for kind in [Kind::Stop, Kind::Fail] {
            let p = traded();
            let before = stored(p.b_dir.path(), ALICE);
            let offer = p.a.hold(BOB).unwrap().unwrap().offer().unwrap();
            let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
            let f_r = answer.fresh().unwrap();
            let (r_attempt, proof_r) = answer.answer(offer.fresh(), &X, REST).unwrap();
            let (i_attempt, proof_i) = offer.open(&f_r, &X, REST).unwrap();
            assert!(matches!(
                i_attempt.settle(&proof_r),
                Ok(Settled::Done { .. })
            ));
            let after = stored(p.a_dir.path(), BOB);
            assert_ne!(before, after);

            fault::arm(at, kind);
            let r = r_attempt.settle(&proof_i);
            fault::disarm();
            assert!(
                matches!(r, Err(LinkSlotError::WriteFailed { .. })),
                "{at:?} {kind:?}"
            );
            let renamed = at == Point::FlushDir;
            let report = p.b.slot_report(ALICE).unwrap();
            assert!(!report.held);
            assert_eq!(report.proven, Some(renamed), "{at:?} {kind:?}");

            // The process stops, and starts again.
            let Pair { a, b, a_dir, b_dir } = p;
            drop(b);
            let on_disk = stored(b_dir.path(), ALICE);
            assert_eq!(&on_disk, if renamed { &after } else { &before });
            let b = open(b_dir.path(), BOB);
            assert!(no_leftovers(b_dir.path()), "{at:?} {kind:?}");
            assert_eq!(
                handshake(&a, ALICE, &b, BOB, Lose::default()).keys,
                "agree",
                "{at:?} {kind:?}"
            );
            assert_eq!(stored(a_dir.path(), BOB), stored(b_dir.path(), ALICE));
        }
    }
}

/// A store whose writes fail: `settle` releases nothing, the state is loaded
/// again, and the next session repairs the pair. A trade on it stores
/// nothing.
#[test]
fn a_store_that_fails() {
    let (a_dir, b_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let switches = Arc::new(Switches::default());
    let a = open(a_dir.path(), ALICE);
    let b = LinkSlots::open_with_storage(ALIAS, b_dir.path(), BOB, flaky(b_dir.path(), &switches))
        .unwrap();
    trade(&a, ALICE, &b, BOB);
    let before = stored(b_dir.path(), ALICE);

    let offer = a.hold(BOB).unwrap().unwrap().offer().unwrap();
    let mut answer = b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    let f_r = answer.fresh().unwrap();
    let (r_attempt, proof_r) = answer.answer(offer.fresh(), &X, REST).unwrap();
    let (i_attempt, proof_i) = offer.open(&f_r, &X, REST).unwrap();
    assert!(matches!(
        i_attempt.settle(&proof_r),
        Ok(Settled::Done { .. })
    ));
    switches.fail_writes.store(true, Ordering::SeqCst);
    assert!(matches!(
        r_attempt.settle(&proof_i),
        Err(LinkSlotError::WriteFailed { .. })
    ));
    assert_eq!(stored(b_dir.path(), ALICE), before);
    let report = b.slot_report(ALICE).unwrap();
    assert!(!report.held);
    assert_eq!(report.proven, Some(false));

    let half = b.trade_begin().unwrap();
    assert!(matches!(
        b.trade_complete("carol", half, &[7; 32]),
        Err(LinkSlotError::WriteFailed { .. })
    ));
    assert!(!b.has_slot("carol").unwrap());

    switches.fail_writes.store(false, Ordering::SeqCst);
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()).keys, "agree");
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);
}

/// FSD-009 §5.2, §5.5: on storage that does not keep the promise, an empty
/// store opens and refuses to trade, and a store that holds slots refuses to
/// open.
#[test]
fn storage_that_does_not_keep_the_promise() {
    let switches = Arc::new(Switches {
        not_durable: AtomicBool::new(true),
        ..Switches::default()
    });
    let empty = TempDir::new().unwrap();
    let s =
        LinkSlots::open_with_storage(ALIAS, empty.path(), ALICE, flaky(empty.path(), &switches))
            .unwrap();
    assert!(!s.report().unwrap().durable);
    assert_eq!(s.trade_begin().err(), Some(LinkSlotError::NotDurable));
    drop(s);

    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    assert_eq!(
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), ALICE, flaky(a_dir.path(), &switches))
            .err(),
        Some(OpenRefused::NotDurable)
    );

    // The same through the probe: a directory whose flush is refused.
    fault::arm_every(Point::FlushDir, Kind::Fail);
    let refused =
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), ALICE, software(a_dir.path())).err();
    let opened = LinkSlots::open_with_storage(ALIAS, empty.path(), ALICE, software(empty.path()))
        .map(|s| s.report().unwrap().durable);
    fault::disarm();
    assert_eq!(refused, Some(OpenRefused::NotDurable));
    assert_eq!(opened, Ok(false));
    assert!(no_leftovers(a_dir.path()));
    // And with the promise kept, it opens.
    assert!(open(a_dir.path(), ALICE).has_slot(BOB).unwrap());
}

// ------------------------------------------------------------ the store's lock

#[test]
fn a_second_open_of_the_directory_is_refused() {
    let p = traded();
    assert_eq!(
        LinkSlots::open_with_storage(ALIAS, p.a_dir.path(), ALICE, software(p.a_dir.path())).err(),
        Some(OpenRefused::Locked)
    );
    // The lock is the directory's: another alias in it is refused too.
    assert_eq!(
        LinkSlots::open("other", p.a_dir.path(), ALICE).err(),
        Some(OpenRefused::Locked)
    );
    assert_eq!(
        LinkSlots::remove_store(ALIAS, p.a_dir.path()),
        Err(LinkSlotError::Locked)
    );
    let Pair { a, a_dir, .. } = p;
    // The lock outlives the store while a hold is out.
    let hold = a.hold(BOB).unwrap().unwrap();
    drop(a);
    assert_eq!(
        LinkSlots::remove_store(ALIAS, a_dir.path()),
        Err(LinkSlotError::Locked)
    );
    drop(hold);
    assert!(open(a_dir.path(), ALICE).has_slot(BOB).unwrap());
}

// --------------------------------------------------------------- open's rules

#[test]
fn an_absent_directory_opens_empty() {
    let base = TempDir::new().unwrap();
    let dir = base.path().join("a").join("slots");
    let s = LinkSlots::open(ALIAS, &dir, ALICE).unwrap();
    assert!(dir.is_dir());
    assert_eq!(
        s.report().unwrap(),
        StoreReport {
            hardware_backed: false,
            durable: true,
            slots: 0,
            local_name_recorded: false,
        }
    );
}

#[test]
fn a_store_opened_under_another_name_refuses() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    assert_eq!(
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), "alice2", software(a_dir.path())).err(),
        Some(OpenRefused::LocalNameChanged)
    );
    assert!(open(a_dir.path(), ALICE).has_slot(BOB).unwrap());
    // An empty store records no name until its first trade.
    let empty = TempDir::new().unwrap();
    drop(open(empty.path(), ALICE));
    drop(open(empty.path(), "alice2"));
}

/// FSD-009 §5.8: `remove_store` needs no open store, so it is the way out of
/// a store that refuses to open.
#[test]
fn remove_store_on_a_store_that_refuses_to_open() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    assert_eq!(
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), "carol", software(a_dir.path())).err(),
        Some(OpenRefused::LocalNameChanged)
    );
    assert_eq!(
        LinkSlots::remove_store(ALIAS, a_dir.path()),
        Ok(StoreRemoved { flushed: FLUSHES })
    );
    // The tier's master key and the lock file stay; nothing of the store.
    assert_eq!(file_names(a_dir.path()), tier_files_only());
    let c = open(a_dir.path(), "carol");
    assert_eq!(c.report().unwrap().slots, 0);
    assert!(!c.report().unwrap().local_name_recorded);
    drop(c);
    // Again, and on a directory that is not there: nothing to do.
    assert_eq!(
        LinkSlots::remove_store(ALIAS, a_dir.path()),
        Ok(StoreRemoved { flushed: FLUSHES })
    );
    assert_eq!(
        LinkSlots::remove_store(ALIAS, a_dir.path().join("absent")),
        Ok(StoreRemoved { flushed: true })
    );
}

/// What a store's directory holds after `remove_store`: the lock file and
/// the software tier's master key.
fn tier_files_only() -> Vec<String> {
    vec![LOCK_FILE.to_string(), format!("{ALIAS}.master.key")]
}

/// `remove_store` acts on storage whose directory flush is refused: the
/// store `open` refuses as `NotDurable`, and an empty store on such storage.
/// It goes on past the refused flush and removes the name too; every file is
/// gone, `flushed` is `false`, and a second call is `Ok` as well.
#[test]
fn remove_store_where_the_directory_flush_is_refused() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    fault::arm_every(Point::FlushDir, Kind::Fail);
    let refused =
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), ALICE, software(a_dir.path())).err();
    fault::disarm();
    assert_eq!(refused, Some(OpenRefused::NotDurable));

    let empty = TempDir::new().unwrap();
    drop(open(empty.path(), ALICE));

    fault::arm_every(Point::RemovalFlush, Kind::Fail);
    let first = LinkSlots::remove_store(ALIAS, a_dir.path());
    let left = file_names(a_dir.path());
    let second = LinkSlots::remove_store(ALIAS, a_dir.path());
    let of_empty = LinkSlots::remove_store(ALIAS, empty.path());
    fault::disarm();
    assert_eq!(first, Ok(StoreRemoved { flushed: false }));
    assert_eq!(left, tier_files_only());
    assert_eq!(second, Ok(StoreRemoved { flushed: false }));
    assert_eq!(of_empty, Ok(StoreRemoved { flushed: false }));

    // The flush back: the removal is flushed, and the store opens empty under
    // any name.
    assert_eq!(
        LinkSlots::remove_store(ALIAS, a_dir.path()),
        Ok(StoreRemoved { flushed: FLUSHES })
    );
    let c = open(a_dir.path(), "carol");
    assert_eq!(c.report().unwrap().slots, 0);
    assert!(!c.report().unwrap().local_name_recorded);
}

/// An open store whose removal flush is refused after `open`: the slot is
/// gone from the store all the same, `flushed` is `false`, and a second
/// `remove` is `Ok` and finds no slot. A file `remove` cannot delete stays an
/// error and leaves the slot in the store.
#[test]
fn remove_where_the_directory_flush_is_refused_after_open() {
    let p = traded();
    fault::arm_every(Point::RemovalFlush, Kind::Fail);
    let first = p.a.remove(BOB);
    let still = p.a.has_slot(BOB);
    let second = p.a.remove(BOB);
    fault::disarm();
    assert_eq!(
        first,
        Ok(SlotRemoved {
            existed: true,
            flushed: false,
        })
    );
    assert_eq!(still, Ok(false));
    assert_eq!(
        second,
        Ok(SlotRemoved {
            existed: false,
            flushed: false,
        })
    );
    assert!(!blob_path(p.a_dir.path(), BOB).exists());
    assert!(p.a.hold(BOB).unwrap().is_none());
    assert_eq!(p.a.report().unwrap().slots, 0);
    // With the flush back, the next call flushes.
    assert_eq!(p.a.remove(BOB), Ok(NO_SLOT));
    // A new trade after the removal.
    assert_eq!(p.b.remove(ALICE), Ok(REMOVED));
    trade(&p.a, ALICE, &p.b, BOB);
    assert_eq!(handshake(&p.a, ALICE, &p.b, BOB, Lose::default()), IN_STEP);

    // A file that cannot be deleted: an error, and the slot stays.
    let stuck = p.a_dir.path().join(format!(
        "{ALIAS}.{}.blob.superseded-pre-v8",
        slot_name(BOB).unwrap()
    ));
    std::fs::create_dir(&stuck).unwrap();
    let r = p.a.remove(BOB);
    assert!(matches!(r, Err(LinkSlotError::Storage { .. })), "{r:?}");
    assert!(p.a.has_slot(BOB).unwrap());
    std::fs::remove_dir(&stuck).unwrap();
    assert_eq!(p.a.remove(BOB), Ok(REMOVED));
    assert!(!p.a.has_slot(BOB).unwrap());
}

/// A file `remove_store` cannot delete stays an error, and the name stays
/// with it: the store still holds slots and refuses as before.
#[test]
fn remove_store_stops_at_a_slot_it_cannot_delete() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    // A directory under a slot's file name is not deleted as a file.
    let stuck = a_dir
        .path()
        .join(format!("{ALIAS}.{}.blob", slot_name("carol").unwrap()));
    std::fs::create_dir(&stuck).unwrap();
    let r = LinkSlots::remove_store(ALIAS, a_dir.path());
    assert!(matches!(r, Err(LinkSlotError::Storage { .. })), "{r:?}");
    assert!(a_dir
        .path()
        .join(format!("{ALIAS}.{LOCAL_NAME_ID}.blob"))
        .exists());
    assert_eq!(
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), "carol", software(a_dir.path())).err(),
        Some(OpenRefused::LocalNameChanged)
    );
    std::fs::remove_dir(&stuck).unwrap();
    assert_eq!(
        LinkSlots::remove_store(ALIAS, a_dir.path()),
        Ok(StoreRemoved { flushed: FLUSHES })
    );
    assert_eq!(file_names(a_dir.path()), tier_files_only());
}

#[test]
fn a_store_with_slots_and_no_name_refuses() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    std::fs::remove_file(a_dir.path().join(format!("{ALIAS}.{LOCAL_NAME_ID}.blob"))).unwrap();
    assert_eq!(
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), ALICE, software(a_dir.path())).err(),
        Some(OpenRefused::NameMissing)
    );
}

#[test]
fn a_name_that_cannot_be_read_refuses() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    std::fs::write(
        a_dir.path().join(format!("{ALIAS}.{LOCAL_NAME_ID}.blob")),
        [0u8; 60],
    )
    .unwrap();
    assert!(matches!(
        LinkSlots::open_with_storage(ALIAS, a_dir.path(), ALICE, software(a_dir.path())).err(),
        Some(OpenRefused::NameUnreadable { .. })
    ));
}

#[cfg(unix)]
#[test]
fn a_directory_that_cannot_be_listed_refuses() {
    use std::os::unix::fs::PermissionsExt;
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    let storage = software(a_dir.path());
    let set = |mode| {
        std::fs::set_permissions(a_dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set(0o300);
    let listable = std::fs::read_dir(a_dir.path()).is_ok();
    let r = LinkSlots::open_with_storage(ALIAS, a_dir.path(), ALICE, storage).err();
    // A limit of this cut: what it cannot list, remove_store cannot find.
    let removed = LinkSlots::remove_store(ALIAS, a_dir.path());
    set(0o700);
    if listable {
        // Run with a capability that reads any directory: nothing to show.
        return;
    }
    assert!(matches!(r, Some(OpenRefused::Unlistable { .. })), "{r:?}");
    assert!(
        matches!(removed, Err(LinkSlotError::Storage { .. })),
        "{removed:?}"
    );
    assert!(open(a_dir.path(), ALICE).has_slot(BOB).unwrap());
}

/// A temporary file a stopped write left is never a state; it is removed at
/// open. A slot file under any other suffix is a slot that may be there.
#[test]
fn leftovers_and_other_copies() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    let carol = slot_name("carol").unwrap();
    std::fs::write(a_dir.path().join(format!("{ALIAS}.{carol}.blob.tmp")), b"x").unwrap();
    std::fs::write(
        a_dir
            .path()
            .join(format!("{}{}", durable::PROBE_PREFIX, "1-0")),
        b"x",
    )
    .unwrap();
    let dave = slot_name("dave").unwrap();
    std::fs::write(
        a_dir
            .path()
            .join(format!("{ALIAS}.{dave}.blob.superseded-pre-v8")),
        b"x",
    )
    .unwrap();
    let a = open(a_dir.path(), ALICE);
    assert!(no_leftovers(a_dir.path()));
    assert!(!a.has_slot("carol").unwrap());
    assert!(a.has_slot("dave").unwrap());
    assert_eq!(
        a.hold("dave").err(),
        Some(LinkSlotError::Refused(SlotRefusal::Unreadable))
    );
    assert_eq!(a.remove("dave"), Ok(REMOVED));
    assert!(!a.has_slot("dave").unwrap());
    assert_eq!(a.report().unwrap().slots, 1);
}

// ------------------------------------------------------------- refused slots

fn vectors() -> serde_json::Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../ciris-crypto/tests/vectors/link/link_session_v1.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Every load refusal of the known-answer file, stored in a slot, is
/// reported as that refusal and never as absent; sessions with that peer are
/// refused; removal is the way out.
#[test]
fn a_refused_state_is_reported_never_absent() {
    let v = vectors();
    let cases = v["load_refusals"].as_array().unwrap();
    assert_eq!(cases.len(), 43);
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    let raw = SoftwareSecureBlobStorage::new(ALIAS, a_dir.path()).unwrap();
    let id = slot_name(BOB).unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let state = hex::decode(case["state"].as_str().unwrap()).unwrap();
        let want = match case["expect"].as_str().unwrap() {
            "damaged" => SlotRefusal::Damaged,
            "malformed" => SlotRefusal::Malformed,
            "unsupported" => SlotRefusal::Unsupported,
            other => panic!("{other}"),
        };
        raw.store_durable(&id, &state).unwrap();
        let a = open(a_dir.path(), ALICE);
        assert_eq!(
            a.hold(BOB).err(),
            Some(LinkSlotError::Refused(want)),
            "{name}"
        );
        assert_eq!(
            a.hold_to_answer(BOB).err(),
            Some(LinkSlotError::Refused(want)),
            "{name}"
        );
        assert!(a.has_slot(BOB).unwrap(), "{name}");
        assert_eq!(
            a.slot_report(BOB).unwrap(),
            SlotReport {
                exists: true,
                proven: None,
                strong: None,
                held: false,
                load_refused: Some(want),
            },
            "{name}"
        );
        let half = a.trade_begin().unwrap();
        assert_eq!(
            a.trade_complete(BOB, half, &[7; 32]),
            Err(LinkSlotError::SlotExists),
            "{name}"
        );
    }
    let a = open(a_dir.path(), ALICE);
    assert_eq!(a.remove(BOB), Ok(REMOVED));
    assert!(!a.has_slot(BOB).unwrap());
    assert!(a.hold(BOB).unwrap().is_none());
}

/// A slot whose file cannot be read or unsealed is `Unreadable`, never
/// absent.
#[test]
fn an_unreadable_slot_is_reported() {
    // Ciphertext that does not open.
    let p = traded();
    std::fs::write(blob_path(p.b_dir.path(), ALICE), [0x33; 90]).unwrap();
    let Pair { a, b, a_dir, b_dir } = p;
    drop(b);
    let b = open(b_dir.path(), BOB);
    assert_eq!(
        b.hold_to_answer(ALICE).err(),
        Some(LinkSlotError::Refused(SlotRefusal::Unreadable))
    );
    assert_eq!(
        b.slot_report(ALICE).unwrap().load_refused,
        Some(SlotRefusal::Unreadable)
    );
    // Removal at both ends and a new trade.
    assert_eq!(b.remove(ALICE), Ok(REMOVED));
    assert_eq!(a.remove(BOB), Ok(REMOVED));
    trade(&a, ALICE, &b, BOB);
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);
    drop((a, b, a_dir));

    // A directory where the file should be.
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    let path = blob_path(a_dir.path(), BOB);
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let a = open(a_dir.path(), ALICE);
    assert_eq!(
        a.hold(BOB).err(),
        Some(LinkSlotError::Refused(SlotRefusal::Unreadable))
    );
    drop(a);
    std::fs::remove_dir(&path).unwrap();

    // A file listed at open and gone before its first hold.
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    let a = open(a_dir.path(), ALICE);
    std::fs::remove_file(blob_path(a_dir.path(), BOB)).unwrap();
    assert_eq!(
        a.hold(BOB).err(),
        Some(LinkSlotError::Refused(SlotRefusal::Unreadable))
    );
    assert!(a.has_slot(BOB).unwrap());
}

// ------------------------------------------------------ the blind read's finds

/// One directory holds one store: the slots or the name of another alias,
/// or of this alias in another case, refuse `open` and `remove_store`, and
/// nothing is removed. Another alias's tier files alone (a master key) are no
/// store.
#[test]
fn a_directory_holds_one_store() {
    let p = traded();
    let Pair { a, a_dir, .. } = p;
    drop(a);
    let slot_file = blob_path(a_dir.path(), BOB);
    for other in ["link2", "LINK", "Link"] {
        let before = file_names(a_dir.path());
        assert_eq!(
            LinkSlots::open(other, a_dir.path(), ALICE).err(),
            Some(OpenRefused::ForeignStore),
            "{other}"
        );
        // Refused before any tier is opened in the directory.
        assert_eq!(file_names(a_dir.path()), before, "{other}");
        assert_eq!(
            LinkSlots::remove_store(other, a_dir.path()),
            Err(LinkSlotError::ForeignStore),
            "{other}"
        );
        assert!(slot_file.exists(), "{other}");
    }
    assert!(open(a_dir.path(), ALICE).has_slot(BOB).unwrap());

    // Files of another store in this store's directory: a name, a slot, and
    // this alias's slot in another case. (None is the name of a file there
    // in another case: on a filesystem that ignores case it would be that
    // file.)
    let hex = slot_name("carol").unwrap();
    for foreign in [
        "other.local_name.blob".to_string(),
        format!("other.{hex}.enc"),
        format!("{ALIAS}.{}.blob", hex.to_uppercase()),
        format!("{}.{hex}.blob", ALIAS.to_uppercase()),
    ] {
        let path = a_dir.path().join(&foreign);
        std::fs::write(&path, b"x").unwrap();
        assert_eq!(
            LinkSlots::open_with_storage(ALIAS, a_dir.path(), ALICE, software(a_dir.path())).err(),
            Some(OpenRefused::ForeignStore),
            "{foreign}"
        );
        assert_eq!(
            LinkSlots::remove_store(ALIAS, a_dir.path()),
            Err(LinkSlotError::ForeignStore),
            "{foreign}"
        );
        assert!(slot_file.exists(), "{foreign}");
        std::fs::remove_file(&path).unwrap();
    }

    // Another alias's tier file, and files of no store, are not a store.
    std::fs::write(a_dir.path().join("link2.master.key"), b"x").unwrap();
    std::fs::write(a_dir.path().join("notes.txt"), b"x").unwrap();
    assert!(open(a_dir.path(), ALICE).has_slot(BOB).unwrap());
    let empty = TempDir::new().unwrap();
    std::fs::write(empty.path().join("link2.master.key"), b"x").unwrap();
    assert_eq!(open(empty.path(), ALICE).report().unwrap().slots, 0);
    // This alias's name in another case.
    let other = TempDir::new().unwrap();
    std::fs::write(other.path().join(format!("{ALIAS}.LOCAL_NAME.blob")), b"x").unwrap();
    assert_eq!(
        LinkSlots::open(ALIAS, other.path(), ALICE).err(),
        Some(OpenRefused::ForeignStore)
    );
}

/// The store's directory is resolved once, at `open`: a link on its path
/// retargeted later moves no write, no listing and no removal away from the
/// lock. (A relative path and a change of the working directory are
/// `tests/link_slot_processes.rs`'s, since the working directory is the
/// process's.)
#[cfg(unix)]
#[test]
fn a_link_on_the_path_is_read_once() {
    let base = TempDir::new().unwrap();
    let (home, elsewhere) = (base.path().join("home"), base.path().join("elsewhere"));
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(&elsewhere).unwrap();
    let link = base.path().join("slots");
    std::os::unix::fs::symlink(&home, &link).unwrap();
    // The sealed bytes of the slot's file, whatever the tier's suffix.
    let slot_bytes = |dir: &Path| -> Option<Vec<u8>> {
        let prefix = format!("{ALIAS}.{}.", slot_name(BOB).unwrap());
        file_names(dir)
            .into_iter()
            .find(|n| n.starts_with(&prefix))
            .map(|n| std::fs::read(dir.join(n)).unwrap())
    };
    let a = LinkSlots::open(ALIAS, &link, ALICE).unwrap();
    let b_dir = TempDir::new().unwrap();
    let b = open(b_dir.path(), BOB);
    trade(&a, ALICE, &b, BOB);
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);
    let first = slot_bytes(&home).unwrap();

    // Retarget the link while the store is open.
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &link).unwrap();
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);
    assert_ne!(slot_bytes(&home).unwrap(), first);
    assert!(file_names(&elsewhere).is_empty());
    // The directory the link now names is not the store, and not locked.
    let other = LinkSlots::open(ALIAS, &link, "carol").unwrap();
    assert_eq!(other.report().unwrap().slots, 0);
    drop(other);
    // The store's own directory is.
    assert_eq!(
        LinkSlots::open(ALIAS, &home, ALICE).err(),
        Some(OpenRefused::Locked)
    );
    assert_eq!(a.remove(BOB), Ok(REMOVED));
    assert!(slot_bytes(&home).is_none());
}

/// FSD-009 §5.2, §6.2: `open` creates every absent level of the store's
/// path, and the first trade flushes the parent of each level it created,
/// deepest first, before the name and the slot are written. A later trade
/// flushes only the store's directory. (Windows flushes no directory.)
#[cfg(unix)]
#[test]
fn the_first_trade_flushes_each_level_open_created() {
    let base = TempDir::new().unwrap();
    let canonical_base = std::fs::canonicalize(base.path()).unwrap();
    let new = canonical_base.join("new");
    let slots = new.join("slots");
    let a = LinkSlots::open(ALIAS, base.path().join("new").join("slots"), ALICE).unwrap();
    let half = a.trade_begin().unwrap();
    fault::record_dir_flushes();
    let r = a.trade_complete(BOB, half, &[0x5a; 32]);
    let flushed = fault::flushed_dirs();
    assert_eq!(
        r,
        Ok(Traded {
            directories_flushed: true
        })
    );
    assert_eq!(
        flushed[..2],
        [new.clone(), canonical_base.clone()],
        "{flushed:?}"
    );
    assert!(flushed.len() > 2, "{flushed:?}");
    assert!(flushed[2..].iter().all(|d| *d == slots), "{flushed:?}");

    let half = a.trade_begin().unwrap();
    fault::record_dir_flushes();
    a.trade_complete("carol", half, &[0x5b; 32]).unwrap();
    let flushed = fault::flushed_dirs();
    assert!(!flushed.is_empty());
    assert!(flushed.iter().all(|d| *d == slots), "{flushed:?}");

    // A directory that was there: its parent alone, then the directory.
    let there = TempDir::new().unwrap();
    let canonical = std::fs::canonicalize(there.path()).unwrap();
    let s = LinkSlots::open(ALIAS, there.path(), ALICE).unwrap();
    let half = s.trade_begin().unwrap();
    fault::record_dir_flushes();
    s.trade_complete(BOB, half, &[0x5a; 32]).unwrap();
    let flushed = fault::flushed_dirs();
    assert_eq!(flushed[0], canonical.parent().unwrap(), "{flushed:?}");
    assert!(flushed[1..].iter().all(|d| *d == canonical), "{flushed:?}");
}

/// Caller rule 2: no answered offer is forgotten inside the window. With
/// `MAX_ANSWERS_REMEMBERED` answers inside it, the slot refuses new answers
/// (liveness), still knows the first, and answers again once the window has
/// passed. Its own offers are not refused.
#[test]
fn the_answered_memory_refuses_when_full_inside_its_window() {
    let p = traded();
    let (a, b) = (&p.a, &p.b);
    let answer_once = |f: &[u8]| -> Result<(), LinkSlotError> {
        let mut h = b.hold_to_answer(ALICE)?.into_slot().expect("a slot");
        h.fresh()?;
        let (attempt, _) = h.answer(f, &X, REST)?;
        match attempt.settle(&[0xee; 32])? {
            Settled::Wait(attempt) => drop(attempt),
            other => panic!("{}", outcome(&other)),
        }
        Ok(())
    };
    let first = [0x42_u8; 32];
    let started = std::time::Instant::now();
    answer_once(&first).unwrap();
    assert_eq!(answer_once(&first), Err(LinkSlotError::AlreadyAnswered));
    for i in 1..u32::try_from(MAX_ANSWERS_REMEMBERED).unwrap() {
        let mut f = [0x01_u8; 32];
        f[..4].copy_from_slice(&i.to_be_bytes());
        answer_once(&f).unwrap();
    }
    assert!(started.elapsed() < DEFAULT_ANSWER_MEMORY);
    assert_eq!(
        answer_once(&[0x02; 32]),
        Err(LinkSlotError::AnswerMemoryFull)
    );
    assert_eq!(answer_once(&first), Err(LinkSlotError::AlreadyAnswered));
    assert_eq!(LinkSlotError::AnswerMemoryFull.code(), "answer_memory_full");
    // The slot is unchanged, and its own offers run.
    assert_eq!(handshake(b, BOB, a, ALICE, Lose::default()), IN_STEP);
    // Once the window has passed, it answers again.
    b.set_answer_memory(Duration::from_millis(1));
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(handshake(a, ALICE, b, BOB, Lose::default()), IN_STEP);
    answer_once(&first).unwrap();
}

/// A read that fails is read again at the next hold or report; a state that
/// was read and refused stays refused.
#[cfg(unix)]
#[test]
fn a_read_that_fails_is_read_again() {
    use std::os::unix::fs::PermissionsExt;
    let p = traded();
    let Pair { a, b, a_dir, .. } = p;
    drop(a);
    let file = blob_path(a_dir.path(), BOB);
    let a = open(a_dir.path(), ALICE);
    let mode = |m| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    if std::fs::read(&file).is_ok() {
        // Run with a capability that reads any file: nothing to show.
        mode(0o600);
        return;
    }
    let held = a.hold(BOB).err();
    let reported = a.slot_report(BOB).unwrap().load_refused;
    mode(0o600);
    assert_eq!(held, Some(LinkSlotError::Refused(SlotRefusal::Unreadable)));
    assert_eq!(reported, Some(SlotRefusal::Unreadable));
    // Readable again: the report reads it, and the session is in step.
    assert_eq!(a.slot_report(BOB).unwrap().load_refused, None);
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);

    // A state read and refused: putting the good bytes back changes nothing
    // until the store is opened again.
    let good = std::fs::read(&file).unwrap();
    drop(a);
    let raw = SoftwareSecureBlobStorage::new(ALIAS, a_dir.path()).unwrap();
    raw.store_durable(&slot_name(BOB).unwrap(), &[0_u8; 78])
        .unwrap();
    let a = open(a_dir.path(), ALICE);
    let Some(LinkSlotError::Refused(refusal)) = a.hold(BOB).err() else {
        panic!("refused")
    };
    assert_ne!(refusal, SlotRefusal::Unreadable);
    std::fs::write(&file, &good).unwrap();
    assert_eq!(a.hold(BOB).err(), Some(LinkSlotError::Refused(refusal)));
    assert_eq!(a.slot_report(BOB).unwrap().load_refused, Some(refusal));
    drop(a);
    let a = open(a_dir.path(), ALICE);
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);
}

/// A write that failed only at the directory's flush, after its rename,
/// leaves the finished state: that end finished, and the next session is in
/// step. A write that failed before its rename leaves the state before, and
/// the next session repairs it.
#[test]
fn a_refused_directory_flush_leaves_an_end_that_finished() {
    for at in [Point::Rename, Point::FlushDir] {
        let p = traded();
        let (a, b) = (&p.a, &p.b);
        let before = stored(p.b_dir.path(), ALICE);
        let offer = a.hold(BOB).unwrap().unwrap().offer().unwrap();
        let mut answer = b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
        let f_r = answer.fresh().unwrap();
        let (r_attempt, proof_r) = answer.answer(offer.fresh(), &X, REST).unwrap();
        let (i_attempt, proof_i) = offer.open(&f_r, &X, REST).unwrap();
        assert!(matches!(
            i_attempt.settle(&proof_r),
            Ok(Settled::Done { .. })
        ));
        fault::arm(at, Kind::Fail);
        let r = r_attempt.settle(&proof_i);
        fault::disarm();
        assert!(
            matches!(r, Err(LinkSlotError::WriteFailed { .. })),
            "{at:?}"
        );
        let on_disk = stored(p.b_dir.path(), ALICE);
        let next = handshake(a, ALICE, b, BOB, Lose::default());
        if at == Point::FlushDir {
            assert_ne!(on_disk, before);
            assert_eq!(next, IN_STEP, "{at:?}");
        } else {
            assert_eq!(on_disk, before);
            assert_eq!(
                next,
                Run {
                    step3: "wait",
                    step4: "moved",
                    step5: "done",
                    keys: "agree",
                },
                "{at:?}"
            );
        }
    }
}

// ------------------------------------------------------------------- misc

/// `Debug` prints no name, no fresh bytes, no key and no state.
#[test]
fn debug_prints_nothing_secret() {
    let p = traded();
    let offer = p.a.hold(BOB).unwrap().unwrap().offer().unwrap();
    let fresh_hex = hex::encode(offer.fresh());
    let mut answer = p.b.hold_to_answer(ALICE).unwrap().into_slot().unwrap();
    assert_eq!(format!("{answer:?}"), "AnswerHold { .. }");
    assert_eq!(format!("{offer:?}"), "LinkOffer { .. }");
    let f_r = answer.fresh().unwrap();
    let (r_attempt, proof_r) = answer.answer(offer.fresh(), &X, REST).unwrap();
    let (i_attempt, proof_i) = offer.open(&f_r, &X, REST).unwrap();
    assert_eq!(
        format!("{i_attempt:?}"),
        "LinkAttempt { role: Initiator, .. }"
    );
    let settled = i_attempt.settle(&proof_r).unwrap();
    let Settled::Done { key } = &settled else {
        panic!("in step")
    };
    let key_hex = hex::encode(key.as_bytes());
    let state_hex = hex::encode(stored(p.a_dir.path(), BOB));
    let all = format!(
        "{:?} {:?} {settled:?} {r_attempt:?} {:?} {:?}",
        p.a,
        p.b,
        p.a.report().unwrap(),
        p.a.slot_report(BOB).unwrap()
    );
    for secret in [&fresh_hex, &key_hex, &state_hex, &hex::encode(f_r)] {
        assert!(!all.contains(secret.as_str()), "{all}");
        // Neither half of it either.
        assert!(!all.contains(&secret[..32]), "{all}");
    }
    assert!(!all.contains(ALICE) && !all.contains(BOB), "{all}");
    let busy = p.b.hold(ALICE).err();
    assert_eq!(format!("{busy:?}"), "Some(Busy)");
    drop((settled, r_attempt, proof_i));
    let hold = p.a.hold(BOB).unwrap().unwrap();
    assert_eq!(format!("{hold:?}"), "Hold { .. }");
}

/// A trade and a session through `open`, on the storage the platform factory
/// selects here.
#[test]
fn a_trade_and_a_session_through_the_platform_storage() {
    let (a_base, b_base) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (a_dir, b_dir) = (a_base.path().join("slots"), b_base.path().join("slots"));
    let a = LinkSlots::open(ALIAS, &a_dir, ALICE).unwrap();
    let b = LinkSlots::open(ALIAS, &b_dir, BOB).unwrap();
    assert!(a.report().unwrap().durable);
    trade(&a, ALICE, &b, BOB);
    assert_eq!(handshake(&a, ALICE, &b, BOB, Lose::default()), IN_STEP);
    drop((a, b));
    let a = LinkSlots::open(ALIAS, &a_dir, ALICE).unwrap();
    let b = LinkSlots::open(ALIAS, &b_dir, BOB).unwrap();
    assert_eq!(handshake(&b, BOB, &a, ALICE, Lose::default()), IN_STEP);
    assert_eq!(
        LinkSlots::open(ALIAS, &a_dir, ALICE).err(),
        Some(OpenRefused::Locked)
    );
}

#[test]
fn holds_cross_threads() {
    fn send<T: Send>(_: &T) {}
    fn sync<T: Sync>(_: &T) {}
    let p = traded();
    sync(&p.a);
    send(&p.a);
    let hold = p.a.hold(BOB).unwrap().unwrap();
    send(&hold);
    let offer = std::thread::spawn(move || hold.offer().unwrap())
        .join()
        .unwrap();
    send(&offer);
    drop(offer);
    assert_eq!(handshake(&p.a, ALICE, &p.b, BOB, Lose::default()), IN_STEP);
}
