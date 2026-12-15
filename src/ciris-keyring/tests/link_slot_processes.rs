//! The slot's tests that start a second process (FSD-009 §5.4, §10), in a
//! test binary of their own.
//!
//! A child forked from a test process holds a copy of every open file
//! description until it execs, the store's lock among them, so a child
//! forked while another test drops a store and opens it again makes that
//! open `Locked`. The keyring's unit tests drop and reopen stores and fork
//! nothing; here, each test that forks takes `SERIAL` for its whole length,
//! so no fork overlaps a drop and reopen of another test.
//!
//! Each test and its child use an alias of their own. On Apple the
//! platform tier keeps one keychain wrapper key per alias, made by the first
//! program to use it; another program that reaches for it is asked for the
//! keychain's permission, which a headless runner never gives. An alias the
//! unit tests or another test here also used would so wait for ever.
#![cfg(feature = "link")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};

use ciris_keyring::link_slot::{slot_name, LinkSlotError, LinkSlots, OpenRefused, Settled};
use tempfile::TempDir;

/// The alias of [`a_second_process_is_refused`] and its child.
const ALIAS_HELD: &str = "link-held";
/// The alias of [`a_relative_directory_is_read_once`]'s child.
const ALIAS_RELATIVE: &str = "link-relative";
/// The alias of [`a_child_between_fork_and_exec_holds_the_lock_for_that_moment`].
#[cfg(unix)]
const ALIAS_FORK: &str = "link-fork";
const ALICE: &str = "alice";
const BOB: &str = "bob";
const X: [u8; 32] = [0xc0; 32];
const REST: &[u8] = b"caller part";

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

fn open_pair(alias: &str, a_dir: &Path, b_dir: &Path) -> (LinkSlots, LinkSlots) {
    let a = LinkSlots::open(alias, a_dir, ALICE).unwrap();
    let b = LinkSlots::open(alias, b_dir, BOB).unwrap();
    (a, b)
}

/// The trade of FSD-009 §6.4.
fn trade(a: &LinkSlots, a_name: &str, b: &LinkSlots, b_name: &str) {
    let ha = a.trade_begin().unwrap();
    let hb = b.trade_begin().unwrap();
    let (sa, sb) = (*ha.as_bytes(), *hb.as_bytes());
    a.trade_complete(b_name, ha, &sb).unwrap();
    b.trade_complete(a_name, hb, &sa).unwrap();
}

/// One handshake of FSD-009 §4.4 with nothing lost: whether both ends
/// finished in step, under one key.
fn in_step(i: &LinkSlots, i_name: &str, r: &LinkSlots, r_name: &str) -> bool {
    let offer = i.hold(r_name).unwrap().expect("a slot").offer().unwrap();
    let mut answer = r
        .hold_to_answer(i_name)
        .unwrap()
        .into_slot()
        .expect("a slot");
    let f_r = answer.fresh().unwrap();
    let (r_attempt, proof_r) = answer.answer(offer.fresh(), &X, REST).unwrap();
    let (i_attempt, proof_i) = offer.open(&f_r, &X, REST).unwrap();
    let Settled::Done { key: i_key } = i_attempt.settle(&proof_r).unwrap() else {
        return false;
    };
    let Settled::Done { key: r_key } = r_attempt.settle(&proof_i).unwrap() else {
        return false;
    };
    i_key.as_bytes() == r_key.as_bytes()
}

/// The sealed bytes of the slot for `peer` in `dir`, whatever the tier's
/// suffix.
fn slot_bytes(alias: &str, dir: &Path, peer: &str) -> Option<Vec<u8>> {
    let prefix = format!("{alias}.{}.", slot_name(peer).unwrap());
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with(&prefix))
        .map(|n| std::fs::read(dir.join(n)).unwrap())
}

/// Run this binary's test `child` alone in a second process, with `var` set
/// to `dir`. Returns its standard output, once it has passed.
fn run_child(child: &str, var: &str, dir: &Path) -> String {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", child, "--nocapture", "--test-threads=1"])
        .env(var, dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("child: done"), "{stdout}");
    stdout
}

// ------------------------------------------------------------ a second process

const HELD_DIR: &str = "CIRIS_LINK_SLOT_HELD_DIR";

/// The second process of [`a_second_process_is_refused`]. Run with no
/// directory named, it does nothing.
#[test]
fn child_opens_a_held_store() {
    let Some(dir) = std::env::var_os(HELD_DIR) else {
        return;
    };
    let dir = PathBuf::from(dir);
    match LinkSlots::open(ALIAS_HELD, &dir, ALICE) {
        Err(OpenRefused::Locked) => println!("child: open refused: locked"),
        Err(e) => println!("child: open refused: {}", e.code()),
        Ok(_) => println!("child: open opened"),
    }
    match LinkSlots::remove_store(ALIAS_HELD, &dir) {
        Err(LinkSlotError::Locked) => println!("child: remove_store refused: locked"),
        other => println!("child: remove_store gave {other:?}"),
    }
    println!("child: done");
}

/// FSD-009 §5.4: a second process is refused, and does not wait.
#[test]
fn a_second_process_is_refused() {
    let _serial = serial();
    let (a_dir, b_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (a, b) = open_pair(ALIAS_HELD, a_dir.path(), b_dir.path());
    trade(&a, ALICE, &b, BOB);
    let stdout = run_child("child_opens_a_held_store", HELD_DIR, a_dir.path());
    assert!(stdout.contains("child: open refused: locked"), "{stdout}");
    assert!(
        stdout.contains("child: remove_store refused: locked"),
        "{stdout}"
    );
    assert!(a.has_slot(BOB).unwrap());
    assert!(in_step(&a, ALICE, &b, BOB));
}

// ---------------------------------------------------- the working directory

const RELATIVE_BASE: &str = "CIRIS_LINK_SLOT_RELATIVE_BASE";

/// The second process of [`a_relative_directory_is_read_once`]: it changes
/// its working directory, which is the whole process's. Run with no base
/// named, it does nothing.
#[test]
fn child_moves_its_working_directory() {
    let Some(base) = std::env::var_os(RELATIVE_BASE) else {
        return;
    };
    let base = PathBuf::from(base);
    let (home, elsewhere, bob) = (base.join("home"), base.join("elsewhere"), base.join("bob"));
    for d in [&home, &elsewhere, &bob] {
        std::fs::create_dir_all(d.join("slots")).unwrap();
    }
    std::env::set_current_dir(&home).unwrap();
    let a = LinkSlots::open(ALIAS_RELATIVE, "slots", ALICE).unwrap();
    let b = LinkSlots::open(ALIAS_RELATIVE, bob.join("slots"), BOB).unwrap();
    trade(&a, ALICE, &b, BOB);
    assert!(in_step(&a, ALICE, &b, BOB));
    let first = slot_bytes(ALIAS_RELATIVE, &home.join("slots"), BOB).unwrap();

    // The working directory moves while the store is open.
    std::env::set_current_dir(&elsewhere).unwrap();
    assert!(in_step(&a, ALICE, &b, BOB));
    // The new state is in the store's directory; nothing is written where
    // the relative path now points.
    assert_ne!(
        slot_bytes(ALIAS_RELATIVE, &home.join("slots"), BOB).unwrap(),
        first
    );
    assert_eq!(
        std::fs::read_dir(elsewhere.join("slots")).unwrap().count(),
        0
    );
    // The store's directory is the one locked.
    assert_eq!(
        LinkSlots::open(ALIAS_RELATIVE, home.join("slots"), "carol").err(),
        Some(OpenRefused::Locked)
    );

    // A restart loads the newest state.
    drop(a);
    std::env::set_current_dir(&home).unwrap();
    let a = LinkSlots::open(ALIAS_RELATIVE, "slots", ALICE).unwrap();
    assert!(in_step(&a, ALICE, &b, BOB));

    // A removal removes the store's file, wherever the process is.
    std::env::set_current_dir(&elsewhere).unwrap();
    let removed = a.remove(BOB).unwrap();
    // Windows flushes no removal.
    assert!(removed.existed, "{removed:?}");
    assert_eq!(removed.flushed, cfg!(unix), "{removed:?}");
    assert!(slot_bytes(ALIAS_RELATIVE, &home.join("slots"), BOB).is_none());
    assert!(!a.has_slot(BOB).unwrap());
    println!("child: done");
}

/// The store's directory is resolved once, at `open`: a relative path is
/// not resolved again when the process changes its working directory, so no
/// write, listing or removal moves away from the lock.
#[test]
fn a_relative_directory_is_read_once() {
    let _serial = serial();
    let base = TempDir::new().unwrap();
    run_child(
        "child_moves_its_working_directory",
        RELATIVE_BASE,
        base.path(),
    );
}

// ------------------------------------------------------- fork without exec

/// A child between fork and exec holds a copy of the lock's file
/// description, so for that moment a store just dropped is still `Locked`
/// to `open` and to `remove_store`; once the child has exec'd, the store
/// opens. (The host forks no child without exec while a store or a hold is
/// alive.)
#[cfg(unix)]
#[test]
fn a_child_between_fork_and_exec_holds_the_lock_for_that_moment() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::time::Duration;

    let _serial = serial();
    let (a_dir, b_dir) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let (a, b) = open_pair(ALIAS_FORK, a_dir.path(), b_dir.path());
    trade(&a, ALICE, &b, BOB);

    // The child says it has forked, then waits for the parent before it
    // execs.
    let (parent_end, child_end) = UnixStream::pair().unwrap();
    for end in [&parent_end, &child_end] {
        end.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    }
    let mut cmd = Command::new("true");
    // SAFETY: between fork and exec the closure writes and reads one byte on
    // a socket it owns: two system calls, no allocation and no lock.
    unsafe {
        cmd.pre_exec(move || {
            let mut byte = [0_u8; 1];
            (&child_end).write_all(b"f")?;
            (&child_end).read_exact(&mut byte)?;
            Ok(())
        });
    }
    let child = std::thread::spawn(move || cmd.status());
    let mut byte = [0_u8; 1];
    (&parent_end).read_exact(&mut byte).unwrap();

    // No store and no hold is out, and the child has not exec'd.
    drop(a);
    let reopened = LinkSlots::open(ALIAS_FORK, a_dir.path(), ALICE).err();
    let removed = LinkSlots::remove_store(ALIAS_FORK, a_dir.path());
    (&parent_end).write_all(b"g").unwrap();
    assert!(child.join().unwrap().unwrap().success());
    assert_eq!(reopened, Some(OpenRefused::Locked));
    assert_eq!(removed, Err(LinkSlotError::Locked));

    // The child has exec'd: the store opens, and holds its slot.
    let a = LinkSlots::open(ALIAS_FORK, a_dir.path(), ALICE).unwrap();
    assert!(in_step(&a, ALICE, &b, BOB));
}
