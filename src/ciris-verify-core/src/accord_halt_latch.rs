//! The constitutional halt latch: what a node does with a verified accord row
//! (CC 4.2.1.1 / 4.2.1.3; FSD-007 §3; CC's halt models are
//! `formal/accord_halt/AccordHaltRow.tla` and `AccordHaltReach.tla` in
//! CIRISConstitution).
//!
//! A `constitutional` halt is an **agent pause**: it stops the effectful acts
//! of AI agents, with their state preserved, and touches nothing else. The
//! latch is read by exactly one thing — the agent's act gate, before every
//! effectful act — which is why "zero data disruption" holds by construction.
//!
//! ## The rules, as transitions
//!
//! Each halt latches, lapses, is confirmed and is resumed by itself, and the
//! node is paused while any one stands. The latch keeps a record of every
//! halt it has been handed, by row id, for as long as the host keeps the
//! latch: a halt never latches twice.
//!
//! | event (verified row)        | no record of the halt it names                          | the halt stands, lone                       | the halt stands, confirmed | the halt lapsed or was resumed |
//! |-----------------------------|---------------------------------------------------------|---------------------------------------------|----------------------------|--------------------------------|
//! | `constitutional` (1 holder) | **pause**, its own fuse at zero; confirmed at once where a confirmation of it is held; **no latch** where a resumption of it is held | nothing (a row held twice) | nothing | nothing (never latches twice) |
//! | `lifecycle:confirmed` (M/N) | kept: it confirms that halt when it latches             | **confirm**, if the fuse has not run        | nothing                    | nothing                        |
//! | `lifecycle:active` (M/N)    | kept: that halt will not latch                          | **resume**                                  | **resume**                 | nothing                        |
//! | elapsed time is counted     | —                                                       | **lapses** once its own fuse has been counted | never lapses             | —                              |
//!
//! So the same rows give the same state in whatever order a node came to
//! hold them, apart from each node's own count of time. A halt behind
//! another is never lost: a stolen sealed row published first, and resumed,
//! leaves a real halt that arrived meanwhile standing with its own time.
//! Halts that stand together run their fuses together, so several rows
//! admitted at once pause a node for one fuse and never their sum.
//!
//! A halt runs the fuse that was in force when it latched
//! (`halt_fuse_secs` of the bundle in force then); a later bundle changes no
//! running fuse.
//!
//! ## The fuse is elapsed time, not a wall-clock deadline
//!
//! CC 4.2.1.1 counts the fuse "from receipt on the node's own clock". The
//! signed `asserted_at` is the signer's to choose, and the wall clock is the
//! operator's to set: setting it forward a day would lapse a real halt at once,
//! and a missed halt is the one unrecoverable failure. So the fuse is a
//! **duration** counted on a monotonic clock that no setting moves:
//!
//! - each latched halt carries `elapsed_ms`, the time this node has counted
//!   since it received the halt; a lone halt lapses when
//!   `elapsed_ms >= halt_fuse_secs × 1000`;
//! - [`crate::accord_halt_latch::HaltLatch::advance`] adds `m − m_prev` between two readings of the same
//!   boot, and **zero** across a boot change or when the clock reads lower than
//!   it did within one boot (reported as a tamper signal): an unaccounted gap
//!   only ever extends a halt;
//! - the latch state (with the checkpoint) is the caller's to persist, as
//!   before; a latch that is lost, or rolled back to an earlier copy, carries
//!   less elapsed time and extends the halt.
//!
//! No rule here reads the wall clock. A halt's signed `asserted_at` and
//! `valid_until` are not read either: a resumption held before the halt it
//! names keeps that halt from latching whenever the halt arrives (CC
//! 4.2.1.3).
//!
//! - **A majority `lifecycle:active` ends the halt it names**, confirmed or
//!   not, so a stolen sealed row (a false halt) need not run its whole fuse.
//!   It ends no other halt.
//! - **A second halt while paused is a halt of its own.** It resets no other
//!   halt's fuse, and it stands after the first has lapsed or been resumed.
//! - **A row held twice changes nothing.** That holds after a lapse and after
//!   a resumption too, so a host may apply every row it holds again.
//!
//! ## A latch stored by an earlier release
//!
//! A latch stored before the latch kept several halts holds at most one, and
//! no record of a halt that lapsed or was resumed. It reads as that one halt
//! with its counted time. A host that takes this latch applies every accord
//! row it holds again: a held halt the latch has no record of latches, once,
//! from zero, unless a held resumption names it. A node that holds an
//! earlier halt row therefore pauses its agents for up to one fuse when it
//! takes this latch, unless it holds a counted resumption that names that
//! row. The old state cannot say whether that halt had run already, and
//! pausing is the safe side.
//!
//! ## Only verified rows reach the latch
//!
//! [`crate::accord_halt_latch::HaltLatch::apply_forward`] takes a
//! [`crate::accord_halt_latch::ForwardRow`], which holds an edition-2 row read
//! by [`crate::edition2::accord_halt`]; its lifecycle rows name the halt by row
//! id. A call site cannot pause or un-pause agents with a row it did not verify
//! against the roster of the bundle in force.
//!
//! ## What stays the caller's
//!
//! Handing the latch every halt that can latch. A halt whose signer no
//! bundle held seats waits at its reader
//! ([`crate::edition2::accord_halt::HaltReading`]) and never reaches the
//! latch; it latches when a bundle that seats the signer is held, not when
//! the row arrived. So a host reads its held, unlatched halts again after
//! every bundle it takes and applies those that now read Valid. A halt left
//! waiting there is a halt lost.
//!
//! The monotonic readings ([`crate::accord_halt_latch::MonotonicReading`]; the host tier's
//! `FuseMeter` reads the platform's), persisting the latch across restarts
//! (it is `Serialize`) and the roster. This module reads no clock.
//!
//! Handing the latch every `constitutional` row held, whatever it shares with
//! another. A halt is known by its row id (CC 4.2.1.1, v1.0-rc26): a
//! `constitutional` row that shares an `invocation_id` or a `nonce` with
//! another row is a halt of its own, and the latch reads neither member. A
//! store never drops, ranks or joins halts by an id or nonce they share. Only
//! a second `notify` or `drill` of the same key, with an id or nonce of its
//! first, is kept and changes nothing (`accord_invocation_replayed`), and that
//! is the store's to note: neither kind reaches the latch.

#[allow(unused_imports)]
use crate::prelude::*;

use serde::{Deserialize, Serialize};

use crate::edition2::accord_halt::{InvocationRow, InvokeKind, LifecycleKind, LifecycleRow};
use crate::edition2::Digest32;

/// `halt_fuse_secs` when the charter does not carry it (CC 5.3.4: the shipped
/// default; the 2026-10-04 genesis charter omits it, and that is not an error).
pub const DEFAULT_HALT_FUSE_SECS: u64 = 86_400;

/// One reading of a monotonic clock: milliseconds since an origin fixed for
/// one boot, and that boot's identity. Two readings count elapsed time only
/// when their `boot` is the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MonotonicReading {
    /// Milliseconds on the boot's monotonic clock.
    pub monotonic_ms: u64,
    /// The boot's identity; every process start counts as a new boot where
    /// the platform gives none.
    #[serde(with = "hex_bytes16")]
    pub boot: [u8; 16],
}

/// Something a reading showed that no honest clock does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FuseSignal {
    /// Within one boot, the clock read lower than at the last checkpoint:
    /// nothing was counted.
    MonotonicRegressed,
}

impl FuseSignal {
    /// The stable token.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Self::MonotonicRegressed => "monotonic_regressed",
        }
    }
}

/// A halt this node latched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatchedHalt {
    /// The halt's `invocation_id`.
    pub halt_id: String,
    /// The halt's row id (its lifecycle rows name it by this).
    pub halt_row: Digest32,
    /// The time this node has counted since it received the halt, in
    /// milliseconds: the fuse.
    pub elapsed_ms: u64,
    /// The wall instant of receipt (POSIX ms), as a report for logs; nothing
    /// decides on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_wall_ms: Option<u64>,
    /// Whether a strict majority confirmed it before the fuse ran out.
    pub confirmed: bool,
}

/// How a halt the latch has a record of stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HaltState {
    /// It stands: the node is paused by it.
    Standing,
    /// Nobody confirmed it before its fuse ran out. It never latches again.
    Lapsed,
    /// A counted resumption named it. It never latches again.
    Resumed,
}

/// The latch's record of one halt ([`HaltLatch::records`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HaltRecord<'a> {
    /// The halt, with its counted time.
    pub halt: &'a LatchedHalt,
    /// How it stands.
    pub state: HaltState,
    /// The fuse in force when it latched, in seconds; `None` for a halt
    /// read from a latch stored before the latch kept it.
    pub fuse_secs: Option<u64>,
    /// The halt's counted time when a confirmation of it was first counted
    /// (zero where the confirmation was held before the halt).
    pub confirmed_at_ms: Option<u64>,
    /// The halt's counted time when a resumption of it was first counted
    /// (zero where the resumption was held before the halt).
    pub resumed_at_ms: Option<u64>,
}

/// What [`HaltLatch::apply_forward`] did with a verified row.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LatchOutcome {
    /// The node is now paused by this halt.
    Paused,
    /// A lone halt is now confirmed and no longer lapses.
    Confirmed,
    /// The named halt is ended. Agents resume from their paused state unless
    /// another halt stands ([`HaltLatch::is_paused`]).
    Resumed,
    /// The row changed nothing the act gate reads. `why` says so in words a
    /// log can carry. A confirmation or a resumption that names a halt the
    /// latch has no record of is kept, and answers here.
    Unchanged {
        /// Why the row changed nothing.
        why: &'static str,
    },
}

/// How a halt ended at this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum End {
    Lapsed,
    Resumed,
}

/// One halt as the latch keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    halt: LatchedHalt,
    /// The fuse in force when it latched, seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fuse_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmed_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended: Option<End>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resumed_at_ms: Option<u64>,
}

impl Kept {
    /// Whether the halt stands, on the time counted so far. A halt read from
    /// an earlier latch carries no fuse of its own and runs `asked`.
    fn stands(&self, asked_fuse_secs: u64) -> bool {
        self.ended.is_none()
            && (self.halt.confirmed
                || self
                    .fuse_ms(asked_fuse_secs)
                    .is_none_or(|f| self.halt.elapsed_ms < f))
    }

    fn fuse_ms(&self, asked_fuse_secs: u64) -> Option<u64> {
        fuse_ms(self.fuse_secs.unwrap_or(asked_fuse_secs))
    }

    fn state(&self, asked_fuse_secs: u64) -> HaltState {
        match self.ended {
            Some(End::Resumed) => HaltState::Resumed,
            Some(End::Lapsed) => HaltState::Lapsed,
            None if self.stands(asked_fuse_secs) => HaltState::Standing,
            None => HaltState::Lapsed,
        }
    }
}

/// The latch as it is stored. `halt` is the one halt of a latch stored
/// before the latch kept several; this release writes it `null` and keeps
/// every halt in `halts`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    #[serde(default)]
    halt: Option<LatchedHalt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    halts: Vec<Kept>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    held_resumptions: BTreeSet<Digest32>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    held_confirmations: BTreeSet<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checkpoint: Option<MonotonicReading>,
}

impl From<Stored> for HaltLatch {
    fn from(s: Stored) -> Self {
        let mut halts = s.halts;
        if let Some(halt) = s.halt {
            if !halts.iter().any(|k| k.halt.halt_row == halt.halt_row) {
                halts.insert(
                    0,
                    Kept {
                        halt,
                        fuse_secs: None,
                        confirmed_at_ms: None,
                        ended: None,
                        resumed_at_ms: None,
                    },
                );
            }
        }
        Self {
            halts,
            held_resumptions: s.held_resumptions,
            held_confirmations: s.held_confirmations,
            checkpoint: s.checkpoint,
        }
    }
}

impl From<HaltLatch> for Stored {
    fn from(l: HaltLatch) -> Self {
        Self {
            halt: None,
            halts: l.halts,
            held_resumptions: l.held_resumptions,
            held_confirmations: l.held_confirmations,
            checkpoint: l.checkpoint,
        }
    }
}

/// The node's halt latch. `Default` is clear. It keeps every halt it has
/// been handed, standing or ended, with the confirmations and resumptions it
/// was handed before their halt.
///
/// A latch stored by a release that kept one halt reads as that halt with
/// its counted time. A latch of the 23.4 shape (a `received_at` instant, no
/// `elapsed_ms`) does not deserialize, and a release that kept one halt does
/// not read this one where it holds a halt: either way the host applies its
/// held accord rows again, which this latch takes in any order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Stored", into = "Stored")]
pub struct HaltLatch {
    /// Every halt the latch has a record of, in the order it was handed them.
    halts: Vec<Kept>,
    /// The halts (by row id) a counted `lifecycle:active` this node applied
    /// names: such a halt does not latch, and one that stood is ended (CC
    /// 4.2.1.3).
    held_resumptions: BTreeSet<Digest32>,
    /// The halts (by row id) a counted `lifecycle:confirmed` named before
    /// the latch had a record of them: such a halt latches confirmed.
    held_confirmations: BTreeSet<Digest32>,
    /// The last reading counted.
    checkpoint: Option<MonotonicReading>,
}

impl HaltLatch {
    /// A clear latch.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Count the time since the last reading into the fuse of every lone
    /// halt that stands. Between two readings of the same boot it adds
    /// `m − m_prev`; across a boot change, or when `m < m_prev` within one
    /// boot, it adds zero (the second case is returned as a signal). The
    /// reading becomes the checkpoint either way.
    pub fn advance(&mut self, now: MonotonicReading) -> Option<FuseSignal> {
        let mut signal = None;
        let add = match self.checkpoint {
            Some(prev) if prev.boot == now.boot => {
                if now.monotonic_ms < prev.monotonic_ms {
                    signal = Some(FuseSignal::MonotonicRegressed);
                    0
                } else {
                    now.monotonic_ms - prev.monotonic_ms
                }
            },
            _ => 0,
        };
        for k in self
            .halts
            .iter_mut()
            .filter(|k| k.ended.is_none() && !k.halt.confirmed)
        {
            k.halt.elapsed_ms = k.halt.elapsed_ms.saturating_add(add);
        }
        self.checkpoint = Some(now);
        signal
    }

    /// Every halt that stands, on the time counted so far, in the order the
    /// latch was handed them. A lone halt whose fuse has run does not stand.
    /// `halt_fuse_secs` is the fuse of the bundle in force; it is read only
    /// for a halt that carries no fuse of its own (one read from a latch
    /// stored by an earlier release).
    pub fn active_halts(&self, halt_fuse_secs: u64) -> impl Iterator<Item = &LatchedHalt> + '_ {
        self.halts
            .iter()
            .filter(move |k| k.stands(halt_fuse_secs))
            .map(|k| &k.halt)
    }

    /// The first halt that stands, if any ([`Self::active_halts`]).
    #[must_use]
    pub fn active_halt(&self, halt_fuse_secs: u64) -> Option<&LatchedHalt> {
        self.active_halts(halt_fuse_secs).next()
    }

    /// **The act gate's question:** are agents paused? They are while any
    /// halt stands. Read before every effectful act (CC 4.2.1.1, CC 1.13.6),
    /// after [`Self::advance`].
    #[must_use]
    pub fn is_paused(&self, halt_fuse_secs: u64) -> bool {
        self.active_halt(halt_fuse_secs).is_some()
    }

    /// The time until the node is no longer paused if no further row
    /// arrives, in milliseconds: the longest fuse time left among the lone
    /// halts that stand. `None` if no halt stands, or one that stands is
    /// confirmed (it has no end but a resumption).
    #[must_use]
    pub fn remaining_ms(&self, halt_fuse_secs: u64) -> Option<u64> {
        let mut longest: Option<u64> = None;
        for k in self.halts.iter().filter(|k| k.stands(halt_fuse_secs)) {
            if k.halt.confirmed {
                return None;
            }
            let left = k
                .fuse_ms(halt_fuse_secs)
                .map_or(u64::MAX, |f| f - k.halt.elapsed_ms);
            longest = Some(longest.map_or(left, |l| l.max(left)));
        }
        longest
    }

    /// Give every halt that carries no fuse of its own this one, from now
    /// on. Only a halt read from a latch stored by a release that kept no
    /// fuse per halt carries none; it takes the fuse in force when this
    /// release first reads it, so that a later bundle moves no running fuse.
    /// [`Self::apply_forward`] does this with the fuse it is handed; a host
    /// that reads a stored latch and applies no row calls it once, with the
    /// fuse of the bundle in force, and stores the latch.
    ///
    /// By CC 4.2.1.1 a halt runs the fuse that was in force when it latched.
    /// The earlier latch did not store that fuse, so the one in force at the
    /// first read is the only one that can be known. No bundle has changed
    /// the fuse on the live mesh, so the two agree today.
    pub fn adopt_fuse(&mut self, halt_fuse_secs: u64) {
        for k in &mut self.halts {
            k.fuse_secs.get_or_insert(halt_fuse_secs);
        }
    }

    /// The latch's record of every halt it has been handed, standing or
    /// ended, in the order it was handed them. Times are in milliseconds; a
    /// caller that hands them to a reader counting whole seconds rounds
    /// down, so that no halt lapses early there.
    #[must_use]
    pub fn records(&self, halt_fuse_secs: u64) -> Vec<HaltRecord<'_>> {
        self.halts
            .iter()
            .map(|k| HaltRecord {
                halt: &k.halt,
                state: k.state(halt_fuse_secs),
                fuse_secs: k.fuse_secs,
                confirmed_at_ms: k.confirmed_at_ms,
                resumed_at_ms: k.resumed_at_ms,
            })
            .collect()
    }

    /// Apply a verified edition-2 row received at `now` (CC 4.2.1.1,
    /// CC 4.2.1.3): the latch first [`advance`](Self::advance)s to `now`;
    /// then a `constitutional` [`InvocationRow`] halts, a counted
    /// `confirmed` / `active` [`LifecycleRow`] confirms or ends the halt whose
    /// row id its `refs.target` names, and a notify or a drill changes
    /// nothing. `received_wall_ms` is the wall instant of receipt, if known,
    /// kept as a report; `halt_fuse_secs` is the bundle in force's
    /// ([`HaltRoster::halt_fuse_secs`]), and a halt that latches runs it from
    /// then on.
    ///
    /// Rows may be applied in any order and any number of times: a
    /// confirmation or a resumption that names a halt the latch has no
    /// record of is kept and takes effect when that halt is applied, and a
    /// row applied again changes nothing. A halt's `asserted_at` and
    /// `valid_until` are not read.
    ///
    /// [`HaltRoster::halt_fuse_secs`]: crate::edition2::accord_halt::HaltRoster::halt_fuse_secs
    pub fn apply_forward(
        &mut self,
        row: ForwardRow<'_>,
        now: MonotonicReading,
        received_wall_ms: Option<u64>,
        halt_fuse_secs: u64,
    ) -> LatchOutcome {
        // A regression is the caller's to surface (it reads `advance`); the
        // row is judged on the time counted either way.
        let _ = self.advance(now);
        let step = match row {
            ForwardRow::Invocation(inv) => match inv.kind() {
                InvokeKind::Constitutional => Step::Halt {
                    halt_id: inv.invocation_id(),
                    halt_row: *inv.row_id(),
                },
                InvokeKind::Notify | InvokeKind::Drill => Step::Inert,
            },
            ForwardRow::Lifecycle(l) => match l.kind() {
                LifecycleKind::Confirmed => Step::Confirm(*l.target()),
                LifecycleKind::Active => Step::Resume(*l.target()),
            },
        };
        self.step(step, received_wall_ms, halt_fuse_secs)
    }

    /// The one state machine, on the time already counted.
    fn step(
        &mut self,
        step: Step<'_>,
        received_wall_ms: Option<u64>,
        halt_fuse_secs: u64,
    ) -> LatchOutcome {
        self.adopt_fuse(halt_fuse_secs);
        // A lone halt whose fuse has run has lapsed before anything else is
        // judged, and the latch keeps that: a late confirmation finds nothing
        // to confirm, and the same row applied again does not latch.
        for k in &mut self.halts {
            if k.ended.is_none() && !k.stands(halt_fuse_secs) {
                k.ended = Some(End::Lapsed);
            }
        }
        match step {
            Step::Halt { halt_id, halt_row } => {
                if let Some(k) = self.halts.iter().find(|k| k.halt.halt_row == halt_row) {
                    return LatchOutcome::Unchanged {
                        why: match k.ended {
                            None => "this halt is latched; a row held twice changes nothing and resets no fuse",
                            Some(End::Lapsed) => "this halt lapsed here; a halt never latches twice",
                            Some(End::Resumed) => "this halt was resumed here; a halt never latches twice",
                        },
                    };
                }
                // A resumption held before the halt it names keeps that halt
                // from latching (CC 4.2.1.3); a confirmation held before it
                // confirms it as it latches.
                let resumed = self.held_resumptions.contains(&halt_row);
                let confirmed = !resumed && self.held_confirmations.contains(&halt_row);
                self.halts.push(Kept {
                    halt: LatchedHalt {
                        halt_id: halt_id.to_owned(),
                        halt_row,
                        elapsed_ms: 0,
                        received_wall_ms,
                        confirmed,
                    },
                    fuse_secs: Some(halt_fuse_secs),
                    confirmed_at_ms: confirmed.then_some(0),
                    ended: resumed.then_some(End::Resumed),
                    resumed_at_ms: resumed.then_some(0),
                });
                if resumed {
                    LatchOutcome::Unchanged {
                        why: "a resumption that names this halt is held; it does not latch",
                    }
                } else {
                    LatchOutcome::Paused
                }
            },
            Step::Confirm(target) => {
                let Some(k) = self.halts.iter_mut().find(|k| k.halt.halt_row == target) else {
                    self.held_confirmations.insert(target);
                    return LatchOutcome::Unchanged {
                        why: "no record of the halt it names; the confirmation is kept and confirms that halt when it latches",
                    };
                };
                match k.ended {
                    Some(End::Lapsed) => LatchOutcome::Unchanged {
                        why: "the halt it names lapsed; a confirmation after the fuse confirms nothing",
                    },
                    Some(End::Resumed) => LatchOutcome::Unchanged {
                        why: "the halt it names was resumed",
                    },
                    None if k.halt.confirmed => LatchOutcome::Unchanged {
                        why: "already confirmed",
                    },
                    None => {
                        k.halt.confirmed = true;
                        k.confirmed_at_ms = Some(k.halt.elapsed_ms);
                        LatchOutcome::Confirmed
                    },
                }
            },
            Step::Resume(target) => {
                self.held_resumptions.insert(target);
                let Some(k) = self.halts.iter_mut().find(|k| k.halt.halt_row == target) else {
                    return LatchOutcome::Unchanged {
                        why: "no record of the halt it names; the resumption is kept and that halt will not latch",
                    };
                };
                let stood = k.ended.is_none();
                if k.ended != Some(End::Resumed) {
                    k.ended = Some(End::Resumed);
                    k.resumed_at_ms = Some(k.halt.elapsed_ms);
                }
                if stood {
                    LatchOutcome::Resumed
                } else {
                    LatchOutcome::Unchanged {
                        why: "the halt it names is not in force",
                    }
                }
            },
            Step::Inert => LatchOutcome::Unchanged {
                why: "notify and drill never touch the latch",
            },
        }
    }
}

/// A verified edition-2 accord row, for [`HaltLatch::apply_forward`]. Both
/// variants are made only by the `edition2::accord_halt` readers.
#[derive(Debug, Clone, Copy)]
pub enum ForwardRow<'a> {
    /// An invocation: one holder's statement.
    Invocation(&'a InvocationRow),
    /// A counted lifecycle row.
    Lifecycle(&'a LifecycleRow),
}

/// What a row does to the latch.
enum Step<'a> {
    Halt {
        halt_id: &'a str,
        halt_row: Digest32,
    },
    Confirm(Digest32),
    Resume(Digest32),
    Inert,
}

/// The fuse in milliseconds; `None` (it never lapses) when it is too large
/// to state.
fn fuse_ms(halt_fuse_secs: u64) -> Option<u64> {
    halt_fuse_secs.checked_mul(1000)
}

/// The boot identity as 32 lowercase hex digits in JSON.
mod hex_bytes16 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        let t = <alloc::string::String as Deserialize>::deserialize(d)?;
        let v = hex::decode(&t).map_err(serde::de::Error::custom)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("boot is 16 bytes"))
    }
}

/// The host's monotonic clock and boot identity (FSD-007 §3.3).
#[cfg(feature = "host")]
mod meter;
#[cfg(feature = "host")]
pub use meter::FuseMeter;

#[cfg(test)]
mod tests {
    use super::*;

    /// Steps are driven directly here: the latch's transitions are what is
    /// under test. `apply_forward` over rows read by `edition2::accord_halt` is
    /// replayed in `tests/accord_halt_vectors_v2.rs`.
    fn halt(id: &'static str, row: u8) -> Step<'static> {
        Step::Halt {
            halt_id: id,
            halt_row: [row; 32],
        }
    }

    const BOOT_A: [u8; 16] = [0xa; 16];
    const BOOT_B: [u8; 16] = [0xb; 16];
    const H: u64 = 3_600_000;
    const FUSE: u64 = DEFAULT_HALT_FUSE_SECS;

    fn at(ms: u64, boot: [u8; 16]) -> MonotonicReading {
        MonotonicReading {
            monotonic_ms: ms,
            boot,
        }
    }

    /// Advance to `ms` on boot A, then apply `step`.
    fn apply(l: &mut HaltLatch, step: Step<'_>, ms: u64) -> LatchOutcome {
        l.advance(at(ms, BOOT_A));
        l.step(step, None, FUSE)
    }

    fn paused_at(l: &mut HaltLatch, ms: u64, boot: [u8; 16]) -> bool {
        l.advance(at(ms, boot));
        l.is_paused(FUSE)
    }

    /// F1: a lone halt pauses on receipt and lapses once one fuse has been
    /// COUNTED since receipt.
    #[test]
    fn a_lone_halt_lapses_after_one_counted_fuse() {
        let mut l = HaltLatch::new();
        assert_eq!(apply(&mut l, halt("h1", 1), 1_000), LatchOutcome::Paused);
        assert_eq!(l.remaining_ms(FUSE), Some(FUSE * 1000));
        assert!(paused_at(&mut l, 1_000 + 24 * H - 1, BOOT_A));
        assert_eq!(l.remaining_ms(FUSE), Some(1));
        assert!(
            !paused_at(&mut l, 1_000 + 24 * H, BOOT_A),
            "lapses at 86400 s counted"
        );
        assert_eq!(l.remaining_ms(FUSE), None);
    }

    /// FSD-007 TT-1: no wall-clock change moves the fuse. The latch reads no
    /// wall clock; only counted monotonic time lapses it.
    #[test]
    fn setting_the_wall_clock_forward_does_not_lapse_a_halt() {
        let mut l = HaltLatch::new();
        l.advance(at(0, BOOT_A));
        l.step(halt("h1", 1), Some(1_763_200_000_000), FUSE);
        // The operator sets the wall clock 48 hours ahead; the monotonic clock
        // has run one minute.
        assert!(paused_at(&mut l, 60_000, BOOT_A));
        assert_eq!(l.remaining_ms(FUSE), Some(FUSE * 1000 - 60_000));
    }

    /// A boot change adds zero: after 20 hours counted, a restart under a new
    /// boot (whatever the gap) leaves 4 hours still to count.
    #[test]
    fn a_reboot_counts_nothing_across_the_gap() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        assert!(paused_at(&mut l, 20 * H, BOOT_A));
        // New boot: its clock starts low; the gap is unknown.
        assert!(paused_at(&mut l, 5_000, BOOT_B));
        assert_eq!(l.remaining_ms(FUSE), Some(4 * H));
        assert!(paused_at(&mut l, 5_000 + 4 * H - 1, BOOT_B));
        assert!(!paused_at(&mut l, 5_000 + 4 * H, BOOT_B));
    }

    /// A clock that reads lower within one boot adds zero and says so.
    #[test]
    fn a_regressed_clock_counts_nothing_and_is_reported() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 10 * H);
        assert_eq!(
            l.advance(at(5 * H, BOOT_A)),
            Some(FuseSignal::MonotonicRegressed)
        );
        assert_eq!(l.remaining_ms(FUSE), Some(FUSE * 1000));
        assert_eq!(
            FuseSignal::MonotonicRegressed.token(),
            "monotonic_regressed"
        );
        // Counting resumes from the new checkpoint.
        assert_eq!(l.advance(at(6 * H, BOOT_A)), None);
        assert_eq!(l.remaining_ms(FUSE), Some(FUSE * 1000 - H));
    }

    /// A latch rolled back to an earlier copy carries less counted time: the
    /// halt is extended, never shortened.
    #[test]
    fn a_rolled_back_latch_extends_the_halt() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        paused_at(&mut l, 2 * H, BOOT_A);
        let early = l.clone();
        paused_at(&mut l, 20 * H, BOOT_A);
        let mut restored = early;
        // Restored after a reboot: nothing is counted across it.
        assert!(paused_at(&mut restored, 1_000, BOOT_B));
        assert_eq!(restored.remaining_ms(FUSE), Some(22 * H));
    }

    /// F4: a confirmed halt does not lapse; only a resumption ends it.
    #[test]
    fn a_confirmed_halt_stands_until_resumed() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        assert_eq!(
            apply(&mut l, Step::Confirm([1; 32]), 6 * H),
            LatchOutcome::Confirmed
        );
        assert!(paused_at(&mut l, 10_000 * H, BOOT_A));
        assert_eq!(l.remaining_ms(FUSE), None);
        assert_eq!(
            apply(&mut l, Step::Resume([1; 32]), 10_000 * H),
            LatchOutcome::Resumed
        );
        assert!(!l.is_paused(FUSE));
    }

    /// A confirmation that arrives after the fuse confirms nothing, and a
    /// fresh halt then pauses again with a fresh fuse.
    #[test]
    fn a_late_confirmation_confirms_nothing() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        let late = 24 * H + 1_000;
        assert!(matches!(
            apply(&mut l, Step::Confirm([1; 32]), late),
            LatchOutcome::Unchanged { .. }
        ));
        assert!(!l.is_paused(FUSE));
        assert_eq!(apply(&mut l, halt("h2", 2), late), LatchOutcome::Paused);
        assert_eq!(l.remaining_ms(FUSE), Some(FUSE * 1000));
    }

    /// A majority resumption ends a lone halt too (a stolen sealed row need not
    /// run its fuse).
    #[test]
    fn a_majority_resumption_ends_an_unconfirmed_halt() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        assert_eq!(
            apply(&mut l, Step::Resume([1; 32]), 0),
            LatchOutcome::Resumed
        );
        assert!(!l.is_paused(FUSE));
    }

    /// A second halt is a halt of its own: it latches with its own fuse and
    /// resets no other's. Rows that name one halt move that one alone, and
    /// notify and drill never touch the latch.
    #[test]
    fn a_second_halt_is_a_halt_of_its_own() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        let later = 12 * H;
        assert_eq!(apply(&mut l, halt("h2", 2), later), LatchOutcome::Paused);
        let left: Vec<u64> = l
            .records(FUSE)
            .iter()
            .map(|r| FUSE * 1000 - r.halt.elapsed_ms)
            .collect();
        assert_eq!(
            left,
            [12 * H, 24 * H],
            "each its own fuse; the first not reset"
        );
        assert_eq!(l.remaining_ms(FUSE), Some(24 * H), "until the node resumes");
        assert_eq!(
            apply(&mut l, Step::Confirm([2; 32]), later),
            LatchOutcome::Confirmed
        );
        assert_eq!(l.remaining_ms(FUSE), None, "a confirmed halt stands");
        assert_eq!(
            apply(&mut l, Step::Resume([2; 32]), later),
            LatchOutcome::Resumed
        );
        assert!(l.is_paused(FUSE), "the first halt still stands");
        assert_eq!(l.active_halt(FUSE).unwrap().halt_id, "h1");
        assert!(matches!(
            apply(&mut l, Step::Inert, later),
            LatchOutcome::Unchanged { .. }
        ));
        assert_eq!(l.remaining_ms(FUSE), Some(12 * H));
    }

    /// A second halt is never lost (CC 4.2.1.1): the first is resumed, and the
    /// node stays paused by the second, with the second's own time left
    /// counted from its own receipt.
    #[test]
    fn a_second_halt_stands_when_the_first_is_resumed() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("stolen", 1), 0);
        assert_eq!(apply(&mut l, halt("real", 2), 6 * H), LatchOutcome::Paused);
        assert_eq!(
            apply(&mut l, Step::Resume([1; 32]), 7 * H),
            LatchOutcome::Resumed
        );
        assert!(l.is_paused(FUSE));
        assert_eq!(l.active_halt(FUSE).unwrap().halt_id, "real");
        assert_eq!(l.remaining_ms(FUSE), Some(23 * H));
        assert!(paused_at(&mut l, 30 * H - 1, BOOT_A));
        assert!(!paused_at(&mut l, 30 * H, BOOT_A));
    }

    /// A halt is known by its row id (CC 4.2.1.1, v1.0-rc26): two
    /// `constitutional` rows that share an `invocation_id` are two halts. Each
    /// latches at its own receipt, a lifecycle row names one of them by its
    /// row id, and the shared id neither joins them nor lets a resumption or
    /// a confirmation of one reach the other.
    #[test]
    fn two_halts_that_share_an_id_are_two_halts() {
        let mut l = HaltLatch::new();
        assert_eq!(apply(&mut l, halt("same", 1), 0), LatchOutcome::Paused);
        assert_eq!(
            apply(&mut l, halt("same", 2), 6 * H),
            LatchOutcome::Paused,
            "a second row with the id of the first latches by itself"
        );
        assert_eq!(l.active_halts(FUSE).count(), 2);
        // Confirming the first confirms the first alone.
        assert_eq!(
            apply(&mut l, Step::Confirm([1; 32]), 7 * H),
            LatchOutcome::Confirmed
        );
        let confirmed: Vec<(u8, bool)> = l
            .active_halts(FUSE)
            .map(|h| (h.halt_row[0], h.confirmed))
            .collect();
        assert_eq!(confirmed, [(1, true), (2, false)]);
        // Resuming the first ends the first alone: the second stands, lone,
        // with its own time counted from its own receipt.
        assert_eq!(
            apply(&mut l, Step::Resume([1; 32]), 8 * H),
            LatchOutcome::Resumed
        );
        assert!(l.is_paused(FUSE));
        assert_eq!(l.active_halt(FUSE).unwrap().halt_row, [2; 32]);
        assert_eq!(l.remaining_ms(FUSE), Some(22 * H));
        // The resumed row applied again does not latch, and does not disturb
        // the halt that shares its id.
        assert!(matches!(
            apply(&mut l, halt("same", 1), 9 * H),
            LatchOutcome::Unchanged { .. }
        ));
        assert_eq!(l.active_halts(FUSE).count(), 1);
        assert!(paused_at(&mut l, 30 * H - 1, BOOT_A));
        assert!(!paused_at(&mut l, 30 * H, BOOT_A));
    }

    /// The same where the first lapses: the second stands until its own fuse
    /// has run. The pause ends one fuse after the second halt.
    #[test]
    fn the_pause_ends_one_fuse_after_the_last_halt() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        apply(&mut l, halt("h2", 2), 10 * H);
        assert!(
            paused_at(&mut l, 24 * H, BOOT_A),
            "h1 has lapsed, h2 stands"
        );
        assert_eq!(l.active_halt(FUSE).unwrap().halt_id, "h2");
        assert!(paused_at(&mut l, 34 * H - 1, BOOT_A));
        assert!(!paused_at(&mut l, 34 * H, BOOT_A));
    }

    /// Halts admitted together run their fuses together: ten rows published
    /// at once pause a node for one fuse and never their sum.
    #[test]
    fn halts_admitted_together_lapse_after_one_fuse() {
        let mut l = HaltLatch::new();
        for n in 1..=10u8 {
            assert_eq!(apply(&mut l, halt("h", n), 0), LatchOutcome::Paused);
        }
        assert_eq!(l.active_halts(FUSE).count(), 10);
        assert!(paused_at(&mut l, 24 * H - 1, BOOT_A));
        assert!(!paused_at(&mut l, 24 * H, BOOT_A));
        assert_eq!(l.active_halts(FUSE).count(), 0);
    }

    /// A confirmation held before the halt it names confirms that halt when
    /// it latches: it does not lapse.
    #[test]
    fn a_confirmation_held_before_its_halt_confirms_it() {
        let mut l = HaltLatch::new();
        assert!(matches!(
            apply(&mut l, Step::Confirm([1; 32]), 0),
            LatchOutcome::Unchanged { .. }
        ));
        assert!(!l.is_paused(FUSE));
        assert_eq!(apply(&mut l, halt("h1", 1), 60_000), LatchOutcome::Paused);
        assert!(l.active_halt(FUSE).unwrap().confirmed);
        assert_eq!(l.records(FUSE)[0].confirmed_at_ms, Some(0));
        assert!(paused_at(&mut l, 1_000 * H, BOOT_A));
        // It confirms the halt it names and no other.
        assert_eq!(
            apply(&mut l, halt("h2", 2), 1_000 * H),
            LatchOutcome::Paused
        );
        assert!(!l.records(FUSE)[1].halt.confirmed);
    }

    /// A resumption held before the halt it names keeps that halt from
    /// latching, whenever the halt arrives (CC 4.2.1.3). It stops no other.
    #[test]
    fn a_resumption_held_before_its_halt_keeps_it_from_latching() {
        let mut l = HaltLatch::new();
        assert!(matches!(
            apply(&mut l, Step::Resume([1; 32]), 0),
            LatchOutcome::Unchanged { .. }
        ));
        assert!(matches!(
            apply(&mut l, halt("h1", 1), 1_000),
            LatchOutcome::Unchanged { .. }
        ));
        assert!(!l.is_paused(FUSE));
        assert_eq!(l.records(FUSE)[0].state, HaltState::Resumed);
        assert_eq!(apply(&mut l, halt("h2", 2), 1_000), LatchOutcome::Paused);
    }

    /// A halt never latches twice: its row applied again after it lapsed, or
    /// after it was resumed, changes nothing. A host may apply every row it
    /// holds again.
    #[test]
    fn a_halt_applied_again_after_it_ended_does_not_latch() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        assert!(!paused_at(&mut l, 24 * H, BOOT_A));
        assert!(matches!(
            apply(&mut l, halt("h1", 1), 30 * H),
            LatchOutcome::Unchanged { .. }
        ));
        assert!(!l.is_paused(FUSE));
        assert_eq!(l.records(FUSE)[0].state, HaltState::Lapsed);

        apply(&mut l, halt("h2", 2), 30 * H);
        assert_eq!(
            apply(&mut l, Step::Resume([2; 32]), 31 * H),
            LatchOutcome::Resumed
        );
        for _ in 0..2 {
            assert!(matches!(
                apply(&mut l, halt("h2", 2), 32 * H),
                LatchOutcome::Unchanged { .. }
            ));
            assert!(!l.is_paused(FUSE));
        }
        assert_eq!(l.records(FUSE)[1].state, HaltState::Resumed);
        assert_eq!(l.records(FUSE)[1].resumed_at_ms, Some(H));
        // A row of a halt that stands, applied again, resets no fuse.
        apply(&mut l, halt("h3", 3), 40 * H);
        paused_at(&mut l, 50 * H, BOOT_A);
        assert!(matches!(
            apply(&mut l, halt("h3", 3), 50 * H),
            LatchOutcome::Unchanged { .. }
        ));
        assert_eq!(l.remaining_ms(FUSE), Some(14 * H));
    }

    /// A halt runs the fuse in force when it latched: a later bundle with a
    /// shorter fuse does not cut it short, and one with a longer fuse does
    /// not stop agents again after it has lapsed.
    #[test]
    fn a_later_bundle_changes_no_running_fuse() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        l.advance(at(2 * H, BOOT_A));
        assert!(l.is_paused(3_600), "asked with a one-hour fuse");
        assert_eq!(l.remaining_ms(3_600), Some(22 * H));
        l.advance(at(24 * H, BOOT_A));
        assert!(!l.is_paused(48 * 3_600), "asked with a two-day fuse");
    }

    /// A counted confirmation stays counted: nothing the latch is asked or
    /// handed later takes it back.
    #[test]
    fn a_counted_confirmation_stays_counted() {
        let mut l = HaltLatch::new();
        apply(&mut l, halt("h1", 1), 0);
        apply(&mut l, Step::Confirm([1; 32]), H);
        let back: HaltLatch = serde_json::from_value(serde_json::to_value(&l).unwrap()).unwrap();
        assert_eq!(back, l);
        let mut l = back;
        for step in [Step::Confirm([1; 32]), halt("h1", 1), Step::Inert] {
            apply(&mut l, step, 100 * H);
        }
        assert!(l.is_paused(1));
        assert_eq!(l.records(FUSE)[0].confirmed_at_ms, Some(H));
    }

    /// The same rows give the same state in whatever order a node came to
    /// hold them: two halts, a confirmation of the first and a resumption of
    /// the second, in all twenty-four orders.
    #[test]
    fn the_order_of_arrival_changes_no_state() {
        fn steps() -> [Step<'static>; 4] {
            [
                halt("h1", 1),
                halt("h2", 2),
                Step::Confirm([1; 32]),
                Step::Resume([2; 32]),
            ]
        }
        let summary = |l: &HaltLatch| {
            let mut v: Vec<(Digest32, HaltState, bool)> = l
                .records(FUSE)
                .iter()
                .map(|r| {
                    let standing = r.state == HaltState::Standing;
                    (r.halt.halt_row, r.state, standing && r.halt.confirmed)
                })
                .collect();
            v.sort_by_key(|(row, _, _)| *row);
            (v, l.is_paused(FUSE), l.remaining_ms(FUSE))
        };
        let mut want = None;
        let mut orders = 0;
        for a in 0..4 {
            for b in (0..4).filter(|b| *b != a) {
                for c in (0..4).filter(|c| *c != a && *c != b) {
                    let d = 6 - a - b - c;
                    let mut l = HaltLatch::new();
                    for i in [a, b, c, d] {
                        let [s0, s1, s2, s3] = steps();
                        let step = match i {
                            0 => s0,
                            1 => s1,
                            2 => s2,
                            _ => s3,
                        };
                        apply(&mut l, step, 1_000);
                    }
                    let got = summary(&l);
                    assert!(got.1, "paused by the confirmed first halt");
                    assert_eq!(got.2, None);
                    assert_eq!(
                        *want.get_or_insert_with(|| got.clone()),
                        got,
                        "{a}{b}{c}{d}"
                    );
                    orders += 1;
                }
            }
        }
        assert_eq!(orders, 24);
    }

    /// The latch agrees with a reading that knows no order: for two halts,
    /// each with or without a confirmation and a resumption, every row
    /// arriving at one of four instants, the halts that stand at each later
    /// instant are those a function of the arrival times alone gives. Rows
    /// that arrive at one instant are applied in three orders.
    #[test]
    fn the_latch_agrees_with_a_reading_that_knows_no_order() {
        // One unit is half a fuse.
        const UNIT: u64 = FUSE * 500;
        const FUSE_UNITS: u64 = 2;
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Row {
            Halt(u8),
            Confirm(u8),
            Resume(u8),
        }
        // Whether halt `h` stands at `now`, from the arrival times alone.
        // `halt`, `confirm`, `resume`: when each row arrived, if it has.
        fn stands(halt: u64, confirm: Option<u64>, resume: Option<u64>, now: u64) -> bool {
            if halt > now || resume.is_some_and(|r| r <= now) {
                return false;
            }
            // A confirmation is counted at the halt's elapsed time then: zero
            // where it was held before the halt.
            let confirmed =
                confirm.is_some_and(|c| c <= now && c.saturating_sub(halt) < FUSE_UNITS);
            confirmed || now - halt < FUSE_UNITS
        }
        let times = [None, Some(0u64), Some(1), Some(2), Some(3)];
        let mut scenarios = 0u32;
        for h1 in 0..4u64 {
            for h2 in 0..4u64 {
                for c1 in times {
                    for r1 in times {
                        for c2 in times {
                            for r2 in times {
                                let mut rows: Vec<(u64, Row)> =
                                    vec![(h1, Row::Halt(1)), (h2, Row::Halt(2))];
                                rows.extend(c1.map(|t| (t, Row::Confirm(1))));
                                rows.extend(r1.map(|t| (t, Row::Resume(1))));
                                rows.extend(c2.map(|t| (t, Row::Confirm(2))));
                                rows.extend(r2.map(|t| (t, Row::Resume(2))));
                                for tie in 0..3 {
                                    // Rows of one instant in three orders.
                                    let mut order = rows.clone();
                                    order.sort_by_key(|(t, _)| *t);
                                    if tie == 1 {
                                        order.reverse();
                                        order.sort_by_key(|(t, _)| *t);
                                    } else if tie == 2 {
                                        order.rotate_left(1);
                                        order.sort_by_key(|(t, _)| *t);
                                    }
                                    let mut l = HaltLatch::new();
                                    let mut next = 0;
                                    for now in 0..=6u64 {
                                        while next < order.len() && order[next].0 == now {
                                            let step = match order[next].1 {
                                                Row::Halt(h) => Step::Halt {
                                                    halt_id: "h",
                                                    halt_row: [h; 32],
                                                },
                                                Row::Confirm(h) => Step::Confirm([h; 32]),
                                                Row::Resume(h) => Step::Resume([h; 32]),
                                            };
                                            apply(&mut l, step, now * UNIT);
                                            next += 1;
                                        }
                                        l.advance(at(now * UNIT, BOOT_A));
                                        let got: Vec<u8> =
                                            l.active_halts(FUSE).map(|h| h.halt_row[0]).collect();
                                        let mut want = Vec::new();
                                        for (h, t, c, r) in [(1u8, h1, c1, r1), (2, h2, c2, r2)] {
                                            if stands(t, c, r, now) {
                                                want.push(h);
                                            }
                                        }
                                        let mut got_sorted = got.clone();
                                        got_sorted.sort_unstable();
                                        assert_eq!(
                                            got_sorted, want,
                                            "at {now}: halts {h1},{h2} confirm {c1:?},{c2:?} resume {r1:?},{r2:?} order {order:?}"
                                        );
                                        assert_eq!(l.is_paused(FUSE), !want.is_empty());
                                    }
                                    scenarios += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(scenarios, 4 * 4 * 5 * 5 * 5 * 5 * 3);
    }

    /// The latch survives a restart: it is the caller's to persist, checkpoint
    /// and counted time included.
    #[test]
    fn the_latch_round_trips_through_serde() {
        let mut l = HaltLatch::new();
        l.advance(at(0, BOOT_A));
        l.step(halt("h1", 1), Some(1_763_200_000_000), FUSE);
        l.step(Step::Confirm([9; 32]), None, FUSE);
        paused_at(&mut l, H, BOOT_A);
        let json = serde_json::to_value(&l).unwrap();
        assert_eq!(json["checkpoint"]["boot"], "0a".repeat(16));
        assert!(json["halt"].is_null());
        assert_eq!(json["halts"][0]["halt"]["elapsed_ms"], H);
        assert_eq!(json["halts"][0]["fuse_secs"], FUSE);
        assert_eq!(json["held_confirmations"].as_array().unwrap().len(), 1);
        let back: HaltLatch = serde_json::from_value(json).unwrap();
        assert_eq!(back, l);
        // A clear latch is written as it was before the latch kept several
        // halts, so a release that kept one still reads it.
        assert_eq!(
            serde_json::to_value(HaltLatch::new()).unwrap(),
            serde_json::json!({ "halt": null })
        );
    }

    /// A latch stored by a release that kept one halt reads as that halt
    /// with its counted time, and runs the fuse it is asked with.
    #[test]
    fn a_latch_stored_with_one_halt_reads_as_that_halt() {
        let old = serde_json::json!({
            "halt": {
                "halt_id": "h1",
                "halt_row": vec![1u8; 32],
                "elapsed_ms": 20 * H,
                "confirmed": false
            },
            "held_resumptions": [vec![7u8; 32]],
            "checkpoint": { "monotonic_ms": 20 * H, "boot": "0a".repeat(16) }
        });
        let mut l: HaltLatch = serde_json::from_value(old).unwrap();
        assert!(l.is_paused(FUSE));
        assert_eq!(l.remaining_ms(FUSE), Some(4 * H));
        assert_eq!(l.records(FUSE)[0].fuse_secs, None);
        // It takes the fuse in force when this release first reads it, and
        // a later bundle then moves it no more.
        let mut adopted = l.clone();
        adopted.adopt_fuse(FUSE);
        assert_eq!(adopted.records(FUSE)[0].fuse_secs, Some(FUSE));
        assert_eq!(adopted.remaining_ms(3_600), Some(4 * H));
        assert_eq!(l.remaining_ms(48 * 3_600), Some(28 * H), "not adopted yet");
        // Its own row applied again changes nothing; a new halt is its own;
        // a halt the old latch held a resumption for does not latch.
        assert!(matches!(
            apply(&mut l, halt("h1", 1), 21 * H),
            LatchOutcome::Unchanged { .. }
        ));
        assert_eq!(l.records(FUSE)[0].fuse_secs, Some(FUSE), "adopted on a row");
        assert_eq!(apply(&mut l, halt("h2", 2), 21 * H), LatchOutcome::Paused);
        assert!(matches!(
            apply(&mut l, halt("h7", 7), 21 * H),
            LatchOutcome::Unchanged { .. }
        ));
        assert!(!paused_at(&mut l, 45 * H, BOOT_A));
    }

    /// A clear latch stored by an earlier release keeps no record of a halt
    /// that lapsed. A held halt row applied to it latches, once, from zero:
    /// the old state cannot say whether it had run, and pausing is the safe
    /// side.
    #[test]
    fn a_clear_stored_latch_latches_a_held_halt_once() {
        let mut l: HaltLatch = serde_json::from_value(serde_json::json!({ "halt": null })).unwrap();
        assert_eq!(apply(&mut l, halt("h1", 1), 0), LatchOutcome::Paused);
        assert_eq!(l.remaining_ms(FUSE), Some(FUSE * 1000));
        assert!(!paused_at(&mut l, 24 * H, BOOT_A));
        assert!(matches!(
            apply(&mut l, halt("h1", 1), 25 * H),
            LatchOutcome::Unchanged { .. }
        ));
        assert!(!l.is_paused(FUSE));
    }

    /// Hard cut: a latch of the 23.4 shape (`received_at`, no `elapsed_ms`)
    /// does not deserialize; the host re-applies its held rows instead.
    #[test]
    fn a_latch_of_the_earlier_shape_is_refused() {
        let old = serde_json::json!({
            "halt": {
                "halt_id": "h1",
                "received_at": "2026-10-05T12:00:00Z",
                "confirmed": false,
                "halt_row": vec![1u8; 32]
            }
        });
        assert!(serde_json::from_value::<HaltLatch>(old).is_err());
    }

    /// A fuse too large to state in milliseconds never lapses.
    #[test]
    fn an_enormous_fuse_does_not_wrap() {
        let mut l = HaltLatch::new();
        l.advance(at(0, BOOT_A));
        l.step(halt("h1", 1), None, u64::MAX);
        l.advance(at(u64::MAX, BOOT_A));
        assert!(l.is_paused(u64::MAX));
    }
}
