//! Replays a line script against the reference, `cirislink.rs` of
//! CIRISAI/CIRISLock, and prints one answer line for each input line.
//!
//! It is not part of any crate. `check_reference.py`, beside it, copies this
//! file next to a checkout's `cirislink.rs` and `cirislock.rs`, compiles it
//! with `rustc`, feeds it the script it makes from `link_session_v1.json`, and
//! compares the answers with the file's.
//!
//! Lines (bytes in hex; `-` is the empty string):
//!
//! ```text
//! hmac <key> <msg>                        -> out <hex>
//! trade <end> <mine> <theirs>             -> ok | err <Refusal>
//! save <end>                              -> state <hex>
//! load <end> <state>                      -> ok <proven 0|1> | err <Refusal>
//! offer <end> <fresh>                     -> ok | err <Refusal>
//! answer <end> <theirs> <mine> <x> <rest> -> ok <proof> | err <Refusal>
//! open <end> <theirs> <x> <rest>          -> ok <proof> | err <Refusal>
//! accept <end> <proof>                    -> confirmed | moved <proof> | err <Refusal>
//! finish <end>                            -> ok <key> | err <Refusal>
//! asave <end>                             -> state <hex>      (through the attempt)
//! drop <end>                              -> ok
//! end                                     -> ok               (every half is dropped)
//! ```

#[allow(dead_code)]
#[path = "cirislink.rs"]
mod link;

use link::{Attempt, Offer, Secret};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

/// One end. A half borrows the boxed secret for `'static`: the box is never
/// moved or touched while a half is held, and `halves_down` runs before the
/// secret is replaced or used directly.
#[derive(Default)]
struct End {
    offer: Option<Offer<'static>>,
    attempt: Option<Attempt<'static>>,
    secret: Option<Box<Secret>>,
}

impl End {
    fn halves_down(&mut self) {
        self.offer = None;
        self.attempt = None;
    }
    fn secret(&mut self) -> &mut Secret {
        self.halves_down();
        self.secret.as_mut().expect("the script names an end with no secret")
    }
    fn borrowed(&mut self) -> &'static mut Secret {
        let p: *mut Secret = self.secret();
        // SAFETY: see `End`.
        unsafe { &mut *p }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len() % 2 == 0, "odd hex");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn arr32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("32 bytes")
}

fn main() {
    let mut ends: BTreeMap<String, End> = BTreeMap::new();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.expect("read");
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.is_empty() {
            continue;
        }
        let answer = match w[0] {
            "hmac" => format!("out {}", hex(&link::hmac(&arr32(w[1]), &unhex(w[2])))),
            "trade" => match Secret::trade(&arr32(w[2]), &arr32(w[3])) {
                Ok(s) => {
                    let e = ends.entry(w[1].to_string()).or_default();
                    e.halves_down();
                    e.secret = Some(Box::new(s));
                    "ok".to_string()
                }
                Err(r) => format!("err {r:?}"),
            },
            "save" => {
                let e = ends.get_mut(w[1]).expect("end");
                format!("state {}", hex(&e.secret().save()))
            }
            "load" => match Secret::load(&unhex(w[2])) {
                Ok(s) => {
                    let proven = s.proven();
                    let e = ends.entry(w[1].to_string()).or_default();
                    e.halves_down();
                    e.secret = Some(Box::new(s));
                    format!("ok {}", u8::from(proven))
                }
                Err(r) => format!("err {r:?}"),
            },
            "offer" => {
                let e = ends.get_mut(w[1]).expect("end");
                match e.borrowed().offer(&unhex(w[2])) {
                    Ok(o) => {
                        e.offer = Some(o);
                        "ok".to_string()
                    }
                    Err(r) => format!("err {r:?}"),
                }
            }
            "answer" => {
                let e = ends.get_mut(w[1]).expect("end");
                match e.borrowed().answer(&unhex(w[2]), &unhex(w[3]), &unhex(w[4]), &unhex(w[5])) {
                    Ok((a, p)) => {
                        e.attempt = Some(a);
                        format!("ok {}", hex(&p))
                    }
                    Err(r) => format!("err {r:?}"),
                }
            }
            "open" => {
                let e = ends.get_mut(w[1]).expect("end");
                let o = e.offer.take().expect("the script opens an offer that was not made");
                match o.open(&unhex(w[2]), &unhex(w[3]), &unhex(w[4])) {
                    Ok((a, p)) => {
                        e.attempt = Some(a);
                        format!("ok {}", hex(&p))
                    }
                    Err(r) => format!("err {r:?}"),
                }
            }
            "accept" => {
                let e = ends.get_mut(w[1]).expect("end");
                match e.attempt.as_mut().expect("attempt").accept(&arr32(w[2])) {
                    Ok(None) => "confirmed".to_string(),
                    Ok(Some(p)) => format!("moved {}", hex(&p)),
                    Err(r) => format!("err {r:?}"),
                }
            }
            "finish" => {
                let e = ends.get_mut(w[1]).expect("end");
                match e.attempt.take().expect("attempt").finish() {
                    Ok(Some(k)) => format!("ok {}", hex(&k)),
                    Ok(None) => "err NoKey".to_string(),
                    Err(r) => format!("err {r:?}"),
                }
            }
            "asave" => {
                let e = ends.get_mut(w[1]).expect("end");
                format!("state {}", hex(&e.attempt.as_ref().expect("attempt").save()))
            }
            "drop" => {
                ends.get_mut(w[1]).expect("end").halves_down();
                "ok".to_string()
            }
            "end" => {
                for e in ends.values_mut() {
                    e.halves_down();
                }
                "ok".to_string()
            }
            other => panic!("unknown line: {other}"),
        };
        writeln!(out, "{answer}").expect("write");
    }
    for e in ends.values_mut() {
        e.halves_down();
    }
}
