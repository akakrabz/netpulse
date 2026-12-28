//! What netpulse itself sends, so that it shows up under its own name.
//!
//! Pings have no port to tell whose they are, but ours carry a random mark. Port
//! checks are often refused before anybody could see who made them, so they are
//! noted here.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::capture::End;
use crate::util::lock;

/// Packets are looked at a little later than they are sent, and a check of a silent
/// port is sent again for some seconds.
const REMEMBER: Duration = Duration::from_secs(30);
const MOST_CHECKS: usize = 65_536;

type Mark = [u8; 8];

/// The marks in use, and those that were until a moment ago.
static MARKS: Mutex<Vec<(Mark, Option<Instant>)>> = Mutex::new(Vec::new());
static CHECKS: LazyLock<Mutex<HashMap<(End, End), Instant>>> = LazyLock::new(Mutex::default);

/// Kept for as long as pings with this mark are sent.
pub struct Pings(Mark);

impl Pings {
    pub fn with(mark: Mark) -> Pings {
        let mut marks = lock(&MARKS);
        marks.retain(|(_, ended)| ended.is_none_or(|t| t.elapsed() < REMEMBER));
        marks.push((mark, None));
        Pings(mark)
    }
}

impl Drop for Pings {
    fn drop(&mut self) {
        for (mark, ended) in lock(&MARKS).iter_mut() {
            if *mark == self.0 {
                *ended = Some(Instant::now());
            }
        }
    }
}

/// Whether this ICMP message, of either family, is a ping of ours or its answer,
/// or the message of a router that one got no further.
pub fn is_ping(icmp: &[u8]) -> bool {
    // It ends with that ping, after an IPv4 header.
    let about = icmp.get(8).map(|b| 8 + 4 * usize::from(b & 0x0f));
    let icmp = match (icmp.first(), about) {
        (Some(11), Some(at)) => icmp.get(at..).unwrap_or_default(),
        _ => icmp,
    };
    let echo = matches!(icmp.first(), Some(0 | 8 | 128 | 129));
    let mark = icmp.get(8..16).filter(|_| echo);
    mark.is_some_and(|m| lock(&MARKS).iter().any(|(mark, _)| mark == m))
}

/// A port check from `local` to `remote` has begun.
pub fn checks(local: End, remote: End) {
    let mut checks = lock(&CHECKS);
    if checks.len() >= MOST_CHECKS {
        checks.retain(|_, t| t.elapsed() < REMEMBER);
        if checks.len() >= MOST_CHECKS {
            return;
        }
    }
    checks.insert((local, remote), Instant::now());
}

/// Whether this connection is one of those.
pub fn is_check(local: End, remote: End) -> bool {
    let checks = lock(&CHECKS);
    let noted = checks.get(&(local, remote));
    noted.is_some_and(|t| t.elapsed() < REMEMBER)
}

/// Forgets what is old. For now and then: checking all ports notes a lot.
pub fn tidy() {
    let mut checks = lock(&CHECKS);
    checks.retain(|_, t| t.elapsed() < REMEMBER);
    if checks.capacity() > 4 * checks.len() + 1024 {
        checks.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pings_are_known_by_their_mark() {
        let mark = *b"own-test";
        let ping = |kind: u8, mark: &Mark| [&[kind, 0, 0, 0, 0, 1, 0, 2][..], mark].concat();
        assert!(!is_ping(&ping(8, &mark)));
        let ours = Pings::with(mark);
        for kind in [0, 8, 128, 129] {
            assert!(is_ping(&ping(kind, &mark)));
        }
        assert!(!is_ping(&ping(3, &mark)) && !is_ping(&ping(8, b"another!")));
        assert!(!is_ping(&ping(8, &mark)[..15]) && !is_ping(&[]));
        let expired = [
            &[11, 0, 0, 0, 0, 0, 0, 0, 0x45],
            &[0; 19][..],
            &ping(8, &mark),
        ]
        .concat();
        assert!(is_ping(&expired) && !is_ping(&expired[..40]) && !is_ping(&expired[..9]));
        // The last answers are still on their way.
        drop(ours);
        assert!(is_ping(&ping(0, &mark)));
    }

    #[test]
    fn checks_are_known_by_both_ends() {
        let end = |port| ("192.0.2.77".parse().unwrap(), port);
        checks(end(1), end(2));
        assert!(is_check(end(1), end(2)) && !is_check(end(2), end(1)));
        tidy();
        assert!(is_check(end(1), end(2)));
    }
}
