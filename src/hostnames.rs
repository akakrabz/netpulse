//! Which name did a program ask for? A reverse lookup of an address often gives
//! something like `server-1-2-3.example-cdn.net`. The answers of name servers and
//! the greeting of a TLS connection say what was really wanted.
//!
//! All of this is data from strangers. Only names and addresses are kept.

use std::collections::{HashMap, VecDeque};
use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::Arc;

use crate::capture::Key;
use crate::devices::clean_text;
use crate::scan;

/// Addresses with a name to remember, and for how long, in seconds.
const MOST_NAMES: usize = 8192;
const REMEMBER: u64 = 86_400;
/// Questions to name servers that wait for an answer.
const MOST_QUESTIONS: usize = 256;
const WAIT_FOR_ANSWER: u64 = 10;
/// Answers read from one packet.
const MOST_ANSWERS: usize = 64;
/// Greetings that come in several packets.
const MOST_GREETINGS: usize = 64;
const LONGEST_GREETING: usize = 8192;
const WAIT_FOR_REST: u64 = 5;
/// Stands in for the real name when that one is encrypted.
const HIDDEN: &str = "cloudflare-ech.com";

struct Question {
    id: u16,
    key: Key,
    name: String,
    t: u64,
}

struct Greeting {
    data: Vec<u8>,
    /// Where the next packet has to begin.
    next: u32,
    t: u64,
}

/// Times are seconds of any steady clock.
#[derive(Default)]
pub struct Names {
    of: HashMap<IpAddr, (Arc<str>, u64)>,
    questions: VecDeque<Question>,
    greetings: HashMap<Key, Greeting>,
}

impl Names {
    /// The name that was last asked for and led to this address.
    pub fn of(&self, ip: IpAddr) -> Option<&Arc<str>> {
        self.of.get(&ip).map(|(name, _)| name)
    }

    /// A question of this machine to a name server.
    pub fn question(&mut self, key: &Key, payload: &[u8], now: u64) {
        let Some((id, name, _)) = question(payload, false) else {
            return;
        };
        self.questions
            .retain(|q| now.saturating_sub(q.t) <= WAIT_FOR_ANSWER);
        if self.questions.len() >= MOST_QUESTIONS {
            self.questions.pop_front();
        }
        self.questions.push_back(Question {
            id,
            key: *key,
            name,
            t: now,
        });
    }

    /// An answer counts only if it belongs to a question: anybody can send
    /// packets that look like one.
    pub fn answer(&mut self, key: &Key, payload: &[u8], now: u64) {
        let Some((id, name, rest)) = question(payload, true) else {
            return;
        };
        let asked = |q: &Question| q.id == id && q.key == *key && q.name == name;
        let Some(i) = self.questions.iter().position(asked) else {
            return;
        };
        self.questions.remove(i);
        let name: Arc<str> = name.into();
        for ip in addresses(payload, rest) {
            self.learn(ip, name.clone(), now);
        }
    }

    fn learn(&mut self, ip: IpAddr, name: Arc<str>, now: u64) {
        if self.of.len() >= MOST_NAMES && !self.of.contains_key(&ip) {
            // Make room for many at once: this looks at all of them.
            let mut ages: Vec<u64> = self.of.values().map(|(_, t)| *t).collect();
            let quarter = ages.len() / 4;
            let (_, limit, _) = ages.select_nth_unstable(quarter);
            let limit = *limit;
            self.of.retain(|_, (_, t)| *t > limit);
        }
        self.of.insert(ip, (name, now));
    }

    /// Data that this machine sends on a TLS connection. Gives the name in the
    /// greeting once it is complete enough.
    pub fn greeting(&mut self, key: &Key, seq: u32, data: &[u8], now: u64) -> Option<Arc<str>> {
        if data.is_empty() {
            return None;
        }
        let end = seq.wrapping_add(data.len() as u32);
        let found = match self.greetings.get_mut(key) {
            Some(g) if g.next == seq => {
                g.data.extend_from_slice(data);
                g.next = end;
                server_name(&g.data)
            }
            Some(_) if data[0] != 0x16 => return None,
            _ => server_name(data),
        };
        match found {
            Hello::Name(name) => {
                self.greetings.remove(key);
                let name: Arc<str> = Some(name).filter(|n| n != HIDDEN)?.into();
                self.learn(key.remote.0, name.clone(), now);
                return Some(name);
            }
            Hello::None => {
                self.greetings.remove(key);
            }
            Hello::More => {
                let most = |g: &Greeting| g.data.len() > LONGEST_GREETING;
                if self.greetings.get(key).is_some_and(most) {
                    self.greetings.remove(key);
                } else if self.greetings.len() < MOST_GREETINGS {
                    let new = || Greeting {
                        data: data.to_vec(),
                        next: end,
                        t: now,
                    };
                    self.greetings.entry(*key).or_insert_with(new);
                }
            }
        }
        None
    }

    /// Forgets what is old. For now and then.
    pub fn tidy(&mut self, now: u64) {
        self.greetings
            .retain(|_, g| now.saturating_sub(g.t) <= WAIT_FOR_REST);
        self.questions
            .retain(|q| now.saturating_sub(q.t) <= WAIT_FOR_ANSWER);
        self.of
            .retain(|_, (_, t)| now.saturating_sub(*t) <= REMEMBER);
    }
}

/// A host name in lower case, if it is one.
fn host_name(b: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(b).ok()?.trim_end_matches('.');
    let fits = (1..=253).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
        && name.parse::<IpAddr>().is_err();
    fits.then(|| name.to_ascii_lowercase())
}

fn be16(b: &[u8], at: usize) -> Option<usize> {
    let b = b.get(at..at + 2)?;
    Some(usize::from(b[0]) << 8 | usize::from(b[1]))
}

// ---------------------------------------------------------------- DNS ----

/// Reads the head of a message with one question for addresses: its number, the
/// name, and where the answers begin.
fn question(b: &[u8], is_answer: bool) -> Option<(u16, String, usize)> {
    let id = be16(b, 0)? as u16;
    // Response bit, and the kind of question: 0 is the usual one.
    let expect = if is_answer { 0x80 } else { 0 };
    if b.get(2)? & 0xf8 != expect || be16(b, 4)? != 1 {
        return None;
    }
    let mut name: Vec<u8> = Vec::new();
    let mut at = 12;
    loop {
        let len = usize::from(*b.get(at)?);
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 || name.len() + len > 253 {
            return None;
        }
        name.extend_from_slice(b.get(at..at + len)?);
        name.push(b'.');
        at += len;
    }
    let kind = be16(b, at)?;
    if !matches!(kind, 1 | 28) || be16(b, at + 2)? != 1 {
        return None;
    }
    Some((id, host_name(&name)?, at + 4))
}

/// The addresses in the answers that begin at `at`.
fn addresses(b: &[u8], mut at: usize) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut read = || {
        for _ in 0..be16(b, 6)?.min(MOST_ANSWERS) {
            at = skip_name(b, at)?;
            let (kind, len) = (be16(b, at)?, be16(b, at + 8)?);
            let data = b.get(at + 10..at + 10 + len)?;
            at += 10 + len;
            if let (1, Ok(a)) = (kind, <[u8; 4]>::try_from(data)) {
                out.push(IpAddr::from(Ipv4Addr::from(a)));
            }
            if let (28, Ok(a)) = (kind, <[u8; 16]>::try_from(data)) {
                out.push(IpAddr::from(Ipv6Addr::from(a)));
            }
        }
        Some(())
    };
    // What was read before a mistake is still good.
    let _ = read();
    // "Blocked" is often said with one of these.
    out.retain(|ip| !ip.is_unspecified() && !ip.is_loopback());
    out
}

fn skip_name(b: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *b.get(at)? {
            0 => return Some(at + 1),
            // The rest of the name is elsewhere.
            n if n >= 0xc0 => return Some(at + 2),
            n => at += 1 + usize::from(n),
        }
    }
}

// ---------------------------------------------------------------- TLS ----

#[derive(Debug, PartialEq)]
enum Hello {
    Name(String),
    /// The rest is in the next packet.
    More,
    None,
}

/// The server's name in a ClientHello (RFC 8446 and RFC 6066).
fn server_name(b: &[u8]) -> Hello {
    let starts_right = b.iter().zip([0x16, 3]).all(|(a, b)| *a == b)
        && b.get(2).is_none_or(|v| *v <= 4)
        && b.get(5).is_none_or(|t| *t == 1);
    if !starts_right {
        return Hello::None;
    }
    let Some(record) = be16(b, 3) else {
        return Hello::More;
    };
    let end = 5 + record;
    match find_name(&b[..b.len().min(end)]) {
        Some(found) => found,
        // The data ended early.
        None if b.len() < end => Hello::More,
        None => Hello::None,
    }
}

/// `None` if the data ends too soon.
fn find_name(b: &[u8]) -> Option<Hello> {
    // Record 5, type and length 4, version 2, random 32.
    let mut at = 43;
    at += 1 + usize::from(*b.get(at)?);
    at += 2 + be16(b, at)?;
    at += 1 + usize::from(*b.get(at)?);
    let end = at + 2 + be16(b, at)?;
    at += 2;
    while at + 4 <= end {
        let (kind, len) = (be16(b, at)?, be16(b, at + 2)?);
        if kind == 0 {
            // A list with, in practice, one entry: type 0, length, name.
            let len = be16(b, at + 7)?;
            let name = host_name(b.get(at + 9..at + 9 + len)?);
            return Some(name.map_or(Hello::None, Hello::Name));
        }
        at += 4 + len;
    }
    Some(Hello::None)
}

// ------------------------------------------------------------- reverse ----

/// The name that belongs to an address, if it has one. Whoever owns an address can
/// give it any name, so it counts only if the name leads back to the address. Can
/// take many seconds.
pub fn confirmed_name(ip: IpAddr) -> Option<String> {
    let name = reverse_lookup(ip)?;
    let mut back = (name.as_str(), 0).to_socket_addrs().ok()?;
    back.any(|a| a.ip().to_canonical() == ip).then_some(name)
}

fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let ip = match ip {
        IpAddr::V4(ip) => return scan::reverse_lookup(ip),
        IpAddr::V6(ip) => ip,
    };
    let mut host = [0 as libc::c_char; 256];
    // SAFETY: a zeroed sockaddr_in6 is valid; both lengths are those of what the
    // pointers lead to. On success there is a terminated string in `host`.
    let name = unsafe {
        let mut at: libc::sockaddr_in6 = std::mem::zeroed();
        at.sin6_family = libc::AF_INET6 as u16;
        at.sin6_addr.s6_addr = ip.octets();
        let r = libc::getnameinfo(
            (&raw const at).cast(),
            size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        );
        if r != 0 {
            return None;
        }
        CStr::from_ptr(host.as_ptr()).to_string_lossy()
    };
    clean_text(name.trim_end_matches('.'), 253)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::UDP;

    fn key(local: u16, remote: &str) -> Key {
        Key {
            proto: UDP,
            local: ("10.0.0.2".parse().unwrap(), local),
            remote: (remote.parse().unwrap(), 53),
        }
    }

    fn dns(id: u16, flags: u8, name: &str, kind: u8, answers: &[(u8, &[u8])]) -> Vec<u8> {
        let mut b = id.to_be_bytes().to_vec();
        b.extend([flags, 0, 0, 1, 0, answers.len() as u8, 0, 0, 0, 0]);
        for l in name.split('.') {
            b.push(l.len() as u8);
            b.extend(l.bytes());
        }
        b.extend([0, 0, kind, 0, 1]);
        for (kind, data) in answers {
            b.extend([0xc0, 12, 0, *kind, 0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            b.extend(*data);
        }
        b
    }

    fn hello(name: &str, before: usize) -> Vec<u8> {
        let mut ext = vec![0xaa, 0xaa];
        ext.extend((before as u16).to_be_bytes());
        ext.extend(vec![7; before]);
        let n = name.len() as u16;
        ext.extend([0, 0]);
        ext.extend((n + 5).to_be_bytes());
        ext.extend((n + 3).to_be_bytes());
        ext.push(0);
        ext.extend(n.to_be_bytes());
        ext.extend(name.bytes());
        let mut body = vec![3, 3];
        body.extend([1; 32]);
        body.extend([4, 1, 2, 3, 4]);
        body.extend([0, 2, 0x13, 1, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut b = vec![0x16, 3, 1];
        b.extend((body.len() as u16 + 4).to_be_bytes());
        b.extend([1, 0]);
        b.extend((body.len() as u16).to_be_bytes());
        b.extend(body);
        b
    }

    #[test]
    fn an_address_gets_the_name_that_was_asked_for() {
        let mut n = Names::default();
        let k = key(5000, "10.0.0.1");
        n.question(&k, &dns(7, 1, "www.GitHub.com", 1, &[]), 0);
        // An alias, then the address.
        let a = dns(
            7,
            0x81,
            "www.github.com",
            1,
            &[(5, &[0]), (1, &[140, 82, 1, 2])],
        );
        n.answer(&k, &a, 1);
        let ip = "140.82.1.2".parse().unwrap();
        assert_eq!(n.of(ip).map(|n| &**n), Some("www.github.com"));
        n.tidy(REMEMBER + 2);
        assert_eq!(n.of(ip), None);
    }

    #[test]
    fn answers_nobody_asked_for_are_ignored() {
        let mut n = Names::default();
        let k = key(5000, "10.0.0.1");
        let answer = |id, name| dns(id, 0x81, name, 1, &[(1, &[6, 6, 6, 6])]);
        n.answer(&k, &answer(7, "bank.example"), 0);
        n.question(&k, &dns(7, 1, "a.example", 1, &[]), 0);
        n.answer(&k, &answer(8, "a.example"), 0);
        n.answer(&k, &answer(7, "bank.example"), 0);
        n.answer(&key(5001, "10.0.0.1"), &answer(7, "a.example"), 0);
        n.answer(&key(5000, "10.0.0.9"), &answer(7, "a.example"), 0);
        let ip = "6.6.6.6".parse().unwrap();
        assert_eq!(n.of(ip), None);
        n.answer(&k, &answer(7, "a.example"), 0);
        assert!(n.of(ip).is_some());
        // Every question is answered once.
        n.of.clear();
        n.answer(&k, &answer(7, "a.example"), 0);
        assert_eq!(n.of(ip), None);
    }

    #[test]
    fn blocked_names_and_odd_names_teach_nothing() {
        let mut n = Names::default();
        let k = key(1, "10.0.0.1");
        for (name, ip) in [("ads.example", [0, 0, 0, 0]), ("a b.example", [1, 2, 3, 4])] {
            n.question(&k, &dns(1, 1, name, 1, &[]), 0);
            n.answer(&k, &dns(1, 0x81, name, 1, &[(1, &ip)]), 0);
        }
        assert!(n.of.is_empty());
    }

    #[test]
    fn everything_has_a_limit() {
        let mut n = Names::default();
        for i in 0..MOST_NAMES as u32 + 500 {
            n.learn(
                IpAddr::from(Ipv4Addr::from(i)),
                "a.example".into(),
                i.into(),
            );
        }
        assert!(n.of.len() <= MOST_NAMES);
        for i in 0..1000 {
            n.question(&key(i, "10.0.0.1"), &dns(i, 1, "a.example", 1, &[]), 0);
            n.greeting(&key(i, "1.1.1.1"), 1, &hello("a.example", 0)[..9], 0);
        }
        assert_eq!(n.questions.len(), MOST_QUESTIONS);
        assert_eq!(n.greetings.len(), MOST_GREETINGS);
        n.tidy(WAIT_FOR_ANSWER + 1);
        assert!(n.questions.is_empty() && n.greetings.is_empty());
    }

    #[test]
    fn a_greeting_in_one_packet_and_in_three() {
        let mut n = Names::default();
        let k = key(1, "1.1.1.1");
        let g = hello("Example.com", 0);
        assert_eq!(n.greeting(&k, 5, &g, 0).as_deref(), Some("example.com"));
        assert_eq!(n.of(k.remote.0).map(|n| &**n), Some("example.com"));

        let g = hello("long.example", 2500);
        let mut seq = u32::MAX - 1000;
        let mut got = None;
        for part in g.chunks(1200) {
            assert_eq!(got, None);
            got = n.greeting(&k, seq, part, 0);
            // Sent again: ignored.
            n.greeting(&k, seq, part, 0);
            seq = seq.wrapping_add(part.len() as u32);
        }
        assert_eq!(got.as_deref(), Some("long.example"));
    }

    #[test]
    fn a_hidden_name_does_not_replace_a_known_one() {
        let mut n = Names::default();
        let k = key(1, "1.1.1.1");
        n.learn(k.remote.0, "real.example".into(), 0);
        assert_eq!(n.greeting(&k, 5, &hello(HIDDEN, 0), 0), None);
        assert_eq!(n.of(k.remote.0).map(|n| &**n), Some("real.example"));
    }

    #[test]
    fn nonsense_is_survived() {
        let good = [
            hello("example.com", 3),
            dns(
                1,
                0x81,
                "a.example",
                1,
                &[(1, &[1, 2, 3, 4]), (28, &[1; 16])],
            ),
        ];
        for g in &good {
            for cut in 0..=g.len() {
                assert!(!matches!(server_name(&g[..cut]), Hello::Name(_)) || cut == g.len());
                for at in 0..cut {
                    for v in [0, 1, 0x3f, 0x7f, 0xc0, 0xff] {
                        let mut b = g[..cut].to_vec();
                        b[at] = v;
                        server_name(&b);
                        if let Some((_, _, rest)) = question(&b, true) {
                            addresses(&b, rest);
                        }
                    }
                }
            }
        }
        assert_eq!(server_name(b"GET / HTTP/1.1"), Hello::None);
        assert_eq!(server_name(&[0x16]), Hello::More);
    }
}
