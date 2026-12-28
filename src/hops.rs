//! Which routers are on the way to the internet? A ping that may pass only so
//! many of them is reported by the one where that number ran out, which is how
//! traceroute finds them.
//!
//! Routers send such reports when they have time. One that is slow or leaves some
//! out means nothing if the hops after it are fine, so a stretch is judged only by
//! what all later hops show too.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::netif;
use crate::ping::PingSocket;
use crate::scan;
use crate::util::{lock, random_bytes};

const MOST_HOPS: u8 = 30;
const AT_ONCE: usize = 8;
const TRIES: u32 = 3;
const TIMEOUT: Duration = Duration::from_secs(1);

const LOOK_EVERY: Duration = Duration::from_secs(300);
/// A sign that the way has changed is followed up at once, but not more often
/// than this. If it turns out to be none, the next has to wait twice as long.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// Lost pings to the provider in a row, with the internet there, that are a sign.
const SILENT_FOR_LOOK: u32 = 3;
/// The hops that are not pinged every second anyway.
const PING_EVERY: Duration = Duration::from_secs(5);
/// The page asks every second while somebody looks at it.
const LOOKED_AT: Duration = Duration::from_secs(5);
const TICK: Duration = Duration::from_secs(1);

/// Reply times and losses are those of this long.
const RECENT: Duration = Duration::from_secs(120);
/// An address that has been silent for this long is no longer there.
const FORGET: Duration = Duration::from_secs(600);

/// From where on a stretch is pointed out. The first one is a cable or Wi-Fi.
const SLOW_AT_HOME: f32 = 30.0;
const SLOW: f32 = 100.0;
const LOSSY: f32 = 0.02;
/// Fewer lost pings are chance, and so is no loss among fewer than `ENOUGH`.
const FEWEST_LOST: u32 = 3;
const ENOUGH: u32 = 30;

#[derive(Clone, Default)]
struct Hop {
    /// Where its answers came from and when, the latest first. Providers share the
    /// traffic between routers, so there can be several.
    ips: Vec<(Ipv4Addr, Instant)>,
    /// `None`: lost.
    pings: VecDeque<(Instant, Option<f32>)>,
}

impl Hop {
    fn ip(&self) -> Option<Ipv4Addr> {
        self.ips.first().map(|(ip, _)| *ip)
    }

    fn knows(&self, ip: Ipv4Addr) -> bool {
        self.ips.iter().any(|(known, _)| *known == ip)
    }

    /// An answer from somebody new says nothing about the one who was here before.
    fn heard(&mut self, ip: Ipv4Addr, now: Instant) {
        if !self.knows(ip) {
            self.pings.clear();
        }
        self.ips
            .retain(|(known, at)| *known != ip && now.saturating_duration_since(*at) < FORGET);
        self.ips.insert(0, (ip, now));
    }

    fn silent_for_long(&self, now: Instant) -> bool {
        let last = self.ips.first();
        last.is_none_or(|(_, at)| now.saturating_duration_since(*at) >= FORGET)
    }

    fn note(&mut self, ms: Option<f32>, now: Instant) {
        self.pings.push_back((now, ms));
        while let Some((at, _)) = self.pings.front() {
            if now.saturating_duration_since(*at) <= RECENT {
                break;
            }
            self.pings.pop_front();
        }
    }

    fn numbers(&self, now: Instant) -> Numbers {
        let recent = self
            .pings
            .iter()
            .filter(|(at, _)| now.saturating_duration_since(*at) <= RECENT);
        let mut n = Numbers::default();
        let mut times = Vec::new();
        for (_, ms) in recent {
            n.sent += 1;
            match ms {
                Some(ms) => times.push(*ms),
                None => n.lost += 1,
            }
        }
        times.sort_by(f32::total_cmp);
        n.ms = times.get(times.len() / 2).copied();
        n
    }
}

/// Times in milliseconds.
#[derive(Clone, Copy, Default, Serialize)]
struct Numbers {
    /// The median.
    ms: Option<f32>,
    sent: u32,
    lost: u32,
}

/// The stretch that ends at a hop.
#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize)]
struct Stretch {
    /// What it adds to the reply time.
    adds: Option<f32>,
    slow: bool,
    lossy: bool,
}

/// `hops` begins with the first one and ends with the target. `home` is the number
/// of them up to the router.
fn judge(hops: &[Numbers], home: usize) -> Vec<Stretch> {
    let share = |n: &Numbers| n.lost as f32 / n.sent.max(1) as f32;
    // From the far end: the least that this hop and all after it show.
    let mut ms: Option<f32> = None;
    let mut loss: Option<f32> = None;
    let mut least = Vec::with_capacity(hops.len());
    for n in hops.iter().rev() {
        if let Some(own) = n.ms {
            ms = Some(ms.map_or(own, |later| later.min(own)));
        }
        let own_loss = loss.map_or(share(n), |later| later.min(share(n)));
        if n.sent >= ENOUGH {
            loss = Some(own_loss);
        }
        least.push((n.ms.and(ms), loss.map(|_| own_loss).filter(|_| n.sent > 0)));
    }
    let (mut ms, mut loss) = (0.0, 0.0);
    let stretches = hops.iter().zip(least.into_iter().rev()).enumerate();
    stretches
        .map(|(i, (n, (least_ms, least_loss)))| {
            let mut s = Stretch::default();
            if let Some(v) = least_ms {
                let adds: f32 = v - ms;
                s.adds = Some(adds);
                s.slow = adds >= if i < home { SLOW_AT_HOME } else { SLOW };
                ms = v;
            }
            if let Some(v) = least_loss {
                s.lossy = n.lost >= FEWEST_LOST && v - loss >= LOSSY;
                // One lucky hop does not wash the ones before it clean.
                loss = loss.max(v);
            }
            s
        })
        .collect()
}

/// The routers in order, `None` for one that does not answer, and whether the
/// target answered after them.
#[derive(Debug, Default, PartialEq)]
struct Found {
    hops: Vec<Option<Ipv4Addr>>,
    reached: bool,
}

/// What the pings of every second found.
pub struct Round {
    pub router: Option<(Ipv4Addr, Option<f32>)>,
    /// How far the ping to the provider went, and who answered. `None` if none was
    /// sent.
    pub provider: Option<(u8, Option<(Ipv4Addr, f32)>)>,
    pub target: Option<f32>,
}

#[derive(Default)]
struct State {
    router: Option<Ipv4Addr>,
    /// The way leads through a tunnel, so the router at home is not one of `hops`.
    tunnel: bool,
    hops: Vec<Hop>,
    reached: bool,
    target: Hop,

    /// There was a round, so the router is known.
    watching: bool,
    /// When the way was last looked for.
    looked: Option<Instant>,
    look_again: Duration,
    sign: bool,
    pinged: Option<Instant>,
    /// Rounds in a row without the provider and without the target.
    provider_silent: u32,
    target_silent: u32,

    asked: Option<Instant>,
    names: HashMap<Ipv4Addr, Option<String>>,
}

impl State {
    /// How many of `hops` are at home: the router, if packets pass it in the open.
    fn home(&self) -> usize {
        usize::from(self.router.is_some() && !self.tunnel)
    }

    /// The first hop after the router that answers, as an index.
    fn provider(&self) -> Option<usize> {
        let after = usize::from(self.router.is_some());
        let later = self.hops.iter().enumerate().skip(after);
        let mut others = later.filter(|(_, h)| h.ip().is_some() && h.ip() != self.router);
        others.next().map(|(i, _)| i).filter(|_| !self.tunnel)
    }

    fn note(&mut self, r: &Round, tunnel: bool, now: Instant) {
        self.watching = true;
        let router = r.router.map(|(ip, _)| ip);
        if router.is_some() && (router, tunnel) != (self.router, self.tunnel) {
            // Another network: nothing known so far is true here.
            *self = State {
                watching: true,
                router,
                tunnel,
                asked: self.asked,
                ..State::default()
            };
        }
        if self.hops.len() < self.home() {
            self.hops.push(Hop::default());
        }
        let router = self.hops.first_mut().filter(|_| !tunnel);
        if let (Some((ip, ms)), Some(hop)) = (r.router, router) {
            if ms.is_some() {
                hop.heard(ip, now);
            }
            hop.note(ms, now);
        }
        // The way may have been found anew since that ping went out.
        let i = self.provider();
        let provider = r
            .provider
            .filter(|(ttl, _)| i == usize::from(*ttl).checked_sub(1));
        if let (Some((_, answer)), Some(i)) = (provider, i) {
            self.sign |= self.answered(i, answer, now);
            self.provider_silent = match answer {
                Some(_) => 0,
                None => self.provider_silent + u32::from(r.target.is_some()),
            };
            self.sign |= self.provider_silent == SILENT_FOR_LOOK;
        }
        self.target.note(r.target, now);
        if r.target.is_none() {
            self.target_silent += 1;
        } else {
            self.sign |= self.target_silent >= SILENT_FOR_LOOK;
            self.target_silent = 0;
        }
    }

    /// Notes what a ping to hop `i` brought. True if somebody new answered.
    fn answered(&mut self, i: usize, answer: Option<(Ipv4Addr, f32)>, now: Instant) -> bool {
        let Some(hop) = self.hops.get_mut(i) else {
            return false;
        };
        let new = answer.is_some_and(|(ip, _)| !hop.knows(ip));
        if let Some((ip, _)) = answer {
            hop.heard(ip, now);
        }
        hop.note(answer.map(|(_, ms)| ms), now);
        new
    }

    fn look_is_due(&self, now: Instant) -> bool {
        let Some(looked) = self.looked else {
            return self.watching;
        };
        let wait = if self.sign {
            self.look_again
        } else {
            LOOK_EVERY
        };
        now.saturating_duration_since(looked) >= wait
    }

    fn found(&mut self, mut found: Found, now: Instant) {
        self.look_again = if self.sign || self.looked.is_none() {
            (self.look_again * 2).clamp(LOOK_AGAIN, LOOK_EVERY)
        } else {
            LOOK_AGAIN
        };
        self.looked = Some(now);
        self.sign = found == Found::default();
        self.provider_silent = 0;
        // During an outage it ends early. That is not the way.
        if self.reached && !found.reached {
            return;
        }
        // The router answers pings of its own, even if it does not report.
        let home = self.home();
        if found.hops.len() < home {
            found.hops.push(None);
        }
        let known = self.hops.iter().zip(&found.hops);
        let changed = self.hops.len() != found.hops.len()
            || known
                .filter_map(|(hop, ip)| Some((hop, (*ip)?)))
                .any(|(hop, ip)| hop.ip().is_some() && !hop.knows(ip));
        if changed {
            self.look_again = LOOK_AGAIN;
            // Its numbers are those of another way.
            self.target = Hop::default();
        }
        self.reached = found.reached;
        self.hops.resize_with(found.hops.len(), Hop::default);
        for (i, (hop, ip)) in self.hops.iter_mut().zip(found.hops).enumerate() {
            match ip {
                Some(ip) => {
                    hop.heard(ip, now);
                    if changed {
                        // So that a return to the old way is a sign again.
                        hop.ips.truncate(1);
                    }
                }
                None if i >= home && (changed || hop.silent_for_long(now)) => {
                    *hop = Hop::default();
                }
                None => {}
            }
        }
        let hops = &self.hops;
        self.names
            .retain(|ip, name| name.is_some() && hops.iter().any(|h| h.knows(*ip)));
    }

    fn is_looked_at(&self, now: Instant) -> bool {
        self.asked
            .is_some_and(|t| now.saturating_duration_since(t) < LOOKED_AT)
    }

    /// The hops to ping now, as indices. The router, the provider and the target
    /// are pinged every second already.
    fn pings_due(&mut self, now: Instant) -> Vec<usize> {
        let rested = |t| now.saturating_duration_since(t) >= PING_EVERY;
        if !self.is_looked_at(now) || !self.pinged.is_none_or(rested) {
            return Vec::new();
        }
        self.pinged = Some(now);
        let provider = self.provider();
        let hops = self.hops.iter().enumerate().skip(self.home());
        hops.filter(|(i, h)| h.ip().is_some() && Some(*i) != provider)
            .map(|(i, _)| i)
            .collect()
    }

    fn nameless(&self, now: Instant) -> Option<Ipv4Addr> {
        let mut ips = self.hops.iter().filter_map(Hop::ip);
        ips.find(|ip| self.is_looked_at(now) && !self.names.contains_key(ip))
    }

    fn overview(&self, now: Instant) -> Overview {
        let home = self.home();
        let provider = self.provider();
        let mut numbers: Vec<Numbers> = self.hops.iter().map(|h| h.numbers(now)).collect();
        numbers.push(self.target.numbers(now));
        let stretches = judge(&numbers, home);
        let mut rows = numbers.into_iter().zip(stretches);
        let target = rows.next_back().unwrap_or_default();
        let rows = self.hops.iter().zip(rows).enumerate();
        let rows = rows.map(|(i, (hop, (numbers, stretch)))| Row {
            ip: hop.ip(),
            also: hop.ips.iter().skip(1).map(|(ip, _)| *ip).collect(),
            name: hop
                .ip()
                .and_then(|ip| self.names.get(&ip).cloned().flatten()),
            role: match i {
                0 if home == 1 => Some("router"),
                _ if Some(i) == provider => Some("provider"),
                _ => None,
            },
            numbers,
            stretch,
        });
        Overview {
            tunnel: self.tunnel,
            reached: self.reached,
            minutes: RECENT.as_secs() / 60,
            hops: rows.collect(),
            target: Row {
                role: Some("internet"),
                numbers: target.0,
                stretch: target.1,
                ..Row::default()
            },
        }
    }
}

#[derive(Default, Serialize)]
struct Row {
    ip: Option<Ipv4Addr>,
    /// Others that have answered in its place lately.
    also: Vec<Ipv4Addr>,
    name: Option<String>,
    role: Option<&'static str>,
    #[serde(flatten)]
    numbers: Numbers,
    #[serde(flatten)]
    stretch: Stretch,
}

/// The way as the page shows it.
#[derive(Serialize)]
pub struct Overview {
    tunnel: bool,
    /// The number of hops is known.
    reached: bool,
    /// How far back the numbers go.
    minutes: u64,
    hops: Vec<Row>,
    target: Row,
}

#[derive(Default)]
pub struct Hops {
    state: Mutex<State>,
}

impl Hops {
    /// How far a ping has to go to end at the provider.
    pub fn provider(&self) -> Option<u8> {
        let i = lock(&self.state).provider()?;
        u8::try_from(i + 1).ok()
    }

    pub fn note(&self, r: &Round, target: Ipv4Addr) {
        let router = r.router.map(|(ip, _)| ip);
        let tunnel = router.is_some_and(|ip| netif::by_tunnel(target, ip));
        lock(&self.state).note(r, tunnel, Instant::now());
    }

    /// Asking for it keeps all hops being pinged for a moment.
    pub fn overview(&self) -> Overview {
        let mut s = lock(&self.state);
        let now = Instant::now();
        s.asked = Some(now);
        s.overview(now)
    }

    /// Looks for the way and pings its hops, for as long as the program runs.
    pub fn run(&self, target: Ipv4Addr) {
        // Without the right to ping, there is a note about that already.
        let Ok(mut pinger) = Pinger::open(target) else {
            return;
        };
        loop {
            let now = Instant::now();
            if lock(&self.state).look_is_due(now) {
                let found = pinger.find();
                lock(&self.state).found(found, now);
            }
            let hops = lock(&self.state).pings_due(now);
            if !hops.is_empty() {
                let ttls: Vec<u8> = hops.iter().map(|i| *i as u8 + 1).collect();
                let answers = pinger.ping(&ttls);
                let mut s = lock(&self.state);
                for (i, answer) in hops.into_iter().zip(answers) {
                    let answer = answer.filter(|a| a.expired).map(|a| (a.from, a.ms));
                    s.sign |= s.answered(i, answer, now);
                }
            }
            thread::sleep(TICK);
        }
    }

    /// Looks up names, for as long as the program runs. Apart from the pings, since
    /// each can take seconds.
    pub fn find_names(&self) {
        loop {
            let ip = lock(&self.state).nameless(Instant::now());
            let Some(ip) = ip else {
                thread::sleep(TICK);
                continue;
            };
            let name = scan::reverse_lookup(ip);
            lock(&self.state).names.insert(ip, name);
        }
    }
}

struct Reply {
    from: Ipv4Addr,
    ms: f32,
    expired: bool,
}

/// Pings that go only part of the way to the target.
struct Pinger {
    sock: PingSocket,
    target: Ipv4Addr,
    seq: u16,
}

impl Pinger {
    fn open(target: Ipv4Addr) -> io::Result<Pinger> {
        let mut cookie = [0u8; 8];
        cookie.copy_from_slice(&random_bytes(8)?);
        let sock = PingSocket::open(cookie)?;
        Ok(Pinger {
            sock,
            target,
            seq: 0,
        })
    }

    /// One ping for each distance.
    fn ping(&mut self, ttls: &[u8]) -> Vec<Option<Reply>> {
        let first = self.seq;
        let mut sent = Vec::with_capacity(ttls.len());
        for ttl in ttls {
            sent.push(Instant::now());
            // One that cannot be sent is as good as lost.
            let _ = self.sock.send_as_far_as(*ttl, self.target, self.seq);
            self.seq = self.seq.wrapping_add(1);
        }
        let mut replies: Vec<Option<Reply>> = ttls.iter().map(|_| None).collect();
        let began = Instant::now();
        while replies.iter().any(Option::is_none) {
            let left = TIMEOUT.saturating_sub(began.elapsed());
            if left.is_zero() {
                break;
            }
            let Some(a) = self.sock.recv(left.max(Duration::from_millis(1))) else {
                continue;
            };
            let i = usize::from(a.seq.wrapping_sub(first));
            if let (Some(reply @ None), Some(sent)) = (replies.get_mut(i), sent.get(i)) {
                *reply = Some(Reply {
                    from: a.from,
                    ms: sent.elapsed().as_secs_f32() * 1000.0,
                    expired: a.expired,
                });
            }
        }
        replies
    }

    fn find(&mut self) -> Found {
        let mut hops: Vec<Option<Ipv4Addr>> = Vec::new();
        let mut reached = false;
        let all: Vec<u8> = (1..=MOST_HOPS).collect();
        for ttls in all.chunks(AT_ONCE) {
            let replies = self.ping(ttls);
            reached = replies.iter().flatten().any(|r| !r.expired);
            let routers = replies.into_iter();
            hops.extend(
                routers
                    .take_while(|r| r.as_ref().is_none_or(|r| r.expired))
                    .map(|r| r.map(|r| r.from)),
            );
            if reached {
                break;
            }
        }
        if !reached {
            let last = hops.iter().rposition(Option::is_some);
            hops.truncate(last.map_or(0, |i| i + 1));
        }
        for _ in 1..TRIES {
            let silent = hops.iter().zip(&all).filter(|(h, _)| h.is_none());
            let silent: Vec<u8> = silent.map(|(_, ttl)| *ttl).collect();
            if silent.is_empty() {
                break;
            }
            for (ttl, reply) in silent.iter().zip(self.ping(&silent)) {
                let i = usize::from(*ttl) - 1;
                match (reply, hops.get_mut(i)) {
                    (Some(r), Some(hop)) if r.expired => *hop = Some(r.from),
                    // The target itself, whose answer went missing before.
                    (Some(_), Some(_)) => {
                        hops.truncate(i);
                        reached = true;
                    }
                    _ => {}
                }
            }
        }
        Found { hops, reached }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    fn numbers(ms: f32, lost: u32) -> Numbers {
        Numbers {
            ms: (lost < 100).then_some(ms),
            sent: 100,
            lost,
        }
    }

    fn adds(hops: &[Numbers]) -> Vec<Option<f32>> {
        judge(hops, 1).iter().map(|s| s.adds).collect()
    }

    /// Which stretches are pointed out, as indices.
    fn slow_and_lossy(hops: &[Numbers]) -> (Vec<usize>, Vec<usize>) {
        let all = judge(hops, 1);
        let which = |f: fn(&Stretch) -> bool| (0..all.len()).filter(|i| f(&all[*i])).collect();
        (which(|s| s.slow), which(|s| s.lossy))
    }

    #[test]
    fn a_bad_hop_means_nothing_if_those_after_it_are_fine() {
        let way = [
            numbers(1.0, 0),
            numbers(9.0, 0),
            numbers(300.0, 60),
            numbers(15.0, 0),
        ];
        assert_eq!(adds(&way), [Some(1.0), Some(8.0), Some(6.0), Some(0.0)]);
        assert_eq!(slow_and_lossy(&way), (vec![], vec![]));
        // One that has stopped answering and one that never did.
        let way = [
            numbers(1.0, 0),
            numbers(0.0, 100),
            Numbers::default(),
            numbers(15.0, 0),
        ];
        assert_eq!(adds(&way), [Some(1.0), None, None, Some(14.0)]);
        assert_eq!(slow_and_lossy(&way), (vec![], vec![]));
    }

    #[test]
    fn trouble_belongs_to_the_first_stretch_from_which_all_show_it() {
        let slow_wifi = [numbers(80.0, 0), numbers(90.0, 0), numbers(95.0, 0)];
        assert_eq!(slow_and_lossy(&slow_wifi), (vec![0], vec![]));
        let lossy_line = [numbers(1.0, 0), numbers(9.0, 12), numbers(12.0, 10)];
        assert_eq!(slow_and_lossy(&lossy_line), (vec![], vec![1]));
        // The provider's router leaves out some, and beyond it more go missing.
        let both = [numbers(1.0, 0), numbers(9.0, 30), numbers(150.0, 10)];
        assert_eq!(slow_and_lossy(&both), (vec![2], vec![1]));
        let dead = [numbers(1.0, 0), numbers(0.0, 100), numbers(0.0, 100)];
        assert_eq!(slow_and_lossy(&dead), (vec![], vec![1]));
        assert_eq!(judge(&[], 0), []);
    }

    #[test]
    fn a_few_pings_prove_nothing() {
        // No loss at a hop with few pings does not clear the stretch before it.
        let few = Numbers {
            ms: Some(9.0),
            sent: 10,
            lost: 0,
        };
        let way = [numbers(1.0, 8), few, numbers(12.0, 9)];
        assert_eq!(slow_and_lossy(&way), (vec![], vec![0]));
        // Too early to say anything about loss.
        let early = Numbers {
            ms: Some(9.0),
            sent: 10,
            lost: 5,
        };
        assert_eq!(slow_and_lossy(&[early, early]), (vec![], vec![]));
        assert_eq!(
            slow_and_lossy(&[numbers(1.0, 2), numbers(9.0, 2)]),
            (vec![], vec![])
        );
    }

    struct World {
        s: State,
        now: Instant,
    }

    impl World {
        fn new(hops: &[Option<Ipv4Addr>]) -> World {
            let mut w = World {
                s: State::default(),
                now: Instant::now(),
            };
            w.second(None, Some(12.0));
            w.look(hops, true);
            w
        }

        fn look(&mut self, hops: &[Option<Ipv4Addr>], reached: bool) {
            let hops = hops.to_vec();
            self.s.found(Found { hops, reached }, self.now);
        }

        fn second(&mut self, provider: Option<Ipv4Addr>, target: Option<f32>) {
            let r = Round {
                router: Some((HOME, Some(1.0))),
                provider: self
                    .s
                    .provider()
                    .map(|i| (i as u8 + 1, provider.map(|ip| (ip, 8.0)))),
                target,
            };
            self.s.note(&r, false, self.now);
            self.now += Duration::from_secs(1);
        }

        fn due(&self) -> bool {
            self.s.look_is_due(self.now)
        }

        fn ips(&self) -> Vec<Option<Ipv4Addr>> {
            self.s.hops.iter().map(Hop::ip).collect()
        }
    }

    #[test]
    fn the_provider_is_the_first_after_the_router_that_answers() {
        let way = [Some(HOME), None, Some(ip(3)), Some(ip(4))];
        let mut w = World::new(&way);
        assert_eq!(w.s.provider(), Some(2));
        w.s.asked = Some(w.now);
        assert_eq!(
            w.s.pings_due(w.now),
            [3],
            "the others are pinged every second"
        );
        assert!(w.s.pings_due(w.now).is_empty(), "not so soon again");
        assert!(
            w.s.pings_due(w.now + LOOKED_AT + PING_EVERY).is_empty(),
            "nobody looks"
        );
        w.second(Some(ip(3)), Some(12.0));
        let rows = w.s.overview(w.now);
        let roles: Vec<_> = rows.hops.iter().map(|r| r.role).collect();
        assert_eq!(roles, [Some("router"), None, Some("provider"), None]);

        // Behind a tunnel nobody can tell who that is.
        let r = Round {
            router: Some((HOME, Some(1.0))),
            provider: None,
            target: None,
        };
        w.s.note(&r, true, w.now);
        w.look(&[Some(ip(1)), Some(ip(2))], true);
        assert_eq!(w.s.provider(), None);
        w.s.note(&r, true, w.now);
        assert_eq!(w.ips(), [Some(ip(1)), Some(ip(2))]);
        // Without a router it is the very first.
        let mut s = State::default();
        s.found(
            Found {
                hops: vec![Some(ip(1))],
                reached: true,
            },
            w.now,
        );
        assert_eq!(s.provider(), Some(0));
        // Nobody answers at all.
        let mut w = World::new(&[]);
        w.look(&[], false);
        assert!(w.s.provider().is_none() && w.s.sign, "worth another look");
        w.second(None, Some(12.0));
        assert_eq!(w.ips(), [Some(HOME)]);
        assert_eq!(World::new(&[Some(HOME), None]).s.provider(), None);
    }

    #[test]
    fn a_sign_of_change_is_followed_up() {
        let way = [Some(HOME), Some(ip(2)), Some(ip(3))];
        let mut w = World::new(&way);
        for _ in 0..60 {
            w.second(Some(ip(2)), Some(12.0));
        }
        assert!(!w.due());
        // Silence of the provider alone.
        w.second(None, Some(12.0));
        w.second(None, Some(12.0));
        assert!(!w.due());
        w.second(None, Some(12.0));
        assert!(w.due());
        w.look(&[Some(HOME), Some(ip(7)), Some(ip(8)), Some(ip(3))], true);
        assert_eq!(w.ips(), [Some(HOME), Some(ip(7)), Some(ip(8)), Some(ip(3))]);
        let old = [&w.s.hops[1], &w.s.target];
        assert!(old.iter().all(|h| h.pings.is_empty()), "new numbers");
        assert!(!w.due());
        // Somebody else answers.
        for _ in 0..60 {
            w.second(Some(ip(7)), Some(12.0));
        }
        w.second(Some(ip(2)), Some(12.0));
        assert!(w.due());
        w.look(&way, true);
        // An outage is no sign, its end is one.
        for _ in 0..60 {
            w.second(None, None);
        }
        assert!(!w.due());
        w.second(Some(ip(2)), Some(12.0));
        assert!(w.due());
        // Every few minutes anyway.
        w.look(&way, true);
        w.now += LOOK_EVERY;
        assert!(w.due());
    }

    #[test]
    fn routers_that_take_turns_are_one_hop() {
        let mut w = World::new(&[Some(HOME), Some(ip(2)), Some(ip(3))]);
        let mut looks = 0;
        for i in 0..240 {
            w.second(Some(ip(2 + 50 * (i % 2))), Some(12.0));
            if w.due() {
                looks += 1;
                w.look(&[Some(HOME), Some(ip(52)), Some(ip(3))], true);
            }
        }
        assert_eq!(looks, 1);
        let row = &w.s.overview(w.now).hops[1];
        assert_eq!((row.ip, &row.also[..]), (Some(ip(52)), &[ip(2)][..]));
        assert_eq!((row.numbers.lost, row.role), (0, Some("provider")));
    }

    #[test]
    fn a_provider_that_ignores_most_pings_is_not_looked_for_all_the_time() {
        let way = [Some(HOME), Some(ip(2)), Some(ip(3))];
        let mut w = World::new(&way);
        let mut looks = 0;
        for i in 0..3600 {
            w.second((i % 10 == 0).then_some(ip(2)), Some(12.0));
            if w.due() {
                looks += 1;
                w.look(&way, true);
            }
        }
        assert!(looks <= 16, "{looks}");
        let way = [numbers(1.0, 0), numbers(8.0, 90), numbers(12.0, 0)];
        assert_eq!(slow_and_lossy(&way), (vec![], vec![]));
    }

    #[test]
    fn an_outage_does_not_shorten_the_way() {
        let way = [Some(HOME), Some(ip(2)), None, Some(ip(3))];
        let mut w = World::new(&way);
        w.look(&[Some(HOME)], false);
        assert_eq!(w.ips(), way);
        // One that keeps silent for long is given up, others are not.
        w.look(&[Some(HOME), Some(ip(2)), None, None], true);
        assert_eq!(w.ips(), way);
        w.now += FORGET;
        w.look(&[Some(HOME), Some(ip(2)), None, None], true);
        assert_eq!(w.ips(), [Some(HOME), Some(ip(2)), None, None]);
        // Another network, another way.
        let there = Ipv4Addr::new(172, 16, 0, 1);
        let r = Round {
            router: Some((there, None)),
            provider: None,
            target: None,
        };
        w.s.note(&r, false, w.now);
        assert_eq!(w.ips(), [None], "the router, which does not answer");
        assert!(w.due());
    }
}
