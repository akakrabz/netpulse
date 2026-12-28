//! How many packets get lost, and how evenly do the others arrive? Sends many
//! small ones in quick succession, like games and calls do, and times the
//! answers.
//!
//! A round is a ping and a DNS query to the same address on the internet, and a
//! ping to the router, which tells trouble at home from trouble further out.
//! Many networks throttle pings, which looks like loss that nothing else
//! suffers from. DNS is ordinary UDP traffic, but not everybody answers it. So
//! both are sent, and `choose` says which of them to believe.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::ping::{Answer, PingSocket};
use crate::util::random_bytes;

/// How long answers may take after the last packet went out. A clogged line gets
/// twice the time of the slowest answer so far, or slow would look like lost.
const GRACE: Duration = Duration::from_secs(1);
const MOST_GRACE: Duration = Duration::from_secs(5);
/// A line that was idle delays the first packet: the radio of a phone or a
/// Wi-Fi card has to wake up, or an address must be looked up. That can take
/// seconds (Padmanabhan et al., "Timeouts: Beware Surprisingly High Delay").
const WAKE_EVERY: Duration = Duration::from_millis(200);
const WAKE_FOR: Duration = Duration::from_secs(3);
const TELL_EVERY: Duration = Duration::from_millis(200);
/// Nothing sleeps for longer than this, so that `stop` works at once.
const NAP: Duration = Duration::from_millis(50);
/// Packets are numbered with 16 bits, those that wake the line included.
const MOST: u32 = 65_000;
const DNS_PORT: u16 = 53;
/// Every resolver knows this name, and the answer is as small as the question.
const NAME: &str = "one.one.one.one";

/// Which packets the numbers are from.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    #[default]
    Udp,
    Ping,
}

/// Times in milliseconds. They are `None` if nothing was answered.
#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Quality {
    pub sent: u32,
    pub lost: u32,
    /// The median reply time.
    pub ms: Option<f32>,
    /// The mean difference between one reply time and the next.
    pub jitter: Option<f32>,
    /// The slowest reply.
    pub worst: Option<f32>,
    pub by: By,
    /// Pings went missing where UDP packets did not, so these are the numbers
    /// of the UDP packets.
    pub limited: bool,
}

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub internet: Quality,
    /// `None` if there is no router, or if it does not answer pings.
    pub router: Option<Quality>,
}

pub struct Plan {
    /// Something on the internet that answers pings, DNS queries or both.
    pub target: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    /// Time from one round to the next.
    pub every: Duration,
    /// The number of rounds. `None`: until `stop`, on a line that is busy.
    pub count: Option<u32>,
}

/// Sends the packets and waits for the answers. `stop` ends it early, and what
/// was measured until then counts.
///
/// `progress(sent, lost)` is called now and then with the numbers so far.
pub fn run(
    plan: &Plan,
    stop: &AtomicBool,
    progress: &(dyn Fn(u32, u32) + Sync),
) -> Result<Report, String> {
    let (mut flows, no_pings) = open(plan)?;
    if plan.count.is_some() {
        wake(&mut flows, stop);
    }
    exchange(plan, stop, progress, &mut flows);

    if let Some(e) = nothing_sent(&flows) {
        return Err(explain(plan.target, e, no_pings.as_ref()));
    }
    let report = report(&flows);
    progress(report.internet.sent, report.internet.lost);
    Ok(report)
}

/// The reason, if not a single packet left this machine.
fn nothing_sent(flows: &[Flow]) -> Option<&io::Error> {
    let fates = || flows.iter().flat_map(|f| &f.packets.all);
    if fates().any(|f| !matches!(f, Fate::Refused)) {
        return None;
    }
    flows.iter().find_map(|f| f.refused.as_ref())
}

fn explain(target: Ipv4Addr, e: &io::Error, no_pings: Option<&io::Error>) -> String {
    match (e.raw_os_error(), no_pings) {
        (Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN), _) => {
            format!("this machine has no way to reach {target} ({e}). Check the cable or the Wi-Fi")
        }
        (Some(libc::EPERM | libc::EACCES), None) => format!(
            "a firewall on this machine lets nothing out to {target} ({e}). Allow pings or UDP \
             port 53"
        ),
        (_, None) => format!("no packet could be sent to {target} ({e})"),
        (_, Some(p)) => format!(
            "netpulse may not send pings ({p}), and UDP packets to {target} do not get out either \
             ({e}). To allow pings: sudo setcap cap_net_raw+ep $(command -v netpulse), then \
             restart it"
        ),
    }
}

// ----------------------------------------------------------- numbers ----

/// What became of a packet.
#[derive(Clone, Copy)]
enum Fate {
    /// It never left this machine.
    Refused,
    Waiting(Instant),
    /// After this many milliseconds.
    Answered(f32),
}

/// All packets of one kind, in the order in which they were sent.
#[derive(Default)]
struct Packets {
    all: Vec<Fate>,
    /// Those before this one only woke the line.
    first: usize,
}

impl Packets {
    fn counted(&self) -> &[Fate] {
        self.all.get(self.first..).unwrap_or_default()
    }

    /// An answer to packet `n` came. A second one changes nothing.
    fn answered(&mut self, n: u16, at: Instant) {
        let Some(packet) = self.all.get_mut(usize::from(n)) else {
            return;
        };
        if let Fate::Waiting(since) = *packet {
            let took = at.saturating_duration_since(since);
            *packet = Fate::Answered(took.as_secs_f32() * 1000.0);
        }
    }

    fn any_answer(&self) -> bool {
        self.all.iter().any(|f| matches!(f, Fate::Answered(_)))
    }

    fn any_open(&self) -> bool {
        self.counted().iter().any(|f| matches!(f, Fate::Waiting(_)))
    }

    fn slowest(&self) -> Duration {
        let ms = self.all.iter().map(|f| match f {
            Fate::Answered(ms) => *ms,
            _ => 0.0,
        });
        Duration::from_secs_f32(ms.fold(0.0, f32::max) / 1000.0)
    }

    /// Lost as far as one can tell at this time.
    fn lost_by(&self, now: Instant) -> u32 {
        let lost = |f: &&Fate| match f {
            Fate::Refused => true,
            Fate::Waiting(since) => now.saturating_duration_since(*since) > GRACE,
            Fate::Answered(_) => false,
        };
        self.counted().iter().filter(lost).count() as u32
    }

    /// Everything that has no answer by now is lost.
    fn quality(&self, by: By) -> Quality {
        let ms = |f: &Fate| match f {
            Fate::Answered(ms) => Some(*ms),
            _ => None,
        };
        let mut times: Vec<f32> = self.counted().iter().filter_map(ms).collect();
        times.sort_by(f32::total_cmp);
        let steps = self.counted().windows(2);
        let steps: Vec<f32> = steps
            .filter_map(|w| Some((ms(&w[0])? - ms(&w[1])?).abs()))
            .collect();
        Quality {
            sent: self.counted().len() as u32,
            lost: (self.counted().len() - times.len()) as u32,
            ms: times.get(times.len() / 2).copied(),
            jitter: (!steps.is_empty()).then(|| steps.iter().sum::<f32>() / steps.len() as f32),
            worst: times.last().copied(),
            by,
            limited: false,
        }
    }
}

fn report(flows: &[Flow]) -> Report {
    let quality = |kind, by| {
        let flow = flows.iter().find(|f| f.kind == kind);
        flow.map(|f| f.packets.quality(by))
    };
    Report {
        internet: choose(quality(Kind::Ping, By::Ping), quality(Kind::Dns, By::Udp)),
        // Losing all pings looks just like not answering any.
        router: quality(Kind::Router, By::Ping).filter(|q| q.ms.is_some()),
    }
}

/// Both kinds take the same way, so what only one of them loses is not the fault
/// of the line. UDP is what games and calls use, so it is believed unless it
/// went missing more often, or somebody nearer than the target answers: some
/// routers and filters take all DNS questions for themselves.
fn choose(ping: Option<Quality>, udp: Option<Quality>) -> Quality {
    let (ping, udp) = match (ping, udp) {
        (Some(ping), Some(udp)) => (ping, udp),
        (one, other) => return one.or(other).unwrap_or_default(),
    };
    let times = ping.ms.zip(udp.ms);
    let intercepted = times.is_some_and(|(p, u)| p - u > 3.0 && u < p / 2.0);
    if udp.ms.is_none() || intercepted || clearly_more(udp.lost, ping.lost) {
        return ping;
    }
    Quality {
        limited: ping.ms.is_none() || clearly_more(ping.lost, udp.lost),
        ..udp
    }
}

/// Is the difference between these numbers of lost packets more than luck?
///
/// If both are equally likely to get lost, the difference between the two
/// counts strays from 0 by about the square root of their sum. It takes four
/// times that, which luck brings about less than once in 10 000 tests: 17 lost
/// of one kind when none of the other is missing, or 42 when 12 are.
fn clearly_more(this: u32, other: u32) -> bool {
    let more = u64::from(this.saturating_sub(other));
    more * more > 16 * (u64::from(this) + u64::from(other))
}

/// When to send next. The timetable is fixed, so being late does not add up.
/// What was missed in a longer pause is left out: making up for it would be a
/// flood.
fn next_slot(due: Instant, now: Instant, every: Duration) -> Instant {
    let late = now.saturating_duration_since(due);
    let missed = late.as_nanos() / every.as_nanos().max(1);
    due + every * (missed as u32).saturating_add(1)
}

// --------------------------------------------------------------- DNS ----

/// Asks for the IPv4 address of `NAME`.
fn dns_query(id: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    // A plain question, please look it up if need be; one question, no more.
    q.extend([0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in NAME.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    // The end of the name, type A, class IN.
    q.extend([0, 0, 1, 0, 1]);
    q
}

/// The ID of a DNS answer. "No such name" and "refused" have crossed the line
/// just as well as an address.
fn dns_answer(packet: &[u8]) -> Option<u16> {
    let is_answer = packet.len() >= 12 && packet[2] & 0x80 != 0;
    is_answer.then(|| u16::from_be_bytes([packet[0], packet[1]]))
}

// ----------------------------------------------------------- sockets ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// To the internet.
    Ping,
    Dns,
    Router,
}

enum Wire {
    Ping {
        sock: PingSocket,
        to: Ipv4Addr,
    },
    Dns {
        sock: UdpSocket,
        to: SocketAddr,
        /// The ID of the first query.
        id: u16,
    },
}

/// A socket of its own for each kind of packet.
struct Flow {
    kind: Kind,
    wire: Wire,
    packets: Packets,
    /// The first error in sending.
    refused: Option<io::Error>,
}

/// Opens what can be opened, and says why there are no pings if there are none.
fn open(plan: &Plan) -> Result<(Vec<Flow>, Option<io::Error>), String> {
    let router = plan.router.map(|ip| (Kind::Router, ip));
    let mut flows = Vec::new();
    let mut no_pings = None;
    for (kind, to) in [(Kind::Ping, plan.target)].into_iter().chain(router) {
        match Wire::ping(to) {
            Ok(wire) => flows.push(Flow::new(kind, wire)),
            Err(e) => no_pings = Some(e),
        }
    }
    match Wire::dns(SocketAddr::from((plan.target, DNS_PORT))) {
        Ok(wire) => flows.push(Flow::new(Kind::Dns, wire)),
        Err(e) if flows.is_empty() => return Err(explain(plan.target, &e, no_pings.as_ref())),
        Err(_) => {}
    }
    Ok((flows, no_pings))
}

impl Wire {
    fn ping(to: Ipv4Addr) -> io::Result<Wire> {
        let mut cookie = [0u8; 8];
        cookie.copy_from_slice(&random_bytes(8)?);
        let sock = PingSocket::open(cookie)?;
        Ok(Wire::Ping { sock, to })
    }

    fn dns(to: SocketAddr) -> io::Result<Wire> {
        let id = random_bytes(2)?;
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        sock.set_nonblocking(true)?;
        let id = u16::from_be_bytes([id[0], id[1]]);
        Ok(Wire::Dns { sock, to, id })
    }

    fn fd(&self) -> RawFd {
        match self {
            Wire::Ping { sock, .. } => sock.as_raw_fd(),
            Wire::Dns { sock, .. } => sock.as_raw_fd(),
        }
    }

    fn send(&self, n: u16) -> io::Result<()> {
        match self {
            Wire::Ping { sock, to } => sock.send(*to, n),
            Wire::Dns { sock, to, id } => {
                // Connected, the kernel drops what strangers send. That needs a
                // way to the target, which may only appear later.
                if sock.peer_addr().is_err() {
                    sock.connect(to)?;
                }
                // The news that an earlier packet was turned away waits here,
                // and would keep this one from being sent.
                let _ = sock.take_error();
                sock.send(&dns_query(id.wrapping_add(n))).map(|_| ())
            }
        }
    }

    /// Reads one packet, if there is one: the number of ours that it answers.
    fn recv(&self) -> io::Result<Option<u16>> {
        match self {
            Wire::Ping { sock, to } => {
                let got = sock.try_recv()?;
                let answers = |a: &Answer| a.from == *to && !a.expired;
                Ok(got.filter(answers).map(|a| a.seq))
            }
            Wire::Dns { sock, id, .. } => {
                let mut buf = [0u8; 512];
                let n = sock.recv(&mut buf)?;
                Ok(dns_answer(&buf[..n]).map(|got| got.wrapping_sub(*id)))
            }
        }
    }
}

impl Flow {
    fn new(kind: Kind, wire: Wire) -> Flow {
        Flow {
            kind,
            wire,
            packets: Packets::default(),
            refused: None,
        }
    }

    fn send(&mut self) {
        let now = Instant::now();
        let fate = match self.wire.send(self.packets.all.len() as u16) {
            Ok(()) => Fate::Waiting(now),
            Err(e) => {
                self.refused.get_or_insert(e);
                Fate::Refused
            }
        };
        self.packets.all.push(fate);
    }

    /// Reads all that is there. The time is taken right after each packet.
    fn receive(&mut self) {
        // Any other error is the news that a packet was turned away. Reading
        // it clears it, and it says nothing about the packets after that.
        while let Ok(got) = self.wire.recv() {
            let now = Instant::now();
            if let Some(n) = got {
                self.packets.answered(n, now);
            }
        }
    }
}

/// One packet of each kind. When a full queue has room for just one more, the
/// first one gets it, so the order is turned round about half of the time. It
/// has no rhythm (this is the Thue-Morse sequence), or else it could fall in
/// step with that of the queue.
fn send_round(flows: &mut [Flow], round: u32) {
    if round.count_ones() % 2 == 0 {
        flows.iter_mut().for_each(Flow::send);
    } else {
        flows.iter_mut().rev().for_each(Flow::send);
    }
}

/// Sleeps until something arrives, but no longer than `until`, and reads it.
/// This and the sending share a thread, which holds up neither: a packet is
/// sent within microseconds.
fn receive(flows: &mut [Flow], until: Instant) {
    let mut polls: Vec<libc::pollfd> = flows
        .iter()
        .map(|f| libc::pollfd {
            fd: f.wire.fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let wait = until.saturating_duration_since(Instant::now()).min(NAP);
    // Whole milliseconds, as for `poll`, would be too coarse for the timetable.
    let wait = libc::timespec {
        tv_sec: 0,
        tv_nsec: wait.subsec_nanos() as libc::c_long,
    };
    // SAFETY: the pointers and the length describe live local values.
    let ready = unsafe {
        let n = polls.len() as libc::nfds_t;
        libc::ppoll(polls.as_mut_ptr(), n, &wait, std::ptr::null())
    };
    if ready > 0 {
        let ready = flows.iter_mut().zip(&polls).filter(|(_, p)| p.revents != 0);
        ready.for_each(|(f, _)| f.receive());
    }
}

/// Sends a few packets that do not count, until the target answers one.
fn wake(flows: &mut [Flow], stop: &AtomicBool) {
    let began = Instant::now();
    let mut round = 0;
    while !stop.load(Ordering::Relaxed) && began.elapsed() < WAKE_FOR {
        let mut internet = flows.iter().filter(|f| f.kind != Kind::Router);
        if internet.any(|f| f.packets.any_answer()) {
            break;
        }
        let due = began + WAKE_EVERY * round;
        if Instant::now() >= due {
            send_round(flows, round);
            round += 1;
        }
        receive(flows, began + WAKE_EVERY * round);
    }
    // They keep their numbers, so a late answer to one of them is known as such.
    for f in flows {
        f.packets.first = f.packets.all.len();
    }
}

/// Sends the packets that count, and collects the answers.
fn exchange(
    plan: &Plan,
    stop: &AtomicBool,
    progress: &(dyn Fn(u32, u32) + Sync),
    flows: &mut [Flow],
) {
    let every = plan.every.max(Duration::from_millis(1));
    let count = plan.count.unwrap_or(MOST).min(MOST);
    let mut due = Instant::now();
    let mut told = due;
    let mut round = 0;
    while round < count && !stop.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= due {
            send_round(flows, round);
            round += 1;
            due = next_slot(due, now, every);
        }
        receive(flows, due);
        tell(flows, round, &mut told, progress);
    }
    let last = Instant::now();
    while flows.iter().any(|f| f.packets.any_open()) {
        let slowest = flows.iter().map(|f| f.packets.slowest()).max();
        let grace = (slowest.unwrap_or_default() * 2).clamp(GRACE, MOST_GRACE);
        if last.elapsed() >= grace {
            break;
        }
        receive(flows, last + grace);
        tell(flows, round, &mut told, progress);
    }
}

fn tell(flows: &[Flow], sent: u32, told: &mut Instant, progress: &(dyn Fn(u32, u32) + Sync)) {
    let now = Instant::now();
    if now.saturating_duration_since(*told) < TELL_EVERY {
        return;
    }
    *told = now;
    let internet = flows.iter().filter(|f| f.kind != Kind::Router);
    // The better of the two, like `choose`.
    let lost = internet.map(|f| f.packets.lost_by(now)).min();
    progress(sent, lost.unwrap_or(0));
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Mutex;
    use std::thread;

    use crate::util::lock;

    fn packets(times: &[Option<f32>]) -> Packets {
        let fate = |t: &Option<f32>| t.map_or(Fate::Refused, Fate::Answered);
        Packets {
            all: times.iter().map(fate).collect(),
            first: 0,
        }
    }

    fn quality(sent: u32, lost: u32, by: By) -> Quality {
        Quality {
            sent,
            lost,
            ms: (lost < sent).then_some(20.0),
            by,
            ..Quality::default()
        }
    }

    #[test]
    fn numbers() {
        let p = packets(&[Some(10.0), Some(13.0), None, Some(50.0), Some(49.0)]);
        let q = p.quality(By::Ping);
        assert_eq!((q.sent, q.lost, q.by), (5, 1, By::Ping));
        assert_eq!((q.ms, q.worst), (Some(49.0), Some(50.0)));
        // 13 to 50 are not neighbours: 3 and 1 are the only steps.
        assert_eq!(q.jitter, Some(2.0));

        let q = packets(&[None, Some(7.0), None]).quality(By::Udp);
        assert_eq!((q.lost, q.ms, q.jitter), (2, Some(7.0), None));
        let q = packets(&[None, None]).quality(By::Udp);
        assert_eq!((q.sent, q.lost, q.ms, q.worst), (2, 2, None, None));
        assert_eq!(packets(&[]).quality(By::Udp), Quality::default());
    }

    #[test]
    fn an_answer_counts_once_and_only_for_its_packet() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let mut p = Packets {
            all: (0..4).map(|i| Fate::Waiting(at(10 * i))).collect(),
            first: 1,
        };
        p.answered(2, at(45));
        p.answered(2, at(90));
        p.answered(9, at(45));
        // Number 0 woke the line and took long. That is nobody's business.
        p.answered(0, at(1500));
        assert!(p.any_answer() && p.any_open());
        let q = p.quality(By::Udp);
        assert_eq!((q.sent, q.lost, q.worst), (3, 2, Some(25.0)));
        // Those on their way are not lost yet.
        assert_eq!(p.lost_by(at(100)), 0);
        assert_eq!(p.lost_by(at(1020)), 1);
        assert_eq!(p.lost_by(at(2000)), 2);
    }

    #[test]
    fn whom_to_believe() {
        let pick = |ping: u32, udp: u32| {
            let q = choose(
                Some(quality(600, ping, By::Ping)),
                Some(quality(600, udp, By::Udp)),
            );
            (q.by, q.lost, q.limited)
        };
        assert_eq!(pick(5, 5), (By::Udp, 5, false));
        assert_eq!(pick(9, 5), (By::Udp, 5, false), "a bit of bad luck");
        assert_eq!(pick(5, 9), (By::Udp, 9, false), "no choosing the nicer one");
        assert_eq!(pick(12, 60), (By::Ping, 12, false), "UDP is throttled");
        assert_eq!(pick(480, 6), (By::Udp, 6, true), "throttled");
        assert_eq!(pick(600, 6), (By::Udp, 6, true), "blocked");
        assert_eq!(pick(6, 600), (By::Ping, 6, false), "not a resolver");
        assert_eq!(pick(600, 600), (By::Ping, 600, false), "down");
        // The router answers DNS itself, so that says nothing about the line.
        let at = |ms, q: Quality| Some(Quality { ms: Some(ms), ..q });
        let nearby = at(0.7, quality(600, 0, By::Udp));
        let q = choose(at(18.0, quality(600, 40, By::Ping)), nearby);
        assert_eq!((q.by, q.lost, q.limited), (By::Ping, 40, false));
        // Without the permission to ping, nothing is known about pings.
        let udp = quality(600, 3, By::Udp);
        assert_eq!(choose(None, Some(udp.clone())), udp);
        assert_eq!(choose(None, None), Quality::default());
    }

    #[test]
    fn luck_does_not_look_like_throttling() {
        assert!(!clearly_more(0, 0) && !clearly_more(16, 0) && clearly_more(17, 0));
        assert!(!clearly_more(41, 12) && clearly_more(42, 12));
        assert!(!clearly_more(12, 42) && !clearly_more(600, 600));
    }

    #[test]
    fn the_timetable_is_fixed_and_a_pause_is_not_made_up_for() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let every = Duration::from_millis(10);
        assert_eq!(next_slot(t, t, every), at(10));
        assert_eq!(next_slot(t, at(9), every), at(10));
        assert_eq!(next_slot(t, at(10), every), at(20));
        assert_eq!(next_slot(t, at(3003), every), at(3010));
    }

    #[test]
    fn dns_messages() {
        let mut q = dns_query(0x1234);
        assert_eq!(q.len(), 33);
        assert_eq!(q[..12], [0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], b"\x03one\x03one\x03one\x03one\0\0\x01\0\x01");
        assert_eq!(dns_answer(&q), None, "a question is not an answer");
        // "Refused" will do.
        (q[2], q[3]) = (0x81, 0x85);
        assert_eq!(dns_answer(&q), Some(0x1234));
        assert_eq!(dns_answer(&q[..11]), None);
        assert_eq!(dns_answer(&[]), None);
    }

    /// Only DNS, to a port of our own on this machine.
    fn dns_only(to: SocketAddr) -> Vec<Flow> {
        vec![Flow::new(Kind::Dns, Wire::dns(to).unwrap())]
    }

    fn plan(count: u32) -> Plan {
        Plan {
            target: Ipv4Addr::LOCALHOST,
            router: None,
            every: Duration::from_millis(2),
            count: Some(count),
        }
    }

    #[test]
    fn packets_are_sent_and_their_answers_counted() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = server.local_addr().unwrap();
        let over = AtomicBool::new(false);
        let told = Mutex::new((0, 0));
        thread::scope(|scope| {
            // Ignores every fifth query and answers the others twice.
            scope.spawn(|| {
                let mut buf = [0u8; 512];
                for i in 0.. {
                    let (n, from) = server.recv_from(&mut buf).unwrap();
                    if over.load(Ordering::Relaxed) {
                        return;
                    }
                    buf[2] |= 0x80;
                    for _ in 0..if i % 5 == 0 { 0 } else { 2 } {
                        server.send_to(&buf[..n], from).unwrap();
                    }
                }
            });
            let mut flows = dns_only(to);
            // The first is ignored, the second answered.
            wake(&mut flows, &AtomicBool::new(false));
            let woke = flows[0].packets.first;
            assert_eq!(woke, 2);
            let progress = |sent, lost| *lock(&told) = (sent, lost);
            exchange(&plan(198), &AtomicBool::new(false), &progress, &mut flows);
            over.store(true, Ordering::Relaxed);
            UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .send_to(b"over", to)
                .unwrap();
            let q = report(&flows).internet;
            assert_eq!((q.sent, q.lost, q.by), (198, 39, By::Udp));
            assert!(q.ms.is_some() && q.jitter.is_some());
        });
        assert_eq!(lock(&told).0, 198);
    }

    #[test]
    fn being_turned_away_is_loss_and_not_the_end() {
        // Bound but gone again, so that nobody listens there.
        let to = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut flows = dns_only(to);
        exchange(&plan(20), &AtomicBool::new(false), &|_, _| {}, &mut flows);
        let sent = flows[0].packets.all.iter();
        let sent = sent.filter(|f| matches!(f, Fate::Waiting(_))).count();
        assert_eq!(sent, 20, "each one got out");
        let q = report(&flows).internet;
        assert_eq!((q.sent, q.lost, q.ms), (20, 20, None));
        assert!(nothing_sent(&flows).is_none());
    }

    #[test]
    fn a_slow_answer_is_not_a_lost_one() {
        // Every answer takes 1.4 s, longer than a normal line gets at the end.
        let resolver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut flows = dns_only(resolver.local_addr().unwrap());
        thread::spawn(move || {
            let mut buf = [0; 512];
            while let Ok((n, from)) = resolver.recv_from(&mut buf) {
                let (mut packet, resolver) = (buf[..n].to_vec(), resolver.try_clone().unwrap());
                packet[2] |= 0x80;
                thread::spawn(move || {
                    thread::sleep(Duration::from_millis(1400));
                    resolver.send_to(&packet, from)
                });
            }
        });
        let go_on = AtomicBool::new(false);
        wake(&mut flows, &go_on);
        exchange(&plan(200), &go_on, &|_, _| (), &mut flows);
        let q = flows[0].packets.quality(By::Udp);
        assert_eq!((q.sent, q.lost), (200, 0));
    }

    #[test]
    fn stop_ends_every_part_of_it() {
        let to = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        let mut flows = dns_only(to);
        let began = Instant::now();
        let stop = AtomicBool::new(true);
        wake(&mut flows, &stop);
        exchange(&plan(1000), &stop, &|_, _| {}, &mut flows);
        assert!(began.elapsed() < WAKE_EVERY);
        assert_eq!(report(&flows).internet, Quality::default());
    }

    #[test]
    fn errors_say_what_to_do() {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let error = io::Error::from_raw_os_error;
        let no = error(libc::EPERM);
        let text = explain(ip, &error(libc::ENETUNREACH), Some(&no));
        assert!(text.contains("cable") && !text.contains("setcap"));
        assert!(explain(ip, &no, Some(&no)).contains("setcap"));
        assert!(explain(ip, &no, None).contains("firewall"));
    }
}
