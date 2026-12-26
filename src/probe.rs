//! Asking one device what it is: the questions, the sockets and the clock.
//!
//! Only questions that change nothing are asked, only that one address gets
//! them, and only what comes from there counts. Every probe has a deadline and
//! a limit on how much it reads, however much the device has to say.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, LazyLock};
use std::thread::{self, Scope, ScopedJoinHandle};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};

use crate::kind::{Facts, Service, Web};
use crate::ports::{self, Pace};
use crate::scan::reverse_lookup;
use crate::util::random_bytes;
use crate::wire::{self, Cert, Data, Link, Name, Page, Record};

/// Most bytes read of one page or description.
const MAX_PAGE: usize = 64 * 1024;
const MAX_HEAD: usize = 16 * 1024;
/// Most packets one probe reads.
const MAX_PACKETS: usize = 600;
/// A question that got no answer is sent again after this long.
const AGAIN_AFTER: Duration = Duration::from_millis(1100);

/// Whom to ask, and until when.
#[derive(Clone, Copy)]
pub struct Ask<'a> {
    pub ip: Ipv4Addr,
    pub until: Instant,
    pub cancel: &'a AtomicBool,
}

impl Ask<'_> {
    /// The time left, or `None` when it is over.
    fn left(&self) -> Option<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        (!left.is_zero() && !self.cancel.load(Ordering::Relaxed)).then_some(left)
    }

    fn at_most(&self, time: Duration) -> Self {
        Ask {
            until: self.until.min(Instant::now() + time),
            ..*self
        }
    }
}

/// Everything at once. `progress` gets the number of probes that are done.
pub fn identify(ask: Ask, known: Facts, progress: impl Fn(usize, usize)) -> Facts {
    type Probe = fn(Ask) -> Facts;
    const PROBES: [Probe; 6] = [mdns, upnp, netbios, snmp, tcp, dns];
    let mut all = known;
    let (tx, rx) = channel();
    thread::scope(|s| {
        for probe in PROBES {
            let tx = tx.clone();
            let _ = helper(s, move || tx.send(probe(ask)).is_ok());
        }
        drop(tx);
        let mut done = 0;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(facts) => {
                    all.merge(facts);
                    done += 1;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            progress(done, PROBES.len());
        }
    });
    all
}

/// A thread for one probe. If none can be had, the others still tell something.
fn helper<'scope, T: Send + 'scope>(
    s: &'scope Scope<'scope, '_>,
    run: impl FnOnce() -> T + Send + 'scope,
) -> io::Result<ScopedJoinHandle<'scope, T>> {
    thread::Builder::new()
        .name("probe".into())
        .stack_size(512 * 1024)
        .spawn_scoped(s, run)
}

fn random_id() -> u16 {
    let b = random_bytes(2).unwrap_or_default();
    // Zero is what mDNS uses when it means nobody in particular.
    b.iter().fold(0, |a, b| a << 8 | u16::from(*b)).max(1)
}

// ---------------------------------------------------------------- UDP ----

/// Our own address on the way to `ip`. Multicast from a socket bound to it
/// leaves by the same interface.
fn own_address(ip: Ipv4Addr) -> io::Result<Ipv4Addr> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    s.connect((ip, 9))?; // sends nothing
    match s.local_addr()? {
        SocketAddr::V4(a) => Ok(*a.ip()),
        SocketAddr::V6(_) => Err(io::ErrorKind::Unsupported.into()),
    }
}

/// One question to one port. `take` looks at what comes back and says whether
/// that was the answer.
fn question(ask: Ask, port: u16, packet: &[u8], mut take: impl FnMut(&[u8]) -> bool) {
    let mut run = || -> io::Result<()> {
        let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        // The kernel drops what comes from elsewhere.
        s.connect((ask.ip, port))?;
        s.send(packet)?;
        let mut again = Some(Instant::now() + AGAIN_AFTER);
        let mut buf = [0u8; 4096];
        let mut packets = 0;
        while let Some(left) = ask.left() {
            if again.is_some_and(|t| Instant::now() >= t) {
                again = None;
                s.send(packet)?;
            }
            s.set_read_timeout(Some(left.min(Duration::from_millis(200))))?;
            match s.recv(&mut buf) {
                Ok(n) if take(&buf[..n]) => break,
                Ok(_) => packets += 1,
                Err(e) if is_wait(&e) => {}
                Err(e) => return Err(e), // refused: nobody listens there
            }
            if packets > MAX_PACKETS {
                break;
            }
        }
        Ok(())
    };
    // No answer is an answer too.
    let _ = run();
}

fn is_wait(e: &io::Error) -> bool {
    use io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
    matches!(e.kind(), Interrupted | TimedOut | WouldBlock)
}

fn netbios(ask: Ask) -> Facts {
    let id = random_id();
    let mut facts = Facts::default();
    let ask = ask.at_most(Duration::from_secs(3));
    question(ask, 137, &wire::netbios_query(id), |b| {
        facts.netbios = wire::netbios_answer(b, id);
        facts.netbios.is_some()
    });
    facts
}

fn snmp(ask: Ask) -> Facts {
    let id = random_id();
    let mut facts = Facts::default();
    let ask = ask.at_most(Duration::from_secs(3));
    question(ask, 161, &wire::snmp_query(id), |b| {
        facts.snmp = wire::snmp_answer(b, id);
        facts.snmp.is_some()
    });
    facts
}

/// The name DNS has for it. The system's resolver can take half a minute to
/// give up, so it is left behind when the time is over.
fn dns(ask: Ask) -> Facts {
    static WAITING: AtomicUsize = AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            WAITING.fetch_sub(1, Ordering::Relaxed);
        }
    }
    WAITING.fetch_add(1, Ordering::Relaxed);
    let slot = Slot;
    if WAITING.load(Ordering::Relaxed) > 4 {
        return Facts::default();
    }
    let (tx, rx) = channel();
    let ip = ask.ip;
    let _ = thread::Builder::new().name("lookup".into()).spawn(move || {
        let _slot = slot;
        let _ = tx.send(reverse_lookup(ip));
    });
    let mut name = None;
    while let Some(left) = ask.left() {
        match rx.recv_timeout(left.min(Duration::from_millis(200))) {
            Ok(n) => {
                name = n;
                break;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    Facts {
        dns: name.and_then(|n| wire::line(&n)),
        ..Facts::default()
    }
}

// --------------------------------------------------------------- mDNS ----

const MDNS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
/// Stop when nothing new has come for this long.
const QUIET: Duration = Duration::from_millis(900);
/// Ask again for what is missing when nothing new has come for this long.
const GAP: Duration = Duration::from_millis(300);
/// Where a device lists its services (RFC 6763, 9).
const LIST: &str = "_services._dns-sd._udp.local";

/// Announced by the devices people have, so asked for right away. Others are
/// asked for once the device has listed them.
const SERVICES: &[&str] = &[
    "_googlecast._tcp",
    "_airplay._tcp",
    "_raop._tcp",
    "_companion-link._tcp",
    "_ipp._tcp",
    "_printer._tcp",
    "_pdl-datastream._tcp",
    "_hap._tcp",
    "_sonos._tcp",
    "_hue._tcp",
    "_esphomelib._tcp",
    "_shelly._tcp",
    "_axis-video._tcp",
    "_androidtvremote2._tcp",
    "_smb._tcp",
    "_http._tcp",
    "_ssh._tcp",
    "_workstation._tcp",
];

/// A service a device offers, as far as it is known.
struct Instance {
    name: Name,
    txt: Option<Vec<(String, String)>>,
    target: Option<Name>,
}

/// What one device has said so far, and what to ask it next.
struct Mdns {
    ip: Ipv4Addr,
    reverse: Name,
    kinds: Vec<Name>,
    instances: Vec<Instance>,
    addresses: Vec<(Name, Ipv4Addr)>,
    host: Option<Name>,
    asked: Vec<(Name, u16)>,
    /// Questions that go into one packet, at most.
    at_once: usize,
}

impl Mdns {
    fn new(ip: Ipv4Addr) -> Mdns {
        let o = ip.octets();
        let reverse = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
        Mdns {
            ip,
            reverse: wire::name(&reverse),
            kinds: Vec::new(),
            instances: Vec::new(),
            addresses: Vec::new(),
            host: None,
            asked: Vec::new(),
            at_once: usize::MAX,
        }
    }

    /// Which services are there, who are you, and the usual ones by name.
    fn first(&mut self) -> Vec<Vec<(Name, u16)>> {
        let general = vec![
            (wire::name(LIST), wire::TYPE_PTR),
            (self.reverse.clone(), wire::TYPE_PTR),
        ];
        let usual: Vec<_> = SERVICES
            .iter()
            .map(|s| (wire::name(&format!("{s}.local")), wire::TYPE_PTR))
            .collect();
        self.asked.extend(general.iter().chain(&usual).cloned());
        vec![general, usual]
    }

    /// Notes an answer. True if there was something new in it.
    fn take(&mut self, records: Vec<Record>) -> bool {
        let before = self.size();
        for r in records {
            match r.data {
                Data::Ptr(to) if wire::same_name(&r.name, &self.reverse) => {
                    self.host.get_or_insert(to);
                }
                Data::Ptr(to) => {
                    if is_kind(&to) && r.name.first().is_some_and(|l| l == "_services") {
                        let known = self.kinds.iter().any(|k| wire::same_name(k, &to));
                        if !known && self.kinds.len() < 40 {
                            self.kinds.push(to);
                        }
                    } else {
                        self.instance(&to);
                    }
                }
                Data::Srv(target) => {
                    if let Some(i) = self.instance(&r.name) {
                        i.target.get_or_insert(target);
                    }
                }
                Data::Txt(txt) => {
                    if let Some(i) = self.instance(&r.name) {
                        i.txt.get_or_insert(txt);
                    }
                }
                Data::A(ip) => {
                    let pair = (r.name, ip);
                    if !self.addresses.contains(&pair) && self.addresses.len() < 64 {
                        self.addresses.push(pair);
                    }
                }
                Data::Other => {}
            }
        }
        self.size() != before
    }

    fn size(&self) -> usize {
        let known =
            |i: &Instance| 1 + usize::from(i.txt.is_some()) + usize::from(i.target.is_some());
        self.kinds.len()
            + self.addresses.len()
            + self.instances.iter().map(known).sum::<usize>()
            + usize::from(self.host.is_some())
    }

    /// The instance of this name, entered if it is new.
    fn instance(&mut self, name: &Name) -> Option<&mut Instance> {
        if name.len() != 4 || !is_kind(&name[1..]) {
            return None;
        }
        let at = self
            .instances
            .iter()
            .position(|i| wire::same_name(&i.name, name));
        if at.is_none() {
            if self.instances.len() >= 48 {
                return None;
            }
            self.instances.push(Instance {
                name: name.clone(),
                txt: None,
                target: None,
            });
        }
        let at = at.unwrap_or(self.instances.len() - 1);
        self.instances.get_mut(at)
    }

    /// What is still missing and has not been asked for: one packet of it.
    fn next(&mut self) -> Vec<(Name, u16)> {
        let mut want: Vec<(Name, u16)> = Vec::new();
        if self.kinds.is_empty() {
            want.push((wire::name(LIST), wire::TYPE_PTR));
        }
        if self.host.is_none() {
            want.push((self.reverse.clone(), wire::TYPE_PTR));
        }
        for k in &self.kinds {
            let of_kind = |i: &Instance| wire::same_name(&i.name[1..], k);
            if !self.instances.iter().any(of_kind) {
                want.push((k.clone(), wire::TYPE_PTR));
            }
        }
        for i in &self.instances {
            if i.txt.is_none() {
                want.push((i.name.clone(), wire::TYPE_TXT));
            }
            match &i.target {
                None => want.push((i.name.clone(), wire::TYPE_SRV)),
                Some(t) if !self.addresses.iter().any(|(n, _)| wire::same_name(n, t)) => {
                    want.push((t.clone(), wire::TYPE_A));
                }
                Some(_) => {}
            }
            // The model is kept under the name of the machine, and no list
            // mentions it.
            let machine = i.name[0].rsplit('@').next().unwrap_or("");
            let info = [machine, "_device-info", "_tcp", "local"];
            want.push((info.map(str::to_string).to_vec(), wire::TYPE_TXT));
        }
        let mut out: Vec<(Name, u16)> = Vec::new();
        let mut size = 0;
        for q in want {
            let known = |a: &(Name, u16)| a.1 == q.1 && wire::same_name(&a.0, &q.0);
            if self.asked.len() >= 120 || size > 1000 || out.len() >= self.at_once {
                break;
            }
            if !self.asked.iter().any(known) {
                size += q.0.iter().map(|l| l.len() + 1).sum::<usize>() + 5;
                self.asked.push(q.clone());
                out.push(q);
            }
        }
        out
    }

    /// Has `next` ask once more for what is still missing. A packet may have
    /// been lost, or was too much for a simple device, so with a few questions
    /// at a time.
    fn once_more(&mut self) {
        self.asked.clear();
        self.at_once = 4;
    }

    fn facts(self) -> Facts {
        let of = |name: &Name| {
            let all = self.addresses.iter();
            all.filter(|(n, _)| wire::same_name(n, name))
                .map(|(_, ip)| *ip)
                .collect::<Vec<_>>()
        };
        // Some answer for others: a router that passes mDNS between networks,
        // an Apple TV that stands in for a sleeping Mac.
        let ours = |i: &&Instance| {
            let at = i.target.as_ref().map(&of).unwrap_or_default();
            at.is_empty() || at.contains(&self.ip)
        };
        let own: Vec<&Instance> = self.instances.iter().filter(ours).collect();
        let targets = own.iter().filter_map(|i| i.target.as_ref());
        let host = self
            .host
            .as_ref()
            .or_else(|| { targets }.find(|t| of(t).contains(&self.ip)));
        let services = own.iter().filter_map(|i| {
            // Not a service, only a place for the model.
            let info = i.name[1].eq_ignore_ascii_case("_device-info");
            if info && i.txt.as_ref().is_none_or(Vec::is_empty) {
                return None;
            }
            Some(Service {
                kind: format!("{}.{}", i.name[1], i.name[2]).to_ascii_lowercase(),
                name: wire::line(&i.name[0]).unwrap_or_default(),
                txt: i.txt.clone().unwrap_or_default(),
            })
        });
        Facts {
            services: services.collect(),
            host: host.and_then(|h| wire::line(h.first()?)),
            ..Facts::default()
        }
    }
}

/// `_ipp._tcp.local`
fn is_kind(n: &[String]) -> bool {
    let [service, transport, domain] = n else {
        return false;
    };
    service.starts_with('_')
        && service.len() < 64
        && ["_tcp", "_udp"]
            .iter()
            .any(|t| transport.eq_ignore_ascii_case(t))
        && domain.eq_ignore_ascii_case("local")
}

/// Hears what is said to everyone on the mDNS port, next to a responder that
/// may be running here. Bound to the group's address, so that it takes no
/// packet away from that one.
fn listen_to_group(own: Ipv4Addr) -> io::Result<UdpSocket> {
    // SAFETY: plain system calls. The descriptor is owned right away, and the
    // pointers and lengths describe live local values.
    let fd = unsafe {
        let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
        let fd = libc::socket(libc::AF_INET, kind, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let on: libc::c_int = 1;
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&raw const on).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_port = MDNS.port().to_be();
        sa.sin_addr.s_addr = u32::from(*MDNS.ip()).to_be();
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::bind(fd.as_raw_fd(), (&raw const sa).cast(), len) != 0 {
            return Err(io::Error::last_os_error());
        }
        fd
    };
    let s = UdpSocket::from(fd);
    s.join_multicast_v4(MDNS.ip(), &own)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

/// Waits until one of the sockets has something to read.
fn wait_for(sockets: &[&UdpSocket], ms: i32) {
    let mut polls: Vec<libc::pollfd> = sockets
        .iter()
        .map(|s| libc::pollfd {
            fd: s.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    // SAFETY: pointer and length describe `polls`.
    let n = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, ms) };
    if n < 0 {
        thread::sleep(Duration::from_millis(10));
    }
}

fn mdns(ask: Ask) -> Facts {
    ask_mdns(ask).unwrap_or_default()
}

/// Asks from a port of our own, which makes responders answer to that port
/// (RFC 6762, 6.7), both directly and by way of the group: some hear only one.
fn ask_mdns(ask: Ask) -> io::Result<Facts> {
    let own = own_address(ask.ip)?;
    let s = UdpSocket::bind((own, 0))?;
    s.set_nonblocking(true)?;
    s.set_multicast_ttl_v4(255)?;
    let group = listen_to_group(own).ok();
    let sockets: Vec<&UdpSocket> = [Some(&s), group.as_ref()].into_iter().flatten().collect();
    let direct_id = random_id();
    let group_id = direct_id ^ 0x5555;
    let device = SocketAddrV4::new(ask.ip, MDNS.port());
    let send = |questions: &[(Name, u16)], direct: bool, all: bool| {
        // A lost question is no worse than a lost answer.
        if direct {
            let _ = s.send_to(&wire::dns_query(direct_id, questions), device);
        }
        if all {
            let _ = s.send_to(&wire::dns_query(group_id, questions), MDNS);
        }
    };

    let mut m = Mdns::new(ask.ip);
    let first = m.first();
    first.iter().for_each(|q| send(q, true, true));
    let start = Instant::now();
    let mut again = Some(start + AGAIN_AFTER);
    let mut news: Option<Instant> = None;
    let mut answers_directly = false;
    let mut repeated = false;
    let mut packets = 0;
    let mut buf = [0u8; 9000];
    while ask.left().is_some() && packets < MAX_PACKETS {
        let now = Instant::now();
        if news.is_some_and(|t| now - t > QUIET) {
            break;
        }
        if news.is_none() && again.is_some_and(|t| now >= t) {
            again = None;
            first.iter().for_each(|q| send(q, true, true));
        }
        wait_for(&sockets, 50);
        for sock in &sockets {
            // A few at a time, so that a flood cannot keep us from the clock.
            for _ in 0..32 {
                let (n, from) = match sock.recv_from(&mut buf) {
                    Ok(got) => got,
                    Err(_) => break,
                };
                packets += 1;
                // Answers come from port 5353, anything else is not mDNS.
                if from != SocketAddr::V4(device) {
                    continue;
                }
                let Some((id, records)) = wire::dns_answer(&buf[..n]) else {
                    continue;
                };
                answers_directly |= id == direct_id;
                if m.take(records) {
                    news = Some(Instant::now());
                }
            }
        }
        if !repeated && news.is_some_and(|t| t.elapsed() > GAP) {
            repeated = true;
            m.once_more();
        }
        let next = m.next();
        if !next.is_empty() {
            send(&next, true, !answers_directly);
        }
    }
    Ok(m.facts())
}

// --------------------------------------------------------------- UPnP ----

const SSDP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const AGENT: &str = concat!("netpulse/", env!("CARGO_PKG_VERSION"));

fn search(to: SocketAddrV4, what: &str, wait: bool) -> String {
    let wait = if wait { "MX: 1\r\n" } else { "" };
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {to}\r\nMAN: \"ssdp:discover\"\r\n{wait}ST: {what}\r\n\
         USER-AGENT: Linux UPnP/1.1 {AGENT}\r\n\r\n"
    )
}

fn upnp(ask: Ask) -> Facts {
    let mut facts = Facts::default();
    let Ok(links) = ask_upnp(ask, &mut facts) else {
        return facts;
    };
    let any = Page {
        tls: false,
        port: 80,
        path: "/".into(),
    };
    let mut pages: Vec<Page> = Vec::new();
    for link in links {
        // The description is read from the device itself or not at all.
        if let Some(Link::Here(p)) = wire::follow(&link, ask.ip, &any) {
            if !p.tls && link.contains("://") && !pages.contains(&p) && pages.len() < 4 {
                pages.push(p);
            }
        }
    }
    let whole = |b: &[u8]| b.windows(7).any(|w| w.eq_ignore_ascii_case(b"</root>"));
    let ask = ask.at_most(Duration::from_secs(3));
    for p in pages {
        let answer = fetch(ask, &p, whole).filter(|a| a.status == 200);
        if let Some(d) = answer.and_then(|a| wire::description(&a.body)) {
            if !facts.upnp.contains(&d) {
                facts.upnp.push(d);
            }
        }
    }
    facts
}

/// Where the device says that its descriptions are.
fn ask_upnp(ask: Ask, facts: &mut Facts) -> io::Result<Vec<String>> {
    let s = UdpSocket::bind((own_address(ask.ip)?, 0))?;
    let device = SocketAddrV4::new(ask.ip, SSDP.port());
    // UPnP 1.1 leaves MX out of a question to one device, 1.0 wants it.
    for (what, wait) in [("upnp:rootdevice", false), ("ssdp:all", true)] {
        s.send_to(search(device, what, wait).as_bytes(), device)?;
    }
    let ask = ask.at_most(Duration::from_millis(2800));
    let mut links: Vec<String> = Vec::new();
    let mut again = Some(Instant::now() + AGAIN_AFTER);
    let mut heard: Option<Instant> = None;
    let mut buf = [0u8; 4096];
    let mut packets = 0;
    while let Some(left) = ask.left() {
        if heard.is_some_and(|t| t.elapsed() > Duration::from_millis(400)) || packets > MAX_PACKETS
        {
            break;
        }
        if heard.is_none() && again.is_some_and(|t| Instant::now() >= t) {
            // Older devices hear only what is said to everyone.
            again = None;
            let _ = s.send_to(search(SSDP, "upnp:rootdevice", true).as_bytes(), SSDP);
        }
        s.set_read_timeout(Some(left.min(Duration::from_millis(100))))?;
        let (n, from) = match s.recv_from(&mut buf) {
            Ok(got) => got,
            Err(e) if is_wait(&e) => continue,
            Err(e) => return Err(e),
        };
        packets += 1;
        if from.ip() != ask.ip {
            continue;
        }
        let Some((link, server)) = wire::ssdp_answer(&buf[..n]) else {
            continue;
        };
        if heard.is_none() || link.as_ref().is_some_and(|l| !links.contains(l)) {
            heard = Some(Instant::now());
        }
        if links.len() < 16 {
            links.extend(link.filter(|l| !links.contains(l)));
        }
        facts.upnp_server = facts.upnp_server.take().or(server);
    }
    Ok(links)
}

// ---------------------------------------------------------------- TCP ----

/// A connection that ends at the deadline, however slowly the other side
/// sends.
struct Timed<'a> {
    ask: Ask<'a>,
    stream: TcpStream,
}

impl Timed<'_> {
    fn open(ask: Ask, port: u16) -> io::Result<Timed> {
        let left = ask.left().ok_or(io::ErrorKind::TimedOut)?;
        let to = SocketAddr::from((ask.ip, port));
        let stream = TcpStream::connect_timeout(&to, left.min(Duration::from_millis(1500)))?;
        Ok(Timed { ask, stream })
    }

    fn left(&self) -> io::Result<Duration> {
        Ok(self.ask.left().ok_or(io::ErrorKind::TimedOut)?)
    }
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}

impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// What a server says first, up to the end of the line that matters.
fn greeting(ask: Ask, port: u16) -> Vec<u8> {
    let ask = ask.at_most(Duration::from_millis(1500));
    let mut got = Vec::new();
    let Ok(mut line) = Timed::open(ask, port) else {
        return got;
    };
    let mut buf = [0u8; 512];
    while got.len() < 2048 {
        match line.read(&mut buf) {
            Ok(n) if n > 0 => got.extend(&buf[..n]),
            _ => break,
        }
        let whole = got.ends_with(b"\n");
        if whole && (port != 22 || wire::ssh_software(&got).is_some()) {
            break;
        }
    }
    got
}

/// Devices sign their own certificates, often long expired ones, so nothing is
/// verified. Nothing secret is sent either: this is only to read the page.
#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        vec![
            ECDSA_NISTP256_SHA256,
            ECDSA_NISTP384_SHA384,
            ED25519,
            RSA_PSS_SHA256,
            RSA_PSS_SHA384,
            RSA_PSS_SHA512,
            RSA_PKCS1_SHA256,
            RSA_PKCS1_SHA384,
            RSA_PKCS1_SHA512,
            RSA_PKCS1_SHA1,
            ECDSA_SHA1_Legacy,
        ]
    }
}

fn tls_config() -> Option<Arc<ClientConfig>> {
    static CONFIG: LazyLock<Option<Arc<ClientConfig>>> = LazyLock::new(|| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?;
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth();
        Some(Arc::new(config))
    });
    CONFIG.clone()
}

#[derive(Default)]
struct Answer {
    status: u16,
    server: Option<String>,
    realm: Option<String>,
    location: Option<String>,
    body: Vec<u8>,
    cert: Option<Cert>,
}

/// Reads a page until `enough` is there. What has come by the deadline counts.
fn fetch(ask: Ask, page: &Page, enough: impl Fn(&[u8]) -> bool) -> Option<Answer> {
    let ask = ask.at_most(Duration::from_millis(2500));
    let mut line = Timed::open(ask, page.port).ok()?;
    let usual = if page.tls { 443 } else { 80 };
    let host = if page.port == usual {
        ask.ip.to_string()
    } else {
        format!("{}:{}", ask.ip, page.port)
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\n\
         Connection: close\r\n\r\n",
        page.path
    );
    if !page.tls {
        line.write_all(request.as_bytes()).ok()?;
        return read_answer(&mut line, enough);
    }
    let name = ServerName::from(std::net::IpAddr::V4(ask.ip));
    let mut tls = ClientConnection::new(tls_config()?, name).ok()?;
    while tls.is_handshaking() {
        tls.complete_io(&mut line).ok()?;
    }
    let der = tls.peer_certificates().and_then(|c| c.first());
    let cert = der.and_then(|c| wire::cert(c));
    let mut stream = rustls::Stream::new(&mut tls, &mut line);
    let sent = stream.write_all(request.as_bytes());
    let answer = sent.ok().and_then(|()| read_answer(&mut stream, enough));
    // The certificate alone is worth something.
    let mut answer = answer.or_else(|| cert.is_some().then(Answer::default))?;
    answer.cert = cert;
    Some(answer)
}

fn read_answer(from: &mut impl Read, enough: impl Fn(&[u8]) -> bool) -> Option<Answer> {
    let mut raw: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    let mut head: Option<(usize, Answer, bool, usize)> = None;
    loop {
        let n = from.read(&mut buf).unwrap_or(0);
        raw.extend(&buf[..n]);
        if head.is_none() {
            head = read_head(&raw).ok()?;
        }
        if let Some((start, answer, chunked, length)) = &mut head {
            let body = &raw[*start..];
            answer.body = if *chunked {
                unchunk(body)
            } else {
                body[..body.len().min(*length)].to_vec()
            };
            let whole = !*chunked && body.len() >= *length;
            if n == 0 || whole || body.len() >= MAX_PAGE || enough(&answer.body) {
                break;
            }
        } else if n == 0 || raw.len() > MAX_HEAD {
            return None;
        }
    }
    head.map(|h| h.1)
}

/// The head of an answer: where the body starts, what it says, whether the
/// body comes in chunks, and its length. `Ok(None)` if there is more to come.
#[allow(clippy::type_complexity)]
fn read_head(raw: &[u8]) -> Result<Option<(usize, Answer, bool, usize)>, httparse::Error> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(start) = r.parse(raw)? else {
        return Ok(None);
    };
    let get = |name: &str| {
        let h = r.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name));
        h.map(|h| String::from_utf8_lossy(h.value).into_owned())
    };
    // Basic realm="NETGEAR R7000"
    let realm = get("www-authenticate").and_then(|a| {
        let at = a.to_ascii_lowercase().find("realm=")? + 6;
        let rest = a.get(at..)?;
        let realm = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next(),
            None => rest.split([',', ' ']).next(),
        };
        wire::line(realm?)
    });
    let chunked = get("transfer-encoding").is_some_and(|t| t.eq_ignore_ascii_case("chunked"));
    let length = get("content-length").and_then(|l| l.trim().parse().ok());
    let answer = Answer {
        status: r.code.unwrap_or(0),
        server: get("server").and_then(|s| wire::line(&s)),
        realm,
        location: get("location"),
        ..Answer::default()
    };
    Ok(Some((start, answer, chunked, length.unwrap_or(usize::MAX))))
}

/// The chunks that are here, put together.
fn unchunk(mut raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    while let Ok(httparse::Status::Complete((start, size))) = httparse::parse_chunk_size(raw) {
        let rest = &raw[start..];
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        body.extend(&rest[..size.min(rest.len())]);
        if size == 0 || size.saturating_add(2) > rest.len() {
            break;
        }
        raw = &rest[size + 2..];
    }
    body
}

/// Ports that serve pages, and whether with TLS.
const WEB: &[(u16, bool)] = &[
    (80, false),
    (443, true),
    (8080, false),
    (8443, true),
    (5000, false),
    (5001, true),
    (8000, false),
    (81, false),
    (8008, false),
    (8006, true),
    (8081, false),
    (8123, false),
    (8888, false),
    (9090, false),
    (9443, true),
    (3000, false),
    (631, false),
    (5357, false),
];
const SSH: u16 = 22;
const SMB: u16 = 445;
const IOS_SYNC: u16 = 62078;
const RTSP: u16 = 554;
/// Pages read of one device.
const MAX_WEB: usize = 8;

fn tcp(ask: Ask) -> Facts {
    let over = || ask.left().is_none();
    let all = WEB.iter().map(|w| w.0).chain([SSH, SMB, RTSP, IOS_SYNC]);
    let found = ports::scan(ask.ip, all, Pace::gentle(), |_| {}, over);
    let open = found.ok().flatten().map(|f| f.open).unwrap_or_default();
    let mut facts = Facts {
        smb: open.contains(&SMB),
        rtsp: open.contains(&RTSP),
        ios_sync: open.contains(&IOS_SYNC),
        ..Facts::default()
    };
    let web = WEB.iter().filter(|(p, _)| open.contains(p)).take(MAX_WEB);
    thread::scope(|s| {
        let mut running = Vec::new();
        for (port, tls) in web {
            let open = &open;
            running.push(helper(s, move || website(ask, *port, *tls, open)));
        }
        if open.contains(&SSH) {
            running.push(helper(s, move || Facts {
                ssh: wire::ssh_software(&greeting(ask, SSH)),
                ..Facts::default()
            }));
        }
        for r in running.into_iter().flatten() {
            if let Ok(f) = r.join() {
                facts.merge(f);
            }
        }
    });
    facts
}

/// What the web server on a port says about itself. Links to the same address
/// are followed, others only noted.
fn website(ask: Ask, port: u16, tls: bool, open: &[u16]) -> Facts {
    let mut facts = Facts::default();
    let mut web = Web {
        port,
        ..Web::default()
    };
    let mut page = Page {
        tls,
        port,
        path: "/".into(),
    };
    for _ in 0..3 {
        let Some(a) = fetch(ask, &page, wire::has_title) else {
            break;
        };
        if page.port == port {
            facts.certs.extend(a.cert.map(|c| (port, c)));
        }
        web.server = a.server.or(web.server);
        web.realm = a.realm.or(web.realm);
        // An error has a title too, but not one that tells anything.
        web.title = wire::title(&a.body).filter(|_| (200..300).contains(&a.status));
        let link = a.location.filter(|_| (300..400).contains(&a.status));
        match link.and_then(|l| wire::follow(&l, ask.ip, &page)) {
            Some(Link::Here(p)) if p.port != port && open.contains(&p.port) => {
                return facts; // it is asked there as well
            }
            Some(Link::Here(p)) if p != page => page = p,
            Some(Link::Elsewhere(host)) => {
                web.sends_to = Some(host);
                break;
            }
            _ => break,
        }
    }
    let said = [&web.title, &web.server, &web.realm, &web.sends_to];
    if said.iter().any(|t| t.is_some()) {
        facts.web.push(web);
    }
    facts
}

// --------------------------------------------- what is behind a port ----

/// Services whose usual port serves pages.
const PAGES: &[&str] = &[
    "http",
    "ipp",
    "home-assistant",
    "plex",
    "jellyfin",
    "node-red",
    "sonarr",
    "radarr",
    "jackett",
    "transmission",
    "deluge",
    "kibana",
    "elasticsearch",
    "couchdb",
    "influxdb",
    "wsdapi",
    "vnc-http",
    "dlna",
    "roku",
    "airplay",
    "winrm",
];
const TLS_PAGES: &[&str] = &["https", "proxmox"];

/// The service on an open port and what it says about itself. Only ports known
/// for web pages get a request; the others are listened to. A printer would
/// print whatever is sent to its port, so those are left alone altogether.
pub fn about(ask: Ask, port: u16) -> (&'static str, Option<String>) {
    let service = ports::service(port);
    if matches!(service, "jetdirect" | "printer") {
        return (service, None);
    }
    let tls = TLS_PAGES.contains(&service);
    if tls || PAGES.contains(&service) {
        let path = "/".to_string();
        let answer = fetch(ask, &Page { tls, port, path }, wire::has_title);
        let about = answer.and_then(|a| {
            let title = wire::title(&a.body).filter(|_| (200..300).contains(&a.status));
            a.server.or(title).or(a.realm)
        });
        return (service, about);
    }
    let said = greeting(ask, port);
    if let Some(software) = wire::ssh_software(&said) {
        return ("ssh", Some(software));
    }
    (service, readable(&said))
}

/// The first piece of text in a greeting: "8.0.36" from the middle of MySQL's
/// binary one, "ProFTPD ready" from "220 ProFTPD ready".
fn readable(greeting: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(&greeting[..greeting.len().min(256)]).into_owned();
    let odd = |c: char| (c.is_control() && c != '\t') || c == char::REPLACEMENT_CHARACTER;
    let piece = text.split(odd).find(|p| p.trim().len() >= 4)?;
    let piece = piece
        .strip_prefix("220 ")
        .or_else(|| piece.strip_prefix("220-"))
        .or_else(|| piece.strip_prefix("+OK "))
        .or_else(|| piece.strip_prefix("* OK "))
        .unwrap_or(piece);
    wire::line(piece)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const IP: Ipv4Addr = Ipv4Addr::LOCALHOST;

    fn ask(cancel: &AtomicBool) -> Ask<'_> {
        Ask {
            ip: IP,
            until: Instant::now() + Duration::from_secs(4),
            cancel,
        }
    }

    fn rec(name: &str, data: Data) -> Record {
        Record {
            name: wire::name(name),
            data,
        }
    }

    #[test]
    fn mdns_asks_for_what_is_missing() {
        let ip = Ipv4Addr::new(10, 0, 0, 9);
        let mut m = Mdns::new(ip);
        let first = m.first();
        assert_eq!(first[0][1].0.join("."), "9.0.0.10.in-addr.arpa");
        // It lists a service we did not ask for, and one we did.
        let list = "_services._dns-sd._udp.local";
        assert!(m.take(vec![
            rec(list, Data::Ptr(wire::name("_ipp._tcp.local"))),
            rec(list, Data::Ptr(wire::name("_odd._tcp.local"))),
            rec(
                "_ipp._tcp.local",
                Data::Ptr(wire::name("Prn._ipp._tcp.local"))
            ),
        ]));
        let asks = |m: &mut Mdns| -> Vec<String> {
            let all = m.next().into_iter();
            all.map(|(n, t)| format!("{} {t}", n.join("."))).collect()
        };
        assert_eq!(
            asks(&mut m),
            [
                "_odd._tcp.local 12",
                "Prn._ipp._tcp.local 16",
                "Prn._ipp._tcp.local 33",
                "Prn._device-info._tcp.local 16"
            ]
        );
        assert!(asks(&mut m).is_empty());
        // Nothing came of it: the same again, a few at a time.
        m.once_more();
        let again: Vec<Vec<String>> = (0..3).map(|_| asks(&mut m)).collect();
        assert_eq!(again.iter().map(Vec::len).collect::<Vec<_>>(), [4, 1, 0]);
        assert_eq!(
            again[0][..2],
            ["9.0.0.10.in-addr.arpa 12", "_odd._tcp.local 12"]
        );
        let srv = rec("prn._IPP._tcp.local", Data::Srv(wire::name("prn.local")));
        assert!(m.take(vec![srv.clone()]));
        assert!(!m.take(vec![srv]));
        assert_eq!(asks(&mut m), ["prn.local 1"]);
        let txt = vec![("ty".to_string(), "Laser".to_string())];
        m.take(vec![
            rec("prn.local", Data::A(ip)),
            rec("Prn._ipp._tcp.local", Data::Txt(txt)),
        ]);
        let f = m.facts();
        assert_eq!(f.host.as_deref(), Some("prn"));
        assert_eq!(f.services.len(), 1);
        assert_eq!(f.services[0].kind, "_ipp._tcp");
        assert_eq!(f.services[0].txt[0].1, "Laser");
    }

    #[test]
    fn answers_on_behalf_of_others_do_not_count() {
        let mut m = Mdns::new(Ipv4Addr::new(10, 0, 0, 1));
        m.take(vec![
            rec("TV._airplay._tcp.local", Data::Srv(wire::name("tv.local"))),
            rec("tv.local", Data::A(Ipv4Addr::new(10, 0, 0, 40))),
            rec("Gw._http._tcp.local", Data::Srv(wire::name("gw.local"))),
            rec("gw.local", Data::A(Ipv4Addr::new(172, 17, 0, 1))),
            rec("gw.local", Data::A(Ipv4Addr::new(10, 0, 0, 1))),
        ]);
        let f = m.facts();
        let names: Vec<&str> = f.services.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Gw"]);
        assert_eq!(f.host.as_deref(), Some("gw"));
    }

    #[test]
    fn a_talkative_device_does_not_fill_the_memory() {
        let mut m = Mdns::new(IP);
        for i in 0..5000 {
            m.take(vec![
                rec(&format!("a{i}._x{i}._tcp.local"), Data::Txt(vec![])),
                rec(&format!("h{i}.local"), Data::A(IP)),
                rec(
                    "_services._x",
                    Data::Ptr(wire::name(&format!("_y{i}._tcp.local"))),
                ),
            ]);
        }
        assert!(m.instances.len() <= 48 && m.addresses.len() <= 64 && m.kinds.len() <= 40);
        for _ in 0..200 {
            let q = m.next();
            assert!(wire::dns_query(1, &q).len() < 1400);
        }
        assert!(m.next().is_empty() && m.asked.len() <= 120);
    }

    #[test]
    fn chunks_are_put_together() {
        assert_eq!(unchunk(b"3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n"), b"abcde");
        assert_eq!(unchunk(b"5\r\nab"), b"ab");
        assert_eq!(unchunk(b"ffffffffffffffff\r\nab"), b"ab");
        assert_eq!(unchunk(b"zz\r\nab"), b"");
    }

    #[test]
    fn greetings_become_readable() {
        let r = |b: &[u8]| readable(b).unwrap_or_default();
        assert_eq!(r(b"220 ProFTPD Server ready.\r\n"), "ProFTPD Server ready.");
        assert_eq!(r(b"RFB 003.008\n"), "RFB 003.008");
        assert_eq!(
            r(b"\x4a\0\0\0\x0a8.0.36-ubuntu\0\x01\x02abcdef"),
            "8.0.36-ubuntu"
        );
        assert_eq!(
            r(b"\xff\xfd\x18\xff\xfb\x01\r\nrouter login: "),
            "router login:"
        );
        assert_eq!(r(b"\xff\xfd\x18"), "");
        assert_eq!(r(b""), "");
    }

    /// Serves these answers one after the other, one per connection.
    fn serve(answers: Vec<Vec<u8>>) -> u16 {
        let l = TcpListener::bind((IP, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for a in answers {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&a);
            }
        });
        port
    }

    #[test]
    fn pages_are_read_and_links_followed_on_the_device_only() {
        let no = AtomicBool::new(false);
        let port = serve(vec![
            b"HTTP/1.1 302 Found\r\nLocation: /login\r\nServer: lighttpd\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
              9\r\n<title>My\r\n10\r\n Router</title>x\r\n0\r\n\r\n"
                .to_vec(),
        ]);
        let f = website(ask(&no), port, false, &[port]);
        assert_eq!(f.web[0].title.as_deref(), Some("My Router"));
        assert_eq!(f.web[0].server.as_deref(), Some("lighttpd"));

        let port = serve(vec![
            b"HTTP/1.1 301 Moved\r\nLocation: http://fritz.box/\r\n\r\n<title>301</title>".to_vec(),
        ]);
        let f = website(ask(&no), port, false, &[port]);
        assert_eq!(f.web[0].sends_to.as_deref(), Some("fritz.box"));
        assert_eq!(f.web[0].title, None);

        let port = serve(vec![
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"NETGEAR R7000\"\r\n\
              Content-Length: 0\r\n\r\n"
                .to_vec(),
        ]);
        let f = website(ask(&no), port, false, &[port]);
        assert_eq!(f.web[0].realm.as_deref(), Some("NETGEAR R7000"));
    }

    #[test]
    fn endless_answers_are_cut_off() {
        let no = AtomicBool::new(false);
        let mut long = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        long.resize(4 << 20, b'x');
        let port = serve(vec![long]);
        let page = Page {
            tls: false,
            port,
            path: "/".into(),
        };
        let a = fetch(ask(&no), &page, |_| false).unwrap();
        assert!(a.body.len() < MAX_PAGE + 4096, "{}", a.body.len());
        // A head that never ends.
        let port = serve(vec![b"X-A: b\r\n".repeat(100_000)]);
        assert!(fetch(ask(&no), &Page { port, ..page }, |_| false).is_none());
    }

    #[test]
    fn nothing_happens_after_cancelling() {
        let yes = AtomicBool::new(true);
        let start = Instant::now();
        let f = identify(ask(&yes), Facts::default(), |_, _| {});
        assert!(!f.answered());
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
