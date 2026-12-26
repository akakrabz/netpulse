//! Finding devices: one worker per attached network sweeps it with ARP
//! requests, re-checks known devices in between, and listens to the ARP
//! traffic other machines send.
//!
//! With CAP_NET_RAW the worker sends and receives ARP itself. Without it, it
//! sends an empty UDP datagram to each address, which makes the kernel do the
//! ARP exchange, and reads the outcome from its neighbour table. That finds the same
//! devices, more slowly and without reply times.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::arp::{self, Mac, Op};
use crate::devices::{clean_text, Lookup, Registry};
use crate::ndp;
use crate::neigh;
use crate::netif::{self, Attachment, Cidr};
use crate::util::{lock, now_secs};

/// Requests per second: a /24 takes under a second, at about 0.1 Mbit/s.
const RATE: f64 = 300.0;
/// Every sweep asks silent addresses a second time.
const ROUNDS: u8 = 2;
/// How long to wait for stragglers after the last request of a round.
const REPLY_WAIT: Duration = Duration::from_millis(700);
const PROBE_EVERY: Duration = Duration::from_secs(30);
/// When to sweep again after finding nobody, a few times.
const EARLY_RETRY: Duration = Duration::from_secs(20);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(10);
/// The kernel needs up to 8 s to give up on a neighbour it knew before.
const KERNEL_FIRST_LOOK: Duration = Duration::from_millis(1500);
const KERNEL_SETTLED: Duration = Duration::from_millis(9500);

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Raw ARP packets.
    Arp,
    /// Through the kernel's neighbour table.
    Kernel,
}

/// One attached network as the dashboard shows it.
#[derive(Clone, Serialize)]
pub struct NetStatus {
    pub iface: String,
    pub net: String,
    pub ip: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    /// What sweeps cover; smaller than `net` when that is very large.
    pub range: String,
    pub mode: Mode,
    pub scanning: bool,
    pub sent: usize,
    pub total: usize,
    pub last_sweep: Option<u64>,
    pub next_sweep: Option<u64>,
    pub error: Option<String>,
}

#[derive(Clone, Serialize)]
pub struct Skipped {
    pub iface: String,
    pub net: String,
}

/// A question that is out, and who has answered it.
struct Asked {
    at: Instant,
    /// Everyone was asked, not just the devices in `to`.
    everyone: bool,
    to: Vec<Mac>,
    answers: Vec<Mac>,
    /// Asked more than once, so an answer cannot be timed.
    again: bool,
}
impl Asked {
    fn new(at: Instant) -> Asked {
        Asked {
            at,
            everyone: false,
            to: Vec::new(),
            answers: Vec::new(),
            again: false,
        }
    }

    /// True for the first answer of a device that was asked. A few per
    /// question count: enough to see a conflict, too few to fill the list with
    /// made-up devices.
    fn accept(&mut self, mac: Mac, now: Instant) -> bool {
        let ok = now - self.at < ANSWER_WITHIN
            && (self.everyone || self.to.contains(&mac))
            && !self.answers.contains(&mac)
            && self.answers.len() < 4;
        if ok {
            self.answers.push(mac);
        }
        ok
    }
}

const ANSWER_WITHIN: Duration = Duration::from_secs(3);

type Key = (String, Cidr);

pub struct Options {
    /// Only these interfaces, or every one with hardware behind it if empty.
    pub ifaces: Vec<String>,
    /// Routers that no default route points to.
    pub gateways: Vec<Ipv4Addr>,
    /// Time between sweeps, or only on request.
    pub interval: Option<Duration>,
    /// Looks for IPv6 addresses with every sweep.
    pub ipv6: Option<Arc<ndp::Finder>>,
}

pub struct Scanner {
    opts: Options,
    registry: Arc<Registry>,
    status: Mutex<Vec<(Key, NetStatus)>>,
    skipped: Mutex<Vec<Skipped>>,
    /// Counts "scan now" requests.
    kicks: AtomicU64,
}

struct Worker {
    at: Attachment,
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
    started: Instant,
}

impl Scanner {
    pub fn new(opts: Options, registry: Arc<Registry>) -> Scanner {
        Scanner {
            opts,
            registry,
            status: Mutex::default(),
            skipped: Mutex::default(),
            kicks: AtomicU64::new(0),
        }
    }

    pub fn scan_now(&self) {
        self.kicks.fetch_add(1, Ordering::Relaxed);
    }

    pub fn status(&self) -> (Vec<NetStatus>, Vec<Skipped>) {
        let nets = lock(&self.status).iter().map(|(_, s)| s.clone()).collect();
        (nets, lock(&self.skipped).clone())
    }

    pub fn missing_ifaces(&self) -> Vec<String> {
        let all = self.opts.ifaces.iter();
        all.filter(|i| !netif::exists(i)).cloned().collect()
    }

    /// The networks to scan, and those left alone.
    fn select(&self, mut all: Vec<Attachment>) -> (Vec<Attachment>, Vec<Skipped>) {
        for a in &mut all {
            let mut given = self.opts.gateways.iter().copied();
            a.gateway = given.find(|g| a.cidr.is_host(*g)).or(a.gateway);
        }
        let (yes, no): (Vec<_>, Vec<_>) = all.into_iter().partition(|a| {
            let wanted = if self.opts.ifaces.is_empty() {
                netif::reaches_hardware(&a.iface)
            } else {
                self.opts.ifaces.contains(&a.iface)
            };
            wanted && a.has_neighbours()
        });
        let no = no
            .into_iter()
            .map(|a| Skipped {
                iface: a.iface,
                net: a.cidr.to_string(),
            })
            .collect();
        (yes, no)
    }

    /// Follows interfaces as they come and go. Never returns.
    pub fn supervise(self: Arc<Self>) {
        for name in self.missing_ifaces() {
            log!("netpulse: there is no interface called {name}; waiting for it to appear");
        }
        let mut workers: HashMap<Key, Worker> = HashMap::new();
        let mut attached: Vec<Attachment> = Vec::new();
        let mut round = 0u64;
        loop {
            if round % 3 == 0 {
                match netif::attachments() {
                    Ok(all) => {
                        let (now, skipped) = self.select(all);
                        *lock(&self.skipped) = skipped;
                        attached = now;
                    }
                    Err(e) => log!("netpulse: cannot list interfaces: {e}"),
                }
                // Every time, not only on change: it keeps our own entry fresh.
                self.registry.set_active(&attached, netif::own_macs());
                self.update_workers(&mut workers, &attached);
            }
            self.registry.tick();
            thread::sleep(Duration::from_secs(1));
            round = round.wrapping_add(1);
        }
    }

    fn update_workers(self: &Arc<Self>, workers: &mut HashMap<Key, Worker>, wanted: &[Attachment]) {
        workers.retain(|key, w| {
            let current = wanted.contains(&w.at);
            if !current {
                w.stop.store(true, Ordering::Relaxed);
                lock(&self.status).retain(|(k, _)| k != key);
            }
            // A worker that hit an error is started again after a pause.
            current && !(w.handle.is_finished() && w.started.elapsed() > RETRY_AFTER_ERROR)
        });
        for at in wanted {
            let key = (at.iface.clone(), at.cidr);
            if workers.contains_key(&key) {
                continue;
            }
            let stop = Arc::new(AtomicBool::new(false));
            let (me, w_at, w_stop) = (self.clone(), at.clone(), stop.clone());
            let spawned = thread::Builder::new()
                .name(format!("scan-{}", at.iface))
                .spawn(move || {
                    if let Err(e) = me.work(&w_at, &w_stop, false) {
                        if !w_stop.load(Ordering::Relaxed) {
                            me.set(&w_at, |s| {
                                s.scanning = false;
                                s.next_sweep = None;
                                s.error = Some(e.to_string());
                            });
                        }
                    }
                });
            match spawned {
                Ok(handle) => {
                    let w = Worker {
                        at: at.clone(),
                        stop,
                        handle,
                        started: Instant::now(),
                    };
                    workers.insert(key, w);
                }
                Err(e) => log!("netpulse: cannot start a scanner for {}: {e}", at.iface),
            }
        }
    }

    /// Sweeps every selected network once and returns.
    pub fn run_once(&self) -> io::Result<Vec<NetStatus>> {
        let (attached, skipped) = self.select(netif::attachments()?);
        *lock(&self.skipped) = skipped;
        self.registry.set_active(&attached, netif::own_macs());
        thread::scope(|s| {
            for at in &attached {
                s.spawn(|| {
                    if let Err(e) = self.work(at, &AtomicBool::new(false), true) {
                        self.set(at, |s| s.error = Some(e.to_string()));
                    }
                });
            }
        });
        Ok(self.status().0)
    }

    fn work(&self, at: &Attachment, stop: &AtomicBool, once: bool) -> io::Result<()> {
        let sock = match ArpSocket::open(at.index) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => None,
            Err(e) => return Err(e),
        };
        let mode = if sock.is_some() {
            Mode::Arp
        } else {
            Mode::Kernel
        };
        let range = at.scan_range(sock.is_some());
        let key = (at.iface.clone(), at.cidr);
        let fresh = NetStatus {
            iface: at.iface.clone(),
            net: at.cidr.to_string(),
            ip: at.ip,
            gateway: at.gateway,
            range: range.to_string(),
            mode,
            scanning: false,
            sent: 0,
            total: 0,
            last_sweep: None,
            next_sweep: None,
            error: None,
        };
        {
            let mut all = lock(&self.status);
            all.retain(|(k, _)| *k != key);
            all.push((key, fresh));
            all.sort_by(|a, b| a.0 .0.cmp(&b.0 .0).then(a.0 .1.base.cmp(&b.0 .1.base)));
        }
        match sock {
            Some(sock) => self.work_raw(at, range, &sock, stop, once),
            None => self.work_kernel(at, range, stop, once),
        }
    }

    fn set(&self, at: &Attachment, f: impl FnOnce(&mut NetStatus)) {
        let mut all = lock(&self.status);
        if let Some((_, s)) = all
            .iter_mut()
            .find(|(k, _)| k.0 == at.iface && k.1 == at.cidr)
        {
            f(s);
        }
    }

    fn sweep_targets(&self, at: &Attachment, range: Cidr) -> Vec<Ipv4Addr> {
        let mut all: Vec<Ipv4Addr> = range.hosts().collect();
        // In a network too large to sweep, at least look after what is known.
        all.extend(self.registry.known_addresses(at.cidr));
        all.retain(|ip| *ip != at.ip && at.cidr.is_host(*ip));
        all.sort_unstable();
        all.dedup();
        all
    }

    fn sweep_started(&self, at: &Attachment, total: usize) {
        if let Some(finder) = &self.opts.ipv6 {
            finder.sweep(at);
        }
        self.set(at, |s| {
            s.scanning = true;
            s.sent = 0;
            s.total = total;
            s.next_sweep = None;
        });
    }

    fn sweep_finished(&self, at: &Attachment, next: Option<Instant>) {
        self.registry.sweep_done(at.cidr);
        let now = now_secs();
        self.set(at, |s| {
            s.scanning = false;
            s.sent = s.total;
            s.last_sweep = Some(now);
            s.next_sweep =
                next.map(|t| now + t.saturating_duration_since(Instant::now()).as_secs());
            s.error = None;
        });
    }

    fn after_interval(&self) -> Option<Instant> {
        self.opts.interval.map(|i| Instant::now() + i)
    }

    // ------------------------------------------------------ raw mode ----

    fn work_raw(
        &self,
        at: &Attachment,
        range: Cidr,
        sock: &ArpSocket,
        stop: &AtomicBool,
        once: bool,
    ) -> io::Result<()> {
        struct Sweep {
            targets: usize,
            round: u8,
            silent: HashSet<Ipv4Addr>,
            /// Set once the round's last request is out.
            ends: Option<Instant>,
        }

        let mut queue: VecDeque<(Ipv4Addr, Mac)> = VecDeque::new();
        let mut checks: VecDeque<(Ipv4Addr, Mac)> = VecDeque::new();
        let mut check_next = true;
        let mut asked: HashMap<Ipv4Addr, Asked> = HashMap::new();
        let mut sweep: Option<Sweep> = None;
        let mut next_sweep = Some(Instant::now());
        let mut next_probe = Instant::now() + PROBE_EVERY;
        let mut kicks = self.kicks.load(Ordering::Relaxed);
        let mut early = 0;
        let mut credit = 1.0;
        let mut last = Instant::now();
        let mut buf = [0u8; 256];

        while !stop.load(Ordering::Relaxed) {
            let now = Instant::now();

            // Decide what to ask.
            let k = self.kicks.load(Ordering::Relaxed);
            let requested = std::mem::replace(&mut kicks, k) != k;
            if sweep.is_none() && (requested || next_sweep.is_some_and(|t| now >= t)) {
                next_sweep = None;
                let targets = self.sweep_targets(at, range);
                self.sweep_started(at, targets.len());
                queue.extend(targets.iter().map(|ip| (*ip, Mac::BROADCAST)));
                sweep = Some(Sweep {
                    targets: targets.len(),
                    round: 1,
                    silent: targets.into_iter().collect(),
                    ends: None,
                });
            }
            if now >= next_probe {
                next_probe = now + PROBE_EVERY;
                asked.retain(|_, a| a.at.elapsed() < ANSWER_WITHIN);
                if sweep.is_none() {
                    // Straight to the device: no need to wake the whole network.
                    queue.extend(self.registry.probe_targets(at.cidr));
                }
            }

            if checks.is_empty() {
                checks.extend(self.registry.take_checks(at.cidr));
            }

            // Ask, at a steady rate.
            credit = (credit + (now - last).as_secs_f64() * RATE).min(8.0);
            last = now;
            while credit >= 1.0 {
                // Checks go first, but take turns with the rest: under a flood
                // there is no end to them, and the sweep has to finish.
                check_next = if checks.is_empty() {
                    false
                } else {
                    queue.is_empty() || check_next
                };
                let line = if check_next { &mut checks } else { &mut queue };
                let Some(&(ip, dst)) = line.front() else {
                    break;
                };
                let frame = arp::request(at.mac, at.ip, dst, ip);
                let sent = Instant::now();
                let a = asked
                    .entry(ip)
                    .and_modify(|a| {
                        if sent - a.at >= ANSWER_WITHIN {
                            *a = Asked::new(sent);
                        } else {
                            (a.at, a.again) = (sent, true);
                        }
                    })
                    .or_insert_with(|| Asked::new(sent));
                if dst == Mac::BROADCAST {
                    a.everyone = true;
                } else if a.to.len() < 16 {
                    a.to.push(dst);
                }
                match sock.send(&frame, dst) {
                    Ok(()) => {
                        line.pop_front();
                        credit -= 1.0;
                        check_next = !check_next;
                    }
                    // The card's send queue is full: try again shortly.
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                        credit = 0.0;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }

            // Move the sweep along.
            if let Some(s) = &mut sweep {
                if queue.is_empty() {
                    let ends = *s.ends.get_or_insert(now + REPLY_WAIT);
                    if now >= ends {
                        if s.round < ROUNDS && !s.silent.is_empty() {
                            s.round += 1;
                            s.ends = None;
                            let mut again: Vec<Ipv4Addr> = s.silent.iter().copied().collect();
                            again.sort_unstable();
                            queue.extend(again.into_iter().map(|ip| (ip, Mac::BROADCAST)));
                        } else {
                            let alone = s.silent.len() == s.targets;
                            sweep = None;
                            // Nobody there: a switch port can take half a
                            // minute to open after the link comes up.
                            next_sweep = if alone && early < 3 {
                                early += 1;
                                Some(Instant::now() + EARLY_RETRY)
                            } else {
                                self.after_interval()
                            };
                            self.sweep_finished(at, next_sweep);
                            if once {
                                return Ok(());
                            }
                        }
                    }
                }
                if let Some(s) = &sweep {
                    let (round, left) = (usize::from(s.round), queue.len());
                    self.set(at, |st| {
                        // Both rounds as one bar from 0 to `total`.
                        let of_round = st.total.saturating_sub(left.min(st.total));
                        st.sent = ((round - 1) * st.total + of_round) / usize::from(ROUNDS);
                    });
                }
            }

            // Listen.
            let wait = if !(queue.is_empty() && checks.is_empty()) {
                3
            } else if sweep.is_some() {
                25
            } else {
                250
            };
            if !sock.readable(wait)? {
                continue;
            }
            for _ in 0..256 {
                let Some(n) = sock.recv(&mut buf)? else {
                    break;
                };
                let got = Instant::now();
                let Some(p) = arp::parse(&buf[..n]) else {
                    continue;
                };
                // 0.0.0.0 is a machine checking whether an address is free.
                if !at.cidr.is_host(p.sender_ip) || p.sender_mac == at.mac {
                    continue;
                }
                let mut answered = false;
                let mut rtt = None;
                if p.op == Op::Reply && p.target_ip == at.ip {
                    if let Some(a) = asked.get_mut(&p.sender_ip) {
                        answered = a.accept(p.sender_mac, got);
                        if answered && !a.again {
                            rtt = Some((got - a.at).as_secs_f64() * 1000.0);
                        }
                    }
                    if let Some(s) = &mut sweep {
                        s.silent.remove(&p.sender_ip);
                    }
                }
                self.registry
                    .heard(at.cidr, p.sender_ip, p.sender_mac, answered, rtt);
            }
        }
        Ok(())
    }

    // --------------------------------------------------- kernel mode ----

    fn work_kernel(
        &self,
        at: &Attachment,
        range: Cidr,
        stop: &AtomicBool,
        once: bool,
    ) -> io::Result<()> {
        let sock = UdpSocket::bind((at.ip, 0))?;
        let mut next_sweep = Some(Instant::now());
        let mut next_probe = Instant::now() + PROBE_EVERY;
        let mut kicks = self.kicks.load(Ordering::Relaxed);
        let stopped = || stop.load(Ordering::Relaxed);

        while !stopped() {
            let now = Instant::now();
            let k = self.kicks.load(Ordering::Relaxed);
            let requested = std::mem::replace(&mut kicks, k) != k;
            let full = requested || next_sweep.is_some_and(|t| now >= t);
            if !full && now < next_probe {
                thread::sleep(Duration::from_millis(200));
                continue;
            }
            next_probe = now + PROBE_EVERY;

            let targets: Vec<Ipv4Addr> = if full {
                self.sweep_targets(at, range)
            } else {
                let known = self.registry.probe_targets(at.cidr);
                known.into_iter().map(|(ip, _)| ip).collect()
            };
            if full {
                self.sweep_started(at, targets.len());
            }

            for (i, ip) in targets.iter().enumerate() {
                // Errors here only mean that nobody answered earlier.
                let _ = sock.send_to(&[], SocketAddr::from((*ip, 9)));
                if i % 8 == 7 {
                    if stopped() {
                        return Ok(());
                    }
                    if full {
                        self.set(at, |s| s.sent = i);
                    }
                    thread::sleep(Duration::from_secs_f64(8.0 / RATE));
                }
            }
            let sent_at = Instant::now();
            if full {
                self.set(at, |s| s.sent = s.total);
            }
            // New devices answer at once. Ones the kernel knew before are asked
            // again only after five seconds.
            for delay in [KERNEL_FIRST_LOOK, KERNEL_SETTLED] {
                while sent_at.elapsed() < delay {
                    if stopped() {
                        return Ok(());
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                for (ip, mac) in neigh::reachable(at.index)? {
                    if at.cidr.is_host(ip) {
                        self.registry.heard(at.cidr, ip, mac, true, None);
                    }
                }
            }
            if full {
                next_sweep = self.after_interval();
                self.sweep_finished(at, next_sweep);
                if once {
                    return Ok(());
                }
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------- socket ----

/// A packet socket that carries only ARP, on one interface.
struct ArpSocket {
    fd: OwnedFd,
    index: i32,
}

impl ArpSocket {
    fn open(index: i32) -> io::Result<ArpSocket> {
        let proto = (libc::ETH_P_ARP as u16).to_be();
        // SAFETY: plain system calls; the descriptor is owned right away.
        unsafe {
            let fd = libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                i32::from(proto),
            );
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let sock = ArpSocket {
                fd: OwnedFd::from_raw_fd(fd),
                index,
            };
            let addr = sock.address(Mac([0; 6]));
            if libc::bind(fd, (&raw const addr).cast(), Self::ADDR_LEN) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(sock)
        }
    }

    const ADDR_LEN: libc::socklen_t = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;

    fn address(&self, dst: Mac) -> libc::sockaddr_ll {
        // SAFETY: sockaddr_ll is plain data for which all zeroes is valid.
        let mut a: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        a.sll_family = libc::AF_PACKET as u16;
        a.sll_protocol = (libc::ETH_P_ARP as u16).to_be();
        a.sll_ifindex = self.index;
        a.sll_halen = 6;
        a.sll_addr[..6].copy_from_slice(&dst.0);
        a
    }

    fn send(&self, frame: &[u8], dst: Mac) -> io::Result<()> {
        let addr = self.address(dst);
        // SAFETY: the pointers and lengths describe live local values.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                (&raw const addr).cast(),
                Self::ADDR_LEN,
            )
        };
        if n >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::WouldBlock => Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
            _ => Err(e),
        }
    }

    fn readable(&self, timeout_ms: i32) -> io::Result<bool> {
        let mut p = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `p` is one valid pollfd.
        let n = unsafe { libc::poll(&mut p, 1, timeout_ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(e)
            };
        }
        Ok(n > 0)
    }

    /// The next frame, or `None` when there is none waiting. Reports errors
    /// such as the interface going down.
    fn recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        // SAFETY: the pointer and length describe `buf`.
        let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
            _ => Err(e),
        }
    }
}

// ---------------------------------------------------------- hostnames ----

/// The name the system's resolver has for an address: /etc/hosts, DNS, or
/// mDNS, as configured in nsswitch.conf.
pub fn reverse_lookup(ip: Ipv4Addr) -> Option<String> {
    let mut host = [0 as libc::c_char; 256];
    // SAFETY: a zeroed sockaddr_in is valid; the buffer length is passed on.
    let ok = unsafe {
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_addr.s_addr = u32::from(ip).to_be();
        libc::getnameinfo(
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        ) == 0
    };
    if !ok {
        return None;
    }
    // SAFETY: getnameinfo wrote a terminated string on success.
    let name = unsafe { CStr::from_ptr(host.as_ptr()) }.to_string_lossy();
    clean_text(name.trim_end_matches('.'), 253)
}

/// Resolves names until the registry goes away. Lookups can block for many
/// seconds, so several of these run side by side.
pub fn resolver(jobs: &Mutex<Receiver<Lookup>>, registry: &Registry) {
    loop {
        let job = lock(jobs).recv();
        let Ok(job) = job else {
            return;
        };
        let name = reverse_lookup(job.ip);
        registry.resolved(&job, name);
    }
}
