//! Traffic rates and TCP connections, read from the kernel's counters in
//! /proc once a second and kept in memory for an hour.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::netif;
use crate::util::{boottime, now_ms, read, write};

/// Seconds of per-second history kept for each interface.
const HISTORY: usize = 3600;
/// Most points sent to the browser for one line.
const MAX_POINTS: usize = 300;
/// How often, in ticks, the TCP socket table is read again.
const SOCKETS_EVERY: u64 = 2;
/// Forget a virtual interface that has been gone for this many ticks. Containers
/// come and go by the hundred. Network cards are few and count towards the
/// totals, so they stay.
const FORGET_AFTER: usize = 60;
const TOP_REMOTES: usize = 20;

#[derive(Clone, Copy, Default)]
struct Counters {
    rx_bytes: u64,
    rx_packets: u64,
    rx_errs: u64,
    rx_drop: u64,
    tx_bytes: u64,
    tx_packets: u64,
    tx_errs: u64,
    tx_drop: u64,
}

/// (received, sent) in bytes per second. NaN where nothing was measured.
type Rate = (f32, f32);
const NOT_MEASURED: Rate = (f32::NAN, f32::NAN);

struct Iface {
    last: Counters,
    missing: usize,
    state: String,
    /// A network card, as opposed to a bridge, tunnel or loopback.
    hardware: bool,
    session: (u64, u64),
    rate: (f64, f64),
    peak: (f64, f64),
    /// One entry per tick; the last one is the current tick.
    history: VecDeque<Rate>,
}

#[derive(Clone, Default, Serialize)]
struct Tcp {
    established: u64,
    // The rest count from when netpulse started.
    accepted: u64,
    opened: u64,
    retrans_segs: u64,
    out_segs: u64,
}

#[derive(Clone, Serialize, PartialEq, Debug)]
struct Listener {
    port: u16,
    conns: u32,
    /// Reachable from this machine only.
    local_only: bool,
}

#[derive(Clone, Serialize)]
struct Remote {
    ip: IpAddr,
    inbound: u32,
    outbound: u32,
}

#[derive(Default)]
struct Sockets {
    listeners: Vec<Listener>,
    remotes: Vec<Remote>,
    remote_count: usize,
    /// Connection ends that stay on this machine.
    local: usize,
}

#[derive(Default)]
struct State {
    /// Seconds since netpulse started, counting time spent suspended.
    tick: u64,
    sampled_at_ms: u64,
    ifaces: BTreeMap<String, Iface>,
    tcp: Tcp,
    tcp_base: Option<HashMap<String, u64>>,
    sockets: Sockets,
}

#[derive(Default)]
pub struct Traffic {
    state: RwLock<State>,
}

// ------------------------------------------------------------ reading ----

fn parse_net_dev(text: &str) -> Vec<(String, Counters)> {
    text.lines()
        .skip(2)
        .filter_map(|line| {
            // Names can contain colons ("eth0:1"), counters cannot.
            let (name, rest) = line.rsplit_once(':')?;
            let v: Vec<u64> = rest
                .split_whitespace()
                .map(|x| x.parse().unwrap_or(0))
                .collect();
            (v.len() >= 16).then(|| {
                let c = Counters {
                    rx_bytes: v[0],
                    rx_packets: v[1],
                    rx_errs: v[2],
                    rx_drop: v[3],
                    tx_bytes: v[8],
                    tx_packets: v[9],
                    tx_errs: v[10],
                    tx_drop: v[11],
                };
                (name.trim().to_string(), c)
            })
        })
        .collect()
}

fn read_state(name: &str) -> String {
    fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

/// The `Tcp:` lines of /proc/net/snmp: one with names, one with values.
fn parse_tcp_snmp(text: &str) -> HashMap<String, u64> {
    let mut lines = text.lines().filter(|l| l.starts_with("Tcp:"));
    let (Some(names), Some(values)) = (lines.next(), lines.next()) else {
        return HashMap::new();
    };
    names
        .split_whitespace()
        .zip(values.split_whitespace())
        .skip(1)
        .filter_map(|(k, v)| Some((k.to_string(), v.parse::<i64>().ok()?.max(0) as u64)))
        .collect()
}

/// An address from /proc/net/tcp or tcp6, such as `0100007F:1F90`. The kernel
/// prints each 32-bit word of the address as a native integer.
fn parse_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if !addr.is_ascii() {
        return None;
    }
    let word = |s: &str| u32::from_str_radix(s, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(addr)?)),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(&addr[i * 8..i * 8 + 8])?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Listening ports with their connection counts, and the other machines at the
/// far end of established connections, busiest first.
fn summarize_sockets(tables: &[String]) -> Sockets {
    let mut ports: BTreeMap<u16, Listener> = BTreeMap::new();
    let mut established: Vec<(u16, IpAddr, bool)> = Vec::new();
    for line in tables.iter().flat_map(|t| t.lines().skip(1)) {
        let mut f = line.split_whitespace().skip(1);
        let (Some(local), Some(remote), Some(state)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let (Some((lip, lport)), Some((rip, _))) = (parse_addr(local), parse_addr(remote)) else {
            continue;
        };
        match state {
            "0A" => {
                let l = ports.entry(lport).or_insert(Listener {
                    port: lport,
                    conns: 0,
                    local_only: true,
                });
                l.local_only &= lip.is_loopback();
            }
            "01" => established.push((lport, rip, rip.is_loopback() || rip == lip)),
            _ => {}
        }
    }
    let mut hosts: HashMap<IpAddr, (u32, u32)> = HashMap::new();
    let mut local = 0;
    for (lport, rip, here) in established {
        // A connection to a port we listen on was opened by the other side.
        let listener = ports.get_mut(&lport);
        let inbound = listener.is_some();
        if let Some(l) = listener {
            l.conns += 1;
        }
        if here {
            local += 1;
            continue;
        }
        let h = hosts.entry(rip).or_default();
        if inbound {
            h.0 += 1;
        } else {
            h.1 += 1;
        }
    }
    let mut listeners: Vec<Listener> = ports.into_values().collect();
    listeners.sort_by_key(|l| (std::cmp::Reverse(l.conns), l.port));
    let remote_count = hosts.len();
    let mut remotes: Vec<Remote> = hosts
        .into_iter()
        .map(|(ip, (inbound, outbound))| Remote {
            ip,
            inbound,
            outbound,
        })
        .collect();
    remotes.sort_by_key(|r| (std::cmp::Reverse(r.inbound + r.outbound), r.ip));
    remotes.truncate(TOP_REMOTES);
    Sockets {
        listeners,
        remotes,
        remote_count,
        local,
    }
}

// ----------------------------------------------------------- sampling ----

/// How far a counter moved. One that went backwards was reset, so all it shows
/// now has been counted since.
fn delta(new: u64, old: u64) -> u64 {
    if new >= old {
        new - old
    } else {
        new
    }
}

struct Reading {
    name: String,
    counters: Counters,
    state: String,
    hardware: bool,
}

impl State {
    /// Enters one reading of the counters. `awake` is the measured time since
    /// the one before, in seconds; `ticks` is that time including suspend.
    fn enter(&mut self, readings: Vec<Reading>, awake: f64, ticks: u64) {
        self.tick += ticks;
        let measured = (awake.round() as u64).clamp(1, ticks.max(1));
        let asleep = ticks.saturating_sub(measured);

        let mut seen = HashSet::new();
        for r in readings {
            seen.insert(r.name.clone());
            let c = r.counters;
            let Some(i) = self.ifaces.get_mut(&r.name) else {
                let new = Iface {
                    last: c,
                    missing: 0,
                    state: r.state,
                    hardware: r.hardware,
                    session: (0, 0),
                    rate: (0.0, 0.0),
                    peak: (0.0, 0.0),
                    history: VecDeque::new(),
                };
                self.ifaces.insert(r.name, new);
                continue;
            };
            let moved = (
                delta(c.rx_bytes, i.last.rx_bytes),
                delta(c.tx_bytes, i.last.tx_bytes),
            );
            i.session.0 += moved.0;
            i.session.1 += moved.1;
            i.last = c;
            i.state = r.state;
            i.hardware = r.hardware;
            for _ in 0..asleep.min(HISTORY as u64) {
                i.history.push_back(NOT_MEASURED);
            }
            if i.missing > 0 || awake <= 0.0 {
                // It was away for an unknown part of this time.
                i.rate = (0.0, 0.0);
                i.missing = 0;
                i.history.extend((0..measured).map(|_| NOT_MEASURED));
            } else {
                i.rate = (moved.0 as f64 / awake, moved.1 as f64 / awake);
                i.peak = (i.peak.0.max(i.rate.0), i.peak.1.max(i.rate.1));
                let point = (i.rate.0 as f32, i.rate.1 as f32);
                i.history
                    .extend((0..measured.min(HISTORY as u64)).map(|_| point));
            }
        }
        for (name, i) in &mut self.ifaces {
            if !seen.contains(name) {
                i.missing += ticks as usize;
                i.rate = (0.0, 0.0);
                i.state = "gone".into();
                i.history
                    .extend((0..ticks.min(HISTORY as u64)).map(|_| NOT_MEASURED));
            }
            let extra = i.history.len().saturating_sub(HISTORY);
            i.history.drain(..extra);
        }
        self.ifaces
            .retain(|_, i| i.hardware || i.missing <= FORGET_AFTER);
    }

    fn enter_tcp(&mut self, now: HashMap<String, u64>) {
        if now.is_empty() {
            return;
        }
        let base = self.tcp_base.get_or_insert_with(|| now.clone());
        let get = |m: &HashMap<String, u64>, k: &str| m.get(k).copied().unwrap_or(0);
        let since = |k: &str| delta(get(&now, k), get(base, k));
        self.tcp = Tcp {
            established: get(&now, "CurrEstab"),
            accepted: since("PassiveOpens"),
            opened: since("ActiveOpens"),
            retrans_segs: since("RetransSegs"),
            out_segs: since("OutSegs"),
        };
    }
}

impl Traffic {
    /// Samples once a second. Never returns.
    pub fn run(&self) {
        let period = Duration::from_secs(1);
        let start = boottime();
        let mut last = Instant::now();
        self.sample(0.0, 0);
        let mut next = last + period;
        loop {
            thread::sleep(next.saturating_duration_since(Instant::now()));
            let now = Instant::now();
            // Follow the wall clock, so points stay at the time they happened
            // even after a suspend or a stall.
            let tick = (boottime() - start).round() as u64;
            let ticks = tick.saturating_sub(read(&self.state).tick).max(1);
            self.sample((now - last).as_secs_f64(), ticks);
            last = now;
            next += period;
            // After a late wake-up, do not measure over a sliver of a second:
            // the rate would come out many times too high.
            if next < now + period / 2 {
                next = now + period;
            }
        }
    }

    fn sample(&self, awake: f64, ticks: u64) {
        // Interface names need not be UTF-8.
        let text = match fs::read("/proc/net/dev") {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => {
                log!("netpulse: cannot read /proc/net/dev: {e}");
                return;
            }
        };
        let readings = parse_net_dev(&text)
            .into_iter()
            .map(|(name, counters)| Reading {
                state: read_state(&name),
                hardware: netif::is_hardware(&name),
                name,
                counters,
            })
            .collect();
        let snmp = parse_tcp_snmp(&fs::read_to_string("/proc/net/snmp").unwrap_or_default());
        let tick = {
            let mut s = write(&self.state);
            s.enter(readings, awake, ticks);
            s.enter_tcp(snmp);
            s.sampled_at_ms = now_ms();
            s.tick
        };
        if tick % SOCKETS_EVERY == 0 || ticks == 0 {
            // Read without holding the lock: a busy server has a long table.
            let tables = ["/proc/net/tcp", "/proc/net/tcp6"]
                .map(|p| fs::read_to_string(p).unwrap_or_default());
            let sockets = summarize_sockets(&tables);
            write(&self.state).sockets = sockets;
        }
    }
}

// ------------------------------------------------------------- output ----

#[derive(Serialize)]
struct IfaceOut<'a> {
    name: &'a str,
    state: &'a str,
    hardware: bool,
    rx_rate: f64,
    tx_rate: f64,
    peak_rx: f64,
    peak_tx: f64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_errs: u64,
    tx_errs: u64,
    rx_drop: u64,
    tx_drop: u64,
}

/// What the tiles and the chart show: one interface, or all network cards.
#[derive(Serialize, Default)]
struct Selection {
    /// The interface, or null for the total.
    iface: Option<String>,
    /// The interfaces added up in the total.
    of: Vec<String>,
    rx_rate: f64,
    tx_rate: f64,
    session_rx: u64,
    session_tx: u64,
    boot_rx: u64,
    boot_tx: u64,
    /// Highest second and mean over the window, from the unaveraged samples.
    peak_rx: f64,
    peak_tx: f64,
    mean_rx: f64,
    mean_tx: f64,
    /// Bytes per second, oldest first, one value per `step` seconds; null
    /// where nothing was measured.
    rx: Vec<Option<f64>>,
    tx: Vec<Option<f64>>,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    hostname: String,
    version: &'static str,
    uptime_secs: u64,
    monitor_secs: u64,
    sampled_at_ms: u64,
    window: usize,
    step: u64,
    /// Age in seconds of the point before the newest one. The newest bucket is
    /// still filling, so this runs from 1 to `step`.
    tail: u64,
    interfaces: Vec<IfaceOut<'a>>,
    selection: Selection,
    tcp: &'a Tcp,
    listeners: &'a [Listener],
    remotes: &'a [Remote],
    remote_count: usize,
    local_conns: usize,
}

#[derive(Default)]
struct Series {
    rx: Vec<Option<f64>>,
    tx: Vec<Option<f64>>,
    peak: (f64, f64),
    mean: (f64, f64),
}

/// The last `n` ticks of several interfaces added up, averaged over buckets of
/// `step` ticks. Buckets sit at fixed ticks, so they do not shift between polls.
/// Peak and mean come from the single ticks: an average would hide a burst.
fn series(all: &[&VecDeque<Rate>], tick: u64, n: u64, step: u64) -> Series {
    #[derive(Default)]
    struct Sum {
        rx: f64,
        tx: f64,
        count: u32,
    }
    impl Sum {
        fn add(&mut self, rx: f64, tx: f64) {
            self.rx += rx;
            self.tx += tx;
            self.count += 1;
        }
        fn mean(&self) -> Option<(f64, f64)> {
            let n = f64::from(self.count);
            (self.count > 0).then(|| ((self.rx / n).round(), (self.tx / n).round()))
        }
    }

    let mut out = Series::default();
    let (mut bucket, mut whole) = (Sum::default(), Sum::default());
    for age in (0..n).rev() {
        let mut at: Option<(f64, f64)> = None;
        for h in all {
            let v = h.len().checked_sub(1 + age as usize).map(|i| h[i]);
            if let Some((r, t)) = v.filter(|v| !v.0.is_nan()) {
                let a = at.get_or_insert((0.0, 0.0));
                a.0 += f64::from(r);
                a.1 += f64::from(t);
            }
        }
        if let Some((r, t)) = at {
            bucket.add(r, t);
            whole.add(r, t);
            out.peak = (out.peak.0.max(r), out.peak.1.max(t));
        }
        if (tick - age + 1) % step == 0 || age == 0 {
            let mean = bucket.mean();
            out.rx.push(mean.map(|m| m.0));
            out.tx.push(mean.map(|m| m.1));
            bucket = Sum::default();
        }
    }
    out.mean = whole.mean().unwrap_or_default();
    out
}

impl State {
    fn select(&self, wanted: Option<&str>, n: u64, step: u64) -> Selection {
        let one = wanted.and_then(|w| self.ifaces.get_key_value(w));
        let chosen: Vec<(&String, &Iface)> = match one {
            Some(kv) => vec![kv],
            None => {
                // Bridges, tunnels and containers carry traffic that also
                // crosses a network card; adding them would count it twice.
                let cards: Vec<_> = self.ifaces.iter().filter(|(_, i)| i.hardware).collect();
                if cards.is_empty() {
                    self.ifaces.iter().filter(|(n, _)| *n != "lo").collect()
                } else {
                    cards
                }
            }
        };
        let histories: Vec<_> = chosen.iter().map(|(_, i)| &i.history).collect();
        let line = series(&histories, self.tick, n, step);
        let mut s = Selection {
            iface: one.map(|(n, _)| n.clone()),
            of: chosen.iter().map(|(n, _)| n.to_string()).collect(),
            peak_rx: line.peak.0,
            peak_tx: line.peak.1,
            mean_rx: line.mean.0,
            mean_tx: line.mean.1,
            rx: line.rx,
            tx: line.tx,
            ..Selection::default()
        };
        for (_, i) in chosen {
            s.rx_rate += i.rate.0;
            s.tx_rate += i.rate.1;
            s.session_rx += i.session.0;
            s.session_tx += i.session.1;
            s.boot_rx += i.last.rx_bytes;
            s.boot_tx += i.last.tx_bytes;
        }
        s
    }
}

impl Traffic {
    pub fn snapshot(&self, window: usize, iface: Option<&str>) -> serde_json::Result<Vec<u8>> {
        let window = window.clamp(30, HISTORY);
        let step = window.div_ceil(MAX_POINTS) as u64;
        let uptime_secs = boottime() as u64;
        let hostname = crate::util::hostname();
        let s = read(&self.state);
        let n = (window as u64).min(s.tick);
        serde_json::to_vec(&Snapshot {
            hostname,
            version: env!("CARGO_PKG_VERSION"),
            uptime_secs,
            monitor_secs: s.tick,
            sampled_at_ms: s.sampled_at_ms,
            window,
            step,
            tail: match (s.tick + 1) % step {
                0 => step,
                partly => partly,
            },
            interfaces: s
                .ifaces
                .iter()
                .map(|(name, i)| IfaceOut {
                    name,
                    state: &i.state,
                    hardware: i.hardware,
                    rx_rate: i.rate.0,
                    tx_rate: i.rate.1,
                    peak_rx: i.peak.0,
                    peak_tx: i.peak.1,
                    rx_bytes: i.last.rx_bytes,
                    tx_bytes: i.last.tx_bytes,
                    rx_packets: i.last.rx_packets,
                    tx_packets: i.last.tx_packets,
                    rx_errs: i.last.rx_errs,
                    tx_errs: i.last.tx_errs,
                    rx_drop: i.last.rx_drop,
                    tx_drop: i.last.tx_drop,
                })
                .collect(),
            selection: s.select(iface, n, step),
            tcp: &s.tcp,
            listeners: &s.sockets.listeners,
            remotes: &s.sockets.remotes,
            remote_count: s.sockets.remote_count,
            local_conns: s.sockets.local,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(name: &str, rx: u64, tx: u64, hardware: bool) -> Reading {
        Reading {
            name: name.into(),
            counters: Counters {
                rx_bytes: rx,
                tx_bytes: tx,
                ..Counters::default()
            },
            state: "up".into(),
            hardware,
        }
    }

    #[test]
    fn rates_totals_and_peaks() {
        let mut s = State::default();
        s.enter(vec![at("eth0", 1000, 500, true)], 0.0, 0);
        s.enter(vec![at("eth0", 3000, 600, true)], 1.0, 1);
        s.enter(vec![at("eth0", 3500, 600, true)], 0.5, 1);
        let i = &s.ifaces["eth0"];
        assert_eq!(i.rate, (1000.0, 0.0));
        assert_eq!(i.peak, (2000.0, 100.0));
        assert_eq!(i.session, (2500, 100));
        assert_eq!(s.select(None, 2, 1).rx, [Some(2000.0), Some(1000.0)]);
    }

    #[test]
    fn a_reset_counter_does_not_go_negative() {
        let mut s = State::default();
        s.enter(vec![at("eth0", 1_000_000, 0, true)], 0.0, 0);
        s.enter(vec![at("eth0", 300, 0, true)], 1.0, 1);
        assert_eq!(s.ifaces["eth0"].rate.0, 300.0);
        assert_eq!(s.ifaces["eth0"].session.0, 300);
    }

    #[test]
    fn an_absent_interface_leaves_a_gap_and_is_forgotten() {
        let mut s = State::default();
        s.enter(vec![at("tun0", 0, 0, false)], 0.0, 0);
        s.enter(vec![at("tun0", 100, 0, false)], 1.0, 1);
        s.enter(vec![], 1.0, 1);
        assert_eq!(s.ifaces["tun0"].state, "gone");
        s.enter(vec![at("tun0", 900, 0, false)], 1.0, 1);
        s.enter(vec![at("tun0", 950, 0, false)], 1.0, 1);
        assert_eq!(
            s.select(Some("tun0"), 4, 1).rx,
            [Some(100.0), None, None, Some(50.0)]
        );
        for _ in 0..=FORGET_AFTER {
            s.enter(vec![], 1.0, 1);
        }
        assert!(s.ifaces.is_empty());
    }

    #[test]
    fn an_unplugged_card_still_counts_towards_the_total() {
        let mut s = State::default();
        s.enter(vec![at("usb0", 0, 0, true), at("eth0", 0, 0, true)], 0.0, 0);
        s.enter(
            vec![at("usb0", 100, 0, true), at("eth0", 5, 0, true)],
            1.0,
            1,
        );
        for _ in 0..FORGET_AFTER * 2 {
            s.enter(vec![at("eth0", 5, 0, true)], 1.0, 1);
        }
        assert_eq!(s.select(None, 1, 1).session_rx, 105);
    }

    #[test]
    fn a_burst_is_not_averaged_out_of_the_peak() {
        let mut h: VecDeque<Rate> = (0..3600).map(|_| (0.0, 0.0)).collect();
        h[3599] = (3600.0, 0.0);
        let s = series(&[&h], 3600, 3600, 12);
        assert_eq!((s.peak.0, s.mean.0), (3600.0, 1.0));
    }

    #[test]
    fn suspend_leaves_a_gap_and_keeps_points_at_their_time() {
        let mut s = State::default();
        s.enter(vec![at("eth0", 0, 0, true)], 0.0, 0);
        s.enter(vec![at("eth0", 10, 0, true)], 1.0, 1);
        s.enter(vec![at("eth0", 30, 0, true)], 1.0, 4);
        assert_eq!(s.tick, 5);
        assert_eq!(
            s.select(None, 5, 1).rx,
            [Some(10.0), None, None, None, Some(20.0)]
        );
        // A week's sleep must not take a week's worth of memory.
        s.enter(vec![at("eth0", 30, 0, true)], 1.0, 604_800);
        assert_eq!(s.ifaces["eth0"].history.len(), HISTORY);
    }

    #[test]
    fn the_total_counts_each_card_once() {
        let mut s = State::default();
        for n in 0..2u64 {
            let all = vec![
                at("eth0", n * 100, n * 10, true),
                at("br0", n * 100, n * 10, false),
                at("lo", n * 5000, n * 5000, false),
                at("wlan0", n * 7, 0, true),
            ];
            s.enter(all, n as f64, n);
        }
        let t = s.select(None, 1, 1);
        assert_eq!(t.of, ["eth0", "wlan0"]);
        assert_eq!((t.rx_rate, t.tx_rate), (107.0, 10.0));
        assert_eq!(t.rx, [Some(107.0)]);
        assert_eq!(s.select(Some("br0"), 1, 1).rx_rate, 100.0);
        // An unknown name falls back to the total and says so.
        assert_eq!(s.select(Some("nope"), 1, 1).iface, None);
    }

    #[test]
    fn long_windows_are_averaged_in_steady_buckets() {
        let h: VecDeque<Rate> = (1..=10).map(|v| (v as f32, 0.0)).collect();
        // Ticks 1..=10 hold 1..=10. Buckets of 3 end at ticks 2, 5, 8.
        let rx = series(&[&h], 10, 10, 3).rx;
        let expect = [1.5, 4.0, 7.0, 9.5].map(|v: f64| Some(v.round()));
        assert_eq!(rx, expect);
        let rx = series(&[&h], 10, 9, 3).rx;
        assert_eq!(rx.last(), expect.last());
        assert_eq!(series(&[], 10, 0, 1).rx, []);
    }

    #[test]
    fn parses_the_kernel_tables() {
        let dev = "Inter-|   Receive  |  Transmit\n face |bytes packets\n\
            eth0:1234 5 6 7 0 0 0 0 89 10 11 12 0 0 0 0\n    lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n";
        let d = parse_net_dev(dev);
        assert_eq!(d.len(), 2);
        assert_eq!(
            (d[0].0.as_str(), d[0].1.rx_bytes, d[0].1.tx_drop),
            ("eth0", 1234, 12)
        );

        let snmp = "Ip: a\nIp: 1\nTcp: RtoMin MaxConn CurrEstab\nTcp: 200 -1 7\n";
        assert_eq!(parse_tcp_snmp(snmp)["CurrEstab"], 7);

        assert_eq!(
            parse_addr("0100007F:1F90"),
            Some(("127.0.0.1".parse().unwrap(), 8080))
        );
        assert_eq!(
            parse_addr("0000000000000000FFFF00000100007F:0050"),
            Some(("127.0.0.1".parse().unwrap(), 80))
        );
        assert_eq!(parse_addr("zz:1"), None);
    }

    #[test]
    fn sockets_are_grouped_by_port_and_host() {
        let table = "  sl  local_address rem_address   st\n\
            0: 00000000:0016 00000000:0000 0A x\n\
            1: 0100007F:0277 00000000:0000 0A x\n\
            2: 0501A8C0:0016 0901A8C0:C001 01 x\n\
            3: 0501A8C0:0016 0901A8C0:C002 01 x\n\
            4: 0501A8C0:D001 08080808:01BB 01 x\n\
            5: 0501A8C0:D002 08080808:01BB 06 x\n\
            6: 0100007F:0277 0100007F:D003 01 x\n\
            7: 0100007F:D003 0100007F:0277 01 x\n\
            8: 0501A8C0:D004 0501A8C0:0016 01 x\n";
        let s = summarize_sockets(&[table.into()]);
        assert_eq!(
            s.listeners,
            [
                Listener {
                    port: 22,
                    conns: 2,
                    local_only: false
                },
                Listener {
                    port: 631,
                    conns: 1,
                    local_only: true
                },
            ]
        );
        assert_eq!((s.remote_count, s.local), (2, 3));
        let first = &s.remotes[0];
        assert_eq!(
            (first.ip.to_string().as_str(), first.inbound, first.outbound),
            ("192.168.1.9", 2, 0)
        );
        assert_eq!(s.remotes[1].outbound, 1);
    }
}
