//! What is on the network: every device seen, when, and what changed.
//!
//! A device is a MAC address on a network, so it keeps its name and history
//! when DHCP gives it another IP address.
//!
//! ARP has no authentication: anyone can send a packet with any sender in it.
//! So a device is listed only once it has answered a question of ours, and an
//! address is only called disputed when both sides are shown to be active at
//! the same time. Everything heard goes into `claims` first; `devices` holds
//! what was confirmed.
//!
//! All decisions are functions of what was heard and the clock passed in, which
//! is what the tests rely on.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::SyncSender;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::arp::Mac;
use crate::inspect;
use crate::kind::short_maker;
use crate::netif::{Attachment, Cidr};
use crate::oui::Vendors;
use crate::util::{boottime, lock, now_secs, random_bytes, replace_file, set_aside};

/// Known devices are probed every 30 s; six misses in a row means offline.
/// Phones on Wi-Fi sleep through a probe or two.
pub const OFFLINE_AFTER: u64 = 180;
/// A claim not repeated for this long is over.
const CLAIM_LASTS: u64 = 100;
/// Between two questions to the same device about a disputed address.
const RECHECK_MS: u64 = 1500;
/// Questions waiting to be sent, at most.
const MAX_CHECKS: usize = 64;
const MAX_CLAIMS_PER_IP: usize = 8;
/// Addresses with claims on them, over all networks.
const MAX_CLAIMED: usize = 20_000;
/// A dispute is reported after this many seconds, once a sweep has shown
/// whether the two share more addresses.
const DISPUTE_SETTLES: u64 = 4;
/// A device answering for this many addresses is a router doing proxy ARP or a
/// server with a lot of them. Overlaps with others are then no news.
const MANY_IPS: usize = 16;
/// The same alarm is not raised again for this long, as long as it goes on.
const ALERT_COOLDOWN: u64 = 3600;
/// Alarms about one address that may come at once: about the router's or our
/// own, and about others. After that there is one for every `ALARM_EVERY`
/// seconds, which a machine that keeps changing its MAC address runs into.
const ALERTS_AT_ONCE: u64 = 20;
const CONFLICTS_AT_ONCE: u64 = 6;
const ALARM_EVERY: u64 = 600;
/// Somebody posing as the router has stopped after three times the pause
/// between two of his packets, but not before this.
const POSER_QUIET_MS: u64 = 6000;
/// The same for one that was heard only once. Longer than between two probes.
const HEARD_ONCE_MS: u64 = 40_000;
/// Packets closer together than this are one, such as an answer to a question.
const BEAT_MS: u64 = 500;
/// A poser that is quiet for this long is asked whether he still is there.
const ASK_POSER_MS: u64 = 2000;
/// An extra IP address that stopped answering is dropped after this long.
const IP_STALE_AFTER: u64 = 150;
const RESOLVE_EVERY: u64 = 3600;
const RESOLVE_RETRY: u64 = 900;
const NEW_FOR: u64 = 24 * 3600;
const FORGET_AFTER: u64 = 30 * 24 * 3600;
/// While the list is more than half full, devices that were only around for
/// minutes are forgotten after an hour.
const BRIEF: u64 = 600;
const FORGET_BRIEF_AFTER: u64 = 3600;
/// Keeps a flood of made-up MAC addresses from filling memory and disk.
const MAX_DEVICES: usize = 4096;
const MAX_IPS_PER_DEVICE: usize = 256;
const MAX_EVENTS: usize = 300;
/// Alerts kept however much else is logged after them.
const KEPT_ALERTS: usize = 50;
pub const MAX_NAME_CHARS: usize = 48;
/// Presence history: 96 slots of 15 minutes make 24 hours.
const SLOT_SECS: u64 = 900;
const SLOTS: u32 = 96;

/// `wall` is for people and for the file on disk. `mono` never jumps and is
/// what timeouts are measured with.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub wall: u64,
    pub mono: u64,
    /// `mono` in milliseconds.
    pub ms: u64,
}

impl Now {
    pub fn get() -> Now {
        let up = boottime();
        Now {
            wall: now_secs(),
            mono: up as u64,
            ms: (up * 1000.0) as u64,
        }
    }
}

/// One bit per time slot, newest in bit 0.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Presence {
    slot: u64,
    #[serde(with = "hex128")]
    bits: u128,
}

impl Presence {
    fn at(&self, slot: u64) -> u128 {
        match slot.checked_sub(self.slot) {
            Some(d) if d < 128 => self.bits << d,
            Some(_) => 0,
            None => self.bits, // the clock was set back
        }
    }

    fn mark(&mut self, wall: u64) {
        let slot = wall / SLOT_SECS;
        self.bits = self.at(slot) | 1;
        self.slot = slot;
    }
}

mod hex128 {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:x}"))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        u128::from_str_radix(&String::deserialize(d)?, 16).map_err(D::Error::custom)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
struct IpSeen {
    #[serde(default)]
    since: u64,
    wall: u64,
    #[serde(skip)]
    mono: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Device {
    net: String,
    mac: Mac,
    ips: BTreeMap<Ipv4Addr, IpSeen>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    /// The address `hostname` was looked up for.
    #[serde(default)]
    hostname_of: Option<Ipv4Addr>,
    first_seen: u64,
    last_seen: u64,
    /// Found by the first sweep of its network, so not news.
    #[serde(default)]
    baseline: bool,
    #[serde(default)]
    presence: Presence,
    #[serde(skip)]
    seen_mono: u64,
    #[serde(default)]
    online: bool,
    /// It is or was a network card of this machine.
    #[serde(default)]
    own: bool,
    /// The router's address, if it answers for that as well.
    #[serde(skip)]
    borrowed: Option<Ipv4Addr>,
    /// What it turned out to be, see `inspect`.
    #[serde(skip)]
    title: Option<String>,
    /// Was online when netpulse last ran and has not been seen since.
    #[serde(skip)]
    missing: bool,
    #[serde(skip)]
    rtt_ms: Option<f64>,
    #[serde(skip)]
    resolve_at: u64,
}

impl Device {
    /// The address to show: of those in use, the one it has had longest. A
    /// device that starts answering for somebody else's address stays under
    /// its own, above all if that is the router's.
    fn primary_ip(&self) -> Option<Ipv4Addr> {
        let own = || self.ips.iter().filter(|(ip, _)| !self.borrows(**ip));
        let Some(newest) = own().map(|(_, s)| s.wall).max() else {
            return self.borrowed.filter(|ip| self.ips.contains_key(ip));
        };
        own()
            .filter(|(_, s)| newest - s.wall <= 60)
            .min_by_key(|(ip, s)| (s.since, **ip))
            .map(|(ip, _)| *ip)
    }

    fn borrows(&self, ip: Ipv4Addr) -> bool {
        self.borrowed == Some(ip)
    }

    fn new(net: &str, mac: Mac, baseline: bool, now: Now) -> Device {
        Device {
            net: net.to_string(),
            mac,
            ips: BTreeMap::new(),
            name: None,
            hostname: None,
            hostname_of: None,
            first_seen: now.wall,
            last_seen: now.wall,
            baseline,
            presence: Presence::default(),
            seen_mono: now.mono,
            online: false,
            own: false,
            borrowed: None,
            title: None,
            missing: false,
            rtt_ms: None,
            resolve_at: 0,
        }
    }

    fn touch(&mut self, now: Now) {
        self.last_seen = now.wall;
        self.missing = false;
        self.seen_mono = now.mono;
        self.presence.mark(now.wall);
    }

    /// Notes that the device holds `ip`. True if that is new.
    fn holds(&mut self, ip: Ipv4Addr, now: Now) -> bool {
        if let Some(s) = self.ips.get_mut(&ip) {
            s.wall = now.wall;
            s.mono = now.mono;
            return false;
        }
        if self.ips.len() >= MAX_IPS_PER_DEVICE {
            return false;
        }
        let seen = IpSeen {
            since: now.wall,
            wall: now.wall,
            mono: now.mono,
        };
        self.ips.insert(ip, seen);
        self.resolve_at = 0;
        true
    }

    fn answers_for_many(&self) -> bool {
        self.ips.len() >= MANY_IPS
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Net {
    /// The first sweep has finished; devices found from now on are news.
    known: bool,
    gateway_mac: Option<Mac>,
    presence: Presence,
    #[serde(skip)]
    gateway: Option<Ipv4Addr>,
    #[serde(skip)]
    active: bool,
    #[serde(skip)]
    active_since: u64,
    /// Just attached: devices coming into view did not just come online.
    #[serde(skip)]
    settling: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warn,
    Alert,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Event {
    id: u64,
    t: u64,
    pub level: Level,
    pub text: String,
    #[serde(default)]
    device: Option<String>,
}

/// Somebody saying "this address is mine", true or not.
#[derive(Clone, Copy, Debug)]
struct Claim {
    mac: Mac,
    first_ms: u64,
    /// When it began this time: later than `first_ms` if there was a pause.
    since_ms: u64,
    last_ms: u64,
    /// The usual pause between two packets, once there were two.
    beat_ms: Option<u64>,
    /// When it was last asked whether it still holds the address.
    asked_ms: u64,
    /// When an alarm about it was raised, this time.
    reported_ms: Option<u64>,
}

impl Claim {
    fn new(mac: Mac, ms: u64) -> Claim {
        Claim {
            mac,
            first_ms: ms,
            since_ms: ms,
            last_ms: ms,
            beat_ms: None,
            asked_ms: 0,
            reported_ms: None,
        }
    }

    /// Without a packet for this long, somebody posing as the router has
    /// stopped.
    fn over_after(&self) -> u64 {
        let three = |beat: u64| (3 * beat).clamp(POSER_QUIET_MS, CLAIM_LASTS * 1000);
        self.beat_ms.map_or(HEARD_ONCE_MS, three)
    }

    /// Another packet. After a pause it is a new attack, if it is one at all.
    fn again(&mut self, ms: u64, urgent: bool) {
        let pause = ms.saturating_sub(self.last_ms);
        if urgent && pause > self.over_after() {
            self.since_ms = ms;
            self.beat_ms = None;
            self.reported_ms = None;
        } else if pause >= BEAT_MS {
            let beat = self.beat_ms.map_or(pause, |b| (7 * b + 3 * pause) / 10);
            self.beat_ms = Some(beat);
        }
        self.last_ms = ms;
    }
}

/// Two devices active on one address, waiting to be reported.
struct Dispute {
    net: String,
    ip: Ipv4Addr,
    a: Mac,
    b: Mac,
    since: u64,
}

#[derive(Default)]
struct Inner {
    nets: BTreeMap<String, Net>,
    devices: BTreeMap<(String, Mac), Device>,
    claims: HashMap<(String, Ipv4Addr), Vec<Claim>>,
    disputes: Vec<Dispute>,
    /// Who to ask about which address, as soon as possible.
    checks: VecDeque<(String, Ipv4Addr, Mac)>,
    own_macs: HashSet<Mac>,
    events: VecDeque<Event>,
    next_event: u64,
    /// When each alarm was last raised, in wall time so that it survives a
    /// restart.
    raised: BTreeMap<String, u64>,
    /// Alarms by address: until when the ones so far count.
    alarms: HashMap<(String, Ipv4Addr), u64>,
    last_tick: Option<u64>,
    /// Something worth writing to disk soon has changed.
    changed: bool,
    /// Made up when the list is started. Event numbers mean something only
    /// together with it.
    list_id: String,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    #[serde(default)]
    list_id: String,
    nets: BTreeMap<String, Net>,
    devices: Vec<Device>,
    events: VecDeque<Event>,
    #[serde(default)]
    raised: BTreeMap<String, u64>,
}

const SAVE_VERSION: u32 = 1;

pub struct Lookup {
    pub net: String,
    pub mac: Mac,
    pub ip: Ipv4Addr,
}

pub struct Registry {
    inner: Mutex<Inner>,
    file: Option<PathBuf>,
    /// Serialises writers of `file`.
    saving: Mutex<()>,
    vendors: Vendors,
    lookups: Option<SyncSender<Lookup>>,
}

// ------------------------------------------------------------- output ----

#[derive(Serialize)]
pub struct DeviceOut {
    pub id: String,
    pub net: String,
    pub mac: Mac,
    pub vendor: Option<String>,
    /// The MAC address was made up by the device or a hypervisor.
    pub private_mac: bool,
    pub ip: Option<Ipv4Addr>,
    pub more_ips: Vec<Ipv4Addr>,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub rtt_ms: Option<f64>,
    pub online: bool,
    pub is_self: bool,
    pub is_gateway: bool,
    pub is_new: bool,
    /// 24 hours, oldest first: `1` seen, `0` not seen, `-` not watching.
    pub presence: String,
    /// Filled in by `ndp`.
    pub ipv6: Vec<Ipv6Addr>,
    /// Filled in by `inspect`.
    pub inspect: Option<inspect::Out>,
}

/// A device to look closer at.
pub struct Target {
    pub ip: Ipv4Addr,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub is_gateway: bool,
}

pub enum NoTarget {
    /// Not in the list, or without an address.
    Unknown,
    /// Offline, so that its address may be somebody else's by now, or on a
    /// network this machine has left.
    Away,
}

#[derive(Serialize)]
pub struct Overview {
    pub list_id: String,
    pub devices: Vec<DeviceOut>,
    pub events: Vec<Event>,
}

fn device_id(net: &str, mac: Mac) -> String {
    format!("{net}|{mac}")
}

fn split_id(id: &str) -> Option<(String, Mac)> {
    let (net, mac) = id.split_once('|')?;
    Some((net.to_string(), mac.parse().ok()?))
}

// --------------------------------------------------------------- logic ----

impl Inner {
    /// The DNS name, as long as it fits. It belongs to an address, so it does
    /// not go with a device that moved on, nor to one that took the address
    /// from somebody else.
    fn hostname<'a>(&self, d: &'a Device) -> Option<&'a str> {
        let name = d.hostname.as_deref()?;
        let ip = d.primary_ip()?;
        (d.hostname_of == Some(ip) && self.rightful(d, ip)).then_some(name)
    }

    /// True unless another device was on this address first and still is.
    fn rightful(&self, d: &Device, ip: Ipv4Addr) -> bool {
        if let Some(n) = self.nets.get(&d.net) {
            if n.gateway == Some(ip) && n.gateway_mac.is_some() {
                return n.gateway_mac == Some(d.mac);
            }
        }
        let since = |d: &Device| d.ips.get(&ip).map_or(u64::MAX, |s| s.since);
        let claims = self.claims.get(&(d.net.clone(), ip));
        !claims.into_iter().flatten().any(|c| {
            c.mac != d.mac
                && self
                    .devices
                    .get(&(d.net.clone(), c.mac))
                    .is_some_and(|other| other.online && since(other) < since(d))
        })
    }

    /// The name the page shows, or what the device is.
    fn known_as<'a>(&self, d: &'a Device) -> Option<&'a str> {
        let name = d.name.as_deref().or_else(|| self.hostname(d));
        name.or(d.title.as_deref())
    }

    fn label(&self, vendors: &Vendors, net: &str, mac: Mac) -> String {
        let Some(d) = self.devices.get(&(net.to_string(), mac)) else {
            return mac.to_string();
        };
        let who = self
            .known_as(d)
            .map_or_else(|| describe_mac(vendors, mac), str::to_string);
        match d.primary_ip() {
            Some(ip) => format!("{who} ({ip})"),
            None => who,
        }
    }

    fn event(&mut self, now: Now, level: Level, text: String, device: Option<String>) {
        self.next_event += 1;
        self.events.push_back(Event {
            id: self.next_event,
            t: now.wall,
            level,
            text,
            device,
        });
        if self.events.len() > MAX_EVENTS {
            // Noise must not push an alert out of the log.
            let alerts = self.events.iter().filter(|e| e.level == Level::Alert);
            let spare_alerts = alerts.count() <= KEPT_ALERTS;
            let oldest = self
                .events
                .iter()
                .position(|e| !spare_alerts || e.level != Level::Alert);
            self.events.remove(oldest.unwrap_or(0));
        }
        self.changed = true;
    }

    /// True if this alarm was not raised within the last hour. Notes it.
    fn may_raise(&mut self, key: String, now: Now) -> bool {
        // A time in the future means the clock was set back: raise it again.
        let recent = |t: &u64| (*t..*t + ALERT_COOLDOWN).contains(&now.wall);
        if self.raised.get(&key).is_some_and(recent) {
            return false;
        }
        self.raised.insert(key, now.wall);
        true
    }

    /// True if there is room for one more alarm about this address. Takes it.
    fn room_for_alarm(&mut self, net: &str, ip: Ipv4Addr, level: Level, now: Now) -> bool {
        let at_once = match level {
            Level::Alert => ALERTS_AT_ONCE,
            _ => CONFLICTS_AT_ONCE,
        };
        let until = self.alarms.entry((net.to_string(), ip)).or_default();
        let used = (*until).max(now.mono);
        if used - now.mono > (at_once - 1) * ALARM_EVERY {
            return false;
        }
        *until = used + ALARM_EVERY;
        true
    }

    /// True for the router's address and our own: taking those is an attack.
    fn is_urgent(&self, net: &str, ip: Ipv4Addr) -> bool {
        self.nets.get(net).is_some_and(|n| n.gateway == Some(ip)) || self.is_ours(net, ip)
    }

    fn is_ours(&self, net: &str, ip: Ipv4Addr) -> bool {
        self.own_macs.iter().any(|m| {
            let own = self.devices.get(&(net.to_string(), *m));
            own.is_some_and(|d| d.ips.contains_key(&ip))
        })
    }

    /// True if `ip` is the router's address, and the router is another device
    /// that had it first.
    fn is_borrowed(&self, net: &str, mac: Mac, ip: Ipv4Addr) -> bool {
        let since = |m: Mac| {
            let d = self.devices.get(&(net.to_string(), m));
            d.and_then(|d| d.ips.get(&ip)).map(|s| s.since)
        };
        self.nets.get(net).is_some_and(|n| {
            let router = n.gateway_mac.filter(|m| *m != mac && n.gateway == Some(ip));
            router.is_some_and(|m| since(m).unwrap_or(0) <= since(mac).unwrap_or(u64::MAX))
        })
    }

    /// An ARP packet from `mac` giving `ip` as its own address. `answered` is
    /// true if it is the reply to a question of ours.
    #[allow(clippy::too_many_arguments)]
    fn heard(
        &mut self,
        vendors: &Vendors,
        net: &str,
        ip: Ipv4Addr,
        mac: Mac,
        answered: bool,
        rtt_ms: Option<f64>,
        now: Now,
    ) {
        if !mac.is_unicast() {
            return;
        }
        self.claim(vendors, net, ip, mac, now);

        // Whoever uses our address is reported above, but not listed under it.
        if self.is_ours(net, ip) {
            return;
        }

        let key = (net.to_string(), mac);
        let holds_it = self
            .devices
            .get(&key)
            .is_some_and(|d| d.ips.contains_key(&ip));
        if !answered && !holds_it {
            // Hearsay. If it is true, the device will confirm it.
            if let Some(d) = self.devices.get_mut(&key).filter(|d| d.online) {
                d.touch(now);
            }
            self.check(net, ip, mac);
            return;
        }

        let known = self.devices.contains_key(&key);
        if !known && self.devices.len() >= MAX_DEVICES && !self.make_room(now) {
            return;
        }
        let (settling, net_known) = self
            .nets
            .get(net)
            .map_or((false, false), |n| (n.settling, n.known));
        let borrowed = self.is_borrowed(net, mac, ip);
        let dev = self
            .devices
            .entry(key)
            .or_insert_with(|| Device::new(net, mac, !net_known, now));
        dev.own = false;
        if borrowed {
            dev.borrowed = Some(ip);
        } else if dev.borrows(ip) {
            dev.borrowed = None;
        }

        let was_online = dev.online;
        let old_ip = dev.primary_ip();
        if !was_online && !borrowed {
            // Back after an absence: its earlier addresses are history.
            dev.ips.retain(|old, _| *old == ip);
        }
        self.changed |= dev.holds(ip, now);
        dev.touch(now);
        dev.online = true;
        if let Some(ms) = rtt_ms {
            // Smoothed, so the map does not jump around with every probe.
            dev.rtt_ms = Some(dev.rtt_ms.map_or(ms, |old| old * 0.7 + ms * 0.3));
        }
        let crowded = dev.ips.len() == MANY_IPS;

        let id = Some(device_id(net, mac));
        if !known {
            self.changed = true;
            if net_known {
                let text = format!("New device: {}", self.label(vendors, net, mac));
                self.event(now, Level::Warn, text, id);
            }
        } else if !was_online && !settling {
            let mut text = format!("{} is online", self.label(vendors, net, mac));
            if let Some(old) = old_ip.filter(|old| *old != ip && !borrowed) {
                text.push_str(&format!(", previously at {old}"));
            }
            self.event(now, Level::Info, text, id);
        } else if crowded && self.may_raise(format!("many|{net}|{mac}"), now) {
            let text = format!(
                "{} answers for {MANY_IPS} or more addresses: a router doing proxy ARP, or a \
                 server with many addresses",
                self.label(vendors, net, mac)
            );
            self.event(now, Level::Info, text, id);
        }
    }

    /// Forgets the device that matters least: one nobody named, that was not
    /// here from the start, and that was seen for the shortest time.
    fn make_room(&mut self, now: Now) -> bool {
        if self.may_raise("full".into(), now) {
            let text = format!(
                "Tracking {MAX_DEVICES} devices, the most netpulse keeps. The ones seen only \
                 briefly are forgotten to make room. Somebody making up MAC addresses can cause \
                 this."
            );
            self.event(now, Level::Warn, text, None);
        }
        let least = self
            .devices
            .iter()
            .filter(|(_, d)| self.disposable(d))
            .min_by_key(|(_, d)| {
                let stayed = d.last_seen.saturating_sub(d.first_seen);
                (d.online, stayed, d.last_seen)
            })
            .map(|(k, _)| k.clone());
        least.is_some_and(|(net, mac)| self.remove(&net, mac))
    }

    fn disposable(&self, d: &Device) -> bool {
        let is_gateway = |n: &Net| n.gateway_mac == Some(d.mac);
        d.name.is_none()
            && !d.baseline
            && !self.own_macs.contains(&d.mac)
            && !self.nets.get(&d.net).is_some_and(is_gateway)
    }

    /// Asks `mac` directly whether it holds `ip`.
    fn check(&mut self, net: &str, ip: Ipv4Addr, mac: Mac) {
        let c = (net.to_string(), ip, mac);
        if self.checks.len() < MAX_CHECKS && !self.checks.contains(&c) {
            self.checks.push_back(c);
        }
    }

    /// Notes a claim and compares it with those of others.
    fn claim(&mut self, vendors: &Vendors, net: &str, ip: Ipv4Addr, mac: Mac, now: Now) {
        let lasts_ms = CLAIM_LASTS * 1000;
        if self.claims.len() >= MAX_CLAIMED && !self.claims.contains_key(&(net.to_string(), ip)) {
            if self.may_raise(format!("flood|{net}"), now) {
                let text = format!(
                    "Machines on {net} claim more than {MAX_CLAIMED} addresses at once. This looks \
                     like an ARP flood; address conflicts may go unnoticed until it ends."
                );
                self.event(now, Level::Warn, text, None);
            }
            return;
        }
        let urgent = self.is_urgent(net, ip);
        let claims = self.claims.entry((net.to_string(), ip)).or_default();
        claims.retain(|c| now.ms.saturating_sub(c.last_ms) <= lasts_ms);
        match claims.iter_mut().find(|c| c.mac == mac) {
            Some(c) => c.again(now.ms, urgent),
            None => {
                if claims.len() >= MAX_CLAIMS_PER_IP {
                    // The newest goes: whoever was here first matters most.
                    claims.pop();
                }
                claims.push(Claim::new(mac, now.ms));
            }
        }
        if claims.len() < 2 {
            return;
        }

        // We need not ask ourselves whether we still use our address.
        for c in claims.iter_mut() {
            if self.own_macs.contains(&c.mac) {
                c.last_ms = now.ms + 1;
            }
        }

        // Both in use means that the earlier one was heard again after the
        // later one appeared. An address handed on never shows that.
        let mut both = Vec::new();
        for (i, a) in claims.iter().enumerate() {
            for b in &claims[i + 1..] {
                if a.last_ms > b.since_ms && (a.mac == mac || b.mac == mac) {
                    both.push((a.mac, b.mac));
                }
            }
        }
        // To find out quickly, ask everyone involved.
        let mut ask = Vec::new();
        for c in claims.iter_mut() {
            if now.ms >= c.asked_ms + RECHECK_MS {
                c.asked_ms = now.ms;
                ask.push(c.mac);
            }
        }
        for m in ask {
            if !self.own_macs.contains(&m) {
                self.check(net, ip, m);
            }
        }
        for (a, b) in both {
            self.disputed(vendors, net, ip, a, b, now);
        }
    }

    /// Two devices are active on one address. For the gateway's address and
    /// our own that is urgent; the rest can wait until it is clear whether the
    /// two are one machine.
    fn disputed(&mut self, vendors: &Vendors, net: &str, ip: Ipv4Addr, a: Mac, b: Mac, now: Now) {
        let (gateway, gateway_mac) = self
            .nets
            .get(net)
            .map_or((None, None), |n| (n.gateway, n.gateway_mac));
        let ours = [a, b].into_iter().find(|m| self.own_macs.contains(m));
        if gateway == Some(ip) {
            let other = if gateway_mac == Some(b) { a } else { b };
            let text = |me: &Self| {
                let who = me.culprit(vendors, net, other, ip);
                format!("{who} poses as the router {ip}: ARP spoofing.")
            };
            self.alarm(net, ip, other, now, Level::Alert, text);
        } else if let Some(me) = ours {
            let other = if me == a { b } else { a };
            let text = |me: &Self| {
                let who = me.culprit(vendors, net, other, ip);
                format!("{who} uses this computer's address {ip}.")
            };
            self.alarm(net, ip, other, now, Level::Alert, text);
        } else if self.disputes.len() < 256
            && !self
                .disputes
                .iter()
                .any(|d| d.net == net && d.ip == ip && (d.a, d.b) == (a, b))
        {
            self.disputes.push(Dispute {
                net: net.to_string(),
                ip,
                a,
                b,
                since: now.mono,
            });
        }
    }

    fn alarm(
        &mut self,
        net: &str,
        ip: Ipv4Addr,
        other: Mac,
        now: Now,
        level: Level,
        text: impl Fn(&Self) -> String,
    ) {
        let key = (net.to_string(), ip);
        let claim = |me: &Self| {
            let claims = me.claims.get(&key);
            claims.and_then(|all| all.iter().position(|c| c.mac == other))
        };
        let reported = claim(self).and_then(|i| self.claims[&key][i].reported_ms);
        if reported.is_some_and(|t| now.ms < t + ALERT_COOLDOWN * 1000) {
            return;
        }
        if !self.room_for_alarm(net, ip, level, now) {
            // Not noted as reported: if it goes on, its turn comes.
            if self.may_raise(format!("crowd|{net}|{ip}"), now) {
                let text = format!(
                    "Many more MAC addresses claim {ip}, maybe all of one machine. Only some are \
                     listed from now on."
                );
                self.event(now, level, text, None);
            }
            return;
        }
        let text = text(self);
        self.event(now, level, text, Some(device_id(net, other)));
        if let (Some(i), Some(all)) = (claim(self), self.claims.get_mut(&key)) {
            all[i].reported_ms = Some(now.ms);
        }
    }

    /// Names whoever takes an important address, in short: where it normally
    /// is, or its MAC address, and what it is.
    fn culprit(&self, vendors: &Vendors, net: &str, mac: Mac, ip: Ipv4Addr) -> String {
        let d = self.devices.get(&(net.to_string(), mac));
        let home = d.and_then(Device::primary_ip).filter(|home| *home != ip);
        let what = d.and_then(|d| self.known_as(d)).map(str::to_string);
        let what = what.or_else(|| vendors.lookup(mac).map(short_maker));
        match (home, what) {
            (Some(home), Some(what)) => format!("{home} ({what})"),
            (Some(home), None) => format!("{home} ({mac})"),
            (None, Some(what)) => format!("{mac} ({what})"),
            (None, None) => mac.to_string(),
        }
    }

    /// Asks those who pose as the router or as us whether they still do, so
    /// that the end of it is known, and the next time is a new alarm.
    fn ask_posers(&mut self, now: Now) {
        let routers = self.nets.iter().filter(|(_, n)| n.active);
        let routers = routers.filter_map(|(name, n)| Some((name.clone(), n.gateway?)));
        let own = self.devices.values().filter(|d| d.own && d.online);
        let own = own.flat_map(|d| d.ips.keys().map(|ip| (d.net.clone(), *ip)));
        let urgent: Vec<(String, Ipv4Addr)> = routers.chain(own).collect();
        for key in urgent {
            let mut ask = Vec::new();
            for c in self.claims.get_mut(&key).into_iter().flatten() {
                let quiet = now.ms.saturating_sub(c.last_ms);
                if c.reported_ms.is_some()
                    && (ASK_POSER_MS..=c.over_after()).contains(&quiet)
                    && now.ms >= c.asked_ms + RECHECK_MS
                {
                    c.asked_ms = now.ms;
                    ask.push(c.mac);
                }
            }
            for mac in ask {
                self.check(&key.0, key.1, mac);
            }
        }
    }

    /// Names a device in an alarm about `ip`: always with its MAC address, and
    /// with where it is normally found.
    fn who(&self, vendors: &Vendors, net: &str, mac: Mac, ip: Ipv4Addr) -> String {
        let mac_text = full_mac(vendors, mac);
        let Some(d) = self.devices.get(&(net.to_string(), mac)) else {
            return mac_text;
        };
        let home = d.primary_ip().filter(|home| *home != ip);
        let name = d.name.as_deref().or(self.hostname(d));
        match (name, home) {
            (Some(n), Some(h)) => format!("{n} at {h}, {mac_text},"),
            (Some(n), None) => format!("{n}, {mac_text},"),
            (None, Some(h)) => format!("{h}, {mac_text},"),
            (None, None) => mac_text,
        }
    }

    fn report_disputes(&mut self, vendors: &Vendors, now: Now) {
        let ready: Vec<Dispute> = {
            let (ready, wait) = std::mem::take(&mut self.disputes)
                .into_iter()
                .partition(|d| now.mono >= d.since + DISPUTE_SETTLES);
            self.disputes = wait;
            ready
        };
        for d in ready {
            let get = |m: Mac| self.devices.get(&(d.net.clone(), m));
            let (a, b) = (get(d.a), get(d.b));
            if [a, b].into_iter().flatten().any(Device::answers_for_many) {
                continue;
            }
            let shared = match (a, b) {
                (Some(a), Some(b)) => a.ips.keys().filter(|ip| b.ips.contains_key(ip)).count(),
                _ => 0,
            };
            if shared >= 2 {
                // Linux answers on every card for all of its addresses.
                if self.may_raise(format!("twins|{}|{}|{}", d.net, d.a, d.b), now) {
                    let text = format!(
                        "{} and {} answer for the same {shared} addresses, so they are probably \
                         two network cards of one machine",
                        full_mac(vendors, d.a),
                        full_mac(vendors, d.b)
                    );
                    self.event(now, Level::Info, text, Some(device_id(&d.net, d.b)));
                }
                continue;
            }
            let text = |me: &Self| {
                format!(
                    "Address conflict: {} is used by both {} and {}",
                    d.ip,
                    full_mac(vendors, d.a),
                    me.who(vendors, &d.net, d.b, d.ip).trim_end_matches(',')
                )
            };
            self.alarm(&d.net, d.ip, d.b, now, Level::Warn, text);
        }
    }

    /// Settles who the gateway is. A newcomer takes over only when the one we
    /// know has gone quiet.
    fn follow_gateways(&mut self, vendors: &Vendors, now: Now) {
        let mut events = Vec::new();
        for (name, n) in self.nets.iter_mut().filter(|(_, n)| n.active) {
            let Some(ip) = n.gateway else {
                continue;
            };
            let Some(claims) = self.claims.get(&(name.clone(), ip)) else {
                continue;
            };
            let live = |c: &&Claim| now.ms.saturating_sub(c.last_ms) <= CLAIM_LASTS * 1000;
            if n.gateway_mac
                .is_some_and(|m| claims.iter().filter(live).any(|c| c.mac == m))
            {
                continue;
            }
            // Only a device that confirmed the address can be the gateway.
            let candidate = claims.iter().filter(live).find(|c| {
                self.devices
                    .get(&(name.clone(), c.mac))
                    .is_some_and(|d| d.online && d.ips.contains_key(&ip))
            });
            let Some(c) = candidate else {
                continue;
            };
            match n.gateway_mac {
                None => n.gateway_mac = Some(c.mac),
                // Give the old one time to answer before it is written off.
                Some(_) if now.ms < c.first_ms + 10_000 => continue,
                Some(old) => {
                    n.gateway_mac = Some(c.mac);
                    let text = format!(
                        "The gateway {ip} is now {}; before it was {}. Expected if the router was \
                         replaced or this is another network with the same addresses.",
                        full_mac(vendors, c.mac),
                        full_mac(vendors, old)
                    );
                    events.push((text, device_id(name, c.mac)));
                }
            }
            self.changed = true;
        }
        for (text, id) in events {
            self.event(now, Level::Warn, text, Some(id));
        }
    }

    fn set_active(&mut self, attached: &[Attachment], own_macs: HashSet<Mac>, now: Now) {
        let mut active: HashMap<String, Option<Ipv4Addr>> = HashMap::new();
        for a in attached {
            let gw = active.entry(a.cidr.to_string()).or_default();
            *gw = gw.or(a.gateway);
        }
        for (name, gateway) in &active {
            let n = self.nets.entry(name.clone()).or_default();
            if !n.active {
                n.active = true;
                n.active_since = now.mono;
                n.settling = true;
            }
            n.gateway = *gateway;
        }
        for (name, n) in &mut self.nets {
            if n.active && !active.contains_key(name) {
                n.active = false;
                self.claims.retain(|(net, _), _| net != name);
                // We left; that says nothing about the devices there.
                for d in self.devices.values_mut().filter(|d| d.net == *name) {
                    d.online = false;
                    d.rtt_ms = None;
                }
            }
        }
        self.own_macs = own_macs;
        self.touch_self(attached, now);
    }

    /// This machine does not answer its own probes, so it is entered by hand.
    fn touch_self(&mut self, attached: &[Attachment], now: Now) {
        for a in attached {
            let net = a.cidr.to_string();
            let d = self
                .devices
                .entry((net.clone(), a.mac))
                .or_insert_with(|| Device::new(&net, a.mac, true, now));
            d.ips.retain(|ip, _| {
                attached
                    .iter()
                    .any(|b| b.mac == a.mac && b.cidr == a.cidr && b.ip == *ip)
            });
            self.changed |= d.holds(a.ip, now);
            d.touch(now);
            d.online = true;
            d.own = true;
            self.drop_old_self(&net, a);

            let claims = self.claims.entry((net, a.ip)).or_default();
            match claims.iter_mut().find(|c| c.mac == a.mac) {
                Some(c) => c.last_ms = now.ms,
                None => claims.insert(0, Claim::new(a.mac, now.ms)),
            }
        }
    }

    /// When a network card gets another MAC address, what is listed under the
    /// old one is still this machine and not one that went away.
    fn drop_old_self(&mut self, net: &str, a: &Attachment) {
        let old = self.devices.values().filter(|d| {
            let was_ours = d.net == net && d.own && !self.own_macs.contains(&d.mac);
            was_ours && (d.name.is_none() || d.ips.contains_key(&a.ip))
        });
        let old: Vec<Mac> = old.map(|d| d.mac).collect();
        for mac in old {
            let name = self.devices.get(&(net.to_string(), mac));
            let name = name.and_then(|d| d.name.clone());
            self.remove(net, mac);
            if let Some(claims) = self.claims.get_mut(&(net.to_string(), a.ip)) {
                claims.retain(|c| c.mac != mac);
            }
            if let Some(d) = self.devices.get_mut(&(net.to_string(), a.mac)) {
                d.name = d.name.take().or(name);
            }
        }
    }

    fn sweep_done(&mut self, net: &str, now: Now) {
        let Some(n) = self.nets.get_mut(net) else {
            return;
        };
        n.settling = false;
        let count = self
            .devices
            .values()
            .filter(|d| d.net == net && d.online)
            .count();
        // Alone on the network usually means that the switch port is not
        // forwarding yet. Wait for a sweep that finds somebody.
        let alone = !self
            .devices
            .values()
            .any(|d| d.net == net && d.online && !self.own_macs.contains(&d.mac));
        if !n.known && !alone {
            n.known = true;
            let text = format!(
                "First sweep of {net} found {count} device{}. Anything that appears from now on \
                 is reported as new.",
                if count == 1 { "" } else { "s" }
            );
            self.event(now, Level::Info, text, None);
        }
    }

    fn tick(&mut self, vendors: &Vendors, now: Now) -> Vec<Lookup> {
        // Ticks come every second. A long gap means the machine was asleep, so
        // everyone gets a fresh chance to answer before being called offline.
        let slept = self.last_tick.is_some_and(|t| now.mono > t + 30);
        self.last_tick = Some(now.mono);
        for n in self.nets.values_mut().filter(|n| n.active) {
            n.presence.mark(now.wall);
        }

        if slept {
            self.claims.clear();
        }
        self.claims.retain(|_, all| {
            all.retain(|c| now.ms.saturating_sub(c.last_ms) <= CLAIM_LASTS * 1000);
            !all.is_empty()
        });
        if self.claims.capacity() > 4 * self.claims.len() + 1024 {
            self.claims.shrink_to_fit();
        }
        self.follow_gateways(vendors, now);
        self.report_disputes(vendors, now);
        self.ask_posers(now);
        self.note_borrowed();

        let mut offline = Vec::new();
        let mut missing = Vec::new();
        let mut moved = Vec::new();
        let mut lookups = Vec::new();
        for ((net, mac), d) in &mut self.devices {
            if d.missing {
                let settled = |n: &Net| n.active && now.mono > n.active_since + OFFLINE_AFTER;
                if self.nets.get(net).is_some_and(settled) {
                    d.missing = false;
                    missing.push((net.clone(), *mac));
                }
            }
            if !d.online {
                continue;
            }
            if slept {
                d.seen_mono = now.mono;
                for s in d.ips.values_mut() {
                    s.mono = now.mono;
                }
            }
            if now.mono.saturating_sub(d.seen_mono) > OFFLINE_AFTER {
                d.online = false;
                d.rtt_ms = None;
                if let Some(ip) = d.borrowed.take() {
                    d.ips.remove(&ip);
                }
                offline.push((net.clone(), *mac));
                continue;
            }
            // Devices with many addresses are only fully covered by sweeps.
            if d.ips.len() > 1 && d.ips.len() <= PROBED_IPS {
                let stale = |s: &IpSeen| now.mono.saturating_sub(s.mono) > IP_STALE_AFTER;
                let mut own = d.ips.iter().filter(|(ip, _)| !d.borrows(**ip));
                // A device does not lose its own address to the router's.
                let keep_own = own.all(|(_, s)| stale(s));
                let old: Vec<Ipv4Addr> = d
                    .ips
                    .iter()
                    .filter(|(ip, s)| stale(s) && (d.borrows(**ip) || !keep_own))
                    .map(|(ip, _)| *ip)
                    .collect();
                if old.len() < d.ips.len() {
                    for ip in old {
                        d.ips.remove(&ip);
                        d.borrowed = d.borrowed.filter(|b| *b != ip);
                        d.resolve_at = 0;
                        moved.push((net.clone(), *mac, ip));
                    }
                }
            }
            if now.mono >= d.resolve_at {
                if let Some(ip) = d.primary_ip() {
                    d.resolve_at = now.mono + RESOLVE_RETRY;
                    lookups.push(Lookup {
                        net: net.clone(),
                        mac: *mac,
                        ip,
                    });
                }
            }
        }
        for (net, mac, old) in moved {
            let text = format!("{} no longer uses {old}", self.label(vendors, &net, mac));
            self.event(now, Level::Info, text, Some(device_id(&net, mac)));
        }
        for (net, mac) in missing {
            let text = format!(
                "{} is gone; it was online when netpulse last ran",
                self.label(vendors, &net, mac)
            );
            self.event(now, Level::Info, text, Some(device_id(&net, mac)));
        }
        for (net, mac) in offline {
            let text = format!("{} went offline", self.label(vendors, &net, mac));
            self.event(now, Level::Info, text, Some(device_id(&net, mac)));
        }

        let crowded = self.devices.len() > MAX_DEVICES / 2;
        let expired: Vec<(String, Mac)> = self
            .devices
            .iter()
            .filter(|(_, d)| {
                let silent = now.wall.saturating_sub(d.last_seen);
                let brief = d.last_seen.saturating_sub(d.first_seen) < BRIEF;
                !d.online
                    && d.name.is_none()
                    && (silent > FORGET_AFTER
                        || (crowded && brief && silent > FORGET_BRIEF_AFTER && self.disposable(d)))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for (net, mac) in expired {
            self.remove(&net, mac);
        }
        self.raised
            .retain(|_, t| (*t..*t + ALERT_COOLDOWN).contains(&now.wall));
        self.alarms.retain(|_, until| *until > now.mono);
        lookups
    }

    /// Notes which devices answer for the router's address too. Those that are
    /// offline do so no longer.
    fn note_borrowed(&mut self) {
        let borrowed: Vec<(String, Mac, Ipv4Addr)> = self
            .nets
            .iter()
            .filter_map(|(name, n)| Some((name, n.gateway?)))
            .flat_map(|(name, ip)| {
                let holders = self.devices.values();
                let holders = holders.filter(move |d| d.net == *name && d.ips.contains_key(&ip));
                holders.map(move |d| (name.clone(), d.mac, ip))
            })
            .filter(|(net, mac, ip)| self.is_borrowed(net, *mac, *ip))
            .collect();
        for d in self.devices.values_mut() {
            d.borrowed = None;
        }
        for (net, mac, ip) in borrowed {
            if let Some(d) = self.devices.get_mut(&(net, mac)) {
                if d.online {
                    d.borrowed = Some(ip);
                } else {
                    d.ips.remove(&ip);
                    self.changed = true;
                }
            }
        }
    }

    fn remove(&mut self, net: &str, mac: Mac) -> bool {
        let gone = self.devices.remove(&(net.to_string(), mac)).is_some();
        self.changed |= gone;
        gone
    }
}

/// Addresses per device that are probed between sweeps.
pub const PROBED_IPS: usize = 4;

fn describe_mac(vendors: &Vendors, mac: Mac) -> String {
    match vendors.lookup(mac) {
        Some(v) => v.to_string(),
        None => mac.to_string(),
    }
}

fn full_mac(vendors: &Vendors, mac: Mac) -> String {
    match vendors.lookup(mac) {
        Some(v) => format!("{mac} ({v})"),
        None => mac.to_string(),
    }
}

/// Marks that reorder or hide text, with which one name can pose as another.
fn is_invisible_formatting(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Names come from people and from DNS servers; keep them to one short line.
pub fn clean_text(s: &str, max: usize) -> Option<String> {
    let s: String = s
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_formatting(*c))
        .collect::<String>()
        .trim()
        .chars()
        .take(max)
        .collect();
    (!s.is_empty()).then_some(s)
}

// ------------------------------------------------------------- shared ----

impl Registry {
    pub fn new(
        state_dir: Option<&Path>,
        vendors: Vendors,
        lookups: Option<SyncSender<Lookup>>,
    ) -> Registry {
        let file = state_dir.map(|d| d.join("devices.json"));
        let mut inner = Inner::default();
        if let Some(path) = &file {
            match load(path) {
                Ok(Some(saved)) => inner = restore(saved),
                Ok(None) => {}
                Err(e) => set_aside(path, &e),
            }
        }
        if inner.list_id.is_empty() {
            let id = random_bytes(8).unwrap_or_default();
            inner.list_id = id.iter().map(|b| format!("{b:02x}")).collect();
        }
        Registry {
            inner: Mutex::new(inner),
            file,
            saving: Mutex::new(()),
            vendors,
            lookups,
        }
    }

    /// See `Inner::heard`.
    pub fn heard(&self, net: Cidr, ip: Ipv4Addr, mac: Mac, answered: bool, rtt_ms: Option<f64>) {
        let mut inner = lock(&self.inner);
        if inner.own_macs.contains(&mac) {
            return; // our own answer, seen on another of our interfaces
        }
        let net = net.to_string();
        inner.heard(&self.vendors, &net, ip, mac, answered, rtt_ms, Now::get());
    }

    /// Questions to put to single devices right away.
    pub fn take_checks(&self, net: Cidr) -> Vec<(Ipv4Addr, Mac)> {
        let mut inner = lock(&self.inner);
        if inner.checks.is_empty() {
            return Vec::new();
        }
        let net = net.to_string();
        let (mine, rest) = std::mem::take(&mut inner.checks)
            .into_iter()
            .partition(|(n, ..)| *n == net);
        inner.checks = rest;
        let mine: VecDeque<_> = mine;
        mine.into_iter().map(|(_, ip, mac)| (ip, mac)).collect()
    }

    /// `own_macs` are those of every interface of this machine, scanned or not.
    pub fn set_active(&self, attached: &[Attachment], own_macs: HashSet<Mac>) {
        lock(&self.inner).set_active(attached, own_macs, Now::get());
    }

    pub fn sweep_done(&self, net: Cidr) {
        lock(&self.inner).sweep_done(&net.to_string(), Now::get());
    }

    pub fn tick(&self) {
        let due = lock(&self.inner).tick(&self.vendors, Now::get());
        if let Some(tx) = &self.lookups {
            for l in due {
                // A full queue is fine: the device comes round again.
                let _ = tx.try_send(l);
            }
        }
    }

    pub fn resolved(&self, l: &Lookup, hostname: Option<String>) {
        let mut inner = lock(&self.inner);
        let now = Now::get();
        let Some(d) = inner.devices.get_mut(&(l.net.clone(), l.mac)) else {
            return;
        };
        if d.primary_ip() != Some(l.ip) {
            return; // it moved while we were asking
        }
        if hostname.is_some() {
            d.resolve_at = now.mono + RESOLVE_EVERY;
        } else if d.hostname_of == Some(l.ip) {
            return; // no answer today; the name from before still fits
        }
        if d.hostname != hostname || d.hostname_of != Some(l.ip) {
            d.hostname = hostname;
            d.hostname_of = Some(l.ip);
            inner.changed = true;
        }
    }

    /// Addresses a sweep should ask for wherever they are in the network: the
    /// gateway's and those of every device seen before.
    pub fn known_addresses(&self, net: Cidr) -> Vec<Ipv4Addr> {
        let inner = lock(&self.inner);
        let name = net.to_string();
        let gateway = inner.nets.get(&name).and_then(|n| n.gateway);
        let devices = inner.devices.values().filter(|d| d.net == name);
        gateway
            .into_iter()
            .chain(devices.flat_map(|d| d.ips.keys().take(PROBED_IPS).copied()))
            .collect()
    }

    /// Addresses to probe between sweeps, with the MAC to send the probe to.
    pub fn probe_targets(&self, net: Cidr) -> Vec<(Ipv4Addr, Mac)> {
        let inner = lock(&self.inner);
        let net = net.to_string();
        inner
            .devices
            .values()
            .filter(|d| d.net == net && d.online && !inner.own_macs.contains(&d.mac))
            .flat_map(|d| d.ips.keys().take(PROBED_IPS).map(|ip| (*ip, d.mac)))
            .collect()
    }

    pub fn set_name(&self, id: &str, name: &str) -> bool {
        let Some(key) = split_id(id) else {
            return false;
        };
        let mut inner = lock(&self.inner);
        let Some(d) = inner.devices.get_mut(&key) else {
            return false;
        };
        d.name = clean_text(name, MAX_NAME_CHARS);
        inner.changed = true;
        true
    }

    /// What a device turned out to be, for the log.
    pub fn set_title(&self, id: &str, title: Option<&str>) {
        if let Some(key) = split_id(id) {
            if let Some(d) = lock(&self.inner).devices.get_mut(&key) {
                d.title = title.map(str::to_string);
            }
        }
    }

    pub fn forget(&self, id: &str) -> bool {
        let Some((net, mac)) = split_id(id) else {
            return false;
        };
        lock(&self.inner).remove(&net, mac)
    }

    pub fn contains(&self, id: &str) -> bool {
        split_id(id).is_some_and(|key| lock(&self.inner).devices.contains_key(&key))
    }

    /// Where a device is now, for looking closer at it.
    pub fn target(&self, id: &str) -> Result<Target, NoTarget> {
        let key = split_id(id).ok_or(NoTarget::Unknown)?;
        let inner = lock(&self.inner);
        let d = inner.devices.get(&key).ok_or(NoTarget::Unknown)?;
        let ip = d.primary_ip().ok_or(NoTarget::Unknown)?;
        let net = inner.nets.get(&d.net).filter(|n| n.active && d.online);
        let net = net.ok_or(NoTarget::Away)?;
        Ok(Target {
            ip,
            vendor: self.vendor(d.mac),
            hostname: inner.hostname(d).map(str::to_string),
            is_gateway: net.gateway == Some(ip) && net.gateway_mac == Some(d.mac),
        })
    }

    pub fn vendor(&self, mac: Mac) -> Option<String> {
        self.vendors.lookup(mac).map(str::to_string)
    }

    pub fn overview(&self) -> Overview {
        let inner = lock(&self.inner);
        let now = Now::get();
        let slot = now.wall / SLOT_SECS;
        let devices = inner
            .devices
            .values()
            .map(|d| {
                let net = inner.nets.get(&d.net);
                let watched = net.map_or(0, |n| n.presence.at(slot));
                let seen = d.presence.at(slot);
                let ip = d.primary_ip();
                let is_self = inner.own_macs.contains(&d.mac);
                DeviceOut {
                    id: device_id(&d.net, d.mac),
                    net: d.net.clone(),
                    mac: d.mac,
                    vendor: self.vendors.lookup(d.mac).map(str::to_string),
                    private_mac: d.mac.is_locally_administered(),
                    ip,
                    more_ips: d.ips.keys().filter(|i| Some(**i) != ip).copied().collect(),
                    name: d.name.clone(),
                    hostname: inner.hostname(d).map(str::to_string),
                    first_seen: d.first_seen,
                    last_seen: d.last_seen,
                    rtt_ms: d.rtt_ms,
                    online: d.online,
                    is_self,
                    is_gateway: net.is_some_and(|n| {
                        n.gateway_mac == Some(d.mac)
                            && n.gateway.is_some_and(|g| d.ips.contains_key(&g))
                    }),
                    is_new: !d.baseline && !is_self && now.wall < d.first_seen + NEW_FOR,
                    ipv6: Vec::new(),
                    inspect: None,
                    presence: (0..SLOTS)
                        .rev()
                        .map(|i| match (seen >> i & 1, watched >> i & 1) {
                            (1, _) => '1',
                            (_, 1) => '0',
                            _ => '-',
                        })
                        .collect(),
                }
            })
            .collect();
        Overview {
            list_id: inner.list_id.clone(),
            devices,
            events: inner.events.iter().rev().cloned().collect(),
        }
    }

    /// After a failed save: try again soon.
    pub fn still_changed(&self) {
        lock(&self.inner).changed = true;
    }

    pub fn take_changed(&self) -> bool {
        std::mem::take(&mut lock(&self.inner).changed)
    }

    /// Writes the device list to disk, replacing the old file in one step so a
    /// crash cannot leave half a file behind.
    pub fn save(&self) -> io::Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let _one_writer = lock(&self.saving);
        let json = {
            let inner = lock(&self.inner);
            serde_json::to_vec(&Saved {
                version: SAVE_VERSION,
                list_id: inner.list_id.clone(),
                nets: inner.nets.clone(),
                devices: inner.devices.values().cloned().collect(),
                events: inner.events.clone(),
                raised: inner.raised.clone(),
            })?
        };
        replace_file(path, &json)
    }
}

/// Makes the state directory, readable only by its owner.
pub fn prepare_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

fn load(path: &Path) -> Result<Option<Saved>, String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let saved: Saved = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if saved.version != SAVE_VERSION {
        return Err(format!("file version {} is not supported", saved.version));
    }
    Ok(Some(saved))
}

fn restore(saved: Saved) -> Inner {
    let mut inner = Inner {
        nets: saved.nets,
        list_id: saved.list_id,
        next_event: saved.events.iter().map(|e| e.id).max().unwrap_or(0),
        events: saved.events,
        raised: saved.raised,
        ..Inner::default()
    };
    for mut d in saved.devices {
        d.missing = std::mem::take(&mut d.online);
        inner.devices.insert((d.net.clone(), d.mac), d);
    }
    inner
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: &str = "192.168.1.0/24";
    const ME: Mac = Mac([2, 0, 0, 0, 0, 1]);
    const A: Mac = Mac([2, 0, 0, 0, 0, 0xa]);
    const B: Mac = Mac([2, 0, 0, 0, 0, 0xb]);
    const ROUTER: Mac = Mac([2, 0, 0, 0, 0, 0xfe]);

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 168, 1, last)
    }

    /// An `Inner` with a clock, attached to one network.
    struct World {
        i: Inner,
        v: Vendors,
        now: Now,
        attached: bool,
        /// Machines that answer every 30 s when asked, as live ones do.
        live: Vec<(u8, Mac)>,
    }

    impl World {
        fn new() -> World {
            let mut w = World {
                i: Inner::default(),
                v: Vendors::default(),
                now: Now {
                    wall: 1_800_000_000,
                    mono: 5000,
                    ms: 5_000_000,
                },
                attached: true,
                live: Vec::new(),
            };
            w.attach();
            w
        }

        /// A network with a router and device A at .10, swept once.
        fn settled() -> World {
            let mut w = World::new();
            w.live = vec![(254, ROUTER), (10, A)];
            w.see(254, ROUTER);
            w.see(10, A);
            w.swept();
            w.pass(1);
            w
        }

        fn attach(&mut self) {
            self.attached = true;
            let a = Attachment {
                iface: "eth0".into(),
                index: 2,
                mac: ME,
                ip: ip(1),
                cidr: Cidr::containing(ip(1), 24),
                gateway: Some(ip(254)),
            };
            self.i.set_active(&[a], HashSet::from([ME]), self.now);
        }

        fn hear(&mut self, last: u8, mac: Mac, answered: bool) {
            self.now.ms += 2;
            self.i
                .heard(&self.v, NET, ip(last), mac, answered, None, self.now);
        }

        /// A device answers a question.
        fn see(&mut self, last: u8, mac: Mac) {
            self.hear(last, mac, true);
        }

        /// A packet nobody asked for.
        fn claim(&mut self, last: u8, mac: Mac) {
            self.hear(last, mac, false);
        }

        fn swept(&mut self) {
            self.i.sweep_done(NET, self.now);
        }

        /// Forged packets about the router's address, one every 2 seconds.
        fn spoof(&mut self, mac: Mac, secs: u64) {
            for _ in 0..secs / 2 {
                self.claim(254, mac);
                self.pass(2);
            }
        }

        /// Lets time pass one second at a time, as the real loops do.
        fn pass(&mut self, secs: u64) {
            for _ in 0..secs {
                self.now.wall += 1;
                self.now.mono += 1;
                self.now.ms = self.now.mono * 1000;
                if self.attached && self.now.mono % 3 == 0 {
                    self.attach();
                }
                for (_, ip, mac) in std::mem::take(&mut self.i.checks) {
                    self.answer(ip.octets()[3], mac);
                }
                if self.now.mono % 30 == 0 {
                    for (last, mac) in self.live.clone() {
                        self.answer(last, mac);
                    }
                }
                self.i.tick(&self.v, self.now);
            }
        }

        fn answer(&mut self, last: u8, mac: Mac) {
            if self.live.contains(&(last, mac)) {
                self.see(last, mac);
            }
        }

        fn events(&self) -> Vec<(Level, String)> {
            self.i
                .events
                .iter()
                .map(|e| (e.level, e.text.clone()))
                .collect()
        }

        fn last(&self) -> (Level, String) {
            self.events().last().cloned().expect("an event")
        }

        fn at(&self, level: Level) -> Vec<String> {
            let of_level = self.events().into_iter().filter(|e| e.0 == level);
            of_level.map(|e| e.1).collect()
        }

        fn dev(&self, mac: Mac) -> &Device {
            &self.i.devices[&(NET.to_string(), mac)]
        }

        fn has(&self, mac: Mac) -> bool {
            self.i.devices.contains_key(&(NET.to_string(), mac))
        }
    }

    #[test]
    fn first_sweep_is_the_baseline_and_later_devices_are_news() {
        let mut w = World::new();
        w.see(10, A);
        assert!(w.events().is_empty());
        w.swept();
        assert!(w.last().1.contains("found 2 devices"), "{:?}", w.last());
        w.see(11, B);
        assert_eq!(
            w.last(),
            (Level::Warn, format!("New device: {B} (192.168.1.11)"))
        );
        assert!(w.dev(A).baseline && !w.dev(B).baseline);
    }

    #[test]
    fn a_sweep_that_finds_nobody_is_not_a_baseline() {
        let mut w = World::new();
        w.swept();
        w.see(10, A);
        w.swept();
        assert_eq!(w.at(Level::Warn), Vec::<String>::new());
        assert!(w.dev(A).baseline);
    }

    #[test]
    fn a_silent_device_goes_offline_and_comes_back() {
        let mut w = World::settled();
        w.live.retain(|l| l.1 != A);
        w.pass(OFFLINE_AFTER - 1);
        assert!(w.dev(A).online);
        w.pass(2);
        assert!(!w.dev(A).online);
        assert_eq!(w.last().1, format!("{A} (192.168.1.10) went offline"));
        w.see(20, A);
        assert_eq!(
            w.last().1,
            format!("{A} (192.168.1.20) is online, previously at 192.168.1.10")
        );
        assert_eq!(w.dev(A).ips.len(), 1);
    }

    #[test]
    fn sleeping_through_the_night_is_not_everyone_going_offline() {
        let mut w = World::settled();
        let before = w.events().len();
        w.now.wall += 30_000;
        w.now.mono += 30_000;
        w.pass(60);
        assert!(w.dev(A).online);
        assert_eq!(w.events().len(), before);
        w.live.clear();
        w.pass(OFFLINE_AFTER + 31);
        assert!(!w.dev(A).online);
    }

    #[test]
    fn setting_the_clock_back_does_not_confuse_timeouts() {
        let mut w = World::settled();
        w.now.wall -= 100_000;
        w.see(10, A);
        w.live.clear();
        w.pass(OFFLINE_AFTER + 1);
        assert!(!w.dev(A).online);
    }

    #[test]
    fn two_machines_on_one_address_raise_one_alarm_and_stay_online() {
        let mut w = World::settled();
        w.live.push((10, B));
        w.see(10, B);
        w.pass(600);
        let conflicts: Vec<_> = w
            .events()
            .into_iter()
            .filter(|e| e.1.starts_with("Address conflict"))
            .collect();
        assert_eq!(conflicts.len(), 1, "{:?}", w.events());
        assert_eq!(conflicts[0].0, Level::Warn);
        assert!(w.dev(A).online && w.dev(B).online);
        assert!(!w.events().iter().any(|e| e.1.contains("offline")));
    }

    #[test]
    fn an_address_handed_on_is_not_a_conflict() {
        let mut w = World::settled();
        // A stops, and B gets its address right away.
        w.live = vec![(254, ROUTER), (10, B)];
        w.see(10, B);
        w.pass(600);
        assert!(!w.events().iter().any(|e| e.1.contains("conflict")));
        assert!(!w.dev(A).online && w.dev(B).online);
    }

    #[test]
    fn someone_taking_our_address_is_an_alert() {
        let mut w = World::settled();
        w.claim(1, A);
        w.pass(3);
        let alerts = w.at(Level::Alert);
        assert_eq!(alerts.len(), 1);
        assert!(
            alerts[0].contains("192.168.1.10") && alerts[0].contains("this computer's address"),
            "{alerts:?}"
        );
        // A forged packet does not move the address over.
        assert!(!w.dev(A).ips.contains_key(&ip(1)));
    }

    #[test]
    fn a_spoofed_gateway_is_an_alert_and_the_real_one_keeps_its_place() {
        let mut w = World::settled();
        w.spoof(A, 400);
        assert_eq!(
            w.at(Level::Alert),
            [format!(
                "192.168.1.10 ({A}) poses as the router 192.168.1.254: ARP spoofing."
            )]
        );
        assert!(w.dev(ROUTER).online);
        assert_eq!(w.dev(A).primary_ip(), Some(ip(10)));
        assert_eq!(w.i.nets[NET].gateway_mac, Some(ROUTER));
        // It is reported again after an hour of the same.
        w.spoof(A, 3400);
        assert_eq!(w.at(Level::Alert).len(), 2);
    }

    #[test]
    fn every_attack_is_reported_by_name() {
        let mut w = World::settled();
        w.live.push((11, B));
        w.see(11, B);
        w.pass(5);
        w.i.devices.get_mut(&(NET.to_string(), B)).unwrap().title = Some("ESP32-CAM".into());
        for n in 1..=5 {
            w.spoof(A, 8);
            w.pass(9);
            w.spoof(B, 8);
            w.pass(9);
            let alerts = w.at(Level::Alert);
            assert_eq!(alerts.len(), 2 * n, "{alerts:?}");
            assert!(
                alerts[2 * n - 2].starts_with("192.168.1.10 ("),
                "{alerts:?}"
            );
            assert!(alerts[2 * n - 1].starts_with("192.168.1.11 (ESP32-CAM) poses"));
        }
        // The second one of two at the same time is named as well.
        let before = w.at(Level::Alert).len();
        for _ in 0..10 {
            w.claim(254, A);
            w.claim(254, B);
            w.pass(2);
        }
        assert_eq!(w.at(Level::Alert).len(), before + 2);
    }

    #[test]
    fn a_slow_attack_is_one_attack() {
        // Ettercap sends every 10 s, a forgotten device answers every probe.
        for pause in [1, 10, 20, 30] {
            let mut w = World::settled();
            for _ in 0..1800 / pause {
                w.claim(254, A);
                w.pass(pause);
            }
            assert_eq!(w.at(Level::Alert).len(), 1, "every {pause} s");
        }
        let mut w = World::settled();
        w.live.push((254, B));
        w.see(254, B);
        w.pass(1800);
        assert_eq!(w.at(Level::Alert).len(), 1);
    }

    #[test]
    fn a_changing_mac_address_neither_fills_the_log_nor_hides_an_attack() {
        let mut w = World::settled();
        let mut n = 0u32;
        let mut flood = |w: &mut World, secs: u64| {
            for _ in 0..secs / 2 {
                n += 1;
                let b = n.to_be_bytes();
                w.claim(254, Mac([2, 9, 9, b[1], b[2], b[3]]));
                w.pass(2);
            }
        };
        flood(&mut w, 400);
        let alerts = w.at(Level::Alert);
        assert_eq!(alerts.len(), ALERTS_AT_ONCE as usize + 1);
        assert!(
            alerts.last().unwrap().starts_with("Many more"),
            "{alerts:?}"
        );
        // As long as it goes on it is heard of, but not all the time.
        flood(&mut w, 3000);
        let more = w.at(Level::Alert).len() - alerts.len();
        assert!((4..=6).contains(&more), "{more}");
        // Later on, everything is as before.
        w.pass(4 * 3600);
        let before = w.at(Level::Alert).len();
        w.spoof(A, 8);
        assert_eq!(w.at(Level::Alert).len(), before + 1);
    }

    #[test]
    fn a_spoofer_that_goes_offline_keeps_its_own_address() {
        let mut w = World::settled();
        w.pass(5);
        // It answers for both, and is then switched off in the middle of it,
        // the router's address being the last thing heard from it.
        w.live.push((254, A));
        w.see(254, A);
        w.pass(100);
        w.live.retain(|(_, mac)| *mac != A);
        for _ in 0..12 {
            w.claim(254, A);
            w.pass(2);
        }
        for _ in 0..400 {
            assert_eq!(w.dev(A).primary_ip(), Some(ip(10)));
            w.pass(1);
        }
        assert!(!w.dev(A).online);
        assert_eq!(w.dev(A).ips.keys().copied().collect::<Vec<_>>(), [ip(10)]);
        let said = format!("{:?}", w.events());
        assert!(!said.contains("no longer uses 192.168.1.10"), "{said}");
        assert!(
            said.contains(&format!("{A} (192.168.1.10) went offline")),
            "{said}"
        );
        // Back with the router's address first.
        w.see(254, A);
        w.pass(1);
        assert_eq!(w.dev(A).primary_ip(), Some(ip(10)));
        assert!(!w.last().1.contains("previously"), "{:?}", w.last());
    }

    #[test]
    fn a_poser_that_does_not_use_its_own_address_is_listed_under_it() {
        let mut w = World::settled();
        w.pass(5);
        w.live = vec![(254, ROUTER), (254, A)];
        w.see(254, A);
        w.pass(1000);
        assert!(w.dev(A).online);
        assert_eq!(w.dev(A).primary_ip(), Some(ip(10)));
    }

    #[test]
    fn a_router_that_was_replaced_keeps_its_address_in_the_list() {
        let mut w = World::settled();
        w.live = vec![(254, B), (10, A)];
        w.see(254, B);
        w.pass(600);
        assert_eq!(w.i.nets[NET].gateway_mac, Some(B));
        assert_eq!(w.dev(B).primary_ip(), Some(ip(254)));
        assert!(!w.dev(ROUTER).online);
        assert_eq!(w.dev(ROUTER).primary_ip(), Some(ip(254)));
    }

    #[test]
    fn the_log_uses_the_name_the_page_shows() {
        let mut w = World::settled();
        let set = |w: &mut World, f: &dyn Fn(&mut Device)| {
            f(w.i.devices.get_mut(&(NET.to_string(), A)).unwrap());
        };
        let label = |w: &World| w.i.label(&w.v, NET, A);
        assert_eq!(label(&w), format!("{A} (192.168.1.10)"));
        set(&mut w, &|d| d.title = Some("HP LaserJet".into()));
        assert_eq!(label(&w), "HP LaserJet (192.168.1.10)");
        w.live.retain(|(_, mac)| *mac != A);
        w.pass(300);
        assert_eq!(w.last().1, "HP LaserJet (192.168.1.10) went offline");
        set(&mut w, &|d| {
            d.hostname = Some("prn.lan".into());
            d.hostname_of = Some(ip(10));
        });
        assert_eq!(label(&w), "prn.lan (192.168.1.10)");
        set(&mut w, &|d| d.name = Some("Printer".into()));
        assert_eq!(label(&w), "Printer (192.168.1.10)");
    }

    #[test]
    fn a_new_mac_address_of_our_own_replaces_the_old_entry() {
        let at = |mac: Mac, last: u8| Attachment {
            iface: "eth0".into(),
            index: 2,
            mac,
            ip: ip(last),
            cidr: Cidr::containing(ip(1), 24),
            gateway: Some(ip(254)),
        };
        let mut w = World::settled();
        w.attached = false; // from here on by hand
        let me = (NET.to_string(), ME);
        w.i.devices.get_mut(&me).unwrap().name = Some("my desk".into());
        // The interface goes away and comes back with another address.
        w.i.set_active(&[], HashSet::new(), w.now);
        w.pass(30);
        assert!(w.has(ME));
        const NEW: Mac = Mac([2, 0, 0, 0, 0, 2]);
        w.i.set_active(&[at(NEW, 1)], HashSet::from([NEW]), w.now);
        w.pass(1);
        assert!(!w.has(ME) && w.has(NEW));
        assert_eq!(w.dev(NEW).name.as_deref(), Some("my desk"));
        assert!(w.at(Level::Alert).is_empty(), "{:?}", w.events());
        // The same with another address from DHCP, unless it has a name.
        w.i.set_active(&[at(ME, 3)], HashSet::from([ME]), w.now);
        assert!(w.has(NEW) && w.has(ME));
        w.i.devices.get_mut(&(NET.to_string(), NEW)).unwrap().name = None;
        w.i.set_active(&[at(ME, 3)], HashSet::from([ME]), w.now);
        assert!(!w.has(NEW) && w.has(ME));
        // Two cards in one network are both this machine.
        w.i.set_active(&[at(ME, 3), at(NEW, 4)], HashSet::from([ME, NEW]), w.now);
        w.i.set_active(&[at(ME, 3)], HashSet::from([ME, NEW]), w.now);
        assert!(w.has(NEW) && w.has(ME) && w.has(A));
    }

    #[test]
    fn a_spoofer_that_even_answers_stays_under_its_own_address() {
        let mut w = World::settled();
        w.pass(5);
        w.live.push((254, A));
        w.see(254, A);
        w.pass(300);
        assert_eq!(w.at(Level::Alert).len(), 1);
        assert_eq!(w.dev(A).primary_ip(), Some(ip(10)));
        assert_eq!(w.i.nets[NET].gateway_mac, Some(ROUTER));
    }

    #[test]
    fn a_replaced_router_is_noted_without_an_alert() {
        let mut w = World::settled();
        w.live = vec![(254, B), (10, A)];
        w.see(254, B);
        w.pass(300);
        assert!(w.at(Level::Alert).is_empty(), "{:?}", w.events());
        let notes: Vec<_> = w
            .events()
            .into_iter()
            .filter(|e| e.1.starts_with("The gateway"))
            .collect();
        assert_eq!(notes.len(), 1);
        assert_eq!(w.i.nets[NET].gateway_mac, Some(B));
    }

    #[test]
    fn hearsay_is_checked_before_it_is_believed() {
        let mut w = World::settled();
        w.claim(20, B);
        assert!(!w.has(B));
        assert_eq!(w.i.checks, [(NET.to_string(), ip(20), B)]);
        w.live.push((20, B));
        w.pass(1);
        assert!(w.has(B) && w.dev(B).online);
    }

    #[test]
    fn a_flood_of_made_up_devices_leaves_no_trace() {
        let mut w = World::settled();
        w.claim(254, B);
        w.pass(2);
        w.claim(254, B);
        let before = w.events().len();
        assert_eq!(w.at(Level::Alert).len(), 1);
        for n in 0..20_000u32 {
            let b = n.to_be_bytes();
            w.claim((n % 200 + 20) as u8, Mac([2, 1, b[0], b[1], b[2], b[3]]));
        }
        w.pass(10);
        assert_eq!(w.i.devices.len(), 3);
        assert!(w.i.checks.len() <= MAX_CHECKS);
        assert!(w.events().len() <= before + 2, "{:?}", w.last());
        w.see(33, Mac([2, 7, 7, 7, 7, 7]));
        assert!(w.last().1.starts_with("New device"));
    }

    #[test]
    fn noise_does_not_push_alerts_out_of_the_log() {
        let mut w = World::settled();
        w.claim(1, A);
        assert_eq!(w.at(Level::Alert).len(), 1);
        for n in 0..1000u32 {
            w.i.event(w.now, Level::Info, format!("noise {n}"), None);
        }
        assert_eq!(w.i.events.len(), MAX_EVENTS);
        assert_eq!(w.at(Level::Alert).len(), 1);
    }

    #[test]
    fn one_server_on_two_cards_is_not_a_conflict() {
        let mut w = World::settled();
        // Linux answers on both cards for both addresses.
        w.live
            .extend([(30, B), (31, B), (30, Mac([2, 0, 0, 0, 0, 0xc]))]);
        w.live.push((31, Mac([2, 0, 0, 0, 0, 0xc])));
        for (last, mac) in w.live.clone() {
            w.see(last, mac);
        }
        w.pass(600);
        assert!(!w.events().iter().any(|e| e.1.contains("conflict")));
        let twins = w
            .events()
            .into_iter()
            .filter(|e| e.1.contains("one machine"));
        assert_eq!(twins.count(), 1);
    }

    #[test]
    fn proxy_arp_is_reported_once_and_not_as_conflicts() {
        let mut w = World::settled();
        for round in 0..5 {
            for last in 2..200 {
                w.see(last, ROUTER);
                if last == 10 {
                    w.see(10, A);
                }
            }
            w.pass(60);
            assert!(w.dev(ROUTER).answers_for_many(), "round {round}");
        }
        assert!(!w.events().iter().any(|e| e.1.contains("conflict")));
        let many = w.events().into_iter().filter(|e| e.1.contains("proxy ARP"));
        assert_eq!(many.count(), 1);
        assert!(w.dev(A).online);
    }

    #[test]
    fn an_address_that_stops_answering_is_dropped() {
        let mut w = World::settled();
        w.live = vec![(254, ROUTER), (11, A)];
        w.see(11, A);
        w.pass(200);
        assert_eq!(w.dev(A).ips.keys().copied().collect::<Vec<_>>(), [ip(11)]);
        assert!(
            w.last().1.contains("no longer uses 192.168.1.10"),
            "{:?}",
            w.last()
        );
    }

    #[test]
    fn leaving_a_network_and_returning_is_quiet() {
        let mut w = World::settled();
        let before = w.events().len();
        w.attached = false;
        w.live.clear();
        w.i.set_active(&[], HashSet::new(), w.now);
        w.pass(1000);
        w.attach();
        w.see(10, A);
        w.swept();
        assert_eq!(w.events().len(), before);
        assert!(w.dev(A).online);
    }

    #[test]
    fn an_intruder_does_not_inherit_a_name() {
        let mut w = World::settled();
        let named = |w: &mut World, mac: Mac, ip: Ipv4Addr, name: &str| {
            let d = w.i.devices.get_mut(&(NET.to_string(), mac)).unwrap();
            d.hostname = Some(name.into());
            d.hostname_of = Some(ip);
        };
        named(&mut w, A, ip(10), "nas.lan");
        w.pass(5);
        w.live.push((10, B));
        w.see(10, B);
        named(&mut w, B, ip(10), "nas.lan");
        w.pass(31);
        assert_eq!(w.i.hostname(w.dev(A)), Some("nas.lan"));
        assert_eq!(w.i.hostname(w.dev(B)), None);
        // B moves on; the name does not go with it.
        w.live.pop();
        w.live.push((50, B));
        w.see(50, B);
        w.pass(200);
        assert_eq!(w.dev(B).primary_ip(), Some(ip(50)));
        assert_eq!(w.i.hostname(w.dev(B)), None);
    }

    #[test]
    fn devices_that_vanished_while_stopped_are_reported_once() {
        let mut w = World::settled();
        for d in w.i.devices.values_mut() {
            d.missing = d.online;
            d.online = false;
        }
        w.i.nets.get_mut(NET).unwrap().active = false;
        w.live = vec![(254, ROUTER)];
        w.attach();
        w.see(254, ROUTER);
        w.swept();
        w.pass(400);
        let events = w.events();
        let gone: Vec<_> = events.iter().filter(|e| e.1.contains("is gone")).collect();
        assert_eq!(gone.len(), 1, "{events:?}");
        assert!(gone[0].1.starts_with(&A.to_string()));
    }

    #[test]
    fn claims_have_a_limit() {
        let mut w = World::settled();
        for n in 0..(MAX_CLAIMED as u32 + 5000) {
            let ip = Ipv4Addr::from(0x0a00_0001 + n);
            w.i.heard(&w.v, "10.0.0.0/8", ip, B, false, None, w.now);
        }
        assert!(w.i.claims.len() <= MAX_CLAIMED);
        assert!(w.last().1.contains("ARP flood"));
        w.pass(CLAIM_LASTS + 1);
        assert!(w.i.claims.len() < 10);
    }

    #[test]
    fn the_list_has_an_end() {
        let mut w = World::settled();
        for n in 0..(MAX_DEVICES as u32 + 500) {
            let b = n.to_be_bytes();
            w.see((n % 200 + 20) as u8, Mac([2, 1, b[0], b[1], b[2], b[3]]));
        }
        assert_eq!(w.i.devices.len(), MAX_DEVICES);
        assert!(w.i.events.len() <= MAX_EVENTS);
        // Those here from the start stay, and a real newcomer still gets in.
        assert!(w.has(A) && w.has(ROUTER));
        w.live.push((33, B));
        w.see(33, B);
        w.pass(61);
        for n in 0..500u32 {
            let b = n.to_be_bytes();
            w.see(34, Mac([2, 5, b[0], b[1], b[2], b[3]]));
        }
        assert!(w.has(B));
        w.pass(FORGET_BRIEF_AFTER + OFFLINE_AFTER + 200);
        assert!(w.has(B) && w.i.devices.len() <= MAX_DEVICES / 2 + 1);
    }

    #[test]
    fn group_addresses_are_not_devices() {
        let mut w = World::new();
        w.see(10, Mac::BROADCAST);
        w.see(10, Mac([0; 6]));
        assert_eq!(w.i.devices.len(), 1);
    }

    #[test]
    fn presence_moves_with_time() {
        let mut p = Presence::default();
        p.mark(1000 * SLOT_SECS);
        p.mark(1002 * SLOT_SECS);
        assert_eq!(p.at(1002), 0b101);
        assert_eq!(p.at(1003), 0b1010);
        assert_eq!(p.at(5000), 0);
    }

    #[test]
    fn the_device_list_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!("netpulse-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        prepare_dir(&dir).unwrap();
        let open = || Registry::new(Some(&dir), Vendors::default(), None);

        let r = open();
        let cidr = Cidr::containing(ip(1), 24);
        r.heard(cidr, ip(10), A, true, None);
        let id = r.overview().devices[0].id.clone();
        assert!(r.set_name(&id, "  bu\u{202e}ild\u{7} server\n"));
        assert!(!r.set_name("nonsense", "x"));
        r.save().unwrap();

        let r = open();
        let o = r.overview();
        assert_eq!(o.devices.len(), 1);
        assert_eq!(o.devices[0].name.as_deref(), Some("build server"));
        assert_eq!(o.devices[0].ip, Some(ip(10)));
        assert!(!o.devices[0].online);
        assert!(r.forget(&id) && !r.forget(&id));

        fs::write(dir.join("devices.json"), b"{ not json").unwrap();
        assert!(open().overview().devices.is_empty());
        let kept = fs::read_dir(&dir).unwrap().flatten();
        let kept = kept.filter(|e| e.file_name().to_string_lossy().contains("unreadable"));
        assert_eq!(kept.count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }
}
