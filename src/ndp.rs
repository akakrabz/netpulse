//! IPv6 addresses of the devices, with `--ipv6` only.
//!
//! An IPv6 network is far too large to try every address. Instead everyone is
//! asked at once: a ping to ff02::1 goes to all machines on the link, and each
//! answers from an address that fits the one it was asked from. So it is asked
//! from every kind of address this machine has. Then the kernel is made to ask
//! for their MAC addresses (neighbour discovery, RFC 4861), and its table says
//! which address belongs to which device.
//!
//! Some machines, Windows for one, do not answer such a ping. They are found
//! once this machine has had to do with them.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::arp::Mac;
use crate::devices::DeviceOut;
use crate::neigh;
use crate::netif::{own_macs, Attachment};
use crate::own::Pings;
use crate::util::{lock, now_secs, random_bytes};

const EVERYONE: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
/// How long to collect answers. Everyone is asked again after half of it.
const LISTEN: Duration = Duration::from_millis(2500);
/// The kernel trusts an address it knows for 5 s before it asks again, and then
/// tries for 3 s.
const SETTLED: Duration = Duration::from_millis(9500);
/// An address that was missing from this many sweeps in a row is dropped.
const MISSES: u8 = 3;
const MAX_ANSWERS: usize = 1024;
/// Neighbours the kernel is asked to look up in one sweep. Its table holds
/// 1024 by default, for everybody.
const MAX_LOOKUPS: usize = 256;
const MAX_ADDRESSES: usize = 16;
const MAX_HOSTS: usize = 4096;

struct Host {
    /// How many sweeps in a row each address has been missing from.
    addresses: BTreeMap<Ipv6Addr, u8>,
    last_seen: u64,
}

/// A device without an IPv4 address that netpulse knows of.
#[derive(Serialize)]
pub struct Only {
    pub mac: Mac,
    pub vendor: Option<String>,
    pub net: String,
    pub addresses: Vec<Ipv6Addr>,
    pub last_seen: u64,
}

#[derive(Default)]
pub struct Finder {
    /// By network and MAC address, like the devices.
    hosts: Mutex<HashMap<(String, Mac), Host>>,
    /// Networks being looked at.
    busy: Mutex<HashSet<String>>,
}

impl Finder {
    /// Looks around on a network without holding up the caller.
    pub fn sweep(self: &Arc<Self>, at: &Attachment) {
        let net = at.cidr.to_string();
        if !lock(&self.busy).insert(net.clone()) {
            return;
        }
        let (me, index, iface) = (self.clone(), at.index, at.iface.clone());
        let name = net.clone();
        let started = thread::Builder::new()
            .name("ipv6".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                if let Err(e) = me.look(&name, index) {
                    log!("netpulse: cannot look for IPv6 devices on {iface}: {e}");
                }
                lock(&me.busy).remove(&name);
            });
        if started.is_err() {
            lock(&self.busy).remove(&net);
        }
    }

    fn look(&self, net: &str, index: i32) -> io::Result<()> {
        let table = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        let own = own_addresses(&table, index);
        if own.is_empty() {
            return Ok(()); // IPv6 is off here
        }
        let macs = own_macs();
        let mut found: HashSet<(Ipv6Addr, Mac)> = HashSet::new();
        let mut read = |answers: &HashSet<Ipv6Addr>| -> io::Result<()> {
            for (ip, mac, fresh) in neigh::ipv6(index)? {
                let there = fresh || answers.contains(&ip);
                if there && mac.is_unicast() && !macs.contains(&mac) && is_device(ip) {
                    found.insert((ip, mac));
                }
            }
            self.heard(net, &found, now_secs());
            Ok(())
        };
        // What the kernel is sure of now it does not check again, and it may
        // stop being sure any moment.
        read(&HashSet::new())?;
        let answers = match Pinger::open_all(&own, index) {
            Ok(pingers) => ask_everyone(&pingers, &own, index)?,
            // Without the right to ping there is still the kernel's table.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => HashSet::new(),
            Err(e) => return Err(e),
        };
        read(&answers)?;
        thread::sleep(SETTLED - LISTEN);
        read(&answers)?;
        self.missed(net, &found);
        Ok(())
    }

    fn heard(&self, net: &str, found: &HashSet<(Ipv6Addr, Mac)>, now: u64) {
        let mut hosts = lock(&self.hosts);
        for (ip, mac) in found {
            let key = (net.to_string(), *mac);
            if !hosts.contains_key(&key) && hosts.len() >= MAX_HOSTS {
                continue;
            }
            let host = hosts.entry(key).or_insert_with(|| Host {
                addresses: BTreeMap::new(),
                last_seen: now,
            });
            host.last_seen = now;
            if host.addresses.len() < MAX_ADDRESSES || host.addresses.contains_key(ip) {
                host.addresses.insert(*ip, 0);
            }
        }
    }

    /// Counts what was not found, and forgets it after a few sweeps.
    fn missed(&self, net: &str, found: &HashSet<(Ipv6Addr, Mac)>) {
        lock(&self.hosts).retain(|(n, mac), host| {
            if n != net {
                return true;
            }
            host.addresses.retain(|ip, misses| {
                if !found.contains(&(*ip, *mac)) {
                    *misses += 1;
                }
                *misses < MISSES
            });
            !host.addresses.is_empty()
        });
    }

    /// Adds the addresses to the devices they belong to, and returns the
    /// devices that are not among them. `active` are the networks this machine
    /// is attached to now.
    pub fn fill(
        &self,
        devices: &mut [DeviceOut],
        active: &[String],
        vendor: impl Fn(Mac) -> Option<String>,
    ) -> Vec<Only> {
        let mut hosts = lock(&self.hosts);
        hosts.retain(|(net, _), _| active.contains(net));
        let mut used = HashSet::new();
        for d in devices.iter_mut() {
            let key = (d.net.clone(), d.mac);
            if let Some(h) = hosts.get(&key) {
                d.ipv6 = h.addresses.keys().copied().collect();
                used.insert(key);
            }
        }
        let table = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        for d in devices.iter_mut().filter(|d| d.is_self) {
            d.ipv6 = of_card(&table, d.mac);
        }
        let mut only: Vec<Only> = hosts
            .iter()
            .filter(|(key, _)| !used.contains(*key))
            .map(|((net, mac), h)| Only {
                mac: *mac,
                vendor: vendor(*mac),
                net: net.clone(),
                addresses: h.addresses.keys().copied().collect(),
                last_seen: h.last_seen,
            })
            .collect();
        only.sort_by(|a, b| (&a.net, a.mac).cmp(&(&b.net, b.mac)));
        only
    }
}

fn is_device(ip: Ipv6Addr) -> bool {
    !(ip.is_multicast() || ip.is_loopback() || ip.is_unspecified())
}

/// Our addresses on the card with this MAC address.
fn of_card(table: &str, mac: Mac) -> Vec<Ipv6Addr> {
    let on_card = |iface: &str| {
        let text = std::fs::read_to_string(format!("/sys/class/net/{iface}/address"));
        text.is_ok_and(|t| t.trim().parse() == Ok(mac))
    };
    let mut out: Vec<Ipv6Addr> = own(table)
        .filter(|(_, _, iface)| on_card(iface))
        .map(|(ip, ..)| ip)
        .take(MAX_ADDRESSES)
        .collect();
    out.sort_unstable();
    out
}

fn own_addresses(table: &str, index: i32) -> Vec<Ipv6Addr> {
    own(table)
        .filter(|(_, i, _)| *i == index)
        .map(|(ip, ..)| ip)
        .collect()
}

/// The lines of /proc/net/if_inet6: address, interface number, length of the
/// prefix, scope, flags and interface name, all in hexadecimal but the last.
fn own(table: &str) -> impl Iterator<Item = (Ipv6Addr, i32, &str)> {
    /// Not usable: another machine has it, or that is still being checked.
    const DAD_FAILED: u8 = 0x08;
    const TENTATIVE: u8 = 0x40;
    table.lines().filter_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [ip, index, _, _, flags, iface] = f[..] else {
            return None;
        };
        let ip = u128::from_str_radix(ip, 16).ok()?;
        let index = i32::from_str_radix(index, 16).ok()?;
        let flags = u8::from_str_radix(flags, 16).ok()?;
        (flags & (DAD_FAILED | TENTATIVE) == 0).then_some((Ipv6Addr::from(ip), index, iface))
    })
}

/// Pings all machines on the link and has the kernel look up the MAC address
/// of everyone that answers, and of everyone it remembers.
fn ask_everyone(pingers: &[Pinger], own: &[Ipv6Addr], index: i32) -> io::Result<HashSet<Ipv6Addr>> {
    let mut answers: HashSet<Ipv6Addr> = HashSet::new();
    let mut looked_up: HashSet<Ipv6Addr> = HashSet::new();
    let mut look_up = |ip: Ipv6Addr| {
        if looked_up.len() < MAX_LOOKUPS && looked_up.insert(ip) {
            // An answer to this one is not needed: to send it, the kernel has
            // to find out who `ip` is.
            if let Some(p) = pingers.iter().find(|p| p.suits(ip)).or(pingers.first()) {
                let _ = p.send(ip);
            }
        }
    };
    for p in pingers {
        // An address that was just taken away is no reason to give up.
        let _ = p.send(EVERYONE);
    }
    for (ip, ..) in neigh::ipv6(index)? {
        if is_device(ip) {
            look_up(ip);
        }
    }
    let start = Instant::now();
    let mut again = Some(start + LISTEN / 2);
    while start.elapsed() < LISTEN {
        if again.is_some_and(|t| Instant::now() >= t) {
            again = None;
            for p in pingers {
                let _ = p.send(EVERYONE);
            }
        }
        Pinger::wait(pingers, 50);
        for p in pingers {
            for _ in 0..64 {
                let Some(from) = p.recv() else {
                    break;
                };
                let Some(ip) = from else {
                    continue;
                };
                if is_device(ip) && !own.contains(&ip) && answers.len() < MAX_ANSWERS {
                    answers.insert(ip);
                    look_up(ip);
                }
            }
        }
    }
    Ok(answers)
}

// ------------------------------------------------------------- socket ----

const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;

/// Sends pings from one of our addresses.
struct Pinger {
    fd: OwnedFd,
    from: Ipv6Addr,
    index: u32,
    cookie: [u8; 8],
    /// So that these pings count as ours.
    _own: Pings,
}

impl Pinger {
    /// One for each network our addresses are in.
    fn open_all(own: &[Ipv6Addr], index: i32) -> io::Result<Vec<Pinger>> {
        let mut nets = HashSet::new();
        let one_each = own.iter().filter(|ip| nets.insert(net_of(**ip))).take(8);
        let all: Vec<io::Result<Pinger>> = one_each.map(|ip| Pinger::open(*ip, index)).collect();
        let (good, bad): (Vec<_>, Vec<_>) = all.into_iter().partition(Result::is_ok);
        if good.is_empty() {
            if let Some(Err(e)) = bad.into_iter().next() {
                return Err(e);
            }
        }
        Ok(good.into_iter().flatten().collect())
    }

    /// The kernel's ping socket if it lets us, else a raw one, as in `ping`.
    fn open(from: Ipv6Addr, index: i32) -> io::Result<Pinger> {
        let open = |kind: i32| {
            let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
            // SAFETY: a plain system call; the descriptor is owned right away.
            unsafe {
                let fd = libc::socket(libc::AF_INET6, kind | flags, libc::IPPROTO_ICMPV6);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(OwnedFd::from_raw_fd(fd))
            }
        };
        let mut cookie = [0u8; 8];
        cookie.copy_from_slice(&random_bytes(8)?);
        let p = Pinger {
            fd: open(libc::SOCK_DGRAM).or_else(|_| open(libc::SOCK_RAW))?,
            from,
            index: index as u32,
            cookie,
            _own: Pings::with(cookie),
        };
        let off: libc::c_int = 0;
        let sa = p.address(from);
        // SAFETY: the pointers and lengths describe live local values.
        let bound = unsafe {
            // We need not answer ourselves.
            libc::setsockopt(
                p.fd.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_LOOP,
                (&raw const off).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::bind(p.fd.as_raw_fd(), (&raw const sa).cast(), Self::ADDR_LEN)
        };
        if bound != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(p)
    }

    const ADDR_LEN: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;

    fn address(&self, ip: Ipv6Addr) -> libc::sockaddr_in6 {
        // SAFETY: sockaddr_in6 is plain data for which all zeroes is valid.
        let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        sa.sin6_family = libc::AF_INET6 as u16;
        sa.sin6_addr.s6_addr = ip.octets();
        if ip.is_multicast() || ip.is_unicast_link_local() {
            sa.sin6_scope_id = self.index;
        }
        sa
    }

    fn suits(&self, ip: Ipv6Addr) -> bool {
        net_of(self.from) == net_of(ip)
    }

    fn send(&self, to: Ipv6Addr) -> io::Result<()> {
        // The kernel fills in the checksum.
        let mut p = [0u8; 16];
        p[0] = ECHO_REQUEST;
        p[4..6].copy_from_slice(&self.cookie[..2]);
        p[8..].copy_from_slice(&self.cookie);
        let sa = self.address(to);
        // SAFETY: the pointers and lengths describe live local values.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                p.as_ptr().cast(),
                p.len(),
                0,
                (&raw const sa).cast(),
                Self::ADDR_LEN,
            )
        };
        match n {
            0.. => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn wait(all: &[Pinger], ms: i32) {
        let mut polls: Vec<libc::pollfd> = all
            .iter()
            .map(|p| libc::pollfd {
                fd: p.fd.as_raw_fd(),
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

    /// Reads one packet: who answered, or `Some(None)` if it was no answer to
    /// us. `None` if there is nothing to read.
    fn recv(&self) -> Option<Option<Ipv6Addr>> {
        let mut buf = [0u8; 256];
        // SAFETY: a zeroed sockaddr_in6 is valid, the kernel fills it in, and
        // the pointers and lengths describe live local values.
        let (n, from) = unsafe {
            let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
            let mut len = Self::ADDR_LEN;
            let n = libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&raw mut sa).cast(),
                &mut len,
            );
            (n, Ipv6Addr::from(sa.sin6_addr.s6_addr))
        };
        let got = buf.get(..usize::try_from(n).ok()?)?;
        Some(is_answer(got, &self.cookie).then_some(from))
    }
}

/// The network an address is in; link-local addresses share one.
fn net_of(ip: Ipv6Addr) -> [u16; 4] {
    let s = ip.segments();
    [s[0], s[1], s[2], s[3]]
}

fn is_answer(icmp: &[u8], cookie: &[u8; 8]) -> bool {
    icmp.len() >= 16 && icmp[0] == ECHO_REPLY && icmp[1] == 0 && icmp[8..16] == *cookie
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: &str = "192.168.1.0/24";

    fn mac(last: u8) -> Mac {
        Mac([2, 0, 0, 0, 0, last])
    }

    fn ip(last: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
    }

    #[test]
    fn our_addresses_are_read_from_the_kernels_list() {
        let table = "fe80000000000000505400fffe123456 02 40 20 80 eth0\n\
             20010db8000000000000000000000005 02 40 00 00 eth0\n\
             20010db8000000000000000000000006 02 40 00 40 eth0\n\
             00000000000000000000000000000001 01 80 10 80 lo\n\
             nonsense\n";
        let own = own_addresses(table, 2);
        let text: Vec<String> = own.iter().map(|a| a.to_string()).collect();
        assert_eq!(text, ["fe80::5054:ff:fe12:3456", "2001:db8::5"]);
        assert_eq!(own_addresses(table, 3), Vec::<Ipv6Addr>::new());
    }

    #[test]
    fn addresses_stay_until_they_were_missed_a_few_times() {
        let f = Finder::default();
        let both = HashSet::from([(ip(1), mac(1)), (ip(2), mac(1)), (ip(3), mac(3))]);
        let one = HashSet::from([(ip(1), mac(1))]);
        f.heard(NET, &both, 100);
        f.missed(NET, &both);
        for _ in 0..2 {
            f.heard(NET, &one, 200);
            f.missed(NET, &one);
        }
        let of = |m: u8| {
            let hosts = lock(&f.hosts);
            let h = hosts.get(&(NET.to_string(), mac(m)));
            h.map(|h| (h.addresses.keys().copied().collect::<Vec<_>>(), h.last_seen))
        };
        assert_eq!(of(1), Some((vec![ip(1), ip(2)], 200)));
        assert_eq!(of(3), Some((vec![ip(3)], 100)));
        // Another network's sweep says nothing about this one.
        f.missed("10.0.0.0/8", &HashSet::new());
        assert!(of(3).is_some());
        f.missed(NET, &one);
        assert_eq!(of(1), Some((vec![ip(1)], 200)));
        assert_eq!(of(3), None);
    }

    #[test]
    fn one_machine_cannot_fill_the_list() {
        let f = Finder::default();
        let many: HashSet<_> = (0..500).map(|i| (ip(i), mac(1))).collect();
        f.heard(NET, &many, 1);
        let crowd: HashSet<_> = (0..9000u32)
            .map(|i| (ip(1), Mac([2, 1, 0, 0, (i >> 8) as u8, i as u8])))
            .collect();
        f.heard(NET, &crowd, 1);
        let hosts = lock(&f.hosts);
        assert!(hosts.len() <= MAX_HOSTS);
        assert!(hosts.values().all(|h| h.addresses.len() <= MAX_ADDRESSES));
    }

    #[test]
    fn devices_without_ipv4_are_listed_apart() {
        let f = Finder::default();
        f.heard(NET, &HashSet::from([(ip(7), mac(7))]), 5);
        f.heard("gone/24", &HashSet::from([(ip(8), mac(8))]), 5);
        let active = [NET.to_string()];
        let only = f.fill(&mut [], &active, |_| Some("Maker".into()));
        assert_eq!(only.len(), 1);
        let json = serde_json::to_string(&only).unwrap();
        assert_eq!(
            json,
            r#"[{"mac":"02:00:00:00:00:07","vendor":"Maker","net":"192.168.1.0/24","addresses":["fe80::7"],"last_seen":5}]"#
        );
    }

    #[test]
    fn answers_are_recognised() {
        let cookie = *b"netpulse";
        let mut p = [0u8; 16];
        p[8..].copy_from_slice(&cookie);
        assert!(!is_answer(&p, &cookie));
        p[0] = ECHO_REPLY;
        assert!(is_answer(&p, &cookie));
        assert!(!is_answer(&p, b"somebody"));
        assert!(!is_answer(&p[..15], &cookie));
    }
}
