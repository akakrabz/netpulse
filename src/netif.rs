//! Which IPv4 networks this machine is attached to, and which are worth
//! scanning.

use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::Path;

use crate::arp::Mac;

/// Networks larger than this are scanned only around our own address.
pub const MAX_PREFIX_HOST_BITS: u32 = 12; // a /20, 4094 hosts

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Cidr {
    pub base: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    pub fn containing(ip: Ipv4Addr, prefix: u8) -> Cidr {
        Cidr {
            base: Ipv4Addr::from(u32::from(ip) & mask(prefix)),
            prefix,
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & mask(self.prefix) == u32::from(self.base)
    }

    /// Usable host addresses: without the network and broadcast addresses,
    /// which a /31 does not have.
    pub fn hosts(&self) -> impl Iterator<Item = Ipv4Addr> {
        let first = u64::from(u32::from(self.base));
        let size = 1u64 << (32 - u32::from(self.prefix));
        let (from, to) = if size <= 2 {
            (first, first + size)
        } else {
            (first + 1, first + size - 1)
        };
        (from..to).map(|a| Ipv4Addr::from(a as u32))
    }

    /// True for an address a device can have here.
    pub fn is_host(&self, ip: Ipv4Addr) -> bool {
        if !self.contains(ip) {
            return false;
        }
        let bits = 32 - u32::from(self.prefix);
        let host = u32::from(ip) & !mask(self.prefix);
        bits <= 1 || (host != 0 && u64::from(host) != (1u64 << bits) - 1)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

fn mask(prefix: u8) -> u32 {
    u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
}

/// One IPv4 address of one interface.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Attachment {
    pub iface: String,
    pub index: i32,
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub cidr: Cidr,
    pub gateway: Option<Ipv4Addr>,
}

impl Attachment {
    /// False for a single address without a network around it.
    pub fn has_neighbours(&self) -> bool {
        (1..=31).contains(&self.cidr.prefix)
    }

    /// The part of the network a sweep covers. Without raw sockets every probe
    /// takes a slot in the kernel's neighbour table (1024 by default), so that
    /// mode stays within a /24.
    pub fn scan_range(&self, raw: bool) -> Cidr {
        let host_bits = if raw { MAX_PREFIX_HOST_BITS } else { 8 };
        let too_large = 32 - u32::from(self.cidr.prefix) > host_bits;
        let prefix = if too_large { 24 } else { self.cidr.prefix };
        Cidr::containing(self.ip, prefix)
    }
}

/// True if frames sent on this interface reach real hardware: a network card,
/// or a bridge, bond or VLAN on top of one. Container and VM bridges are not.
pub fn reaches_hardware(name: &str) -> bool {
    fn walk(dir: &Path, depth: u8) -> bool {
        if dir.join("device").exists() {
            return true;
        }
        if depth == 0 {
            return false;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        entries.flatten().any(|e| {
            e.file_name().to_string_lossy().starts_with("lower_") && walk(&e.path(), depth - 1)
        })
    }
    valid_name(name) && walk(&Path::new("/sys/class/net").join(name), 4)
}

/// True for a network card itself, not something stacked on top of one.
pub fn is_hardware(name: &str) -> bool {
    valid_name(name)
        && Path::new("/sys/class/net")
            .join(name)
            .join("device")
            .exists()
}

/// The MAC address of every interface of this machine, used or not. Linux
/// answers ARP on any of them for all of its addresses.
pub fn own_macs() -> HashSet<Mac> {
    let Ok(dir) = fs::read_dir("/sys/class/net") else {
        return HashSet::new();
    };
    dir.flatten()
        .filter_map(|e| fs::read_to_string(e.path().join("address")).ok())
        .filter_map(|s| s.trim().parse::<Mac>().ok())
        .filter(Mac::is_unicast)
        .collect()
}

pub fn exists(name: &str) -> bool {
    valid_name(name) && Path::new("/sys/class/net").join(name).exists()
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && name != "." && name != ".."
}

fn read_gateways() -> HashMap<String, Ipv4Addr> {
    parse_gateways(&fs::read_to_string("/proc/net/route").unwrap_or_default())
}

/// The router this machine uses to reach the internet.
fn default_gateway(text: &str) -> Option<Ipv4Addr> {
    let routes = default_routes(text);
    routes.min_by_key(|(_, metric, _)| *metric).map(|r| r.2)
}

/// Interface, metric and gateway of each default route.
fn default_routes(text: &str) -> impl Iterator<Item = (&str, u32, Ipv4Addr)> {
    let all = routes(text).filter(|r| r.to.prefix == 0);
    all.filter_map(|r| Some((r.iface, r.metric, r.gateway?)))
}

struct Route<'a> {
    iface: &'a str,
    to: Cidr,
    /// `None`: whatever it leads to is on the same wire.
    gateway: Option<Ipv4Addr>,
    metric: u32,
}

/// All routes that lead somewhere.
fn routes(text: &str) -> impl Iterator<Item = Route<'_>> {
    text.lines().skip(1).filter_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        // Addresses are printed as numbers, in the byte order of the machine.
        let address = |hex: &str| {
            let n = u32::from_str_radix(hex, 16).ok()?;
            Some(Ipv4Addr::from(n.to_ne_bytes()))
        };
        let [iface, to, gateway, flags, _, _, metric, mask, ..] = f[..] else {
            return None;
        };
        let flags = u32::from_str_radix(flags, 16).ok()?;
        if flags & u32::from(libc::RTF_REJECT) != 0 {
            return None;
        }
        let prefix = u32::from(address(mask)?).leading_ones() as u8;
        Some(Route {
            iface,
            to: Cidr::containing(address(to)?, prefix),
            gateway: address(gateway).filter(|g| !g.is_unspecified()),
            metric: metric.parse().ok()?,
        })
    })
}

/// How packets to some address leave this machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    /// They do not.
    None,
    /// Straight to it: it is on the same network, or no router is known.
    Direct,
    Router(Ipv4Addr),
}

impl Way {
    pub fn to(ip: Ipv4Addr) -> Way {
        let text = fs::read_to_string("/proc/net/route").unwrap_or_default();
        Way::by(&text, ip, is_tunnel)
    }

    pub fn router(self) -> Option<Ipv4Addr> {
        match self {
            Way::Router(ip) => Some(ip),
            Way::None | Way::Direct => None,
        }
    }

    /// The most specific route decides, and among equals the one with the lowest
    /// metric.
    fn by(text: &str, ip: Ipv4Addr, is_tunnel: impl Fn(&str) -> bool) -> Way {
        let fitting = routes(text).filter(|r| r.to.contains(ip));
        let best = fitting.min_by_key(|r| (32 - r.to.prefix, r.metric));
        let Some(best) = best else {
            return Way::None;
        };
        // The far end of a tunnel is no router at home. What carries the tunnel
        // is, and that is the usual one.
        let router = if is_tunnel(best.iface) {
            default_gateway(text)
        } else {
            // The router itself may be what is asked about.
            best.gateway
                .or_else(|| routes(text).find_map(|r| r.gateway.filter(|g| *g == ip)))
        };
        router.map_or(Way::Direct, Way::Router)
    }
}

/// Whether packets to this address pass the router hidden in a tunnel. They then
/// leave with another address of this machine than those to the router itself.
pub fn by_tunnel(to: Ipv4Addr, router: Ipv4Addr) -> bool {
    let sender = |to: Ipv4Addr| -> Option<IpAddr> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        // Sends nothing, but looks up the route.
        sock.connect((to, 9)).ok()?;
        Some(sock.local_addr().ok()?.ip())
    };
    let senders = sender(to).zip(sender(router));
    senders.is_some_and(|(a, b)| a != b)
}

/// Interfaces that are not like Ethernet: WireGuard, tun, PPP.
fn is_tunnel(iface: &str) -> bool {
    let file = Path::new("/sys/class/net").join(iface).join("type");
    let ethernet = libc::ARPHRD_ETHER.to_string();
    valid_name(iface) && fs::read_to_string(file).is_ok_and(|t| t.trim() != ethernet)
}

/// The default route of each interface, taking the lowest metric.
fn parse_gateways(text: &str) -> HashMap<String, Ipv4Addr> {
    let mut best: HashMap<String, (u32, Ipv4Addr)> = HashMap::new();
    for (iface, metric, gw) in default_routes(text) {
        let e = best.entry(iface.to_string()).or_insert((metric, gw));
        if metric < e.0 {
            *e = (metric, gw);
        }
    }
    best.into_iter().map(|(k, (_, gw))| (k, gw)).collect()
}

/// Every IPv4 address on an Ethernet-like interface that is up and uses ARP.
pub fn attachments() -> io::Result<Vec<Attachment>> {
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            // SAFETY: the pointer came from a successful getifaddrs call.
            unsafe { libc::freeifaddrs(self.0) }
        }
    }

    let mut head = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a list head that `List` frees.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = List(head);

    let mut links: HashMap<String, (i32, Mac)> = HashMap::new();
    let mut addrs: Vec<(String, Ipv4Addr, u8)> = Vec::new();
    let mut cur = list.0;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list that `list` keeps alive. Address
        // pointers are null-checked and cast by their address family.
        unsafe {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            let need = (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_BROADCAST) as u32;
            let refuse = (libc::IFF_LOOPBACK | libc::IFF_NOARP) as u32;
            if ifa.ifa_addr.is_null() || ifa.ifa_flags & need != need || ifa.ifa_flags & refuse != 0
            {
                continue;
            }
            let name = CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned();
            match i32::from((*ifa.ifa_addr).sa_family) {
                libc::AF_PACKET => {
                    let ll = &*(ifa.ifa_addr as *const libc::sockaddr_ll);
                    if ll.sll_hatype == libc::ARPHRD_ETHER && ll.sll_halen == 6 {
                        let mut mac = [0u8; 6];
                        mac.copy_from_slice(&ll.sll_addr[..6]);
                        links.insert(name, (ll.sll_ifindex, Mac(mac)));
                    }
                }
                libc::AF_INET if !ifa.ifa_netmask.is_null() => {
                    let v4 = |p: *const libc::sockaddr| {
                        let sin = &*(p as *const libc::sockaddr_in);
                        u32::from_be(sin.sin_addr.s_addr)
                    };
                    let prefix = v4(ifa.ifa_netmask).leading_ones() as u8;
                    addrs.push((name, Ipv4Addr::from(v4(ifa.ifa_addr)), prefix));
                }
                _ => {}
            }
        }
    }

    let gateways = read_gateways();
    let mut out = Vec::new();
    for (name, ip, prefix) in addrs {
        // getifaddrs reports an address label such as "eth0:1" as the name.
        let base = name.split(':').next().unwrap_or(&name).to_string();
        let Some(&(index, mac)) = links.get(&base) else {
            continue;
        };
        let cidr = Cidr::containing(ip, prefix);
        out.push(Attachment {
            gateway: gateways.get(&base).copied().filter(|g| cidr.contains(*g)),
            iface: base,
            index,
            mac,
            ip,
            cidr,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        let (ip, p) = s.split_once('/').unwrap();
        Cidr::containing(ip.parse().unwrap(), p.parse().unwrap())
    }

    #[test]
    fn hosts_leave_out_network_and_broadcast() {
        let h: Vec<_> = cidr("192.168.1.77/24").hosts().collect();
        assert_eq!(h.len(), 254);
        assert_eq!(h[0], Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(h[253], Ipv4Addr::new(192, 168, 1, 254));
        assert_eq!(cidr("10.0.0.0/31").hosts().count(), 2);
        assert_eq!(cidr("10.0.0.5/30").hosts().count(), 2);
        assert_eq!(cidr("255.255.255.255/30").hosts().count(), 2);

        let c = cidr("192.168.1.0/24");
        assert!(!c.is_host(Ipv4Addr::new(192, 168, 1, 0)));
        assert!(!c.is_host(Ipv4Addr::new(192, 168, 1, 255)));
        assert!(!c.is_host(Ipv4Addr::new(192, 168, 2, 1)));
        assert!(c.is_host(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(cidr("10.0.0.0/31").is_host(Ipv4Addr::new(10, 0, 0, 0)));
    }

    #[test]
    fn large_networks_are_clipped_around_our_address() {
        let at = |ip: &str, prefix: u8| Attachment {
            iface: "eth0".into(),
            index: 1,
            mac: Mac([2, 0, 0, 0, 0, 1]),
            ip: ip.parse().unwrap(),
            cidr: Cidr::containing(ip.parse().unwrap(), prefix),
            gateway: None,
        };
        assert_eq!(
            at("10.1.2.3", 8).scan_range(true).to_string(),
            "10.1.2.0/24"
        );
        assert_eq!(
            at("10.1.2.3", 20).scan_range(true).to_string(),
            "10.1.0.0/20"
        );
        assert_eq!(
            at("10.1.2.3", 20).scan_range(false).to_string(),
            "10.1.2.0/24"
        );
        assert_eq!(
            at("10.1.2.3", 25).scan_range(false).to_string(),
            "10.1.2.0/25"
        );
    }

    #[test]
    fn default_route_with_the_lowest_metric_wins() {
        let text = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            wlan0\t00000000\tFE01A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
            wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
            wg0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n";
        let g = parse_gateways(text);
        assert_eq!(g.len(), 1);
        assert_eq!(g["wlan0"], Ipv4Addr::new(192, 168, 1, 254));
    }
    /// Lines as in /proc/net/route: interface, network, gateway, flags, metric.
    fn table(routes: &[(&str, &str, &str, u32, u32)]) -> String {
        let hex = |ip: Ipv4Addr| format!("{:08X}", u32::from_ne_bytes(ip.octets()));
        let mut text = String::from("Iface\tDestination\tGateway\tFlags\t...\n");
        for (iface, to, gateway, flags, metric) in routes {
            let to = cidr(to);
            let (net, mask) = (hex(to.base), hex(mask(to.prefix).into()));
            let gateway = hex(gateway.parse().unwrap_or(Ipv4Addr::UNSPECIFIED));
            text += &format!(
                "{iface}\t{net}\t{gateway}\t{flags:04X}\t0\t0\t{metric}\t{mask}\t0\t0\t0\n"
            );
        }
        text
    }

    fn way(text: &str, ip: &str) -> Way {
        let is_tunnel = |i: &str| i.starts_with("wg") || i.starts_with("tun");
        Way::by(text, ip.parse().unwrap(), is_tunnel)
    }

    fn router(ip: &str) -> Way {
        Way::Router(ip.parse().unwrap())
    }

    #[test]
    fn the_router_is_the_next_hop() {
        // A laptop with cable and Wi-Fi, and a route to a lab.
        let text = table(&[
            ("eth0", "0.0.0.0/0", "192.168.1.1", 3, 100),
            ("wlan0", "0.0.0.0/0", "192.168.2.1", 3, 600),
            ("eth0", "192.168.1.0/24", "", 1, 100),
            ("wlan0", "192.168.2.0/24", "", 1, 600),
            ("lab0", "10.77.0.0/24", "", 1, 0),
            ("lab0", "198.18.0.0/15", "10.77.0.9", 3, 50),
            ("lab0", "198.18.0.0/24", "10.77.0.1", 3, 900),
            ("lab0", "198.18.7.0/24", "10.77.0.7", 3, 20),
            ("lab0", "198.18.7.0/24", "10.77.0.8", 3, 10),
            ("*", "198.18.9.0/24", "", 0x201, 0),
        ]);
        assert_eq!(way(&text, "1.1.1.1"), router("192.168.1.1"));
        assert_eq!(way(&text, "198.18.0.1"), router("10.77.0.1"));
        assert_eq!(way(&text, "198.19.0.1"), router("10.77.0.9"));
        assert_eq!(way(&text, "198.18.7.1"), router("10.77.0.8"));
        assert_eq!(way(&text, "198.18.9.1"), router("10.77.0.9"));
        // On the network itself there is none, unless it is the router.
        assert_eq!(way(&text, "192.168.1.50"), Way::Direct);
        assert_eq!(way(&text, "192.168.1.1"), router("192.168.1.1"));
        assert_eq!(way(&text, "10.77.0.1"), router("10.77.0.1"));
        assert_eq!(way(&text, "10.77.0.2"), Way::Direct);
        assert_eq!(Way::Direct.router(), None);

        let lan_only = table(&[("eth0", "192.168.1.0/24", "", 1, 0)]);
        assert_eq!(way(&lan_only, "1.1.1.1"), Way::None);
        assert_eq!(way("", "1.1.1.1"), Way::None);
        assert_eq!(way("x\njunk\neth0 zz\n", "1.1.1.1"), Way::None);
    }

    #[test]
    fn a_tunnel_does_not_hide_the_router_at_home() {
        let home = ("eth0", "0.0.0.0/0", "192.168.1.1", 3, 100);
        let lan = ("eth0", "192.168.1.0/24", "", 1, 100);
        // OpenVPN covers everything with two halves, WireGuard needs no gateway.
        let halves = |dev, via| {
            [
                (dev, "0.0.0.0/1", via, 3, 0),
                (dev, "128.0.0.0/1", via, 3, 0),
                home,
                lan,
            ]
        };
        for text in [
            table(&halves("tun0", "10.8.0.1")),
            table(&halves("wg0", "")),
            table(&[("wg0", "0.0.0.0/0", "", 1, 0), home, lan]),
        ] {
            assert_eq!(way(&text, "1.1.1.1"), router("192.168.1.1"));
        }
        // Nothing but a dial-up line.
        let ppp = table(&[("tun0", "0.0.0.0/0", "", 1, 0)]);
        assert_eq!(way(&ppp, "1.1.1.1"), Way::Direct);
        let ppp = table(&[("tun0", "0.0.0.0/0", "10.0.0.1", 3, 0)]);
        assert_eq!(way(&ppp, "1.1.1.1"), router("10.0.0.1"));
    }
}
