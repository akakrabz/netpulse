//! Which TCP ports of a device are open. Ordinary connections, opened and
//! closed again by one thread, so it takes no privilege.
//!
//! An open port accepts, a closed one refuses, and a silent one does not
//! answer: a firewall drops the packet, or the packet got lost, so silent ports
//! are asked a second time.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::own;

/// How long to wait for an answer, until it is known how fast the device is.
const WAIT: Duration = Duration::from_secs(1);
const SHORTEST_WAIT: Duration = Duration::from_millis(300);
/// Answers after which the wait is fitted to the device.
const ENOUGH_ANSWERS: u32 = 30;
/// Firewalls remember a connection that was refused for about 10 seconds and
/// one that was not answered for 2 minutes. This much of the room in their
/// table may be filled.
const REFUSED_LASTS: f64 = 10.0;
const SILENT_LASTS: f64 = 120.0;
const SHARE_OF_TABLE: f64 = 0.4;

/// How hard to push.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// New connections a second.
    pub rate: f64,
    /// Connections that wait for an answer at the same time.
    pub at_once: usize,
    /// Connections a second that may go unanswered.
    pub silent_rate: f64,
}

impl Pace {
    /// For a couple of hundred ports. Macs and iPhones refuse no more than 250
    /// connections a second and ignore the rest.
    pub fn gentle() -> Pace {
        Pace {
            rate: 240.0,
            at_once: 100,
            silent_rate: 240.0,
        }
        .within_limits(file_limit(), free_connections())
    }

    /// For all ports. The router keeps track of every connection made to it,
    /// often with room for 16000, so it gets more time.
    pub fn brisk(is_gateway: bool) -> Pace {
        Pace {
            rate: if is_gateway { 1300.0 } else { 3000.0 },
            at_once: 500,
            silent_rate: 1500.0,
        }
        .within_limits(file_limit(), free_connections())
    }

    /// Leaves files for the rest of netpulse, and room in this machine's own
    /// firewall for everybody else. Two inspections may run side by side.
    fn within_limits(mut self, files: usize, connections: Option<f64>) -> Pace {
        let spare = files.saturating_sub(256) / 2;
        self.at_once = self.at_once.min(spare).max(16);
        if let Some(free) = connections {
            let share = free * SHARE_OF_TABLE;
            self.rate = self.rate.min(share / REFUSED_LASTS).max(20.0);
            self.silent_rate = self.silent_rate.min(share / SILENT_LASTS).max(20.0);
        }
        self
    }

    /// How many may wait when each waits this long.
    fn room(&self, wait: Duration) -> usize {
        let by_rate = (self.silent_rate * wait.as_secs_f64()) as usize;
        self.at_once.min(by_rate.max(8))
    }
}

fn file_limit() -> usize {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `l` is a valid, writable rlimit.
    match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) } {
        0 => usize::try_from(l.rlim_cur).unwrap_or(usize::MAX),
        _ => 1024,
    }
}

/// Free places in this machine's connection tracking table, if it has one.
fn free_connections() -> Option<f64> {
    let read = |what: &str| -> Option<f64> {
        let path = format!("/proc/sys/net/netfilter/nf_conntrack_{what}");
        fs::read_to_string(path).ok()?.trim().parse().ok()
    };
    let max = read("max").filter(|m| *m > 0.0)?;
    Some((max - read("count").unwrap_or(0.0)).max(0.0))
}

#[derive(Debug, Default, PartialEq)]
pub struct Found {
    pub open: Vec<u16>,
    pub closed: u32,
    pub silent: u32,
}

/// One connection on its way.
struct Try {
    fd: OwnedFd,
    port: u16,
    since: Instant,
    again: bool,
}

enum Begun {
    Waiting(OwnedFd),
    Answered(bool),
    /// This machine cannot send it there.
    NoWay,
    /// Too many files or ports in use: later.
    NotNow(io::Error),
}

/// Tries every port. `None` if `cancelled` said to stop. `progress` gets a
/// number that grows from 0 to 1.
pub fn scan(
    ip: Ipv4Addr,
    ports: impl IntoIterator<Item = u16>,
    pace: Pace,
    progress: impl Fn(f64),
    cancelled: impl Fn() -> bool,
) -> io::Result<Option<Found>> {
    let mut first = ports.into_iter().collect::<Vec<u16>>().into_iter();
    let total = first.len() as f64;
    let mut second: Vec<u16> = Vec::new();
    let mut put_back: Option<(u16, bool)> = None;
    let mut out: Vec<Try> = Vec::new();
    let mut found = Found::default();
    let mut done = 0u32; // tries that have ended
    let mut repeats = 0u32;
    let mut wait = WAIT;
    let mut slowest = Duration::ZERO;
    let mut answers = 0u32;
    let mut at_once = pace.at_once;
    let mut stuck = 0;
    let mut credit = 1.0;
    let mut last = Instant::now();

    loop {
        if cancelled() {
            return Ok(None);
        }
        let now = Instant::now();
        credit = (credit + (now - last).as_secs_f64() * pace.rate).min(24.0);
        last = now;
        let mut left = true;
        while credit >= 1.0 && out.len() < at_once.min(pace.room(wait)) {
            // The second round starts when all have been asked once.
            let next = put_back
                .take()
                .or_else(|| first.next().map(|p| (p, false)))
                .or_else(|| second.pop().map(|p| (p, true)));
            let Some((port, again)) = next else {
                left = false;
                break;
            };
            credit -= 1.0;
            match connect(ip, port) {
                Begun::Waiting(fd) => {
                    stuck = 0;
                    out.push(Try {
                        fd,
                        port,
                        since: Instant::now(),
                        again,
                    });
                    continue;
                }
                Begun::Answered(true) => found.open.push(port),
                Begun::Answered(false) => found.closed += 1,
                Begun::NoWay => found.silent += 1,
                Begun::NotNow(e) => {
                    stuck += 1;
                    if stuck > 100 {
                        return Err(e);
                    }
                    put_back = Some((port, again));
                    at_once = (at_once / 2).max(8);
                    credit = 0.0;
                    if out.is_empty() {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    break;
                }
            }
            done += 1;
        }
        if !left && out.is_empty() {
            break;
        }

        let mut polls: Vec<libc::pollfd> = out
            .iter()
            .map(|t| libc::pollfd {
                fd: t.fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            })
            .collect();
        // Shortly when there is more to send, else until something happens.
        let full = out.len() >= at_once.min(pace.room(wait));
        let ms = if left && !full { 1 } else { 20 };
        // SAFETY: pointer and length describe `polls`.
        let n = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }

        let now = Instant::now();
        let mut i = out.len();
        while i > 0 {
            i -= 1;
            let took = now - out[i].since;
            if polls[i].revents == 0 {
                if took >= wait {
                    let t = out.swap_remove(i);
                    done += 1;
                    if t.again {
                        found.silent += 1;
                    } else {
                        repeats += 1;
                        second.push(t.port);
                    }
                }
                continue;
            }
            let t = out.swap_remove(i);
            done += 1;
            match outcome(&t.fd) {
                Some(open) => {
                    answers += 1;
                    slowest = slowest.max(took);
                    if open {
                        found.open.push(t.port);
                        hang_up(&t.fd);
                    } else {
                        found.closed += 1;
                    }
                }
                // "Not allowed", or no such machine: neither open nor closed.
                None => found.silent += 1,
            }
        }
        if answers >= ENOUGH_ANSWERS {
            wait = (slowest * 4).clamp(SHORTEST_WAIT, WAIT);
        }
        progress(f64::from(done) / (total + f64::from(repeats)).max(1.0));
    }
    found.open.sort_unstable();
    Ok(Some(found))
}

fn connect(ip: Ipv4Addr, port: u16) -> Begun {
    // SAFETY: plain system calls. The descriptor is owned right away, and the
    // address is a live local value of the length given.
    let (fd, done) = unsafe {
        let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        let fd = libc::socket(libc::AF_INET, kind, 0);
        if fd < 0 {
            return Begun::NotNow(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as u16;
        sa.sin_port = port.to_be();
        sa.sin_addr.s_addr = u32::from(ip).to_be();
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let done = libc::connect(fd.as_raw_fd(), (&raw const sa).cast(), len) == 0;
        (fd, done)
    };
    let e = io::Error::last_os_error();
    let fd = note(fd, ip, port);
    if done {
        let open = !to_itself(&fd);
        hang_up(&fd);
        return Begun::Answered(open);
    }
    match e.raw_os_error() {
        Some(libc::EINPROGRESS) => Begun::Waiting(fd),
        Some(libc::ECONNREFUSED) => Begun::Answered(false),
        Some(libc::EADDRNOTAVAIL | libc::EAGAIN | libc::ENOBUFS | libc::ENOMEM) => Begun::NotNow(e),
        _ => Begun::NoWay,
    }
}

/// So that the packets of this check count as ours: a refused one is over before
/// anybody could see who made it.
fn note(fd: OwnedFd, ip: Ipv4Addr, port: u16) -> OwnedFd {
    let s = TcpStream::from(fd);
    if let Ok(a) = s.local_addr() {
        own::checks((a.ip(), a.port()), (IpAddr::V4(ip), port));
    }
    s.into()
}

/// Whether the port turned out open or closed, or neither.
fn outcome(fd: &OwnedFd) -> Option<bool> {
    let mut error: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the pointers and the length describe live local values.
    let ok = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&raw mut error).cast(),
            &mut len,
        ) == 0
    };
    match error {
        0 if ok => Some(!to_itself(fd)),
        libc::ECONNREFUSED | libc::ECONNRESET => Some(false),
        _ => None,
    }
}

/// When this machine looks at its own ports, a connection can be given the very
/// port it goes to, and then it meets itself.
fn to_itself(fd: &OwnedFd) -> bool {
    let Ok(s) = fd.try_clone().map(TcpStream::from) else {
        return false;
    };
    matches!((s.local_addr(), s.peer_addr()), (Ok(a), Ok(b)) if a == b)
}

/// Ends a connection at once instead of leaving it in the tables of both sides
/// and the firewalls between them for another minute or two.
fn hang_up(fd: &OwnedFd) {
    let now = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: the pointer and the length describe a live local value.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const now).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// The usual service on a port, or an empty text.
pub fn service(port: u16) -> &'static str {
    match COMMON.binary_search_by_key(&port, |p| p.0) {
        Ok(i) => COMMON[i].1,
        Err(_) => "",
    }
}

/// The ports worth trying on any device, in order.
pub const COMMON: &[(u16, &str)] = &[
    (7, "echo"),
    (9, "discard"),
    (13, "daytime"),
    (17, "qotd"),
    (19, "chargen"),
    (21, "ftp"),
    (22, "ssh"),
    (23, "telnet"),
    (25, "smtp"),
    (37, "time"),
    (43, "whois"),
    (49, "tacacs"),
    (53, "dns"),
    (70, "gopher"),
    (79, "finger"),
    (80, "http"),
    (81, "http"),
    (82, "http"),
    (83, "http"),
    (84, "http"),
    (85, "http"),
    (88, "kerberos"),
    (102, "s7comm"),
    (110, "pop3"),
    (111, "rpcbind"),
    (113, "ident"),
    (119, "nntp"),
    (135, "msrpc"),
    (139, "netbios"),
    (143, "imap"),
    (161, "snmp"),
    (179, "bgp"),
    (199, "smux"),
    (389, "ldap"),
    (443, "https"),
    (444, "https"),
    (445, "smb"),
    (464, "kpasswd"),
    (465, "smtps"),
    (500, "isakmp"),
    (502, "modbus"),
    (512, "exec"),
    (513, "login"),
    (514, "shell"),
    (515, "printer"),
    (543, "klogin"),
    (544, "kshell"),
    (548, "afp"),
    (554, "rtsp"),
    (587, "submission"),
    (593, "msrpc-http"),
    (623, "ipmi"),
    (631, "ipp"),
    (636, "ldaps"),
    (646, "ldp"),
    (873, "rsync"),
    (902, "vmware"),
    (990, "ftps"),
    (993, "imaps"),
    (995, "pop3s"),
    (1025, "msrpc"),
    (1026, "msrpc"),
    (1027, "msrpc"),
    (1080, "socks"),
    (1194, "openvpn"),
    (1234, "http"),
    (1400, "sonos"),
    (1433, "mssql"),
    (1443, "sonos"),
    (1521, "oracle"),
    (1723, "pptp"),
    (1755, "wms"),
    (1880, "node-red"),
    (1883, "mqtt"),
    (1900, "upnp"),
    (1935, "rtmp"),
    (2000, "sccp"),
    (2001, "http"),
    (2049, "nfs"),
    (2121, "ftp"),
    (2181, "zookeeper"),
    (2222, "ssh"),
    (2323, "telnet"),
    (2375, "docker"),
    (2376, "docker"),
    (2379, "etcd"),
    (2869, "upnp"),
    (3000, "http"),
    (3001, "http"),
    (3128, "proxy"),
    (3260, "iscsi"),
    (3268, "ldap"),
    (3306, "mysql"),
    (3389, "rdp"),
    (3478, "stun"),
    (3500, "http"),
    (3689, "daap"),
    (3702, "ws-discovery"),
    (4000, "http"),
    (4070, "spotify"),
    (4433, "https"),
    (4443, "https"),
    (4444, "http"),
    (4567, "http"),
    (4786, "smart-install"),
    (4840, "opc-ua"),
    (4848, "http"),
    (4899, "radmin"),
    (5000, "http"),
    (5001, "https"),
    (5005, "http"),
    (5009, "airport"),
    (5040, "windows"),
    (5050, "http"),
    (5060, "sip"),
    (5061, "sips"),
    (5222, "xmpp"),
    (5353, "mdns"),
    (5357, "wsdapi"),
    (5432, "postgresql"),
    (5555, "adb"),
    (5601, "kibana"),
    (5672, "amqp"),
    (5800, "vnc-http"),
    (5900, "vnc"),
    (5901, "vnc"),
    (5902, "vnc"),
    (5984, "couchdb"),
    (5985, "winrm"),
    (5986, "winrm"),
    (6000, "x11"),
    (6001, "x11"),
    (6052, "esphome"),
    (6053, "esphome"),
    (6379, "redis"),
    (6443, "kubernetes"),
    (6466, "android-tv"),
    (6467, "android-tv"),
    (6667, "irc"),
    (6668, "tuya"),
    (6881, "bittorrent"),
    (7000, "airplay"),
    (7001, "http"),
    (7070, "http"),
    (7100, "airplay"),
    (7443, "https"),
    (7547, "tr-069"),
    (7680, "windows-update"),
    (7777, "http"),
    (7878, "radarr"),
    (8000, "http"),
    (8001, "http"),
    (8002, "https"),
    (8006, "proxmox"),
    (8008, "http"),
    (8009, "cast"),
    (8010, "http"),
    (8060, "roku"),
    (8080, "http"),
    (8081, "http"),
    (8082, "http"),
    (8083, "http"),
    (8086, "influxdb"),
    (8088, "http"),
    (8089, "http"),
    (8090, "http"),
    (8096, "jellyfin"),
    (8112, "deluge"),
    (8123, "home-assistant"),
    (8181, "http"),
    (8200, "dlna"),
    (8291, "winbox"),
    (8333, "http"),
    (8384, "syncthing"),
    (8443, "https"),
    (8530, "wsus"),
    (8554, "rtsp"),
    (8728, "mikrotik-api"),
    (8729, "mikrotik-api"),
    (8834, "nessus"),
    (8843, "https"),
    (8880, "http"),
    (8883, "mqtts"),
    (8888, "http"),
    (8899, "onvif"),
    (8920, "jellyfin"),
    (8989, "sonarr"),
    (9000, "http"),
    (9001, "http"),
    (9002, "http"),
    (9080, "http"),
    (9090, "http"),
    (9091, "transmission"),
    (9100, "jetdirect"),
    (9101, "jetdirect"),
    (9102, "jetdirect"),
    (9117, "jackett"),
    (9200, "elasticsearch"),
    (9295, "remote-play"),
    (9443, "https"),
    (9999, "tp-link"),
    (10000, "webmin"),
    (10001, "ubiquiti"),
    (10250, "kubelet"),
    (10443, "https"),
    (11211, "memcached"),
    (22000, "syncthing"),
    (27017, "mongodb"),
    (32400, "plex"),
    (32469, "plex"),
    (34567, "camera"),
    (37777, "camera"),
    (47984, "gamestream"),
    (47989, "gamestream"),
    (49152, "upnp"),
    (49153, "upnp"),
    (49154, "upnp"),
    (50000, "http"),
    (51413, "bittorrent"),
    (55443, "yeelight"),
    (62078, "iphone-sync"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn the_list_is_in_order_and_named() {
        assert!(COMMON.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(COMMON.iter().all(|(_, name)| !name.is_empty()));
        assert!((190..=230).contains(&COMMON.len()), "{}", COMMON.len());
        assert_eq!(service(22), "ssh");
        assert_eq!(service(12345), "");
    }

    #[test]
    fn the_pace_respects_the_limits() {
        let p = Pace {
            rate: 3000.0,
            at_once: 500,
            silent_rate: 1500.0,
        };
        let same = p.within_limits(500_000, None);
        assert_eq!((same.rate, same.at_once), (3000.0, 500));
        // systemd's default limit: half of what is spare.
        assert_eq!(p.within_limits(1024, None).at_once, 384);
        assert_eq!(p.within_limits(64, None).at_once, 16);
        // A table of 16384, empty: neither kind may fill half of it.
        let small = p.within_limits(500_000, Some(16384.0));
        assert!(small.rate * 10.0 < 8192.0 && small.silent_rate * 120.0 < 8192.0);
        assert!(small.room(Duration::from_secs(1)) < 60);
        assert!(p.within_limits(500_000, Some(0.0)).rate >= 20.0);
        assert_eq!(p.room(Duration::from_millis(300)), 450);
    }

    #[test]
    fn open_and_closed_are_told_apart() {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut open = [&a, &b].map(|l| l.local_addr().unwrap().port());
        open.sort_unstable();
        // Port 1 to 5 are free on any machine that runs this.
        let ports = [1, 2, open[1], 3, open[0], 4, 5];
        let last = std::cell::Cell::new(0.0);
        let grows = |p: f64| {
            assert!(p >= last.get() && p <= 1.0);
            last.set(p);
        };
        let ip = Ipv4Addr::LOCALHOST;
        let found = scan(ip, ports, Pace::gentle(), grows, || false).unwrap();
        let expect = Found {
            open: open.to_vec(),
            closed: 5,
            silent: 0,
        };
        assert_eq!(found, Some(expect));
        let stopped = scan(ip, ports, Pace::gentle(), |_| {}, || true).unwrap();
        assert_eq!(stopped, None);
        // Where nothing answers, nothing is open and nothing is closed.
        let nowhere = Ipv4Addr::BROADCAST;
        let found = scan(nowhere, ports, Pace::gentle(), |_| {}, || false).unwrap();
        let none = Found {
            silent: 7,
            ..Found::default()
        };
        assert_eq!(found, Some(none));
    }
}
