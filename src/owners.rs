//! Which program holds a connection? The kernel tells which socket it belongs
//! to, and /proc tells which process has that socket open.
//!
//! Reading what processes of other users have open takes CAP_SYS_PTRACE and
//! CAP_DAC_READ_SEARCH. Only the thread that runs this keeps them. Without them
//! the control group of the socket still gives the name of a service or an app.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::capture::{End, Key, TCP, UDP};
use crate::devices::clean_text;
use crate::scripts::{base, interpreter, script};

/// Processes that opened a connection lately are looked at first, and before
/// them those that are new themselves.
const RECENT: usize = 32;
const YOUNG: Duration = Duration::from_secs(3);
/// Looking through all processes may take one part in this of the time.
const SHARE: u32 = 10;
const LONGEST_NAME: usize = 64;
const MOST_GROUPS: usize = 20_000;
const MOST_CONTAINERS: usize = 1000;
const MOST_SPACES: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub name: String,
    pub path: Option<String>,
}

pub enum Ask {
    Socket {
        key: Key,
        link: i32,
        /// Our end as it was seen inside, for the traffic of a container.
        inside: Option<End>,
    },
    /// Which program runs this VPN?
    Tunnel {
        link: i32,
        name: String,
        wireguard: bool,
    },
}

#[derive(Debug, PartialEq)]
pub enum Found {
    Program(Arc<Program>),
    /// No socket of this machine, or no longer.
    Nobody,
    /// There is a socket, but we may not see whose.
    Unclear,
}

pub enum Answer {
    Socket(Key, Found),
    Tunnel(i32, Arc<Program>),
    /// netpulse itself.
    Own(Arc<Program>),
}

// -------------------------------------------------------------- rights ----

const DAC_READ_SEARCH: u32 = 2;
const SYS_PTRACE: u32 = 19;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sight {
    All,
    /// Only processes of our own user.
    Own,
    /// Only the processes in our own container.
    Container,
}

/// What this thread can see of other processes.
fn sight() -> Sight {
    let status = fs::read_to_string("/proc/thread-self/status").unwrap_or_default();
    let caps = status
        .lines()
        .find_map(|l| u64::from_str_radix(l.strip_prefix("CapEff:")?.trim(), 16).ok())
        .unwrap_or(0);
    // The number of the first process namespace is part of the kernel's API.
    let home = link("/proc/self/ns/pid").is_none_or(|l| l == "pid:[4026531836]");
    let need = 1 << DAC_READ_SEARCH | 1 << SYS_PTRACE;
    match (home, caps & need == need) {
        (false, _) => Sight::Container,
        (_, true) => Sight::All,
        (_, false) => Sight::Own,
    }
}

/// Gives up the right to look into other processes and to read everybody's
/// files, for this thread and those it starts from now on.
pub fn drop_rights() {
    const VERSION_3: u32 = 0x2008_0522;
    let head: [u32; 2] = [VERSION_3, 0];
    // Twice (effective, permitted, inheritable): for capabilities 0-31 and 32-63.
    let mut sets = [0u32; 6];
    let gone = 1u32 << DAC_READ_SEARCH | 1 << SYS_PTRACE;
    // SAFETY: both calls get structures of the size that version 3 asks for.
    let ok = unsafe {
        libc::syscall(libc::SYS_capget, head.as_ptr(), sets.as_mut_ptr()) == 0 && {
            sets[..3].iter_mut().for_each(|s| *s &= !gone);
            libc::syscall(libc::SYS_capset, head.as_ptr(), sets.as_ptr()) == 0
        }
    };
    if !ok {
        log!(
            "netpulse: could not give up rights: {}",
            io::Error::last_os_error()
        );
    }
}

// ------------------------------------------------------------- sockets ----

#[derive(Clone, Copy, Debug, PartialEq)]
struct Socket {
    /// 0: closed by its program, the kernel only finishes it.
    inode: u64,
    /// The control group of the program that made it.
    group: u64,
}

/// Asks the kernel about single sockets (sock_diag).
struct Diag {
    fd: OwnedFd,
    seq: u32,
}

const HEADER: usize = 16;
const SOCKET_ID: usize = 48;
const NOWHERE: End = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

impl Diag {
    fn open() -> io::Result<Diag> {
        // SAFETY: plain system calls; the descriptor is owned right away.
        let fd = unsafe {
            let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
            let fd = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_SOCK_DIAG);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        // The kernel answers at once; this is only so that nothing can hang.
        let second = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        // SAFETY: pointer and length describe `second`.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const second).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        Ok(Diag { fd, seq: 0 })
    }

    /// The socket that gets the packets `remote` sends to `local`.
    fn find(
        &mut self,
        proto: u8,
        local: End,
        remote: End,
        link: i32,
    ) -> io::Result<Option<Socket>> {
        self.seq = self.seq.wrapping_add(1);
        let ask = question(proto, local, remote, link, self.seq);
        // SAFETY: pointer and length describe `ask`.
        let n = unsafe { libc::send(self.fd.as_raw_fd(), ask.as_ptr().cast(), ask.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u8; 4096];
        loop {
            // SAFETY: pointer and length describe `buf`.
            let n =
                unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let b = &buf[..n as usize];
            // The late answer to a question that was given up.
            if u32_at(b, 8) == Some(self.seq) {
                return reply(b);
            }
        }
    }
}

/// An inet_diag_req_v2 for one socket.
fn question(proto: u8, local: End, remote: End, link: i32, seq: u32) -> Vec<u8> {
    let family = if local.0.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let mut b = Vec::with_capacity(HEADER + 8 + SOCKET_ID);
    b.extend(((HEADER + 8 + SOCKET_ID) as u32).to_ne_bytes());
    b.extend(20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
    b.extend((libc::NLM_F_REQUEST as u16).to_ne_bytes());
    b.extend(seq.to_ne_bytes());
    b.extend([0; 4]);
    b.extend([family as u8, proto, 0, 0]);
    b.extend(u32::MAX.to_ne_bytes()); // in any state
                                      // For UDP the kernel takes the two ends the other way round.
    let (a, z) = if proto == UDP {
        (remote, local)
    } else {
        (local, remote)
    };
    b.extend(a.1.to_be_bytes());
    b.extend(z.1.to_be_bytes());
    for (ip, _) in [a, z] {
        let mut bytes = [0u8; 16];
        match ip {
            IpAddr::V4(ip) => bytes[..4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => bytes = ip.octets(),
        }
        b.extend(bytes);
    }
    b.extend((link as u32).to_ne_bytes());
    b.extend([0xff; 8]); // no cookie
    b
}

/// Reads the answer: an inet_diag_msg and its attributes, or an error.
fn reply(b: &[u8]) -> io::Result<Option<Socket>> {
    const NLMSG_ERROR: u16 = 2;
    const CGROUP_ID: u16 = 21;
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    if u16_at(b, 4) == Some(NLMSG_ERROR) {
        let code = u32_at(b, HEADER).ok_or_else(bad)? as i32;
        return match -code {
            libc::ENOENT => Ok(None),
            code => Err(io::Error::from_raw_os_error(code)),
        };
    }
    let message = HEADER + 4 + SOCKET_ID + 20;
    let mut s = Socket {
        inode: u32_at(b, message - 4).ok_or_else(bad)?.into(),
        group: 0,
    };
    let mut rest = b.get(message..).unwrap_or(&[]);
    while let (Some(len), Some(kind)) = (u16_at(rest, 0), u16_at(rest, 2)) {
        let len = usize::from(len);
        if len < 4 || len > rest.len() {
            break;
        }
        if let (CGROUP_ID, Ok(id)) = (kind, <[u8; 8]>::try_from(&rest[4..len])) {
            s.group = u64::from_ne_bytes(id);
        }
        rest = &rest[len.next_multiple_of(4).min(rest.len())..];
    }
    Ok(Some(s))
}

/// An end as /proc/net/tcp and its relatives write it.
fn as_in_table((ip, port): End) -> String {
    let words = |b: &[u8]| -> String {
        b.chunks_exact(4)
            .map(|w| format!("{:08X}", u32::from_ne_bytes([w[0], w[1], w[2], w[3]])))
            .collect()
    };
    match ip {
        IpAddr::V4(ip) => format!("{}:{port:04X}", words(&ip.octets())),
        IpAddr::V6(ip) => format!("{}:{port:04X}", words(&ip.octets())),
    }
}

/// Finds a socket in such a table: the one with both ends, or else one that
/// takes what comes to this port.
fn in_table(text: &str, local: End, remote: End) -> Option<u64> {
    let (l, r) = (as_in_table(local), as_in_table(remote));
    let port = &l[l.len() - 5..];
    let mut open = None;
    for line in text.lines().skip(1) {
        let mut f = line.split_whitespace().skip(1);
        let (Some(a), Some(b)) = (f.next(), f.next()) else {
            continue;
        };
        if !a.ends_with(port) {
            continue;
        }
        let mut inode = || f.nth(6)?.parse().ok().filter(|i| *i != 0);
        if a == l && b == r {
            return inode();
        }
        let anywhere = a[..a.len() - 5].bytes().all(|c| c == b'0');
        if b.ends_with(":0000") && (a == l || anywhere) {
            open = inode();
        }
    }
    open
}

/// The same for the tables of the network that a process lives in.
fn in_tables(process: &str, proto: u8, local: End, remote: End) -> Option<u64> {
    let name = if proto == TCP { "tcp" } else { "udp" };
    let read = |file: String| fs::read_to_string(format!("/proc/{process}/net/{file}")).ok();
    let six = |(ip, port): End| match ip {
        IpAddr::V4(ip) => (IpAddr::V6(ip.to_ipv6_mapped()), port),
        ip => (ip, port),
    };
    let own = || in_table(&read(name.into())?, local, remote);
    own().or_else(|| in_table(&read(format!("{name}6"))?, six(local), six(remote)))
}

// ----------------------------------------------------------- processes ----

fn link(path: impl AsRef<Path>) -> Option<String> {
    let to = fs::read_link(path).ok()?;
    Some(to.to_string_lossy().into_owned())
}

/// All processes, youngest first.
fn processes() -> Vec<u32> {
    let mut all: Vec<u32> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    all.sort_unstable_by(|a, b| b.cmp(a));
    all
}

/// What a process has open: the number, and what it leads to.
fn open_files(pid: u32) -> impl Iterator<Item = (PathBuf, String)> {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some((e.path(), link(e.path())?)))
}

fn sockets(pid: u32) -> impl Iterator<Item = u64> {
    open_files(pid).filter_map(|(_, to)| {
        let n = to.strip_prefix("socket:[")?.strip_suffix(']')?;
        n.parse().ok()
    })
}

fn parent(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name in parentheses can hold anything.
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(1)?.parse().ok()
}

fn arguments(pid: u32) -> Vec<String> {
    let b = fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    // Enough for the class path of any Java program.
    let b = &b[..b.len().min(256 << 10)];
    b.split(|c| *c == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

// --------------------------------------------------------------- names ----

/// The name for a process, its file, and whether that says enough. `comm` is what
/// the kernel calls it: 15 letters at most, and the process can change it.
fn describe(
    exe: Option<&str>,
    comm: &str,
    args: &[String],
    cwd: Option<&str>,
    exists: impl Fn(&str) -> bool,
) -> (String, Option<String>, bool) {
    // An update replaced the file while it was running.
    let exe = exe.map(|e| e.strip_suffix(" (deleted)").unwrap_or(e));
    let first = args.first().map_or("", |a| base(a));
    let mut name = match exe {
        Some(exe) => base(exe),
        // Without the right to read the link, but the arguments are public. Some
        // programs write other things there, such as who is logged in.
        None if comm.len() == COMM && first.starts_with(comm) && is_plain(first) => first,
        None => comm,
    };
    // Some are installed as `app/versions/1.2.3`.
    if !name.bytes().any(|c| c.is_ascii_alphabetic()) && !comm.is_empty() {
        name = comm;
    }
    let path = exe.map(str::to_string);
    if name.starts_with("wine") {
        // C:\Games\Game.exe
        let game = args.first().and_then(|a| a.rsplit('\\').next());
        let game =
            game.filter(|g| g.to_ascii_lowercase().ends_with(".exe") && !g.contains(['"', '=']));
        return (game.unwrap_or(comm).into(), path, true);
    }
    let Some(kind) = interpreter(name) else {
        return (name.into(), path, true);
    };
    match script(kind, args, cwd, exists) {
        Some((name, file)) => (name, file.or(path), true),
        None => (name.into(), path, false),
    }
}

/// The kernel cuts names off at this length.
const COMM: usize = 15;

fn is_plain(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+');
    name.chars().all(plain)
}

/// Whether a process sees such a file, or a directory that can be run like one.
/// Its root need not be ours, so links are not followed: they would lead astray.
fn sees_file(pid: u32, path: &str) -> bool {
    let is = |rest: &str| {
        let m = fs::symlink_metadata(format!("/proc/{pid}/root{path}{rest}"));
        m.is_ok_and(|m| m.is_file() || m.is_symlink())
    };
    is("") || is("/package.json") || is("/__main__.py")
}

// ------------------------------------------------------ control groups ----

/// The number of the container in the path of a control group. Docker, Podman
/// and Kubernetes all use 64 hexadecimal digits.
fn container_id(group: &str) -> Option<&str> {
    group.split(['/', '\n']).find_map(|part| {
        let part = part.strip_suffix(".scope").unwrap_or(part);
        let from = part.len().checked_sub(64)?;
        let id = part.get(from..)?;
        let fits = id.bytes().all(|c| c.is_ascii_hexdigit());
        (fits && !part.contains("conmon")).then_some(id)
    })
}

/// The name of an LXC container, which is part of the path.
fn lxc_name(group: &str) -> Option<&str> {
    let mut parts = group.split(['/', '\n']);
    parts.find_map(|p| p.strip_prefix("lxc.payload."))
}

/// `\x2d` stands for a dash in the names of units.
fn unescape(s: &str) -> String {
    s.replace("\\x2d", "-").replace("\\x20", " ")
}

/// The service or app that a control group stands for, and whether it is a
/// service, so that all of its processes are one thing.
fn unit_name(group: &str) -> Option<(String, bool)> {
    let last = group
        .split('/')
        .rev()
        .find(|p| (p.ends_with(".service") || p.ends_with(".scope")) && !p.starts_with("user@"))?;
    if last == "init.scope" {
        return Some(("systemd".into(), true));
    }
    let (stem, kind) = last.rsplit_once('.')?;
    let throwaway = ["session-", "run-", "vte-spawn-", "tmux-spawn-"];
    if throwaway.iter().any(|t| stem.starts_with(t)) {
        return None;
    }
    let Some(app) = stem.strip_prefix("app-") else {
        let name = stem.split('@').next().filter(|n| !n.is_empty())?;
        return Some((unescape(name), kind == "service"));
    };
    // app-[launcher-]ID-RANDOM.scope or app-[launcher-]ID[@RANDOM].service
    let app = match app.split_once('@') {
        Some((id, _)) => id,
        None if kind == "scope" => app.rsplit_once('-')?.0,
        None => app,
    };
    let app = ["gnome-", "kde-", "flatpak-", "glib-"]
        .iter()
        .find_map(|l| app.strip_prefix(l))
        .unwrap_or(app);
    let id = unescape(app);
    // org.mozilla.firefox
    let name = match id.rsplit_once('.') {
        Some((before, last)) if before.contains('.') && !last.is_empty() => last,
        _ => &id,
    };
    Some((name.to_ascii_lowercase(), false))
}

/// Paths of control groups by number.
#[derive(Default)]
struct Groups {
    paths: HashMap<u64, String>,
    read: Option<Instant>,
}

impl Groups {
    fn path(&mut self, id: u64) -> Option<&str> {
        let fresh = |t: Instant| t.elapsed() < Duration::from_secs(5);
        if !self.paths.contains_key(&id) && !self.read.is_some_and(fresh) {
            self.read = Some(Instant::now());
            self.paths = walk_groups().unwrap_or_default();
        }
        self.paths.get(&id).map(String::as_str)
    }
}

fn walk_groups() -> Option<HashMap<u64, String>> {
    let mounts = fs::read_to_string("/proc/self/mountinfo").ok()?;
    let root = mounts.lines().find_map(|l| {
        let (before, after) = l.split_once(" - ")?;
        let at = before.split(' ').nth(4)?;
        after.starts_with("cgroup2 ").then(|| PathBuf::from(at))
    })?;
    let mut out = HashMap::new();
    let mut todo = vec![root.clone()];
    while let Some(dir) = todo.pop() {
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            if !e.file_type().is_ok_and(|t| t.is_dir()) || out.len() >= MOST_GROUPS {
                continue;
            }
            let path = e.path();
            if let (Ok(m), Ok(rest)) = (e.metadata(), path.strip_prefix(&root)) {
                out.insert(m.ino(), rest.to_string_lossy().into_owned());
            }
            todo.push(path);
        }
    }
    Some(out)
}

// ------------------------------------------------------ other networks ----

/// Addresses in the network that a process lives in.
pub fn addresses(process: &str) -> Vec<IpAddr> {
    let read = |f| fs::read_to_string(format!("/proc/{process}/net/{f}")).unwrap_or_default();
    parse_addresses(&read("fib_trie"), &read("if_inet6"))
}

fn parse_addresses(trie: &str, six: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut last = None;
    for line in trie.lines().map(str::trim) {
        if let Some(ip) = line.strip_prefix("|-- ") {
            last = ip.parse::<Ipv4Addr>().ok();
        } else if line == "/32 host LOCAL" {
            out.extend(last.map(IpAddr::V4));
        }
    }
    let hex = six.lines().filter_map(|l| l.split_whitespace().next());
    out.extend(hex.filter_map(|h| {
        let ip = u128::from_str_radix(h, 16).ok().map(Ipv6Addr::from)?;
        (!ip.is_unicast_link_local()).then_some(IpAddr::V6(ip))
    }));
    out.retain(|ip| !ip.is_loopback());
    out.sort_unstable();
    out.dedup();
    out
}

/// Whose address is it, among containers and other network namespaces? Each is
/// given by one of its processes.
#[derive(Default)]
struct Spaces {
    of: HashMap<IpAddr, u32>,
    own: HashSet<IpAddr>,
    read: Option<Instant>,
}

impl Spaces {
    fn who(&mut self, ip: IpAddr) -> Option<u32> {
        let known = |s: &Self| s.of.get(&ip).copied();
        // It may have gone, and another have the address now.
        if let Some(pid) = known(self) {
            if fs::exists(format!("/proc/{pid}")).unwrap_or(false) {
                return Some(pid);
            }
        }
        let fresh = |t: Instant| t.elapsed() < Duration::from_secs(1);
        if self.own.contains(&ip) || self.read.is_some_and(fresh) {
            return None;
        }
        self.look();
        known(self)
    }

    fn look(&mut self) {
        let own = link("/proc/self/ns/net");
        self.own = addresses("self").into_iter().collect();
        self.of.clear();
        let mut seen = HashSet::new();
        for pid in processes() {
            let Some(space) = link(format!("/proc/{pid}/ns/net")) else {
                continue;
            };
            if Some(&space) != own.as_ref() && seen.len() < MOST_SPACES && seen.insert(space) {
                for ip in addresses(&pid.to_string()) {
                    if !self.own.contains(&ip) {
                        self.of.insert(ip, pid);
                    }
                }
            }
        }
        self.read = Some(Instant::now());
    }
}

// ------------------------------------------------------ all of it together ----

/// A socket whose program is wanted.
#[derive(Clone, Copy)]
struct Seen {
    key: Key,
    link: i32,
    inside: Option<End>,
    socket: Option<Socket>,
}

pub struct Owners {
    diag: Option<Diag>,
    pub sight: Sight,
    /// All processes, and since when we know them. `None`: from the start.
    seen: HashMap<u32, Option<Instant>>,
    recent: VecDeque<u32>,
    /// Sockets to look for among all processes, once there is time.
    later: Vec<Seen>,
    /// When all processes may be looked at again.
    not_before: Instant,
    groups: Groups,
    /// What to call them, by number, and when that was looked up.
    containers: HashMap<String, (Option<String>, Instant)>,
    spaces: Spaces,
    wireguard: bool,
}

impl Owners {
    /// To be called on the thread that will ask.
    pub fn new() -> Owners {
        let sight = sight();
        Owners {
            diag: Diag::open().ok().and_then(tested),
            sight,
            seen: processes().into_iter().map(|p| (p, None)).collect(),
            later: Vec::new(),
            // netpulse itself is one of them: it asks for names.
            recent: VecDeque::from([std::process::id()]),
            not_before: Instant::now(),
            groups: Groups::default(),
            containers: HashMap::new(),
            spaces: Spaces::default(),
            wireguard: false,
        }
    }

    /// How netpulse itself is called here.
    pub fn own(&mut self) -> Option<Arc<Program>> {
        self.program(std::process::id())
    }

    /// Answers what can be answered fast. The rest is left for `finish`.
    pub fn resolve(&mut self, asks: Vec<Ask>) -> Vec<Answer> {
        let mut out = Vec::new();
        // First the sockets, all of them: they may be gone in a moment.
        let mut found: Vec<Seen> = Vec::new();
        let mut tunnels = Vec::new();
        let mut done = HashSet::new();
        for a in asks {
            match a {
                Ask::Socket { key, link, inside } => {
                    if done.insert((key, inside)) {
                        let socket = self.socket(&key, link);
                        found.push(Seen {
                            key,
                            link,
                            inside,
                            socket,
                        });
                    }
                }
                Ask::Tunnel {
                    link,
                    name,
                    wireguard,
                } => tunnels.push((link, name, wireguard)),
            }
        }
        let programs = self.programs(&found, false);
        for s in found {
            match (s.socket, programs.get(&s.socket.map_or(0, |s| s.inode))) {
                (_, Some(p)) => out.push(Answer::Socket(s.key, Found::Program(p.clone()))),
                (Some(_), None) => self.later.push(s),
                (None, None) => {
                    let who = self.elsewhere(&s.key, s.inside);
                    out.push(Answer::Socket(s.key, who));
                }
            }
        }
        for (link, name, wireguard) in tunnels {
            let p = self.tunnel(&name, wireguard);
            out.extend(p.map(|p| Answer::Tunnel(link, p)));
        }
        out
    }

    /// How long to wait before `finish`, if there is anything to finish.
    pub fn unfinished(&self) -> Option<Duration> {
        let wait = self.not_before.saturating_duration_since(Instant::now());
        (!self.later.is_empty()).then_some(wait)
    }

    /// Looks at all processes for the sockets that nobody new or recent has.
    pub fn finish(&mut self) -> Vec<Answer> {
        let mut later = std::mem::take(&mut self.later);
        // Those that were closed meanwhile are not worth the effort.
        later.retain(|s| self.socket(&s.key, s.link) == s.socket);
        let programs = self.programs(&later, true);
        let answer = |s: Seen| {
            let Some(socket) = s.socket else {
                return Answer::Socket(s.key, Found::Nobody);
            };
            let found = match programs.get(&socket.inode) {
                Some(p) => Found::Program(p.clone()),
                None => self.without_process(&s.key, s.link, socket),
            };
            Answer::Socket(s.key, found)
        };
        later.into_iter().map(answer).collect()
    }

    /// The open socket behind a connection.
    fn socket(&mut self, key: &Key, link: i32) -> Option<Socket> {
        let Key {
            proto,
            local,
            remote,
        } = *key;
        let Some(diag) = &mut self.diag else {
            let inode = in_tables("self", proto, local, remote)?;
            return Some(Socket { inode, group: 0 });
        };
        let s = diag.find(proto, local, remote, link).ok()??;
        if s.inode != 0 {
            return Some(s);
        }
        // Closed, or not accepted yet. If somebody listens there, it is theirs.
        let nowhere = match local.0 {
            IpAddr::V4(_) => NOWHERE,
            IpAddr::V6(_) => (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let l = diag.find(proto, local, nowhere, link).ok()??;
        (l.inode != 0).then_some(l)
    }

    /// The programs that have these sockets, by inode. Asks only the likely
    /// processes, or all of them.
    fn programs(&mut self, sockets: &[Seen], all: bool) -> HashMap<u64, Arc<Program>> {
        let wanted = sockets.iter().filter_map(|s| Some(s.socket?.inode));
        let mut out = HashMap::new();
        let mut names: HashMap<u32, Option<Arc<Program>>> = HashMap::new();
        for (inode, pid) in self.holders(wanted.filter(|i| *i != 0).collect(), all) {
            let mut name = |me: &mut Self, pid| {
                let p = names.entry(pid).or_insert_with(|| me.program(pid));
                p.clone()
            };
            // At once, before it ends. Then see whose child it is.
            let first = name(self, pid);
            let old = eldest(pid, inode);
            let program = if old == pid {
                first
            } else {
                name(self, old).or(first)
            };
            out.extend(program.map(|p| (inode, p)));
            self.recent.retain(|p| *p != old);
            self.recent.push_front(old);
            self.recent.truncate(RECENT);
        }
        out
    }

    /// Which process has which socket.
    fn holders(&mut self, mut wanted: HashSet<u64>, all: bool) -> Vec<(u64, u32)> {
        let mut out = Vec::new();
        if wanted.is_empty() {
            return out;
        }
        let everybody = processes();
        let now = Instant::now();
        self.seen = everybody
            .iter()
            .map(|p| (*p, self.seen.get(p).copied().unwrap_or(Some(now))))
            .collect();
        let young = |p: &&u32| self.seen[p].is_some_and(|t| now - t < YOUNG);
        let likely = everybody.iter().filter(young).chain(&self.recent);
        let rest = everybody.iter().filter(|_| all);
        let mut asked: HashSet<u32> = HashSet::new();
        for pid in likely.chain(rest) {
            if wanted.is_empty() {
                break;
            }
            if asked.insert(*pid) {
                out.extend(
                    sockets(*pid)
                        .filter(|i| wanted.remove(i))
                        .map(|i| (i, *pid)),
                );
            }
        }
        if all {
            let cost = (now.elapsed() * SHARE).max(Duration::from_millis(50));
            self.not_before = Instant::now() + cost.min(Duration::from_secs(5));
        }
        out
    }

    /// There is a socket, but no process we can see has it.
    fn without_process(&mut self, key: &Key, link: i32, s: Socket) -> Found {
        if self.sight == Sight::All {
            // Still there although nobody has it: the kernel's own.
            if self.socket(key, link) == Some(s) {
                return named(kernel_name(key, self.wireguard), None);
            }
            // The process was faster than us. Its service still says enough.
            let unit = self.groups.path(s.group).and_then(unit_name);
            return match unit {
                Some((name, true)) => named(name, None),
                _ => Found::Nobody,
            };
        }
        let Some(group) = self.groups.path(s.group).map(str::to_string) else {
            return Found::Unclear;
        };
        if let Some(name) = self.container(&group) {
            return named(name, None);
        }
        match unit_name(&group) {
            Some((name, _)) => named(name, None),
            None => Found::Unclear,
        }
    }

    /// No socket of this machine: perhaps a container's.
    fn elsewhere(&mut self, key: &Key, inside: Option<End>) -> Found {
        let local = inside.unwrap_or(key.local);
        let Some(pid) = self.spaces.who(local.0) else {
            return Found::Nobody;
        };
        let group = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        if let Some(name) = self.container(&group) {
            return named(name, None);
        }
        let Some(inode) = in_tables(&pid.to_string(), key.proto, local, key.remote) else {
            return Found::Nobody;
        };
        let socket = Seen {
            key: *key,
            link: 0,
            inside,
            socket: Some(Socket { inode, group: 0 }),
        };
        let all = Instant::now() >= self.not_before;
        let program = self.programs(&[socket], all).remove(&inode);
        program.map_or(Found::Unclear, Found::Program)
    }

    fn program(&mut self, pid: u32) -> Option<Arc<Program>> {
        let text = |f: &str| fs::read_to_string(format!("/proc/{pid}/{f}")).unwrap_or_default();
        let comm = text("comm");
        let comm = comm.trim_end();
        if comm.is_empty() {
            return None;
        }
        let exe = link(format!("/proc/{pid}/exe"));
        let main = self.main_process(pid, exe.as_deref());
        let (args, cwd) = (arguments(main), link(format!("/proc/{main}/cwd")));
        let exists = |f: &str| sees_file(main, f);
        let (mut name, path, says_much) =
            describe(exe.as_deref(), comm, &args, cwd.as_deref(), exists);

        let group = text("cgroup");
        if let Some(name) = self.container(&group) {
            return program(name, None);
        } else if !says_much {
            // `python -c ...` as a service: the service has a better name.
            if let Some((unit, true)) = group.lines().find_map(unit_name) {
                name = unit;
            }
        }
        program(name, path)
    }

    /// Electron and browsers do their networking in a helper process, whose
    /// arguments do not tell which app it belongs to.
    fn main_process(&self, mut pid: u32, exe: Option<&str>) -> u32 {
        if exe.is_none_or(|e| interpreter(base(e)) != Some("electron")) {
            return pid;
        }
        for _ in 0..4 {
            if !arguments(pid).iter().any(|a| a.starts_with("--type=")) {
                break;
            }
            match parent(pid).filter(|p| link(format!("/proc/{p}/exe")).as_deref() == exe) {
                Some(p) => pid = p,
                None => break,
            }
        }
        pid
    }

    /// What to call the container that this control group belongs to, if any. All
    /// of its processes are one row.
    fn container(&mut self, group: &str) -> Option<String> {
        if let Some(name) = lxc_name(group) {
            return Some(format!("{name} (container)"));
        }
        let id = container_id(group)?;
        let fresh = |t: Instant| t.elapsed() < Duration::from_secs(60);
        if let Some((name, t)) = self.containers.get(id) {
            if name.is_some() || fresh(*t) {
                return Some(name.clone().unwrap_or_else(|| "container".into()));
            }
        }
        // Without its name, by what runs in it: the number changes whenever the
        // container is made anew, and then nothing would add up.
        let name = docker_name(id).or_else(|| main_program(id));
        let name = name.map(|n| format!("{n} (container)"));
        if self.containers.len() >= MOST_CONTAINERS {
            self.containers.clear();
        }
        self.containers
            .insert(id.into(), (name.clone(), Instant::now()));
        Some(name.unwrap_or_else(|| "container".into()))
    }

    fn tunnel(&mut self, name: &str, wireguard: bool) -> Option<Arc<Program>> {
        if self.sight != Sight::All {
            return None;
        }
        if wireguard {
            self.wireguard = true;
            return program("WireGuard".into(), None);
        }
        let ours = link("/proc/self/ns/net");
        let line = format!("iff:\t{name}");
        let holds = |pid: &u32| {
            open_files(*pid)
                .filter(|(_, to)| to == "/dev/net/tun")
                .any(|(fd, _)| {
                    let n = fd.file_name().map(|n| n.to_string_lossy().into_owned());
                    let info = format!("/proc/{pid}/fdinfo/{}", n.unwrap_or_default());
                    fs::read_to_string(info).is_ok_and(|t| t.lines().any(|l| l == line))
                })
                && link(format!("/proc/{pid}/ns/net")) == ours
        };
        let pid = processes().into_iter().find(holds)?;
        self.program(pid)
    }
}

/// Checks that asking works, for both protocols: the kernel may lack a part.
fn tested(mut d: Diag) -> Option<Diag> {
    let tcp = TcpListener::bind("127.0.0.1:0").ok()?;
    let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
    let mut works = |proto, at: io::Result<std::net::SocketAddr>| {
        let at = at.ok()?;
        d.find(proto, (at.ip(), at.port()), NOWHERE, 1).ok()?
    };
    works(TCP, tcp.local_addr())?;
    works(UDP, udp.local_addr())?;
    Some(d)
}

/// A child can have the sockets of its parent without using them.
fn eldest(mut pid: u32, inode: u64) -> u32 {
    for _ in 0..5 {
        match parent(pid).filter(|p| *p > 1 && sockets(*p).any(|i| i == inode)) {
            Some(p) => pid = p,
            None => break,
        }
    }
    pid
}

/// The name of a Docker container, if we may read what Docker keeps about it.
/// Seen from a container of our own, that is behind the first process.
fn docker_name(id: &str) -> Option<String> {
    let read = |root: &str| {
        let file = format!("{root}/var/lib/docker/containers/{id}/config.v2.json");
        name_in_config(&fs::read(file).ok()?)
    };
    read("").or_else(|| read("/proc/1/root"))
}

/// Only names are taken from this file. It holds passwords, too.
fn name_in_config(json: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct File {
        #[serde(rename = "Name")]
        name: String,
        #[serde(rename = "Config", default)]
        config: Config,
    }
    #[derive(Deserialize, Default)]
    struct Config {
        #[serde(rename = "Labels", default)]
        labels: Option<HashMap<String, String>>,
    }
    let file: File = serde_json::from_slice(json).ok()?;
    let own = file.name.trim_start_matches('/');
    let labels = file.config.labels.unwrap_or_default();
    let label = |l: &str| labels.get(&format!("com.docker.compose.{l}"));
    // Compose numbers its containers: web-1, web-2, web-run-3f2a9c. A name that
    // was chosen by hand stays.
    let service = match (label("project"), label("service")) {
        (Some(p), Some(s)) => Some(format!("{p}-{s}")),
        _ => None,
    };
    let service = service.filter(|s| own.replace('_', "-").starts_with(&s.replace('_', "-")));
    clean_text(service.as_deref().unwrap_or(own), LONGEST_NAME)
}

/// The oldest process of a container, apart from those that only start others.
fn main_program(id: &str) -> Option<String> {
    let mut first = None;
    for pid in processes().into_iter().rev() {
        let text = |f: &str| fs::read_to_string(format!("/proc/{pid}/{f}")).unwrap_or_default();
        if container_id(&text("cgroup")) != Some(id) {
            continue;
        }
        let exe = link(format!("/proc/{pid}/exe"));
        let (name, ..) = describe(
            exe.as_deref(),
            text("comm").trim_end(),
            &arguments(pid),
            link(format!("/proc/{pid}/cwd")).as_deref(),
            |f| sees_file(pid, f),
        );
        const STARTERS: [&str; 7] = [
            "tini",
            "dumb-init",
            "docker-init",
            "catatonit",
            "s6-svscan",
            "sh",
            "bash",
        ];
        if !STARTERS.contains(&name.as_str()) {
            return Some(name);
        }
        first = first.or(Some(name));
    }
    first
}

fn kernel_name(key: &Key, wireguard: bool) -> String {
    match (key.proto, key.remote.1) {
        (_, 2049) => "NFS",
        (_, 445) => "SMB",
        (UDP, _) if wireguard => "WireGuard",
        _ => "kernel",
    }
    .into()
}

fn program(name: String, path: Option<String>) -> Option<Arc<Program>> {
    Some(Arc::new(Program {
        name: clean_text(&name, LONGEST_NAME)?,
        path: path.and_then(|p| clean_text(&p, 1024)),
    }))
}

fn named(name: String, path: Option<String>) -> Found {
    program(name, path).map_or(Found::Unclear, Found::Program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    fn show(exe: &str, comm: &str, args: &str) -> String {
        let args: Vec<String> = args.split('|').map(String::from).collect();
        let exe = Some(exe).filter(|e| !e.is_empty());
        describe(exe, comm, &args, Some("/home/me/weather"), |_| true).0
    }

    #[test]
    fn programs_are_called_what_people_call_them() {
        for (exe, comm, args, name) in [
            (
                "/usr/lib/firefox/firefox",
                "firefox",
                "/usr/lib/firefox/firefox",
                "firefox",
            ),
            ("/usr/bin/curl (deleted)", "curl", "curl|x", "curl"),
            (
                "/home/me/.local/share/tool/versions/2.1.3",
                "tool",
                "tool",
                "tool",
            ),
            (
                "",
                "NetworkManager",
                "/usr/bin/NetworkManager|-n",
                "NetworkManager",
            ),
            (
                "",
                "systemd-timesyn",
                "/usr/lib/systemd/systemd-timesyncd",
                "systemd-timesyncd",
            ),
            (
                "/usr/bin/python3.13",
                "python3",
                "python3|/usr/bin/yt-dlp|url",
                "yt-dlp",
            ),
            (
                "/usr/bin/python3.13",
                "python3",
                "python3|-u|-X|dev|sync.py",
                "sync.py",
            ),
            (
                "/usr/bin/python3.13",
                "python3",
                "python3|main.py",
                "weather/main.py",
            ),
            (
                "/usr/bin/python3.13",
                "python3",
                "python3|-m|http.server|80",
                "http.server",
            ),
            (
                "/usr/bin/python3.13",
                "python3",
                "python3|-c|import x",
                "python3.13",
            ),
            ("/usr/bin/python3.13", "python3", "python3", "python3.13"),
            (
                "",
                "postgres",
                "postgres: me shop 10.0.0.9(4242)",
                "postgres",
            ),
            (
                "",
                "a-long-name-tha",
                "a-long-name-that says=secret",
                "a-long-name-tha",
            ),
            (
                "/usr/bin/node",
                "node",
                "node|-r|x.js|/srv/bot/dist/index.js",
                "bot/index.js",
            ),
            (
                "/usr/bin/node",
                "npm install",
                "node|/usr/lib/node_modules/npm/bin/npm-cli.js",
                "npm-cli.js",
            ),
            (
                "/usr/lib/jvm/java-21/bin/java",
                "java",
                "java|-Xmx4G|-cp|a.jar|net.minecraft.client.main.Main|--x",
                "net.minecraft.client.main.Main",
            ),
            (
                "/usr/lib/jvm/java-21/bin/java",
                "java",
                "java|-jar|/opt/mc/paper-1.21.jar|nogui",
                "paper-1.21.jar",
            ),
            (
                "/usr/lib/electron37/electron",
                "electron",
                "/usr/lib/electron37/electron|/usr/lib/obsidian/app.asar",
                "obsidian",
            ),
            (
                "/usr/lib/electron37/electron",
                "electron",
                "electron|--no-sandbox|/usr/lib/code/code.mjs",
                "code",
            ),
            (
                "/usr/bin/bash",
                "backup.sh",
                "/bin/bash|/usr/local/bin/backup.sh",
                "backup.sh",
            ),
            (
                "/opt/proton/bin/wine64-preloader",
                "hl2.exe",
                "C:\\Games\\HL2\\hl2.exe|-game",
                "hl2.exe",
            ),
            (
                "/usr/bin/bun",
                "bun",
                "bun|run|/srv/api/server.ts",
                "api/server.ts",
            ),
        ] {
            assert_eq!(show(exe, comm, args), name, "{args}");
        }
    }

    #[test]
    fn units_and_containers() {
        let id = "3f2a9c1b2d4e".repeat(6)[..64].to_string();
        for (group, name) in [
            ("/system.slice/sshd.service", Some(("sshd", true))),
            (
                "/system.slice/system-openvpn.slice/openvpn@home.service",
                Some(("openvpn", true)),
            ),
            (
                "/system.slice/systemd\\x2dfoo.service",
                Some(("systemd-foo", true)),
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox@0a1b.service",
                Some(("firefox", false)),
            ),
            (
                "/user.slice/user@1000.service/app.slice/app-org.kde.konsole-4242.scope",
                Some(("konsole", false)),
            ),
            (
                "/user.slice/app.slice/app-flatpak-com.google.Chrome-99.scope",
                Some(("chrome", false)),
            ),
            ("/user.slice/user-1000.slice/session-2.scope", None),
            ("/user.slice/user-1000.slice/user@1000.service", None),
            ("/init.scope", Some(("systemd", true))),
            ("/", None),
        ] {
            let got = unit_name(group);
            assert_eq!(got.as_ref().map(|(n, s)| (n.as_str(), *s)), name, "{group}");
        }
        for path in [
            format!("0::/system.slice/docker-{id}.scope"),
            format!("0::/machine.slice/libpod-{id}.scope/container"),
            format!("3:cpu:/docker/{id}"),
            format!("0::/../../kubepods.slice/cri-containerd-{id}.scope"),
        ] {
            assert_eq!(container_id(&path), Some(id.as_str()), "{path}");
        }
        assert_eq!(container_id(&format!("/libpod-conmon-{id}.scope")), None);
        assert_eq!(container_id("/system.slice/sshd.service"), None);
        assert_eq!(lxc_name("0::/lxc.payload.web/system.slice"), Some("web"));
    }

    #[test]
    fn containers_keep_their_name_when_made_anew() {
        let config = |name: &str, labels: &str| {
            let json =
                format!(r#"{{"Name":"{name}","Config":{{"Env":["A=b"],"Labels":{labels}}}}}"#);
            name_in_config(json.as_bytes())
        };
        let compose = r#"{"com.docker.compose.project":"home","com.docker.compose.service":"web"}"#;
        for (name, labels, shown) in [
            ("/home-web-1", compose, "home-web"),
            ("/home_web_2", compose, "home-web"),
            ("/home-web-run-3f2a9c", compose, "home-web"),
            ("/chosen", compose, "chosen"),
            ("/jolly_banach", "{}", "jolly_banach"),
            ("/plain", "null", "plain"),
        ] {
            assert_eq!(config(name, labels).as_deref(), Some(shown), "{name}");
        }
        assert_eq!(
            name_in_config(br#"{"Name":"/old"}"#).as_deref(),
            Some("old")
        );
        assert_eq!(name_in_config(b"{}"), None);
    }

    #[test]
    fn tables_and_addresses_of_the_kernel() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(as_in_table((ip("127.0.0.1"), 8080)), "0100007F:1F90");
        let table = "  sl  local_address rem_address   st\n\
            0: 00000000:0016 00000000:0000 0A 0:0 00:0 0 0 0 11 1\n\
            1: 0501A8C0:0016 0901A8C0:C001 01 0:0 00:0 0 0 0 12 1\n\
            2: 0501A8C0:0016 0901A8C0:C002 06 0:0 00:0 0 0 0 0 1\n";
        let at = |remote: &str, port| in_table(table, (ip("192.168.1.5"), 22), (ip(remote), port));
        assert_eq!(at("192.168.1.9", 0xc001), Some(12));
        assert_eq!(at("192.168.1.9", 0xc002), None);
        assert_eq!(at("192.168.1.8", 1), Some(11));
        assert_eq!(
            in_table(table, (ip("1.1.1.1"), 23), (ip("1.1.1.1"), 1)),
            None
        );

        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n\
            Local:\n     |-- 127.0.0.1\n        /32 host LOCAL\n     |-- 172.17.0.2\n        /32 host LOCAL\n\
            |-- 172.17.255.255\n        /32 link BROADCAST\n";
        let six = "fd000000000000000000000000000002 02 40 00 80 eth0\n\
            fe800000000000000000000000000002 02 40 20 80 eth0\n";
        assert_eq!(
            parse_addresses(trie, six),
            [ip("172.17.0.2"), ip("fd00::2")]
        );
    }

    #[test]
    fn answers_of_the_kernel_are_read_with_care() {
        assert!(reply(&[]).is_err());
        let mut b = vec![0; 88];
        b[4] = 20;
        b[84] = 77;
        assert_eq!(
            reply(&b).unwrap(),
            Some(Socket {
                inode: 77,
                group: 0
            })
        );
        b.extend([12, 0, 21, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            reply(&b).unwrap(),
            Some(Socket {
                inode: 77,
                group: 9
            })
        );
        b[88] = 200;
        assert_eq!(reply(&b).unwrap().unwrap().group, 0);
        assert!(reply(&b[..50]).is_err());
        let mut e = vec![0; 20];
        e[4] = 2;
        e[16..].copy_from_slice(&(-libc::ENOENT).to_ne_bytes());
        assert_eq!(reply(&e).unwrap(), None);
    }

    fn all(o: &mut Owners, asks: Vec<Ask>) -> Vec<Answer> {
        let mut a = o.resolve(asks);
        a.extend(o.finish());
        a
    }

    /// Finds this very test, over TCP and UDP, both families, as client and server.
    #[test]
    fn finds_who_holds_a_connection() {
        let me = std::env::current_exe().unwrap();
        let me = me.file_name().unwrap().to_str().unwrap().to_string();
        let mut o = Owners::new();
        assert!(o.diag.is_some());
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(server) = TcpListener::bind(at) else {
                continue; // no IPv6 here
            };
            let client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
            let (accepted, _) = server.accept().unwrap();
            let udp = UdpSocket::bind(at).unwrap();
            let end = |a: io::Result<std::net::SocketAddr>| a.map(|a| (a.ip(), a.port())).unwrap();
            let key = |proto, local, remote| Key {
                proto,
                local,
                remote,
            };
            let (c, s) = (end(client.local_addr()), end(accepted.local_addr()));
            let keys = [
                key(TCP, c, s),
                key(TCP, s, c),
                key(UDP, end(udp.local_addr()), (c.0, 9)),
            ];
            for by_table in [false, true] {
                let saved = if by_table { o.diag.take() } else { None };
                let asks = keys.iter().map(|k| Ask::Socket {
                    key: *k,
                    link: 1,
                    inside: None,
                });
                for a in all(&mut o, asks.collect()) {
                    let Answer::Socket(k, Found::Program(p)) = a else {
                        panic!("not found");
                    };
                    assert_eq!(p.name, me[..me.len().min(LONGEST_NAME)], "{k:?}");
                }
                if by_table {
                    o.diag = saved;
                }
            }
            drop(accepted);
            // Closed at this end: it counts for whoever listens.
            let a = all(
                &mut o,
                vec![Ask::Socket {
                    key: keys[1],
                    link: 1,
                    inside: None,
                }],
            );
            assert!(matches!(&a[..], [Answer::Socket(_, Found::Program(_))]));
        }
    }

    #[test]
    fn nobody_is_there() {
        let key = Key {
            proto: TCP,
            local: ("127.0.0.1".parse().unwrap(), 1),
            remote: ("127.0.0.1".parse().unwrap(), 2),
        };
        let ask = Ask::Socket {
            key,
            link: 1,
            inside: None,
        };
        let a = all(&mut Owners::new(), vec![ask]);
        assert!(matches!(&a[..], [Answer::Socket(_, Found::Nobody)]));
    }
}
