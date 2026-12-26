//! Sees every IP packet that crosses this machine's network cards: how long it
//! is and between whom. The kernel copies only the headers into a ring shared
//! with us, so this costs little on a fast line. The whole packet is copied for
//! two kinds, DNS and the start of a TLS connection, because they say which
//! name a program asked for.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use libc::{
    sock_filter, sockaddr_ll, tpacket3_hdr, tpacket_block_desc, tpacket_hdr_v1, tpacket_req3,
};

use crate::netif;

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMPV6: u8 = 58;

const ETH_IPV4: u16 = 0x0800;
const ETH_IPV6: u16 = 0x86dd;
const ETH_VLAN: u16 = 0x8100;
const ETH_QINQ: u16 = 0x88a8;
const ETH_PPPOE: u16 = 0x8864;

// The ring: 4 MB hold more than 20 000 packets.
const BLOCK: usize = 256 << 10;
const BLOCKS: usize = 16;
/// A block that is not full is handed over after this long.
const HAND_OVER_MS: u32 = 40;
/// Enough for the longest usual headers: IPv6 with an extension, then TCP.
const HEADERS: u32 = 96;
const WHOLE: u32 = 1600;
/// More interfaces than this do not fit the jumps of the filter.
const MOST_LINKS: usize = 128;

// ---------------------------------------------------------- interfaces ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Every packet here is counted, once.
    Card,
    /// Packets that cross a card again, wrapped up by a VPN.
    Tunnel { wireguard: bool },
    /// A virtual interface that was asked for by name. Only what this machine
    /// itself sends and gets here counts: what it passes on crosses a card too.
    Side,
    /// Containers and the like. What they send crosses a card as well, where it
    /// has our address; here one can see whose it really is.
    Inside,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Link {
    pub index: i32,
    pub name: String,
    pub mtu: usize,
    pub role: Role,
    /// Port of a bridge: packets for virtual machines count as well.
    pub bridged: bool,
}

/// All interfaces there are, in order.
pub fn link_names() -> Vec<String> {
    let names = fs::read_dir("/sys/class/net").into_iter().flatten();
    let mut names: Vec<String> = names
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// The interfaces to look at. Bridges, bonds and VLANs on top of a card carry
/// what the card carries, so they are left out. `named`: those that were asked for.
pub fn links(named: &[String]) -> Vec<Link> {
    let names = link_names();
    let mut all: Vec<Link> = names.iter().filter_map(|n| link(n)).collect();
    if !all.iter().any(|l| l.role == Role::Card) {
        promote(&mut all, &default_routes());
    }
    for l in all.iter_mut().filter(|l| named.contains(&l.name)) {
        if l.role == Role::Inside {
            l.role = Role::Side;
        }
    }
    // Cards first, in case there are too many.
    all.sort_by_key(|l| matches!(l.role, Role::Inside));
    all.truncate(MOST_LINKS);
    all
}

fn link(name: &str) -> Option<Link> {
    let dir = Path::new("/sys/class/net").join(name);
    let text = |f: &str| fs::read_to_string(dir.join(f)).ok();
    let number = |f: &str| text(f)?.trim().parse::<i64>().ok();
    if number("type")? == i64::from(libc::ARPHRD_LOOPBACK) {
        return None;
    }
    let tun = text("tun_flags")
        .and_then(|t| i32::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|f| f & libc::IFF_TUN != 0);
    let wireguard = text("uevent").is_some_and(|t| t.lines().any(|l| l == "DEVTYPE=wireguard"));
    let role = if netif::is_hardware(name) {
        Role::Card
    } else if tun || wireguard {
        Role::Tunnel { wireguard }
    } else if dir.join("master").exists() || netif::reaches_hardware(name) {
        return None;
    } else {
        Role::Inside
    };
    Some(Link {
        index: number("ifindex")? as i32,
        name: name.into(),
        mtu: number("mtu")?.clamp(576, 1 << 20) as usize,
        role,
        bridged: dir.join("brport").exists(),
    })
}

/// Without a card, as in a container, the way out counts, and without a way out
/// everything that is not a bridge.
fn promote(all: &mut [Link], ways_out: &HashSet<String>) {
    let mut found = false;
    for l in all.iter_mut().filter(|l| ways_out.contains(&l.name)) {
        l.role = Role::Card;
        found = true;
    }
    if !found {
        let bridge = |l: &Link| Path::new("/sys/class/net").join(&l.name).join("bridge");
        for l in all.iter_mut() {
            if l.role == Role::Inside && !bridge(l).exists() {
                l.role = Role::Card;
            }
        }
    }
}

/// Interfaces with a default route.
fn default_routes() -> HashSet<String> {
    let read = |p: &str| fs::read_to_string(p).unwrap_or_default();
    parse_default_routes(&read("/proc/net/route"), &read("/proc/net/ipv6_route"))
}

fn parse_default_routes(v4: &str, v6: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in v4.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" {
            out.insert(f[0].to_string());
        }
    }
    for line in v6.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() == 10 && f[1] == "00" && f[0].bytes().all(|b| b == b'0') && f[9] != "lo" {
            out.insert(f[9].to_string());
        }
    }
    out
}

// -------------------------------------------------------------- filter ----

/// Writes programs for the kernel's packet filter. Jumps go forward, to labels
/// that are placed later.
#[derive(Default)]
struct Asm {
    code: Vec<sock_filter>,
    jumps: Vec<(usize, Label, Label)>,
    labels: Vec<usize>,
}

type Label = usize;
/// The next instruction.
const NEXT: Label = usize::MAX;

const LD_W: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
const LD_H: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_ABS;
const LD_B: u32 = libc::BPF_LD | libc::BPF_B | libc::BPF_ABS;
/// The same, counted from X.
const LDX_H: u32 = libc::BPF_LD | libc::BPF_H | libc::BPF_IND;
const LDX_B: u32 = libc::BPF_LD | libc::BPF_B | libc::BPF_IND;
const LD_LEN: u32 = libc::BPF_LD | libc::BPF_W | libc::BPF_LEN;
const AD_PROTOCOL: u32 = (libc::SKF_AD_OFF + libc::SKF_AD_PROTOCOL) as u32;
const AD_PKTTYPE: u32 = (libc::SKF_AD_OFF + libc::SKF_AD_PKTTYPE) as u32;
const AD_IFINDEX: u32 = (libc::SKF_AD_OFF + libc::SKF_AD_IFINDEX) as u32;

impl Asm {
    fn op(&mut self, code: u32, k: u32) {
        self.code.push(sock_filter {
            code: code as u16,
            jt: 0,
            jf: 0,
            k,
        });
    }

    fn label(&mut self) -> Label {
        self.labels.push(0);
        self.labels.len() - 1
    }

    fn place(&mut self, l: Label) {
        self.labels[l] = self.code.len();
    }

    fn jump(&mut self, test: u32, k: u32, yes: Label, no: Label) {
        self.jumps.push((self.code.len(), yes, no));
        self.op(libc::BPF_JMP | test, k);
    }

    fn is(&mut self, k: u32, yes: Label) {
        self.jump(libc::BPF_JEQ | libc::BPF_K, k, yes, NEXT);
    }

    fn take(&mut self, bytes: u32) {
        self.op(libc::BPF_RET | libc::BPF_K, bytes);
    }

    fn finish(mut self) -> Vec<sock_filter> {
        for (at, yes, no) in self.jumps {
            let way = |l: Label| match l {
                NEXT => 0,
                l => (self.labels[l] - at - 1) as u8,
            };
            self.code[at].jt = way(yes);
            self.code[at].jf = way(no);
        }
        self.code
    }

    /// Only packets of these interfaces go on.
    fn only(&mut self, indexes: &[i32]) {
        let ours = self.label();
        self.op(LD_W, AD_IFINDEX);
        for i in indexes.iter().take(MOST_LINKS) {
            self.is(*i as u32, ours);
        }
        self.take(0);
        self.place(ours);
    }

    /// Goes to `tcp` or `udp` with X at that header, or on to the next
    /// instruction for any other IP packet. Drops what is not IP.
    fn transport(&mut self, tcp: Label, udp: Label) {
        let (v4, v6, other) = (self.label(), self.label(), self.label());
        self.op(LD_W, AD_PROTOCOL);
        self.is(ETH_IPV4.into(), v4);
        self.is(ETH_IPV6.into(), v6);
        for p in [ETH_VLAN, ETH_QINQ, ETH_PPPOE] {
            self.is(p.into(), other);
        }
        self.take(0);
        self.place(v4);
        // Only the first piece of a packet in pieces has ports.
        self.op(LD_H, 6);
        self.jump(libc::BPF_JSET | libc::BPF_K, 0x1fff, other, NEXT);
        self.op(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0);
        self.op(LD_B, 9);
        self.is(TCP.into(), tcp);
        self.jump(libc::BPF_JEQ | libc::BPF_K, UDP.into(), udp, other);
        self.place(v6);
        self.op(libc::BPF_LDX | libc::BPF_W | libc::BPF_IMM, 40);
        self.op(LD_B, 6);
        self.is(TCP.into(), tcp);
        self.is(UDP.into(), udp);
        self.place(other);
    }

    /// Goes on if there is data at X + `skip`, with that byte in A.
    fn first_byte(&mut self, skip: u32, none: Label) {
        let some = self.label();
        self.op(LD_LEN, 0);
        // A read past the end would drop the packet.
        self.op(libc::BPF_ALU | libc::BPF_SUB | libc::BPF_X, 0);
        self.jump(libc::BPF_JGT | libc::BPF_K, skip, some, none);
        self.place(some);
        self.op(LDX_B, skip);
    }
}

/// Everything that is IP, as headers. All of it for DNS and for what may be
/// part of a TLS greeting: that begins with 0x16, and its last packet is pushed.
fn everything(indexes: &[i32]) -> Vec<sock_filter> {
    let mut a = Asm::default();
    let (tcp, udp, https) = (a.label(), a.label(), a.label());
    let (out, headers, whole) = (a.label(), a.label(), a.label());
    a.only(indexes);
    a.transport(tcp, udp);
    a.take(HEADERS);
    a.place(tcp);
    a.op(LDX_H, 2);
    a.jump(libc::BPF_JEQ | libc::BPF_K, 443, https, headers);
    a.place(https);
    a.op(LD_W, AD_PKTTYPE);
    a.jump(
        libc::BPF_JEQ | libc::BPF_K,
        libc::PACKET_OUTGOING.into(),
        out,
        headers,
    );
    a.place(out);
    a.op(LDX_B, 13);
    a.jump(libc::BPF_JSET | libc::BPF_K, 0x08, whole, NEXT);
    a.op(LDX_B, 12);
    a.op(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0xf0);
    a.op(libc::BPF_ALU | libc::BPF_RSH | libc::BPF_K, 2);
    a.op(libc::BPF_ALU | libc::BPF_ADD | libc::BPF_X, 0);
    a.op(libc::BPF_MISC | libc::BPF_TAX, 0);
    a.first_byte(0, headers);
    a.jump(libc::BPF_JEQ | libc::BPF_K, 0x16, whole, headers);
    a.place(udp);
    a.op(LDX_H, 0);
    a.is(53, whole);
    a.op(LDX_H, 2);
    a.is(53, whole);
    a.place(headers);
    a.take(HEADERS);
    a.place(whole);
    a.take(WHOLE);
    a.finish()
}

/// Only the packets with which this machine starts to talk to somebody.
fn beginnings(indexes: &[i32]) -> Vec<sock_filter> {
    let mut a = Asm::default();
    let (tcp, udp, out) = (a.label(), a.label(), a.label());
    let (quic, yes, no) = (a.label(), a.label(), a.label());
    a.only(indexes);
    a.op(LD_W, AD_PKTTYPE);
    a.is(libc::PACKET_OUTGOING.into(), out);
    a.take(0);
    a.place(out);
    a.transport(tcp, udp);
    a.take(0);
    a.place(tcp);
    a.op(LDX_B, 13);
    a.op(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0x12);
    // SYN without ACK.
    a.jump(libc::BPF_JEQ | libc::BPF_K, 0x02, yes, no);
    a.place(udp);
    a.op(LDX_H, 2);
    // DNS and time servers: one question, one answer, gone.
    a.is(53, yes);
    a.is(123, yes);
    a.jump(libc::BPF_JEQ | libc::BPF_K, 443, quic, no);
    a.place(quic);
    a.first_byte(8, no);
    a.jump(libc::BPF_JGE | libc::BPF_K, 0xc0, yes, no);
    a.place(yes);
    a.take(HEADERS);
    a.place(no);
    a.take(0);
    a.finish()
}

// ------------------------------------------------------------- sockets ----

fn os_result(r: libc::c_int) -> io::Result<()> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_option<T>(fd: RawFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: pointer and length describe `value`.
    os_result(unsafe {
        let len = size_of::<T>() as libc::socklen_t;
        libc::setsockopt(fd, level, name, std::ptr::from_ref(value).cast(), len)
    })
}

/// A packet socket that gets nothing until it is bound.
fn packet_socket() -> io::Result<OwnedFd> {
    let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: a plain system call; the descriptor is owned right away.
    unsafe {
        let fd = libc::socket(libc::AF_PACKET, kind, 0);
        os_result(fd)?;
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Replaces the filter in one step.
fn set_filter(fd: RawFd, code: &mut [sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    set_option(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &program)
}

/// Starts packets flowing, from all interfaces that the filter lets through.
/// Outgoing packets are only shown to those who ask for all protocols.
fn bind_to_all(fd: RawFd) -> io::Result<()> {
    // SAFETY: a zeroed sockaddr_ll is valid; pointer and length describe it.
    os_result(unsafe {
        let mut at: sockaddr_ll = std::mem::zeroed();
        at.sll_family = libc::AF_PACKET as u16;
        at.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        let len = size_of::<sockaddr_ll>() as libc::socklen_t;
        libc::bind(fd, (&raw const at).cast(), len)
    })
}

/// Waits until one of these can be read.
pub fn wait(fds: &[RawFd], time: Duration) {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: *fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let ms = time.as_micros().div_ceil(1000).min(60_000) as i32;
    // SAFETY: pointer and count describe `p`.
    let n = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, ms) };
    let broken = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
    if n < 0 || p.iter().any(|p| p.revents & broken != 0) {
        // Never in a tight circle.
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A packet as the kernel hands it over, without its link header.
pub struct Frame<'a> {
    pub link: i32,
    kind: u8,
    protocol: u16,
    len: usize,
    data: &'a [u8],
}

/// All packets, through memory shared with the kernel.
pub struct Ring {
    fd: OwnedFd,
    map: *mut u8,
    next: usize,
    /// Packets seen and packets the kernel had no room for.
    pub counted: (u64, u64),
}

// SAFETY: the mapping belongs to this value alone and is not tied to a thread.
unsafe impl Send for Ring {}

impl Ring {
    pub fn open(links: &[Link]) -> io::Result<Ring> {
        let fd = packet_socket()?;
        let raw = fd.as_raw_fd();
        set_filter(raw, &mut everything(&indexes(links)))?;
        let version = libc::tpacket_versions::TPACKET_V3 as libc::c_int;
        set_option(raw, libc::SOL_PACKET, libc::PACKET_VERSION, &version)?;
        const FRAME: usize = 2048;
        let shape = tpacket_req3 {
            tp_block_size: BLOCK as u32,
            tp_block_nr: BLOCKS as u32,
            tp_frame_size: FRAME as u32,
            tp_frame_nr: (BLOCK / FRAME * BLOCKS) as u32,
            tp_retire_blk_tov: HAND_OVER_MS,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };
        set_option(raw, libc::SOL_PACKET, libc::PACKET_RX_RING, &shape)?;
        // SAFETY: maps the ring just made; the result is checked.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                BLOCK * BLOCKS,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                raw,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ring = Ring {
            fd,
            map: map.cast(),
            next: 0,
            counted: (0, 0),
        };
        bind_to_all(raw)?;
        Ok(ring)
    }

    /// Looks at these interfaces from now on.
    pub fn watch(&self, links: &[Link]) -> io::Result<()> {
        set_filter(self.fd.as_raw_fd(), &mut everything(&indexes(links)))
    }

    fn block(&self) -> *mut u8 {
        // SAFETY: `next` is below BLOCKS, so this stays inside the mapping.
        unsafe { self.map.add(self.next * BLOCK) }
    }

    fn status(&self) -> &AtomicU32 {
        const AT: usize =
            offset_of!(tpacket_block_desc, hdr) + offset_of!(tpacket_hdr_v1, block_status);
        // SAFETY: an aligned word at the start of a block, which both sides
        // change in single steps only. The mapping lives as long as `self`.
        unsafe { AtomicU32::from_ptr(self.block().add(AT).cast()) }
    }

    fn ready(&self) -> bool {
        self.status().load(Ordering::Acquire) & libc::TP_STATUS_USER != 0
    }

    /// Waits up to `time` for packets, or until `also` can be read, and passes on
    /// all packets there are, at most one round of the ring.
    pub fn read(&mut self, time: Duration, also: RawFd, mut f: impl FnMut(Frame)) {
        if !self.ready() {
            wait(&[self.fd.as_raw_fd(), also], time);
        }
        for _ in 0..BLOCKS {
            if !self.ready() {
                return;
            }
            // SAFETY: the kernel does not touch a block that is ours, until the
            // status is given back below. The slice does not outlive that.
            let block = unsafe { std::slice::from_raw_parts(self.block(), BLOCK) };
            walk(block, &mut f);
            self.status()
                .store(libc::TP_STATUS_KERNEL, Ordering::Release);
            self.next = (self.next + 1) % BLOCKS;
        }
    }

    /// Adds to `counted` what happened since the last call.
    pub fn count(&mut self) {
        // SAFETY: the kernel writes at most `len` bytes into `stats`.
        let stats = unsafe {
            let mut stats: libc::tpacket_stats_v3 = std::mem::zeroed();
            let mut len = size_of::<libc::tpacket_stats_v3>() as libc::socklen_t;
            let ok = libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                (&raw mut stats).cast(),
                &mut len,
            );
            if ok != 0 {
                return;
            }
            stats
        };
        self.counted.0 += u64::from(stats.tp_packets);
        self.counted.1 += u64::from(stats.tp_drops);
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        // SAFETY: undoes the mmap in `open`; nothing refers to it any more.
        unsafe { libc::munmap(self.map.cast(), BLOCK * BLOCKS) };
    }
}

fn indexes(links: &[Link]) -> Vec<i32> {
    links.iter().map(|l| l.index).collect()
}

/// Copies a structure out of a block, wherever it lies.
fn copy_at<T: Copy>(block: &[u8], at: usize) -> Option<T> {
    let bytes = block.get(at..at.checked_add(size_of::<T>())?)?;
    // SAFETY: only used for the kernel's plain structures of numbers, which any
    // bytes are valid for; the length was checked.
    Some(unsafe { bytes.as_ptr().cast::<T>().read_unaligned() })
}

/// Passes on the packets of one block.
fn walk(block: &[u8], f: &mut impl FnMut(Frame)) {
    let Some(head) = copy_at::<tpacket_hdr_v1>(block, offset_of!(tpacket_block_desc, hdr)) else {
        return;
    };
    let mut at = head.offset_to_first_pkt as usize;
    for _ in 0..head.num_pkts {
        let Some(h) = copy_at::<tpacket3_hdr>(block, at) else {
            return;
        };
        let address = at + size_of::<tpacket3_hdr>().next_multiple_of(libc::TPACKET_ALIGNMENT);
        let from = at + usize::from(h.tp_net);
        let (Some(ll), Some(data)) = (
            copy_at::<sockaddr_ll>(block, address),
            block.get(from..from + h.tp_snaplen as usize),
        ) else {
            return;
        };
        f(Frame {
            link: ll.sll_ifindex,
            kind: ll.sll_pkttype,
            protocol: u16::from_be(ll.sll_protocol),
            len: h.tp_len as usize,
            data,
        });
        if h.tp_next_offset == 0 {
            return;
        }
        at += h.tp_next_offset as usize;
    }
}

/// Wakes up at once when this machine starts to talk to somebody, so that the
/// program behind it can be found before it is gone.
pub struct Starts {
    fd: OwnedFd,
}

impl Starts {
    pub fn open(links: &[Link]) -> io::Result<Starts> {
        let fd = packet_socket()?;
        set_filter(fd.as_raw_fd(), &mut beginnings(&indexes(links)))?;
        bind_to_all(fd.as_raw_fd())?;
        Ok(Starts { fd })
    }

    pub fn watch(&self, links: &[Link]) -> io::Result<()> {
        set_filter(self.fd.as_raw_fd(), &mut beginnings(&indexes(links)))
    }

    /// The next one, if one is waiting.
    pub fn next<R>(&self, f: impl FnOnce(Frame) -> R) -> Option<R> {
        let mut data = [0u8; HEADERS as usize];
        // SAFETY: a zeroed sockaddr_ll is valid; both pointers come with the
        // lengths of what they point to.
        let (n, ll) = unsafe {
            let mut ll: sockaddr_ll = std::mem::zeroed();
            let mut len = size_of::<sockaddr_ll>() as libc::socklen_t;
            let n = libc::recvfrom(
                self.fd.as_raw_fd(),
                data.as_mut_ptr().cast(),
                data.len(),
                0,
                (&raw mut ll).cast(),
                &mut len,
            );
            (n, ll)
        };
        let n = usize::try_from(n).ok()?;
        Some(f(Frame {
            link: ll.sll_ifindex,
            kind: ll.sll_pkttype,
            protocol: u16::from_be(ll.sll_protocol),
            len: n,
            data: &data[..n],
        }))
    }
}

impl AsRawFd for Starts {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

// ------------------------------------------------------------- packets ----

pub type End = (IpAddr, u16);

/// Two ends that talk. Ports are 0 for protocols without them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key {
    pub proto: u8,
    /// This machine, or something inside it.
    pub local: End,
    pub remote: End,
}

/// One piece of a packet that was too long for the line.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Piece {
    pub id: u32,
    pub first: bool,
}

#[derive(Debug, PartialEq)]
pub struct Packet<'a> {
    pub key: Key,
    pub outgoing: bool,
    /// Sent to everybody, or to a group.
    pub to_all: bool,
    /// Length of the IP packets on the line.
    pub bytes: u64,
    /// What follows the TCP or UDP header, or the whole ICMP message, as far as it
    /// was copied.
    pub payload: &'a [u8],
    pub seq: u32,
    pub piece: Option<Piece>,
}

/// Reads a packet, or says no if it is not ours or makes no sense.
pub fn parse<'a>(f: &Frame<'a>, link: &Link) -> Option<Packet<'a>> {
    let outgoing = match f.kind {
        libc::PACKET_OUTGOING => true,
        libc::PACKET_HOST | libc::PACKET_BROADCAST | libc::PACKET_MULTICAST => false,
        // Meant for a virtual machine behind a bridge.
        libc::PACKET_OTHERHOST if link.bridged => false,
        _ => return None,
    };
    let skip = wrapping(f.protocol, f.data);
    let data = f.data.get(skip..)?;
    let len = f.len.checked_sub(skip)?;
    let ip = match data.first()? >> 4 {
        4 => ipv4(data, len)?,
        6 => ipv6(data, len)?,
        _ => return None,
    };
    let with_ports = ip.piece.is_none_or(|p| p.first) && matches!(ip.proto, TCP | UDP);
    let t = if with_ports {
        transport(ip.proto, data.get(ip.header..).unwrap_or(&[]))
    } else {
        Transport::default()
    };
    let headers = ip.header + t.header;
    let (src, dst) = ((ip.src, t.src), (ip.dst, t.dst));
    let (local, remote) = if outgoing { (src, dst) } else { (dst, src) };
    Some(Packet {
        key: Key {
            proto: ip.proto,
            local,
            remote,
        },
        outgoing,
        to_all: matches!(f.kind, libc::PACKET_BROADCAST | libc::PACKET_MULTICAST)
            || ip.dst.is_multicast(),
        bytes: on_the_line(ip.len, headers, link.mtu) as u64,
        payload: data
            .get(headers..ip.len.min(data.len()))
            .filter(|_| t.header > 0 || matches!(ip.proto, ICMP | ICMPV6))
            .unwrap_or(&[]),
        seq: t.seq,
        piece: ip.piece,
    })
}

/// Bytes between the link header and the IP packet.
fn wrapping(protocol: u16, data: &[u8]) -> usize {
    match protocol {
        // The kernel usually takes the tag off, but leaves the protocol. A tag
        // that is still there is followed by the real protocol.
        ETH_VLAN | ETH_QINQ => {
            let tagged = data.len() >= 4 && {
                let inner = u16::from_be_bytes([data[2], data[3]]);
                matches!(inner, ETH_IPV4 | ETH_IPV6) && data[0] != 0x45
            };
            4 * usize::from(tagged)
        }
        ETH_PPPOE => 8,
        _ => 0,
    }
}

/// The network card cuts long packets up after we saw them, and glues arriving
/// ones together before. On the line, each part has headers of its own.
fn on_the_line(len: usize, headers: usize, mtu: usize) -> usize {
    if len <= mtu || headers >= mtu {
        return len;
    }
    let parts = (len - headers.min(len)).div_ceil(mtu - headers);
    len + parts.saturating_sub(1) * headers
}

struct Ip {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    header: usize,
    /// Of the whole packet. The frame can be longer: Ethernet pads short ones.
    len: usize,
    piece: Option<Piece>,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn ipv4(b: &[u8], frame: usize) -> Option<Ip> {
    let header = usize::from(b.first()? & 15) * 4;
    if header < 20 || b.len() < header {
        return None;
    }
    let addr = |at: usize| Some(IpAddr::from(Ipv4Addr::from(be32(b, at)?)));
    let flags = be16(b, 6)?;
    let (more, offset) = (flags & 0x2000 != 0, flags & 0x1fff);
    Some(Ip {
        src: addr(12)?,
        dst: addr(16)?,
        proto: b[9],
        header,
        len: whole(usize::from(be16(b, 2)?), frame),
        piece: (more || offset > 0).then_some(Piece {
            id: be16(b, 4)?.into(),
            first: offset == 0,
        }),
    })
}

fn ipv6(b: &[u8], frame: usize) -> Option<Ip> {
    let addr = |at: usize| {
        let a: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
        Some(IpAddr::from(Ipv6Addr::from(a)))
    };
    let payload = usize::from(be16(b, 4)?);
    let mut ip = Ip {
        src: addr(8)?,
        dst: addr(24)?,
        proto: b[6],
        header: 40,
        len: whole(if payload == 0 { 0 } else { payload + 40 }, frame),
        piece: None,
    };
    for _ in 0..8 {
        let at = ip.header;
        let len = match ip.proto {
            // Hop-by-hop, routing, destination, mobility.
            0 | 43 | 60 | 135 => 8 * (1 + usize::from(*b.get(at + 1)?)),
            44 => {
                let offset = be16(b, at + 2)?;
                ip.piece = Some(Piece {
                    id: be32(b, at + 4)?,
                    first: offset >> 3 == 0,
                });
                8
            }
            51 => 4 * (2 + usize::from(*b.get(at + 1)?)),
            _ => break,
        };
        ip.proto = b[at];
        ip.header += len;
        if ip.piece.is_some_and(|p| !p.first) {
            break;
        }
    }
    Some(ip)
}

/// The length in the header is 0 for packets too long to say so.
fn whole(said: usize, frame: usize) -> usize {
    if said == 0 || said > frame {
        frame
    } else {
        said
    }
}

#[derive(Default)]
struct Transport {
    src: u16,
    dst: u16,
    seq: u32,
    header: usize,
}

fn transport(proto: u8, b: &[u8]) -> Transport {
    let (Some(src), Some(dst)) = (be16(b, 0), be16(b, 2)) else {
        return Transport::default();
    };
    let tcp = proto == TCP;
    Transport {
        src,
        dst,
        seq: be32(b, 4).filter(|_| tcp).unwrap_or(0),
        header: match b.get(12) {
            Some(x) if tcp => usize::from(x >> 4).max(5) * 4,
            _ => 8,
        },
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn card() -> Link {
        Link {
            index: 2,
            name: "eth0".into(),
            mtu: 1500,
            role: Role::Card,
            bridged: false,
        }
    }

    /// A SYN packet that arrives on `card`.
    pub fn incoming(from: &str, port: u16, to: &str, to_port: u16) -> Frame<'static> {
        syn(libc::PACKET_HOST, from, port, to, to_port)
    }

    pub fn outgoing(from: &str, port: u16, to: &str, to_port: u16) -> Frame<'static> {
        syn(libc::PACKET_OUTGOING, from, port, to, to_port)
    }

    fn syn(kind: u8, from: &str, port: u16, to: &str, to_port: u16) -> Frame<'static> {
        let mut data = v4(TCP, &tcp(port, to_port, 2, b""));
        data[12..16].copy_from_slice(&from.parse::<Ipv4Addr>().unwrap().octets());
        data[16..20].copy_from_slice(&to.parse::<Ipv4Addr>().unwrap().octets());
        frame(kind, ETH_IPV4, data.leak())
    }

    fn frame(kind: u8, protocol: u16, data: &[u8]) -> Frame<'_> {
        Frame {
            link: 2,
            kind,
            protocol,
            len: data.len(),
            data,
        }
    }

    /// An IPv4 packet with this after its header.
    fn v4(proto: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 7, 0, 0, 64, proto, 0, 0];
        p.extend([10, 0, 0, 1, 1, 1, 1, 1]);
        p.extend(rest);
        let len = (p.len() as u16).to_be_bytes();
        p[2..4].copy_from_slice(&len);
        p
    }

    fn v6(next: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        p.extend("fd00::1".parse::<Ipv6Addr>().unwrap().octets());
        p.extend("2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        p.extend(rest);
        let len = (rest.len() as u16).to_be_bytes();
        p[4..6].copy_from_slice(&len);
        p
    }

    fn tcp(sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(sport.to_be_bytes());
        p.extend(dport.to_be_bytes());
        p.extend([0, 0, 0, 9, 0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0]);
        p.extend(payload);
        p
    }

    fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend(sport.to_be_bytes());
        p.extend(dport.to_be_bytes());
        p.extend([0; 4]);
        p.extend(payload);
        p
    }

    #[test]
    fn tcp_and_udp_in_both_directions() {
        let data = v4(TCP, &tcp(5000, 443, 0x18, b"hello"));
        let p = parse(&frame(libc::PACKET_OUTGOING, ETH_IPV4, &data), &card()).unwrap();
        assert!(p.outgoing);
        assert_eq!(p.key.local, ("10.0.0.1".parse().unwrap(), 5000));
        assert_eq!(p.key.remote, ("1.1.1.1".parse().unwrap(), 443));
        assert_eq!((p.bytes, p.payload, p.seq), (45, &b"hello"[..], 9));

        let data = v6(UDP, &udp(443, 6000, b"hi"));
        let p = parse(&frame(libc::PACKET_HOST, ETH_IPV6, &data), &card()).unwrap();
        assert!(!p.outgoing);
        assert_eq!(p.key.local, ("2606:4700::1111".parse().unwrap(), 6000));
        assert_eq!(p.key.remote, ("fd00::1".parse().unwrap(), 443));
        assert_eq!((p.bytes, p.payload), (50, &b"hi"[..]));
    }

    #[test]
    fn padding_does_not_count_and_other_machines_do_not_either() {
        let mut data = v4(TCP, &tcp(1, 2, 0x10, b""));
        data.resize(46, 0);
        let p = parse(&frame(libc::PACKET_HOST, ETH_IPV4, &data), &card()).unwrap();
        assert_eq!((p.bytes, p.payload.len(), p.to_all), (40, 0, false));
        let theirs = frame(libc::PACKET_OTHERHOST, ETH_IPV4, &data);
        assert_eq!(parse(&theirs, &card()), None);
        let bridged = Link {
            bridged: true,
            ..card()
        };
        assert!(parse(&theirs, &bridged).is_some());
    }

    #[test]
    fn a_packet_the_card_cuts_up_counts_every_header() {
        // 10 full parts of 1448 bytes, headers of 52.
        assert_eq!(on_the_line(14_480 + 52, 52, 1500), 15_000);
        assert_eq!(on_the_line(14_481 + 52, 52, 1500), 15_053);
        assert_eq!(on_the_line(1500, 52, 1500), 1500);
        assert_eq!(on_the_line(90, 52, 1500), 90);
        assert_eq!(on_the_line(5000, 2000, 1500), 5000);
    }

    #[test]
    fn wrapped_packets() {
        let inner = v4(UDP, &udp(1, 2, b"x"));
        let mut pppoe = vec![0x11, 0, 0, 1, 0, 31, 0, 0x21];
        pppoe.extend(&inner);
        let mut tag = vec![0, 5, 8, 0];
        tag.extend(&inner);
        for (protocol, data) in [
            (ETH_VLAN, &inner),
            (ETH_VLAN, &tag),
            (ETH_QINQ, &tag),
            (ETH_PPPOE, &pppoe),
        ] {
            let p = parse(&frame(libc::PACKET_HOST, protocol, data), &card()).unwrap();
            assert_eq!((p.bytes, p.key.remote.1), (29, 1), "{protocol:x}");
        }
    }

    #[test]
    fn pieces_and_extension_headers() {
        let mut data = v4(UDP, &udp(7, 8, b"abc"));
        data[6] = 0x20;
        let f = |d: &[u8]| {
            parse(&frame(libc::PACKET_HOST, ETH_IPV4, d), &card())
                .map(|p| (p.piece, p.key.remote.1))
        };
        assert_eq!(f(&data), Some((Some(Piece { id: 7, first: true }), 7)));
        data[7] = 9;
        assert_eq!(
            f(&data),
            Some((
                Some(Piece {
                    id: 7,
                    first: false
                }),
                0
            ))
        );

        // Hop-by-hop, then a fragment header, then UDP.
        let mut rest = vec![44, 0, 0, 0, 0, 0, 0, 0, UDP, 0, 0, 1, 0, 0, 0, 5];
        rest.extend(udp(7, 8, b"abc"));
        let data = v6(0, &rest);
        let p = parse(&frame(libc::PACKET_HOST, ETH_IPV6, &data), &card()).unwrap();
        assert_eq!(p.piece, Some(Piece { id: 5, first: true }));
        assert_eq!((p.key.proto, p.key.remote.1), (UDP, 7));
    }

    #[test]
    fn nonsense_is_survived() {
        let good = [
            v4(TCP, &tcp(1, 2, 2, b"abc")),
            v6(0, &[6, 200, 0, 0, 0, 0, 0, 0, 1, 2, 3]),
            v6(44, &[17, 0]),
            v4(UDP, &[1]),
        ];
        for g in &good {
            for cut in 0..=g.len() {
                for at in 0..cut {
                    for v in [0, 1, 0x0f, 0x4f, 0x6f, 0xff] {
                        let mut b = g[..cut].to_vec();
                        b[at] = v;
                        for proto in [ETH_IPV4, ETH_IPV6, ETH_VLAN, ETH_PPPOE] {
                            parse(&frame(libc::PACKET_HOST, proto, &b), &card());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn default_routes_of_both_families() {
        let v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
            wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
            eth1\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n";
        let z = "00000000000000000000000000000000";
        let v6 = format!(
            "{z} 00 {z} 00 fe800000000000000000000000000001 00000400 1 0 00000003 eth0\n\
             {z} 00 {z} 00 {z} ffffffff 1 0 00200200 lo\n"
        );
        let mut r: Vec<_> = parse_default_routes(v4, &v6).into_iter().collect();
        r.sort();
        assert_eq!(r, ["eth0", "wlan0"]);
    }

    /// Runs a filter as the kernel would.
    fn run(code: &[sock_filter], link: u32, kind: u8, protocol: u16, d: &[u8]) -> u32 {
        let (mut a, mut x, mut at) = (0u32, 0u32, 0usize);
        loop {
            let i = &code[at];
            at += 1;
            let c = u32::from(i.code);
            let load = |from: usize, n: usize| {
                let b = d.get(from..from + n)?;
                Some(b.iter().fold(0u32, |v, b| v << 8 | u32::from(*b)))
            };
            let got = match c {
                LD_W if i.k == AD_IFINDEX => Some(link),
                LD_W if i.k == AD_PROTOCOL => Some(protocol.into()),
                LD_W if i.k == AD_PKTTYPE => Some(kind.into()),
                LD_H => load(i.k as usize, 2),
                LD_B => load(i.k as usize, 1),
                LDX_H => load((x + i.k) as usize, 2),
                LDX_B => load((x + i.k) as usize, 1),
                LD_LEN => Some(d.len() as u32),
                _ => Some(a),
            };
            let Some(got) = got else { return 0 };
            a = got;
            match c & 7 {
                libc::BPF_LD => {}
                libc::BPF_LDX if c & 0xe0 == libc::BPF_MSH => x = 4 * u32::from(d[0] & 15),
                libc::BPF_LDX => x = i.k,
                libc::BPF_ALU => {
                    let v = if c & libc::BPF_X != 0 { x } else { i.k };
                    a = match c & 0xf0 {
                        libc::BPF_ADD => a + v,
                        libc::BPF_SUB => a.wrapping_sub(v),
                        libc::BPF_AND => a & v,
                        libc::BPF_RSH => a >> v,
                        o => panic!("{o:x}"),
                    };
                }
                libc::BPF_JMP => {
                    let yes = match c & 0xf0 {
                        libc::BPF_JEQ => a == i.k,
                        libc::BPF_JGT => a > i.k,
                        libc::BPF_JGE => a >= i.k,
                        libc::BPF_JSET => a & i.k != 0,
                        o => panic!("{o:x}"),
                    };
                    at += usize::from(if yes { i.jt } else { i.jf });
                }
                libc::BPF_RET => return i.k,
                libc::BPF_MISC => x = a,
                o => panic!("{o:x}"),
            }
        }
    }

    #[test]
    fn the_filter_copies_no_more_than_it_must() {
        let many: Vec<i32> = (1..=MOST_LINKS as i32).collect();
        for links in [&[2][..], &[7, 2, 9], &many] {
            let code = everything(links);
            let take = |kind, proto, d: &[u8]| run(&code, 2, kind, proto, d);
            let (out, host) = (libc::PACKET_OUTGOING, libc::PACKET_HOST);
            let hello = tcp(9, 443, 0x10, &[0x16, 3, 1]);
            assert_eq!(take(out, ETH_IPV4, &v4(TCP, &hello)), WHOLE);
            assert_eq!(take(out, ETH_IPV6, &v6(TCP, &hello)), WHOLE);
            assert_eq!(take(host, ETH_IPV4, &v4(TCP, &hello)), HEADERS);
            // The end of a greeting in two packets, a bulk packet, a bare ACK.
            assert_eq!(
                take(out, ETH_IPV4, &v4(TCP, &tcp(9, 443, 0x18, b"x"))),
                WHOLE
            );
            assert_eq!(
                take(out, ETH_IPV4, &v4(TCP, &tcp(9, 443, 0x10, b"x"))),
                HEADERS
            );
            assert_eq!(
                take(out, ETH_IPV4, &v4(TCP, &tcp(9, 443, 0x10, b""))),
                HEADERS
            );
            assert_eq!(
                take(out, ETH_IPV4, &v4(TCP, &tcp(9, 80, 0x18, b"x"))),
                HEADERS
            );
            assert_eq!(take(host, ETH_IPV4, &v4(UDP, &udp(53, 9, b"x"))), WHOLE);
            assert_eq!(take(out, ETH_IPV6, &v6(UDP, &udp(9, 53, b"x"))), WHOLE);
            assert_eq!(take(out, ETH_IPV6, &v6(UDP, &udp(9, 443, b"x"))), HEADERS);
            assert_eq!(take(out, ETH_IPV4, &v4(1, b"ping")), HEADERS);
            assert_eq!(take(out, ETH_VLAN, b"anything"), HEADERS);
            assert_eq!(take(out, 0x0806, b"arp"), 0);
            let mut piece = v4(UDP, b"");
            piece[7] = 1;
            assert_eq!(take(host, ETH_IPV4, &piece), HEADERS);
            assert_eq!(run(&code, 300, out, ETH_IPV4, &v4(1, b"")), 0);
        }
        assert_eq!(run(&everything(&[]), 2, 4, ETH_IPV4, &v4(1, b"")), 0);
    }

    #[test]
    fn the_other_filter_finds_beginnings() {
        let code = beginnings(&[1, 2]);
        let take = |kind, d: &[u8]| run(&code, 2, kind, ETH_IPV4, d) > 0;
        let out = libc::PACKET_OUTGOING;
        assert!(take(out, &v4(TCP, &tcp(9, 80, 0x02, b""))));
        assert!(take(out, &v4(TCP, &tcp(9, 80, 0xc2, b""))));
        assert!(!take(out, &v4(TCP, &tcp(9, 80, 0x12, b""))));
        assert!(!take(out, &v4(TCP, &tcp(9, 80, 0x10, b"abc"))));
        assert!(!take(libc::PACKET_HOST, &v4(TCP, &tcp(9, 80, 0x02, b""))));
        assert!(take(out, &v4(UDP, &udp(9, 53, b""))));
        assert!(take(out, &v4(UDP, &udp(9, 123, b""))));
        assert!(take(out, &v4(UDP, &udp(9, 443, &[0xc3, 0]))));
        assert!(!take(out, &v4(UDP, &udp(9, 443, &[0x43, 0]))));
        assert!(!take(out, &v4(UDP, &udp(9, 443, &[]))));
        assert!(!take(out, &v4(UDP, &udp(9, 9999, &[0xc3]))));
        assert!(!take(out, &v4(1, b"ping")));
    }
}
