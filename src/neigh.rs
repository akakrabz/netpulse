//! The kernel's neighbour tables, IPv4 and IPv6, read over netlink. Unlike
//! /proc/net/arp they say which entries the kernel has confirmed lately and
//! which are only remembered or were typed in by hand.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::arp::Mac;

const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
/// The device answered within the last half minute or so.
const NUD_REACHABLE: u16 = 0x02;
/// Reachable, stale, being asked: the address was there once, and maybe is.
const NUD_LEARNED: u16 = 0x02 | 0x04 | 0x08 | 0x10;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const HEADER: usize = 16;
const NDMSG: usize = 12;

/// A neighbour, and whether the kernel has confirmed it lately.
struct Entry {
    ip: IpAddr,
    mac: Mac,
    fresh: bool,
}

/// IPv4 neighbours on one interface that the kernel knows to be there.
pub fn reachable(ifindex: i32) -> io::Result<Vec<(Ipv4Addr, Mac)>> {
    let fresh = dump(libc::AF_INET, ifindex)?
        .into_iter()
        .filter(|e| e.fresh);
    let v4 = fresh.filter_map(|e| match e.ip {
        IpAddr::V4(ip) => Some((ip, e.mac)),
        IpAddr::V6(_) => None,
    });
    Ok(v4.collect())
}

/// IPv6 neighbours on one interface, remembered ones too. The flag is true for
/// those that the kernel knows to be there.
pub fn ipv6(ifindex: i32) -> io::Result<Vec<(Ipv6Addr, Mac, bool)>> {
    let v6 = dump(libc::AF_INET6, ifindex)?.into_iter();
    let v6 = v6.filter_map(|e| match e.ip {
        IpAddr::V6(ip) => Some((ip, e.mac, e.fresh)),
        IpAddr::V4(_) => None,
    });
    Ok(v6.collect())
}

fn dump(family: i32, ifindex: i32) -> io::Result<Vec<Entry>> {
    // SAFETY: a plain system call; the descriptor is owned right away.
    let fd = unsafe {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC;
        let fd = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        OwnedFd::from_raw_fd(fd)
    };

    let mut ask = [0u8; HEADER + NDMSG];
    ask[0..4].copy_from_slice(&((HEADER + NDMSG) as u32).to_ne_bytes());
    ask[4..6].copy_from_slice(&RTM_GETNEIGH.to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    ask[6..8].copy_from_slice(&flags.to_ne_bytes());
    ask[HEADER] = family as u8;
    // SAFETY: pointer and length describe `ask`.
    let n = unsafe { libc::send(fd.as_raw_fd(), ask.as_ptr().cast(), ask.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: pointer and length describe `buf`.
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        match n {
            0 => return Ok(out),
            n if n > 0 => {
                if parse(&buf[..n as usize], ifindex, &mut out)? {
                    return Ok(out);
                }
            }
            _ => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn i32_at(b: &[u8], at: usize) -> i32 {
    i32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Reads one datagram of the answer. True once it was the last one.
fn parse(mut b: &[u8], ifindex: i32, out: &mut Vec<Entry>) -> io::Result<bool> {
    while b.len() >= HEADER {
        let len = i32_at(b, 0) as usize;
        if len < HEADER || len > b.len() {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let body = &b[HEADER..len];
        match u16_at(b, 4) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR if body.len() >= 4 => {
                return Err(io::Error::from_raw_os_error(-i32_at(body, 0)));
            }
            RTM_NEWNEIGH if body.len() >= NDMSG => {
                let state = u16_at(body, 8);
                if i32_at(body, 4) == ifindex && state & NUD_LEARNED != 0 {
                    let found = addresses(&body[NDMSG..]);
                    out.extend(found.map(|(ip, mac)| Entry {
                        ip,
                        mac,
                        fresh: state & NUD_REACHABLE != 0,
                    }));
                }
            }
            _ => {}
        }
        b = &b[((len + 3) & !3).min(b.len())..];
    }
    Ok(false)
}

fn addresses(mut b: &[u8]) -> Option<(IpAddr, Mac)> {
    let (mut ip, mut mac) = (None, None);
    while b.len() >= 4 {
        let len = usize::from(u16_at(b, 0));
        if len < 4 || len > b.len() {
            break;
        }
        let value = &b[4..len];
        match u16_at(b, 2) {
            NDA_DST => {
                let v4 = <[u8; 4]>::try_from(value).map(IpAddr::from);
                let v6 = <[u8; 16]>::try_from(value).map(IpAddr::from);
                ip = v4.or(v6).ok();
            }
            NDA_LLADDR => mac = <[u8; 6]>::try_from(value).ok().map(Mac),
            _ => {}
        }
        b = &b[((len + 3) & !3).min(b.len())..];
    }
    Some((ip?, mac?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ifindex: i32, state: u16, last: u8) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend((HEADER as u32 + NDMSG as u32 + 8 + 12).to_ne_bytes());
        m.extend(RTM_NEWNEIGH.to_ne_bytes());
        m.extend([0u8; 10]);
        m.extend([libc::AF_INET as u8, 0, 0, 0]);
        m.extend(ifindex.to_ne_bytes());
        m.extend(state.to_ne_bytes());
        m.extend([0u8, 1]);
        m.extend(8u16.to_ne_bytes());
        m.extend(NDA_DST.to_ne_bytes());
        m.extend([10, 0, 0, last]);
        m.extend(10u16.to_ne_bytes());
        m.extend(NDA_LLADDR.to_ne_bytes());
        m.extend([2, 0, 0, 0, 0, last, 0, 0]);
        m
    }

    #[test]
    fn learned_entries_of_the_interface_count() {
        let mut b = entry(2, NUD_REACHABLE, 5);
        b.extend(entry(2, 0x04, 6)); // stale
        b.extend(entry(2, 0x80, 7)); // permanent
        b.extend(entry(3, NUD_REACHABLE, 8)); // elsewhere
        let mut out = Vec::new();
        assert!(!parse(&b, 2, &mut out).unwrap());
        let got: Vec<_> = out.iter().map(|e| (e.ip, e.mac, e.fresh)).collect();
        let entry = |last| {
            let ip = IpAddr::from([10, 0, 0, last]);
            (ip, Mac([2, 0, 0, 0, 0, last]), last == 5)
        };
        assert_eq!(got, [entry(5), entry(6)]);

        let mut done = 16u32.to_ne_bytes().to_vec();
        done.extend(NLMSG_DONE.to_ne_bytes());
        done.extend([0u8; 10]);
        assert!(parse(&done, 2, &mut out).unwrap());
        assert!(parse(&b[..40], 2, &mut out).is_err());
    }

    #[test]
    fn the_running_kernel_answers() {
        assert!(reachable(1).unwrap().is_empty()); // loopback has none
        assert!(ipv6(1).unwrap().is_empty());
    }
}
