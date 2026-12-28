//! ICMP echo, better known as ping, and the news from routers where the time to
//! live of one ran out, which tells the way it took.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use crate::own::Pings;

const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
const TIME_EXCEEDED: u8 = 11;
const ICMP: u8 = 1;
const HEADER: usize = 8;
const IP_HEADER: usize = 20;
const PING: usize = HEADER + 8 + 2;

type Cookie = [u8; 8];

/// What came back for a ping.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Answer {
    pub from: Ipv4Addr,
    pub seq: u16,
    /// It got no further than this router.
    pub expired: bool,
}

/// A socket for sending pings and receiving the answers.
pub struct PingSocket {
    fd: OwnedFd,
    /// A raw socket hands over the IP header too, and everybody's answers.
    raw: bool,
    /// Sent along with every ping: how our own answers are told from others.
    cookie: Cookie,
    /// So that these pings count as ours.
    _own: Pings,
}

impl PingSocket {
    /// Uses the kernel's ping sockets, which most systems allow everyone, or
    /// else a raw one, which takes CAP_NET_RAW.
    pub fn open(cookie: Cookie) -> io::Result<PingSocket> {
        let open = |kind: i32| {
            let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
            // SAFETY: a plain system call; the descriptor is owned right away.
            unsafe {
                let fd = libc::socket(libc::AF_INET, kind | flags, libc::IPPROTO_ICMP);
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(OwnedFd::from_raw_fd(fd))
            }
        };
        let (fd, raw) = match open(libc::SOCK_DGRAM) {
            Ok(fd) => (fd, false),
            Err(_) => (open(libc::SOCK_RAW)?, true),
        };
        if !raw {
            // Without this the kernel keeps to itself what routers report. Where it
            // cannot be had, only the way stays unknown.
            let _ = set_ip_option(&fd, libc::IP_RECVERR, 1);
        }
        Ok(PingSocket {
            fd,
            raw,
            cookie,
            _own: Pings::with(cookie),
        })
    }

    pub fn send(&self, to: Ipv4Addr, seq: u16) -> io::Result<()> {
        // The news that an earlier ping was turned away waits here, and keeps the
        // next one from being sent.
        self.send_once(to, seq).or_else(|_| self.send_once(to, seq))
    }

    /// Sends one that gets no further than `ttl` hops.
    pub fn send_as_far_as(&self, ttl: u8, to: Ipv4Addr, seq: u16) -> io::Result<()> {
        const USUAL: i32 = -1;
        set_ip_option(&self.fd, libc::IP_TTL, ttl.into())?;
        let sent = self.send(to, seq);
        set_ip_option(&self.fd, libc::IP_TTL, USUAL)?;
        sent
    }

    fn send_once(&self, to: Ipv4Addr, seq: u16) -> io::Result<()> {
        let packet = echo_request(seq, &self.cookie);
        // SAFETY: a zeroed sockaddr_in is valid, and the pointers and lengths
        // describe live local values.
        let n = unsafe {
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_INET as u16;
            sa.sin_addr.s_addr = u32::from(to).to_be();
            libc::sendto(
                self.fd.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&raw const sa).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Waits for an answer to one of our pings.
    pub fn recv(&self, wait: Duration) -> Option<Answer> {
        let mut p = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = wait.as_millis().min(10_000) as i32;
        // SAFETY: `p` is one valid pollfd.
        if unsafe { libc::poll(&mut p, 1, ms) } <= 0 {
            return None;
        }
        self.try_recv().ok()?
    }

    /// Reads one packet that is already here: `None` if it is no answer to us.
    /// It is an error, `WouldBlock`, if there is none.
    pub fn try_recv(&self) -> io::Result<Option<Answer>> {
        if !self.raw {
            if let Ok(answer) = self.try_recv_report() {
                return Ok(answer);
            }
        }
        let mut buf = [0u8; 512];
        // SAFETY: as in `send`; the kernel fills in the sender's address.
        let (n, from) = unsafe {
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let n = libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&raw mut sa).cast(),
                &mut len,
            );
            (n, Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)))
        };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        let got = buf.get(..n).unwrap_or_default();
        let icmp = if self.raw { after_ip(got) } else { Some(got) };
        Ok(icmp.and_then(|icmp| {
            let (seq, expired) = match icmp.first()? {
                &TIME_EXCEEDED => (expired_seq(icmp, &self.cookie)?, true),
                _ => (answer_seq(icmp, &self.cookie)?, false),
            };
            Some(Answer { from, seq, expired })
        }))
    }

    /// Reads one report of a router from where a ping socket keeps them.
    fn try_recv_report(&self) -> io::Result<Option<Answer>> {
        let mut ping = [0u8; 64];
        // Room for one `sock_extended_err` with an address, aligned like a cmsghdr.
        let mut control = [0u64; 16];
        let mut iov = libc::iovec {
            iov_base: ping.as_mut_ptr().cast(),
            iov_len: ping.len(),
        };
        // SAFETY: a zeroed msghdr is valid. It leads to live local buffers of the
        // given lengths.
        let (n, msg) = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = std::mem::size_of_val(&control) as _;
            let n = libc::recvmsg(self.fd.as_raw_fd(), &mut msg, libc::MSG_ERRQUEUE);
            (n, msg)
        };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        let seq = ping.get(..n).and_then(|p| request_seq(p, &self.cookie));
        Ok(seq.zip(expired_at(&msg)).map(|(seq, from)| Answer {
            from,
            seq,
            expired: true,
        }))
    }
}

/// For waiting on several sockets at once.
impl AsRawFd for PingSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn set_ip_option(fd: &OwnedFd, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: the pointer and the length describe `value`.
    let done = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IP,
            name,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if done == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The router that this report is from, if it says that the time to live ran out.
fn expired_at(msg: &libc::msghdr) -> Option<Ipv4Addr> {
    const NEEDED: usize =
        std::mem::size_of::<libc::sock_extended_err>() + std::mem::size_of::<libc::sockaddr_in>();
    // SAFETY: `msg` comes from a successful recvmsg, so its control messages are
    // in order. The data of one is read only if it is long enough.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(msg);
        while let Some(head) = c.as_ref() {
            let long_enough = head.cmsg_len >= libc::CMSG_LEN(NEEDED as u32) as _;
            let kind = (head.cmsg_level, head.cmsg_type);
            if kind == (libc::IPPROTO_IP, libc::IP_RECVERR) && long_enough {
                let report = libc::CMSG_DATA(c).cast::<libc::sock_extended_err>();
                let e = report.read_unaligned();
                let from = report.add(1).cast::<libc::sockaddr_in>().read_unaligned();
                let expired = e.ee_origin == libc::SO_EE_ORIGIN_ICMP
                    && (e.ee_type, e.ee_code) == (TIME_EXCEEDED, 0)
                    && from.sin_family == libc::AF_INET as u16;
                return expired.then(|| Ipv4Addr::from(u32::from_be(from.sin_addr.s_addr)));
            }
            c = libc::CMSG_NXTHDR(msg, c);
        }
    }
    None
}

fn echo_request(seq: u16, cookie: &Cookie) -> [u8; PING] {
    let mut p = [0u8; PING];
    p[0] = ECHO_REQUEST;
    // The kernel puts its own number here on a ping socket; on a raw one the
    // cookie does the job.
    p[4..6].copy_from_slice(&cookie[..2]);
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[HEADER..HEADER + 8].copy_from_slice(cookie);
    // Makes up for the number, so that all of them have the same checksum. Routers
    // that share the traffic between several ways choose by it.
    p[HEADER + 8..].copy_from_slice(&(!seq).to_be_bytes());
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

fn answer_seq(icmp: &[u8], cookie: &Cookie) -> Option<u16> {
    let ours = icmp.len() >= HEADER + 8
        && icmp[0] == ECHO_REPLY
        && icmp[1] == 0
        && icmp[HEADER..HEADER + 8] == *cookie;
    ours.then(|| u16::from_be_bytes([icmp[6], icmp[7]]))
}

/// What comes after the header of an IPv4 packet.
fn after_ip(packet: &[u8]) -> Option<&[u8]> {
    let words = packet.first().filter(|b| *b >> 4 == 4)? & 0x0f;
    let header = usize::from(words) * 4;
    packet.get(header..).filter(|_| header >= IP_HEADER)
}

/// Which ping of ours a router has given up on. Its message (RFC 792) ends with
/// the packet it was about, or the beginning of it.
fn expired_seq(icmp: &[u8], cookie: &Cookie) -> Option<u16> {
    let about = icmp.get(HEADER..).filter(|_| icmp[1] == 0)?;
    let ping = after_ip(about).filter(|_| about[9] == ICMP)?;
    // Only a raw socket sees these, and there the number is ours too.
    request_seq(ping, cookie).filter(|_| ping[4..6] == cookie[..2])
}

/// The number of a ping of ours that somebody sent back. Routers have to return
/// no more than its header, so the cookie counts only as far as it is there.
fn request_seq(ping: &[u8], cookie: &Cookie) -> Option<u16> {
    let rest = ping.get(HEADER..)?;
    let ours = ping[0] == ECHO_REQUEST && ping[1] == 0;
    let ours = ours && rest.iter().zip(cookie).all(|(a, b)| a == b);
    ours.then(|| u16::from_be_bytes([ping[6], ping[7]]))
}

/// The Internet checksum (RFC 1071) of an even number of bytes.
fn checksum(b: &[u8]) -> u16 {
    let words = b.chunks_exact(2);
    let mut sum: u32 = words.map(|w| u32::from(w[0]) << 8 | u32::from(w[1])).sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    const COOKIE: [u8; 8] = *b"netpulse";

    #[test]
    fn a_ping_is_well_formed_and_its_answer_recognised() {
        let p = echo_request(0x1234, &COOKIE);
        assert_eq!(
            checksum(&p),
            0,
            "a packet with its checksum adds up to zero"
        );
        assert_eq!(answer_seq(&p, &COOKIE), None, "a request is not an answer");
        let mut a = p;
        a[0] = ECHO_REPLY;
        assert_eq!(answer_seq(&a, &COOKIE), Some(0x1234));
        assert_eq!(answer_seq(&a, b"somebody"), None);
        assert_eq!(answer_seq(&a[..12], &COOKIE), None);
        assert_eq!(answer_seq(&[], &COOKIE), None);
        let sum = |seq| echo_request(seq, &COOKIE)[2..4].to_vec();
        assert!([0, 1, 0x8000, 0xffff].iter().all(|n| sum(*n) == p[2..4]));
    }

    /// A router's message about a packet, of which it sends back the beginning.
    fn time_exceeded(about: &[u8]) -> Vec<u8> {
        let mut m = vec![TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0, 0x45];
        m.extend([0, 0, 38, 0, 0, 0, 0, 1, ICMP, 0, 0]);
        m.extend([10, 0, 0, 2, 1, 1, 1, 1]);
        m.extend(about);
        m
    }

    #[test]
    fn a_ping_that_ran_out_is_recognised() {
        let p = echo_request(0x1234, &COOKIE);
        let m = time_exceeded(&p);
        assert_eq!(expired_seq(&m, &COOKIE), Some(0x1234));
        assert_eq!(expired_seq(&m, b"netpuls!"), None, "somebody else's");
        assert_eq!(answer_seq(&m, &COOKIE), None);
        // Eight bytes are all that a router has to send back.
        let short = time_exceeded(&p[..HEADER]);
        assert_eq!(expired_seq(&short, &COOKIE), Some(0x1234));
        assert_eq!(expired_seq(&short, b"somebody"), None);
        // One with options in the header of the packet it is about.
        let mut options = m.clone();
        options[HEADER] = 0x46;
        options.splice(HEADER + IP_HEADER..HEADER + IP_HEADER, [1; 4]);
        assert_eq!(expired_seq(&options, &COOKIE), Some(0x1234));
    }

    #[test]
    fn malformed_messages_are_no_answers() {
        let good = time_exceeded(&echo_request(7, &COOKIE));
        for cut in 0..HEADER + IP_HEADER + HEADER {
            assert_eq!(expired_seq(&good[..cut.max(1)], &COOKIE), None, "{cut}");
        }
        for (at, v) in [
            (1, 1),                       // reassembly took too long
            (HEADER, 0x65),               // IPv6
            (HEADER, 0x44),               // a header that is too short
            (HEADER, 0x4f),               // one that is longer than the packet
            (HEADER + 9, 17),             // about UDP
            (HEADER + IP_HEADER, 0),      // about an answer
            (HEADER + IP_HEADER + 5, 9),  // another number
            (HEADER + IP_HEADER + 15, 9), // another cookie
        ] {
            let mut bad = good.clone();
            bad[at] = v;
            assert_eq!(expired_seq(&bad, &COOKIE), None, "{at} {v}");
        }
        assert_eq!(after_ip(&[]), None);
        assert_eq!(request_seq(&[], &COOKIE), None);
    }

    #[test]
    fn a_ping_of_one_hop_reaches_this_machine() {
        // Not everybody may open one.
        let Ok(sock) = PingSocket::open(COOKIE) else {
            return;
        };
        sock.send_as_far_as(1, Ipv4Addr::LOCALHOST, 5).unwrap();
        // A raw socket sees the question as well.
        let answer = (0..3).find_map(|_| sock.recv(Duration::from_secs(2)));
        let expected = Answer {
            from: Ipv4Addr::LOCALHOST,
            seq: 5,
            expired: false,
        };
        assert_eq!(answer, Some(expected));
    }
}
