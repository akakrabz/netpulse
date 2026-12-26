//! ICMP echo, better known as ping.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use crate::own::Pings;

const ECHO_REPLY: u8 = 0;
const ECHO_REQUEST: u8 = 8;
const HEADER: usize = 8;

/// A socket for sending pings and receiving the answers.
pub struct PingSocket {
    fd: OwnedFd,
    /// A raw socket hands over the IP header too, and everybody's answers.
    raw: bool,
    /// Sent along with every ping: how our own answers are told from others.
    cookie: [u8; 8],
    /// So that these pings count as ours.
    _own: Pings,
}

impl PingSocket {
    /// Uses the kernel's ping sockets, which most systems allow everyone, or
    /// else a raw one, which takes CAP_NET_RAW.
    pub fn open(cookie: [u8; 8]) -> io::Result<PingSocket> {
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
        Ok(PingSocket {
            fd,
            raw,
            cookie,
            _own: Pings::with(cookie),
        })
    }

    pub fn send(&self, to: Ipv4Addr, seq: u16) -> io::Result<()> {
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

    /// Waits for an answer to one of our pings: who sent it, and which it was.
    pub fn recv(&self, wait: Duration) -> Option<(Ipv4Addr, u16)> {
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
    pub fn try_recv(&self) -> io::Result<Option<(Ipv4Addr, u16)>> {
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
        let header = match got.first() {
            Some(b) if self.raw => usize::from(b & 0x0f) * 4,
            _ => 0,
        };
        let seq = got
            .get(header..)
            .and_then(|icmp| answer_seq(icmp, &self.cookie));
        Ok(seq.map(|seq| (from, seq)))
    }
}

/// For waiting on several sockets at once.
impl AsRawFd for PingSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

fn echo_request(seq: u16, cookie: &[u8; 8]) -> [u8; HEADER + 8] {
    let mut p = [0u8; HEADER + 8];
    p[0] = ECHO_REQUEST;
    // The kernel puts its own number here on a ping socket; on a raw one the
    // cookie does the job.
    p[4..6].copy_from_slice(&cookie[..2]);
    p[6..8].copy_from_slice(&seq.to_be_bytes());
    p[HEADER..].copy_from_slice(cookie);
    let sum = checksum(&p);
    p[2..4].copy_from_slice(&sum.to_be_bytes());
    p
}

fn answer_seq(icmp: &[u8], cookie: &[u8; 8]) -> Option<u16> {
    let ours = icmp.len() >= HEADER + 8
        && icmp[0] == ECHO_REPLY
        && icmp[1] == 0
        && icmp[HEADER..HEADER + 8] == *cookie;
    ours.then(|| u16::from_be_bytes([icmp[6], icmp[7]]))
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
    }
}
