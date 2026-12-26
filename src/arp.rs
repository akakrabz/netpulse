//! ARP packets (RFC 826) for IPv4 over Ethernet: building and parsing only.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Mac = Mac([0xff; 6]);

    /// True for an address that can belong to one device.
    pub fn is_unicast(&self) -> bool {
        self.0[0] & 1 == 0 && self.0 != [0; 6]
    }

    /// Set by phones and laptops that use a random address per network, and by
    /// virtual machines and containers.
    pub fn is_locally_administered(&self) -> bool {
        self.0[0] & 2 != 0
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

impl FromStr for Mac {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut out = [0u8; 6];
        let mut parts = s.split(':');
        for b in &mut out {
            let p = parts.next().ok_or("MAC address is too short")?;
            if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("not a MAC address");
            }
            *b = u8::from_str_radix(p, 16).map_err(|_| "not a MAC address")?;
        }
        if parts.next().is_some() {
            return Err("MAC address is too long");
        }
        Ok(Mac(out))
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

pub const FRAME_LEN: usize = 42;
const ETHERTYPE_ARP: [u8; 2] = [0x08, 0x06];
/// Hardware type Ethernet, protocol IPv4, address lengths 6 and 4.
const ARP_IPV4_ETHERNET: [u8; 6] = [0x00, 0x01, 0x08, 0x00, 6, 4];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Request,
    Reply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    pub op: Op,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

/// An Ethernet frame asking "who has `target`?", addressed to `dst`.
pub fn request(src: Mac, src_ip: Ipv4Addr, dst: Mac, target: Ipv4Addr) -> [u8; FRAME_LEN] {
    let mut f = [0u8; FRAME_LEN];
    f[0..6].copy_from_slice(&dst.0);
    f[6..12].copy_from_slice(&src.0);
    f[12..14].copy_from_slice(&ETHERTYPE_ARP);
    f[14..20].copy_from_slice(&ARP_IPV4_ETHERNET);
    f[21] = 1; // opcode: request
    f[22..28].copy_from_slice(&src.0);
    f[28..32].copy_from_slice(&src_ip.octets());
    // f[32..38], the target's hardware address, is what we are asking for.
    f[38..42].copy_from_slice(&target.octets());
    f
}

pub fn parse(f: &[u8]) -> Option<ArpPacket> {
    if f.len() < FRAME_LEN || f[12..14] != ETHERTYPE_ARP || f[14..20] != ARP_IPV4_ETHERNET {
        return None;
    }
    let op = match (f[20], f[21]) {
        (0, 1) => Op::Request,
        (0, 2) => Op::Reply,
        _ => return None,
    };
    let ip = |at: usize| Ipv4Addr::new(f[at], f[at + 1], f[at + 2], f[at + 3]);
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&f[22..28]);
    Some(ArpPacket {
        op,
        sender_mac: Mac(mac),
        sender_ip: ip(28),
        target_ip: ip(38),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = Mac([0x02, 0, 0, 0, 0, 0x0a]);

    #[test]
    fn request_matches_the_wire_format() {
        let f = request(
            A,
            Ipv4Addr::new(10, 0, 0, 1),
            Mac::BROADCAST,
            Ipv4Addr::new(10, 0, 0, 2),
        );
        let expect: [u8; 42] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 0x0a, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1,
            2, 0, 0, 0, 0, 0x0a, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2,
        ];
        assert_eq!(f, expect);
        let p = parse(&f).unwrap();
        assert_eq!(p.op, Op::Request);
        assert_eq!(p.sender_mac, A);
        assert_eq!(p.sender_ip, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(p.target_ip, Ipv4Addr::new(10, 0, 0, 2));
    }

    #[test]
    fn parse_rejects_what_is_not_ipv4_arp() {
        let good = request(A, Ipv4Addr::LOCALHOST, Mac::BROADCAST, Ipv4Addr::LOCALHOST);
        assert!(parse(&good[..41]).is_none());
        assert!(parse(&[]).is_none());
        for (at, v) in [(12, 0x86), (15, 6), (16, 0x86), (18, 8), (19, 16), (21, 3)] {
            let mut bad = good;
            bad[at] = v;
            assert!(parse(&bad).is_none(), "byte {at}");
        }
        // Ethernet pads short frames to 60 bytes.
        let mut padded = good.to_vec();
        padded.resize(60, 0);
        assert!(parse(&padded).is_some());
    }

    #[test]
    fn mac_text_round_trip() {
        let m: Mac = "de:ad:BE:ef:00:01".parse().unwrap();
        assert_eq!(m.to_string(), "de:ad:be:ef:00:01");
        for bad in [
            "",
            "de:ad",
            "de:ad:be:ef:00:01:02",
            "+e:ad:be:ef:00:01",
            "zz:ad:be:ef:00:01",
        ] {
            assert!(bad.parse::<Mac>().is_err(), "{bad}");
        }
        assert!(m.is_unicast() && m.is_locally_administered());
        assert!(!Mac::BROADCAST.is_unicast() && !Mac([0; 6]).is_unicast());
    }
}
