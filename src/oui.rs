//! MAC address -> manufacturer, from the IEEE list the distribution installs.
//!
//! On Arch and CachyOS the list comes with systemd (`20-OUI.hwdb`) and with the
//! `hwdata` package, so netpulse does not carry a copy that would go stale.

use std::collections::HashMap;
use std::fs;

use crate::arp::Mac;

const SOURCES: &[&str] = &[
    "/usr/lib/udev/hwdb.d/20-OUI.hwdb",
    "/lib/udev/hwdb.d/20-OUI.hwdb",
    "/usr/share/hwdata/oui.txt",
    "/usr/share/ieee-data/oui.txt",
    "/var/lib/ieee-data/oui.txt",
];

/// Prefixes are 24, 28 or 36 bits long: 6, 7 or 9 hex digits.
const PREFIX_DIGITS: [u32; 3] = [9, 7, 6];

#[derive(Default)]
pub struct Vendors {
    map: HashMap<(u32, u64), Box<str>>,
}

impl Vendors {
    pub fn load() -> Self {
        for path in SOURCES {
            if let Ok(bytes) = fs::read(path) {
                let v = Self::parse(&String::from_utf8_lossy(&bytes));
                if !v.map.is_empty() {
                    return v;
                }
            }
        }
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    fn parse(text: &str) -> Self {
        let mut map = HashMap::new();
        let mut pending: Option<(u32, u64)> = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("OUI:") {
                // systemd: "OUI:001BC5000*", then " ID_OUI_FROM_DATABASE=Name"
                pending = key(rest.trim_end().trim_end_matches('*'));
            } else if let Some(name) = line.trim_start().strip_prefix("ID_OUI_FROM_DATABASE=") {
                if let Some(k) = pending.take() {
                    insert(&mut map, k, name);
                }
            } else if let Some((prefix, name)) = line.split_once("(hex)") {
                // IEEE: "00-00-0C   (hex)\t\tCisco Systems, Inc"
                if let Some(k) = key(&prefix.trim().replace('-', "")) {
                    insert(&mut map, k, name);
                }
            }
        }
        Vendors { map }
    }

    /// The most specific match wins: a 28 or 36 bit block belongs to a
    /// different company than the 24 bit block around it.
    pub fn lookup(&self, mac: Mac) -> Option<&str> {
        let full = mac.0.iter().fold(0u64, |a, b| a << 8 | u64::from(*b));
        PREFIX_DIGITS
            .iter()
            .find_map(|d| self.map.get(&(*d, full >> (4 * (12 - d)))))
            .map(|s| &**s)
    }
}

fn key(hex: &str) -> Option<(u32, u64)> {
    let digits = hex.len() as u32;
    if !PREFIX_DIGITS.contains(&digits) || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some((digits, u64::from_str_radix(hex, 16).ok()?))
}

fn insert(map: &mut HashMap<(u32, u64), Box<str>>, k: (u32, u64), name: &str) {
    let name = name.trim();
    if !name.is_empty() {
        map.insert(k, name.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_systemd_format_and_prefers_longer_prefixes() {
        let v = Vendors::parse(
            "# comment\n\nOUI:00000C*\n ID_OUI_FROM_DATABASE=Cisco Systems, Inc\n\n\
             OUI:001BC5*\n ID_OUI_FROM_DATABASE=IEEE Registration Authority\n\n\
             OUI:001BC5000*\n ID_OUI_FROM_DATABASE=Converging Systems Inc.\n",
        );
        assert_eq!(v.len(), 3);
        let at = |m: &str| v.lookup(m.parse().unwrap()).map(str::to_string);
        assert_eq!(at("00:00:0c:12:34:56").unwrap(), "Cisco Systems, Inc");
        assert_eq!(at("00:1b:c5:00:01:02").unwrap(), "Converging Systems Inc.");
        assert_eq!(
            at("00:1b:c5:99:01:02").unwrap(),
            "IEEE Registration Authority"
        );
        assert_eq!(at("aa:bb:cc:00:00:00"), None);
    }

    #[test]
    fn reads_the_ieee_format() {
        let v = Vendors::parse(
            "OUI/MA-L\tOrganization\r\n\r\n00-00-0C   (hex)\t\tCisco Systems, Inc\r\n\
             00000C     (base 16)\t\tCisco Systems, Inc\r\n",
        );
        assert_eq!(v.len(), 1);
        assert_eq!(
            v.lookup("00:00:0c:00:00:01".parse().unwrap()),
            Some("Cisco Systems, Inc")
        );
    }
}
