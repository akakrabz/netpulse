//! The formats devices answer in: DNS, NetBIOS, SNMP, certificates, UPnP and
//! web pages. Building and reading bytes only, nothing here touches a socket.
//!
//! Every byte read here was written by somebody else, so lengths are checked,
//! nothing recurses, and text comes out as one short line without control
//! characters.

use std::net::Ipv4Addr;

use crate::devices::clean_text;

/// The longest text kept of anything a device says about itself.
pub const MAX_TEXT: usize = 120;

/// One tidy line, or `None` if nothing is left of it.
pub fn line(s: &str) -> Option<String> {
    let words: Vec<&str> = s.split_whitespace().take(40).collect();
    clean_text(&words.join(" "), MAX_TEXT)
}

fn line_of(b: &[u8]) -> Option<String> {
    line(&String::from_utf8_lossy(b))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let two = b.get(at..at + 2)?;
    Some(u16::from_be_bytes([two[0], two[1]]))
}

// ---------------------------------------------------------------- DNS ----

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
/// The top bit of the class means something else in mDNS answers.
const CACHE_FLUSH: u16 = 0x8000;
const MAX_RECORDS: usize = 256;

/// The labels of a name. In DNS-SD they are free text and may contain dots.
pub type Name = Vec<String>;

pub fn name(dotted: &str) -> Name {
    dotted.split('.').map(str::to_string).collect()
}

/// `a` and `b` name the same thing.
pub fn same_name(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

#[derive(Debug, Clone, PartialEq)]
pub enum Data {
    A(Ipv4Addr),
    Ptr(Name),
    Srv(Name),
    Txt(Vec<(String, String)>),
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub name: Name,
    pub data: Data,
}

/// A query with these questions, all of class IN.
pub fn dns_query(id: u16, questions: &[(Name, u16)]) -> Vec<u8> {
    let mut b = Vec::with_capacity(512);
    b.extend(id.to_be_bytes());
    b.extend([0, 0]);
    b.extend((questions.len() as u16).to_be_bytes());
    b.extend([0; 6]);
    for (name, kind) in questions {
        for label in name {
            let label = label.as_bytes();
            let label = &label[..label.len().min(63)];
            b.push(label.len() as u8);
            b.extend(label);
        }
        b.push(0);
        b.extend(kind.to_be_bytes());
        b.extend(CLASS_IN.to_be_bytes());
    }
    b
}

/// The ID and the records of a well-formed answer. Records after a broken one
/// are left out.
pub fn dns_answer(b: &[u8]) -> Option<(u16, Vec<Record>)> {
    let flags = u16_at(b, 2)?;
    // An answer, to a standard query, without an error (RFC 6762, 18.2-18.11).
    if flags & 0x8000 == 0 || flags & 0x780f != 0 {
        return None;
    }
    let count = |at| u16_at(b, at).map(usize::from);
    let questions = count(4)?;
    let records = count(6)? + count(8)? + count(10)?;
    let mut at = 12;
    for _ in 0..questions.min(MAX_RECORDS) {
        read_name(b, &mut at)?;
        at += 4;
    }
    let mut out = Vec::new();
    for _ in 0..records.min(MAX_RECORDS) {
        match read_record(b, &mut at) {
            Some(r) => out.push(r),
            None => break,
        }
    }
    Some((u16_at(b, 0)?, out))
}

fn read_record(b: &[u8], at: &mut usize) -> Option<Record> {
    let name = read_name(b, at)?;
    let kind = u16_at(b, *at)?;
    let class = u16_at(b, *at + 2)? & !CACHE_FLUSH;
    let len = usize::from(u16_at(b, *at + 8)?);
    let start = *at + 10;
    let value = b.get(start..start + len)?;
    *at = start + len;
    let name_at = |from: usize| {
        let mut at = from;
        read_name(b, &mut at).filter(|_| at <= start + len)
    };
    let data = match kind {
        _ if class != CLASS_IN => Data::Other,
        TYPE_A => Data::A(Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?)),
        TYPE_PTR => Data::Ptr(name_at(start)?),
        TYPE_SRV if len > 6 => Data::Srv(name_at(start + 6)?),
        TYPE_TXT => Data::Txt(read_txt(value)),
        _ => Data::Other,
    };
    Some(Record { name, data })
}

/// Reads a name and moves `at` behind it. A pointer has to lead further back
/// each time, so a loop cannot be built.
fn read_name(b: &[u8], at: &mut usize) -> Option<Name> {
    let mut labels = Vec::new();
    let mut pos = *at;
    let mut segment = pos;
    let mut after = None;
    let mut size = 0;
    loop {
        let len = usize::from(*b.get(pos)?);
        match len >> 6 {
            0 if len == 0 => break,
            0 => {
                size += len + 1;
                if size > 254 {
                    return None;
                }
                let label = b.get(pos + 1..pos + 1 + len)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                pos += 1 + len;
            }
            3 => {
                let to = usize::from(u16_at(b, pos)? & 0x3fff);
                after.get_or_insert(pos + 2);
                if to >= segment {
                    return None;
                }
                (pos, segment) = (to, to);
            }
            _ => return None,
        }
    }
    *at = after.unwrap_or(pos + 1);
    Some(labels)
}

/// "key=value" strings (RFC 6763, 6.3). Of a repeated key the first counts.
fn read_txt(mut b: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    while let Some((&len, rest)) = b.split_first() {
        let Some(s) = rest.get(..usize::from(len)) else {
            break;
        };
        b = &rest[s.len()..];
        let eq = s.iter().position(|c| *c == b'=').unwrap_or(s.len());
        let key = String::from_utf8_lossy(&s[..eq]).to_ascii_lowercase();
        let known = out.iter().any(|(k, _)| *k == key);
        if key.is_empty() || key.len() > 32 || known || out.len() >= 64 {
            continue;
        }
        let value = s.get(eq + 1..).and_then(line_of).unwrap_or_default();
        out.push((key, value));
    }
    out
}

// ------------------------------------------------------------ NetBIOS ----

#[derive(Debug, Default, Clone, PartialEq)]
pub struct NodeStatus {
    pub name: Option<String>,
    pub group: Option<String>,
    /// Windows gives its MAC address here, Samba leaves it empty.
    pub has_mac: bool,
}

const NBSTAT: u16 = 0x21;

/// "Which names do you hold?" (RFC 1002, 4.2.17), what `nbtstat -A` asks.
pub fn netbios_query(id: u16) -> Vec<u8> {
    let mut b = Vec::with_capacity(50);
    b.extend(id.to_be_bytes());
    b.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    // The name "*" and fifteen zeroes, each half byte as a letter from 'A'.
    b.push(32);
    b.extend(b"CK");
    b.extend([b'A'; 30]);
    b.push(0);
    b.extend(NBSTAT.to_be_bytes());
    b.extend(CLASS_IN.to_be_bytes());
    b
}

pub fn netbios_answer(b: &[u8], id: u16) -> Option<NodeStatus> {
    let (flags, questions, answers) = (u16_at(b, 2)?, u16_at(b, 4)?, u16_at(b, 6)?);
    if u16_at(b, 0)? != id || flags & 0x8000 == 0 || flags & 0xf != 0 || answers == 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..questions.min(4) {
        read_name(b, &mut at)?;
        at += 4;
    }
    read_name(b, &mut at)?;
    if u16_at(b, at)? != NBSTAT {
        return None;
    }
    let len = usize::from(u16_at(b, at + 8)?);
    let data = b.get(at + 10..)?;
    let data = &data[..len.min(data.len())];
    let (&count, rest) = data.split_first()?;
    let names = rest.chunks_exact(18).take(usize::from(count));
    let mut out = NodeStatus::default();
    for n in names {
        // The 16th byte says what the name is for; 0 is the machine itself,
        // or with the top flag its workgroup.
        if n[15] != 0 {
            continue;
        }
        let slot = if n[16] & 0x80 == 0 {
            &mut out.name
        } else {
            &mut out.group
        };
        if slot.is_none() {
            *slot = line_of(&n[..15]);
        }
    }
    let mac = rest.get(18 * usize::from(count)..).and_then(|r| r.get(..6));
    out.has_mac = mac.is_some_and(|m| m.iter().any(|b| *b != 0));
    (out.name.is_some() || out.group.is_some()).then_some(out)
}

// ------------------------------------------- tag, length, value (BER) ----

/// The first element: its tag, its content, and what follows it.
fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let (len, rest) = rest.split_at(n);
        (len.iter().fold(0, |a, b| a << 8 | usize::from(*b)), rest)
    };
    (len <= rest.len()).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The content of the first element if it has this tag, and what follows it.
fn expect(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    element(b)
        .filter(|e| e.0 == tag)
        .map(|(_, value, rest)| (value, rest))
}

/// An element of less than 128 bytes.
fn short(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut b = vec![tag, content.len() as u8];
    b.extend(content);
    b
}

const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;

// --------------------------------------------------------------- SNMP ----

const SYS_DESCR: [u8; 8] = [0x2b, 6, 1, 2, 1, 1, 1, 0];
const SYS_NAME: [u8; 8] = [0x2b, 6, 1, 2, 1, 1, 5, 0];

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Snmp {
    pub descr: Option<String>,
    pub name: Option<String>,
}

/// SNMPv2c, community "public": what are you, and what is your name?
pub fn snmp_query(id: u16) -> Vec<u8> {
    let ask = |oid: &[u8]| short(SEQUENCE, &[&short(OID, &[oid]), &[0x05, 0]]);
    let id = id.to_be_bytes();
    // The zero in front keeps the number from being read as negative.
    let id = short(INTEGER, &[&[0], &id]);
    let zero = short(INTEGER, &[&[0]]);
    let list = short(SEQUENCE, &[&ask(&SYS_DESCR), &ask(&SYS_NAME)]);
    let get = short(0xa0, &[&id, &zero, &zero, &list]);
    let version = short(INTEGER, &[&[1]]);
    short(SEQUENCE, &[&version, &short(OCTETS, &[b"public"]), &get])
}

pub fn snmp_answer(b: &[u8], id: u16) -> Option<Snmp> {
    let (msg, _) = expect(b, SEQUENCE)?;
    let (_, msg) = expect(msg, INTEGER)?;
    let (_, msg) = expect(msg, OCTETS)?;
    let (pdu, _) = expect(msg, 0xa2)?;
    let (got, pdu) = expect(pdu, INTEGER)?;
    if got.iter().fold(0u64, |a, b| a << 8 | u64::from(*b)) != u64::from(id) {
        return None;
    }
    let (_, pdu) = expect(pdu, INTEGER)?;
    let (_, pdu) = expect(pdu, INTEGER)?;
    let (mut list, _) = expect(pdu, SEQUENCE)?;
    let mut out = Snmp::default();
    while let Some((pair, rest)) = expect(list, SEQUENCE) {
        list = rest;
        let Some((oid, value)) = expect(pair, OID) else {
            continue;
        };
        // Something else than text means that it has no answer to this one.
        let text = expect(value, OCTETS).and_then(|(v, _)| line_of(v));
        if oid == SYS_DESCR {
            out.descr = text;
        } else if oid == SYS_NAME {
            out.name = text;
        }
    }
    (out != Snmp::default()).then_some(out)
}

// ------------------------------------------------------- certificates ----

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Cert {
    /// The organisation it was made out to.
    pub maker: Option<String>,
    /// The names it is for, the common name first.
    pub names: Vec<String>,
}

const COMMON_NAME: [u8; 3] = [0x55, 4, 3];
const ORGANISATION: [u8; 3] = [0x55, 4, 10];
const ALT_NAMES: [u8; 3] = [0x55, 0x1d, 17];
const MAX_CERT_NAMES: usize = 6;

/// Who an X.509 certificate is for. Nothing is verified.
pub fn cert(der: &[u8]) -> Option<Cert> {
    let (all, _) = expect(der, SEQUENCE)?;
    let (mut tbs, _) = expect(all, SEQUENCE)?;
    if let Some((_, rest)) = expect(tbs, 0xa0) {
        tbs = rest; // the version
    }
    // Serial number, signature algorithm, issuer, validity.
    for _ in 0..4 {
        tbs = element(tbs)?.2;
    }
    let (mut subject, tbs) = expect(tbs, SEQUENCE)?;
    let mut out = Cert::default();
    while let Some((_, set, rest)) = element(subject) {
        subject = rest;
        let Some((oid, value)) = expect(set, SEQUENCE).and_then(|(s, _)| expect(s, OID)) else {
            continue;
        };
        let text = element(value).and_then(|(_, v, _)| line_of(v));
        if oid == COMMON_NAME {
            out.names.extend(text);
        } else if oid == ORGANISATION {
            out.maker = text;
        }
    }
    let mut rest = element(tbs)?.2; // the public key
    while let Some((tag, value, after)) = element(rest) {
        rest = after;
        if tag != 0xa3 {
            continue;
        }
        let mut extensions = expect(value, SEQUENCE)?.0;
        while let Some((e, after)) = expect(extensions, SEQUENCE) {
            extensions = after;
            if let Some((ALT, value)) = expect(e, OID).map(|(o, v)| (o == ALT_NAMES, v)) {
                alt_names(value, &mut out.names);
            }
        }
    }
    out.names.truncate(MAX_CERT_NAMES);
    (out != Cert::default()).then_some(out)
}

/// For matching on "this is the extension".
const ALT: bool = true;

fn alt_names(mut value: &[u8], out: &mut Vec<String>) {
    if let Some((_, rest)) = expect(value, 0x01) {
        value = rest; // "critical"
    }
    let list = expect(value, OCTETS).and_then(|(v, _)| expect(v, SEQUENCE));
    let mut list = list.map_or(&[][..], |(l, _)| l);
    while let Some((tag, value, rest)) = element(list) {
        list = rest;
        // 2 is a DNS name.
        if tag == 0x82 && out.len() < MAX_CERT_NAMES {
            let name = line_of(value).filter(|n| !out.contains(n));
            out.extend(name);
        }
    }
}

// ---------------------------------------------------- pages, UPnP, SSH ----

/// Where `needle` (lower case) starts in `hay`, whatever its case.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// The text of the first `<tag>` in HTML or XML.
fn tagged(doc: &[u8], tag: &str) -> Option<String> {
    let open = format!("<{tag}").to_ascii_lowercase();
    let close = format!("</{tag}").to_ascii_lowercase();
    let mut rest = doc;
    loop {
        rest = &rest[find(rest, open.as_bytes())? + open.len()..];
        // Not `<titlebar>` when looking for `<title>`.
        if matches!(rest.first()?, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            break;
        }
    }
    let text = &rest[rest.iter().position(|c| *c == b'>')? + 1..];
    let text = &text[..find(text, close.as_bytes())?.min(1024)];
    line(&unescape(&String::from_utf8_lossy(text)))
}

pub fn title(html: &[u8]) -> Option<String> {
    tagged(html, "title")
}

/// True once `title` has all it needs.
pub fn has_title(html: &[u8]) -> bool {
    find(html, b"</title").is_some()
}

/// The five entities XML knows and numbers. Nothing a document defines itself.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.bytes().take(10).position(|c| c == b';');
        let c = end.and_then(|end| {
            let number = |digits: &str, radix| {
                let n = u32::from_str_radix(digits, radix).ok()?;
                char::from_u32(n)
            };
            match &rest[1..end] {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                e => match e.strip_prefix("#x").or(e.strip_prefix("#X")) {
                    Some(hex) => number(hex, 16),
                    None => number(e.strip_prefix('#')?, 10),
                },
            }
        });
        match (c, end) {
            (Some(c), Some(end)) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out + rest
}

/// What a device's UPnP description says about the device itself.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Description {
    /// Such as `urn:schemas-upnp-org:device:MediaRenderer:1`.
    pub kind: String,
    pub name: Option<String>,
    pub maker: Option<String>,
    pub model: Option<String>,
    pub number: Option<String>,
}

pub fn description(xml: &[u8]) -> Option<Description> {
    let device = &xml[find(xml, b"<device>")?..];
    // Devices inside the device come after what it says about itself.
    let device = &device[..find(device, b"<devicelist").unwrap_or(device.len())];
    let d = Description {
        kind: tagged(device, "deviceType").unwrap_or_default(),
        name: tagged(device, "friendlyName"),
        maker: tagged(device, "manufacturer"),
        model: tagged(device, "modelName"),
        number: tagged(device, "modelNumber"),
    };
    (d != Description::default()).then_some(d)
}

/// The answer to an M-SEARCH: where the description is, and the software.
pub fn ssdp_answer(b: &[u8]) -> Option<(Option<String>, Option<String>)> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut r = httparse::Response::new(&mut headers);
    // Some leave out the empty line at the end.
    if r.parse(b).is_err() || r.code != Some(200) {
        return None;
    }
    let get = |name: &str| {
        let h = r.headers.iter().find(|h| h.name.eq_ignore_ascii_case(name));
        h.map(|h| String::from_utf8_lossy(h.value).into_owned())
    };
    Some((get("location"), get("server").and_then(|s| line(&s))))
}

/// "SSH-2.0-OpenSSH_9.7p1 Debian-7" as "OpenSSH 9.7p1 Debian-7". Other lines
/// may come first (RFC 4253, 4.2).
pub fn ssh_software(greeting: &[u8]) -> Option<String> {
    let banner = greeting
        .split(|c| *c == b'\n')
        .find(|l| l.starts_with(b"SSH-"))?;
    let banner = String::from_utf8_lossy(banner);
    let software = banner.splitn(3, '-').nth(2)?;
    let (program, comment) = software.split_once(' ').unwrap_or((software, ""));
    line(&format!("{} {comment}", program.replace('_', " ")))
}

// ---------------------------------------------------------- addresses ----

/// A page of the device being looked at. There is no host in it: it is always
/// the device's own address.
#[derive(Debug, Clone, PartialEq)]
pub struct Page {
    pub tls: bool,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Link {
    Here(Page),
    /// Another host, which is not contacted. Its name can be telling.
    Elsewhere(String),
}

/// Where a link given by the device at `ip` leads, seen from `from`.
pub fn follow(link: &str, ip: Ipv4Addr, from: &Page) -> Option<Link> {
    // Anything else could smuggle a second request into the first.
    if link.len() > 512 || !link.bytes().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    let lower = link.to_ascii_lowercase();
    let (tls, rest) = if lower.starts_with("https://") {
        (true, &link[8..])
    } else if lower.starts_with("http://") {
        (false, &link[7..])
    } else if link.starts_with("//") || link.contains("://") || link.starts_with(['?', '#']) {
        return None;
    } else {
        return Some(Link::Here(Page {
            path: format!("/{}", link.trim_start_matches('/')),
            ..from.clone()
        }));
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(end);
    let (host, port) = match host.split_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|p| *p != 0)?),
        None => (host, if tls { 443 } else { 80 }),
    };
    if host.parse() != Ok(ip) {
        let named = host.contains(|c: char| c.is_ascii_alphabetic()) && !host.contains('@');
        return named
            .then(|| line(host))
            .flatten()
            .map(|h| Link::Elsewhere(h.to_ascii_lowercase()));
    }
    let path = path.split('#').next().unwrap_or("");
    let path = match path.starts_with('/') {
        true => path.to_string(),
        false => format!("/{path}"),
    };
    Some(Link::Here(Page { tls, port, path }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(name: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
        let mut b = name.to_vec();
        b.extend(kind.to_be_bytes());
        b.extend([0x80, 1, 0, 0, 0, 120]);
        b.extend((data.len() as u16).to_be_bytes());
        b.extend(data);
        b
    }

    fn message(records: &[Vec<u8>]) -> Vec<u8> {
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, records.len() as u8, 0, 0, 0, 0];
        records.iter().for_each(|r| b.extend(r));
        b
    }

    #[test]
    fn a_query_is_what_the_standard_says() {
        let q = dns_query(7, &[(name("_ipp._tcp.local"), TYPE_PTR)]);
        assert_eq!(
            q,
            *b"\0\x07\0\0\0\x01\0\0\0\0\0\0\x04_ipp\x04_tcp\x05local\0\0\x0c\0\x01"
        );
    }

    #[test]
    fn mdns_answers_are_read_with_their_pointers() {
        // "_ipp._tcp.local" sits at 12, "local" at 22.
        let ptr = record(
            b"\x04_ipp\x04_tcp\x05local\0",
            TYPE_PTR,
            b"\x0aB\xc3\xbcro 2.1x\xc0\x0c",
        );
        let instance = 12 + 17 + 10;
        let link = [0xc0, instance as u8];
        let srv = record(&link, TYPE_SRV, b"\0\0\0\0\x02\x77\x03prn\xc0\x16");
        let txt = record(
            &link,
            TYPE_TXT,
            b"\x09txtvers=1\x0dty=HP LaserJe\x05ty=no\x02=x\x04flag\0",
        );
        let a = record(b"\x03prn\xc0\x16", TYPE_A, &[10, 0, 0, 9]);
        let (id, all) = dns_answer(&message(&[ptr, srv, txt, a])).unwrap();
        assert_eq!(id, 0);
        let full: Name = ["Büro 2.1x", "_ipp", "_tcp", "local"]
            .map(String::from)
            .to_vec();
        assert_eq!(all[0].name, name("_ipp._tcp.local"));
        assert_eq!(all[0].data, Data::Ptr(full.clone()));
        assert!(same_name(&all[1].name, &full));
        assert_eq!(all[1].data, Data::Srv(name("prn.local")));
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_eq!(
            all[2].data,
            Data::Txt(vec![
                pair("txtvers", "1"),
                pair("ty", "HP LaserJe"),
                pair("flag", "")
            ])
        );
        assert_eq!(all[3].data, Data::A(Ipv4Addr::new(10, 0, 0, 9)));
    }

    #[test]
    fn names_that_point_in_circles_end() {
        for bad in [
            &b"\xc0\x0c"[..],         // to itself
            b"\x01a\xc0\x0c",         // to its own start
            b"\xc0\x0e\xc0\x0c",      // to each other
            b"\xc0\xff",              // past the end
            b"\x3fshort",             // longer than the message
            b"\x80\x01",              // a reserved kind of label
            b"\x01a\x01b\x01c\xc0",   // cut off
            b"\xc0\x00\0\0\0\0\0\0a", // into the header, then onwards
        ] {
            let b = message(&[record(bad, TYPE_PTR, bad)]);
            assert_eq!(dns_answer(&b).unwrap().1, [], "{bad:?}");
        }
        // A chain of labels, each adding to the last, stops at 255 bytes.
        let mut b = message(&[]);
        b[7] = 200;
        let mut last = 0u16;
        for i in 0..200 {
            let at = b.len() as u16;
            let mut n = b"\x05aaaaa".to_vec();
            match i {
                0 => n.push(0),
                _ => n.extend((0xc000 | last).to_be_bytes()),
            }
            b.extend(record(&n, 99, b""));
            last = at;
        }
        assert_eq!(dns_answer(&b).unwrap().1.len(), 42);
    }

    #[test]
    fn what_is_no_answer_is_left_alone() {
        assert_eq!(dns_answer(&dns_query(1, &[(name("a"), 1)])), None);
        assert_eq!(dns_answer(b""), None);
        assert_eq!(dns_answer(&[0; 11]), None);
        let mut b = message(&[]);
        b[3] = 3; // "no such name"
        assert_eq!(dns_answer(&b), None);
        b[3] = 0;
        b[7] = 0xff; // promises 255 records
        assert_eq!(dns_answer(&b).unwrap().1, []);
    }

    #[test]
    fn netbios_names() {
        let q = netbios_query(0x1234);
        assert_eq!(q.len(), 50);
        assert_eq!(&q[12..46], b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0");

        let mut b = b"\x12\x34\x84\0\0\0\0\x01\0\0\0\0".to_vec();
        b.extend(&q[12..46]);
        b.extend(b"\0\x21\0\x01\0\0\0\0\0\x65\x03");
        b.extend(b"DESKTOP-4F2K9QL\0\x04\0");
        b.extend(b"WORKGROUP      \0\x84\0");
        b.extend(b"DESKTOP-4F2K9QL\x20\x04\0");
        b.extend([0x3c, 0x7c, 0x3f, 1, 2, 3]);
        b.extend([0; 40]);
        let got = netbios_answer(&b, 0x1234).unwrap();
        assert_eq!(got.name.as_deref(), Some("DESKTOP-4F2K9QL"));
        assert_eq!(got.group.as_deref(), Some("WORKGROUP"));
        assert!(got.has_mac);
        assert_eq!(netbios_answer(&b, 0x1235), None);
        for cut in 0..b.len() {
            let _ = netbios_answer(&b[..cut], 0x1234);
        }
        b[56] = 255; // more names than there are
        assert!(netbios_answer(&b, 0x1234).is_some());
    }

    #[test]
    fn snmp_question_and_answer() {
        let q = snmp_query(0x0102);
        assert_eq!(
            q,
            [
                &b"\x30\x36\x02\x01\x01\x04\x06public\xa0\x29\x02\x03\0\x01\x02\x02\x01\0\x02\x01\0"[..],
                b"\x30\x1c\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\0\x05\0",
                b"\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x05\0\x05\0",
            ]
            .concat()
        );
        let pair =
            |oid: &[u8], tag, v: &[u8]| short(SEQUENCE, &[&short(OID, &[oid]), &short(tag, &[v])]);
        let answer = |tag| {
            let list = short(
                SEQUENCE,
                &[
                    &pair(&SYS_DESCR, tag, b"RouterOS\r\n RB750"),
                    &pair(&SYS_NAME, OCTETS, b"attic"),
                ],
            );
            let pdu = short(0xa2, &[&[2, 2, 1, 2], &[2, 1, 0], &[2, 1, 0], &list]);
            short(SEQUENCE, &[&[2, 1, 1], &[4, 1, b'p'], &pdu])
        };
        let got = snmp_answer(&answer(OCTETS), 0x0102).unwrap();
        assert_eq!(got.descr.as_deref(), Some("RouterOS RB750"));
        assert_eq!(got.name.as_deref(), Some("attic"));
        // 0x80: "no such object"
        assert_eq!(snmp_answer(&answer(0x80), 0x0102).unwrap().descr, None);
        assert_eq!(snmp_answer(&answer(OCTETS), 0x0103), None);
        for cut in 0..60 {
            assert_eq!(snmp_answer(&answer(OCTETS)[..cut], 0x0102), None);
        }
        // Lengths that promise more than there is, or no length at all.
        for bad in [
            &b"\x30\x84\xff\xff\xff\xff\x02"[..],
            b"\x30\x80\0\0",
            b"\x30",
        ] {
            assert_eq!(snmp_answer(bad, 1), None);
        }
    }

    /// openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1
    ///   -nodes -subj "/O=Synology Inc./CN=nas.example" -addext
    ///   "subjectAltName=DNS:nas.example,DNS:nas.local,IP:10.0.0.2"
    const CERT: &str = include_str!("testdata/cert.hex");

    #[test]
    fn certificate_names() {
        let hex: Vec<char> = CERT.chars().filter(|c| !c.is_whitespace()).collect();
        let der: Vec<u8> = hex
            .chunks(2)
            .map(|p| u8::from_str_radix(&p.iter().collect::<String>(), 16).unwrap())
            .collect();
        let got = cert(&der).unwrap();
        assert_eq!(got.maker.as_deref(), Some("Synology Inc."));
        assert_eq!(got.names, ["nas.example", "nas.local"]);
        for cut in 0..der.len() {
            let _ = cert(&der[..cut]);
        }
    }

    #[test]
    fn titles_of_pages() {
        let t = |s: &str| title(s.as_bytes());
        assert_eq!(
            t("<html><TITLE lang=en>\n FRITZ!Box\r\n 7590 &amp; co&#46; </Title>").as_deref(),
            Some("FRITZ!Box 7590 & co.")
        );
        assert_eq!(
            t("<titlebar>no</titlebar><title>yes</title>").unwrap(),
            "yes"
        );
        assert_eq!(t("<title>never closed"), None);
        assert_eq!(t("<title>  </title>"), None);
        assert_eq!(t("<title"), None);
        assert_eq!(t("<title>a\u{202e}b\u{7}c</title>").unwrap(), "abc");
        assert_eq!(t("<title>&#x110000;&bad;&;&").as_deref(), None);
        assert_eq!(
            t("<title>&#x110000;&bad;&</title>").unwrap(),
            "&#x110000;&bad;&"
        );
        let long = format!("<title>{}</title>", "ä".repeat(5000));
        assert_eq!(t(&long).unwrap().chars().count(), MAX_TEXT);
    }

    #[test]
    fn upnp_descriptions() {
        let xml = br#"<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0">
            <device><deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType>
            <friendlyName>10.0.0.7 - Sonos One</friendlyName>
            <manufacturer>Sonos, Inc.</manufacturer><modelNumber>S18</modelNumber>
            <modelName>Sonos One</modelName>
            <deviceList><device><friendlyName>inner</friendlyName>
            <modelDescription>x</modelDescription></device></deviceList></device></root>"#;
        let d = description(xml).unwrap();
        assert_eq!(d.kind, "urn:schemas-upnp-org:device:ZonePlayer:1");
        assert_eq!(d.name.as_deref(), Some("10.0.0.7 - Sonos One"));
        assert_eq!(d.maker.as_deref(), Some("Sonos, Inc."));
        assert_eq!(d.model.as_deref(), Some("Sonos One"));
        assert_eq!(description(b"<root></root>"), None);
        assert_eq!(description(b"<device></device>"), None);

        let answer = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age = 1800\r\nEXT:\r\n\
            Location: http://10.0.0.7:1400/xml/device_description.xml\r\n\
            SERVER: Linux UPnP/1.0 Sonos/70.3\r\nST: upnp:rootdevice\r\n\r\n";
        let (link, server) = ssdp_answer(answer).unwrap();
        assert_eq!(
            link.unwrap(),
            "http://10.0.0.7:1400/xml/device_description.xml"
        );
        assert_eq!(server.unwrap(), "Linux UPnP/1.0 Sonos/70.3");
        assert_eq!(ssdp_answer(b"NOTIFY * HTTP/1.1\r\n\r\n"), None);
        assert_eq!(ssdp_answer(b"HTTP/1.1 404 No\r\n\r\n"), None);
    }

    #[test]
    fn ssh_greetings() {
        let s = |b: &[u8]| ssh_software(b);
        assert_eq!(
            s(b"SSH-2.0-OpenSSH_9.7p1 Debian-7\r\n").unwrap(),
            "OpenSSH 9.7p1 Debian-7"
        );
        assert_eq!(
            s(b"Welcome\r\nSSH-1.99-dropbear_2022.83\n").unwrap(),
            "dropbear 2022.83"
        );
        assert_eq!(
            s(b"SSH-2.0-OpenSSH_for_Windows_9.5\r\n").unwrap(),
            "OpenSSH for Windows 9.5"
        );
        assert_eq!(s(b"220 ftp ready\r\n"), None);
        assert_eq!(s(b"SSH-"), None);
    }

    #[test]
    fn links_stay_on_the_device() {
        let ip = Ipv4Addr::new(10, 0, 0, 7);
        let from = Page {
            tls: false,
            port: 8080,
            path: "/".into(),
        };
        let here = |tls, port, path: &str| {
            Some(Link::Here(Page {
                tls,
                port,
                path: path.into(),
            }))
        };
        let f = |l: &str| follow(l, ip, &from);
        assert_eq!(f("/login?a=1"), here(false, 8080, "/login?a=1"));
        assert_eq!(f("login.html"), here(false, 8080, "/login.html"));
        assert_eq!(f("https://10.0.0.7"), here(true, 443, "/"));
        assert_eq!(f("HTTP://10.0.0.7:81/x#y"), here(false, 81, "/x"));
        assert_eq!(f("http://10.0.0.7?q"), here(false, 80, "/?q"));
        assert_eq!(
            f("http://Router.example/x"),
            Some(Link::Elsewhere("router.example".into()))
        );
        for bad in [
            "http://10.0.0.8/",
            "http://10.0.0.7@10.0.0.8/",
            "http://user@evil.example/",
            "http://167772167/",
            "http://010.0.0.7/",
            "http://10.0.0.7:0/",
            "http://10.0.0.7:99999/",
            "http://[::1]/",
            "//10.0.0.8/",
            "file:///etc/passwd",
            "gopher://10.0.0.7/",
            "/a b",
            "/a\r\nX: y",
            "http://10.0.0.7/\u{e9}",
            "",
        ]
        .iter()
        .filter(|l| !l.is_empty())
        {
            assert_eq!(f(bad), None, "{bad}");
        }
        assert_eq!(f(&format!("/{}", "a".repeat(600))), None);
    }
}
