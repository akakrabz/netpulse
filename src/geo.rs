//! Whose is an address on the internet, and in which country is it registered?
//!
//! The answers come from a list of all networks that iptoasn.com publishes for
//! everybody to use. netpulse gets it about once a week, keeps a compact copy
//! and looks addresses up in that, so nobody learns which ones are looked up.
//!
//! The country is where the network is registered, not where the server stands.

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::thread;
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use flate2::Crc;
use serde::Serialize;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::Agent;

use crate::util::{
    boottime, lock, now_secs, random_bytes, read, release_memory, replace_file, write,
};

pub const DEFAULT_URL: &str = "https://iptoasn.com/data/ip2asn-combined.tsv.gz";

const WEEK: u64 = 7 * 86_400;
/// Up to this much is added to a week, so that not everybody comes at once.
const SPREAD: f64 = 12.0 * 3600.0;
/// How often to see whether it is time. The machine may sleep, and its clock may
/// be set, so there is no single long sleep.
const NAP: Duration = Duration::from_secs(20);

/// The real list has about 8 MB, unpacked 40 MB.
const MOST_PACKED: u64 = 64 << 20;
const MOST_UNPACKED: u64 = 200 << 20;
/// It has about 500 000 IPv4 and 200 000 IPv6 ranges, and 80 000 owners. Several
/// times that would take too much memory, and far fewer are not the whole list.
const MOST_V4: usize = 1_500_000;
const MOST_V6: usize = 800_000;
const MOST_PLACES: usize = 300_000;
const LEAST: Least = Least {
    v4: 100_000,
    v6: 20_000,
};
/// One bad line in this many is let pass.
const BAD_LINES: usize = 100;
const LONGEST_LINE: u64 = 4096;
const LONGEST_NAME: usize = 100;

const GIVE_UP: Duration = Duration::from_secs(20);
const LONGEST_DOWNLOAD: Duration = Duration::from_secs(20 * 60);

// ---------------------------------------------------------- for others ----

#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    pub owner: Option<String>,
    /// Two capital letters.
    pub country: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Status {
    /// "off", "loading", "ready" or "error". An old list is still "ready" if
    /// getting a new one fails.
    pub state: &'static str,
    /// When the list was downloaded, in seconds since 1970.
    pub t: Option<u64>,
    /// Why the last download failed.
    pub error: Option<String>,
}

pub struct Geo {
    /// `None`: turned off.
    url: Option<String>,
    file: Option<PathBuf>,
    list: RwLock<Option<List>>,
    error: Mutex<Option<String>>,
}

impl Geo {
    /// `url` is where the list comes from, or `None` to do without. Reads and
    /// downloads nothing yet: `run` does.
    pub fn new(state_dir: Option<&Path>, url: Option<&str>) -> Geo {
        Geo {
            url: url.map(str::to_string),
            file: state_dir.map(|d| d.join("owners.bin")),
            list: RwLock::default(),
            error: Mutex::default(),
        }
    }

    /// `None` for addresses in private networks, and if nothing is known.
    pub fn lookup(&self, ip: IpAddr) -> Option<Place> {
        let ip = public(ip)?;
        read(&self.list).as_ref()?.lookup(ip)
    }

    pub fn status(&self) -> Status {
        let t = read(&self.list).as_ref().map(|l| l.t);
        let error = lock(&self.error).clone();
        let state = match (&self.url, t, &error) {
            (None, ..) => "off",
            (_, Some(_), _) => "ready",
            (_, None, Some(_)) => "error",
            (_, None, None) => "loading",
        };
        Status { state, t, error }
    }

    /// Loads the copy from last time and keeps it up to date for as long as the
    /// program runs. Returns at once if it is turned off.
    pub fn run(&self) {
        let Some(url) = &self.url else {
            return;
        };
        self.load();
        release_memory();
        let mut spread = (random() * SPREAD) as u64;
        let mut failed = 0;
        let mut not_before = 0.0;
        loop {
            if self.is_due(now_secs(), spread) && boottime() >= not_before {
                match fetch(url, LEAST) {
                    Ok(list) => {
                        self.accept(list);
                        failed = 0;
                        spread = (random() * SPREAD) as u64;
                    }
                    Err(e) => {
                        failed += 1;
                        if failed == 1 {
                            log!("netpulse: no new list of network owners: {}", e.text);
                        }
                        let wait = pause(failed, e.answered, random());
                        not_before = boottime() + wait.as_secs_f64();
                        *lock(&self.error) = Some(e.text);
                    }
                }
                release_memory();
            }
            thread::sleep(NAP);
        }
    }

    /// A list from the future means that the clock was wrong, then or now.
    fn is_due(&self, now: u64, spread: u64) -> bool {
        let t = read(&self.list).as_ref().map(|l| l.t);
        t.is_none_or(|t| now.abs_diff(t) >= WEEK + spread)
    }

    fn load(&self) {
        let Some(path) = &self.file else {
            return;
        };
        let bytes = match fs::File::open(path) {
            Ok(f) => {
                let mut bytes = Vec::new();
                let most = MOST_UNPACKED;
                f.take(most).read_to_end(&mut bytes).map(|_| bytes)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => Err(e),
        };
        let list = bytes.map(|b| List::unpack(&b));
        match list {
            Ok(Some(list)) => *write(&self.list) = Some(list),
            // It is only a copy, and a new one is on the way.
            Ok(None) => log!("netpulse: {} is damaged, getting it anew", path.display()),
            Err(e) => log!("netpulse: cannot read {}: {e}", path.display()),
        }
    }

    fn accept(&self, list: List) {
        let packed = self.file.as_ref().map(|path| (path, list.pack()));
        *write(&self.list) = Some(list);
        *lock(&self.error) = None;
        if let Some((path, bytes)) = packed {
            if let Err(e) = replace_file(path, &bytes) {
                log!("netpulse: could not save the list of network owners: {e}");
            }
        }
    }
}

/// From 0 to 1.
fn random() -> f64 {
    let two = random_bytes(2).unwrap_or_default();
    two.iter().fold(0.0, |a, b| (a + f64::from(*b)) / 256.0)
}

/// How long to wait after so many failures in a row. A server that cannot be
/// reached is asked again soon, since the internet may just have come back. One
/// that answers with something else has a problem that takes longer to go away.
fn pause(failed: u32, answered: bool, random: f64) -> Duration {
    let (first, most) = if answered {
        (600.0, 12.0 * 3600.0)
    } else {
        (30.0, 900.0)
    };
    let secs = f64::min(first * 2f64.powi(failed.clamp(1, 20) as i32 - 1), most);
    Duration::from_secs_f64(secs * (1.0 + random / 4.0))
}

// ------------------------------------------------------------ download ----

struct Problem {
    text: String,
    /// There is a server, but what it says is no use.
    answered: bool,
}

fn fetch(url: &str, least: Least) -> Result<List, Problem> {
    let tls = TlsConfig::builder()
        // The certificates the system trusts.
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    let agent: Agent = Agent::config_builder()
        .tls_config(tls)
        .https_only(url.starts_with("https://"))
        .user_agent(concat!("netpulse/", env!("CARGO_PKG_VERSION")))
        .timeout_resolve(Some(GIVE_UP))
        .timeout_connect(Some(GIVE_UP))
        .timeout_recv_response(Some(GIVE_UP))
        .timeout_per_read(Some(GIVE_UP))
        .timeout_global(Some(LONGEST_DOWNLOAD))
        .build()
        .into();
    let host = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = host.split('/').next().unwrap_or(host);

    let mut resp = agent.get(url).call().map_err(|e| match e {
        ureq::Error::StatusCode(code) => Problem {
            text: format!("{host} answered with error {code}"),
            answered: true,
        },
        // An odd certificate comes as an I/O error too.
        ureq::Error::Io(e) if e.kind() == io::ErrorKind::InvalidData => Problem {
            text: format!("{host}: {e}"),
            answered: true,
        },
        ureq::Error::Io(_)
        | ureq::Error::Timeout(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed => Problem {
            text: format!("{host} cannot be reached"),
            answered: false,
        },
        e => Problem {
            text: format!("{host}: {e}"),
            answered: true,
        },
    })?;
    let body = resp.body_mut().with_config().limit(MOST_PACKED).reader();
    List::parse(body, now_secs(), least).map_err(|e| Problem {
        text: format!("the list from {host} is no good: {e}"),
        answered: true,
    })
}

// ------------------------------------------------------------ the list ----

/// Index into `List::places` for addresses that are nobody's.
const NOBODY: u32 = 0;
const NO_COUNTRY: [u8; 2] = [0, 0];
/// Changes with the format of the file.
const MAGIC: &[u8; 8] = b"npowner1";

/// An address as a number.
trait Address: Copy + Ord + Default {
    fn next(self) -> Option<Self>;
}

impl Address for u32 {
    fn next(self) -> Option<u32> {
        self.checked_add(1)
    }
}

impl Address for u128 {
    fn next(self) -> Option<u128> {
        self.checked_add(1)
    }
}

/// Range `i` goes from `starts[i]` to just before `starts[i + 1]`, and belongs to
/// `places[i]`. There are no gaps: what is nobody's is a range too.
#[derive(Default, PartialEq, Debug)]
struct Ranges<A> {
    starts: Vec<A>,
    places: Vec<u32>,
}

impl<A: Address> Ranges<A> {
    /// Takes (first address, last address, place). If two overlap, the one that
    /// begins first gets what they share.
    fn new(mut list: Vec<(A, A, u32)>) -> Ranges<A> {
        list.sort_unstable_by_key(|r| r.0);
        let mut r = Ranges {
            starts: Vec::with_capacity(list.len()),
            places: Vec::with_capacity(list.len()),
        };
        // The first address that no range covers yet.
        let mut free = Some(A::default());
        for (start, end, place) in list {
            let Some(at) = free.filter(|at| *at <= end) else {
                continue;
            };
            if at < start {
                r.push(at, NOBODY);
            }
            r.push(start.max(at), place);
            free = end.next();
        }
        if let Some(at) = free {
            r.push(at, NOBODY);
        }
        r.starts.shrink_to_fit();
        r.places.shrink_to_fit();
        r
    }

    fn push(&mut self, start: A, place: u32) {
        if self.places.last() != Some(&place) {
            self.starts.push(start);
            self.places.push(place);
        }
    }

    fn find(&self, ip: A) -> u32 {
        let after = self.starts.partition_point(|s| *s <= ip);
        let place = after.checked_sub(1).and_then(|i| self.places.get(i));
        place.copied().unwrap_or(NOBODY)
    }
}

/// An owner and a country. The name is the part of `List::names` from the end
/// of the name before to `end`.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Entry {
    end: u32,
    country: [u8; 2],
}

/// All networks of the internet, in about 10 MB: every owner is there only once.
#[derive(PartialEq, Debug)]
struct List {
    t: u64,
    v4: Ranges<u32>,
    v6: Ranges<u128>,
    places: Vec<Entry>,
    names: String,
}

/// So many ranges make a list that can be believed.
#[derive(Clone, Copy)]
struct Least {
    v4: usize,
    v6: usize,
}

impl List {
    fn lookup(&self, ip: IpAddr) -> Option<Place> {
        let place = match ip {
            IpAddr::V4(ip) => self.v4.find(ip.into()),
            IpAddr::V6(ip) => self.v6.find(ip.into()),
        };
        if place == NOBODY {
            return None;
        }
        let i = place as usize;
        let entry = self.places.get(i)?;
        let from = self.places.get(i - 1)?.end as usize;
        let name = self.names.get(from..entry.end as usize)?;
        let country = std::str::from_utf8(&entry.country).ok()?;
        Some(Place {
            owner: (!name.is_empty()).then(|| name.to_string()),
            country: (entry.country != NO_COUNTRY).then(|| country.to_string()),
        })
    }

    /// Reads the list as it is published: gzip, and in it lines such as
    /// `1.0.0.0 1.0.0.255 13335 US CLOUDFLARENET`, with tabs in between.
    fn parse(packed: impl Read, t: u64, least: Least) -> Result<List, String> {
        let mut text = BufReader::new(MultiGzDecoder::new(packed)).take(MOST_UNPACKED);
        let mut b = Builder::default();
        let (mut lines, mut bad) = (0usize, 0usize);
        let mut line = Vec::new();
        loop {
            line.clear();
            let mut one = text.by_ref().take(LONGEST_LINE);
            let n = one
                .read_until(b'\n', &mut line)
                .map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            if n as u64 == LONGEST_LINE {
                return Err("it has a line that does not end".into());
            }
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            lines += 1;
            bad += usize::from(b.add(line).is_none());
            if b.v4.len() > MOST_V4 || b.v6.len() > MOST_V6 || b.places.len() > MOST_PLACES {
                return Err("it is too long".into());
            }
        }
        if text.limit() == 0 {
            return Err("it is too long".into());
        }
        if bad > lines / BAD_LINES {
            return Err(format!("{bad} of {lines} lines make no sense"));
        }
        if b.v4.len() < least.v4 || b.v6.len() < least.v6 {
            return Err(format!(
                "it has only {} IPv4 and {} IPv6 networks",
                b.v4.len(),
                b.v6.len()
            ));
        }
        b.names.shrink_to_fit();
        b.places.shrink_to_fit();
        Ok(List {
            t,
            v4: Ranges::new(b.v4),
            v6: Ranges::new(b.v6),
            places: b.places,
            names: b.names,
        })
    }

    /// The copy on disk: the numbers of all parts, the parts, and a checksum.
    fn pack(&self) -> Vec<u8> {
        let size = 8 * (self.v4.starts.len() + self.places.len())
            + 20 * self.v6.starts.len()
            + self.names.len();
        let mut out = Vec::with_capacity(size + 64);
        out.extend(MAGIC);
        out.extend(self.t.to_le_bytes());
        for n in [
            self.v4.starts.len(),
            self.v6.starts.len(),
            self.places.len(),
            self.names.len(),
        ] {
            out.extend((n as u64).to_le_bytes());
        }
        out.extend(self.v4.starts.iter().flat_map(|n| n.to_le_bytes()));
        out.extend(self.v4.places.iter().flat_map(|n| n.to_le_bytes()));
        out.extend(self.v6.starts.iter().flat_map(|n| n.to_le_bytes()));
        out.extend(self.v6.places.iter().flat_map(|n| n.to_le_bytes()));
        out.extend(self.places.iter().flat_map(|p| p.end.to_le_bytes()));
        out.extend(self.places.iter().flat_map(|p| p.country));
        out.extend(self.names.as_bytes());
        out.extend(checksum(&out).to_le_bytes());
        out
    }

    fn unpack(bytes: &[u8]) -> Option<List> {
        let (bytes, sum) = bytes.split_last_chunk::<4>()?;
        if checksum(bytes) != u32::from_le_bytes(*sum) {
            return None;
        }
        let mut left = bytes.strip_prefix(MAGIC)?;
        let mut take = |count: u64, size: u64| {
            let n = usize::try_from(count.checked_mul(size)?).ok()?;
            let (part, rest) = left.split_at_checked(n)?;
            left = rest;
            Some(part)
        };
        let head = numbers(take(5, 8)?, u64::from_le_bytes);
        let [t, v4, v6, places, names] = head[..] else {
            return None;
        };
        let v4 = Ranges {
            starts: numbers(take(v4, 4)?, u32::from_le_bytes),
            places: numbers(take(v4, 4)?, u32::from_le_bytes),
        };
        let v6 = Ranges {
            starts: numbers(take(v6, 16)?, u128::from_le_bytes),
            places: numbers(take(v6, 4)?, u32::from_le_bytes),
        };
        let ends = numbers(take(places, 4)?, u32::from_le_bytes);
        let countries = numbers(take(places, 2)?, |c: [u8; 2]| c);
        let places = ends.into_iter().zip(countries);
        Some(List {
            t,
            v4,
            v6,
            places: places
                .map(|(end, country)| Entry { end, country })
                .collect(),
            names: String::from_utf8(take(names, 1)?.to_vec()).ok()?,
        })
    }
}

fn numbers<const N: usize, T>(bytes: &[u8], make: fn([u8; N]) -> T) -> Vec<T> {
    let chunks = bytes.chunks_exact(N);
    chunks.filter_map(|c| c.try_into().ok()).map(make).collect()
}

fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

/// Collects the lines of the list.
struct Builder {
    v4: Vec<(u32, u32, u32)>,
    v6: Vec<(u128, u128, u32)>,
    places: Vec<Entry>,
    names: String,
    /// Country and description as published, and the place they stand for.
    known: HashMap<Box<str>, u32>,
    /// The same by the name made of them, since several can end up equal.
    named: HashMap<(Box<str>, [u8; 2]), u32>,
}

impl Default for Builder {
    fn default() -> Builder {
        let nobody = Entry {
            end: 0,
            country: NO_COUNTRY,
        };
        Builder {
            v4: Vec::new(),
            v6: Vec::new(),
            places: vec![nobody],
            names: String::new(),
            known: HashMap::new(),
            named: HashMap::new(),
        }
    }
}

impl Builder {
    /// `None` if the line makes no sense.
    fn add(&mut self, line: &str) -> Option<()> {
        let mut fields = line.splitn(4, '\t');
        let start: IpAddr = fields.next()?.parse().ok()?;
        let end: IpAddr = fields.next()?.parse().ok()?;
        let number: u32 = fields.next()?.parse().ok()?;
        let whose = fields.next()?;
        match (start, end) {
            _ if start > end => return None,
            // Not in use.
            _ if number == 0 => {}
            (IpAddr::V4(start), IpAddr::V4(end)) => {
                let place = self.place(whose)?;
                self.v4.push((start.into(), end.into(), place));
            }
            (IpAddr::V6(start), IpAddr::V6(end)) => {
                let place = self.place(whose)?;
                self.v6.push((start.into(), end.into(), place));
            }
            _ => return None,
        }
        Some(())
    }

    fn place(&mut self, whose: &str) -> Option<u32> {
        if let Some(place) = self.known.get(whose) {
            return Some(*place);
        }
        let (country, about) = whose.split_once('\t').unwrap_or((whose, ""));
        let country = country_code(country);
        let name = readable(about, country).unwrap_or_default();
        let place = if name.is_empty() && country == NO_COUNTRY {
            NOBODY
        } else {
            let key = (name.into_boxed_str(), country);
            match self.named.get(&key) {
                Some(place) => *place,
                None => {
                    let place = u32::try_from(self.places.len()).ok()?;
                    self.names.push_str(&key.0);
                    self.places.push(Entry {
                        end: u32::try_from(self.names.len()).ok()?,
                        country,
                    });
                    self.named.insert(key, place);
                    place
                }
            }
        };
        self.known.insert(whose.into(), place);
        Some(place)
    }
}

// ----------------------------------------------------- names and places ----

/// Two capital letters that stand for a country. ISO keeps AA, QM to QZ, XA to
/// XZ and ZZ free for private use, except that everybody uses XK for Kosovo; AP
/// is what registries write for "somewhere in Asia".
fn country_code(code: &str) -> [u8; 2] {
    match code.as_bytes() {
        [b'A', b'A' | b'P'] | [b'Q', b'M'..=b'Z'] | [b'Z', b'Z'] => NO_COUNTRY,
        [b'X', b] if *b != b'K' => NO_COUNTRY,
        [a @ b'A'..=b'Z', b @ b'A'..=b'Z'] => [*a, *b],
        _ => NO_COUNTRY,
    }
}

/// What a company calls itself ends in one of these.
const COMPANY: &[&str] = &[
    "ab",
    "ag",
    "aps",
    "as",
    "asa",
    "bv",
    "co",
    "company",
    "corp",
    "corporation",
    "ev",
    "foundation",
    "gmbh",
    "group",
    "inc",
    "incorporated",
    "institute",
    "kft",
    "kg",
    "limited",
    "llc",
    "llp",
    "lp",
    "ltd",
    "ltda",
    "nv",
    "ojsc",
    "ooo",
    "oy",
    "oyj",
    "pjsc",
    "plc",
    "pty",
    "sa",
    "sarl",
    "sas",
    "se",
    "sia",
    "sl",
    "spa",
    "srl",
    "sro",
    "university",
];

/// Words in handles whose usual spelling is not one capital and then small
/// letters, and short words that are not abbreviations.
const SPELLING: &[(&str, &str)] = &[
    ("ATT", "AT&T"),
    ("CLOUDFLARENET", "Cloudflare"),
    ("CORP", "Corp"),
    ("DATA", "Data"),
    ("DIGITALOCEAN", "DigitalOcean"),
    ("GITHUB", "GitHub"),
    ("HOST", "Host"),
    ("INC", "Inc"),
    ("LINKEDIN", "LinkedIn"),
    ("NET", "Net"),
    ("PAYPAL", "PayPal"),
    ("YOUTUBE", "YouTube"),
];

/// Makes a name for people out of the description of a network. That is a
/// handle, a name, or both: `HETZNER-AS`, `Hetzner Online GmbH`,
/// `HETZNER-AS Hetzner Online GmbH`, `HETZNER-AS - Hetzner Online GmbH, DE`.
/// Where it is not clear which part is the name, the text stays as it is.
fn readable(about: &str, country: [u8; 2]) -> Option<String> {
    let clean = about.replace(|c: char| c.is_control() || c.is_whitespace(), " ");
    let words: Vec<&str> = clean.split(' ').filter(|w| !w.is_empty()).collect();
    let clean = words.join(" ");
    let mut text = clean.as_str();
    if let Some((before, last)) = text.rsplit_once(", ") {
        if last.as_bytes() == country {
            text = before;
        }
    }
    if matches!(text, "" | "-" | "None" | "NULL" | "Not routed") {
        return None;
    }
    let name = match text.split_once(' ') {
        None if is_handle(text) => spell_out(text),
        None => text.to_string(),
        Some((handle, rest)) if is_handle(handle) => match rest.strip_prefix("- ") {
            Some(name) if is_handle(name) => spell_out(name),
            Some(name) if name.chars().filter(|c| c.is_alphabetic()).count() > 1 => name.into(),
            None if repeats(handle, rest) => rest.into(),
            _ => text.into(),
        },
        Some(_) => text.to_string(),
    };
    if name.len() <= LONGEST_NAME {
        return Some(name);
    }
    let end = (0..=LONGEST_NAME).rev().find(|i| name.is_char_boundary(*i));
    Some(format!("{}…", name[..end.unwrap_or(0)].trim_end()))
}

/// `HETZNER-AS`, `LEVEL3`, `TELEFONICA_DE`.
fn is_handle(word: &str) -> bool {
    let fits = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b"-_.".contains(&b);
    word.len() > 1 && word.bytes().all(fits) && word.bytes().any(|b| b.is_ascii_uppercase())
}

/// Is `rest` the full name of what `handle` stands for? Only if it reads like
/// the name of a company, and the handle cannot be the first word of that name:
/// it says that it is an "AS", or the name begins with the same letters.
fn repeats(handle: &str, rest: &str) -> bool {
    let plain = |w: &str| w.replace(|c: char| !c.is_alphanumeric(), "").to_lowercase();
    let words: Vec<String> = rest.split(' ').map(plain).collect();
    let is_company = |w: &&String| COMPANY.contains(&w.as_str());
    let Some(first) = words.iter().find(|w| !w.is_empty() && !is_company(w)) else {
        return false;
    };
    let handle_text = plain(handle);
    let letters = first.chars().zip(handle_text.chars());
    let shared = letters.take_while(|(a, b)| a == b).count();
    let says_so = handle.split(['-', '_']).any(|w| w == "AS" || w == "ASN");
    words.iter().any(|w| is_company(&w)) && (says_so || shared >= 4)
}

/// `COMCAST-7922` becomes "Comcast", `APPLE-ENGINEERING` "Apple Engineering".
fn spell_out(handle: &str) -> String {
    let is_filler = |w: &str| {
        let digits = w.trim_start_matches("ASN").trim_start_matches("AS");
        digits.bytes().all(|b| b.is_ascii_digit())
    };
    let all = handle.split(['-', '_']).filter(|w| !w.is_empty());
    // From "AS" on there is nothing about the owner, unless it comes first.
    let words = all.skip_while(|w| is_filler(w));
    let words: Vec<String> = words.take_while(|w| !is_filler(w)).map(spell).collect();
    if words.is_empty() {
        handle.to_string()
    } else {
        words.join(" ")
    }
}

/// Up to four letters are taken for an abbreviation.
fn spell(word: &str) -> String {
    if let Some((_, usual)) = SPELLING.iter().find(|(w, _)| *w == word) {
        return usual.to_string();
    }
    if word.len() <= 4 {
        return word.to_string();
    }
    let (first, rest) = word.split_at(1);
    format!("{first}{}", rest.to_ascii_lowercase())
}

/// The address if it is one on the internet. The list has no others, and what a
/// private one is called there would be wrong.
fn public(ip: IpAddr) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    let yes = match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    };
    yes.then_some(ip)
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let special = ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || match ip.octets() {
            // "This network", multicast and the rest that is not in use.
            [0 | 224..=255, ..] => true,
            // Between a provider and its customers.
            [100, 64..=127, ..] => true,
            // For protocols, and for testing equipment.
            [192, 0, 0, _] | [198, 18 | 19, ..] => true,
            _ => false,
        };
    !special
}

/// Only 2000::/3 is in use on the internet.
fn is_public_v6(ip: Ipv6Addr) -> bool {
    match ip.segments() {
        // For documentation, protocols and tunnels.
        [0x2001, 0xdb8, ..] | [0x2001, 0..=0x1ff, ..] | [0x2002, ..] | [0x3fff, ..] => false,
        [first, ..] => first & 0xe000 == 0x2000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    use std::net::TcpListener;

    const FEW: Least = Least { v4: 3, v6: 1 };

    const SAMPLE: &str = "\
        0.0.0.0\t0.255.255.255\t0\tNone\tNot routed\n\
        1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n\
        1.0.1.0\t1.0.3.255\t0\tNone\tNot routed\n\
        1.0.4.0\t1.0.5.255\t38803\tAU\tWPL-AS-AP Wirefreebroadband Pty Ltd\n\
        8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE - Google LLC\n\
        9.0.0.0\t9.0.0.255\t64500\tZZ\tNone\n\
        224.0.0.0\t255.255.255.255\t0\tNone\tNot routed\n\
        2001:4860::\t2001:4860:ffff:ffff:ffff:ffff:ffff:ffff\t15169\tUS\tGOOGLE - Google LLC\n";

    fn gzip(text: &str) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(text.as_bytes()).unwrap();
        gz.finish().unwrap()
    }

    fn parse(text: &str) -> Result<List, String> {
        List::parse(&gzip(text)[..], 1000, FEW)
    }

    fn at(list: &List, ip: &str) -> Option<(Option<String>, Option<String>)> {
        let place = list.lookup(ip.parse().unwrap())?;
        Some((place.owner, place.country))
    }

    fn some(owner: &str, country: &str) -> Option<(Option<String>, Option<String>)> {
        Some((Some(owner.into()), Some(country.into())))
    }

    #[test]
    fn finds_the_range_an_address_is_in() {
        let l = parse(SAMPLE).unwrap();
        for ip in ["1.0.0.0", "1.0.0.77", "1.0.0.255"] {
            assert_eq!(at(&l, ip), some("Cloudflare", "US"), "{ip}");
        }
        assert_eq!(at(&l, "1.0.5.1"), some("Wirefreebroadband Pty Ltd", "AU"));
        assert_eq!(at(&l, "8.8.8.8"), some("Google LLC", "US"));
        assert_eq!(at(&l, "2001:4860:4860::8888"), some("Google LLC", "US"));
        for ip in [
            "0.0.0.0",
            "1.0.1.0",
            "7.7.7.7",
            "8.8.9.0",
            "9.0.0.1",
            "255.255.255.255",
            "::",
            "2001:485f::1",
            "2001:4861::",
            "ffff::",
        ] {
            assert_eq!(at(&l, ip), None, "{ip}");
        }
    }

    #[test]
    fn order_and_overlaps_do_not_matter() {
        let r = Ranges::new(vec![(50u32, 60, 3), (10, 20, 1), (15, 55, 2), (12, 13, 9)]);
        let found: Vec<u32> = [9, 10, 20, 21, 50, 55, 56, 60, 61, u32::MAX]
            .map(|ip| r.find(ip))
            .into();
        assert_eq!(found, [0, 1, 1, 2, 2, 2, 3, 3, 0, 0]);
        // To the very last address, and neighbours of one owner become one.
        let r = Ranges::new(vec![(5u32, 9, 1), (10, u32::MAX, 1)]);
        assert_eq!((r.starts.len(), r.find(u32::MAX), r.find(4)), (2, 1, 0));
        assert_eq!(Ranges::<u128>::new(Vec::new()).find(7), NOBODY);
        assert_eq!(Ranges::<u128>::default().find(7), NOBODY);
    }

    #[test]
    fn a_list_that_is_no_good_is_refused() {
        let refused = |text: &str| parse(text).unwrap_err();
        assert!(refused("").contains("only 0 IPv4"));
        assert!(refused("<html>not here</html>\n").contains("1 of 1 lines"));
        assert!(refused(&SAMPLE.replace('\t', " ")).contains("8 of 8 lines"));
        assert!(refused(&"x".repeat(5000)).contains("does not end"));
        let few = SAMPLE.lines().take(3).collect::<Vec<_>>().join("\n");
        assert!(refused(&few).contains("only 1 IPv4 and 0 IPv6"));
        // One odd line in a long list is no reason to do without.
        let mut long = SAMPLE.to_string();
        for i in 0..200 {
            long.push_str(&format!("20.0.{i}.0\t20.0.{i}.255\t1\tUS\tX{i}\r\n"));
        }
        let odd = "20.1.0.0\t2001::\t1\tUS\tX\n";
        assert_eq!(at(&parse(&long).unwrap(), "20.0.7.1"), some("X7", "US"));
        assert!(parse(&format!("{long}{odd}{odd}")).is_ok());
        assert!(parse(&format!("{long}{odd}{odd}{odd}")).is_err());

        let packed = gzip(SAMPLE);
        for cut in 0..packed.len() {
            assert!(List::parse(&packed[..cut], 0, FEW).is_err(), "{cut}");
        }
        assert!(List::parse(SAMPLE.as_bytes(), 0, FEW).is_err());
    }

    #[test]
    fn the_copy_is_the_same_or_none_at_all() {
        let l = parse(SAMPLE).unwrap();
        let bytes = l.pack();
        assert_eq!(List::unpack(&bytes).unwrap(), l);
        for cut in 0..bytes.len() {
            assert_eq!(List::unpack(&bytes[..cut]), None);
        }
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x10;
            assert_eq!(List::unpack(&bad), None);
        }
        // Right checksum, wrong sizes.
        let mut bad = bytes[..bytes.len() - 4].to_vec();
        bad[16..24].fill(0xff);
        bad.extend(checksum(&bad).to_le_bytes());
        assert_eq!(List::unpack(&bad), None);
    }

    #[test]
    fn names_are_made_readable_but_not_made_up() {
        for (about, name) in [
            ("GOOGLE - Google LLC", "Google LLC"),
            ("CLOUDFLARENET - Cloudflare, Inc., US", "Cloudflare, Inc."),
            ("GOOGLE, US", "Google"),
            ("CLOUDFLARENET", "Cloudflare"),
            ("AMAZON-02", "Amazon"),
            ("AMAZON-AES", "Amazon AES"),
            ("COMCAST-7922", "Comcast"),
            ("AKAMAI-ASN1", "Akamai"),
            ("AS-CHOOPA", "Choopa"),
            ("AS64500", "AS64500"),
            ("ATT-INTERNET4", "AT&T Internet4"),
            ("MICROSOFT-CORP-MSN-AS-BLOCK", "Microsoft Corp MSN"),
            ("GOOGLE-CLOUD-PLATFORM", "Google Cloud Platform"),
            ("OVH", "OVH"),
            ("GITHUB", "GitHub"),
            ("OVH OVH SAS", "OVH OVH SAS"),
            ("HETZNER-AS Hetzner Online GmbH", "Hetzner Online GmbH"),
            ("ASN-IBSNAZ Telecom Italia S.p.a.", "Telecom Italia S.p.a."),
            ("ROSTELECOM-AS PJSC Rostelecom", "PJSC Rostelecom"),
            // The first word is part of the name.
            ("M247 Europe SRL", "M247 Europe SRL"),
            (
                "NTT Communications Corporation",
                "NTT Communications Corporation",
            ),
            ("T-MOBILE USA, Inc.", "T-MOBILE USA, Inc."),
            ("COCA-COLA Bottling Company", "COCA-COLA Bottling Company"),
            ("TELIANET Telia Company AB", "Telia Company AB"),
            // An explanation or an address is not a name.
            (
                "DTAG Internet service provider operations",
                "DTAG Internet service provider operations",
            ),
            (
                "CHINANET-BACKBONE No.31,Jin-rong Street",
                "CHINANET-BACKBONE No.31,Jin-rong Street",
            ),
            ("  Some \t ISP\u{7} ", "Some ISP"),
            ("X - Y", "X - Y"),
        ] {
            assert_eq!(readable(about, *b"US").as_deref(), Some(name), "{about}");
        }
        for nothing in ["", " ", "-", "None", "Not routed"] {
            assert_eq!(readable(nothing, *b"US"), None);
        }
        let long = readable(&"é".repeat(300), NO_COUNTRY).unwrap();
        assert!(long.len() <= LONGEST_NAME + 3 && long.ends_with('…'));
    }

    #[test]
    fn countries_are_countries() {
        for ok in ["US", "DE", "GB", "EU", "XK", "AQ", "QA", "ZW"] {
            assert_eq!(country_code(ok), ok.as_bytes());
        }
        for not in [
            "", "None", "ZZ", "XX", "XZ", "AA", "AP", "QZ", "us", "U", "USA", "1A", "é",
        ] {
            assert_eq!(country_code(not), NO_COUNTRY, "{not}");
        }
    }

    #[test]
    fn only_addresses_on_the_internet_are_looked_up() {
        for ip in [
            "10.1.2.3",
            "192.168.1.1",
            "172.20.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.100.0.1",
            "198.18.0.1",
            "192.0.0.8",
            "203.0.113.9",
            "0.0.0.0",
            "224.0.0.251",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fd00::1",
            "ff02::fb",
            "2001:db8::1",
            "2002:808:808::1",
            "::ffff:10.0.0.1",
            "64:ff9b::808:808",
        ] {
            assert_eq!(public(ip.parse().unwrap()), None, "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "223.255.255.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(public(ip), Some(ip));
        }
        let mapped = public("::ffff:8.8.8.8".parse().unwrap());
        assert_eq!(mapped, Some("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn waits_longer_after_each_failure() {
        let secs = |n, answered| pause(n, answered, 0.0).as_secs();
        assert_eq!([1, 2, 3].map(|n| secs(n, false)), [30, 60, 120]);
        assert_eq!((secs(6, false), secs(u32::MAX, false)), (900, 900));
        assert_eq!([1, 2, 100].map(|n| secs(n, true)), [600, 1200, 43_200]);
        assert_eq!(pause(1, true, 1.0).as_secs(), 750);
        assert!((0..1000).all(|_| (0.0..1.0).contains(&random())));
    }

    /// Answers every request with this.
    fn server(status: &str, body: Vec<u8>, promised: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/list.gz", listener.local_addr().unwrap());
        let head = format!("HTTP/1.1 {status}\r\nContent-Length: {promised}\r\n\r\n");
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                while lines.next().is_some_and(|l| !l.unwrap().is_empty()) {}
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        url
    }

    #[test]
    fn downloads_the_list_and_says_what_went_wrong() {
        let packed = gzip(SAMPLE);
        let size = packed.len();
        let get = |status, body: &[u8], promised| {
            let list = fetch(&server(status, body.to_vec(), promised), FEW);
            list.map_err(|e| (e.text, e.answered))
        };
        assert!(get("200 OK", &packed, size).is_ok());
        let (text, answered) = get("503 Busy", b"", 0).unwrap_err();
        assert!(
            answered && text.ends_with("answered with error 503"),
            "{text}"
        );
        // The connection breaks off, or a hotel wants to see a login page.
        assert!(get("200 OK", &packed[..size - 20], size).is_err());
        let (text, _) = get("200 OK", b"<html>Welcome</html>", 20).unwrap_err();
        assert!(text.contains("is no good"), "{text}");

        let Err(e) = fetch("http://127.0.0.1:1/x", FEW) else {
            panic!("nobody is there");
        };
        assert_eq!(
            (e.text.as_str(), e.answered),
            ("127.0.0.1:1 cannot be reached", false)
        );
    }

    #[test]
    fn the_list_outlives_a_restart_and_a_failed_refresh() {
        let dir = std::env::temp_dir().join(format!("netpulse-geo-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let google = "8.8.8.8".parse().unwrap();

        let g = Geo::new(Some(&dir), Some("http://127.0.0.1:1/"));
        g.load();
        assert_eq!((g.status().state, g.lookup(google)), ("loading", None));
        assert!(g.is_due(0, 0));
        *lock(&g.error) = Some("no way".into());
        assert_eq!(g.status().state, "error");
        g.accept(parse(SAMPLE).unwrap());
        assert_eq!(g.status().error, None);
        assert!(!g.is_due(1000 + WEEK - 1, 0) && !g.is_due(1000 + WEEK, 60));
        assert!(g.is_due(1000 + WEEK, 0));

        let g = Geo::new(Some(&dir), Some("http://127.0.0.1:1/"));
        g.load();
        assert_eq!(g.lookup(google).unwrap().owner.unwrap(), "Google LLC");
        assert_eq!(g.lookup("10.0.0.1".parse().unwrap()), None);
        *lock(&g.error) = Some("no way".into());
        let s = g.status();
        assert_eq!((s.state, s.t), ("ready", Some(1000)));
        assert!(s.error.is_some());

        fs::write(dir.join("owners.bin"), "junk").unwrap();
        let g = Geo::new(Some(&dir), Some("http://127.0.0.1:1/"));
        g.load();
        assert_eq!(g.status().state, "loading");

        let off = Geo::new(Some(&dir), None);
        off.run();
        assert_eq!((off.status().state, off.lookup(google)), ("off", None));
        fs::remove_dir_all(&dir).unwrap();
    }
}
