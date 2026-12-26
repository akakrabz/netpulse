//! From what a device says about itself to what it is.
//!
//! The rules run in an order of trust: first a device naming its own model,
//! then the software that answers, then its operating system, its name on the
//! network and the maker of its network card. The first rule with an answer
//! wins. When none has one, the device stays unknown: nothing is guessed.

use serde::{Deserialize, Serialize};

use crate::wire::{line, Cert, Description, NodeStatus, Snmp};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Computer,
    Phone,
    Tablet,
    Printer,
    Tv,
    Speaker,
    Camera,
    Nas,
    Router,
    Switch,
    Server,
    Console,
    Iot,
    Unknown,
}

use Kind::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum From {
    #[serde(rename = "mDNS")]
    Mdns,
    UPnP,
    NetBIOS,
    #[serde(rename = "SNMP")]
    Snmp,
    #[serde(rename = "HTTP")]
    Http,
    #[serde(rename = "TLS")]
    Tls,
    #[serde(rename = "SSH")]
    Ssh,
    #[serde(rename = "DNS")]
    Dns,
    #[serde(rename = "vendor")]
    Vendor,
    #[serde(rename = "ports")]
    Ports,
}

#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Clue {
    pub from: From,
    pub text: String,
}

/// One service announced with mDNS.
#[derive(Clone, Default, Debug)]
pub struct Service {
    /// In lower case, such as `_ipp._tcp`.
    pub kind: String,
    pub name: String,
    pub txt: Vec<(String, String)>,
}

impl Service {
    fn get(&self, key: &str) -> Option<&str> {
        let found = self.txt.iter().find(|(k, _)| k == key);
        found.map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
    }
}

/// What a web server says about itself.
#[derive(Clone, Default, Debug)]
pub struct Web {
    pub port: u16,
    pub title: Option<String>,
    pub server: Option<String>,
    /// What its password prompt says.
    pub realm: Option<String>,
    /// Another host it sends visitors to.
    pub sends_to: Option<String>,
}

/// Everything found out about one device.
#[derive(Clone, Default, Debug)]
pub struct Facts {
    pub vendor: Option<String>,
    pub is_gateway: bool,
    /// The name DNS has for its address.
    pub dns: Option<String>,
    /// Its own name in mDNS, without `.local`.
    pub host: Option<String>,
    pub services: Vec<Service>,
    pub upnp: Vec<Description>,
    /// The software behind UPnP.
    pub upnp_server: Option<String>,
    pub netbios: Option<NodeStatus>,
    pub snmp: Option<Snmp>,
    pub web: Vec<Web>,
    pub certs: Vec<(u16, Cert)>,
    pub ssh: Option<String>,
    /// Port 62078, where iPhones and iPads wait for a computer to sync with.
    pub ios_sync: bool,
    /// Port 445, Windows file sharing.
    pub smb: bool,
    /// Port 554, live video.
    pub rtsp: bool,
}

impl Facts {
    /// Adds what another probe has found.
    pub fn merge(&mut self, mut o: Facts) {
        self.services.append(&mut o.services);
        self.upnp.append(&mut o.upnp);
        self.web.append(&mut o.web);
        self.certs.append(&mut o.certs);
        self.vendor = self.vendor.take().or(o.vendor);
        self.dns = self.dns.take().or(o.dns);
        self.host = self.host.take().or(o.host);
        self.upnp_server = self.upnp_server.take().or(o.upnp_server);
        self.netbios = self.netbios.take().or(o.netbios);
        self.snmp = self.snmp.take().or(o.snmp);
        self.ssh = self.ssh.take().or(o.ssh);
        self.is_gateway |= o.is_gateway;
        self.ios_sync |= o.ios_sync;
        self.smb |= o.smb;
        self.rtsp |= o.rtsp;
    }

    /// True if the device itself has said anything.
    pub fn answered(&self) -> bool {
        self.host.is_some()
            || !self.services.is_empty()
            || !self.upnp.is_empty()
            || self.upnp_server.is_some()
            || self.netbios.is_some()
            || self.snmp.is_some()
            || !self.web.is_empty()
            || !self.certs.is_empty()
            || self.ssh.is_some()
            || self.ios_sync
            || self.smb
            || self.rtsp
    }

    fn service(&self, kind: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.kind == kind)
    }

    fn txt(&self, kind: &str, key: &str) -> Option<&str> {
        let of_kind = self.services.iter().filter(|s| s.kind == kind);
        of_kind.filter_map(|s| s.get(key)).next()
    }

    fn vendor_has(&self, what: &str) -> bool {
        self.vendor.as_deref().is_some_and(|v| has(v, what))
    }

    /// The names it goes by on the network, in lower case, without domain.
    fn names(&self) -> Vec<String> {
        let netbios = self.netbios.as_ref().and_then(|n| n.name.as_ref());
        [self.dns.as_ref(), self.host.as_ref(), netbios]
            .into_iter()
            .flatten()
            .filter_map(|n| n.split('.').next())
            .map(str::to_lowercase)
            .collect()
    }
}

/// `what` is in lower case.
fn has(text: &str, what: &str) -> bool {
    text.to_lowercase().contains(what)
}

struct Is {
    kind: Kind,
    title: Option<String>,
    /// The title is a model, not just a make such as "HP printer".
    exact: bool,
}

fn is(kind: Kind, title: &str) -> Option<Is> {
    maybe(kind, line(title))
}

fn maybe(kind: Kind, title: Option<String>) -> Option<Is> {
    Some(Is {
        kind,
        title,
        exact: true,
    })
}

fn make(kind: Kind, title: &str) -> Option<Is> {
    let title = line(title);
    Some(Is {
        kind,
        title,
        exact: false,
    })
}

type Rule = fn(&Facts) -> Option<Is>;

/// Most trusted first.
const RULES: &[Rule] = &[
    apple, printer, cast, announced, upnp, snmp, website, ios, camera, by_vendor, by_name, windows,
    system, hints,
];

/// What the device is, and its model or make if that is known.
pub fn decide(f: &Facts) -> (Kind, Option<String>) {
    // Whatever else it is, everything on the network goes through it.
    let mut kind = f.is_gateway.then_some(Router);
    let mut title = None;
    let mut exact = false;
    for rule in RULES {
        let Some(found) = rule(f) else {
            continue;
        };
        let k = Some(found.kind).filter(|k| *k != Unknown);
        // A mere make gives way to a model of the same kind.
        let better = found.exact && !exact && k == kind;
        kind = kind.or(k);
        if found.title.is_some() && (title.is_none() || better) {
            (title, exact) = (found.title, found.exact);
        }
        if kind.is_some() && exact {
            break;
        }
    }
    (kind.unwrap_or(Unknown), title)
}

// -------------------------------------------------------------- rules ----

const APPLE: &[(&str, Kind, &str)] = &[
    ("iPhone", Phone, "iPhone"),
    ("iPad", Tablet, "iPad"),
    ("iPod", Phone, "iPod touch"),
    ("AppleTV5,", Tv, "Apple TV HD"),
    ("AppleTV6,", Tv, "Apple TV 4K"),
    ("AppleTV11,", Tv, "Apple TV 4K (2nd generation)"),
    ("AppleTV14,", Tv, "Apple TV 4K (3rd generation)"),
    ("AppleTV", Tv, "Apple TV"),
    ("AudioAccessory5,", Speaker, "HomePod mini"),
    ("AudioAccessory6,", Speaker, "HomePod (2nd generation)"),
    ("AudioAccessory", Speaker, "HomePod"),
    ("MacBookPro", Computer, "MacBook Pro"),
    ("MacBookAir", Computer, "MacBook Air"),
    ("MacBook", Computer, "MacBook"),
    ("iMac", Computer, "iMac"),
    ("Macmini", Computer, "Mac mini"),
    ("MacPro", Computer, "Mac Pro"),
    ("Mac1", Computer, "Mac"),
    ("Mac2", Computer, "Mac"),
];

/// Apple's own model numbers. File servers pose as a Mac or a Time Capsule to
/// look good in the Finder, so another maker's card rules this out, and the
/// models they like to use are not in the list.
fn apple(f: &Facts) -> Option<Is> {
    if f.vendor.is_some() && !f.vendor_has("apple") {
        return None;
    }
    [
        ("_device-info._tcp", "model"),
        ("_airplay._tcp", "model"),
        ("_raop._tcp", "am"),
        ("_companion-link._tcp", "rpmd"),
    ]
    .iter()
    .filter_map(|(service, key)| f.txt(service, key))
    .find_map(|model| {
        let m = APPLE.iter().find(|(start, ..)| model.starts_with(start))?;
        is(m.1, m.2)
    })
}

/// A printer that announces itself. A computer sharing one announces the same,
/// but with the path of a print queue.
fn printer(f: &Facts) -> Option<Is> {
    const KINDS: [&str; 4] = [
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
    ];
    let all = || {
        let services = f.services.iter();
        services.filter(|s| KINDS.contains(&s.kind.as_str()))
    };
    let shared = all().filter_map(|s| s.get("rp"));
    if all().next().is_none() || { shared }
        .any(|rp| rp.contains("printers/") || rp.contains("classes/"))
    {
        return None;
    }
    let title = all().find_map(|s| {
        let product = s.get("product").map(|p| p.trim_matches(['(', ')']));
        s.get("ty")
            .map(str::to_string)
            .or_else(|| {
                s.get("usb_mdl")
                    .and_then(|m| product_name(s.get("usb_mfg"), m))
            })
            .or_else(|| product.map(str::to_string))
    });
    maybe(Printer, title)
}

/// Google Cast: Chromecasts, televisions and speakers.
fn cast(f: &Facts) -> Option<Is> {
    let all = f.services.iter().filter(|s| s.kind == "_googlecast._tcp");
    // A group of speakers is announced by one of them.
    let s = { all }.find(|s| s.get("md") != Some("Google Cast Group"))?;
    let model = s.get("md");
    let video = match s.get("ca").and_then(|ca| ca.parse::<u32>().ok()) {
        Some(abilities) => abilities & 1 != 0,
        None => !model.is_some_and(|m| has(m, "home") || has(m, "audio") || has(m, "mini")),
    };
    // Smart displays have a screen, but are speakers first.
    let speaker = !video || model.is_some_and(|m| has(m, "hub"));
    let kind = if speaker { Speaker } else { Tv };
    maybe(kind, model.and_then(line))
}

/// Other devices that name themselves in what they announce.
fn announced(f: &Facts) -> Option<Is> {
    let txt = |kind, key| f.txt(kind, key);
    if let Some(s) = f
        .services
        .iter()
        .find(|s| s.kind == "_http._tcp" && s.get("vendor").is_some_and(|v| has(v, "synology")))
    {
        return is(
            Nas,
            &format!("Synology {}", s.get("model").unwrap_or("NAS")),
        );
    }
    if let Some(s) = f.service("_qdiscover._tcp") {
        let model = s.get("displaymodel").or(s.get("model")).unwrap_or("NAS");
        return is(Nas, &format!("QNAP {model}"));
    }
    if f.service("_hue._tcp").is_some() {
        return is(Iot, "Philips Hue Bridge");
    }
    if f.service("_sonos._tcp").is_some() {
        return maybe(Speaker, None);
    }
    if let Some(s) = f.service("_axis-video._tcp") {
        return is(Camera, s.name.split(" - ").next().unwrap_or("Axis"));
    }
    if let Some(s) = f.service("_shelly._tcp") {
        return is(Iot, &format!("Shelly {}", s.get("app").unwrap_or("")));
    }
    if let Some(s) = f.service("_esphomelib._tcp") {
        let chip = s.get("platform").unwrap_or("");
        return is(Iot, &format!("ESPHome {chip}"));
    }
    if f.service("_home-assistant._tcp").is_some() {
        return is(Server, "Home Assistant");
    }
    if f.service("_amzn-wplay._tcp").is_some() {
        return is(Tv, "Amazon Fire TV");
    }
    if let Some(model) = txt("_airplay._tcp", "model") {
        // Not one of Apple's: a television or a speaker that takes AirPlay.
        let title = product_name(txt("_airplay._tcp", "manufacturer"), model);
        let features = txt("_airplay._tcp", "features").or(txt("_airplay._tcp", "ft"));
        let low = features.and_then(|f| f.split(',').next()?.strip_prefix("0x"));
        // Bits 0 and 7: takes video, takes a mirrored screen.
        let screen = low
            .and_then(|l| u64::from_str_radix(l, 16).ok())
            .map(|b| b & 0x81 != 0);
        if let (Some(screen), Some(title)) = (screen, title) {
            if !f.vendor_has("apple") && !model.contains(',') {
                return maybe(if screen { Tv } else { Speaker }, Some(title));
            }
        }
    }
    let hap = f.service("_hap._tcp").or(f.service("_hap._udp"))?;
    let model = hap.get("md").unwrap_or("");
    // The categories of accessories in Apple's HomeKit protocol.
    let kind = match hap.get("ci").and_then(|c| c.parse::<u8>().ok())? {
        2 if has(model, "homebridge") || has(model, "hass") || has(model, "home assistant") => {
            Server
        }
        17 | 18 => Camera,
        26 | 34 => Speaker,
        31 | 35 | 36 => Tv,
        33 => Router,
        2..=32 => Iot,
        _ => return None,
    };
    // Some give a mere number for a model.
    let telling = model.len() > 3 && model.contains(|c: char| c.is_alphabetic());
    maybe(kind, line(model).filter(|_| telling))
}

/// Makers that make one kind of thing, as they appear in UPnP and SNMP.
const MAKERS: &[(&str, Kind)] = &[
    ("sonos", Speaker),
    ("synology", Nas),
    ("qnap", Nas),
    ("roku", Tv),
    ("hikvision", Camera),
    ("dahua", Camera),
    ("axis", Camera),
    ("reolink", Camera),
    ("philips lighting", Iot),
    ("signify", Iot),
    ("belkin", Iot),
    ("brother", Printer),
    ("epson", Printer),
    ("lexmark", Printer),
    ("mikrotik", Router),
];

fn upnp(f: &Facts) -> Option<Is> {
    let rule = |d: &Description| {
        let maker = d.maker.as_deref().unwrap_or("");
        let model = d.model.as_deref().unwrap_or("");
        let what = d.kind.rsplit(':').nth(1).unwrap_or("");
        let title = product_name(d.maker.as_deref(), model);
        if has(model, "philips hue bridge") {
            return is(Iot, "Philips Hue Bridge");
        }
        if has(maker, "microsoft") {
            return if has(model, "xbox") {
                is(Console, model)
            } else {
                make(Computer, "Windows PC")
            };
        }
        if has(maker, "sony") && has(model, "playstation") {
            return is(Console, &model.replace("PLAYSTATION", "PlayStation"));
        }
        let made = MAKERS.iter().find(|(m, _)| has(maker, m)).map(|m| m.1);
        let kind = made.or(match what {
            "InternetGatewayDevice" | "WLANAccessPointDevice" | "WFADevice" => Some(Router),
            "Printer" => Some(Printer),
            "DigitalSecurityCamera" => Some(Camera),
            "MediaRenderer" | "dial" | "Basic" => {
                let tv = ["tv", "bravia", "chromecast", "roku", "viera", "aquos"];
                let speaker = ["google home", "nest mini", "nest audio"];
                let about = |words: &[&str]| words.iter().any(|w| has(model, w));
                if about(&speaker) {
                    Some(Speaker)
                } else {
                    (what != "Basic" && about(&tv)).then_some(Tv)
                }
            }
            _ => None,
        });
        // What software serves files says little about the machine it runs on.
        let title = title.filter(|_| kind.is_some() || what != "MediaServer");
        if kind.is_none() && title.is_none() {
            return None;
        }
        maybe(kind.unwrap_or(Unknown), title)
    };
    let all: Vec<Is> = f.upnp.iter().filter_map(rule).collect();
    let mut kind = Unknown;
    let mut title = None;
    for Is {
        kind: k, title: t, ..
    } in all
    {
        if kind == Unknown && (k != Unknown || title.is_none()) {
            (kind, title) = (k, t.or(title));
        }
    }
    if kind == Unknown && title.is_none() {
        return None;
    }
    maybe(kind, title)
}

/// "Sonos, Inc." and "Sonos One" as "Sonos One"; "Synology Inc." and "DS920+"
/// as "Synology DS920+".
fn product_name(maker: Option<&str>, model: &str) -> Option<String> {
    if model.trim().is_empty() {
        return None;
    }
    match short_maker(maker.unwrap_or("")) {
        maker if !maker.is_empty() => {
            let first = maker.split(' ').next().unwrap_or(&maker).to_lowercase();
            if has(model, &first) {
                line(model)
            } else {
                line(&format!("{maker} {model}"))
            }
        }
        _ => line(model),
    }
}

/// "Espressif Inc." as "Espressif", "Apple, Inc." as "Apple".
pub fn short_maker(maker: &str) -> String {
    const FORMS: [&str; 11] = [
        "inc",
        "corp",
        "corporation",
        "co",
        "company",
        "ltd",
        "limited",
        "gmbh",
        "llc",
        "incorporated",
        "electronics",
    ];
    let words = maker.split(',').next().unwrap_or("").split_whitespace();
    let words: Vec<&str> = words
        .take_while(|w| !FORMS.contains(&w.trim_end_matches('.').to_lowercase().as_str()))
        .take(3)
        .collect();
    words.join(" ")
}

fn snmp(f: &Facts) -> Option<Is> {
    let d = f.snmp.as_ref()?.descr.as_deref()?;
    let first = d.split([',', ';']).next().unwrap_or(d).trim();
    let starts = |s: &str| d.starts_with(s);
    if let Some((_, rest)) = d.split_once("PID:") {
        // HP and others with JetDirect cards.
        return is(Printer, rest.split([',', ';']).next().unwrap_or(rest));
    }
    if starts("HP ETHERNET") || has(d, "jetdirect") {
        return make(Printer, "HP printer");
    }
    for maker in [
        "Brother", "EPSON", "Canon", "Lexmark", "KYOCERA", "RICOH", "Xerox",
    ] {
        if starts(maker) {
            // Brother names its network card here, not the printer.
            let telling = !has(first, "nc-") && first.len() > maker.len();
            return if telling {
                is(Printer, first)
            } else {
                make(Printer, &format!("{maker} printer"))
            };
        }
    }
    if let Some(model) = d.strip_prefix("RouterOS") {
        // Cloud router switches are named CRS and CSS.
        let model = model.trim();
        let switch = model.starts_with("CRS") || model.starts_with("CSS");
        let kind = if switch { Switch } else { Router };
        return is(kind, &format!("MikroTik {model}"));
    }
    if starts("EdgeOS") {
        return make(Router, "Ubiquiti EdgeRouter");
    }
    if starts("UAP") || starts("U6-") || starts("U7-") {
        let model = first.split(' ').next().unwrap_or(first);
        return is(Router, &format!("Ubiquiti {model} access point"));
    }
    if starts("USW") || starts("US-") {
        return is(Switch, &format!("Ubiquiti {}", first.trim()));
    }
    if starts("Cisco IOS") || starts("Cisco NX-OS") || starts("Cisco Internetwork") {
        let model = d.split(['(', ' ']).find(|w| {
            let mut c = w.chars();
            c.next() == Some('C') && c.next().is_some_and(|c| c.is_ascii_digit())
        });
        let model = model.map(|m| m.split('-').next().unwrap_or(m));
        // Catalyst model numbers.
        const SWITCHES: [&str; 7] = ["C29", "C35", "C36", "C37", "C38", "C92", "C93"];
        let switch = starts("Cisco NX-OS")
            || model.is_some_and(|m| SWITCHES.iter().any(|s| m.starts_with(s)));
        let title = format!("Cisco {}", model.unwrap_or(""));
        return is(if switch { Switch } else { Router }, &title);
    }
    if starts("pfSense") {
        return make(Router, "pfSense");
    }
    if has(d, "opnsense") {
        return make(Router, "OPNsense");
    }
    if has(d, "synology") {
        return make(Nas, "Synology NAS");
    }
    if has(d, "qnap") || starts("NAS TS-") || starts("TS-") {
        return make(Nas, "QNAP NAS");
    }
    if has(d, "network camera") {
        return is(Camera, d.trim_matches(['"', ';', ' ']).split(';').next()?);
    }
    if has(d, "apc web/snmp") {
        return make(Iot, "APC UPS");
    }
    if has(d, "software: windows") {
        return make(Computer, "Windows PC");
    }
    if has(first, "switch") || has(first, "procurve") {
        return is(Switch, first);
    }
    None
}

/// Software and devices known by their web pages, certificates or UPnP
/// software. An empty title takes the text it was found in.
const WEBSITES: &[(&str, Kind, &str)] = &[
    ("synology", Nas, "Synology NAS"),
    ("qnap", Nas, "QNAP NAS"),
    ("truenas", Nas, "TrueNAS"),
    ("openmediavault", Nas, "openmediavault"),
    ("unraid", Nas, "Unraid"),
    ("routeros", Router, "MikroTik RouterOS"),
    ("fritz!box", Router, ""),
    ("fritz.box", Router, "FRITZ!Box"),
    ("openwrt", Router, "OpenWrt"),
    ("dd-wrt", Router, "DD-WRT"),
    ("pfsense", Router, "pfSense"),
    ("opnsense", Router, "OPNsense"),
    ("router.asus.com", Router, "ASUS router"),
    ("tplinkwifi.net", Router, "TP-Link router"),
    ("routerlogin", Router, "NETGEAR router"),
    ("netgear r", Router, ""),
    ("netgear gs", Switch, ""),
    ("unifi os", Router, "UniFi OS"),
    ("edgeos", Router, "Ubiquiti EdgeRouter"),
    ("edgeswitch", Switch, "Ubiquiti EdgeSwitch"),
    ("hikvision", Camera, "Hikvision camera"),
    ("dnvrs-webs", Camera, "Hikvision camera"),
    ("app-webs/", Camera, "Hikvision camera"),
    ("dahua", Camera, "Dahua camera"),
    ("reolink", Camera, "Reolink camera"),
    ("amcrest", Camera, "Amcrest camera"),
    ("foscam", Camera, "Foscam camera"),
    ("axis_", Camera, "Axis camera"),
    ("network camera", Camera, ""),
    ("ip camera", Camera, ""),
    ("ipcam", Camera, ""),
    ("hp-chai", Printer, "HP printer"),
    ("epson_linux", Printer, "Epson printer"),
    ("epson-http", Printer, "Epson printer"),
    ("brother ", Printer, ""),
    ("canon http server", Printer, "Canon printer"),
    ("web image monitor", Printer, "Ricoh printer"),
    ("command center rx", Printer, "Kyocera printer"),
    ("lexmark", Printer, "Lexmark printer"),
    ("lge webos", Tv, "LG webOS TV"),
    ("lg smart tv", Tv, "LG webOS TV"),
    ("samsung upnp", Tv, "Samsung TV"),
    ("roku", Tv, "Roku"),
    ("hue personal wireless lighting", Iot, "Philips Hue Bridge"),
    ("tasmota", Iot, "Tasmota"),
    ("esphome", Iot, "ESPHome"),
    ("shelly", Iot, "Shelly"),
    ("wled", Iot, "WLED"),
    ("proxmox", Server, "Proxmox VE"),
    ("pve-api-daemon", Server, "Proxmox VE"),
    ("vmware esx", Server, "VMware ESXi"),
    ("idrac", Server, "Dell server (iDRAC)"),
    ("ilo-server", Server, "HPE server (iLO)"),
    ("home assistant", Server, "Home Assistant"),
    ("pi-hole", Server, "Pi-hole"),
];

fn website(f: &Facts) -> Option<Is> {
    let pages = f.web.iter().flat_map(|w| {
        [&w.title, &w.server, &w.realm, &w.sends_to]
            .into_iter()
            .flatten()
    });
    let certs = f
        .certs
        .iter()
        .flat_map(|(_, c)| c.maker.iter().chain(&c.names));
    let texts: Vec<&String> = pages.chain(certs).chain(&f.upnp_server).collect();
    for t in &texts {
        // "HP HTTP Server; HP LaserJet Pro M404dn - W1A53A; Serial Number: ..."
        if let Some(rest) = t.strip_prefix("HP HTTP Server;") {
            let model = rest.split(" - ").next().unwrap_or(rest);
            return is(Printer, model.split(';').next().unwrap_or(model));
        }
    }
    WEBSITES.iter().find_map(|(word, kind, title)| {
        let found = texts.iter().find(|t| has(t, word))?;
        if title.is_empty() {
            is(*kind, found)
        } else {
            make(*kind, title)
        }
    })
}

/// iPhones and iPads say little, but wait for a computer to sync with.
fn ios(f: &Facts) -> Option<Is> {
    if !f.ios_sync && f.service("_apple-mobdev2._tcp").is_none() {
        return None;
    }
    let named = |what: &str| f.names().iter().any(|n| n.contains(what));
    if named("ipad") {
        make(Tablet, "iPad")
    } else if named("iphone") {
        make(Phone, "iPhone")
    } else {
        make(Phone, "iPhone or iPad")
    }
}

/// A model that is called a camera, such as "ESP32-CAM".
fn camera(f: &Facts) -> Option<Is> {
    let announced = f
        .services
        .iter()
        .filter_map(|s| s.get("model").or(s.get("md")));
    let described = f.upnp.iter().filter_map(|d| d.model.as_deref());
    let words = |m: &str| {
        let m = m.to_lowercase();
        let mut words = m.split(|c: char| !c.is_alphabetic());
        words.any(|w| w.ends_with("cam") || w == "camera")
    };
    { announced }
        .chain(described)
        .any(words)
        .then(|| maybe(Camera, None))?
}

/// Makers of network cards whose devices are all of one kind. Those that make
/// all sorts of things, as Apple and Samsung do, prove nothing.
const VENDORS: &[(&str, Kind, &str)] = &[
    ("raspberry pi", Computer, "Raspberry Pi"),
    ("synology", Nas, "Synology NAS"),
    ("qnap", Nas, "QNAP NAS"),
    ("sonos", Speaker, "Sonos speaker"),
    ("bose corporation", Speaker, "Bose speaker"),
    ("roku", Tv, "Roku"),
    ("vizio", Tv, "Vizio TV"),
    ("nintendo", Console, "Nintendo"),
    ("sony interactive", Console, "PlayStation"),
    ("hikvision", Camera, "Hikvision camera"),
    ("dahua", Camera, "Dahua camera"),
    ("reolink", Camera, "Reolink camera"),
    ("axis communications", Camera, "Axis camera"),
    ("brother industries", Printer, "Brother printer"),
    ("seiko epson", Printer, "Epson printer"),
    ("lexmark", Printer, "Lexmark printer"),
    ("routerboard", Router, "MikroTik"),
    ("mikrotik", Router, "MikroTik"),
    ("philips lighting", Iot, "Philips Hue"),
    ("signify", Iot, "Philips Hue"),
    ("espressif", Iot, "ESP board"),
    ("shelly", Iot, "Shelly"),
    ("allterco", Iot, "Shelly"),
    ("tuya", Iot, "Tuya device"),
    ("lifi labs", Iot, "LIFX light"),
    ("nest labs", Iot, "Nest"),
    ("ecobee", Iot, "ecobee"),
    ("irobot", Iot, "iRobot"),
];

fn by_vendor(f: &Facts) -> Option<Is> {
    let v = f.vendor.as_deref()?;
    let (_, kind, title) = VENDORS.iter().find(|(maker, ..)| has(v, maker))?;
    let named = |what: &str| f.names().iter().any(|n| n.starts_with(what));
    if *title == "PlayStation" {
        for (name, title) in [("ps5", "PlayStation 5"), ("ps4", "PlayStation 4")] {
            if named(name) {
                return is(Console, title);
            }
        }
    }
    if *kind == Nas {
        // Any service may give the model, but some pose as one of Apple's.
        let models = f.services.iter().filter_map(|s| s.get("model"));
        let posing = |m: &&str| ["xserve", "mac", "capsule"].iter().any(|a| has(m, a));
        if let Some(m) = { models }.find(|m| !posing(m)) {
            return is(Nas, &title.replace("NAS", m));
        }
    }
    if *kind == Iot && f.rtsp {
        return make(Camera, title);
    }
    make(*kind, title)
}

/// Names that devices have from the factory. People can change them, so they
/// count for less than what a device says about its model.
const NAMES: &[(&str, Kind, &str)] = &[
    ("iphone", Phone, "iPhone"),
    ("ipad", Tablet, "iPad"),
    ("macbook-pro", Computer, "MacBook Pro"),
    ("macbookpro", Computer, "MacBook Pro"),
    ("macbook-air", Computer, "MacBook Air"),
    ("macbookair", Computer, "MacBook Air"),
    ("macbook", Computer, "MacBook"),
    ("mac-mini", Computer, "Mac mini"),
    ("galaxy-tab", Tablet, "Samsung Galaxy Tab"),
    ("galaxy-", Phone, "Samsung Galaxy"),
    ("pixel-", Phone, "Google Pixel"),
    ("android", Phone, "Android"),
    ("raspberrypi", Computer, "Raspberry Pi"),
    ("playstation", Console, "PlayStation"),
    ("ps5-", Console, "PlayStation 5"),
    ("ps4-", Console, "PlayStation 4"),
    ("xbox", Console, "Xbox"),
    ("chromecast", Tv, "Chromecast"),
    ("lgwebostv", Tv, "LG webOS TV"),
    ("roku", Tv, "Roku"),
    ("diskstation", Nas, "Synology NAS"),
    ("openwrt", Router, "OpenWrt"),
    ("tasmota", Iot, "Tasmota"),
    ("shelly", Iot, "Shelly"),
    ("wled-", Iot, "WLED"),
];

/// Factory names that end in part of the MAC address, or in as many random
/// letters: prefix, how many, and whether all have to be hex digits.
const NUMBERED: &[(&str, &[usize], bool, Kind, &str)] = &[
    ("desktop-", &[7], false, Computer, "Windows PC"),
    ("laptop-", &[7, 8], false, Computer, "Windows PC"),
    ("esp-", &[6], true, Iot, "ESP board"),
    ("esp_", &[6], true, Iot, "ESP board"),
    ("esp32-", &[6, 12], true, Iot, "ESP board"),
    ("npi", &[6], true, Printer, "HP printer"),
    ("hp", &[6, 12], true, Printer, "HP printer"),
    ("brn", &[12], true, Printer, "Brother printer"),
    ("brw", &[12], true, Printer, "Brother printer"),
    ("epson", &[6], true, Printer, "Epson printer"),
];

fn by_name(f: &Facts) -> Option<Is> {
    let names = f.names();
    let numbered = |n: &str| {
        NUMBERED
            .iter()
            .find_map(|(prefix, lengths, hex, kind, title)| {
                let rest = n.strip_prefix(prefix)?;
                let fits = |c: char| c.is_ascii_hexdigit() || (!hex && c.is_ascii_alphanumeric());
                let ok = lengths.contains(&rest.len()) && rest.chars().all(fits);
                ok.then(|| make(*kind, title)).flatten()
            })
    };
    names.iter().find_map(|n| {
        numbered(n).or_else(|| {
            let known = NAMES.iter().find(|(part, ..)| n.contains(part))?;
            make(known.1, known.2)
        })
    })
}

fn windows(f: &Facts) -> Option<Is> {
    let page = |w: &Web| {
        w.server
            .as_deref()
            .is_some_and(|s| s.starts_with("Microsoft-"))
    };
    // Samba speaks both protocols too, but does not give a MAC address.
    let names = f.smb && f.netbios.as_ref().is_some_and(|n| n.has_mac);
    if f.web
        .iter()
        .any(|w| page(w) && w.server.as_deref().is_some_and(|s| has(s, "iis")))
    {
        return make(Server, "Windows Server");
    }
    (names || f.web.iter().any(page)).then(|| make(Computer, "Windows PC"))?
}

/// The operating system, from the SSH greeting or from SNMP.
fn system(f: &Facts) -> Option<Is> {
    let ssh = f.ssh.as_deref().unwrap_or("");
    let descr = f.snmp.as_ref().and_then(|s| s.descr.as_deref());
    let descr = descr.unwrap_or("");
    let runs = |word: &str| has(ssh, word) || has(descr, word);
    // Somebody set it up to serve others.
    let serves = !f.web.is_empty() || f.snmp.is_some() || f.smb;
    let kind = if serves { Server } else { Computer };
    if has(ssh, "rosssh") {
        return make(Router, "MikroTik RouterOS");
    }
    if has(ssh, "for windows") {
        return make(Computer, "Windows PC");
    }
    for (word, title) in [
        ("raspbian", "Raspberry Pi"),
        ("ubuntu", "Ubuntu Linux"),
        ("debian", "Debian Linux"),
        ("freebsd", "FreeBSD"),
    ] {
        if runs(word) {
            return make(if word == "raspbian" { Computer } else { kind }, title);
        }
    }
    if descr.starts_with("Linux ") {
        return make(Server, "Linux");
    }
    None
}

/// What is left: signs that point somewhere, without a make or model.
fn hints(f: &Facts) -> Option<Is> {
    let offers = |kinds: &[&str]| kinds.iter().any(|k| f.service(k).is_some());
    let page = |word: &str| {
        f.web
            .iter()
            .any(|w| w.title.as_deref().is_some_and(|t| has(t, word)))
    };
    let kind = if offers(&["_androidtvremote2._tcp", "_androidtvremote._tcp"]) {
        Tv
    } else if f.rtsp || offers(&["_rtsp._tcp"]) {
        Camera
    } else if offers(&["_matter._tcp", "_miio._udp", "_arduino._tcp"]) {
        Iot
    } else if page("router") {
        Router
    } else if page("printer") {
        Printer
    } else if offers(&["_raop._tcp", "_spotify-connect._tcp"]) {
        Speaker
    } else if offers(&["_workstation._tcp"]) {
        Computer
    } else if f.upnp.iter().any(|d| d.kind.contains(":MediaServer:")) {
        Server
    } else {
        // Somebody called it that, and people know what they have.
        let names = f.names();
        let mut words = names
            .iter()
            .flat_map(|n| n.split(|c: char| !c.is_alphabetic()));
        words.find_map(|w| GIVEN.iter().find(|(name, _)| *name == w).map(|g| g.1))?
    };
    maybe(kind, None)
}

/// Words in names that people give.
const GIVEN: &[(&str, Kind)] = &[
    ("nas", Nas),
    ("printer", Printer),
    ("router", Router),
    ("gateway", Router),
    ("camera", Camera),
    ("tv", Tv),
    ("speaker", Speaker),
    ("phone", Phone),
    ("tablet", Tablet),
    ("laptop", Computer),
    ("desktop", Computer),
    ("pc", Computer),
    ("server", Server),
];

// -------------------------------------------------------------- clues ----

const MAX_CLUES: usize = 20;

/// What the verdict rests on, for people to check.
pub fn clues(f: &Facts) -> Vec<Clue> {
    let mut out: Vec<Clue> = Vec::new();
    let mut say = |from: From, text: &str| {
        let Some(text) = line(text) else {
            return;
        };
        let clue = Clue { from, text };
        if out.len() < MAX_CLUES && !out.contains(&clue) {
            out.push(clue);
        }
    };

    if let Some(v) = &f.vendor {
        say(From::Vendor, v);
    }
    if let Some(n) = &f.dns {
        say(From::Dns, n);
    }
    if let Some(h) = &f.host {
        say(From::Mdns, &format!("{h}.local"));
    }
    let mut models: Vec<&str> = Vec::new();
    // The machine's own model last: there it may pose as something else.
    let of_machine = |s: &&Service| s.kind == "_device-info._tcp";
    let (own, offered): (Vec<_>, Vec<_>) = f.services.iter().partition(of_machine);
    for s in offered.iter().chain(&own) {
        let keys = ["model", "md", "am", "ty", "rpmd", "displaymodel"];
        for m in keys.iter().filter_map(|k| s.get(k)) {
            if !models.contains(&m) && models.len() < 4 {
                models.push(m);
            }
        }
    }
    for m in models {
        say(From::Mdns, &format!("model {m}"));
    }
    let mut names: Vec<&str> = Vec::new();
    let mut kinds: Vec<&str> = Vec::new();
    for s in &f.services {
        // AirPlay puts the MAC address in front of the name.
        let name = s.name.rsplit('@').next().unwrap_or("").trim();
        let machine = f
            .host
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(name));
        if !name.is_empty() && !machine && !names.contains(&name) && names.len() < 3 {
            names.push(name);
        }
        let kind = s
            .kind
            .split('.')
            .next()
            .unwrap_or("")
            .trim_start_matches('_');
        if !kind.is_empty() && kind != "device-info" && !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    for n in names {
        say(From::Mdns, n);
    }
    if !kinds.is_empty() {
        let more = kinds.len().saturating_sub(8);
        kinds.truncate(8);
        let more = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        say(From::Mdns, &format!("offers {}{more}", kinds.join(", ")));
    }
    for d in &f.upnp {
        let model = d.model.as_deref().unwrap_or("");
        let product = product_name(d.maker.as_deref(), model).or(d.maker.clone());
        let named = |p: &String| d.name.as_ref().is_some_and(|n| n.contains(p.as_str()));
        let product = product.filter(|p| !named(p));
        let both: Vec<String> = [d.name.clone(), product].into_iter().flatten().collect();
        say(From::UPnP, &both.join(", "));
    }
    if let Some(s) = &f.upnp_server {
        say(From::UPnP, s);
    }
    if let Some(n) = &f.netbios {
        let group = n.group.as_ref().map(|g| format!("group {g}"));
        let both: Vec<String> = [n.name.clone(), group].into_iter().flatten().collect();
        say(From::NetBIOS, &both.join(", "));
    }
    if let Some(s) = &f.snmp {
        for text in [&s.name, &s.descr].into_iter().flatten() {
            say(From::Snmp, text);
        }
    }
    if let Some(s) = &f.ssh {
        say(From::Ssh, s);
    }
    for w in &f.web {
        let sends = w.sends_to.as_ref().map(|h| format!("leads to {h}"));
        let parts = [w.title.clone(), w.realm.clone(), w.server.clone(), sends];
        let mut parts: Vec<String> = parts.into_iter().flatten().collect();
        parts.dedup();
        if !parts.is_empty() {
            say(From::Http, &format!("{}: {}", w.port, parts.join(", ")));
        }
    }
    for (port, c) in &f.certs {
        let parts: Vec<&str> = c.maker.iter().chain(&c.names).map(String::as_str).collect();
        say(From::Tls, &format!("{port}: {}", parts.join(", ")));
    }
    if f.ios_sync {
        say(From::Ports, "62078 open, for syncing an iPhone or iPad");
    }
    if f.rtsp {
        say(From::Ports, "554 open, for live video");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(kind: &str, name: &str, txt: &[(&str, &str)]) -> Service {
        Service {
            kind: kind.into(),
            name: name.into(),
            txt: txt
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn some(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    fn facts(vendor: &str, dns: &str) -> Facts {
        Facts {
            vendor: line(vendor),
            dns: line(dns),
            ..Facts::default()
        }
    }

    fn device(kind: &str, maker: &str, model: &str) -> Description {
        Description {
            kind: kind.into(),
            name: some("whatever"),
            maker: line(maker),
            model: line(model),
            number: None,
        }
    }

    fn web(port: u16, title: &str, server: &str) -> Web {
        Web {
            port,
            title: line(title),
            server: line(server),
            ..Web::default()
        }
    }

    fn netbios(name: &str, has_mac: bool) -> Option<NodeStatus> {
        Some(NodeStatus {
            name: some(name),
            group: some("WORKGROUP"),
            has_mac,
        })
    }

    fn snmp(descr: &str) -> Option<Snmp> {
        Some(Snmp {
            descr: some(descr),
            name: some("x"),
        })
    }

    #[track_caller]
    fn check(f: Facts, kind: Kind, title: Option<&str>) {
        assert_eq!(decide(&f), (kind, title.map(String::from)), "{f:?}");
    }

    #[test]
    fn phones_and_tablets() {
        // An iPhone with a private address, asleep except for its sync port.
        let mut f = facts("", "Annas-iPhone.lan");
        f.ios_sync = true;
        check(f, Phone, Some("iPhone"));
        let mut f = facts("", "");
        f.services = vec![service(
            "_companion-link._tcp",
            "Anna",
            &[("rpmd", "iPhone14,5")],
        )];
        check(f, Phone, Some("iPhone"));
        let mut f = facts("Apple, Inc.", "");
        f.ios_sync = true;
        check(f, Phone, Some("iPhone or iPad"));
        let mut f = facts("Apple, Inc.", "Bens-iPad");
        f.ios_sync = true;
        check(f, Tablet, Some("iPad"));

        check(facts("", "Pixel-7.lan"), Phone, Some("Google Pixel"));
        check(
            facts("Samsung Electronics Co.,Ltd", "Galaxy-S21"),
            Phone,
            Some("Samsung Galaxy"),
        );
        let mut f = facts("", "");
        f.host = some("Android_5F2A81C3");
        check(f, Phone, Some("Android"));
    }

    #[test]
    fn televisions_and_speakers() {
        let mut f = facts("Google, Inc.", "Chromecast-Ultra");
        f.services = vec![
            service(
                "_googlecast._tcp",
                "Chromecast-Ultra-5bfd1f2a",
                &[
                    ("ve", "05"),
                    ("md", "Chromecast Ultra"),
                    ("ca", "201221"),
                    ("fn", "Den"),
                ],
            ),
            service("_googlezone._tcp", "5bfd1f2a", &[]),
        ];
        check(f, Tv, Some("Chromecast Ultra"));

        let mut f = facts("Google, Inc.", "");
        f.services = vec![
            service(
                "_googlecast._tcp",
                "Google-Cast-Group-1",
                &[("md", "Google Cast Group")],
            ),
            service(
                "_googlecast._tcp",
                "Nest-Audio-2",
                &[("md", "Nest Audio"), ("ca", "199172")],
            ),
        ];
        check(f, Speaker, Some("Nest Audio"));

        let mut f = facts("Apple, Inc.", "");
        f.services = vec![
            service(
                "_airplay._tcp",
                "Living Room",
                &[
                    ("model", "AppleTV11,1"),
                    ("features", "0x4A7FDFD5,0xBC157FDE"),
                ],
            ),
            service(
                "_raop._tcp",
                "9C3E53A1B2C3@Living Room",
                &[("am", "AppleTV11,1")],
            ),
        ];
        check(f, Tv, Some("Apple TV 4K (2nd generation)"));

        // Sonos speaks AirPlay too. Its model is in the UPnP description.
        let mut f = facts("Sonos, Inc.", "");
        f.services = vec![
            service("_sonos._tcp", "RINCON_347E5C@Kitchen", &[("vers", "3")]),
            service("_spotify-connect._tcp", "sonosRINCON_347E5C", &[]),
        ];
        check(f.clone(), Speaker, Some("Sonos speaker"));
        f.upnp = vec![device(
            "urn:schemas-upnp-org:device:ZonePlayer:1",
            "Sonos, Inc.",
            "Sonos One",
        )];
        check(f, Speaker, Some("Sonos One"));

        let mut f = facts("Samsung Electronics Co.,Ltd", "");
        f.services = vec![service(
            "_airplay._tcp",
            "TV",
            &[
                ("manufacturer", "Samsung"),
                ("model", "UNU7100"),
                ("features", "0x7F8AD0,0x38BCB46"),
            ],
        )];
        check(f, Tv, Some("Samsung UNU7100"));
        let mut f = facts("LG Electronics", "");
        f.upnp_server = some("Linux/i686 UPnP/1,0 DLNADOC/1.50 LGE WebOS TV/Version 0.9");
        f.upnp = vec![device(
            "urn:schemas-upnp-org:device:MediaRenderer:1",
            "LG Electronics",
            "LG TV",
        )];
        check(f, Tv, Some("LG TV"));
    }

    #[test]
    fn printers_but_not_computers_that_share_one() {
        let ty = ("ty", "HP LaserJet Pro M404dn");
        let mut f = facts("HP Inc.", "NPI3F2A1B");
        f.services = vec![
            service(
                "_ipp._tcp",
                "HP LaserJet Pro M404dn [3F2A1B]",
                &[("rp", "ipp/print"), ty],
            ),
            service("_pdl-datastream._tcp", "HP LaserJet", &[ty]),
        ];
        check(f, Printer, Some("HP LaserJet Pro M404dn"));
        // The same without mDNS.
        let mut f = facts("HP Inc.", "NPI3F2A1B");
        check(f.clone(), Printer, Some("HP printer"));
        f.web = vec![web(
            80,
            "",
            "HP HTTP Server; HP LaserJet Pro M404dn - W1A53A; Serial Number: PHBB1",
        )];
        check(f.clone(), Printer, Some("HP LaserJet Pro M404dn"));
        f.web.clear();
        f.snmp = snmp("HP ETHERNET MULTI-ENVIRONMENT,SN:CNB1,FN:1,SVCID:1,PID:HP LaserJet P2055dn");
        check(f, Printer, Some("HP LaserJet P2055dn"));
        let mut f = facts("Brother Industries, LTD.", "BRW1CBFC0A1B2C3");
        f.snmp = snmp("Brother NC-8300w, Firmware Ver.1.06  (12.05.15),MID 8CE-B12");
        check(f, Printer, Some("Brother printer"));

        let mut f = facts("Intel Corporate", "tower.lan");
        f.services = vec![
            service(
                "_ipp._tcp",
                "Office @ tower",
                &[("rp", "printers/Office"), ty],
            ),
            service("_printer._tcp", "Office @ tower", &[]),
        ];
        f.ssh = some("OpenSSH 9.7p1 Debian-7");
        check(f, Computer, Some("Debian Linux"));
    }

    #[test]
    fn network_storage() {
        let mut f = facts("Synology Incorporated", "nas.lan");
        check(f.clone(), Nas, Some("Synology NAS"));
        f.netbios = netbios("NAS", false);
        f.smb = true;
        f.ssh = some("OpenSSH 8.2");
        f.web = vec![web(5000, "NAS - Synology NAS", "nginx")];
        // It poses as a Mac for the Finder.
        f.services = vec![
            service("_device-info._tcp", "NAS", &[("model", "Xserve")]),
            service(
                "_http._tcp",
                "NAS",
                &[("vendor", "Synology"), ("model", "DS920+")],
            ),
        ];
        check(f, Nas, Some("Synology DS920+"));
        let mut f = facts("Synology Incorporated", "");
        f.services = vec![service("_smb._tcp", "nas", &[("model", "DS218j")])];
        check(f, Nas, Some("Synology DS218j"));
        let mut f = facts("", "");
        f.upnp = vec![device(
            "urn:schemas-upnp-org:device:Basic:1",
            "Synology",
            "DS218j",
        )];
        check(f, Nas, Some("Synology DS218j"));
    }

    #[test]
    fn routers_and_switches() {
        let mut f = facts("Ubiquiti Inc", "");
        check(f.clone(), Unknown, None);
        f.ssh = some("dropbear 2022.83");
        check(f.clone(), Unknown, None);
        f.snmp = snmp("UAP-AC-Lite 6.5.28.14491");
        check(f.clone(), Router, Some("Ubiquiti UAP-AC-Lite access point"));
        f.snmp = snmp("USW-24-PoE, 6.6.61.15189, Linux 3.6.5");
        check(f, Switch, Some("Ubiquiti USW-24-PoE"));

        let mut f = facts("Routerboard.com", "");
        f.snmp = snmp("RouterOS RB750Gr3");
        check(f, Router, Some("MikroTik RB750Gr3"));
        let mut f = facts("Cisco Systems, Inc", "");
        f.snmp = snmp(
            "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 12.2(55)SE, RELEASE",
        );
        check(f, Switch, Some("Cisco C2960"));
        let mut f = facts(
            "AVM Audiovisuelles Marketing und Computersysteme GmbH",
            "fritz.box",
        );
        f.is_gateway = true;
        f.web = vec![web(80, "FRITZ!Box 7590", "")];
        check(f, Router, Some("FRITZ!Box 7590"));
        // The way out is a router whatever it runs on.
        let mut f = facts("Intel Corporate", "gw.lan");
        f.is_gateway = true;
        f.ssh = some("OpenSSH 9.6p1 Ubuntu-3ubuntu13.5");
        check(f, Router, Some("Ubuntu Linux"));
        let mut f = facts("Netgear", "");
        f.upnp = vec![device(
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "NETGEAR, Inc.",
            "R7000",
        )];
        check(f, Router, Some("NETGEAR R7000"));
    }

    #[test]
    fn computers_and_servers() {
        let mut f = facts("Raspberry Pi Trading Ltd", "raspberrypi.lan");
        f.ssh = some("OpenSSH 9.2p1 Debian-2+deb12u3");
        check(f, Computer, Some("Raspberry Pi"));

        let mut f = facts("Micro-Star INTL CO., LTD.", "");
        f.netbios = netbios("GAMING", true);
        check(f.clone(), Unknown, None);
        f.smb = true;
        check(f.clone(), Computer, Some("Windows PC"));
        f.netbios = netbios("FILES", false); // Samba
        check(f, Unknown, None);
        check(facts("", "DESKTOP-4F2K9QL"), Computer, Some("Windows PC"));
        check(facts("", "desktop-of-anna"), Computer, None);
        check(facts("", "printer-2.lan"), Printer, None);
        check(facts("", "tvtropes"), Unknown, None);

        let mut f = facts("Super Micro Computer, Inc.", "web1.lan");
        f.ssh = some("OpenSSH 9.6p1 Ubuntu-3ubuntu13.5");
        check(f.clone(), Computer, Some("Ubuntu Linux"));
        f.web = vec![web(80, "Welcome to nginx!", "nginx/1.24.0 (Ubuntu)")];
        check(f, Server, Some("Ubuntu Linux"));

        let mut f = facts("Apple, Inc.", "");
        f.services = vec![service(
            "_device-info._tcp",
            "Studio",
            &[("model", "MacBookPro18,3")],
        )];
        check(f, Computer, Some("MacBook Pro"));
        // Samba can be told to pose as one.
        let mut f = facts("Intel Corporate", "");
        f.services = vec![service(
            "_device-info._tcp",
            "box",
            &[("model", "MacPro7,1")],
        )];
        check(f, Unknown, None);
        // MiniDLNA calls itself nearly the same as Windows does.
        let mut f = facts("Intel Corporate", "");
        f.upnp = vec![device(
            "urn:schemas-upnp-org:device:MediaServer:1",
            "Justin Maggard",
            "Windows Media Connect compatible (MiniDLNA)",
        )];
        check(f, Server, None);
    }

    #[test]
    fn cameras_on_chips_of_other_makers() {
        let mut f = facts("Espressif Inc.", "camera");
        f.rtsp = true;
        check(f.clone(), Camera, Some("ESP board"));
        f.rtsp = false;
        f.upnp = vec![device(
            "urn:schemas-upnp-org:device:Basic:1",
            "Espressif",
            "ESP32-CAM",
        )];
        check(f.clone(), Camera, Some("Espressif ESP32-CAM"));
        f.upnp[0].model = some("ESP32-Campus");
        check(f, Iot, Some("Espressif ESP32-Campus"));
        // Live video alone counts only where nothing else is known.
        let mut f = facts("", "");
        f.rtsp = true;
        check(f.clone(), Camera, None);
        f.ssh = some("OpenSSH 9.6p1 Ubuntu-3ubuntu13.5");
        check(f, Computer, Some("Ubuntu Linux"));
    }

    #[test]
    fn a_model_is_better_than_a_make() {
        let mut f = facts("Hewlett Packard", "NPI102040");
        f.snmp = snmp("HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24050300");
        check(f.clone(), Printer, Some("HP printer"));
        let server = "HP HTTP Server; HP Color LaserJet MFP M477fdw - CF379A";
        f.web = vec![web(80, "", server)];
        check(f, Printer, Some("HP Color LaserJet MFP M477fdw"));
        let mut f = facts("Synology Incorporated", "");
        f.web = vec![web(5000, "nas - Synology NAS", "nginx")];
        f.services = vec![service("_smb._tcp", "nas", &[("model", "DS920+")])];
        check(f, Nas, Some("Synology DS920+"));
    }

    #[test]
    fn small_things() {
        check(
            facts("Espressif Inc.", "ESP-3C71BF"),
            Iot,
            Some("ESP board"),
        );
        let mut f = facts("Espressif Inc.", "porch");
        f.services = vec![service(
            "_esphomelib._tcp",
            "porch",
            &[("platform", "ESP32"), ("board", "esp32dev")],
        )];
        check(f, Iot, Some("ESPHome ESP32"));
        let mut f = facts("Signify B.V.", "");
        f.services = vec![
            service("_hue._tcp", "Hue Bridge - 1A2B3C", &[("modelid", "BSB002")]),
            service("_hap._tcp", "Hue Bridge", &[("md", "BSB002"), ("ci", "2")]),
        ];
        f.upnp = vec![device(
            "urn:schemas-upnp-org:device:Basic:1",
            "Signify",
            "Philips hue bridge 2015",
        )];
        check(f, Iot, Some("Philips Hue Bridge"));
        let mut f = facts("", "");
        f.services = vec![service(
            "_hap._tcp",
            "Plug",
            &[("md", "Eve Energy"), ("ci", "7")],
        )];
        check(f, Iot, Some("Eve Energy"));

        check(
            facts("Sony Interactive Entertainment Inc.", "PS5-1A2"),
            Console,
            Some("PlayStation 5"),
        );
        check(
            facts("Sony Interactive Entertainment Inc.", ""),
            Console,
            Some("PlayStation"),
        );

        let mut f = facts("Hangzhou Hikvision Digital Technology Co.,Ltd.", "");
        check(f.clone(), Camera, Some("Hikvision camera"));
        f.vendor = None;
        f.web = vec![web(80, "index", "App-webs/")];
        check(f, Camera, Some("Hikvision camera"));
        let mut f = facts("Axis Communications AB", "");
        f.services = vec![service(
            "_axis-video._tcp",
            "AXIS M3045-V - ACCC8E1A2B3C",
            &[],
        )];
        check(f, Camera, Some("AXIS M3045-V"));
    }

    #[test]
    fn nothing_known_is_unknown() {
        check(Facts::default(), Unknown, None);
        check(facts("Apple, Inc.", ""), Unknown, None);
        check(facts("Intel Corporate", "tower.lan"), Unknown, None);
        let mut f = facts("", "");
        f.web = vec![web(80, "Welcome", "nginx")];
        check(f, Unknown, None);
    }

    #[test]
    fn product_names() {
        let p = |maker, model| product_name(maker, model).unwrap_or_default();
        assert_eq!(p(Some("Sonos, Inc."), "Sonos One"), "Sonos One");
        assert_eq!(p(Some("Synology Inc."), "DS920+"), "Synology DS920+");
        assert_eq!(p(Some("LG Electronics"), "OLED55"), "LG OLED55");
        assert_eq!(p(None, "X1"), "X1");
        assert_eq!(p(Some("Inc."), "X1"), "X1");
        assert_eq!(p(Some("Maker"), "  "), "");
        assert_eq!(short_maker("Espressif Inc."), "Espressif");
        assert_eq!(short_maker("Samsung Electronics Co.,Ltd"), "Samsung");
    }

    #[test]
    fn clues_are_short_and_few() {
        let mut f = facts("Sonos, Inc.", "sonos.lan");
        f.host = some("Sonos-347E5C");
        f.services = (0..40)
            .map(|i| {
                service(
                    &format!("_s{i}._tcp"),
                    &format!("Name {i}"),
                    &[("model", "S18")],
                )
            })
            .collect();
        f.web = (0..40).map(|p| web(p, &"long ".repeat(99), "x")).collect();
        let c = clues(&f);
        assert_eq!(c.len(), MAX_CLUES);
        assert!(c.iter().all(|c| c.text.chars().count() <= 120), "{c:?}");
        let texts: Vec<&str> = c.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(texts[0], "Sonos, Inc.");
        assert_eq!(texts[2], "Sonos-347E5C.local");
        assert_eq!(texts[3], "model S18");
        assert_eq!(
            texts[7],
            "offers s0, s1, s2, s3, s4, s5, s6, s7 and 32 more"
        );
        let json = serde_json::to_string(&c[2]).unwrap();
        assert_eq!(json, r#"{"from":"mDNS","text":"Sonos-347E5C.local"}"#);
        assert!(clues(&Facts::default()).is_empty());
    }
}
