//! Command line.

use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

use crate::geo;
use crate::speedtest::DEFAULT_URL;
use crate::uptime::DEFAULT_TARGETS;

const BIND_VAR: &str = "NETPULSE_BIND";

pub const USAGE: &str = "\
netpulse - live traffic, uptime and ARP network map

USAGE:
    netpulse [OPTIONS]              Serve the dashboard
    netpulse scan [--iface NAME]    Sweep the network once and print what is there
    netpulse health                 Say if the dashboard answers, for containers

DASHBOARD:
    -b, --bind ADDR:PORT      Address to serve on [default: $NETPULSE_BIND or
                              127.0.0.1:8080]
        --open                Open the dashboard in your browser
        --password-file FILE  Ask for the password in FILE (any user name works).
                              NETPULSE_PASSWORD in the environment does the same.
        --no-auth             Serve other machines without a password
        --allow-host NAME     Also answer to this host name, e.g. behind a reverse
                              proxy. Can be repeated.

SCANNING:
    -i, --iface NAME          Scan only this interface. Can be repeated. The default
                              is every interface with network hardware behind it.
        --gateway IP          The router of a network that is not this machine's way
                              out, such as a VLAN you watch, so that somebody
                              posing as it raises an alert. Can be repeated.
        --scan-interval SECS  Time between sweeps, at least 30 [default: 300].
                              0 sweeps at start and when asked.
        --ipv6                Also look for IPv6 addresses with every sweep
        --no-scan             Do not scan

UPTIME:
        --ping IP             Address to ping to see if the internet is there. Can be
                              repeated; it is down when none of them answers
                              [default: 1.1.1.1 and 8.8.8.8]
        --no-uptime           Do not ping

PROGRAMS:
        --no-programs         Do not count the traffic of each program

SPEED TEST:
        --speedtest-url URL   Server to test against
                              [default: https://speed.cloudflare.com]
        --no-speedtest        Leave out the speed test

OWNERS OF ADDRESSES:
        --geo-url URL         List of networks with their owners and countries, to
                              download once a week
                              [default: https://iptoasn.com/data/ip2asn-combined.tsv.gz]
        --no-geo              Do not download it

STORAGE:
        --state-dir DIR       Where to keep the device list and the history
                              [default: $STATE_DIRECTORY or ~/.local/state/netpulse]

    -h, --help                Show this help
    -V, --version             Show the version

Serving on an address other machines can reach needs a password. If none is
given, netpulse makes one up and prints it.

Sending ARP, and on some systems pings, takes the CAP_NET_RAW capability:
    sudo setcap cap_net_raw+ep $(command -v netpulse)
Without it the kernel does the ARP work on netpulse's behalf, which is slower
and gives no reply times. Only scan networks you are responsible for.";

#[derive(Debug, PartialEq)]
pub enum Command {
    Help,
    Version,
    Scan {
        ifaces: Vec<String>,
    },
    /// Ask the dashboard at this address if it is well.
    Health(SocketAddr),
    Serve(Box<Serve>),
}

#[derive(Debug, PartialEq)]
pub struct Serve {
    pub bind: SocketAddr,
    pub open: bool,
    pub password_file: Option<PathBuf>,
    pub no_auth: bool,
    pub allow_hosts: Vec<String>,
    pub ifaces: Vec<String>,
    pub gateways: Vec<Ipv4Addr>,
    /// `None`: only at start and on request.
    pub scan_interval: Option<Duration>,
    pub scan: bool,
    /// Also send IPv6 packets when sweeping.
    pub ipv6: bool,
    /// Addresses to ping.
    pub ping: Vec<Ipv4Addr>,
    pub uptime: bool,
    pub programs: bool,
    pub speedtest: Option<String>,
    /// Where the list of network owners comes from.
    pub geo: Option<String>,
    pub state_dir: Option<PathBuf>,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut args = args.into_iter().peekable();
    let one_shot = args.next_if(|a| a == "scan").is_some();
    let health = !one_shot && args.next_if(|a| a == "health").is_some();
    let mut s = Serve {
        bind: default_bind(std::env::var(BIND_VAR).ok())?,
        open: false,
        password_file: None,
        no_auth: false,
        allow_hosts: Vec::new(),
        ifaces: Vec::new(),
        gateways: Vec::new(),
        scan_interval: Some(Duration::from_secs(300)),
        scan: true,
        ipv6: false,
        ping: Vec::new(),
        uptime: true,
        programs: true,
        speedtest: Some(DEFAULT_URL.into()),
        geo: Some(geo::DEFAULT_URL.into()),
        state_dir: None,
    };
    while let Some(arg) = args.next() {
        // Both "--name value" and "--name=value" work.
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (arg, None),
        };
        let has_inline = inline.is_some();
        let mut value = || {
            inline
                .clone()
                .or_else(|| args.next())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        if health && !matches!(&*name, "-b" | "--bind" | "-h" | "--help") {
            return Err(format!("unknown argument '{name}'"));
        }
        match (name.as_str(), one_shot) {
            ("-h" | "--help", _) => return Ok(Command::Help),
            ("-V" | "--version", _) => return Ok(Command::Version),
            ("-i" | "--iface", _) => s.ifaces.push(value()?),
            ("-b" | "--bind", false) => s.bind = parse_bind(&value()?)?,
            ("--password-file", false) => s.password_file = Some(value()?.into()),
            ("--allow-host", false) => s.allow_hosts.push(value()?),
            ("--state-dir", false) => s.state_dir = Some(value()?.into()),
            ("--gateway", false) => s.gateways.push(parse_ip(&name, &value()?)?),
            ("--ping", false) => {
                let ip = parse_ip(&name, &value()?)?;
                if !s.ping.contains(&ip) {
                    s.ping.push(ip);
                }
            }
            ("--speedtest-url", false) => s.speedtest = Some(parse_url(&name, value()?)?),
            ("--geo-url", false) => s.geo = Some(parse_url(&name, value()?)?),
            ("--scan-interval", false) => {
                let v = value()?;
                s.scan_interval = match v.parse::<u64>() {
                    Ok(0) => None,
                    Ok(n @ 30..=604_800) => Some(Duration::from_secs(n)),
                    _ => return Err(format!("--scan-interval: '{v}' is not 0 or 30 to 604800")),
                };
            }
            (
                "--open" | "--no-auth" | "--ipv6" | "--no-scan" | "--no-uptime" | "--no-speedtest"
                | "--no-geo" | "--no-programs",
                false,
            ) if has_inline => return Err(format!("{name} does not take a value")),
            ("--open", false) => s.open = true,
            ("--no-auth", false) => s.no_auth = true,
            ("--ipv6", false) => s.ipv6 = true,
            ("--no-scan", false) => s.scan = false,
            ("--no-uptime", false) => s.uptime = false,
            ("--no-programs", false) => s.programs = false,
            ("--no-speedtest", false) => s.speedtest = None,
            ("--no-geo", false) => s.geo = None,
            _ => return Err(format!("unknown argument '{name}'")),
        }
    }
    if s.ping.is_empty() {
        s.ping = DEFAULT_TARGETS.to_vec();
    }
    if s.no_auth && s.password_file.is_some() {
        return Err("--no-auth and --password-file contradict each other".into());
    }
    Ok(if one_shot {
        Command::Scan { ifaces: s.ifaces }
    } else if health {
        Command::Health(s.bind)
    } else {
        Command::Serve(Box::new(s))
    })
}

fn parse_ip(option: &str, v: &str) -> Result<Ipv4Addr, String> {
    v.parse()
        .map_err(|_| format!("{option}: '{v}' is not an IPv4 address"))
}

fn parse_url(option: &str, v: String) -> Result<String, String> {
    if v.starts_with("https://") || v.starts_with("http://") {
        Ok(v)
    } else {
        Err(format!(
            "{option}: '{v}' does not start with https:// or http://"
        ))
    }
}

/// In a container the server and its health check both have to know the address,
/// and the environment is what they share.
fn default_bind(from_env: Option<String>) -> Result<SocketAddr, String> {
    match from_env.filter(|v| !v.is_empty()) {
        Some(v) => parse_bind(&v).map_err(|e| e.replace("--bind", BIND_VAR)),
        None => Ok(SocketAddr::from(([127, 0, 0, 1], 8080))),
    }
}

fn parse_bind(v: &str) -> Result<SocketAddr, String> {
    v.to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .ok_or_else(|| format!("--bind: '{v}' is not an address such as 0.0.0.0:8080"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Command, String> {
        parse(s.split_whitespace().map(String::from))
    }

    fn serve(s: &str) -> Serve {
        match p(s) {
            Ok(Command::Serve(s)) => *s,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn defaults_and_options() {
        let d = serve("");
        assert_eq!(d.bind.to_string(), "127.0.0.1:8080");
        assert_eq!(d.ping, DEFAULT_TARGETS);
        assert_eq!(serve("--ping 9.9.9.9").ping, [Ipv4Addr::new(9, 9, 9, 9)]);
        assert_eq!(d.speedtest.as_deref(), Some(DEFAULT_URL));
        assert_eq!(serve("--no-speedtest").speedtest, None);
        assert_eq!(d.geo.as_deref(), Some(geo::DEFAULT_URL));
        assert_eq!(serve("--no-geo").geo, None);
        assert_eq!(serve("--geo-url http://x/y").geo.unwrap(), "http://x/y");
        assert!(d.uptime && !serve("--no-uptime").uptime);
        assert!(d.programs && !serve("--no-programs").programs);
        assert!(d.scan && d.scan_interval == Some(Duration::from_secs(300)));
        assert!(!d.ipv6 && serve("--ipv6").ipv6);
        let s = serve("--bind=0.0.0.0:9000 -i eth0 --iface wlan0 --scan-interval 0 --open");
        assert_eq!(s.bind.to_string(), "0.0.0.0:9000");
        assert_eq!(s.ifaces, ["eth0", "wlan0"]);
        assert!(s.open && s.scan_interval.is_none());
        let s = serve("--gateway 10.0.0.1 --gateway=10.1.0.1");
        assert_eq!(
            s.gateways,
            ["10.0.0.1", "10.1.0.1"].map(|a| a.parse::<Ipv4Addr>().unwrap())
        );
        assert_eq!(
            p("scan -i eth0").unwrap(),
            Command::Scan {
                ifaces: vec!["eth0".into()]
            }
        );
        assert_eq!(p("scan --help").unwrap(), Command::Help);
    }

    #[test]
    fn health_checks_ask_where_the_server_listens() {
        let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert_eq!(
            p("health").unwrap(),
            Command::Health(addr("127.0.0.1:8080"))
        );
        assert_eq!(
            p("health --bind 10.0.0.1:99").unwrap(),
            Command::Health(addr("10.0.0.1:99"))
        );
        assert_eq!(default_bind(None), Ok(addr("127.0.0.1:8080")));
        assert_eq!(default_bind(Some(String::new())), default_bind(None));
        assert_eq!(
            default_bind(Some("0.0.0.0:99".into())),
            Ok(addr("0.0.0.0:99"))
        );
        assert!(default_bind(Some("99".into()))
            .unwrap_err()
            .starts_with(BIND_VAR));
    }

    #[test]
    fn mistakes_are_named() {
        for bad in [
            "--bind",
            "--bind nonsense",
            "--bind 8080",
            "--gateway router",
            "--ping example.com",
            "--no-uptime=1",
            "--speedtest-url speed.example.com",
            "--geo-url list.gz",
            "--no-geo=1",
            "health --no-scan",
            "--scan-interval 5",
            "--scan-interval x",
            "--open=yes",
            "--frobnicate",
            "scan --bind 127.0.0.1:1",
            "--no-auth --password-file x",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
