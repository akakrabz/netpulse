//! netpulse: live traffic, uptime and an ARP network map for Linux.
//!
//! One binary, no runtime files. `traffic` samples the kernel's counters,
//! `scan` finds devices with ARP and reports them to `devices`, `uptime` watches
//! the internet connection, and the page under `web/` polls all three through a
//! small HTTP server.

#[macro_use]
mod util;

mod access;
mod arp;
mod book;
mod burst;
mod capture;
mod config;
mod devices;
mod geo;
mod health;
mod hops;
mod hostnames;
mod http;
mod inspect;
mod kind;
mod ndp;
mod neigh;
mod netif;
mod oui;
mod own;
mod owners;
mod ping;
mod ports;
mod probe;
mod programs;
mod scan;
mod scripts;
mod speedtest;
mod traffic;
mod uptime;
mod wire;

use std::env::VarError;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode, Stdio};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use access::Access;
use config::{Command, Serve};
use devices::Registry;
use geo::Geo;
use http::{Request, Response};
use inspect::{Inspector, Refusal};
use oui::Vendors;
use programs::{Programs, Window};
use scan::{Mode, Scanner};
use speedtest::{SpeedTest, What};
use traffic::Traffic;
use uptime::Uptime;

const PASSWORD_VAR: &str = "NETPULSE_PASSWORD";
const RESOLVERS: usize = 4;
/// Changes to the device list reach the disk within this time.
const SAVE_EVERY: Duration = Duration::from_secs(10);
/// "Last seen" times alone are written less often.
const SAVE_AT_LEAST_EVERY: Duration = Duration::from_secs(600);

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).map(|a| {
        a.into_string()
            .map_err(|a| format!("the argument {a:?} is not valid UTF-8"))
    });
    let command = args.collect::<Result<Vec<_>, _>>().and_then(config::parse);
    if !matches!(command, Ok(Command::Serve(_))) {
        // `netpulse scan | head` should end quietly, like other tools do.
        // SAFETY: sets a default action before any thread exists.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    let done = match command {
        Ok(Command::Help) => print_line(config::USAGE),
        Ok(Command::Version) => print_line(concat!("netpulse ", env!("CARGO_PKG_VERSION"))),
        Ok(Command::Scan { ifaces }) => scan_once(ifaces),
        Ok(Command::Health(at)) => health::check(browser_address(at)),
        Ok(Command::Serve(cfg)) => serve(*cfg),
        Err(e) => {
            log!("netpulse: {e}\nTry 'netpulse --help'.");
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log!("netpulse: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_line(text: &str) -> Result<(), String> {
    writeln!(std::io::stdout(), "{text}").map_err(|e| format!("cannot write the output: {e}"))
}

// ---------------------------------------------------------- dashboard ----

struct App {
    traffic: Traffic,
    registry: Arc<Registry>,
    scanner: Option<Arc<Scanner>>,
    inspector: Arc<Inspector>,
    ipv6: Option<Arc<ndp::Finder>>,
    uptime: Option<Arc<Uptime>>,
    speedtest: Option<Arc<SpeedTest>>,
    geo: Arc<Geo>,
    programs: Option<Arc<Programs>>,
    access: Access,
}

fn serve(cfg: Serve) -> Result<(), String> {
    let password = password(&cfg)?;
    let listener = listen(cfg.bind)?;
    // Before any thread starts, so that all of them leave these to us, but
    // after waiting for the address, which Ctrl-C must be able to end.
    let signals = block_signals();
    let bound = listener.local_addr().unwrap_or(cfg.bind);

    let (lookups, jobs) = sync_channel(512);
    let state_dir =
        if cfg.scan || cfg.uptime || cfg.speedtest.is_some() || cfg.geo.is_some() || cfg.programs {
            state_dir(&cfg)
        } else {
            None
        };
    let list = cfg.geo.as_deref().filter(|_| cfg.programs);
    let geo = Arc::new(Geo::new(state_dir.as_deref(), list));
    // Before all other threads: this one takes rights from those that follow.
    let programs = cfg
        .programs
        .then(|| Programs::start(state_dir.as_deref(), geo.clone(), cfg.ifaces.clone()));
    owners::drop_rights();
    let registry = Arc::new(Registry::new(
        state_dir.as_deref().filter(|_| cfg.scan),
        load_vendors(),
        Some(lookups),
    ));
    let inspector = Inspector::new(state_dir.as_deref().filter(|_| cfg.scan), registry.clone());
    let ipv6 = (cfg.scan && cfg.ipv6).then(Arc::<ndp::Finder>::default);
    let scanner = cfg.scan.then(|| {
        let opts = scan::Options {
            ifaces: cfg.ifaces.clone(),
            gateways: cfg.gateways.clone(),
            interval: cfg.scan_interval,
            ipv6: ipv6.clone(),
        };
        Arc::new(Scanner::new(opts, registry.clone()))
    });
    let uptime = cfg
        .uptime
        .then(|| Arc::new(Uptime::new(&cfg.ping, state_dir.as_deref())));
    let speedtest = cfg
        .speedtest
        .as_ref()
        .map(|url| Arc::new(SpeedTest::new(url, cfg.ping[0], state_dir.as_deref())));
    let app = Arc::new(App {
        traffic: Traffic::default(),
        registry: registry.clone(),
        scanner: scanner.clone(),
        inspector: Arc::new(inspector),
        ipv6,
        uptime: uptime.clone(),
        speedtest: speedtest.clone(),
        geo: geo.clone(),
        programs: programs.clone(),
        access: Access::new(password, &util::hostname(), &cfg.allow_hosts),
    });

    let sampler = app.clone();
    util::spawn_critical("sampler", move || sampler.traffic.run());
    if let Some(scanner) = scanner {
        util::spawn_critical("scanner", move || scanner.supervise());
        let jobs = Arc::new(Mutex::new(jobs));
        for _ in 0..RESOLVERS {
            let (jobs, registry) = (jobs.clone(), registry.clone());
            let _ = thread::Builder::new()
                .name("resolver".into())
                .spawn(move || scan::resolver(&jobs, &registry));
        }
        let saver = registry.clone();
        util::spawn_critical("saver", move || save_regularly(&saver));
    }
    if let Some(uptime) = uptime.clone() {
        let busy = speedtest.map(|s| s.busy.clone()).unwrap_or_default();
        util::spawn_critical("uptime", move || uptime.run(&busy));
    }
    // The dashboard is worth having without it.
    let _ = thread::Builder::new()
        .name("geo".into())
        .spawn(move || geo.run());
    util::spawn_critical("http", move || {
        http::serve(listener, Arc::new(move |r: &Request| app.handle(r)))
    });

    let url = format!("http://{}/", browser_address(bound));
    log!("netpulse: dashboard at {url}");
    if cfg.open {
        open_browser(&url);
    }

    wait_for_signal(&signals);
    if let Err(e) = registry.save() {
        log!("netpulse: could not save the device list: {e}");
    }
    if let Some(Err(e)) = uptime.map(|u| u.save()) {
        log!("netpulse: could not save the uptime record: {e}");
    }
    if let Some(Err(e)) = programs.map(|p| p.finish()) {
        log!("netpulse: could not save the traffic of programs: {e}");
    }
    Ok(())
}

impl App {
    fn handle(&self, req: &Request) -> Response {
        // For uptime checks. Says nothing about the machine or the network.
        if req.path == "/healthz" {
            return Response::text(200, "ok\n");
        }
        if let Err(refusal) = self.access.check(req) {
            return refusal;
        }
        const HTML: &str = "text/html; charset=utf-8";
        const CSS: &str = "text/css; charset=utf-8";
        const JS: &str = "text/javascript; charset=utf-8";
        const SVG: &str = "image/svg+xml";
        match (req.method.as_str(), req.path.as_str()) {
            ("GET" | "HEAD", "/" | "/index.html") => {
                Response::new(200, HTML, include_str!("web/index.html"))
            }
            ("GET" | "HEAD", "/app.css") => Response::new(200, CSS, include_str!("web/app.css")),
            ("GET" | "HEAD", "/app.js") => Response::new(200, JS, include_str!("web/app.js")),
            ("GET" | "HEAD", "/favicon.svg") => {
                Response::new(200, SVG, include_str!("web/favicon.svg"))
            }
            ("GET" | "HEAD", "/api/traffic") => self.api_traffic(req),
            ("GET" | "HEAD", "/api/network") => self.api_network(),
            ("GET" | "HEAD", "/api/uptime") => self.api_uptime(req),
            ("GET" | "HEAD", "/api/programs") => self.api_programs(req),
            ("GET" | "HEAD", "/api/speedtest") => match &self.speedtest {
                Some(s) => Response::raw_json(s.snapshot()),
                None => Response::raw_json(Ok(b"null".to_vec())),
            },
            ("POST", "/api/speedtest") => self.start_speedtest(req),
            ("POST", "/api/scan") => match &self.scanner {
                Some(s) => {
                    s.scan_now();
                    Response::text(202, "")
                }
                None => Response::text(404, "scanning is turned off"),
            },
            ("POST", "/api/device/name") => {
                self.edit_device(req, |r, e| r.set_name(&e.id, &e.name))
            }
            ("POST", "/api/device/forget") => self.edit_device(req, |r, e| {
                let gone = r.forget(&e.id);
                self.inspector.forget(&e.id);
                gone
            }),
            ("POST", "/api/device/inspect") => self.inspect_device(req),
            (
                _,
                "/api/scan" | "/api/device/name" | "/api/device/forget" | "/api/device/inspect",
            ) => Response::text(405, "use POST").with("Allow", "POST"),
            (
                _,
                "/" | "/index.html" | "/app.css" | "/app.js" | "/favicon.svg" | "/api/traffic"
                | "/api/network" | "/api/uptime" | "/api/programs",
            ) => Response::text(405, "use GET").with("Allow", "GET, HEAD"),
            (_, "/api/speedtest") => {
                Response::text(405, "use GET or POST").with("Allow", "GET, HEAD, POST")
            }
            _ => Response::text(404, "not found"),
        }
    }

    fn start_speedtest(&self, req: &Request) -> Response {
        let Some(test) = &self.speedtest else {
            return Response::text(404, "the speed test is turned off");
        };
        let Some(what) = What::parse(req.param("what").unwrap_or("all")) else {
            return Response::text(400, "what can be all, packets, files or speed");
        };
        match test.start(what) {
            Ok(()) => Response::text(202, ""),
            Err(why) => Response::text(409, &why),
        }
    }

    fn api_uptime(&self, req: &Request) -> Response {
        let Some(uptime) = &self.uptime else {
            return Response::raw_json(Ok(b"null".to_vec()));
        };
        let window = req.param("window").and_then(|w| w.parse().ok());
        let east = req.param("tz").and_then(|m| m.parse().ok());
        let hours = req.param("hours").and_then(|h| h.parse().ok());
        Response::raw_json(uptime.snapshot(
            window.unwrap_or(300),
            hours.unwrap_or(8),
            east.unwrap_or(0),
            req.param("way").is_some(),
        ))
    }

    fn api_programs(&self, req: &Request) -> Response {
        let Some(window) = Window::parse(req.param("window").unwrap_or("today")) else {
            return Response::text(400, "window can be today, week, month or all");
        };
        Response::raw_json(match &self.programs {
            Some(p) => p.snapshot(window),
            None => programs::turned_off(window, &self.geo),
        })
    }

    fn api_traffic(&self, req: &Request) -> Response {
        let window = req
            .param("window")
            .and_then(|w| w.parse().ok())
            .unwrap_or(300);
        let iface = req.param("iface").map(percent_decode);
        Response::raw_json(self.traffic.snapshot(window, iface.as_deref()))
    }

    fn api_network(&self) -> Response {
        #[derive(Serialize)]
        struct Out {
            enabled: bool,
            now: u64,
            networks: Vec<scan::NetStatus>,
            skipped: Vec<scan::Skipped>,
            /// Names given with --iface that no interface has.
            missing: Vec<String>,
            ipv6: bool,
            ipv6_only: Vec<ndp::Only>,
            #[serde(flatten)]
            overview: devices::Overview,
        }
        let (networks, skipped) = self
            .scanner
            .as_ref()
            .map(|s| s.status())
            .unwrap_or_default();
        let mut overview = self.registry.overview();
        self.inspector.fill(&mut overview.devices);
        let ipv6_only = self.ipv6.as_ref().map(|finder| {
            let active: Vec<String> = networks.iter().map(|n| n.net.clone()).collect();
            let vendor = |mac| self.registry.vendor(mac);
            finder.fill(&mut overview.devices, &active, vendor)
        });
        Response::json(&Out {
            enabled: self.scanner.is_some(),
            now: util::now_secs(),
            networks,
            skipped,
            missing: self
                .scanner
                .as_ref()
                .map(|s| s.missing_ifaces())
                .unwrap_or_default(),
            ipv6: self.ipv6.is_some(),
            ipv6_only: ipv6_only.unwrap_or_default(),
            overview,
        })
    }

    fn inspect_device(&self, req: &Request) -> Response {
        let Ok(ask) = serde_json::from_slice::<Inspect>(&req.body) else {
            let text = "expected JSON with an id, and what: identify, ports or all-ports";
            return Response::text(400, text);
        };
        match self.inspector.start(&ask.id, ask.what) {
            Ok(()) => Response::text(202, ""),
            Err(Refusal::Unknown) => Response::text(404, "no such device"),
            Err(Refusal::NotNow(why)) => Response::text(409, &why),
        }
    }

    fn edit_device(&self, req: &Request, f: impl Fn(&Registry, &Edit) -> bool) -> Response {
        match serde_json::from_slice::<Edit>(&req.body) {
            Ok(e) if f(&self.registry, &e) => Response::json(&true),
            Ok(_) => Response::text(404, "no such device"),
            Err(_) => Response::text(400, "expected JSON with an id"),
        }
    }
}

#[derive(Deserialize)]
struct Edit {
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct Inspect {
    id: String,
    what: inspect::What,
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .filter(|h| b[i] == b'%' && h.iter().all(u8::is_ascii_hexdigit))
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match hex {
            Some(v) => {
                out.push(v);
                i += 3;
            }
            None => {
                out.push(b[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn save_regularly(registry: &Registry) {
    let mut saved = Instant::now();
    let mut failing = false;
    loop {
        thread::sleep(SAVE_EVERY);
        if !registry.take_changed() && saved.elapsed() < SAVE_AT_LEAST_EVERY {
            continue;
        }
        saved = Instant::now();
        match registry.save() {
            Ok(()) => failing = false,
            Err(e) => {
                if !failing {
                    log!("netpulse: could not save the device list: {e}");
                }
                failing = true;
                registry.still_changed();
            }
        }
    }
}

// -------------------------------------------------------------- setup ----

/// The password to ask for, if any. A dashboard that other machines can reach
/// lists every device on the network, so it is never left open by accident.
fn password(cfg: &Serve) -> Result<Option<String>, String> {
    let from_env = match std::env::var(PASSWORD_VAR) {
        Ok(p) if p.is_empty() => return Err(format!("{PASSWORD_VAR} is set but empty")),
        Ok(p) => Some(p),
        Err(VarError::NotUnicode(_)) => return Err(format!("{PASSWORD_VAR} is not valid UTF-8")),
        Err(VarError::NotPresent) => None,
    };
    if cfg.no_auth {
        if from_env.is_some() {
            return Err(format!(
                "--no-auth and {PASSWORD_VAR} contradict each other"
            ));
        }
        if !cfg.bind.ip().is_loopback() {
            log!(
                "netpulse: warning: anyone who can reach {} can see this dashboard",
                cfg.bind
            );
        }
        return Ok(None);
    }
    let given = match &cfg.password_file {
        Some(file) => Some(read_password(file)?),
        None => from_env,
    };
    if let Some(p) = given {
        if p.len() > 1024 {
            return Err("the password is longer than 1024 bytes".into());
        }
        return Ok(Some(p));
    }
    if cfg.bind.ip().is_loopback() {
        return Ok(None);
    }
    // 32 symbols, without those that are easily misread.
    const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let p: String = util::random_bytes(20)
        .map_err(|e| format!("cannot make up a password: {e}"))?
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(b % 32)]))
        .collect();
    log!(
        "netpulse: other machines can reach {}, so a password is needed.\n\
         netpulse: for this run it is  {p}  (any user name). Set your own with --password-file.",
        cfg.bind
    );
    Ok(Some(p))
}

fn load_vendors() -> Vendors {
    let v = Vendors::load();
    if v.len() == 0 {
        log!("netpulse: no list of MAC vendors found; install the 'hwdata' package for one");
    }
    v
}

/// The first line of the file.
fn read_password(file: &Path) -> Result<String, String> {
    let name = file.display();
    let text = std::fs::read_to_string(file).map_err(|e| format!("cannot read {name}: {e}"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let p = text.lines().next().unwrap_or("");
    if p.is_empty() {
        return Err(format!("{name} holds no password"));
    }
    if p.trim() != p {
        log!("netpulse: warning: the password in {name} begins or ends with a space");
    }
    let mode = std::fs::metadata(file).map_or(0, |m| m.permissions().mode());
    if mode & 0o077 != 0 {
        log!("netpulse: warning: other users can read {name}; run: chmod 600 {name}");
    }
    Ok(p.to_string())
}

/// At boot the address may not be up yet, so that one error is waited out.
fn listen(addr: SocketAddr) -> Result<TcpListener, String> {
    let give_up = Instant::now() + Duration::from_secs(60);
    let mut told = false;
    loop {
        match TcpListener::bind(addr) {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == ErrorKind::AddrNotAvailable && Instant::now() < give_up => {
                if !told {
                    log!("netpulse: {addr} is not on this machine yet, waiting for it");
                    told = true;
                }
                thread::sleep(Duration::from_secs(1));
            }
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                return Err(format!(
                    "{addr} is taken. Is netpulse running already? If not, choose another port \
                     with --bind"
                ))
            }
            Err(e) => return Err(format!("cannot listen on {addr}: {e}")),
        }
    }
}

/// Where the device list lives, or `None` to keep it in memory only.
fn state_dir(cfg: &Serve) -> Option<PathBuf> {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let dir = cfg
        .state_dir
        .clone()
        .or_else(|| var("STATE_DIRECTORY"))
        .or_else(|| var("XDG_STATE_HOME").map(|d| d.join("netpulse")))
        .or_else(|| var("HOME").map(|d| d.join(".local/state/netpulse")));
    let Some(dir) = dir else {
        log!(
            "netpulse: no --state-dir and no home directory; nothing is remembered after a restart"
        );
        return None;
    };
    if let Err(e) = devices::prepare_dir(&dir) {
        log!(
            "netpulse: cannot use {}: {e}; nothing is remembered after a restart",
            dir.display()
        );
        return None;
    }
    Some(dir)
}

/// An address a browser on this machine can open.
fn browser_address(bound: SocketAddr) -> SocketAddr {
    let ip = match bound.ip() {
        ip if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, bound.port())
}

fn open_browser(url: &str) {
    let mut command = Process::new("xdg-open");
    // SAFETY: sigprocmask is allowed between fork and exec, and the set is
    // initialised before use.
    unsafe {
        command.pre_exec(|| {
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
            Ok(())
        });
    }
    let started = command
        .arg(url)
        // Ctrl-C ends netpulse, not the browser it opened.
        .process_group(0)
        .env_remove(PASSWORD_VAR)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    match started {
        Ok(mut child) => {
            thread::spawn(move || child.wait());
        }
        Err(e) => log!("netpulse: cannot run xdg-open: {e}"),
    }
}

/// Keeps SIGINT and SIGTERM pending until `wait_for_signal` takes them.
fn block_signals() -> libc::sigset_t {
    // SAFETY: `set` is initialised by sigemptyset before it is used.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    }
}

fn wait_for_signal(set: &libc::sigset_t) {
    let mut got = 0;
    // SAFETY: both pointers are valid for the call.
    while unsafe { libc::sigwait(set, &mut got) } != 0 {
        thread::sleep(Duration::from_millis(100));
    }
}

// ------------------------------------------------------- one-shot scan ----

fn scan_once(ifaces: Vec<String>) -> Result<(), String> {
    let (lookups, jobs) = sync_channel(4096);
    let registry = Arc::new(Registry::new(None, load_vendors(), Some(lookups)));
    let opts = scan::Options {
        ifaces,
        gateways: Vec::new(),
        interval: None,
        ipv6: None,
    };
    let scanner = Scanner::new(opts, registry.clone());
    log!("netpulse: sweeping...");
    let nets = scanner.run_once().map_err(|e| e.to_string())?;
    if nets.is_empty() {
        let (_, skipped) = scanner.status();
        let mut msg = String::from("no network to scan");
        for s in &skipped {
            msg.push_str(&format!("\n  skipped {} on {}", s.net, s.iface));
        }
        if !skipped.is_empty() {
            msg.push_str("\nChoose one with --iface NAME.");
        }
        return Err(msg);
    }

    // Names are looked up side by side and get three seconds in all.
    registry.tick();
    let jobs = Arc::new(Mutex::new(jobs));
    let pool: Vec<_> = (0..32)
        .map(|_| {
            let (jobs, registry) = (jobs.clone(), registry.clone());
            thread::spawn(move || loop {
                let job = util::lock(&jobs).try_recv();
                let Ok(job) = job else {
                    return;
                };
                registry.resolved(&job, scan::reverse_lookup(job.ip));
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !pool.iter().all(|t| t.is_finished()) {
        thread::sleep(Duration::from_millis(20));
    }

    let mut all = registry.overview().devices;
    all.sort_by(|a, b| (&a.net, a.ip).cmp(&(&b.net, b.ip)));
    for n in &nets {
        let found: Vec<_> = all.iter().filter(|d| d.net == n.net).collect();
        println!("\n{} on {}, scanned {}", n.net, n.iface, n.range);
        if let Some(e) = &n.error {
            println!("  failed: {e}");
            continue;
        }
        if n.mode == Mode::Kernel {
            println!("  (no CAP_NET_RAW: found through the kernel, without reply times)");
        }
        println!(
            "  {:<15}  {:<17}  {:>9}  {:<28}  NAME",
            "IP", "MAC", "REPLY", "VENDOR"
        );
        for d in &found {
            let vendor = d.vendor.clone().unwrap_or_else(|| {
                if d.private_mac {
                    "(private address)".into()
                } else {
                    "(unknown)".into()
                }
            });
            let mut name = d.hostname.clone().unwrap_or_default();
            for (is, tag) in [(d.is_self, "this machine"), (d.is_gateway, "gateway")] {
                if is {
                    name = format!("{name} [{tag}]").trim_start().to_string();
                }
            }
            println!(
                "  {:<15}  {:<17}  {:>9}  {:<28}  {name}",
                d.ip.map(|i| i.to_string()).unwrap_or_default(),
                d.mac.to_string(),
                d.rtt_ms.map(|r| format!("{r:.2} ms")).unwrap_or_default(),
                vendor.chars().take(28).collect::<String>(),
            );
        }
        println!("  {} up", found.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::test_request;

    fn app() -> App {
        let registry = Arc::new(Registry::new(None, Vendors::default(), None));
        App {
            traffic: Traffic::default(),
            inspector: Arc::new(Inspector::new(None, registry.clone())),
            registry,
            scanner: None,
            ipv6: None,
            uptime: Some(Arc::new(Uptime::new(&uptime::DEFAULT_TARGETS, None))),
            speedtest: None,
            geo: Arc::new(Geo::new(None, None)),
            programs: None,
            access: Access::new(None, "desk", &[]),
        }
    }

    #[test]
    fn routes() {
        let a = app();
        let host = ("host", "localhost");
        let own = ("x-netpulse", "1");
        for (method, path, headers, body, status) in [
            ("GET", "/", &[host][..], "", 200),
            ("GET", "/app.js", &[host], "", 200),
            ("GET", "/api/traffic?window=60", &[host], "", 200),
            ("GET", "/api/network", &[host], "", 200),
            ("GET", "/api/uptime?window=900", &[host], "", 200),
            ("GET", "/api/uptime?way=1", &[host], "", 200),
            ("POST", "/api/uptime", &[host, own], "", 405),
            ("GET", "/api/programs", &[host], "", 200),
            ("GET", "/api/programs?window=month", &[host], "", 200),
            ("GET", "/api/programs?window=year", &[host], "", 400),
            ("POST", "/api/programs", &[host, own], "", 405),
            ("GET", "/api/speedtest", &[host], "", 200),
            ("POST", "/api/speedtest", &[host], "", 403),
            ("POST", "/api/speedtest", &[host, own], "", 404),
            ("GET", "/healthz", &[], "", 200),
            ("GET", "/api/network", &[("host", "evil.com")], "", 421),
            ("GET", "/nope", &[host], "", 404),
            ("GET", "/api/nope", &[host], "", 404),
            ("HEAD", "/api/traffic", &[host], "", 200),
            ("DELETE", "/", &[host], "", 405),
            ("GET", "/api/scan", &[host], "", 405),
            ("POST", "/api/scan", &[host], "", 403),
            ("POST", "/api/scan", &[host, own], "", 404),
            ("POST", "/api/device/name", &[host, own], "junk", 400),
            ("GET", "/api/device/inspect", &[host], "", 405),
            ("POST", "/api/device/inspect", &[host], "", 403),
            ("POST", "/api/device/inspect", &[host, own], "{}", 400),
            (
                "POST",
                "/api/device/inspect",
                &[host, own],
                r#"{"id":"x","what":"ports"}"#,
                404,
            ),
            (
                "POST",
                "/api/device/name",
                &[host, own],
                r#"{"id":"x"}"#,
                404,
            ),
        ] {
            let r = a.handle(&test_request(method, path, headers, body));
            assert_eq!(r.status(), status, "{method} {path}");
        }
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("br%2Dlan%20x"), "br-lan x");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz%4"), "%zz%4");
        assert_eq!(percent_decode("%+1"), "%+1");
    }
}
