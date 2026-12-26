//! How good is the internet connection? On request, it measures
//! - packets: many small ones in quick succession, for loss and jitter,
//! - files: the time that small downloads and uploads take,
//! - speed: as much as the line takes for a few seconds over several HTTPS
//!   connections, with loss and jitter meanwhile.
//!
//! It talks to Cloudflare's speed test (`GET /__down?bytes=N`, `POST /__up`),
//! which answers from the data centre nearest to this machine. Any server that
//! offers those two paths can take its place.

use std::io::{self, Read};
use std::mem::ManuallyDrop;
use std::net::{Ipv4Addr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use ureq::tls::{RootCerts, TlsConfig};
use ureq::{Agent, SendBody};

use crate::burst::{self, Plan, Quality, Report};
use crate::netif::Way;
use crate::util::{lock, now_ms, random_bytes, replace_file, set_aside};

pub const DEFAULT_URL: &str = "https://speed.cloudflare.com";

/// How long each direction is measured, and how much of its beginning, while
/// the connections are still speeding up, does not count.
const MEASURE: Duration = Duration::from_secs(8);
const WARM_UP: Duration = Duration::from_secs(2);
/// A fast line is known well enough after this much data.
const MOST_BYTES: u64 = 600_000_000;
const CONNECTIONS: usize = 6;
const PER_REQUEST: u64 = 25_000_000;
/// Larger ones make the speed of a slow line jump about.
const BITE: usize = 8 * 1024;
const TICK: Duration = Duration::from_millis(100);
/// The rate shown while measuring is that of the last two seconds.
const LIVE_TICKS: usize = 20;
const GIVE_UP: Duration = Duration::from_secs(5);

/// The packet test: one packet of each kind every 10 ms.
const PACKETS: u32 = 600;
const PACKET_EVERY: Duration = Duration::from_millis(10);
/// While the line is full, enough to tell how that feels to others.
const PROBE_EVERY: Duration = Duration::from_millis(50);

/// Small files, about the size of a picture on a web page.
const FILE_BYTES: usize = 100_000;
const FILES: u32 = 20;
const FILES_TIME: Duration = Duration::from_secs(5);

/// Nothing moving for this long means that the connection broke off.
const STALL: Duration = Duration::from_secs(2);

/// Between two tests that fill the line, so that nobody keeps it busy by
/// accident, and between others.
const REST: Duration = Duration::from_secs(10);
const SHORT_REST: Duration = Duration::from_secs(2);
const KEEP: usize = 200;
const LISTED: usize = 50;
const FILE_VERSION: u32 = 1;

/// What to test.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum What {
    #[default]
    All,
    Packets,
    Files,
    Speed,
}

impl What {
    pub fn parse(s: &str) -> Option<What> {
        Some(match s {
            "all" => What::All,
            "packets" => What::Packets,
            "files" => What::Files,
            "speed" => What::Speed,
            _ => return None,
        })
    }

    fn phases(self) -> &'static [Phase] {
        use Phase::*;
        match self {
            What::All => &[Packets, Connect, FilesDown, FilesUp, Download, Upload],
            What::Packets => &[Packets],
            What::Files => &[Connect, FilesDown, FilesUp],
            What::Speed => &[Connect, Download, Upload],
        }
    }

    fn fills_the_line(self) -> bool {
        self.phases().iter().any(|p| p.fills_the_line())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Connect,
    Packets,
    FilesDown,
    FilesUp,
    Download,
    Upload,
}

impl Phase {
    /// About how many seconds it takes, for the progress of the whole test.
    fn length(self) -> f32 {
        match self {
            Phase::Connect => 0.5,
            Phase::Packets => 7.0,
            Phase::FilesDown | Phase::FilesUp => 2.0,
            Phase::Download | Phase::Upload => MEASURE.as_secs_f32(),
        }
    }

    fn fills_the_line(self) -> bool {
        matches!(self, Phase::Download | Phase::Upload)
    }
}

/// Small files, one after the other. Times in milliseconds, `rate` in bytes per
/// second over all of them.
#[derive(Clone, Serialize, Deserialize, Debug)]
struct Files {
    bytes: usize,
    count: u32,
    ms: f32,
    worst: f32,
    rate: f64,
}

/// One direction with the line full: bytes per second, and how packets fared
/// meanwhile.
#[derive(Clone, Serialize, Deserialize, Debug)]
struct Line {
    rate: f64,
    internet: Option<Quality>,
    router: Option<Quality>,
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
struct Outcome {
    /// When it began, in milliseconds since 1970.
    t: u64,
    what: What,
    /// The data centre that answered, as an airport code.
    place: Option<String>,
    /// All data moved, in bytes.
    used: u64,
    packets: Option<Report>,
    files_down: Option<Files>,
    files_up: Option<Files>,
    down: Option<Line>,
    up: Option<Line>,
    /// Why it did not get to the end.
    #[serde(default)]
    error: Option<String>,
}

impl Outcome {
    fn is_empty(&self) -> bool {
        self.packets.is_none() && self.files_down.is_none() && self.down.is_none()
    }
}

#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    results: Vec<Outcome>,
}

#[derive(Default)]
struct State {
    phase: Option<Phase>,
    /// Progress of the phase, from 0 to 1, and the rate right now.
    done: f32,
    rate: f64,
    /// Packets to the internet so far.
    sent: u32,
    lost: u32,
    current: Outcome,
    error: Option<String>,
    /// When the last test ended, and the last one that filled the line.
    ended: Option<Instant>,
    filled: Option<Instant>,
    results: Vec<Outcome>,
}

impl State {
    /// Progress of the whole test, from 0 to 1.
    fn overall(&self) -> f32 {
        let phases = self.current.what.phases();
        let Some(at) = phases.iter().position(|p| Some(*p) == self.phase) else {
            return 0.0;
        };
        let length = |p: &[Phase]| p.iter().map(|p| p.length()).sum::<f32>();
        (length(&phases[..at]) + self.done * phases[at].length()) / length(phases)
    }
}

pub struct SpeedTest {
    url: String,
    /// Where the packets go.
    target: Ipv4Addr,
    state: Mutex<State>,
    /// Set while the line is full, when a lost ping means little.
    pub busy: Arc<AtomicBool>,
    file: Option<PathBuf>,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    server: &'a str,
    target: Ipv4Addr,
    running: Option<What>,
    phase: Option<Phase>,
    done: f32,
    overall: f32,
    rate: f64,
    sent: u32,
    lost: u32,
    current: &'a Outcome,
    error: &'a Option<String>,
    /// Newest first.
    results: Vec<&'a Outcome>,
}

impl SpeedTest {
    pub fn new(url: &str, target: Ipv4Addr, state_dir: Option<&Path>) -> SpeedTest {
        let file = state_dir.map(|d| d.join("speed.json"));
        let state = State {
            results: file.as_deref().map(load).unwrap_or_default(),
            ..State::default()
        };
        SpeedTest {
            url: url.trim_end_matches('/').to_string(),
            target,
            state: Mutex::new(state),
            busy: Arc::default(),
            file,
        }
    }

    /// Starts a test in the background. `Err` says why not.
    pub fn start(self: &Arc<Self>, what: What) -> Result<(), String> {
        {
            let mut s = lock(&self.state);
            if s.phase.is_some() {
                return Err("a speed test is already running".into());
            }
            let left = |since: Option<Instant>, rest: Duration| {
                since.map_or(Duration::ZERO, |t| rest.saturating_sub(t.elapsed()))
            };
            let mut wait = left(s.ended, SHORT_REST);
            if what.fills_the_line() {
                wait = wait.max(left(s.filled, REST));
            }
            if !wait.is_zero() {
                let secs = wait.as_secs_f32().ceil();
                return Err(format!("wait {secs} s, the last test has only just ended"));
            }
            s.phase = what.phases().first().copied();
            (s.done, s.rate, s.sent, s.lost) = (0.0, 0.0, 0, 0);
            s.error = None;
            s.current = Outcome {
                t: now_ms(),
                what,
                ..Outcome::default()
            };
        }
        let me = self.clone();
        let started = thread::Builder::new()
            .name("speedtest".into())
            .spawn(move || {
                let _over = Finish(me.clone());
                let outcome = me.measure(what);
                me.finish(outcome);
            });
        if started.is_err() {
            lock(&self.state).phase = None;
            return Err("no thread could be started for it".into());
        }
        Ok(())
    }

    fn finish(&self, outcome: Result<(), String>) {
        let results = {
            let mut s = lock(&self.state);
            if let Err(e) = outcome {
                log!("netpulse: speed test failed: {e}");
                s.error = Some(e.clone());
                s.current.error = Some(e);
                // Half a result is still one.
                if s.current.is_empty() {
                    return;
                }
            }
            let done = s.current.clone();
            s.results.push(done);
            let extra = s.results.len().saturating_sub(KEEP);
            s.results.drain(..extra);
            s.results.clone()
        };
        if let Some(path) = &self.file {
            let saved = Saved {
                version: FILE_VERSION,
                results,
            };
            let written = serde_json::to_vec(&saved)
                .map_err(io::Error::from)
                .and_then(|b| replace_file(path, &b));
            if let Err(e) = written {
                log!("netpulse: could not save the speed test: {e}");
            }
        }
    }

    fn measure(&self, what: What) -> Result<(), String> {
        let agent = agent();
        let mut problem = Ok(());
        for &phase in what.phases() {
            {
                let mut s = lock(&self.state);
                s.phase = Some(phase);
                (s.done, s.rate) = (0.0, 0.0);
            }
            self.busy.store(phase.fills_the_line(), Ordering::Relaxed);
            match phase {
                // Without packets, files may still get through.
                Phase::Packets => problem = self.packets(),
                Phase::Connect => {
                    let place = self.first_contact(&agent)?;
                    lock(&self.state).current.place = place;
                }
                Phase::FilesDown | Phase::FilesUp => {
                    let (files, trouble) = self.small_files(&agent, phase)?;
                    {
                        let mut s = lock(&self.state);
                        s.current.used += files.bytes as u64 * u64::from(files.count);
                        if phase == Phase::FilesDown {
                            s.current.files_down = Some(files);
                        } else {
                            s.current.files_up = Some(files);
                        }
                    }
                    if let Some(trouble) = trouble {
                        return Err(trouble);
                    }
                }
                Phase::Download | Phase::Upload => {
                    let (line, bytes) = self.fill_line(phase)?;
                    let mut s = lock(&self.state);
                    s.current.used += bytes;
                    if phase == Phase::Download {
                        s.current.down = Some(line);
                    } else {
                        s.current.up = Some(line);
                    }
                }
            }
        }
        problem
    }

    fn plan(&self, every: Duration, count: Option<u32>) -> Plan {
        Plan {
            target: self.target,
            router: Way::to(self.target).router(),
            every,
            count,
        }
    }

    fn packets(&self) -> Result<(), String> {
        let plan = self.plan(PACKET_EVERY, Some(PACKETS));
        let report = burst::run(&plan, &AtomicBool::new(false), &|sent, lost| {
            let mut s = lock(&self.state);
            (s.sent, s.lost) = (sent, lost);
            s.done = sent as f32 / PACKETS as f32;
        })?;
        lock(&self.state).current.packets = Some(report);
        Ok(())
    }

    /// Checks that the server is there, and finds out where.
    fn first_contact(&self, agent: &Agent) -> Result<Option<String>, String> {
        let url = format!("{}/__down?bytes=0", self.url);
        let resp = agent.get(&url).call().map_err(|e| explain(&self.url, &e))?;
        // "8f2c0f6f2b7e2a1b-ORD": the part after the dash is the data centre.
        let ray = resp.headers().get("cf-ray").and_then(|v| v.to_str().ok());
        Ok(ray
            .and_then(|r| r.rsplit_once('-'))
            .map(|(_, p)| p.to_string())
            .filter(|p| p.len() == 3 && p.bytes().all(|b| b.is_ascii_uppercase())))
    }

    /// Moves small files over one connection, one after the other, and times
    /// each from the question to the last byte of the answer. If that stops half
    /// way, the text says so.
    fn small_files(&self, agent: &Agent, phase: Phase) -> Result<(Files, Option<String>), String> {
        let junk = random_bytes(FILE_BYTES).map_err(|e| e.to_string())?;
        let one = || -> Result<f32, ureq::Error> {
            let began = Instant::now();
            let mut resp = if phase == Phase::FilesUp {
                agent
                    .post(format!("{}/__up?bytes={FILE_BYTES}", self.url))
                    .header("Content-Type", "application/octet-stream")
                    .send(&junk[..])?
            } else {
                agent
                    .get(format!("{}/__down?bytes={FILE_BYTES}", self.url))
                    .call()?
            };
            let got = io::copy(&mut resp.body_mut().as_reader(), &mut io::sink())?;
            if phase == Phase::FilesDown && got != FILE_BYTES as u64 {
                return Err(too_short());
            }
            Ok(began.elapsed().as_secs_f32() * 1000.0)
        };
        // The first one does not count: it may have to open the connection.
        let first = one();
        let began = Instant::now();
        let mut times: Vec<f32> = Vec::new();
        let mut problem = first.err();
        while problem.is_none() && times.len() < FILES as usize && began.elapsed() < FILES_TIME {
            match one() {
                Ok(ms) => times.push(ms),
                Err(e) => problem = Some(e),
            }
            lock(&self.state).done = times.len() as f32 / FILES as f32;
        }
        let all: f32 = times.iter().sum();
        let Some(ms) = median(&times) else {
            return Err(problem.map_or_else(
                || format!("{} takes too long to answer", host(&self.url)),
                |e| explain(&self.url, &e),
            ));
        };
        let files = Files {
            bytes: FILE_BYTES,
            count: times.len() as u32,
            ms,
            worst: times.iter().copied().fold(0.0, f32::max),
            rate: (FILE_BYTES * times.len()) as f64 / (f64::from(all) / 1000.0),
        };
        let trouble = problem.map(|e| match e {
            ureq::Error::StatusCode(_) => explain(&self.url, &e),
            _ => format!(
                "the connection broke off after {} of {FILES} small {}",
                files.count,
                if phase == Phase::FilesUp {
                    "uploads"
                } else {
                    "downloads"
                },
            ),
        });
        Ok((files, trouble))
    }

    /// Moves data as fast as it will go and watches how much that is.
    fn fill_line(&self, phase: Phase) -> Result<(Line, u64), String> {
        let moved = AtomicU64::new(0);
        let stop = AtomicBool::new(false);
        // How many connections gave up, and why the first one did.
        let gone = AtomicUsize::new(0);
        let failed: Mutex<Option<String>> = Mutex::default();
        let packets: Mutex<Option<Report>> = Mutex::default();
        let port = port(&self.url);
        let junk = random_bytes(64 * 1024).map_err(|e| e.to_string())?;
        let agents: Vec<Agent> = (0..CONNECTIONS).map(|_| agent()).collect();
        let began = Instant::now();
        let mut broke_off = false;

        let marks = thread::scope(|scope| {
            for agent in &agents {
                scope.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let done = match phase {
                            Phase::Upload => self.upload(agent, &junk, &moved, &stop),
                            _ => self.download(agent, &moved, &stop),
                        };
                        if let Err(e) = done {
                            if !stop.load(Ordering::Relaxed) {
                                lock(&failed).get_or_insert(explain(&self.url, &e));
                                gone.fetch_add(1, Ordering::Relaxed);
                            }
                            return;
                        }
                    }
                });
            }
            scope.spawn(|| {
                // Once the line is full.
                thread::sleep(WARM_UP / 2);
                let plan = self.plan(PROBE_EVERY, None);
                *lock(&packets) = burst::run(&plan, &stop, &|_, _| ()).ok();
            });

            let running = StopAfter(&stop);
            let mut marks = vec![(0.0f64, 0u64)];
            let (mut most, mut moved_at) = (0, began);
            loop {
                thread::sleep(TICK);
                let (t, mut n) = (began.elapsed(), moved.load(Ordering::Relaxed));
                if phase == Phase::Upload {
                    n = n.saturating_sub(waiting_to_leave(port));
                }
                marks.push((t.as_secs_f64(), n));
                if n > most {
                    (most, moved_at) = (n, Instant::now());
                }
                // If nothing moves, the line is not full, and silence counts.
                let still = moved_at.elapsed();
                self.busy.store(still < STALL / 2, Ordering::Relaxed);
                let by_time = t.as_secs_f32() / MEASURE.as_secs_f32();
                let done = by_time.max(n as f32 / MOST_BYTES as f32);
                let before = marks[marks.len().saturating_sub(LIVE_TICKS + 1)];
                {
                    let mut s = lock(&self.state);
                    s.done = done.min(1.0);
                    s.rate = speed(before, (t.as_secs_f64(), n));
                }
                let dead = gone.load(Ordering::Relaxed) == CONNECTIONS;
                broke_off = most > 0 && (dead || still >= STALL);
                if done >= 1.0 || dead || broke_off {
                    // The end of the time may come first.
                    broke_off |= most > 0 && still >= STALL / 2;
                    break;
                }
            }
            drop(running);
            // On a slow line a thread can hang in a write for seconds.
            agents.iter().for_each(|a| a.clone().shutdown());
            marks
        });

        let bytes = marks.last().map_or(0, |m| m.1);
        if bytes == 0 {
            let why = lock(&failed).take();
            return Err(why.unwrap_or_else(|| format!("nothing came from {}", host(&self.url))));
        }
        if broke_off {
            return Err(format!(
                "the connection broke off during the {}",
                if phase == Phase::Upload {
                    "upload"
                } else {
                    "download"
                }
            ));
        }
        let packets = lock(&packets).take();
        let line = Line {
            rate: steady_rate(&marks),
            router: packets.as_ref().and_then(|p| p.router.clone()),
            internet: packets.map(|p| p.internet),
        };
        Ok((line, bytes))
    }

    fn download(
        &self,
        agent: &Agent,
        moved: &AtomicU64,
        stop: &AtomicBool,
    ) -> Result<(), ureq::Error> {
        let url = format!("{}/__down?bytes={PER_REQUEST}", self.url);
        let mut body = agent.get(&url).call()?.into_body().into_reader();
        let mut buf = vec![0u8; 64 * 1024];
        let mut left = PER_REQUEST;
        while !stop.load(Ordering::Relaxed) {
            let n = body.read(&mut buf)? as u64;
            if n == 0 {
                return if left == 0 { Ok(()) } else { Err(too_short()) };
            }
            left = left.saturating_sub(n);
            moved.fetch_add(n, Ordering::Relaxed);
        }
        Ok(())
    }

    fn upload(
        &self,
        agent: &Agent,
        junk: &[u8],
        moved: &AtomicU64,
        stop: &AtomicBool,
    ) -> Result<(), ureq::Error> {
        let url = format!("{}/__up?bytes={PER_REQUEST}", self.url);
        let mut body = Junk {
            junk,
            left: PER_REQUEST,
            moved,
            stop,
        };
        let mut resp = agent
            .post(&url)
            .header("Content-Type", "application/octet-stream")
            .header("Content-Length", PER_REQUEST.to_string())
            .send(SendBody::from_reader(&mut body))?;
        // Reading the answer to its end lets the connection be used again.
        io::copy(&mut resp.body_mut().as_reader(), &mut io::sink())?;
        Ok(())
    }

    pub fn snapshot(&self) -> serde_json::Result<Vec<u8>> {
        let s = lock(&self.state);
        serde_json::to_vec(&Snapshot {
            server: host(&self.url),
            target: self.target,
            running: s.phase.map(|_| s.current.what),
            phase: s.phase,
            done: s.done,
            overall: s.overall(),
            rate: s.rate,
            sent: s.sent,
            lost: s.lost,
            current: &s.current,
            error: &s.error,
            results: s.results.iter().rev().take(LISTED).collect(),
        })
    }
}

/// Marks the test as over whatever happens, a panic included.
struct Finish(Arc<SpeedTest>);

impl Drop for Finish {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Relaxed);
        let mut s = lock(&self.0.state);
        s.phase = None;
        s.ended = Some(Instant::now());
        if s.current.what.fills_the_line() {
            s.filled = s.ended;
        }
    }
}

/// Tells the other threads to stop, whatever happens to this one.
struct StopAfter<'a>(&'a AtomicBool);

impl Drop for StopAfter<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// An upload made of random bytes, which nothing on the way can compress.
struct Junk<'a> {
    junk: &'a [u8],
    left: u64,
    moved: &'a AtomicU64,
    stop: &'a AtomicBool,
}

impl Read for Junk<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(io::Error::other("measured enough"));
        }
        let left = usize::try_from(self.left).unwrap_or(usize::MAX);
        // Small bites: what was read counts as moved, sent or not.
        let n = buf.len().min(BITE).min(self.junk.len()).min(left);
        buf[..n].copy_from_slice(&self.junk[..n]);
        self.left -= n as u64;
        self.moved.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

fn agent() -> Agent {
    let tls = TlsConfig::builder()
        // The certificates the system trusts.
        .root_certs(RootCerts::PlatformVerifier)
        .build();
    Agent::config_builder()
        .tls_config(tls)
        .user_agent(concat!("netpulse/", env!("CARGO_PKG_VERSION")))
        .timeout_resolve(Some(GIVE_UP))
        .timeout_connect(Some(GIVE_UP))
        .timeout_recv_response(Some(2 * GIVE_UP))
        .timeout_per_read(Some(GIVE_UP))
        .timeout_per_write(Some(GIVE_UP))
        // Longer than any request may go on here.
        .timeout_per_call(Some(4 * GIVE_UP))
        .build()
        .into()
}

/// A server that answers with something else would be asked over and over.
fn too_short() -> ureq::Error {
    let text = "the answer is not as long as asked for. Is this a speed test server?";
    io::Error::new(io::ErrorKind::InvalidData, text).into()
}

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split('/').next().unwrap_or(rest)
}

fn explain(url: &str, e: &ureq::Error) -> String {
    let host = host(url);
    match e {
        ureq::Error::StatusCode(429 | 403) => {
            format!("{host} refused the test, probably after too many of them. Try again later")
        }
        // An odd certificate comes as an I/O error too.
        ureq::Error::Io(e) if e.kind() == io::ErrorKind::InvalidData => format!("{host}: {e}"),
        ureq::Error::Io(_)
        | ureq::Error::Timeout(_)
        | ureq::Error::HostNotFound
        | ureq::Error::ConnectionFailed => {
            format!("{host} cannot be reached. Is the internet down?")
        }
        e => format!("{host}: {e}"),
    }
}

/// The port that the server listens on.
fn port(url: &str) -> u16 {
    let given = host(url).rsplit_once(':').and_then(|(_, p)| p.parse().ok());
    given.unwrap_or(if url.starts_with("http://") { 80 } else { 443 })
}

/// What this process has handed to its connections to `port` elsewhere, and the
/// other side has not confirmed yet. The kernel accepts megabytes of an upload
/// at once, which on a slow line is most of what a test sends.
fn waiting_to_leave(port: u16) -> u64 {
    let Ok(fds) = std::fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    fds.flatten()
        .filter_map(|fd| fd.file_name().to_str()?.parse::<RawFd>().ok())
        .filter_map(|fd| {
            // SAFETY: the descriptor is only asked things and never closed here.
            // If another thread closes it meanwhile, the questions fail.
            let socket = ManuallyDrop::new(unsafe { TcpStream::from_raw_fd(fd) });
            if socket.peer_addr().ok()?.port() != port {
                return None;
            }
            let mut bytes: libc::c_int = 0;
            // SAFETY: SIOCOUTQ (the same number as TIOCOUTQ) writes one int.
            let done = unsafe { libc::ioctl(socket.as_raw_fd(), libc::TIOCOUTQ, &mut bytes) };
            (done == 0).then_some(bytes.max(0) as u64)
        })
        .sum()
}

fn median(times: &[f32]) -> Option<f32> {
    let mut v = times.to_vec();
    v.sort_by(f32::total_cmp);
    v.get(v.len() / 2).copied()
}

fn speed(from: (f64, u64), to: (f64, u64)) -> f64 {
    let secs = to.0 - from.0;
    if secs > 0.0 {
        to.1.saturating_sub(from.1) as f64 / secs
    } else {
        0.0
    }
}

/// The rate after the warm-up, or after the first quarter of a test that ended
/// early because the line is fast.
///
/// This is the slope of the line that fits all marks best. The kernel takes the
/// data for an upload in gulps, so the difference between any two marks can be
/// off by a lot.
fn steady_rate(marks: &[(f64, u64)]) -> f64 {
    let last = marks.last().map_or(0.0, |m| m.0);
    let from = WARM_UP.as_secs_f64().min(last / 4.0);
    let steady = || {
        marks
            .iter()
            .filter(|m| m.0 >= from)
            .map(|m| (m.0, m.1 as f64))
    };
    let n = steady().count().max(1) as f64;
    let mean_t = steady().map(|m| m.0).sum::<f64>() / n;
    let mean_b = steady().map(|m| m.1).sum::<f64>() / n;
    let spread: f64 = steady().map(|m| (m.0 - mean_t).powi(2)).sum();
    let common: f64 = steady().map(|m| (m.0 - mean_t) * (m.1 - mean_b)).sum();
    if spread > 0.0 {
        (common / spread).max(0.0)
    } else {
        0.0
    }
}

fn load(path: &Path) -> Vec<Outcome> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                set_aside(path, &e.to_string());
            }
            return Vec::new();
        }
    };
    match serde_json::from_slice::<Saved>(&bytes) {
        Ok(s) if s.version == FILE_VERSION => s.results,
        Ok(s) => {
            set_aside(
                path,
                &format!("file version {} is not supported", s.version),
            );
            Vec::new()
        }
        Err(e) => {
            set_aside(path, &e.to_string());
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_slow_start_does_not_count() {
        // Nothing for 2 s, then 1000 bytes/s until 8 s.
        let marks: Vec<(f64, u64)> = (0..=80)
            .map(|i| {
                let t = f64::from(i) / 10.0;
                (t, ((t - 2.0).max(0.0) * 1000.0) as u64)
            })
            .collect();
        assert!((steady_rate(&marks) - 1000.0).abs() < 25.0);
        // Over after one second: only the first quarter is left out.
        let short: Vec<(f64, u64)> = (0..=10).map(|i| (f64::from(i) / 10.0, i as u64)).collect();
        assert!((steady_rate(&short) - 10.0).abs() < 0.01);
        assert_eq!(steady_rate(&[(0.0, 0)]), 0.0);
        assert_eq!(steady_rate(&[]), 0.0);
        // Gulps of 700 at 1000 per second.
        let gulps: Vec<(f64, u64)> = (0..=80)
            .map(|i| (f64::from(i) / 10.0, i as u64 * 100 / 700 * 700))
            .collect();
        assert!((steady_rate(&gulps) - 1000.0).abs() < 30.0);
    }

    #[test]
    fn data_the_other_side_has_not_taken_is_counted_as_waiting() {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        let mut out = TcpStream::connect(to).unwrap();
        let (mut other, _) = listener.accept().unwrap();
        assert_eq!(waiting_to_leave(to.port()), 0);
        out.set_nonblocking(true).unwrap();
        let mut sent = 0u64;
        while let Ok(n) = out.write(&[7; 65536]) {
            sent += n as u64;
        }
        let waiting = waiting_to_leave(to.port());
        assert!(waiting > 0 && waiting <= sent, "{waiting} of {sent}");
        out.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(io::copy(&mut other, &mut io::sink()).unwrap(), sent);
        // The last confirmation may take a moment.
        let began = Instant::now();
        while waiting_to_leave(to.port()) > 1 {
            assert!(began.elapsed() < Duration::from_secs(5));
            thread::sleep(TICK);
        }
    }

    #[test]
    fn median_ignores_an_outlier() {
        assert_eq!(median(&[20.0, 900.0, 19.0, 21.0, 18.0]), Some(20.0));
        assert_eq!(median(&[]), None);
    }

    #[test]
    fn progress_only_moves_forward() {
        for what in [What::All, What::Packets, What::Files, What::Speed] {
            let mut s = State::default();
            s.current.what = what;
            let mut before = 0.0;
            for &phase in what.phases() {
                for done in [0.0, 0.5, 1.0] {
                    (s.phase, s.done) = (Some(phase), done);
                    assert!(s.overall() >= before, "{what:?} {phase:?} {done}");
                    before = s.overall();
                }
            }
            assert!((before - 1.0).abs() < 1e-3);
        }
    }

    #[test]
    fn the_port_comes_from_the_address() {
        assert_eq!(port("https://speed.cloudflare.com"), 443);
        assert_eq!(port("http://10.0.0.2/x"), 80);
        assert_eq!(port("http://10.0.0.2:8000/x"), 8000);
        assert_eq!(port("https://[fd00::1]:444"), 444);
        assert_eq!(port("https://[fd00::1]"), 443);
    }

    /// Answers like the real one, but falls silent for good after `bytes`.
    fn server(bytes: u64) -> String {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let left = Arc::new(AtomicU64::new(bytes));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, left) = (stream.unwrap(), left.clone());
                thread::spawn(move || -> io::Result<()> {
                    let mut from = BufReader::new(stream.try_clone()?);
                    loop {
                        let mut line = String::new();
                        from.read_line(&mut line)?;
                        let path = line.split(' ').nth(1).unwrap_or_default();
                        let n = path.rsplit('=').next().and_then(|n| n.parse().ok());
                        let (up, mut n) = (path.contains("__up"), n.unwrap_or(0u64));
                        while line.trim() != "" {
                            line.clear();
                            from.read_line(&mut line)?;
                        }
                        if up {
                            io::copy(&mut from.by_ref().take(n), &mut io::sink())?;
                            left.fetch_sub(n, Ordering::Relaxed);
                            n = 0;
                        }
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n")?;
                        while n > 0 {
                            let bite = n.min(10_000);
                            if left.load(Ordering::Relaxed) < bite {
                                thread::sleep(Duration::from_secs(60));
                            }
                            left.fetch_sub(bite, Ordering::Relaxed);
                            stream.write_all(&vec![7; bite as usize])?;
                            n -= bite;
                            thread::sleep(Duration::from_millis(2));
                        }
                    }
                });
            }
        });
        url
    }

    #[test]
    fn a_connection_that_breaks_off_gives_no_speed() {
        let t = SpeedTest::new(&server(20_000_000), Ipv4Addr::LOCALHOST, None);
        let e = t.fill_line(Phase::Download).unwrap_err();
        assert_eq!(e, "the connection broke off during the download");
        assert!(!t.busy.load(Ordering::Relaxed), "the line is not full");
    }

    #[test]
    fn small_files_say_when_they_stop_half_way() {
        // One that does not count and nine that do.
        let t = SpeedTest::new(&server(1_050_000), Ipv4Addr::LOCALHOST, None);
        let (files, trouble) = t.small_files(&agent(), Phase::FilesDown).unwrap();
        assert_eq!(files.count, 9);
        assert_eq!(
            trouble.unwrap(),
            "the connection broke off after 9 of 20 small downloads"
        );
    }

    #[test]
    fn a_server_that_is_not_there_is_an_error_and_not_the_end() {
        let nowhere = Ipv4Addr::new(127, 0, 0, 1);
        let t = Arc::new(SpeedTest::new("http://127.0.0.1:1/", nowhere, None));
        t.start(What::Files).unwrap();
        assert!(t.start(What::Packets).is_err(), "one at a time");
        for _ in 0..100 {
            thread::sleep(TICK);
            if lock(&t.state).phase.is_none() && lock(&t.state).error.is_some() {
                break;
            }
        }
        let s = lock(&t.state);
        let error = "127.0.0.1:1 cannot be reached. Is the internet down?";
        assert_eq!(s.error.as_deref(), Some(error));
        assert!(s.results.is_empty() && !t.busy.load(Ordering::Relaxed));
    }
}
