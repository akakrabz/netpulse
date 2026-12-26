//! Looking closer at one device, when somebody asks for it: what it is
//! (`probe`, `kind`) and which ports are open (`ports`).
//!
//! Only devices in the list are looked at, at the address the list has for
//! them. Results are kept until the device is forgotten.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::devices::{DeviceOut, NoTarget, Registry, Target};
use crate::kind::{self, Clue, Facts, Kind};
use crate::ports::{self, Pace};
use crate::probe::{self, Ask};
use crate::util::{lock, now_secs, replace_file, set_aside};

/// How long identifying takes, unless everything is answered sooner.
const IDENTIFY: Duration = Duration::from_secs(5);
/// Inspections at the same time.
const AT_ONCE: usize = 2;
/// Devices with results. The oldest results make room.
const MAX_RECORDS: usize = 1000;
/// Open ports listed per device, and how many of them are looked at.
const MAX_OPEN: usize = 256;
const MAX_ABOUT: usize = 48;
const ABOUT_AT_ONCE: usize = 12;
/// How much of the progress bar finding the open ports takes.
const SCAN_SHARE: f64 = 0.92;
const SAVE_VERSION: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum What {
    Identify,
    Ports,
    AllPorts,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    t: u64,
    kind: Kind,
    title: Option<String>,
    clues: Vec<Clue>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct OpenPort {
    port: u16,
    service: String,
    about: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ports {
    t: u64,
    tried: u32,
    all: bool,
    /// The first few hundred. `tried` less `closed` and `silent` is how many
    /// there really are.
    open: Vec<OpenPort>,
    closed: u32,
    silent: u32,
}

/// What is known about one device from looking closer.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Record {
    #[serde(default)]
    identity: Option<Identity>,
    #[serde(default)]
    ports: Option<Ports>,
}

impl Record {
    fn newest(&self) -> u64 {
        let identity = self.identity.as_ref().map(|i| i.t);
        identity.max(self.ports.as_ref().map(|p| p.t)).unwrap_or(0)
    }
}

/// The `inspect` part of a device in `/api/network`.
#[derive(Clone, Serialize)]
pub struct Out {
    running: Option<What>,
    done: f64,
    error: Option<String>,
    identity: Option<Identity>,
    ports: Option<Ports>,
}

struct Job {
    what: What,
    done: f64,
    cancel: Arc<AtomicBool>,
}

#[derive(Default)]
struct State {
    records: BTreeMap<String, Record>,
    running: BTreeMap<String, Job>,
    /// Why the last try with a device failed.
    errors: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    devices: BTreeMap<String, Record>,
}

pub struct Inspector {
    registry: Arc<Registry>,
    state: Mutex<State>,
    file: Option<PathBuf>,
    /// Serialises writers of `file`.
    saving: Mutex<()>,
}

/// Why an inspection was not started.
#[derive(Debug, PartialEq)]
pub enum Refusal {
    Unknown,
    NotNow(String),
}

/// What came out of an inspection.
enum Outcome {
    Identity(Identity, bool),
    Ports(Ports),
    Cancelled,
}

impl Inspector {
    pub fn new(state_dir: Option<&Path>, registry: Arc<Registry>) -> Inspector {
        let file = state_dir.map(|d| d.join("inspect.json"));
        let mut state = State::default();
        if let Some(path) = &file {
            match load(path) {
                Ok(records) => state.records = records,
                Err(e) => set_aside(path, &e),
            }
        }
        for (id, r) in &state.records {
            registry.set_title(id, r.identity.as_ref().and_then(|i| i.title.as_deref()));
        }
        Inspector {
            registry,
            state: Mutex::new(state),
            file,
            saving: Mutex::new(()),
        }
    }

    /// Starts looking at a device in the background.
    pub fn start(self: &Arc<Self>, id: &str, what: What) -> Result<(), Refusal> {
        let target = self.registry.target(id).map_err(|e| match e {
            NoTarget::Unknown => Refusal::Unknown,
            NoTarget::Away => Refusal::NotNow("this device is offline".into()),
        })?;
        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut state = lock(&self.state);
            let refuse = |why: &str| Err(Refusal::NotNow(why.into()));
            if state.running.contains_key(id) {
                return refuse("this device is being looked at already");
            }
            if state.running.len() >= AT_ONCE {
                return refuse("two other devices are being looked at; try again in a moment");
            }
            state.errors.remove(id);
            let job = Job {
                what,
                done: 0.0,
                cancel: cancel.clone(),
            };
            state.running.insert(id.to_string(), job);
        }
        let (me, name) = (self.clone(), id.to_string());
        let started = thread::Builder::new()
            .name("inspect".into())
            .spawn(move || {
                let work = || me.work(&name, &target, what, &cancel);
                let outcome = catch_unwind(AssertUnwindSafe(work))
                    .unwrap_or_else(|_| Err("stopped by a fault in netpulse".into()));
                me.finish(&name, outcome);
            });
        if let Err(e) = started {
            lock(&self.state).running.remove(id);
            return Err(Refusal::NotNow(format!("cannot start: {e}")));
        }
        Ok(())
    }

    fn progress(&self, id: &str, done: f64) {
        if let Some(job) = lock(&self.state).running.get_mut(id) {
            job.done = done.clamp(job.done, 1.0);
        }
    }

    fn work(
        &self,
        id: &str,
        target: &Target,
        what: What,
        cancel: &AtomicBool,
    ) -> Result<Outcome, String> {
        match what {
            What::Identify => Ok(self.identify(id, target, cancel)),
            What::Ports | What::AllPorts => self.ports(id, target, what, cancel),
        }
    }

    fn identify(&self, id: &str, target: &Target, cancel: &AtomicBool) -> Outcome {
        let start = Instant::now();
        let ask = Ask {
            ip: target.ip,
            until: start + IDENTIFY,
            cancel,
        };
        let known = Facts {
            vendor: target.vendor.clone(),
            dns: target.hostname.clone(),
            is_gateway: target.is_gateway,
            ..Facts::default()
        };
        let facts = probe::identify(ask, known, |done, of| {
            let by_time = start.elapsed().as_secs_f64() / IDENTIFY.as_secs_f64();
            self.progress(id, by_time.max(done as f64 / of as f64).min(0.99));
        });
        if cancel.load(Ordering::Relaxed) {
            return Outcome::Cancelled;
        }
        let (kind, title) = kind::decide(&facts);
        let identity = Identity {
            t: now_secs(),
            kind,
            title,
            clues: kind::clues(&facts),
        };
        Outcome::Identity(identity, facts.answered())
    }

    fn ports(
        &self,
        id: &str,
        target: &Target,
        what: What,
        cancel: &AtomicBool,
    ) -> Result<Outcome, String> {
        let all = what == What::AllPorts;
        let list: Vec<u16> = if all {
            (1..=u16::MAX).collect()
        } else {
            ports::COMMON.iter().map(|p| p.0).collect()
        };
        let pace = if all {
            Pace::brisk(target.is_gateway)
        } else {
            Pace::gentle()
        };
        let tried = list.len() as u32;
        let stopped = || cancel.load(Ordering::Relaxed);
        let scanned = |p: f64| self.progress(id, p * SCAN_SHARE);
        let found = ports::scan(target.ip, list, pace, scanned, stopped)
            .map_err(|e| format!("cannot open connections: {e}"))?;
        let Some(found) = found else {
            return Ok(Outcome::Cancelled);
        };
        let looked = Mutex::new(0);
        let open = describe(target, &found.open, cancel, || {
            let mut looked = lock(&looked);
            *looked += 1;
            let part = f64::from(*looked) / found.open.len().min(MAX_ABOUT) as f64;
            self.progress(id, SCAN_SHARE + part * (1.0 - SCAN_SHARE));
        });
        if stopped() {
            return Ok(Outcome::Cancelled);
        }
        Ok(Outcome::Ports(Ports {
            t: now_secs(),
            tried,
            all,
            open,
            closed: found.closed,
            silent: found.silent,
        }))
    }

    fn finish(&self, id: &str, outcome: Result<Outcome, String>) {
        let mut changed = false;
        {
            let known = self.registry.contains(id);
            let mut state = lock(&self.state);
            // A forgotten device leaves nothing behind.
            let job = state.running.remove(id);
            let cancelled = job.is_none_or(|j| j.cancel.load(Ordering::Relaxed));
            if cancelled || !known {
                return;
            }
            match outcome {
                Err(e) => {
                    state.errors.insert(id.to_string(), e);
                }
                Ok(Outcome::Cancelled) => {}
                Ok(Outcome::Identity(new, answered)) => {
                    let record = state.records.entry(id.to_string()).or_default();
                    // A phone that sleeps is still a phone.
                    if answered || record.identity.is_none() {
                        self.registry.set_title(id, new.title.as_deref());
                        record.identity = Some(new);
                        changed = true;
                    } else {
                        let text = "the device did not answer; this is what it said before";
                        state.errors.insert(id.to_string(), text.into());
                    }
                }
                Ok(Outcome::Ports(new)) => {
                    state.records.entry(id.to_string()).or_default().ports = Some(new);
                    changed = true;
                }
            }
            make_room(&mut state.records);
        }
        if changed {
            self.save();
        }
    }

    /// Stops looking at a device and drops what is known about it.
    pub fn forget(&self, id: &str) {
        let had = {
            let mut state = lock(&self.state);
            if let Some(job) = state.running.get(id) {
                job.cancel.store(true, Ordering::Relaxed);
            }
            state.errors.remove(id);
            state.records.remove(id).is_some()
        };
        if had {
            self.save();
        }
    }

    /// Adds what is known to the devices in the list, and drops what belongs
    /// to devices that are no longer in it.
    pub fn fill(&self, devices: &mut [DeviceOut]) {
        let mut state = lock(&self.state);
        for d in devices.iter_mut() {
            d.inspect = state.out(&d.id);
        }
        if state.records.len() + state.errors.len() > 0 {
            let here: HashSet<&str> = devices.iter().map(|d| d.id.as_str()).collect();
            state.records.retain(|id, _| here.contains(id.as_str()));
            state.errors.retain(|id, _| here.contains(id.as_str()));
        }
    }

    fn save(&self) {
        let Some(path) = &self.file else {
            return;
        };
        let _one_writer = lock(&self.saving);
        let saved = Saved {
            version: SAVE_VERSION,
            devices: lock(&self.state).records.clone(),
        };
        let written = serde_json::to_vec(&saved)
            .map_err(io::Error::from)
            .and_then(|json| replace_file(path, &json));
        if let Err(e) = written {
            log!("netpulse: could not save what was found out about devices: {e}");
        }
    }
}

impl State {
    fn out(&self, id: &str) -> Option<Out> {
        let record = self.records.get(id);
        let job = self.running.get(id);
        let job = job.filter(|j| !j.cancel.load(Ordering::Relaxed));
        let error = self.errors.get(id);
        if record.is_none() && job.is_none() && error.is_none() {
            return None;
        }
        Some(Out {
            running: job.map(|j| j.what),
            done: job.map_or(0.0, |j| (j.done * 100.0).round() / 100.0),
            error: error.cloned(),
            identity: record.and_then(|r| r.identity.clone()),
            ports: record.and_then(|r| r.ports.clone()),
        })
    }
}

fn make_room(records: &mut BTreeMap<String, Record>) {
    while records.len() > MAX_RECORDS {
        let oldest = records.iter().min_by_key(|(_, r)| r.newest());
        let Some(id) = oldest.map(|(id, _)| id.clone()) else {
            return;
        };
        records.remove(&id);
    }
}

fn load(path: &Path) -> Result<BTreeMap<String, Record>, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(e.to_string()),
    };
    let saved: Saved = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if saved.version != SAVE_VERSION {
        return Err(format!("file version {} is not supported", saved.version));
    }
    Ok(saved.devices)
}

/// Names the open ports and asks what is behind them, the well-known ones
/// first. `each` is called after every answer.
fn describe(
    target: &Target,
    open: &[u16],
    cancel: &AtomicBool,
    each: impl Fn() + Sync,
) -> Vec<OpenPort> {
    let mut order: Vec<u16> = open.to_vec();
    order.sort_by_key(|p| ports::service(*p).is_empty());
    order.truncate(MAX_ABOUT);
    let queue = Mutex::new(order.into_iter());
    let about = Mutex::new(BTreeMap::new());
    let work = || loop {
        let Some(port) = lock(&queue).next() else {
            return;
        };
        let ask = Ask {
            ip: target.ip,
            until: Instant::now() + Duration::from_millis(2500),
            cancel,
        };
        let said = probe::about(ask, port);
        lock(&about).insert(port, said);
        each();
    };
    thread::scope(|s| {
        for _ in 0..ABOUT_AT_ONCE.min(open.len()) {
            let _ = thread::Builder::new()
                .name("ports".into())
                .stack_size(512 * 1024)
                .spawn_scoped(s, work);
        }
    });
    let mut about = lock(&about);
    open.iter()
        .take(MAX_OPEN)
        .map(|port| {
            let known = about.remove(port);
            let (service, about) = known.unwrap_or((ports::service(*port), None));
            OpenPort {
                port: *port,
                service: service.to_string(),
                about,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kind::From;

    const ID: &str = "10.0.0.0/24|02:00:00:00:00:05";

    fn identity(t: u64, title: &str) -> Identity {
        Identity {
            t,
            kind: Kind::Nas,
            title: Some(title.into()),
            clues: vec![Clue {
                from: From::Mdns,
                text: "nas.local".into(),
            }],
        }
    }

    fn ports(t: u64) -> Ports {
        Ports {
            t,
            tried: 200,
            all: false,
            open: vec![OpenPort {
                port: 22,
                service: "ssh".into(),
                about: Some("OpenSSH 9.7".into()),
            }],
            closed: 190,
            silent: 9,
        }
    }

    #[test]
    fn the_answer_has_the_agreed_form() {
        let mut state = State::default();
        assert!(state.out(ID).is_none());
        let record = Record {
            identity: Some(identity(5, "Synology DS920+")),
            ports: Some(ports(6)),
        };
        assert_eq!(record.newest(), 6);
        state.records.insert(ID.into(), record);
        let job = Job {
            what: What::AllPorts,
            done: 0.12345,
            cancel: Arc::default(),
        };
        state.running.insert(ID.into(), job);
        assert_eq!(
            serde_json::to_string(&state.out(ID)).unwrap(),
            concat!(
                r#"{"running":"all-ports","done":0.12,"error":null,"identity":{"t":5,"#,
                r#""kind":"nas","title":"Synology DS920+","clues":[{"from":"mDNS","#,
                r#""text":"nas.local"}]},"ports":{"t":6,"tried":200,"all":false,"open":"#,
                r#"[{"port":22,"service":"ssh","about":"OpenSSH 9.7"}],"closed":190,"silent":9}}"#
            )
        );
        for (text, what) in [("identify", What::Identify), ("ports", What::Ports)] {
            let parsed: What = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(parsed, what);
        }
    }

    #[test]
    fn the_oldest_results_make_room() {
        let mut all = BTreeMap::new();
        for i in 0..MAX_RECORDS as u64 + 5 {
            let record = Record {
                identity: Some(identity(1000 - i.min(999), "x")),
                ports: None,
            };
            all.insert(format!("{i}"), record);
        }
        make_room(&mut all);
        assert_eq!(all.len(), MAX_RECORDS);
        assert!(all.contains_key("0") && !all.contains_key("1004"));
    }

    #[test]
    fn results_survive_a_restart_and_go_with_the_device() {
        let dir = std::env::temp_dir().join(format!("netpulse-inspect-{}", std::process::id()));
        crate::devices::prepare_dir(&dir).unwrap();
        let registry = || Arc::new(Registry::new(None, crate::oui::Vendors::default(), None));
        let a = Inspector::new(Some(&dir), registry());
        let record = Record {
            identity: Some(identity(5, "Synology DS920+")),
            ports: Some(ports(6)),
        };
        lock(&a.state).records.insert(ID.into(), record);
        a.save();
        let b = Inspector::new(Some(&dir), registry());
        let out = lock(&b.state).out(ID).unwrap();
        assert_eq!(out.identity, Some(identity(5, "Synology DS920+")));
        assert_eq!(out.ports, Some(ports(6)));
        b.forget(ID);
        let c = Inspector::new(Some(&dir), registry());
        assert!(lock(&c.state).out(ID).is_none());
        std::fs::write(dir.join("inspect.json"), "{").unwrap();
        let d = Inspector::new(Some(&dir), registry());
        assert!(lock(&d.state).records.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn devices_that_are_not_in_the_list_are_refused() {
        let r = Arc::new(Registry::new(None, crate::oui::Vendors::default(), None));
        let i = Arc::new(Inspector::new(None, r));
        for id in [ID, "", "10.0.0.5", "10.0.0.0/24|nonsense"] {
            assert_eq!(i.start(id, What::Identify), Err(Refusal::Unknown), "{id}");
        }
    }
}
