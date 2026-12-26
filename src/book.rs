//! How much each program has moved, per day and with whom, and the files that
//! keep it. Has no clock: the caller says what day it is.
//!
//! Two files. `programs.json` holds the days that are over and is written about
//! once a day. `programs-today.json` holds the rest and is written every few
//! minutes, so that this does not write megabytes all day long. A number in both
//! tells after a crash whether they belong together.
//!
//! Days that are over are shared, not copied: a page or a save works on them
//! while the counting goes on.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize, Serializer};

use crate::owners::Program;
use crate::util::{replace_file, set_aside};

/// Older days are only kept as totals per program.
const KEEP_DAYS: i32 = 90;
/// Hosts kept for each program while the day lasts, and after it.
const MOST_HOSTS: usize = 1000;
const MOST_HOSTS_LATER: usize = 40;
/// Hosts kept for all programs together: today, and in all days that are over.
/// One takes about 150 bytes, so this is some 40 MB at worst.
const MOST_TODAY: usize = 50_000;
const MOST_HISTORY: usize = 200_000;
/// Programs of one day. Scripts can have any number of names.
const MOST_PROGRAMS: usize = 300;
/// Programs in the totals of all time.
const MOST_EVER: usize = 2000;
/// Stands for all programs that were too many.
const OTHER: &str = "other";
const VERSION: u32 = 1;
/// netpulse is not older than this, so an earlier date is wrong.
const NOT_BEFORE: Day = 20_454; // 1 January 2026

/// Days since 1 January 1970, by the calendar on the wall.
pub type Day = i32;

/// The local day at this time, in seconds since 1970.
pub fn local_day(unix: u64) -> Day {
    // SAFETY: a zeroed tm is valid, and both pointers live through the call.
    // tzset notices when the time zone of the machine was changed.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let t = unix as libc::time_t;
        libc::tzset();
        libc::localtime_r(&t, &mut tm);
        tm
    };
    day_number(tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday)
}

/// The number of a date in the Gregorian calendar (Hinnant's algorithm).
fn day_number(year: i32, month: i32, day: i32) -> Day {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let year_of_era = y.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Bytes received and sent.
#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
pub struct Sum(pub u64, pub u64);

impl Sum {
    pub fn add(&mut self, o: Sum) {
        self.0 = self.0.saturating_add(o.0);
        self.1 = self.1.saturating_add(o.1);
    }

    pub fn all(self) -> u64 {
        self.0.saturating_add(self.1)
    }
}

/// A host is known by the name that was asked for, or else by its address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Host {
    Name(Arc<str>),
    Ip(IpAddr),
}

impl Host {
    pub fn name(&self) -> Option<&str> {
        match self {
            Host::Name(n) => Some(n),
            Host::Ip(_) => None,
        }
    }
}

/// `ip`: the address that was used last.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostUse {
    pub ip: IpAddr,
    pub sum: Sum,
}

#[derive(Clone, Default)]
struct Use {
    path: Option<String>,
    sum: Sum,
    hosts: HashMap<Host, HostUse>,
    /// How many hosts there were when some were left out, or 0.
    counted: u32,
    /// Others came after that, so there may have been more.
    more: bool,
}

/// One day, or a part of one.
#[derive(Clone, Default)]
struct DayUse {
    /// By name. No name: traffic of nobody we know.
    programs: HashMap<Option<String>, Use>,
    /// What the hosts that were left out add up to, by country. "": unknown.
    rest: BTreeMap<String, Sum>,
}

/// The totals of days that are too old for more.
#[derive(Clone, Default)]
struct Older {
    path: Option<String>,
    sum: Sum,
}

/// Says in which country an address is, for hosts that are left out.
pub type CountryOf<'a> = &'a dyn Fn(IpAddr) -> Option<String>;

impl Use {
    /// How many hosts there were, at least.
    fn host_count(&self) -> usize {
        self.hosts.len().max(self.counted as usize)
    }

    fn incomplete(&self) -> bool {
        self.counted as usize > self.hosts.len()
    }

    fn merge(&mut self, o: Use) {
        let either = self.more || o.more || self.incomplete() || o.incomplete();
        let most = self.host_count().max(o.host_count());
        self.path = o.path.or(self.path.take());
        self.sum.add(o.sum);
        for (host, u) in o.hosts {
            self.host(host, u);
        }
        self.more = either;
        self.counted = if either { most as u32 } else { 0 };
    }

    /// Returns true if the host is new.
    fn host(&mut self, host: Host, u: HostUse) -> bool {
        if let Some(h) = self.hosts.get_mut(&host) {
            h.ip = u.ip;
            h.sum.add(u.sum);
            return false;
        }
        // Was it here before, and left out?
        self.more |= self.incomplete();
        self.hosts.insert(host, u);
        true
    }

    /// Keeps the biggest hosts.
    fn cut(&mut self, most: usize, rest: &mut BTreeMap<String, Sum>, country: CountryOf) {
        if self.hosts.len() <= most {
            return;
        }
        self.counted = self.host_count() as u32;
        let mut all: Vec<(Host, HostUse)> = self.hosts.drain().collect();
        all.sort_unstable_by_key(|(_, u)| Reverse(u.sum.all()));
        for (_, u) in all.drain(most..) {
            let c = country(u.ip).unwrap_or_default();
            rest.entry(c).or_default().add(u.sum);
        }
        // A new one: the old one keeps the room for all of them.
        self.hosts = all.into_iter().collect();
    }
}

/// Puts one entry away: under its name, or under "other" if there are too many.
fn place<'a, V: Default>(
    all: &'a mut HashMap<Option<String>, V>,
    name: Option<&str>,
    most: usize,
) -> &'a mut V {
    let key = name.map(str::to_string);
    let fits = name.is_none() || all.contains_key(&key) || all.len() < most;
    all.entry(if fits { key } else { Some(OTHER.into()) })
        .or_default()
}

impl DayUse {
    fn hosts(&self) -> usize {
        self.programs.values().map(|u| u.hosts.len()).sum()
    }

    fn merge(&mut self, o: DayUse) {
        for (name, u) in o.programs {
            place(&mut self.programs, name.as_deref(), MOST_PROGRAMS).merge(u);
        }
        add_all(&mut self.rest, &o.rest);
    }

    /// Keeps the biggest hosts of each program.
    fn cut(&mut self, most: usize, country: CountryOf) {
        for u in self.programs.values_mut() {
            u.cut(most, &mut self.rest, country);
        }
    }

    /// Leaves so many hosts altogether. Programs with few keep all of theirs.
    fn shrink(&mut self, to: usize, country: CountryOf) {
        let mut each = MOST_HOSTS;
        let left = |d: &Self, each| -> usize {
            d.programs.values().map(|u| u.hosts.len().min(each)).sum()
        };
        while each > 0 && left(self, each) > to {
            each = each * 3 / 4;
        }
        self.cut(each, country);
    }
}

fn add_all(into: &mut BTreeMap<String, Sum>, from: &BTreeMap<String, Sum>) {
    for (country, sum) in from {
        into.entry(country.clone()).or_default().add(*sum);
    }
}

type Days = BTreeMap<Day, Arc<DayUse>>;

/// Leaves out hosts until so many remain. The oldest days give first, but no day
/// gives nearly all while others still have many.
fn limit(days: &mut Days, most: usize, country: CountryOf) {
    let mut all: usize = days.values().map(|d| d.hosts()).sum();
    for each in [20, 10, 5, 2, 0] {
        for d in days.values_mut() {
            if all <= most {
                return;
            }
            let before = d.hosts();
            if d.programs.values().any(|u| u.hosts.len() > each) {
                Arc::make_mut(d).cut(each, country);
            }
            all -= before - d.hosts();
        }
    }
}

// -------------------------------------------------------------- files ----

/// How the files are written, straight from memory: a copy would take as much
/// room again.
#[derive(Serialize)]
struct FileOut<'a> {
    version: u32,
    /// How often days were moved from the one file to the other.
    moves: u64,
    /// When the first record was made.
    first: Option<u64>,
    days: Vec<DayOut<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    older: Vec<OlderOut<'a>>,
}

#[derive(Serialize)]
struct DayOut<'a> {
    day: Day,
    #[serde(serialize_with = "programs_out")]
    programs: &'a HashMap<Option<String>, Use>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    rest: &'a BTreeMap<String, Sum>,
}

#[derive(Serialize)]
struct UseOut<'a> {
    name: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: &'a Option<String>,
    sum: Sum,
    #[serde(
        skip_serializing_if = "HashMap::is_empty",
        serialize_with = "hosts_out"
    )]
    hosts: &'a HashMap<Host, HostUse>,
    #[serde(skip_serializing_if = "is_zero")]
    counted: u32,
    #[serde(skip_serializing_if = "is_false")]
    more: bool,
}

#[derive(Serialize)]
struct OlderOut<'a> {
    name: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: &'a Option<String>,
    sum: Sum,
}

fn programs_out<S: Serializer>(
    programs: &&HashMap<Option<String>, Use>,
    s: S,
) -> Result<S::Ok, S::Error> {
    s.collect_seq(programs.iter().map(|(name, u)| UseOut {
        name,
        path: &u.path,
        sum: u.sum,
        hosts: &u.hosts,
        counted: u.counted,
        more: u.more,
    }))
}

fn hosts_out<S: Serializer>(hosts: &&HashMap<Host, HostUse>, s: S) -> Result<S::Ok, S::Error> {
    s.collect_seq(
        hosts
            .iter()
            .map(|(h, u)| (h.name(), u.ip, u.sum.0, u.sum.1)),
    )
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !b
}

fn days_out<'a>(days: impl IntoIterator<Item = (&'a Day, &'a DayUse)>) -> Vec<DayOut<'a>> {
    let out = |(day, d): (&Day, &'a DayUse)| DayOut {
        day: *day,
        programs: &d.programs,
        rest: &d.rest,
    };
    days.into_iter().map(out).collect()
}

/// How the files are read. Each program is brought into its final form at once,
/// so that a big file does not take its room twice.
#[derive(Deserialize)]
struct FileIn {
    version: u32,
    moves: u64,
    first: Option<u64>,
    days: Vec<DayIn>,
    #[serde(default)]
    older: Vec<UseIn>,
}

#[derive(Deserialize)]
struct DayIn {
    day: Day,
    programs: Vec<Loaded>,
    #[serde(default)]
    rest: BTreeMap<String, Sum>,
}

#[derive(Deserialize)]
struct UseIn {
    name: Option<String>,
    #[serde(default)]
    path: Option<String>,
    sum: Sum,
    #[serde(default)]
    hosts: Vec<(Option<String>, IpAddr, u64, u64)>,
    #[serde(default)]
    counted: u32,
    #[serde(default)]
    more: bool,
}

#[derive(Deserialize)]
#[serde(from = "UseIn")]
struct Loaded(Option<String>, Use);

impl From<UseIn> for Loaded {
    fn from(s: UseIn) -> Loaded {
        let mut u = Use {
            path: s.path,
            sum: s.sum,
            hosts: HashMap::with_capacity(s.hosts.len()),
            ..Use::default()
        };
        for (name, ip, i, o) in s.hosts {
            let host = name.map_or(Host::Ip(ip), |n| Host::Name(n.into()));
            u.host(host, HostUse { ip, sum: Sum(i, o) });
        }
        (u.counted, u.more) = (s.counted, s.more);
        Loaded(s.name, u)
    }
}

fn load_days(days: Vec<DayIn>) -> Days {
    let mut out: BTreeMap<Day, DayUse> = BTreeMap::new();
    for d in days {
        let day = out.entry(d.day).or_default();
        day.merge(DayUse {
            programs: HashMap::new(),
            rest: d.rest,
        });
        for Loaded(name, u) in d.programs {
            place(&mut day.programs, name.as_deref(), MOST_PROGRAMS).merge(u);
        }
    }
    out.into_iter().map(|(day, d)| (day, Arc::new(d))).collect()
}

fn load_file(path: &Path) -> Option<FileIn> {
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            set_aside(path, &e.to_string());
            return None;
        }
    };
    match serde_json::from_reader::<_, FileIn>(io::BufReader::with_capacity(64 << 10, file)) {
        Ok(s) if s.version == VERSION => return Some(s),
        Ok(s) => set_aside(
            path,
            &format!("file version {} is not supported", s.version),
        ),
        Err(e) => set_aside(path, &e.to_string()),
    }
    None
}

// --------------------------------------------------------------- book ----

pub struct Book {
    files: Option<(PathBuf, PathBuf)>,
    moves: u64,
    first: Option<u64>,
    /// `first` was set in this run, by a clock that may prove wrong.
    first_is_new: bool,
    /// The days in `programs.json`.
    over: Days,
    older: Arc<HashMap<Option<String>, Older>>,
    /// Days that are not in that file yet, today among them.
    open: Days,
    /// What was entered since the program started or the day began. Apart, so
    /// that it can move to another day if the clock turns out to be wrong.
    fresh: DayUse,
    fresh_hosts: usize,
    today: Day,
    /// The newest day in the files. A clock that shows an earlier one is wrong.
    newest: Day,
}

/// What a page wants to know about a stretch of days.
#[derive(Default)]
pub struct View {
    pub programs: Vec<ProgramView>,
    /// The biggest ones, each once, with the programs that talked to it.
    pub hosts: Vec<(Host, HostUse, Vec<String>)>,
    /// Traffic by country, where that is known.
    pub countries: BTreeMap<String, Sum>,
}

pub struct ProgramView {
    pub name: Option<String>,
    pub path: Option<String>,
    pub sum: Sum,
    /// The biggest ones.
    pub hosts: Vec<(Host, HostUse)>,
    /// How many there were, at least.
    pub host_count: usize,
    /// There may have been more.
    pub more: bool,
}

/// What a `View` is made of. Can be looked at without holding up the counting.
pub struct Parts {
    days: Vec<Arc<DayUse>>,
    older: Option<Arc<HashMap<Option<String>, Older>>>,
}

impl Book {
    pub fn load(dir: Option<&Path>, today: Day, country: CountryOf) -> Book {
        let files = dir.map(|d| (d.join("programs.json"), d.join("programs-today.json")));
        let read = |p: Option<&PathBuf>| p.and_then(|p| load_file(p));
        let over = read(files.as_ref().map(|f| &f.0));
        let open = read(files.as_ref().map(|f| &f.1));
        let mut book = Book {
            files,
            moves: 0,
            first: None,
            first_is_new: false,
            over: Days::new(),
            older: Arc::default(),
            open: Days::new(),
            fresh: DayUse::default(),
            fresh_hosts: 0,
            today,
            newest: NOT_BEFORE,
        };
        if let Some(s) = over {
            book.moves = s.moves;
            book.first = s.first;
            book.over = load_days(s.days);
            let older = s.older.into_iter().map(|u| {
                let (path, sum) = (u.path, u.sum);
                (u.name, Older { path, sum })
            });
            book.older = Arc::new(older.collect());
            limit(&mut book.over, MOST_HISTORY, country);
        }
        // Behind the other file: its days have been moved there already.
        if let Some(s) = open.filter(|s| s.moves >= book.moves) {
            book.moves = s.moves;
            book.first = [book.first, s.first].into_iter().flatten().min();
            book.open = load_days(s.days);
            limit(&mut book.open, MOST_TODAY, country);
        }
        let days = book.over.keys().chain(book.open.keys());
        book.newest = days.copied().max().unwrap_or(NOT_BEFORE).max(NOT_BEFORE);
        book
    }

    pub fn first(&self) -> Option<u64> {
        self.first
    }

    /// `now` in seconds since 1970.
    pub fn enter(
        &mut self,
        program: Option<&Program>,
        host: Host,
        u: HostUse,
        now: u64,
        country: CountryOf,
    ) {
        if self.first.is_none() {
            self.first = Some(now);
            self.first_is_new = true;
        }
        let name = program.map(|p| p.name.as_str());
        let e = place(&mut self.fresh.programs, name, MOST_PROGRAMS);
        if let Some(path) = program.and_then(|p| p.path.as_ref()) {
            if e.path.as_ref() != Some(path) {
                e.path = Some(path.clone());
            }
        }
        e.sum.add(u.sum);
        if !e.host(host, u) {
            return;
        }
        self.fresh_hosts += 1;
        if e.hosts.len() > MOST_HOSTS {
            e.cut(MOST_HOSTS / 2, &mut self.fresh.rest, country);
            self.fresh_hosts = self.fresh.hosts();
        }
        if self.fresh_hosts > MOST_TODAY {
            self.fresh.shrink(MOST_TODAY / 2, country);
            self.fresh_hosts = self.fresh.hosts();
        }
    }

    /// Goes on with this day. `jump`: how many seconds the clock was moved, if it
    /// did not simply become midnight.
    ///
    /// If the clock was wrong until now, what was entered by it moves to the right
    /// day. If it only stood still, as after a pause of a virtual machine, the
    /// date was right, and what was entered stays where it is.
    pub fn turn_to(&mut self, day: Day, jump: Option<i64>) {
        let was_wrong = |by: i64| by < 0 || self.today < self.newest;
        if let Some(by) = jump.filter(|by| was_wrong(*by)) {
            if self.first_is_new {
                self.first = self.first.map(|t| t.saturating_add_signed(by));
            }
        } else if day != self.today {
            // That day keeps its date, whatever happens to the clock later.
            self.first_is_new = false;
            let done = std::mem::take(&mut self.fresh);
            self.fresh_hosts = 0;
            Arc::make_mut(self.open.entry(self.today).or_default()).merge(done);
        }
        self.today = day;
    }

    /// Gives hosts that were entered by address the name learned since.
    pub fn tidy(&mut self, name: impl Fn(IpAddr) -> Option<Arc<str>>) {
        for u in self.fresh.programs.values_mut() {
            let nameless: Vec<(IpAddr, Arc<str>)> = u
                .hosts
                .keys()
                .filter_map(|h| match h {
                    Host::Ip(ip) => Some((*ip, name(*ip)?)),
                    Host::Name(_) => None,
                })
                .collect();
            let more = u.more;
            for (ip, name) in nameless {
                if let Some(h) = u.hosts.remove(&Host::Ip(ip)) {
                    u.host(Host::Name(name), h);
                }
            }
            u.more = more;
        }
        self.fresh_hosts = self.fresh.hosts();
    }

    /// The days from `from` to today, or everything.
    pub fn parts(&self, from: Option<Day>) -> Parts {
        let since = from.unwrap_or(Day::MIN);
        let until = if from.is_some() { self.today } else { Day::MAX };
        let days = [&self.over, &self.open].into_iter();
        let days = days.flat_map(|d| d.range(since..=until.max(since)).map(|(_, d)| d.clone()));
        Parts {
            days: days.chain([Arc::new(self.fresh.clone())]).collect(),
            older: from.is_none().then(|| self.older.clone()),
        }
    }

    // -------------------------------------------------------- keeping ----

    /// The days that have to move to `programs.json`, if there are any.
    fn plan_move(&self) -> Option<Move> {
        let past = |d: &Day| *d != self.today;
        let days: Vec<Day> = self.open.keys().copied().filter(past).collect();
        (!days.is_empty()).then(|| Move {
            over: self.over.clone(),
            older: self.older.clone(),
            open: self.open.clone(),
            days,
            moves: self.moves + 1,
            first: self.first,
            today: self.today,
        })
    }

    fn moved(&mut self, m: Move) {
        self.over = m.over;
        self.older = m.older;
        self.open.retain(|d, _| !m.days.contains(d));
        self.moves = m.moves;
    }
}

/// Moving days from the one file to the other. Everything here is shared with the
/// book until it is changed.
struct Move {
    over: Days,
    older: Arc<HashMap<Option<String>, Older>>,
    open: Days,
    days: Vec<Day>,
    moves: u64,
    first: Option<u64>,
    today: Day,
}

impl Move {
    /// Changes the history as it is to be.
    fn work(&mut self, country: CountryOf) {
        for day in &self.days {
            let Some(d) = self.open.remove(day) else {
                continue;
            };
            let mut d = Arc::unwrap_or_clone(d);
            if let Some(before) = self.over.remove(day) {
                d.merge(Arc::unwrap_or_clone(before));
            }
            d.cut(MOST_HOSTS_LATER, country);
            self.over.insert(*day, Arc::new(d));
        }
        // Not if days seem to lie far ahead of us or just behind a long gap: that
        // looks like a clock that is wrong.
        let latest = self.over.keys().next_back().copied().unwrap_or(self.today);
        if (0..KEEP_DAYS).contains(&(self.today - latest)) {
            let keep = self.over.split_off(&(self.today - KEEP_DAYS));
            for d in std::mem::replace(&mut self.over, keep).values() {
                let older = Arc::make_mut(&mut self.older);
                for (name, u) in &d.programs {
                    let o = place(older, name.as_deref(), MOST_EVER);
                    o.path = u.path.clone().or(o.path.take());
                    o.sum.add(u.sum);
                }
            }
        }
        limit(&mut self.over, MOST_HISTORY, country);
    }

    fn file(&self) -> serde_json::Result<Vec<u8>> {
        let older = self.older.iter().map(|(name, o)| OlderOut {
            name,
            path: &o.path,
            sum: o.sum,
        });
        serde_json::to_vec(&FileOut {
            version: VERSION,
            moves: self.moves,
            first: self.first,
            days: days_out(self.over.iter().map(|(d, u)| (d, &**u))),
            older: older.collect(),
        })
    }
}

/// Saves the book. `with` gives access to it for a moment at a time, so that
/// nobody has to wait for the disk. Only one may save at a time.
pub fn save(with: impl Fn(&mut dyn FnMut(&mut Book)), country: CountryOf) -> io::Result<()> {
    let mut files = None;
    let mut plan = None;
    with(&mut |b| {
        files.clone_from(&b.files);
        plan = b.files.as_ref().and_then(|_| b.plan_move());
    });
    let Some((over, today)) = files else {
        return Ok(());
    };
    let mut moved = Ok(());
    if let Some(mut m) = plan {
        m.work(country);
        // If this fails, the days stay in the other file.
        let written = m.file().map_err(io::Error::from);
        moved = written
            .and_then(|bytes| replace_file(&over, &bytes))
            .map(|()| {
                let mut m = Some(m);
                with(&mut |b| {
                    if let Some(m) = m.take() {
                        b.moved(m);
                    }
                });
            });
    }
    write_today(&with, &today)?;
    moved
}

fn write_today(with: &impl Fn(&mut dyn FnMut(&mut Book)), file: &Path) -> io::Result<()> {
    let mut parts = None;
    with(&mut |b| {
        parts = Some((b.moves, b.first, b.open.clone(), b.today, b.fresh.clone()));
    });
    let Some((moves, first, open, today, fresh)) = parts else {
        return Ok(());
    };
    // Today can be there twice. Reading adds it up.
    let open = open.iter().map(|(d, u)| (d, &**u));
    let bytes = serde_json::to_vec(&FileOut {
        version: VERSION,
        moves,
        first,
        days: days_out(open.chain([(&today, &fresh)])),
        older: Vec::new(),
    })?;
    replace_file(file, &bytes)
}

// --------------------------------------------------------------- view ----

/// Biggest first, only so many.
fn biggest<T>(all: &mut Vec<T>, most: usize, by: impl Fn(&T, &T) -> std::cmp::Ordering) {
    if all.len() > most && most > 0 {
        all.select_nth_unstable_by(most - 1, &by);
        all.truncate(most);
    }
    all.sort_unstable_by(by);
}

impl Parts {
    /// Adds everything up, with so many hosts for each program and altogether.
    pub fn view(&self, hosts_each: usize, hosts_all: usize, country: CountryOf) -> View {
        #[derive(Default)]
        struct Joined<'a> {
            path: Option<&'a String>,
            sum: Sum,
            hosts: HashMap<&'a Host, HostUse>,
            /// The most hosts that one part had, the number of parts, and whether
            /// one of them lacks some.
            most: usize,
            parts: usize,
            incomplete: bool,
            more: bool,
        }
        let mut out = View::default();
        let mut programs: HashMap<&Option<String>, Joined> = HashMap::new();
        for (name, o) in self.older.iter().flat_map(|o| o.iter()) {
            let p = programs.entry(name).or_default();
            p.path = o.path.as_ref();
            p.sum.add(o.sum);
        }
        for d in &self.days {
            for (name, u) in &d.programs {
                let p = programs.entry(name).or_default();
                p.path = u.path.as_ref().or(p.path);
                p.sum.add(u.sum);
                p.most = p.most.max(u.host_count());
                p.parts += 1;
                p.incomplete |= u.incomplete();
                p.more |= u.more;
                for (h, u) in &u.hosts {
                    add_host(&mut p.hosts, h, u);
                }
            }
            add_all(&mut out.countries, &d.rest);
        }
        out.countries.remove("");

        let mut hosts: HashMap<&Host, HostUse> = HashMap::new();
        for p in programs.values() {
            p.hosts.iter().for_each(|(h, u)| add_host(&mut hosts, h, u));
        }
        for u in hosts.values() {
            if let Some(c) = country(u.ip) {
                out.countries.entry(c).or_default().add(u.sum);
            }
        }
        let by_size = |a: &(&Host, HostUse), b: &(&Host, HostUse)| {
            (b.1.sum.all(), a.0).cmp(&(a.1.sum.all(), b.0))
        };
        let mut hosts: Vec<(&Host, HostUse)> = hosts.into_iter().collect();
        biggest(&mut hosts, hosts_all, by_size);
        for (h, u) in hosts {
            let users = programs
                .iter()
                .filter_map(|(name, p)| Some((p.hosts.get(h)?.sum.all(), name.as_ref()?)));
            let mut users: Vec<(u64, &String)> = users.collect();
            users.sort_unstable_by_key(|(n, name)| (Reverse(*n), *name));
            let users = users.into_iter().map(|(_, name)| name.clone()).collect();
            out.hosts.push((h.clone(), u, users));
        }

        for (name, p) in programs {
            let host_count = p.most.max(p.hosts.len());
            let mut hosts: Vec<(&Host, HostUse)> = p.hosts.into_iter().collect();
            biggest(&mut hosts, hosts_each, by_size);
            out.programs.push(ProgramView {
                name: name.clone(),
                path: p.path.cloned(),
                sum: p.sum,
                hosts: hosts.into_iter().map(|(h, u)| (h.clone(), u)).collect(),
                host_count,
                // Those left out on one day may or may not be those of another.
                more: p.more || (p.incomplete && p.parts > 1),
            });
        }
        out.programs
            .sort_unstable_by(|a, b| (b.sum.all(), &a.name).cmp(&(a.sum.all(), &b.name)));
        out
    }
}

fn add_host<'a>(all: &mut HashMap<&'a Host, HostUse>, h: &'a Host, u: &HostUse) {
    let e = all.entry(h).or_insert(HostUse {
        sum: Sum::default(),
        ..*u
    });
    e.ip = u.ip;
    e.sum.add(u.sum);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn ip(n: u32) -> IpAddr {
        std::net::Ipv4Addr::from(0x0100_0000 + n).into()
    }

    fn put(b: &mut Book, name: &str, host: u32, i: u64, o: u64) {
        let p = Program {
            name: name.into(),
            path: Some(format!("/usr/bin/{name}")),
        };
        let p = Some(&p).filter(|p| !p.name.is_empty());
        let u = HostUse {
            ip: ip(host),
            sum: Sum(i, o),
        };
        b.enter(p, Host::Ip(ip(host)), u, 1000, &nowhere);
    }

    fn nowhere(_: IpAddr) -> Option<String> {
        None
    }

    fn view(b: &Book, from: Option<Day>, hosts: usize) -> View {
        b.parts(from).view(hosts, 1_000_000, &nowhere)
    }

    fn load(dir: Option<&Path>, today: Day) -> Book {
        Book::load(dir, today, &nowhere)
    }

    fn sums(b: &Book, from: Option<Day>) -> Vec<(String, u64)> {
        let v = view(b, from, 10);
        let name = |p: &ProgramView| p.name.clone().unwrap_or_default();
        v.programs.iter().map(|p| (name(p), p.sum.all())).collect()
    }

    fn total(b: &Book, from: Option<Day>) -> u64 {
        sums(b, from).iter().map(|s| s.1).sum()
    }

    fn save_book(b: Book) -> (Book, io::Result<()>) {
        let m = Mutex::new(b);
        let r = save(|f| f(&mut m.lock().unwrap()), &|_| Some("US".into()));
        (m.into_inner().unwrap(), r)
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("netpulse-book-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn dates() {
        assert_eq!(day_number(1970, 1, 1), 0);
        assert_eq!(day_number(2000, 3, 1), 11_017);
        assert_eq!(day_number(2026, 12, 24), 20_811);
        assert_eq!(day_number(1969, 12, 31), -1);
        // Local time is at most a day away from UTC.
        assert!((local_day(1_800_000_000) - 20_833).abs() <= 1);
    }

    #[test]
    fn biggest_first_and_the_windows() {
        let mut b = load(None, 100);
        put(&mut b, "curl", 1, 10, 5);
        b.turn_to(101, None);
        put(&mut b, "firefox", 1, 100, 0);
        put(&mut b, "firefox", 2, 300, 1);
        put(&mut b, "", 9, 50, 0);
        let one = |n: &str, s| (n.to_string(), s);
        assert_eq!(sums(&b, Some(101)), [one("firefox", 401), one("", 50)]);
        assert_eq!(
            sums(&b, Some(95)),
            [one("firefox", 401), one("", 50), one("curl", 15)]
        );
        let v = view(&b, Some(100), 1);
        assert_eq!(
            (v.programs[0].host_count, v.programs[0].hosts.len()),
            (2, 1)
        );
        assert_eq!(v.programs[0].path.as_deref(), Some("/usr/bin/firefox"));
        // One host, two programs, the one that used it most first.
        let h = v.hosts.iter().find(|h| h.1.ip == ip(1)).unwrap();
        assert_eq!(
            (h.1.sum, &h.2[..]),
            (Sum(110, 5), &["firefox".into(), "curl".into()][..])
        );
    }

    #[test]
    fn a_wrong_clock_takes_nothing_with_it() {
        // No battery: it began in 1970.
        let mut b = load(None, 3);
        put(&mut b, "a", 1, 10, 0);
        b.turn_to(20_600, Some(86_400 * 20_597));
        put(&mut b, "a", 1, 10, 0);
        assert_eq!(total(&b, Some(20_600)), 20);
        assert_eq!(b.first(), Some(1000 + 86_400 * 20_597));
        // Back a day, and over midnight.
        b.turn_to(20_599, Some(-86_400));
        assert_eq!(total(&b, Some(20_599)), 20);
        b.turn_to(20_600, None);
        assert_eq!((total(&b, Some(20_600)), total(&b, Some(20_599))), (0, 20));
        let first = b.first();
        b.turn_to(20_605, Some(86_400 * 5));
        assert_eq!(b.first(), first);
    }

    #[test]
    fn a_pause_does_not_move_yesterday_into_today() {
        // A virtual machine stood still from 20 h to 9 h the next day.
        let mut b = load(None, 20_600);
        put(&mut b, "a", 1, 10, 0);
        let first = b.first();
        b.turn_to(20_601, Some(13 * 3600));
        put(&mut b, "a", 1, 1, 0);
        assert_eq!((total(&b, Some(20_601)), total(&b, Some(20_600))), (1, 11));
        assert_eq!(b.first(), first);
        // The clock was behind what is in the files: then it was wrong.
        let dir = scratch("behind");
        save_book(b).1.unwrap();
        let mut b = load(None, 20_610);
        b.files = Some((dir.join("programs.json"), dir.join("programs-today.json")));
        put(&mut b, "a", 1, 5, 0);
        save_book(b).1.unwrap();
        let mut b = load(Some(&dir), 20_608);
        put(&mut b, "a", 1, 7, 0);
        b.turn_to(20_612, Some(86_400 * 4));
        assert_eq!((total(&b, Some(20_612)), total(&b, None)), (7, 12));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hosts_get_their_names_late_and_have_a_limit() {
        let mut b = load(None, 1);
        put(&mut b, "a", 1, 5, 0);
        put(&mut b, "a", 2, 7, 0);
        b.tidy(|i| (i == ip(1) || i == ip(2)).then(|| "x.example".into()));
        for h in 0..MOST_HOSTS as u32 + 1 {
            put(&mut b, "torrent", h, u64::from(h) + 1, 0);
        }
        let v = view(&b, None, 10);
        let a = v
            .programs
            .iter()
            .find(|p| p.name.as_deref() == Some("a"))
            .unwrap();
        assert_eq!((a.hosts.len(), a.host_count, a.more), (1, 1, false));
        assert_eq!(
            (a.hosts[0].0.name(), a.sum),
            (Some("x.example"), Sum(12, 0))
        );
        let t = &v.programs[0];
        assert_eq!((t.host_count, t.more), (MOST_HOSTS + 1, false));
        assert_eq!(
            b.fresh.programs[&Some("torrent".into())].hosts.len(),
            MOST_HOSTS / 2
        );
        assert_eq!(b.fresh_hosts, b.fresh.hosts());
        let listed: u64 = v.hosts.iter().map(|h| h.1.sum.all()).sum();
        let rest: u64 = b.fresh.rest.values().map(|s| s.all()).sum();
        assert_eq!(listed + rest, total(&b, None));
        // One that was left out comes back: now nobody knows how many there were.
        put(&mut b, "torrent", 0, 1, 0);
        assert!(view(&b, None, 1).programs[0].more);
    }

    #[test]
    fn a_host_counts_once_however_many_days_it_was_used() {
        let dir = scratch("count");
        let mut b = load(Some(&dir), 1000);
        for day in 1000..1007 {
            b.turn_to(day, None);
            for h in 0..200 {
                put(&mut b, "browser", h, 1, 1);
            }
            for h in 0..5 {
                put(&mut b, "clock", h, 1, 1);
            }
            save_book(b).1.unwrap();
            b = load(Some(&dir), day);
        }
        let count = |from| {
            let v = view(&b, from, 1);
            let p = v.programs.iter().map(|p| (p.host_count, p.more));
            p.collect::<Vec<_>>()
        };
        assert_eq!(count(Some(1006)), [(200, false), (5, false)]);
        // Of the other days only some are known by name.
        assert_eq!(count(Some(1000)), [(200, true), (5, false)]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_whole_history_has_a_limit() {
        let mut days = Days::new();
        for day in 0..10 {
            let mut d = DayUse::default();
            for p in 0..10 {
                let u = place(&mut d.programs, Some(&format!("p{p}")), MOST_PROGRAMS);
                for h in 0..40 {
                    let (ip, sum) = (ip(h), Sum(u64::from(h) + 1, 0));
                    u.host(Host::Ip(ip), HostUse { ip, sum });
                    u.sum.add(sum);
                }
            }
            days.insert(day, Arc::new(d));
        }
        let count = |d: &Days| d.values().map(|d| d.hosts()).collect::<Vec<_>>();
        let bytes = |d: &Days| -> u64 {
            let d = d.values().flat_map(|d| d.programs.values());
            d.map(|u| u.sum.all()).sum()
        };
        let before = bytes(&days);
        // The oldest days give first.
        limit(&mut days, 3500, &nowhere);
        assert_eq!(
            count(&days),
            [200, 200, 200, 400, 400, 400, 400, 400, 400, 400]
        );
        limit(&mut days, 1500, &nowhere);
        assert_eq!(count(&days)[..2], [100, 100]);
        assert_eq!(count(&days).iter().sum::<usize>(), 1500);
        assert_eq!(bytes(&days), before);
        let first = &days[&0].programs[&Some("p0".into())];
        assert!(
            first.hosts.contains_key(&Host::Ip(ip(39)))
                && !first.hosts.contains_key(&Host::Ip(ip(0)))
        );
        assert_eq!(first.host_count(), 40);
        limit(&mut days, 0, &nowhere);
        assert_eq!(count(&days).iter().sum::<usize>(), 0);

        let mut b = load(None, 1);
        for p in 0..MOST_PROGRAMS as u32 {
            for h in 0..200 {
                put(&mut b, &format!("p{p}"), h, 1, 0);
            }
        }
        assert!(b.fresh_hosts <= MOST_TODAY && b.fresh_hosts == b.fresh.hosts());
        assert_eq!(total(&b, None), MOST_PROGRAMS as u64 * 200);
    }

    #[test]
    fn too_many_programs_are_summed_up() {
        let mut b = load(None, 1);
        for i in 0..MOST_PROGRAMS + 50 {
            put(&mut b, &format!("tmp-{i}"), 1, 1, 0);
        }
        put(&mut b, "", 1, 1, 0);
        assert!(b.fresh.programs.len() <= MOST_PROGRAMS + 2);
        assert!(b.fresh.programs.contains_key(&Some(OTHER.into())));
        assert_eq!(total(&b, None), MOST_PROGRAMS as u64 + 51);
    }

    #[test]
    fn kept_across_restarts_and_days() {
        let dir = scratch("days");
        let mut day = 1000;
        let mut b = load(Some(&dir), day);
        for i in 0..200 {
            for h in 0..60 {
                put(&mut b, "a", h, 1, 1);
            }
            put(&mut b, "", 1, 10, 0);
            let r;
            (b, r) = save_book(b);
            r.unwrap();
            if i % 3 == 0 {
                b = load(Some(&dir), day);
            }
            day += 1;
            if i % 2 == 0 {
                b.turn_to(day, None);
            } else {
                // Not running at midnight.
                (b, _) = save_book(b);
                b = load(Some(&dir), day).also(b);
            }
        }
        assert_eq!(total(&b, None), 200 * 130);
        assert_eq!(total(&b, Some(day - 6)), 6 * 130);
        assert_eq!(b.first(), Some(1000));
        let (b, r) = save_book(b);
        r.unwrap();
        assert!(b.over.len() as i32 <= KEEP_DAYS + 1, "{}", b.over.len());
        assert!(b
            .over
            .values()
            .all(|d| d.programs[&Some("a".into())].hosts.len() == MOST_HOSTS_LATER));
        assert_eq!(total(&load(Some(&dir), day), None), 200 * 130);
        fs::remove_dir_all(dir).unwrap();
    }

    impl Book {
        /// Only to end the life of the old one in a chain of loads.
        fn also(self, _: Book) -> Book {
            self
        }
    }

    #[test]
    fn a_crash_between_the_two_files_counts_nothing_twice() {
        let dir = scratch("crash");
        let mut b = load(Some(&dir), 10);
        put(&mut b, "a", 1, 7, 0);
        let (mut b, _) = save_book(b);
        let before = fs::read(dir.join("programs-today.json")).unwrap();
        b.turn_to(11, None);
        put(&mut b, "a", 1, 1, 0);
        save_book(b).1.unwrap();
        assert_eq!(total(&load(Some(&dir), 11), None), 8);
        // As if the second file had not been written any more.
        fs::write(dir.join("programs-today.json"), before).unwrap();
        assert_eq!(total(&load(Some(&dir), 11), None), 7);
        // The big file is lost: what the small one has is still good.
        save_book(load(Some(&dir), 11)).1.unwrap();
        fs::remove_file(dir.join("programs.json")).unwrap();
        assert_eq!(total(&load(Some(&dir), 11), None), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_files_are_set_aside() {
        let dir = scratch("damaged");
        for f in ["programs.json", "programs-today.json"] {
            fs::write(dir.join(f), "{\"version\":1,\"da").unwrap();
        }
        let b = load(Some(&dir), 5);
        assert_eq!(total(&b, None), 0);
        let kept = fs::read_dir(&dir).unwrap().flatten();
        let kept = kept.filter(|e| e.file_name().to_string_lossy().contains("unreadable"));
        assert_eq!(kept.count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_full_disk_loses_nothing() {
        let dir = scratch("full");
        let mut b = load(Some(&dir), 10);
        put(&mut b, "a", 1, 7, 0);
        b.turn_to(11, None);
        // In the way of the big file only.
        fs::create_dir(dir.join("programs.json.tmp")).unwrap();
        let (b, r) = save_book(b);
        assert!(r.is_err());
        assert_eq!(total(&b, None), 7);
        assert_eq!(total(&load(Some(&dir), 11), None), 7);
        fs::remove_dir(dir.join("programs.json.tmp")).unwrap();
        let (b, r) = save_book(b);
        assert!(r.is_ok() && b.over.len() == 1);
        assert_eq!(total(&load(Some(&dir), 11), None), 7);
        fs::remove_dir_all(dir).unwrap();
    }
}
