//! Is the internet there? Pings two well-known addresses, the router on the way
//! to the first of them and the provider's first router after it every second, and
//! keeps a record of outages and of where the way was broken.
//!
//! A lost ping is not an outage: that takes several in a row, to both
//! addresses, and a failed attempt to open a TCP connection as well, since some
//! networks drop pings. Time in which nobody was watching (the machine asleep,
//! netpulse stopped) counts neither as up nor as down.

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::hops::{self, Hops};
use crate::netif::Way;
use crate::ping::PingSocket;
use crate::util::{boottime, lock, now_ms, random_bytes, replace_file, set_aside};

pub const DEFAULT_TARGETS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

const EVERY: Duration = Duration::from_secs(1);
const TIMEOUT: Duration = Duration::from_secs(1);
/// Slower answers are no reason to call the line dead, so they are waited for
/// while newer pings go out. See Padmanabhan et al., "Timeouts: Beware
/// Surprisingly High Delay", 2015.
const STILL_LISTENING: Duration = Duration::from_secs(10);
/// Lost rounds in a row that make an outage.
const LOST_FOR_OUTAGE: u32 = 3;
/// Answered rounds in a row that end one.
const ANSWERED_FOR_END: u32 = 2;
/// During an outage the time between tries grows with it, to a tenth of how long
/// it has lasted. The end is known only as exactly as that, so it stops at this
/// many seconds: a try is no more than two small packets.
const SLOWEST: u64 = 5;
/// After a start or a sleep the network needs a moment. Until something answers
/// or this has passed, nothing is recorded.
const SETTLE_MS: u64 = 30_000;
/// A round this late means that the machine was asleep or the program stopped.
const LATE_MS: u64 = 5_000;
/// Replies slower than this are counted as slow.
const SLOW_MS: f32 = 100.0;
/// A slow moment is one with this much, and half as much again, on top of the
/// usual reply time. What is usual shows in at least this many seconds.
const SLOW_MOMENT_MS: f32 = 30.0;
const USUAL_SECS: u64 = 900;
/// The provider's router leaves out some pings. After this many it is silent.
const SILENT_PROVIDER: u32 = 10;
/// The numbers of pings that go only as far as the provider begin with this bit.
const TO_PROVIDER: u16 = 0x8000;

/// Reply times are kept this long: eight hours, about a megabyte.
const HISTORY_SECS: u64 = 8 * 3600;
/// The longest period of outages that somebody may ask for, in hours.
const MAX_HOURS: u64 = 90 * 24;
const MAX_POINTS: u64 = 300;
const DAY_MS: u64 = 86_400_000;
/// Older outages are only kept as totals.
const KEEP_MS: u64 = 90 * DAY_MS;
const MAX_OUTAGES: usize = 5000;
const MAX_SPANS: usize = 5000;
/// Outages sent to the browser.
const LISTED: usize = 200;
const SAVE_EVERY: Duration = Duration::from_secs(300);
/// A power cut can take the router and this machine down one after the other.
const SAVE_WHILE_DOWN: Duration = Duration::from_secs(10);
const FILE_VERSION: u32 = 1;

/// `wall` is for people and the file. `up` never jumps, and goes on while the
/// machine sleeps. Both in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq)]
struct At {
    wall: u64,
    up: u64,
}

impl At {
    fn now() -> At {
        At {
            wall: now_ms(),
            up: (boottime() * 1000.0) as u64,
        }
    }
}

/// Where the connection was broken.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Cause {
    /// This machine had no network at all.
    Link,
    /// The router did not answer.
    Router,
    /// The router answered, but the provider did not.
    Provider,
    /// The provider answered, but nothing past it did.
    Internet,
    /// The router answered, but nothing past it did, and the provider's part is
    /// not known.
    Beyond,
    Unknown,
}

/// What one round of pings found.
#[derive(Clone, Debug)]
struct Round {
    at: At,
    /// The fastest answer from the internet, in milliseconds.
    net: Option<f32>,
    /// The router's address and answer.
    router: Option<(Ipv4Addr, Option<f32>)>,
    /// The provider's answer. `None` if nobody knows who that is.
    provider: Option<Option<f32>>,
    /// There was no way to send anything.
    no_link: bool,
    /// A speed test fills the line, so silence proves nothing.
    busy: bool,
    /// Answers from the internet to earlier rounds that had been given up: how
    /// many rounds ago, and how long they took. A clogged line can take seconds,
    /// but it is not down.
    late: Vec<(usize, f32)>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Outage {
    start: u64,
    /// `None` while it lasts.
    end: Option<u64>,
    cause: Cause,
    /// It did not end: we stopped looking.
    #[serde(default)]
    cut: bool,
}

/// A stretch of time in which somebody was watching.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Span {
    start: u64,
    end: u64,
}

/// What the entries that were dropped add up to.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Older {
    watched: u64,
    down: u64,
    outages: u64,
    longest: u64,
}

/// The part that is kept on disk.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Record {
    version: u32,
    /// When netpulse first watched.
    first: Option<u64>,
    watched: Vec<Span>,
    outages: Vec<Outage>,
    older: Older,
}

fn overlap(a: (u64, u64), b: (u64, u64)) -> u64 {
    a.1.min(b.1).saturating_sub(a.0.max(b.0))
}

#[derive(Serialize, Clone, Copy, PartialEq, Debug)]
struct Totals {
    watched: u64,
    down: u64,
    outages: u64,
    longest: u64,
}

impl Record {
    /// Totals for one stretch of time. `now` stands in for the end of whatever
    /// is still going on.
    fn totals(&self, from: u64, to: u64, now: u64) -> Totals {
        let mut t = Totals {
            watched: 0,
            down: 0,
            outages: 0,
            longest: 0,
        };
        for s in &self.watched {
            t.watched += overlap((s.start, s.end), (from, to));
        }
        for o in &self.outages {
            let end = o.end.unwrap_or(now);
            let inside = overlap((o.start, end), (from, to));
            if inside > 0 {
                t.down += inside;
                t.outages += 1;
                t.longest = t.longest.max(end - o.start);
            }
        }
        t.down = t.down.min(t.watched);
        t
    }

    fn all_time(&self, now: u64) -> Totals {
        let t = self.totals(0, u64::MAX, now);
        Totals {
            watched: t.watched + self.older.watched,
            down: t.down + self.older.down,
            outages: t.outages + self.older.outages,
            longest: t.longest.max(self.older.longest),
        }
    }

    /// Turns everything before `cutoff` into totals.
    fn roll_up(&mut self, cutoff: u64) {
        let older = &mut self.older;
        self.watched.retain_mut(|s| {
            older.watched += overlap((s.start, s.end), (0, cutoff));
            s.start = s.start.max(cutoff);
            s.start < s.end
        });
        self.outages.retain(|o| match o.end {
            Some(end) if end <= cutoff => {
                let lasted = end.saturating_sub(o.start);
                older.down += lasted;
                older.outages += 1;
                older.longest = older.longest.max(lasted);
                false
            }
            _ => true,
        });
    }

    fn trim(&mut self, now: u64) {
        let mut cutoff = now.saturating_sub(KEEP_MS);
        // Not one by one, so that this is not done all over with each outage.
        if self.outages.len() > MAX_OUTAGES {
            let last = &self.outages[self.outages.len() - MAX_OUTAGES * 9 / 10 - 1];
            cutoff = cutoff.max(last.end.unwrap_or(last.start));
        }
        if self.watched.len() > MAX_SPANS {
            cutoff = cutoff.max(self.watched[self.watched.len() - MAX_SPANS * 9 / 10 - 1].end);
        }
        self.roll_up(cutoff);
    }
}

struct Sample {
    up: u64,
    /// NaN: lost.
    net: f32,
    /// NaN: no answer, or no router.
    router: f32,
    /// As with the router.
    provider: f32,
}

/// How many rounds of the trouble at hand point to each cause.
#[derive(Default)]
struct Blame {
    link: u32,
    router: u32,
    provider: u32,
    internet: u32,
    beyond: u32,
}

impl Blame {
    fn add(&mut self, cause: Cause) {
        match cause {
            Cause::Link => self.link += 1,
            Cause::Router => self.router += 1,
            Cause::Provider => self.provider += 1,
            Cause::Internet => self.internet += 1,
            Cause::Beyond => self.beyond += 1,
            Cause::Unknown => {}
        }
    }

    fn most(&self) -> Cause {
        let near = self.link + self.router;
        let far = self.provider + self.internet + self.beyond;
        if near + far == 0 {
            Cause::Unknown
        } else if near > far {
            if self.link > 0 {
                Cause::Link
            } else {
                Cause::Router
            }
        } else if self.internet * 4 >= far {
            // An answer of the provider proves more than a missing one.
            Cause::Internet
        } else if self.provider * 2 >= far {
            Cause::Provider
        } else {
            Cause::Beyond
        }
    }
}

/// Something worth telling the system log.
#[derive(Debug, PartialEq)]
enum News {
    Down(Cause),
    /// After this many milliseconds.
    Back(u64),
}

/// Turns rounds into outages. Has no clock and does no I/O.
struct Monitor {
    rec: Record,
    history: VecDeque<Sample>,
    last: Option<At>,
    /// Watching has started, so there is a span to extend.
    watching: bool,
    /// When the wait for a first sign of life is over.
    settle_until: Option<u64>,
    lost: u32,
    /// Those of them that no speed test can be blamed for.
    lost_idle: u32,
    first_lost: Option<At>,
    answered: u32,
    first_answered: Option<At>,
    blame: Blame,
    /// Rounds with the internet there since the provider last answered. `None`: it
    /// never has.
    provider_silent: Option<u32>,
    /// The router we know, and whether it has ever answered a ping.
    router: Option<(Ipv4Addr, bool)>,
    /// What was broken in the last round, and since when.
    broken: Option<(Cause, u64)>,
}

impl Monitor {
    fn new(mut rec: Record) -> Monitor {
        // The program was killed during an outage: it lasted at least as long
        // as somebody watched.
        let watched_until = rec.watched.last().map_or(0, |s| s.end);
        for o in rec.outages.iter_mut().filter(|o| o.end.is_none()) {
            o.end = Some(watched_until.max(o.start));
            o.cut = true;
        }
        Monitor {
            rec,
            history: VecDeque::new(),
            last: None,
            watching: false,
            settle_until: None,
            lost: 0,
            lost_idle: 0,
            first_lost: None,
            answered: 0,
            first_answered: None,
            blame: Blame::default(),
            provider_silent: None,
            router: None,
            broken: None,
        }
    }

    fn open_outage(&mut self) -> Option<&mut Outage> {
        self.rec.outages.last_mut().filter(|o| o.end.is_none())
    }

    fn is_down(&self) -> bool {
        self.rec.outages.last().is_some_and(|o| o.end.is_none())
    }

    /// Nobody was watching since the last round.
    fn interrupted(&mut self) {
        let until = self.last.map_or(0, |l| l.wall);
        if let Some(o) = self.open_outage() {
            o.end = Some(until.max(o.start));
            o.cut = true;
        }
        self.watching = false;
        self.settle_until = None;
        self.clear_trouble();
    }

    fn clear_trouble(&mut self) {
        self.lost = 0;
        self.lost_idle = 0;
        self.first_lost = None;
        self.answered = 0;
        self.first_answered = None;
        self.blame = Blame::default();
        self.broken = None;
    }

    /// The clock was set. Everything noted since we started watching was noted
    /// with the wrong time.
    fn follow_clock(&mut self, at: At) {
        let Some(last) = self.last else {
            return;
        };
        let should_be = last.wall + (at.up - last.up);
        let off = at.wall as i64 - should_be as i64;
        if off.unsigned_abs() < 2000 || !self.watching {
            return;
        }
        let shift = |t: u64| t.saturating_add_signed(off);
        let Some(span) = self.rec.watched.last_mut() else {
            return;
        };
        let since = span.start;
        *span = Span {
            start: shift(span.start),
            end: shift(span.end),
        };
        for o in self.rec.outages.iter_mut().filter(|o| o.start >= since) {
            o.start = shift(o.start);
            o.end = o.end.map(shift);
        }
        if let Some(first) = self.rec.first.as_mut().filter(|f| **f >= since) {
            *first = shift(*first);
        }
        let noted = [&mut self.first_lost, &mut self.first_answered];
        for t in noted.into_iter().flatten() {
            t.wall = shift(t.wall);
        }
    }

    fn cause_of(&mut self, r: &Round) -> Cause {
        let mut router_answers = false;
        if let Some((ip, answer)) = r.router {
            let talks = self.router.is_some_and(|(known, t)| known == ip && t);
            self.router = Some((ip, talks || answer.is_some()));
            router_answers = answer.is_some();
        }
        let provider = r.provider.flatten();
        if provider.is_some() {
            self.provider_silent = Some(0);
            return Cause::Internet;
        }
        if r.net.is_some() {
            self.provider_silent = self.provider_silent.map(|n| n.saturating_add(1));
        }
        if router_answers {
            let talks = self.provider_silent.is_some_and(|n| n < SILENT_PROVIDER);
            return if talks && r.provider.is_some() {
                Cause::Provider
            } else {
                Cause::Beyond
            };
        }
        match self.router {
            _ if r.no_link => Cause::Link,
            // One that never answers pings tells us nothing by its silence.
            Some((_, true)) => Cause::Router,
            _ => Cause::Unknown,
        }
    }

    fn round(&mut self, r: &Round) -> Option<News> {
        self.follow_clock(r.at);
        self.last = Some(r.at);
        self.history.push_back(Sample {
            up: r.at.up,
            net: r.net.unwrap_or(f32::NAN),
            router: r.router.and_then(|(_, a)| a).unwrap_or(f32::NAN),
            provider: r.provider.flatten().unwrap_or(f32::NAN),
        });
        let oldest = r.at.up.saturating_sub(HISTORY_SECS * 1000 + 5000);
        while self.history.front().is_some_and(|s| s.up < oldest) {
            self.history.pop_front();
        }
        for &(ago, ms) in &r.late {
            let i = self.history.len().checked_sub(1 + ago);
            if let Some(s) = i.and_then(|i| self.history.get_mut(i)) {
                s.net = s.net.min(ms);
            }
        }
        let alive = r.net.is_some() || !r.late.is_empty();
        let cause = self.cause_of(r);

        if !self.watching {
            let until = *self.settle_until.get_or_insert(r.at.up + SETTLE_MS);
            if !alive && r.at.up < until {
                return None;
            }
            self.watching = true;
            self.settle_until = None;
            self.rec.first.get_or_insert(r.at.wall);
            self.rec.watched.push(Span {
                start: r.at.wall,
                end: r.at.wall,
            });
        }
        if let Some(s) = self.rec.watched.last_mut() {
            s.end = r.at.wall.max(s.start);
        }

        if alive {
            self.answered += 1;
            self.first_answered.get_or_insert(r.at);
            if !self.is_down() {
                self.clear_trouble();
                return None;
            }
            if self.answered < ANSWERED_FOR_END {
                return None;
            }
            let end = self.first_answered.unwrap_or(r.at).wall;
            let cause = self.blame.most();
            let o = self.open_outage()?;
            o.end = Some(end.max(o.start));
            o.cause = cause;
            let lasted = end.saturating_sub(o.start);
            self.clear_trouble();
            self.rec.trim(r.at.wall);
            return Some(News::Back(lasted));
        }

        self.lost += 1;
        let began = *self.first_lost.get_or_insert(r.at);
        if r.busy && !self.is_down() {
            return None;
        }
        self.lost_idle += 1;
        self.answered = 0;
        self.first_answered = None;
        // A change, such as the router coming back, means that things are
        // moving: look closely again.
        if self.broken.is_none_or(|(c, _)| c != cause) {
            self.broken = Some((cause, r.at.up));
        }
        self.blame.add(cause);
        let cause = self.blame.most();
        if let Some(o) = self.open_outage() {
            o.cause = cause;
            return None;
        }
        // What went missing while the line was full only adds to it.
        if self.lost < LOST_FOR_OUTAGE || self.lost_idle + 1 < LOST_FOR_OUTAGE {
            return None;
        }
        self.rec.outages.push(Outage {
            start: began.wall,
            end: None,
            cause,
            cut: false,
        });
        Some(News::Down(cause))
    }

    /// Time from the start of this round to the start of the next.
    fn pause(&self) -> Duration {
        let (Some((_, since)), Some(last)) = (self.broken, self.last) else {
            return EVERY;
        };
        if !self.is_down() || self.answered > 0 {
            return EVERY;
        }
        let lasted = last.up.saturating_sub(since) / 1000;
        Duration::from_secs((lasted / 10).clamp(1, SLOWEST))
    }
}

// ------------------------------------------------------------ output ----

#[derive(Serialize)]
struct Period {
    name: &'static str,
    #[serde(flatten)]
    totals: Totals,
    /// How far back it reaches; `None`: as long as netpulse has watched.
    span: Option<u64>,
    /// Start of the first bar, and how long each bar lasts.
    from: u64,
    step: u64,
    /// (watched, down) per bar.
    bars: Vec<(u64, u64)>,
}

/// One point of the chart: age in seconds, mean reply times of the internet
/// and the router, lost rounds, slowest reply, mean reply time of the provider.
type Point = (f64, Option<f32>, Option<f32>, u32, Option<f32>, Option<f32>);

#[derive(Serialize, Default)]
struct Replies {
    rounds: u32,
    lost: u32,
    slow: u32,
    mean: Option<f32>,
    worst: Option<f32>,
}

/// Replies of the internet that took much longer than usual, by who else was late
/// at the same time.
#[derive(Serialize, Default, Debug, PartialEq)]
struct SlowMoments {
    /// The router too.
    router: u32,
    /// The provider too, but not the router.
    provider: u32,
    /// Neither of them.
    internet: u32,
    /// Not the router, and the provider said nothing.
    beyond: u32,
    /// The router never answers.
    unknown: u32,
}

#[derive(Serialize)]
struct Snapshot {
    now: u64,
    state: &'static str,
    /// Watched time since the last outage, or how long the current one lasts.
    lasting: u64,
    cause: Option<Cause>,
    /// Seconds between tries.
    every: u64,
    note: Option<String>,
    targets: Vec<Target>,
    router: Option<Target>,
    /// The provider's last answer.
    provider: Option<f32>,
    /// The router answers pings at all.
    router_talks: bool,
    window: u64,
    step: u64,
    points: Vec<Point>,
    replies: Replies,
    slow: SlowMoments,
    /// Only if somebody looks at it.
    way: Option<hops::Overview>,
    first: Option<u64>,
    periods: Vec<Period>,
    outages: Vec<Outage>,
}

#[derive(Serialize, Clone, Copy)]
struct Target {
    ip: Ipv4Addr,
    ms: Option<f32>,
}

fn round1(v: f32) -> f32 {
    (v * 100.0).round() / 100.0
}

#[derive(Clone, Copy, Default)]
struct Mean {
    sum: f32,
    count: u32,
}

impl Mean {
    /// The mean with one more value.
    fn with(&mut self, v: f32) -> Option<f32> {
        self.sum += v;
        self.count += 1;
        Some(round1(self.sum / self.count as f32))
    }
}

impl Monitor {
    /// `east` is the viewer's distance from UTC in milliseconds, so that days
    /// begin at midnight there.
    ///
    /// `hours` is the length of the period named "custom".
    fn period(&self, name: &'static str, hours: u64, now: u64, east: i64) -> Period {
        let east = east.rem_euclid(DAY_MS as i64) as u64;
        // An outage that goes on is known to last up to the last round.
        let last_round = self.rec.watched.last().map_or(now, |s| s.end.min(now));
        // Bars start at round times, so that they do not crawl.
        const MINUTE: u64 = 60_000;
        let (span, step) = match name {
            "hour" => (60 * MINUTE, MINUTE),
            "6h" => (360 * MINUTE, 5 * MINUTE),
            "day" => (DAY_MS, DAY_MS / 96),
            "week" => (7 * DAY_MS, DAY_MS / 12),
            "custom" => {
                let span = hours.clamp(1, MAX_HOURS) * 60 * MINUTE;
                // The shortest round step that needs no more than 96 bars.
                let steps = [1, 5, 15, 30, 60, 120, 360, 720, 1440];
                let step = steps.iter().find(|&&m| span <= 96 * m * MINUTE);
                (span, step.unwrap_or(&1440) * MINUTE)
            }
            _ => {
                let began = self.rec.watched.first().map_or(now, |s| s.start);
                let days = ((now + east) / DAY_MS).saturating_sub((began + east) / DAY_MS) + 1;
                (days.clamp(7, 90) * DAY_MS, DAY_MS)
            }
        };
        let last = (now + east) / step * step - east;
        let count = span / step;
        let from = last.saturating_sub((count - 1) * step);
        let totals = if name == "all" {
            self.rec.all_time(last_round)
        } else {
            self.rec.totals(now.saturating_sub(span), now, last_round)
        };
        Period {
            name,
            totals,
            span: (name != "all").then_some(span),
            from,
            step,
            bars: self.bars(from, step, count as usize, last_round),
        }
    }

    fn bars(&self, from: u64, step: u64, count: usize, now: u64) -> Vec<(u64, u64)> {
        let mut bars = vec![(0u64, 0u64); count];
        let mut add = |start: u64, end: u64, down: bool| {
            if end <= from {
                return;
            }
            let first = (start.max(from) - from) / step;
            let last = (end - from) / step;
            for i in first..=last.min(count as u64 - 1) {
                let bar = (from + i * step, from + (i + 1) * step);
                let ms = overlap((start, end), bar);
                let b = &mut bars[i as usize];
                *(if down { &mut b.1 } else { &mut b.0 }) += ms;
            }
        };
        for s in &self.rec.watched {
            add(s.start, s.end, false);
        }
        for o in &self.rec.outages {
            add(o.start, o.end.unwrap_or(now), true);
        }
        bars
    }

    fn points(&self, now_up: u64, window: u64, step: u64) -> (Vec<Point>, Replies) {
        let from = now_up.saturating_sub(window * 1000);
        let recent = self.history.iter().filter(|s| s.up >= from);
        let mut all = Replies::default();
        let mut sum_all = 0.0f64;
        let mut points: Vec<Point> = Vec::new();
        let mut means = [Mean::default(); 3];
        let mut bucket = None;
        for s in recent {
            // Single rounds are shown as they are. Longer steps begin at fixed
            // times, so that points do not wander between two polls.
            let key = if step == 1 {
                s.up
            } else {
                s.up / (step * 1000)
            };
            if bucket != Some(key) {
                bucket = Some(key);
                means = [Mean::default(); 3];
                let end = if step == 1 {
                    s.up
                } else {
                    (key + 1) * step * 1000
                };
                let age = now_up.saturating_sub(end) as f64 / 1000.0;
                points.push((age, None, None, 0, None, None));
            }
            let Some(p) = points.last_mut() else {
                continue;
            };
            all.rounds += 1;
            if s.net.is_nan() {
                p.3 += 1;
                all.lost += 1;
            } else {
                p.1 = means[0].with(s.net);
                p.4 = Some(round1(p.4.map_or(s.net, |w| w.max(s.net))));
                sum_all += f64::from(s.net);
                all.worst = Some(round1(all.worst.map_or(s.net, |w| w.max(s.net))));
                all.slow += u32::from(s.net > SLOW_MS);
            }
            if !s.router.is_nan() {
                p.2 = means[1].with(s.router);
            }
            if !s.provider.is_nan() {
                p.5 = means[2].with(s.provider);
            }
        }
        let good = all.rounds - all.lost;
        all.mean = (good > 0).then(|| round1((sum_all / f64::from(good)) as f32));
        (points, all)
    }

    /// Who else was late when the internet was? Pings show that, but not why.
    fn slow_moments(&self, now_up: u64, window: u64) -> SlowMoments {
        let within = |secs: u64| {
            let from = now_up.saturating_sub(secs * 1000);
            self.history.iter().filter(move |s| s.up >= from)
        };
        let usual = |of: fn(&Sample) -> f32| {
            let mut times: Vec<f32> = within(window.max(USUAL_SECS))
                .map(of)
                .filter(|ms| !ms.is_nan())
                .collect();
            // Not the middle: trouble may last for more than half of the time.
            let quarter = times.len() / 4;
            (!times.is_empty()).then(|| *times.select_nth_unstable_by(quarter, f32::total_cmp).1)
        };
        let mut slow = SlowMoments::default();
        let Some(net) = usual(|s| s.net) else {
            return slow;
        };
        let (router, provider) = (usual(|s| s.router), usual(|s| s.provider));
        for s in within(window) {
            let more = s.net - net;
            if s.net.is_nan() || more < SLOW_MOMENT_MS.max(net / 2.0) {
                continue;
            }
            let late = |ms: f32, usual: Option<f32>| usual.map(|u| ms - u >= more / 2.0);
            let who = match (late(s.router, router), late(s.provider, provider)) {
                (None, _) => &mut slow.unknown,
                // No answer within a second is late as well.
                (Some(true), _) => &mut slow.router,
                (Some(false), _) if s.router.is_nan() => &mut slow.router,
                (Some(false), _) if s.provider.is_nan() => &mut slow.beyond,
                (Some(false), Some(true)) => &mut slow.provider,
                (Some(false), _) => &mut slow.internet,
            };
            *who += 1;
        }
        slow
    }

    /// Watched time since the last outage ended.
    fn calm(&self) -> u64 {
        let since = self.rec.outages.last().and_then(|o| o.end).unwrap_or(0);
        self.rec.totals(since, u64::MAX, since).watched
    }
}

// ----------------------------------------------------------- running ----

struct Shared {
    monitor: Monitor,
    targets: Vec<Target>,
    router: Option<Target>,
    provider: Option<f32>,
    note: Option<String>,
}

pub struct Uptime {
    shared: Mutex<Shared>,
    hops: Hops,
    file: Option<PathBuf>,
    saving: Mutex<()>,
}

impl Uptime {
    pub fn new(targets: &[Ipv4Addr], state_dir: Option<&Path>) -> Uptime {
        let file = state_dir.map(|d| d.join("uptime.json"));
        let rec = file.as_deref().map(load).unwrap_or_default();
        let targets = targets.iter().map(|ip| Target { ip: *ip, ms: None });
        Uptime {
            shared: Mutex::new(Shared {
                monitor: Monitor::new(rec),
                targets: targets.collect(),
                router: None,
                provider: None,
                note: None,
            }),
            hops: Hops::default(),
            file,
            saving: Mutex::new(()),
        }
    }

    /// Pings for as long as the program runs.
    /// `busy` is set while a speed test runs.
    pub fn run(&self, busy: &AtomicBool) {
        let (save, wanted) = mpsc::sync_channel(1);
        let target = lock(&self.shared).targets.first().map(|t| t.ip);
        thread::scope(|scope| {
            if let Some(target) = target {
                scope.spawn(move || self.hops.run(target));
                scope.spawn(|| self.hops.find_names());
            }
            // Apart from the pings: a disk that has to wake up would look as if
            // this machine had slept.
            scope.spawn(move || {
                for () in wanted {
                    if let Err(e) = self.save() {
                        log!("netpulse: could not save the uptime record: {e}");
                    }
                }
            });
            self.watch(busy, &save);
        });
    }

    fn watch(&self, busy: &AtomicBool, save: &SyncSender<()>) {
        let mut cookie = [0u8; 8];
        if let Ok(r) = random_bytes(8) {
            cookie.copy_from_slice(&r);
        }
        let sock = PingSocket::open(cookie);
        let mut note = sock.as_ref().err().map(|e| {
            format!(
                "netpulse may not send pings ({e}), so it opens a TCP connection every second \
                 instead. To fix that: sudo setcap cap_net_raw+ep $(command -v netpulse), then \
                 restart it."
            )
        });
        if let Some(n) = &note {
            log!("netpulse: {n}");
        }
        let sock = sock.ok();
        let targets: Vec<Ipv4Addr> = lock(&self.shared).targets.iter().map(|t| t.ip).collect();
        let mut seq = 0u16;
        let mut earlier: Vec<(u16, Instant)> = Vec::new();
        // Nothing has answered a ping yet, so ask by TCP too.
        let mut quiet = true;
        let mut planned = At::now().up;
        let mut saved = Instant::now();

        loop {
            let began = Instant::now();
            let at = At::now();
            let late = at.up.saturating_sub(planned) > LATE_MS;
            seq = seq.wrapping_add(1) % TO_PROVIDER;
            let tcp = quiet || sock.is_none();
            let provider = self.hops.provider();
            let got = ask(sock.as_ref(), &targets, provider, seq, tcp, &earlier);
            earlier.push((seq, began));
            earlier.retain(|(_, sent)| sent.elapsed() < STILL_LISTENING);
            quiet = !got.pinged;
            if got.blocked {
                note = Some("A firewall on this machine does not let pings out.".into());
            }
            if let Some(target) = targets.first() {
                let round = hops::Round {
                    router: got.router,
                    provider: provider.zip(got.provider),
                    target: got.targets.first().copied().flatten(),
                };
                self.hops.note(&round, *target);
            }

            let (news, pause, down) = {
                let mut s = lock(&self.shared);
                for (t, ms) in s.targets.iter_mut().zip(&got.targets) {
                    t.ms = *ms;
                }
                s.router = got.router.map(|(ip, ms)| Target { ip, ms });
                let provider = got.provider.map(|p| p.map(|(_, ms)| ms));
                s.provider = provider.flatten();
                s.note.clone_from(&note);
                if late {
                    s.monitor.interrupted();
                }
                let round = Round {
                    at,
                    net: got.targets.iter().flatten().copied().reduce(f32::min),
                    router: got.router,
                    provider,
                    no_link: got.no_link,
                    busy: busy.load(Ordering::Relaxed),
                    late: got.late,
                };
                let news = s.monitor.round(&round);
                (news, s.monitor.pause(), s.monitor.is_down())
            };
            match &news {
                Some(News::Down(c)) => log!("netpulse: the internet is down ({})", describe(*c)),
                Some(News::Back(ms)) => {
                    log!(
                        "netpulse: the internet is back after {:.0} s",
                        *ms as f64 / 1000.0
                    );
                }
                None => {}
            }
            let save_every = if down { SAVE_WHILE_DOWN } else { SAVE_EVERY };
            if news.is_some() || late || saved.elapsed() >= save_every {
                saved = Instant::now();
                // If one is waiting already, it will save this too.
                let _ = save.try_send(());
            }
            planned = at.up + pause.as_millis() as u64;
            thread::sleep(pause.saturating_sub(began.elapsed()));
        }
    }

    pub fn save(&self) -> io::Result<()> {
        let Some(path) = &self.file else {
            return Ok(());
        };
        let _one_writer = lock(&self.saving);
        let rec = lock(&self.shared).monitor.rec.clone();
        let rec = Record {
            version: FILE_VERSION,
            ..rec
        };
        replace_file(path, &serde_json::to_vec(&rec)?)
    }

    /// `east`: how many minutes the viewer is ahead of UTC.
    ///
    /// `hours`: the length of the outage period "custom".
    ///
    /// `way`: somebody looks at the way to the internet.
    pub fn snapshot(
        &self,
        window: u64,
        hours: u64,
        east: i32,
        way: bool,
    ) -> serde_json::Result<Vec<u8>> {
        let way = way.then(|| self.hops.overview());
        let window = window.clamp(30, HISTORY_SECS);
        let step = window.div_ceil(MAX_POINTS);
        let s = lock(&self.shared);
        let m = &s.monitor;
        let at = At::now();
        // Between two rounds the last one still speaks for the present.
        let mut now = at.wall;
        if m.last
            .is_none_or(|l| at.up.saturating_sub(l.up) > 2 * LATE_MS)
        {
            now = m.last.map_or(now, |l| l.wall);
        }
        let open = m.rec.outages.last().filter(|o| o.end.is_none());
        let (points, replies) = m.points(at.up, window, step);
        serde_json::to_vec(&Snapshot {
            now: at.wall,
            state: match open {
                Some(_) => "down",
                None if m.watching => "up",
                None => "waiting",
            },
            lasting: open.map_or_else(|| m.calm(), |o| now.saturating_sub(o.start)),
            cause: open.map(|o| o.cause),
            every: m.pause().as_secs(),
            note: s.note.clone(),
            targets: s.targets.clone(),
            router: s.router,
            provider: s.provider,
            router_talks: m.router.is_some_and(|(_, t)| t),
            window,
            step,
            points,
            replies,
            slow: m.slow_moments(at.up, window),
            way,
            first: m.rec.first,
            periods: ["hour", "6h", "day", "week", "all", "custom"]
                .map(|p| m.period(p, hours, now, i64::from(east) * 60_000))
                .into(),
            outages: m.rec.outages.iter().rev().take(LISTED).cloned().collect(),
        })
    }
}

fn describe(c: Cause) -> &'static str {
    match c {
        Cause::Link => "this machine has no network connection",
        Cause::Router => "the router does not answer",
        Cause::Provider => "the router answers, the provider does not",
        Cause::Internet => "the provider answers, nothing past it does",
        Cause::Beyond => "the router answers, nothing past it does",
        Cause::Unknown => "cause unknown",
    }
}

struct Answers {
    targets: Vec<Option<f32>>,
    router: Option<(Ipv4Addr, Option<f32>)>,
    /// Who answered for the provider. `None` if it was not asked.
    provider: Option<Option<(Ipv4Addr, f32)>>,
    no_link: bool,
    /// Some target answered a ping, not only a TCP connection.
    pinged: bool,
    blocked: bool,
    /// As in `Round`.
    late: Vec<(usize, f32)>,
}

/// Asks everybody at once and waits up to `TIMEOUT` for the answers. Answers of
/// the internet to `earlier` rounds, the latest of them last, still count.
///
/// The provider is so many hops away, on the way to the first target.
fn ask(
    sock: Option<&PingSocket>,
    targets: &[Ipv4Addr],
    provider: Option<u8>,
    seq: u16,
    tcp: bool,
    earlier: &[(u16, Instant)],
) -> Answers {
    let way = targets.first().map_or(Way::None, |t| Way::to(*t));
    let gateway = way.router();
    // The router may be a target itself; asking it twice would confuse the answers.
    let also = gateway.and_then(|g| targets.iter().position(|t| *t == g));
    let extra = gateway.filter(|_| also.is_none());
    let everyone: Vec<Ipv4Addr> = targets.iter().copied().chain(extra).collect();
    let mut answers: Vec<Option<f32>> = vec![None; everyone.len()];
    let (mut blocked, mut unreachable) = (false, 0);
    let mut late = Vec::new();
    let mut from_provider = None;

    let connections = thread::scope(|scope| {
        let began = Instant::now();
        let connections: Vec<_> = targets
            .iter()
            .filter(|_| tcp)
            .map(|ip| scope.spawn(|| connect(*ip)))
            .collect();
        if let Some(sock) = sock {
            let mut sent = vec![began; everyone.len()];
            for (i, ip) in everyone.iter().enumerate() {
                sent[i] = Instant::now();
                if let Err(e) = sock.send(*ip, seq) {
                    match e.raw_os_error() {
                        Some(libc::EPERM | libc::EACCES) => blocked = true,
                        _ if i < targets.len() => unreachable += 1,
                        _ => {}
                    }
                }
            }
            let asked_provider = provider.zip(targets.first());
            let sent_provider = Instant::now();
            if let Some((ttl, target)) = asked_provider {
                let _ = sock.send_as_far_as(ttl, *target, seq | TO_PROVIDER);
            }
            while answers.iter().any(Option::is_none)
                || (asked_provider.is_some() && from_provider.is_none())
            {
                let left = TIMEOUT.saturating_sub(began.elapsed());
                if left.is_zero() {
                    break;
                }
                let Some(answer) = sock.recv(left.max(Duration::from_millis(1))) else {
                    continue;
                };
                let (from, n) = (answer.from, answer.seq);
                if n == seq | TO_PROVIDER && from_provider.is_none() {
                    let ms = sent_provider.elapsed().as_secs_f32() * 1000.0;
                    from_provider = Some((from, ms));
                }
                // Such a report about any other ping means that it went in circles.
                if answer.expired || n & TO_PROVIDER != 0 {
                    continue;
                }
                if n != seq && targets.contains(&from) {
                    let ago = earlier.iter().rev().position(|(s, _)| *s == n);
                    late.extend(ago.map(|i| {
                        let sent = earlier[earlier.len() - 1 - i].1;
                        (i + 1, sent.elapsed().as_secs_f32() * 1000.0)
                    }));
                }
                for (i, ip) in everyone.iter().enumerate() {
                    if *ip == from && n == seq && answers[i].is_none() {
                        answers[i] = Some(sent[i].elapsed().as_secs_f32() * 1000.0);
                    }
                }
            }
        }
        let done = connections.into_iter().map(|c| c.join().ok().flatten());
        done.collect::<Vec<_>>()
    });

    let router = gateway.map(|ip| match also {
        Some(i) => (ip, answers[i]),
        None => (ip, answers.pop().flatten()),
    });
    let pinged = answers.iter().any(Option::is_some);
    if !pinged {
        for (a, c) in answers.iter_mut().zip(connections) {
            *a = c;
        }
    }
    Answers {
        targets: answers,
        router,
        provider: provider.filter(|_| sock.is_some()).map(|_| from_provider),
        no_link: unreachable == targets.len() || (sock.is_none() && way == Way::None),
        pinged: pinged || !late.is_empty(),
        blocked,
        late,
    }
}

/// How long it takes to open a connection, which is one round trip.
fn connect(ip: Ipv4Addr) -> Option<f32> {
    let began = Instant::now();
    TcpStream::connect_timeout(&SocketAddr::from((ip, 443)), TIMEOUT)
        .ok()
        .map(|_| began.elapsed().as_secs_f32() * 1000.0)
}

fn load(path: &Path) -> Record {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Record::default(),
        Err(e) => {
            set_aside(path, &e.to_string());
            return Record::default();
        }
    };
    match serde_json::from_slice::<Record>(&bytes) {
        Ok(r) if r.version == FILE_VERSION => r,
        Ok(r) => {
            set_aside(
                path,
                &format!("file version {} is not supported", r.version),
            );
            Record::default()
        }
        Err(e) => {
            set_aside(path, &e.to_string());
            Record::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    const T0: u64 = 1_800_000_000_000;

    /// What is broken.
    #[derive(Clone, Copy)]
    enum Net {
        Good,
        /// The provider.
        Isp,
        /// The provider's line.
        Dsl,
        /// Something past the provider.
        Far,
        /// The router.
        Router,
        /// The cable.
        Link,
    }
    use Net::*;

    struct World {
        m: Monitor,
        at: At,
        news: Vec<News>,
        rounds: Vec<u64>,
    }

    impl World {
        fn new() -> World {
            World::with(Record::default())
        }

        fn with(rec: Record) -> World {
            World {
                m: Monitor::new(rec),
                at: At { wall: T0, up: 1000 },
                news: Vec::new(),
                rounds: Vec::new(),
            }
        }

        /// Runs for some seconds at the pace the monitor sets.
        fn run(&mut self, secs: u64, net: Net) {
            let end = self.at.up + secs * 1000;
            while self.at.up < end {
                let r = Round {
                    at: self.at,
                    net: matches!(net, Good).then_some(18.0),
                    router: match net {
                        Good | Isp | Dsl | Far => Some((ROUTER, Some(1.5))),
                        Router => Some((ROUTER, None)),
                        Link => None,
                    },
                    provider: match net {
                        Isp => None,
                        Good | Far => Some(Some(8.0)),
                        Dsl | Router | Link => Some(None),
                    },
                    no_link: matches!(net, Link),
                    busy: false,
                    late: Vec::new(),
                };
                self.news.extend(self.m.round(&r));
                self.rounds.push(self.at.up);
                let pause = self.m.pause().as_millis() as u64;
                self.skip(pause.min(end - self.at.up));
            }
        }

        fn skip(&mut self, ms: u64) {
            self.at.up += ms;
            self.at.wall += ms;
        }

        fn outages(&self) -> Vec<(u64, Option<u64>, Cause)> {
            let rel = |t: u64| (t - T0) / 1000;
            let all = self.m.rec.outages.iter();
            all.map(|o| (rel(o.start), o.end.map(rel), o.cause))
                .collect()
        }

        fn day(&self) -> Totals {
            let now = self.at.wall;
            self.m.rec.totals(now.saturating_sub(DAY_MS), now, now)
        }
    }

    #[test]
    fn an_outage_has_the_right_times_and_cause() {
        for (net, cause) in [
            (Isp, Cause::Beyond),
            (Dsl, Cause::Provider),
            (Far, Cause::Internet),
            (Router, Cause::Router),
            (Link, Cause::Link),
        ] {
            let mut w = World::new();
            w.run(100, Good);
            w.run(60, net);
            assert!(w.m.is_down());
            w.run(100, Good);
            // Back is noticed at the first try after it.
            let o = w.outages();
            assert_eq!(o.len(), 1);
            assert_eq!((o[0].0, o[0].2), (100, cause));
            assert!((160..=165).contains(&o[0].1.unwrap()), "{o:?}");
            assert_eq!(w.news.len(), 2);
            assert_eq!(w.news[0], News::Down(cause));
        }
    }

    #[test]
    fn a_lost_ping_or_two_is_not_an_outage() {
        let mut w = World::new();
        w.run(10, Good);
        for _ in 0..20 {
            w.run(2, Isp);
            w.run(3, Good);
        }
        assert!(w.outages().is_empty() && w.news.is_empty());
        let (_, r) = w.m.points(w.at.up, 300, 1);
        assert_eq!((r.rounds, r.lost), (110, 40));
    }

    #[test]
    fn a_speed_test_is_not_an_outage() {
        let mut w = World::new();
        w.run(10, Good);
        for _ in 0..17 {
            let r = Round {
                at: w.at,
                net: None,
                router: Some((ROUTER, None)),
                provider: None,
                no_link: false,
                busy: true,
                late: Vec::new(),
            };
            assert_eq!(w.m.round(&r), None);
            w.skip(1000);
        }
        w.run(10, Good);
        assert!(w.outages().is_empty());
    }

    #[test]
    fn an_outage_that_begins_in_a_speed_test_counts_from_there() {
        let mut w = World::new();
        w.run(10, Good);
        for _ in 0..2 {
            let r = Round {
                at: w.at,
                net: None,
                router: Some((ROUTER, Some(1.5))),
                provider: None,
                no_link: false,
                busy: true,
                late: Vec::new(),
            };
            assert_eq!(w.m.round(&r), None);
            w.skip(1000);
        }
        // The test notices that nothing moves and gives up.
        w.run(8, Isp);
        w.run(10, Good);
        assert_eq!(w.outages(), [(10, Some(20), Cause::Beyond)]);
    }

    #[test]
    fn days_begin_at_midnight_where_the_viewer_is() {
        let mut w = World::new();
        w.run(3 * 3600, Good);
        let hour = 3_600_000;
        for east in [-6 * hour, 0, 5 * hour + hour / 2, 14 * hour] {
            let p = w.m.period("all", 0, w.at.wall, east);
            assert_eq!((p.from as i64 + east) % DAY_MS as i64, 0, "{east}");
            let end = p.from + p.step * p.bars.len() as u64;
            assert!(p.from <= T0 && w.at.wall < end && end <= w.at.wall + DAY_MS);
            assert_eq!(p.bars.iter().map(|b| b.0).sum::<u64>(), p.totals.watched);
        }
    }

    #[test]
    fn no_more_down_than_watched_in_a_bar() {
        let mut w = World::new();
        w.run(10, Good);
        w.run(120, Isp);
        // Between two tries, just into a new quarter of an hour.
        let last = w.m.rec.watched[0].end;
        let quarter = DAY_MS / 96;
        let now = (last / quarter + 1) * quarter + 3000;
        let p = w.m.period("day", 0, now, 0);
        assert!(p.bars.iter().all(|b| b.1 <= b.0), "{:?}", p.bars);
    }

    #[test]
    fn one_answer_in_the_middle_does_not_split_an_outage() {
        let mut w = World::new();
        w.run(10, Good);
        w.run(10, Isp);
        w.run(1, Good);
        w.run(10, Isp);
        w.run(10, Good);
        assert_eq!(w.outages().len(), 1);
    }

    #[test]
    fn a_clogged_line_is_slow_and_not_down() {
        let mut w = World::new();
        w.run(60, Good);
        // Every answer takes 2.5 s, so it comes in the third round after.
        for i in 0..60 {
            let r = Round {
                at: w.at,
                net: None,
                router: Some((ROUTER, Some(1.5))),
                provider: None,
                no_link: false,
                busy: false,
                late: if i < 2 { vec![] } else { vec![(2, 2500.0)] },
            };
            assert!(w.m.round(&r).is_none());
            w.skip(1000);
        }
        assert_eq!(w.outages(), []);
        let (_, replies) = w.m.points(w.at.up, 60, 1);
        assert_eq!((replies.lost, replies.slow), (2, 58));
        // Late answers do not hide that the line then dies.
        w.run(30, Isp);
        assert_eq!(w.outages().len(), 1);
    }

    #[test]
    fn tries_slow_down_during_an_outage_and_speed_up_on_a_change() {
        let mut w = World::new();
        w.run(10, Good);
        w.rounds.clear();
        w.run(120, Router);
        let gaps = |w: &World| -> Vec<u64> {
            let pairs = w.rounds.windows(2);
            pairs.map(|p| (p[1] - p[0]) / 1000).collect()
        };
        let g = gaps(&w);
        assert!(g[..20].iter().all(|s| *s == 1), "{g:?}");
        assert!(g.is_sorted() && g.last() == Some(&SLOWEST), "{g:?}");
        w.rounds.clear();
        w.run(6, Isp); // the router is back
        assert_eq!(gaps(&w)[..3], [1, 1, 1]);
    }

    #[test]
    fn the_length_of_an_outage_is_right_within_a_tenth() {
        for secs in [5, 10, 17, 30, 60, 100, 600] {
            let mut w = World::new();
            w.run(10, Good);
            w.run(secs, Isp);
            w.run(10, Good);
            let (from, to, _) = w.outages()[0];
            let lasted = to.unwrap() - from;
            assert!(
                (secs..=secs + secs / 10 + 1).contains(&lasted),
                "{secs} s: {lasted} s"
            );
        }
    }

    #[test]
    fn a_router_that_restarts_is_not_the_providers_fault() {
        let mut w = World::new();
        w.run(10, Good);
        w.run(3, Router);
        w.run(60, Link);
        w.run(15, Isp); // it is up again but not online yet
        w.run(10, Good);
        assert_eq!(w.outages()[0].2, Cause::Link);
    }

    #[test]
    fn a_router_that_ignores_pings_is_not_blamed() {
        let mut w = World::new();
        let mut round = |net: Option<f32>, secs: u64| {
            for _ in 0..secs {
                let r = Round {
                    at: w.at,
                    net,
                    router: Some((ROUTER, None)),
                    provider: None,
                    no_link: false,
                    busy: false,
                    late: Vec::new(),
                };
                w.m.round(&r);
                w.skip(1000);
            }
        };
        round(Some(9.0), 10);
        round(None, 10);
        assert_eq!(w.outages()[0].2, Cause::Unknown);
    }

    /// A round in which the router and, unless `None`, the internet and the
    /// provider answer.
    fn round_with(at: At, net: Option<f32>, router: Option<f32>, provider: Option<f32>) -> Round {
        Round {
            at,
            net,
            router: Some((ROUTER, router)),
            provider: Some(provider),
            no_link: false,
            busy: false,
            late: Vec::new(),
        }
    }

    #[test]
    fn a_provider_that_leaves_out_pings_is_not_blamed_for_it() {
        // Every third ping of an outage beyond it is answered.
        let mut w = World::new();
        w.run(10, Good);
        for i in 0..30 {
            let provider = (i % 3 == 0).then_some(8.0);
            w.m.round(&round_with(w.at, None, Some(1.5), provider));
            w.skip(1000);
        }
        assert_eq!(w.outages()[0].2, Cause::Internet);

        // It had fallen silent long before the outage.
        let mut w = World::new();
        w.run(10, Good);
        for i in 0..60 {
            let net = (i < 30).then_some(18.0);
            w.m.round(&round_with(w.at, net, Some(1.5), None));
            w.skip(1000);
        }
        assert_eq!(w.outages()[0].2, Cause::Beyond);
    }

    #[test]
    fn records_from_before_the_provider_was_known_are_read() {
        let old = r#"{"version":1,"first":1000,"watched":[{"start":1000,"end":90000}],
            "outages":[{"start":5000,"end":9000,"cause":"beyond","cut":false},
                       {"start":20000,"end":29000,"cause":"router"}],
            "older":{"watched":0,"down":0,"outages":0,"longest":0}}"#;
        let rec: Record = serde_json::from_str(old).unwrap();
        let causes: Vec<Cause> = rec.outages.iter().map(|o| o.cause).collect();
        assert_eq!(causes, [Cause::Beyond, Cause::Router]);
    }

    #[test]
    fn slow_moments_are_told_apart_by_who_else_was_late() {
        let mut w = World::new();
        w.run(120, Good); // 18 ms, provider 8 ms, router 1.5 ms
        for (net, router, provider) in [
            (Some(118.0), Some(101.0), Some(108.0)),
            (Some(1500.0), None, None),
            (Some(118.0), Some(1.6), Some(108.0)),
            (Some(118.0), Some(1.6), Some(9.0)),
            (Some(118.0), Some(1.6), None),
            // Not slow enough, only the provider, and lost.
            (Some(40.0), Some(20.0), Some(30.0)),
            (Some(18.0), Some(1.5), Some(300.0)),
            (None, Some(1.5), None),
        ] {
            w.m.round(&round_with(w.at, net, router, provider));
            w.skip(1000);
        }
        let slow = w.m.slow_moments(w.at.up, 60);
        let expected = SlowMoments {
            router: 2,
            provider: 1,
            internet: 1,
            beyond: 1,
            unknown: 0,
        };
        assert_eq!(slow, expected);
        assert_eq!(
            w.m.slow_moments(w.at.up + 100_000, 60),
            SlowMoments::default()
        );
        // The points carry the provider's line.
        let (points, _) = w.m.points(w.at.up, 60, 1);
        assert_eq!(points[points.len() - 3].5, Some(30.0));
        assert!(points
            .last()
            .is_some_and(|p| p.5.is_none() && p.2 == Some(1.5)));
    }

    #[test]
    fn waking_up_is_not_an_outage_and_sleep_is_not_counted() {
        let mut w = World::new();
        w.run(100, Good);
        w.skip(8 * 3600 * 1000);
        w.m.interrupted();
        w.run(12, Link); // Wi-Fi comes back
        w.run(100, Good);
        assert!(w.outages().is_empty());
        let t = w.day();
        assert!((195..=200).contains(&(t.watched / 1000)), "{t:?}");
        // Unless it stays away.
        w.skip(3600 * 1000);
        w.m.interrupted();
        w.run(120, Link);
        assert_eq!(w.outages().len(), 1);
    }

    #[test]
    fn sleep_during_an_outage_cuts_it_off() {
        let mut w = World::new();
        w.run(100, Good);
        w.run(30, Isp);
        w.skip(3600 * 1000);
        w.m.interrupted();
        w.run(60, Good);
        let o = &w.m.rec.outages[0];
        assert!(o.cut);
        assert!(o.end.unwrap() - o.start <= 30_000);
    }

    #[test]
    fn a_killed_program_leaves_a_finished_outage() {
        let mut w = World::new();
        w.run(100, Good);
        w.run(30, Isp);
        let text = serde_json::to_string(&w.m.rec).unwrap();
        let w = World::with(serde_json::from_str(&text).unwrap());
        assert!(!w.m.is_down() && w.m.rec.outages[0].cut);
        assert_eq!(w.m.rec.outages[0].start, T0 + 100_000);
    }

    #[test]
    fn setting_the_clock_moves_what_was_noted_with_it() {
        let mut w = World::new();
        w.run(50, Good);
        w.run(20, Isp);
        w.run(30, Good);
        w.run(10, Isp);
        w.at.wall += 5 * DAY_MS;
        w.run(10, Isp);
        w.run(50, Good);
        let t = w.day();
        assert_eq!(w.outages().len(), 2);
        assert!((165..=170).contains(&(t.watched / 1000)), "{t:?}");
        assert!((40..=50).contains(&(t.down / 1000)), "{t:?}");
        assert_eq!(w.m.rec.first, Some(T0 + 5 * DAY_MS));
    }

    #[test]
    fn totals_by_period_and_for_all_time() {
        let mut w = World::new();
        w.run(3600, Good);
        w.run(600, Isp);
        w.run(10, Good);
        w.skip(3 * DAY_MS);
        w.m.interrupted();
        w.run(3600, Good);
        w.run(36, Isp);
        w.run(10, Good);
        let now = w.at.wall;
        let day = w.day();
        let week = w.m.rec.totals(now - 7 * DAY_MS, now, now);
        let all = w.m.rec.all_time(now);
        assert_eq!((day.outages, week.outages, all.outages), (1, 2, 2));
        assert_eq!(week, all);
        assert!((36..=41).contains(&(day.down / 1000)));
        assert!((600..=605).contains(&(all.longest / 1000)));

        // Bars add up to the same.
        let bars = w.m.period("week", 0, now, 0).bars;
        assert_eq!(bars.len(), 84);
        assert_eq!(bars.iter().map(|b| b.0).sum::<u64>(), week.watched);
        assert_eq!(bars.iter().map(|b| b.1).sum::<u64>(), week.down);

        // Dropping the details keeps the totals.
        w.m.rec.roll_up(now - 2 * DAY_MS);
        assert_eq!(w.m.rec.outages.len(), 1);
        assert_eq!(w.m.rec.all_time(now), all);
        w.m.rec.roll_up(now - 1000);
        assert_eq!(w.m.rec.all_time(now), all);
    }

    #[test]
    fn a_period_of_any_length_has_round_bars() {
        let w = Monitor::new(Record::default());
        let now = 1_800_000_000_000;
        for (name, hours, bars, minutes) in [
            ("hour", 0, 60, 1),
            ("6h", 0, 72, 5),
            ("custom", 1, 60, 1),
            ("custom", 8, 96, 5),
            ("custom", 12, 48, 15),
            ("custom", 48, 96, 30),
            ("custom", 5000, 90, 1440),
        ] {
            let p = w.period(name, hours, now, 0);
            assert_eq!(
                (p.bars.len(), p.step),
                (bars, minutes * 60_000),
                "{name} {hours}"
            );
            assert_eq!(p.span, Some(p.bars.len() as u64 * p.step));
            assert!(p.from + p.span.unwrap() > now && p.from % p.step == 0);
        }
        assert_eq!(w.period("all", 0, now, 0).span, None);
    }

    #[test]
    fn a_line_that_never_stops_flapping_does_not_fill_the_disk() {
        let mut w = World::new();
        let n = MAX_OUTAGES as u64 + 800;
        for _ in 0..n {
            w.run(4, Good);
            w.run(4, Isp);
        }
        w.run(10, Good);
        assert!(w.m.rec.outages.len() <= MAX_OUTAGES);
        let all = w.m.rec.all_time(w.at.wall);
        assert_eq!(all.outages, n);
        assert!(all.watched / 1000 >= n * 8);
    }

    #[test]
    fn the_chart_keeps_losses_and_spikes_when_averaging() {
        let mut w = World::new();
        w.run(600, Good);
        w.run(2, Isp);
        let spike = Round {
            at: w.at,
            net: Some(400.0),
            router: None,
            provider: None,
            no_link: false,
            busy: false,
            late: Vec::new(),
        };
        w.m.round(&spike);
        w.skip(1000);
        w.run(300, Good);
        let (points, r) = w.m.points(w.at.up, 900, 3);
        assert!(points.len() <= 302);
        assert_eq!(points.iter().map(|p| p.3).sum::<u32>(), 2);
        assert_eq!((r.lost, r.slow, r.worst), (2, 1, Some(400.0)));
        assert!(points.iter().any(|p| p.4 == Some(400.0)));
        assert!(points.windows(2).all(|p| p[0].0 > p[1].0), "oldest first");
    }
}
