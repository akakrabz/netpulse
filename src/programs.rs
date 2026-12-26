//! Which program moves how much, with whom, today and over the months.
//!
//! Every packet that crosses a network card is counted exactly once, so the
//! programs add up to what the cards did. It belongs to a connection, and the
//! connection to the program that holds its socket:
//!
//! - `capture` shows the packets. Loopback does not count.
//! - `owners` finds the program, on a thread of its own. It is told the moment a
//!   connection begins, because some last only milliseconds.
//! - `hostnames` knows the names that programs asked for.
//! - `book` keeps the totals.
//!
//! What goes through a VPN shows up twice: inside, where it belongs to a program,
//! and wrapped up on the card, where it belongs to the VPN. The first is taken
//! off the second. Traffic of containers crosses the card under our address;
//! seeing the same connection on the inside tells whose it is. On a virtual
//! interface that was named with `--iface`, what this machine itself says counts
//! as well: that crosses no card.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::book::{self, local_day, Book, Day, Host, HostUse, Sum, View};
use crate::capture::{self, End, Frame, Key, Link, Ring, Role, Starts, ICMP, ICMPV6, TCP, UDP};
use crate::geo::{self, Geo};
use crate::hostnames::{confirmed_name, Names};
use crate::own;
use crate::owners::{addresses, drop_rights, Answer, Ask, Found, Owners, Program, Sight};
use crate::util::{boottime, lock, now_secs, spawn_critical};

const TICK: Duration = Duration::from_secs(1);
const MOST_FLOWS: usize = 65_536;
/// A connection is forgotten after this many silent ticks. If it goes on later,
/// its program is looked up again.
const FORGET: u64 = 120;
/// The same if it has no program. Anybody can send packets to a port that nobody
/// listens on, and each one looks like the beginning of a connection.
const FORGET_NAMELESS: u64 = 5;
/// Pings have no ports. Those of netpulse itself get this one here.
const OWN_PING: u16 = 1;
/// Ticks to wait for the name of a program before the bytes count as nobody's.
const PATIENCE: u64 = 3;
/// Ticks until somebody unknown is asked for again.
const ASK_AGAIN: u64 = 30;
/// For so long (in ticks) a program is remembered for the far end it talked to.
const REMEMBER: u64 = 600;
const MOST_KNOWN: usize = 4096;
const MOST_INSIDE: usize = 16_384;
const MOST_PIECES: usize = 256;
/// Questions at a time about connections that the other side began.
const MOST_ASKED: usize = 512;
/// Bytes inside a VPN should be on the card within so many ticks.
const DEBT_LASTS: u64 = 30;
/// A program is active for so many ticks after its last packet.
const ACTIVE: u64 = 5;
const SAVE_EVERY: Duration = Duration::from_secs(300);

const HOSTS_EACH: usize = 10;
const HOSTS_LISTED: usize = 100;
/// Working out a page takes at most one part in this of the time.
const VIEW_SHARE: u32 = 20;

const MOST_REVERSE: usize = 4096;
const REVERSE_LASTS: Duration = Duration::from_secs(6 * 3600);
const RESOLVERS: usize = 2;

// ------------------------------------------------------------ counting ----

/// One connection, or one exchange of UDP packets.
struct Flow {
    link: i32,
    program: Option<Arc<Program>>,
    /// Whose it is likely to be, if nobody can tell.
    likely: Option<Arc<Program>>,
    /// Somebody has it whom we cannot see.
    hidden: bool,
    /// The name in its TLS greeting, or the one last asked for before it.
    host: Option<Arc<str>>,
    /// This machine began it.
    ours: bool,
    /// How often the answer was that nobody here has it.
    refused: u8,
    /// Not in the book yet.
    waiting: Sum,
    /// Of that, what came in this tick.
    lately: Sum,
    born: u64,
    used: u64,
    ask_at: u64,
}

struct Entry {
    program: Option<Arc<Program>>,
    host: Host,
    u: HostUse,
    lately: Sum,
}

/// A program that talked to some far end, and when it was last found there.
type Known = (Arc<Program>, u64);

/// What went through a VPN, to be taken off the VPN itself.
struct Debt {
    sum: Sum,
    since: u64,
}

/// Sorts packets into connections and those to programs. Does no I/O. Time is
/// counted in ticks.
#[derive(Default)]
struct Counter {
    now: u64,
    links: HashMap<i32, Link>,
    /// The addresses of this machine.
    here: HashSet<IpAddr>,
    /// netpulse itself.
    own: Option<Arc<Program>>,
    flows: HashMap<Key, Flow>,
    /// Connections whose program nobody has been asked for yet.
    new: Vec<Key>,
    names: Names,
    inside: Inside,
    /// Which connection a packet in pieces belongs to.
    pieces: HashMap<(IpAddr, IpAddr, u32), (Key, u64)>,
    /// Who talked to a far end lately, by protocol and far end.
    known: HashMap<(u8, End), Vec<Known>>,
    /// The programs that run VPNs, by link.
    tunnels: HashMap<i32, Arc<Program>>,
    debts: HashMap<String, Debt>,
    /// Bytes of the VPNs themselves, oldest first. They wait a little, because
    /// what is to be taken off may still wait for the name of a program.
    held: VecDeque<(u64, Entry)>,
    /// What there was no room for.
    spilled: Sum,
    /// No room could be made in this tick.
    crowded: Option<u64>,
}

impl Counter {
    /// Uses these links from now on. Gives those to capture from, and asks who
    /// runs a VPN: until that is known, its traffic is the VPN's.
    fn use_links(&mut self, links: Vec<Link>) -> (Vec<Link>, Vec<Ask>) {
        self.tunnels
            .retain(|i, _| links.iter().any(|l| l.index == *i));
        let known = |l: &Link| match l.role {
            Role::Tunnel { .. } => self.tunnels.contains_key(&l.index),
            _ => true,
        };
        let (take, unknown): (Vec<_>, Vec<_>) = links.into_iter().partition(known);
        let asks = unknown.into_iter().filter_map(|l| match l.role {
            Role::Tunnel { wireguard } => Some(Ask::Tunnel {
                link: l.index,
                name: l.name,
                wireguard,
            }),
            _ => None,
        });
        self.links = take.iter().map(|l| (l.index, l.clone())).collect();
        (take, asks.collect())
    }

    fn packet(&mut self, f: &Frame) {
        let Some(link) = self.links.get(&f.link) else {
            return;
        };
        let Some(mut p) = capture::parse(f, link) else {
            return;
        };
        let passes_by = match link.role {
            Role::Inside => true,
            Role::Side => !p.to_all && !self.is_here(p.key.local.0),
            _ => false,
        };
        if passes_by {
            // From here the container is the far end.
            self.see_inside(&Key {
                local: p.key.remote,
                remote: p.key.local,
                ..p.key
            });
            return;
        }
        let index = link.index;
        if let Some(piece) = p.piece {
            self.join(&mut p.key, piece);
        }
        if matches!(p.key.proto, ICMP | ICMPV6) && own::is_ping(p.payload) {
            p.key.local.1 = OWN_PING;
        }
        let key = p.key;
        let mut host = None;
        if !p.payload.is_empty() {
            match (key.proto, key.remote.1, p.outgoing) {
                (UDP, 53, true) => self.names.question(&key, p.payload, self.now),
                (UDP, 53, false) => self.names.answer(&key, p.payload, self.now),
                (TCP, 443, true) => host = self.names.greeting(&key, p.seq, p.payload, self.now),
                _ => {}
            }
        }
        let bytes = if p.outgoing {
            Sum(0, p.bytes)
        } else {
            Sum(p.bytes, 0)
        };
        let now = self.now;
        if !self.has_room(&key) {
            self.spilled.add(bytes);
            return;
        }
        let (new, known) = (&mut self.new, &self.known);
        let flow = self.flows.entry(key).or_insert_with(|| {
            if matches!(key.proto, TCP | UDP) {
                new.push(key);
            }
            // Programs that make many short connections make them one after the
            // other, so the one that was found there just now is a good guess.
            let last = known.get(&(key.proto, key.remote)).and_then(|k| k.last());
            Flow {
                likely: last.filter(|(_, t)| now - t <= 1).map(|(p, _)| p.clone()),
                ..Flow::new(index, p.outgoing, now)
            }
        });
        if flow.host.is_none() && flow.waiting == Sum::default() {
            // The name it was opened with: later, the address may go by another.
            flow.host = self.names.of(key.remote.0).cloned();
        }
        flow.waiting.add(bytes);
        flow.lately.add(bytes);
        flow.used = now;
        flow.link = index;
        if host.is_some() {
            flow.host = host;
        }
    }

    /// Whether this is an address of this machine. A link-local one is never that
    /// of somebody whose packets only pass by.
    fn is_here(&self, ip: IpAddr) -> bool {
        let link_local = matches!(ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
        link_local || self.here.contains(&ip)
    }

    /// Whether there is room for this connection. If need be, those give way that
    /// the other side began and nobody here has, then others without a program,
    /// then those that have been silent.
    fn has_room(&mut self, key: &Key) -> bool {
        if self.flows.len() < MOST_FLOWS || self.flows.contains_key(key) {
            return true;
        }
        if self.crowded == Some(self.now) {
            return false;
        }
        let (now, spilled) = (self.now, &mut self.spilled);
        let worth: [&dyn Fn(&Flow) -> bool; 3] = [
            &|f| f.ours || f.program.is_some(),
            &|f| f.program.is_some(),
            &|f| now - f.used < 2,
        ];
        for keep in worth {
            if self.flows.len() > MOST_FLOWS * 3 / 4 {
                self.flows.retain(|_, f| {
                    let keep = keep(f);
                    if !keep {
                        spilled.add(f.waiting);
                    }
                    keep
                });
            }
        }
        // This looks at all of them, so not for each packet.
        if self.flows.len() > MOST_FLOWS * 7 / 8 {
            self.crowded = Some(now);
        }
        self.flows.len() < MOST_FLOWS
    }

    /// Only the first piece of a packet has the ports.
    fn join(&mut self, key: &mut Key, piece: capture::Piece) {
        let id = (key.local.0, key.remote.0, piece.id);
        if piece.first {
            if self.pieces.len() >= MOST_PIECES {
                self.pieces.clear();
            }
            self.pieces.insert(id, (*key, self.now));
        } else if let Some((first, _)) = self.pieces.get(&id) {
            if first.proto == key.proto {
                *key = *first;
            }
        }
    }

    fn see_inside(&mut self, key: &Key) {
        if !matches!(key.proto, TCP | UDP) {
            return;
        }
        if self.inside.len() >= MOST_INSIDE {
            self.inside.clear();
        }
        let ends = self.inside.entry((key.proto, key.remote)).or_default();
        match ends.iter_mut().find(|(e, _)| *e == key.local) {
            Some((_, t)) => *t = self.now,
            None => {
                if ends.len() >= 64 {
                    ends.remove(0);
                }
                ends.push((key.local, self.now));
            }
        }
    }

    fn ask(&self, key: &Key, link: i32, ours: bool) -> Ask {
        Ask::Socket {
            key: *key,
            link,
            inside: inside_end(&self.inside, key, ours),
        }
    }

    /// Questions about connections that are new.
    fn questions(&mut self) -> Vec<Ask> {
        let new = std::mem::take(&mut self.new);
        let open = |k: &Key| self.flows.get(k).filter(|f| f.program.is_none());
        let open = new.iter().filter_map(|k| Some((*k, open(k)?)));
        self.ask_all(open.map(|(k, f)| (k, f.link, f.ours)).collect())
    }

    /// Our own connections first, and not too many of the others: somebody may be
    /// flooding us.
    fn ask_all(&self, about: Vec<(Key, i32, bool)>) -> Vec<Ask> {
        let (ours, theirs): (Vec<_>, Vec<_>) = about.into_iter().partition(|a| a.2);
        let all = ours.into_iter().chain(theirs.into_iter().take(MOST_ASKED));
        all.map(|(k, link, ours)| self.ask(&k, link, ours))
            .collect()
    }

    fn answer(&mut self, a: Answer) {
        let (key, found) = match a {
            Answer::Tunnel(link, program) => {
                self.tunnels.insert(link, program);
                return;
            }
            Answer::Own(program) => {
                self.own = Some(program);
                return;
            }
            Answer::Socket(key, found) => (key, found),
        };
        let program = match found {
            Found::Program(p) => p,
            Found::Unclear => {
                // It is there, but we may not see whose it is. Then a guess would
                // be wrong as often as not.
                if let Some(f) = self.flows.get_mut(&key) {
                    f.hidden = true;
                }
                return;
            }
            Found::Nobody => {
                if let Some(f) = self.flows.get_mut(&key) {
                    f.refused = f.refused.saturating_add(1);
                }
                return;
            }
        };
        let now = self.now;
        if !self.has_room(&key) {
            return;
        }
        // The answer can be here before the packet: only beginnings are looked
        // up without being asked for.
        let flow = self
            .flows
            .entry(key)
            .or_insert_with(|| Flow::new(0, true, now));
        flow.program = Some(program.clone());
        if flow.ours {
            if self.known.len() >= MOST_KNOWN {
                self.known.clear();
            }
            let far = self.known.entry((key.proto, key.remote)).or_default();
            far.retain(|(p, _)| p.name != program.name);
            if far.len() >= 8 {
                far.remove(0);
            }
            far.push((program, now));
        }
    }

    /// The end of a tick: what goes into the book, and whom to ask for again.
    /// `last`: nothing comes after this.
    fn settle(&mut self, last: bool) -> (Vec<Entry>, Vec<Ask>) {
        let now = self.now;
        let mut entries = Vec::new();
        let mut inner = Vec::new();
        let mut again = Vec::new();
        self.flows.retain(|key, f| {
            if f.waiting == Sum::default() {
                let lasts = f.program.as_ref().map_or(FORGET_NAMELESS, |_| FORGET);
                return now - f.used < lasts;
            }
            let lately = std::mem::take(&mut f.lately);
            if matches!(key.proto, ICMP | ICMPV6) && key.local.1 == OWN_PING {
                f.program.clone_from(&self.own);
            }
            let nameless = f.program.is_none() && matches!(key.proto, TCP | UDP);
            // Asked twice, because a container shows up a moment later.
            let refused = !f.ours && f.refused >= 2;
            if nameless && !refused && now - f.born < PATIENCE && !last {
                again.push((*key, f.link, f.ours));
                return true;
            }
            if nameless && now >= f.ask_at {
                if !refused {
                    again.push((*key, f.link, f.ours));
                }
                f.ask_at = now + ASK_AGAIN;
            }
            // Gone before anybody could look. If one program alone talks to
            // that far end, it is most likely that one.
            let only = || match &self.known.get(&(key.proto, key.remote))?[..] {
                [(p, _)] => Some(p.clone()),
                _ => None,
            };
            // A container's is no program's of ours.
            let inside = inside_end(&self.inside, key, f.ours).is_some();
            let guess = || {
                let p = f.likely.clone().or_else(only);
                p.filter(|_| f.ours && !f.hidden && !inside)
            };
            let name = f.host.as_ref().or_else(|| self.names.of(key.remote.0));
            let entry = Entry {
                program: f.program.clone().or_else(guess),
                host: name.map_or(Host::Ip(key.remote.0), |n| Host::Name(n.clone())),
                u: HostUse {
                    ip: key.remote.0,
                    sum: std::mem::take(&mut f.waiting),
                },
                lately,
            };
            match self.tunnels.get(&f.link) {
                Some(vpn) => inner.push((vpn.name.clone(), entry)),
                None => entries.push(entry),
            }
            true
        });
        let (vpns, mut entries): (Vec<_>, Vec<_>) = entries.into_iter().partition(|e| {
            let name = |p: &Arc<Program>| self.tunnels.values().any(|t| t.name == p.name);
            e.program.as_ref().is_some_and(name)
        });
        self.held.extend(vpns.into_iter().map(|e| (now, e)));
        self.pay(&inner);
        let wait = if last { 0 } else { PATIENCE + 1 };
        while self.held.front().is_some_and(|(t, _)| now - t >= wait) {
            entries.extend(self.held.pop_front().map(|(_, e)| e));
        }
        entries.extend(inner.into_iter().map(|(_, e)| e));
        if self.spilled != Sum::default() {
            entries.push(Entry {
                program: None,
                host: Host::Name("other".into()),
                u: HostUse {
                    ip: Ipv4Addr::UNSPECIFIED.into(),
                    sum: std::mem::take(&mut self.spilled),
                },
                lately: Sum::default(),
            });
        }
        let asks = self.ask_all(again);
        (entries, asks)
    }

    /// Takes what went through a VPN off the VPN itself.
    fn pay(&mut self, inner: &[(String, Entry)]) {
        let now = self.now;
        for (vpn, e) in inner {
            let debt = self.debts.entry(vpn.clone()).or_insert(Debt {
                sum: Sum::default(),
                since: now,
            });
            debt.sum.add(e.u.sum);
        }
        for (_, e) in &mut self.held {
            let name = e.program.as_ref().map_or("", |p| &p.name);
            if let Some(debt) = self.debts.get_mut(name) {
                let off = Sum(e.u.sum.0.min(debt.sum.0), e.u.sum.1.min(debt.sum.1));
                for s in [&mut debt.sum, &mut e.u.sum] {
                    *s = Sum(s.0 - off.0, s.1 - off.1);
                }
                e.lately = Sum(e.lately.0.min(e.u.sum.0), e.lately.1.min(e.u.sum.1));
                if off != Sum::default() {
                    debt.since = now;
                }
            }
        }
        self.debts
            .retain(|_, d| d.sum != Sum::default() && now - d.since < DEBT_LASTS);
    }

    /// Forgets what is old. For now and then.
    fn tidy(&mut self) {
        let now = self.now;
        self.names.tidy(now);
        self.known.retain(|_, k| {
            k.retain(|(_, t)| now - *t < REMEMBER);
            !k.is_empty()
        });
        self.pieces.retain(|_, (_, t)| now - *t < 5);
        self.inside.retain(|_, ends| {
            ends.retain(|(_, t)| now - *t < FORGET);
            !ends.is_empty()
        });
    }
}

/// Our ends of connections as seen inside, by protocol and far end, and when.
type Inside = HashMap<(u8, End), Vec<(End, u64)>>;

/// Our end of this connection as seen inside. Going out it nearly always has the
/// same port there. Coming in, through a published port, it may have another;
/// then only a single candidate will do.
fn inside_end(inside: &Inside, key: &Key, ours: bool) -> Option<End> {
    let ends = inside.get(&(key.proto, key.remote))?;
    let same_port = ends.iter().rev().find(|(e, _)| e.1 == key.local.1);
    match (same_port, &ends[..]) {
        (Some((e, _)), _) => Some(*e),
        (None, [(e, _)]) if !ours => Some(*e),
        _ => None,
    }
}

impl Flow {
    fn new(link: i32, ours: bool, now: u64) -> Flow {
        Flow {
            link,
            program: None,
            likely: None,
            hidden: false,
            host: None,
            ours,
            refused: 0,
            waiting: Sum::default(),
            lately: Sum::default(),
            born: now,
            used: now,
            ask_at: 0,
        }
    }
}

// ------------------------------------------------------------- running ----

/// The speed of a program in the last tick, in bytes per second.
struct Speed {
    rate: (f64, f64),
    /// Ticks since its last packet.
    silent: u64,
}

#[derive(Default)]
struct Live {
    speeds: HashMap<Option<String>, Speed>,
    sight: Option<Sight>,
    /// Packets the kernel dropped since the start, and their share in the last
    /// minute.
    dropped: u64,
    share: f64,
    /// Networks around this machine that do not look private.
    around: Vec<(u128, u8)>,
}

struct Remembered {
    view: Arc<View>,
    until: Instant,
    today: Day,
}

pub struct Programs {
    book: Mutex<Book>,
    saving: Mutex<()>,
    /// The last answer for each window. Locked while one is worked out, because
    /// that can take much memory.
    views: Mutex<HashMap<Window, Remembered>>,
    live: Mutex<Live>,
    /// Why there is nothing to count.
    problem: Option<String>,
    geo: Arc<Geo>,
    reverse: Reverse,
    /// Sockets with and without a process that we can see.
    hits: AtomicU64,
    misses: AtomicU64,
    /// Written to, it ends the counting; then the second one gets a message.
    stop: Mutex<Option<(UnixStream, Receiver<()>)>>,
    /// Interfaces that were asked for.
    named: Vec<String>,
}

/// What the counting thread works with.
struct Works {
    ring: Ring,
    starts: Arc<Starts>,
    asks: SyncSender<Ask>,
    wake: UnixStream,
    answers: Receiver<Answer>,
    stop: UnixStream,
    stopped: SyncSender<()>,
}

impl Programs {
    /// Starts counting. After this the calling thread and all it starts can no
    /// longer look into other processes.
    pub fn start(state_dir: Option<&Path>, geo: Arc<Geo>, named: Vec<String>) -> Arc<Programs> {
        few_pools();
        let links = capture::links(&named);
        let opened = Ring::open(&links).and_then(|r| Ok((r, Starts::open(&links)?)));
        let pair = UnixStream::pair().and_then(|a| Ok((a, UnixStream::pair()?)));
        let (reverse, jobs) = Reverse::new();
        let country = |ip| geo.lookup(ip).and_then(|p| p.country);
        let book = Book::load(state_dir, local_day(now_secs()), &country);
        give_back();
        let mut me = Programs {
            book: Mutex::new(book),
            saving: Mutex::new(()),
            views: Mutex::default(),
            live: Mutex::default(),
            problem: None,
            geo,
            reverse,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            stop: Mutex::new(None),
            named,
        };
        let ready = opened.and_then(|o| Ok((o, pair?)));
        let ((ring, starts), ((wake, woken), (stop, stopping))) = match ready {
            Ok(r) => r,
            Err(e) => {
                let why = match e.kind() {
                    io::ErrorKind::PermissionDenied => {
                        "netpulse may not see packets. It needs CAP_NET_RAW.".into()
                    }
                    _ => format!("netpulse cannot see packets: {e}."),
                };
                log!("netpulse: no traffic per program: {why}");
                me.problem = Some(why);
                drop_rights();
                let me = Arc::new(me);
                me.start_resolvers(jobs);
                return me;
            }
        };
        let (asks, asked) = sync_channel(8192);
        let (tell, answers) = sync_channel(8192);
        let (stopped, end) = sync_channel(1);
        me.stop = Mutex::new(Some((stop, end)));
        let me = Arc::new(me);
        let starts = Arc::new(starts);
        for s in [&wake, &woken, &stopping] {
            // Between threads of one program there is nothing that could fail.
            let _ = s.set_nonblocking(true);
        }

        // The only thread that keeps its rights.
        let (p, s) = (me.clone(), starts.clone());
        spawn_critical("owners", move || p.find_owners(&s, woken, &asked, &tell));
        drop_rights();

        let works = Works {
            ring,
            starts,
            asks,
            wake,
            answers,
            stop: stopping,
            stopped,
        };
        let p = me.clone();
        spawn_critical("programs", move || p.count(works));
        let p = me.clone();
        spawn_critical("programs-save", move || loop {
            thread::sleep(SAVE_EVERY);
            if let Err(e) = p.save() {
                log!("netpulse: could not save the traffic of programs: {e}");
            }
        });
        me.start_resolvers(jobs);
        me
    }

    fn start_resolvers(self: &Arc<Self>, jobs: Receiver<IpAddr>) {
        let jobs = Arc::new(Mutex::new(jobs));
        for _ in 0..RESOLVERS {
            let (p, jobs) = (self.clone(), jobs.clone());
            let _ = thread::Builder::new()
                .name("names".into())
                .spawn(move || p.reverse.run(&jobs));
        }
    }

    /// Finds programs, for new connections at once and for others when asked.
    fn find_owners(
        &self,
        starts: &Starts,
        mut woken: UnixStream,
        asked: &Receiver<Ask>,
        tell: &SyncSender<Answer>,
    ) {
        const AT_ONCE: usize = 512;
        let mut owners = Owners::new();
        lock(&self.live).sight = Some(owners.sight);
        let own = owners.own();
        if let Some(p) = &own {
            let _ = tell.try_send(Answer::Own(p.clone()));
        }
        // Only the two ends matter here, so any link will do.
        let link = Link {
            index: 0,
            name: String::new(),
            mtu: 1500,
            role: Role::Card,
            bridged: false,
        };
        loop {
            let idle = owners.unfinished().unwrap_or(Duration::from_secs(60));
            capture::wait(&[starts.as_raw_fd(), woken.as_raw_fd()], idle);
            while woken.read(&mut [0; 64]).is_ok_and(|n| n > 0) {}
            let mut asks = Vec::new();
            while asks.len() < AT_ONCE {
                let key = |f: Frame| capture::parse(&f, &link).map(|p| (p.key, f.link));
                match starts.next(key) {
                    Some(Some((key, link))) => asks.push(Ask::Socket {
                        key,
                        link,
                        inside: None,
                    }),
                    Some(None) => {}
                    None => break,
                }
            }
            asks.extend(asked.try_iter().take(AT_ONCE));
            // Checking ports makes thousands of connections. These are known.
            let mut answers = Vec::new();
            if let Some(own) = &own {
                asks.retain(|a| match a {
                    Ask::Socket { key, .. } if own::is_check(key.local, key.remote) => {
                        answers.push(Answer::Socket(*key, Found::Program(own.clone())));
                        false
                    }
                    _ => true,
                });
            }
            if !asks.is_empty() {
                answers.extend(owners.resolve(asks));
            } else if owners.unfinished().is_some_and(|t| t.is_zero()) {
                answers.extend(owners.finish());
            }
            for a in answers {
                match &a {
                    Answer::Socket(_, Found::Program(_)) => {
                        self.hits.fetch_add(1, Ordering::Relaxed);
                    }
                    Answer::Socket(_, Found::Unclear) => {
                        self.misses.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                // If it is full, the question comes again.
                let _ = tell.try_send(a);
            }
        }
    }

    fn count(&self, mut w: Works) {
        let mut c = Counter {
            own: Some(Arc::new(Program {
                name: "netpulse".into(),
                path: None,
            })),
            ..Counter::default()
        };
        let mut links = Vec::new();
        let mut names = Vec::new();
        let mut last = Instant::now();
        let mut clock = (now_secs(), boottime());
        let mut minute = w.ring.counted;
        for a in self.look_at_links(&w, &mut c, &mut links) {
            let _ = w.asks.try_send(a);
        }
        let _ = w.wake.write(&[1]);
        loop {
            let left = (last + TICK).saturating_duration_since(Instant::now());
            w.ring.read(left, w.stop.as_raw_fd(), |f| c.packet(&f));
            w.answers.try_iter().for_each(|a| c.answer(a));
            let mut asks = c.questions();

            if w.stop.read(&mut [0]).is_ok() {
                // The last packets are still in a block that is not full.
                thread::sleep(Duration::from_millis(150));
                let read = |r: &mut Ring, c: &mut Counter| {
                    r.read(Duration::ZERO, w.stop.as_raw_fd(), |f| c.packet(&f));
                };
                read(&mut w.ring, &mut c);
                w.answers.try_iter().for_each(|a| c.answer(a));
                self.enter(&mut c, last.elapsed(), &mut clock, true);
                let _ = w.stopped.try_send(());
                // The program ends any moment now.
                loop {
                    thread::park();
                }
            }

            let passed = last.elapsed();
            if passed >= TICK {
                last = Instant::now();
                asks.extend(self.enter(&mut c, passed, &mut clock, false));
                c.now += 1;
                w.ring.count();
                lock(&self.live).dropped = w.ring.counted.1;
                if c.now % 60 == 1 {
                    let (seen, dropped) = w.ring.counted;
                    let of = |a: u64, b: u64| (a - b) as f64;
                    let share = of(dropped, minute.1) / of(seen, minute.0).max(1.0);
                    minute = w.ring.counted;
                    lock(&self.live).share = share;
                    self.tidy(&mut c);
                }
                // At once if one is new, as with every Compose project. The rest,
                // such as another MTU, can wait.
                let there = capture::link_names();
                if there != names || c.now % 5 == 1 {
                    names = there;
                    asks.extend(self.look_at_links(&w, &mut c, &mut links));
                }
            }
            if !asks.is_empty() {
                for a in asks {
                    // If it is full, the question comes again.
                    let _ = w.asks.try_send(a);
                }
                let _ = w.wake.write(&[1]);
            }
        }
    }

    /// Follows interfaces that come and go.
    fn look_at_links(&self, w: &Works, c: &mut Counter, now: &mut Vec<Link>) -> Vec<Ask> {
        let (links, asks) = c.use_links(capture::links(&self.named));
        c.here = addresses("self").into_iter().collect();
        if links != *now {
            // Tunnels are left out here: their connections begin on the card too,
            // and what is inside begins as seldom as outside.
            let done = w.ring.watch(&links).and_then(|()| {
                let outside: Vec<Link> = links
                    .iter()
                    .filter(|l| l.role != Role::Inside)
                    .cloned()
                    .collect();
                w.starts.watch(&outside)
            });
            if let Err(e) = done {
                log!("netpulse: cannot choose the interfaces to count: {e}");
            }
            *now = links;
        }
        asks
    }

    /// Writes a tick into the book.
    fn enter(
        &self,
        c: &mut Counter,
        passed: Duration,
        clock: &mut (u64, f64),
        last: bool,
    ) -> Vec<Ask> {
        let (now, up) = (now_secs(), boottime());
        // The clock and the time since the start should move alike.
        let off = now as i64 - clock.0 as i64 - (up - clock.1).round() as i64;
        *clock = (now, up);
        let jump = Some(off).filter(|o| o.unsigned_abs() > 60);

        let (entries, asks) = c.settle(last);
        let country = |ip| self.country(ip);
        let mut moved: HashMap<Option<String>, Sum> = HashMap::new();
        {
            let mut book = lock(&self.book);
            book.turn_to(local_day(now), jump);
            for e in entries {
                if e.u.sum != Sum::default() {
                    let name = e.program.as_ref().map(|p| p.name.clone());
                    moved.entry(name).or_default().add(e.lately);
                    book.enter(e.program.as_deref(), e.host, e.u, now, &country);
                }
            }
        }
        let mut live = lock(&self.live);
        live.speeds.retain(|_, s| {
            s.silent += 1;
            s.rate = (0.0, 0.0);
            s.silent <= ACTIVE
        });
        let secs = passed.as_secs_f64().max(0.1);
        for (name, s) in moved {
            let rate = (s.0 as f64 / secs, s.1 as f64 / secs);
            live.speeds.insert(name, Speed { rate, silent: 0 });
        }
        asks
    }

    fn tidy(&self, c: &mut Counter) {
        c.tidy();
        own::tidy();
        lock(&self.book).tidy(|ip| c.names.of(ip).cloned());
        lock(&self.live).around = networks_around();
    }

    fn country(&self, ip: IpAddr) -> Option<String> {
        self.geo.lookup(ip).and_then(|p| p.country)
    }

    pub fn save(&self) -> io::Result<()> {
        let _one_writer = lock(&self.saving);
        let saved = book::save(|f| f(&mut lock(&self.book)), &|ip| self.country(ip));
        give_back();
        saved
    }

    /// Enters what is still on its way and saves. For the end of the program.
    pub fn finish(&self) -> io::Result<()> {
        if let Some((mut stop, stopped)) = lock(&self.stop).take() {
            if stop.write_all(&[1]).is_ok() {
                let _ = stopped.recv_timeout(Duration::from_secs(2));
            }
        }
        self.save()
    }
}

// -------------------------------------------------------------- memory ----

/// The allocator of glibc has a pool for almost every thread, and each keeps the
/// room it once needed. With a long history that is too much, so there are two.
/// Before the first thread starts.
fn few_pools() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only changes how the allocator behaves from now on.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

/// Gives memory that is no longer used back to the system.
fn give_back() {
    #[cfg(target_env = "gnu")]
    // SAFETY: only touches memory that nobody uses.
    unsafe {
        libc::malloc_trim(0);
    }
}

// ------------------------------------------------------------- reverse ----

/// Reverse lookups for addresses that a page shows and nobody asked for by
/// name. Nothing is looked up while nobody looks.
struct Reverse {
    /// `None` also while the lookup runs.
    names: Mutex<HashMap<IpAddr, (Option<String>, Instant)>>,
    jobs: SyncSender<IpAddr>,
}

impl Reverse {
    fn new() -> (Reverse, Receiver<IpAddr>) {
        let (jobs, rx) = sync_channel(256);
        let names = Mutex::default();
        (Reverse { names, jobs }, rx)
    }

    fn name(&self, ip: IpAddr) -> Option<String> {
        if ip.is_multicast() || ip.is_unspecified() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
            return None;
        }
        let mut names = lock(&self.names);
        if let Some((name, t)) = names.get(&ip) {
            if t.elapsed() < REVERSE_LASTS {
                return name.clone();
            }
        }
        if self.jobs.try_send(ip).is_ok() {
            if names.len() >= MOST_REVERSE {
                names.clear();
            }
            names.insert(ip, (None, Instant::now()));
        }
        None
    }

    fn run(&self, jobs: &Mutex<Receiver<IpAddr>>) {
        loop {
            let job = lock(jobs).recv();
            let Ok(ip) = job else {
                return;
            };
            if let Some(name) = confirmed_name(ip) {
                lock(&self.names).insert(ip, (Some(name), Instant::now()));
            }
        }
    }
}

// -------------------------------------------------------------- output ----

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Window {
    Today,
    Week,
    Month,
    All,
}

impl Window {
    pub fn parse(s: &str) -> Option<Window> {
        Some(match s {
            "today" => Window::Today,
            "week" => Window::Week,
            "month" => Window::Month,
            "all" => Window::All,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Window::Today => "today",
            Window::Week => "week",
            Window::Month => "month",
            Window::All => "all",
        }
    }

    /// Days before today that belong to it.
    fn days(self) -> Option<i32> {
        match self {
            Window::Today => Some(0),
            Window::Week => Some(6),
            Window::Month => Some(29),
            Window::All => None,
        }
    }
}

#[derive(Serialize)]
struct Snapshot {
    on: bool,
    why: Option<String>,
    since: Option<u64>,
    window: &'static str,
    /// Packets the kernel had no room for since netpulse started.
    dropped: u64,
    programs: Vec<ProgramOut>,
    hosts: Vec<HostOut>,
    countries: Vec<CountryOut>,
    geo: geo::Status,
}

#[derive(Serialize)]
struct ProgramOut {
    name: Option<String>,
    path: Option<String>,
    r#in: u64,
    out: u64,
    rate_in: u64,
    rate_out: u64,
    active: bool,
    hosts: Vec<HostOut>,
    host_count: usize,
    /// There may have been more: of older days only the biggest are kept.
    host_count_more: bool,
}

#[derive(Serialize)]
struct HostOut {
    ip: IpAddr,
    name: Option<String>,
    owner: Option<String>,
    country: Option<String>,
    r#in: u64,
    out: u64,
    local: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    programs: Option<Vec<String>>,
}

#[derive(Serialize)]
struct CountryOut {
    country: String,
    r#in: u64,
    out: u64,
}

/// The answer when `--no-programs` was given.
pub fn turned_off(window: Window, geo: &Geo) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&Snapshot {
        on: false,
        why: Some("Turned off with --no-programs.".into()),
        since: None,
        window: window.name(),
        dropped: 0,
        programs: Vec::new(),
        hosts: Vec::new(),
        countries: Vec::new(),
        geo: geo.status(),
    })
}

impl Programs {
    fn why(&self) -> Option<String> {
        if self.problem.is_some() {
            return self.problem.clone();
        }
        let live = lock(&self.live);
        let count = |n: &AtomicU64| n.load(Ordering::Relaxed);
        match live.sight {
            Some(Sight::Own) => Some(
                "Programs of other users show up by service or app, or without a name. To see \
                 all, netpulse needs CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH."
                    .into(),
            ),
            Some(Sight::Container) if count(&self.misses) > count(&self.hits) => Some(
                "netpulse cannot see programs outside its container. Start it with pid: host."
                    .into(),
            ),
            _ if live.share > 0.001 => Some(format!(
                "Too little is counted: {:.1}% of the packets were missed in the last minute.",
                live.share * 100.0
            )),
            _ => None,
        }
    }

    /// Adding up a long history is work, so its result is kept for a while: a page
    /// asks every two seconds.
    fn view(&self, window: Window) -> Arc<View> {
        let mut views = lock(&self.views);
        let began = Instant::now();
        let today = local_day(now_secs());
        if let Some(r) = views.get(&window) {
            if began < r.until && r.today == today {
                return r.view.clone();
            }
        }
        views.remove(&window);
        let parts = lock(&self.book).parts(window.days().map(|n| today - n));
        let view = parts.view(HOSTS_EACH, HOSTS_LISTED, &|ip| self.country(ip));
        drop(parts);
        let took = began.elapsed();
        if took > Duration::from_millis(50) {
            give_back();
        }
        let view = Arc::new(view);
        let r = Remembered {
            view: view.clone(),
            until: Instant::now() + took * VIEW_SHARE,
            today,
        };
        views.insert(window, r);
        view
    }

    pub fn snapshot(&self, window: Window) -> serde_json::Result<Vec<u8>> {
        let view = self.view(window);
        let since = lock(&self.book).first();
        let why = self.why();
        let around = lock(&self.live).around.clone();
        // One row for each name and address: a looked-up name does not count if
        // the same one was asked for as well.
        let asked = view.hosts.iter().map(|(h, u, _)| (h, u));
        let asked = asked.chain(view.programs.iter().flat_map(|p| {
            let hosts = p.hosts.iter();
            hosts.map(|(h, u)| (h, u))
        }));
        let asked: HashSet<(&str, IpAddr)> =
            asked.filter_map(|(h, u)| Some((h.name()?, u.ip))).collect();
        let host = |h: &Host, u: &HostUse, programs: Option<Vec<String>>| {
            let place = self.geo.lookup(u.ip);
            HostOut {
                ip: u.ip,
                name: h.name().map(str::to_string).or_else(|| {
                    self.reverse
                        .name(u.ip)
                        .filter(|n| !asked.contains(&(n.as_str(), u.ip)))
                }),
                owner: place.as_ref().and_then(|p| p.owner.clone()),
                country: place.and_then(|p| p.country),
                r#in: u.sum.0,
                out: u.sum.1,
                local: is_local(u.ip, &around),
                programs,
            }
        };

        let mut countries: Vec<CountryOut> = view
            .countries
            .iter()
            .map(|(country, s)| CountryOut {
                country: country.clone(),
                r#in: s.0,
                out: s.1,
            })
            .collect();
        countries.sort_by_key(|c| std::cmp::Reverse(c.r#in.saturating_add(c.out)));

        let mut programs: Vec<ProgramOut> = Vec::with_capacity(view.programs.len());
        for p in &view.programs {
            let hosts = p.hosts.iter().map(|(h, u)| host(h, u, None)).collect();
            programs.push(ProgramOut {
                name: p.name.clone(),
                path: p.path.clone(),
                r#in: p.sum.0,
                out: p.sum.1,
                rate_in: 0,
                rate_out: 0,
                active: false,
                hosts,
                host_count: p.host_count,
                host_count_more: p.more,
            });
        }
        let live = lock(&self.live);
        for p in &mut programs {
            if let Some(s) = live.speeds.get(&p.name) {
                (p.rate_in, p.rate_out) = (s.rate.0.round() as u64, s.rate.1.round() as u64);
                p.active = true;
            }
        }
        let dropped = live.dropped;
        drop(live);
        let hosts = view.hosts.iter();
        serde_json::to_vec(&Snapshot {
            on: self.problem.is_none(),
            why,
            since,
            window: window.name(),
            dropped,
            programs,
            hosts: hosts
                .map(|(h, u, by)| host(h, u, Some(by.clone())))
                .collect(),
            countries,
            geo: self.geo.status(),
        })
    }
}

/// True for an address in our own network, or one that is no single machine.
fn is_local(ip: IpAddr, around: &[(u128, u8)]) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_private()
                || ip.is_link_local()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_unspecified()
                // Shared by a provider's customers and by some VPNs.
                || (ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64)
        }
        IpAddr::V6(v6) => {
            let n = u128::from(v6);
            let near = |(net, len): &(u128, u8)| (n ^ net) >> (128 - u32::from(*len)) == 0;
            v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || around.iter().any(near)
        }
    }
}

/// IPv6 networks this machine is in. Their addresses look like any other.
fn networks_around() -> Vec<(u128, u8)> {
    parse_networks(&fs::read_to_string("/proc/net/if_inet6").unwrap_or_default())
}

fn parse_networks(text: &str) -> Vec<(u128, u8)> {
    let line = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let ip = u128::from_str_radix(f.first()?, 16).ok()?;
        let len = u8::from_str_radix(f.get(2)?, 16).ok()?;
        let global = !Ipv6Addr::from(ip).is_unicast_link_local();
        (global && (16..=128).contains(&len)).then_some((ip, len))
    };
    text.lines().filter_map(line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(proto: u8, port: u16, remote: &str, rport: u16) -> Key {
        Key {
            proto,
            local: ("10.0.0.2".parse().unwrap(), port),
            remote: (remote.parse().unwrap(), rport),
        }
    }

    fn program(name: &str) -> Arc<Program> {
        Arc::new(Program {
            name: name.into(),
            path: None,
        })
    }

    fn found(key: Key, name: &str) -> Answer {
        Answer::Socket(key, Found::Program(program(name)))
    }

    impl Counter {
        /// As if a packet had been read.
        fn moves(&mut self, link: i32, key: Key, i: u64, o: u64) {
            let now = self.now;
            let f = self
                .flows
                .entry(key)
                .or_insert_with(|| Flow::new(link, o > 0, now));
            f.waiting.add(Sum(i, o));
            f.lately.add(Sum(i, o));
            f.used = now;
        }

        fn tick(&mut self) -> Vec<(String, u64, u64)> {
            let (e, _) = self.settle(false);
            self.now += 1;
            let mut out: Vec<_> = e
                .iter()
                .filter(|e| e.u.sum != Sum::default())
                .map(|e| {
                    let name = e.program.as_ref().map_or("?", |p| &p.name);
                    (name.to_string(), e.u.sum.0, e.u.sum.1)
                })
                .collect();
            out.sort();
            out
        }
    }

    fn one(name: &str, i: u64, o: u64) -> (String, u64, u64) {
        (name.into(), i, o)
    }

    #[test]
    fn bytes_wait_for_a_name_but_not_for_ever() {
        let mut c = Counter::default();
        let (a, b) = (key(TCP, 1, "1.1.1.1", 80), key(TCP, 2, "2.2.2.2", 80));
        c.moves(2, a, 10, 1);
        c.moves(2, b, 20, 2);
        assert_eq!(c.tick(), []);
        c.answer(found(a, "curl"));
        c.moves(2, a, 5, 0);
        assert_eq!(c.tick(), [one("curl", 15, 1)]);
        assert_eq!(c.tick(), []);
        assert_eq!(c.tick(), [one("?", 20, 2)]);
        // Nobody is asked all the time, but now and then.
        c.moves(2, b, 1, 0);
        assert_eq!(c.settle(false).1.len(), 0);
        c.now += ASK_AGAIN;
        c.moves(2, b, 1, 0);
        assert_eq!(c.settle(false).1.len(), 1);
    }

    #[test]
    fn the_answer_may_come_before_the_packet() {
        let mut c = Counter::default();
        let k = key(TCP, 1, "1.1.1.1", 80);
        c.answer(found(k, "curl"));
        c.moves(2, k, 10, 1);
        assert_eq!(c.tick(), [one("curl", 10, 1)]);
        for _ in 0..FORGET {
            c.tick();
        }
        assert!(c.flows.is_empty());
    }

    #[test]
    fn a_missed_connection_goes_to_the_only_one_who_talks_there() {
        let mut c = Counter::default();
        c.links.insert(2, capture::tests::card());
        c.answer(found(key(TCP, 1, "1.1.1.1", 80), "curl"));
        let missed = key(TCP, 2, "1.1.1.1", 80);
        c.moves(2, missed, 10, 1);
        // Begun by the other side: no guess.
        c.moves(2, key(TCP, 3, "1.1.1.1", 80), 7, 0);
        for _ in 0..PATIENCE {
            c.tick();
        }
        assert_eq!(c.tick(), [one("?", 7, 0), one("curl", 10, 1)]);
        // Two programs do: nobody can tell.
        c.answer(found(key(TCP, 4, "1.1.1.1", 80), "wget"));
        c.moves(2, missed, 10, 1);
        assert_eq!(c.tick(), [one("?", 10, 1)]);
        // Nor is one from inside a container that nobody could look at.
        c.see_inside(&key(TCP, 7, "3.3.3.3", 80));
        c.answer(found(key(TCP, 8, "3.3.3.3", 80), "curl"));
        c.moves(2, key(TCP, 7, "3.3.3.3", 80), 3, 3);
        for _ in 0..PATIENCE {
            assert_eq!(c.tick(), []);
        }
        assert_eq!(c.tick(), [one("?", 3, 3)]);
        c.answer(found(key(TCP, 4, "1.1.1.1", 80), "wget"));
        // Unless one of them was found there just before.
        c.packet(&capture::tests::outgoing("10.0.0.2", 9, "1.1.1.1", 80));
        for _ in 0..PATIENCE {
            assert_eq!(c.tick(), []);
        }
        assert_eq!(c.tick(), [one("wget", 0, 40)]);
        // But not if it is somebody we cannot see.
        c.moves(2, key(TCP, 5, "2.2.2.2", 80), 9, 9);
        c.answer(Answer::Socket(key(TCP, 5, "2.2.2.2", 80), Found::Unclear));
        c.answer(found(key(TCP, 6, "2.2.2.2", 80), "wget"));
        for _ in 0..PATIENCE {
            assert_eq!(c.tick(), []);
        }
        assert_eq!(c.tick(), [one("?", 9, 9)]);
    }

    #[test]
    fn a_flood_does_not_take_the_place_of_real_connections() {
        let mut c = Counter::default();
        c.links.insert(2, capture::tests::card());
        let theirs = |i: u32| {
            let from = Ipv4Addr::from(0x0a00_0100 + i / 60_000).to_string();
            capture::tests::incoming(&from, 1000 + (i % 60_000) as u16, "10.0.0.2", 9)
        };
        let mine = key(TCP, 1, "1.1.1.1", 80);
        c.answer(found(mine, "curl"));
        let most = MOST_FLOWS as u32 + 5000;
        for i in 0..most {
            c.packet(&theirs(i));
        }
        assert!(c.flows.len() <= MOST_FLOWS && c.flows.contains_key(&mine));
        // Not many questions, and none at all once the answer is known.
        assert!(c.questions().len() <= MOST_ASKED);
        let later = key(TCP, 2, "1.1.1.1", 443);
        c.packet(&capture::tests::outgoing("10.0.0.2", 2, "1.1.1.1", 443));
        assert!(c.flows.contains_key(&later));
        assert!(matches!(&c.questions()[..], [Ask::Socket { key, .. }] if *key == later));
        // Every byte is in the book, whoever it belongs to.
        let mut bytes = 0;
        for _ in 0..FORGET_NAMELESS + PATIENCE + 2 {
            bytes += c.tick().iter().map(|e| e.1).sum::<u64>();
        }
        assert_eq!(bytes, u64::from(most) * 40);
        assert_eq!(c.flows.len(), 1, "only the one with a program is kept");
    }

    #[test]
    fn nobody_is_asked_again_about_a_closed_port() {
        let mut c = Counter::default();
        let k = key(UDP, 9, "10.0.0.7", 5000);
        c.moves(2, k, 60, 0);
        assert_eq!(c.settle(false).1.len(), 1);
        for _ in 0..2 {
            c.answer(Answer::Socket(k, Found::Nobody));
        }
        c.now += 1;
        assert_eq!(c.tick(), [one("?", 60, 0)]);
        c.moves(2, k, 60, 0);
        assert_eq!(c.settle(false).1.len(), 0);
    }

    #[test]
    fn a_vpn_is_left_with_what_it_adds() {
        let mut c = Counter::default();
        c.tunnels.insert(5, program("openvpn"));
        let (inner, outer) = (key(TCP, 1, "1.1.1.1", 80), key(UDP, 9, "7.7.7.7", 1194));
        // The VPN is known at once, the program inside only later.
        c.moves(5, inner, 1000, 100);
        c.moves(2, outer, 900, 130);
        c.answer(found(outer, "openvpn"));
        assert_eq!(c.tick(), []);
        c.answer(found(inner, "curl"));
        assert_eq!(c.tick(), [one("curl", 1000, 100)]);
        // What was seen inside first is paid for later.
        c.moves(2, outer, 200, 0);
        let mut rest = Vec::new();
        for _ in 0..=PATIENCE + 1 {
            rest.extend(c.tick());
        }
        assert_eq!(rest, [one("openvpn", 0, 30), one("openvpn", 100, 0)]);
        assert!(c.debts.is_empty());
    }

    #[test]
    fn inside_ends_of_a_container() {
        let mut c = Counter::default();
        c.links.insert(
            2,
            Link {
                role: Role::Inside,
                ..capture::tests::card()
            },
        );
        // A container asks, on the way to the bridge.
        c.packet(&capture::tests::incoming(
            "172.17.0.3",
            7000,
            "9.9.9.9",
            443,
        ));
        let k = key(TCP, 7000, "9.9.9.9", 443);
        assert_eq!(
            inside_end(&c.inside, &k, true),
            Some(("172.17.0.3".parse().unwrap(), 7000))
        );
        assert!(c.flows.is_empty());
        let inside = |port, remote| Key {
            local: ("172.17.0.2".parse().unwrap(), port),
            ..key(TCP, 0, remote, 443)
        };
        c.see_inside(&inside(5000, "1.1.1.1"));
        c.see_inside(&inside(5001, "1.1.1.1"));
        c.see_inside(&inside(80, "2.2.2.2"));
        let near = |port, remote, ours| inside_end(&c.inside, &key(TCP, port, remote, 443), ours);
        let end = |port, remote| near(port, remote, false).map(|e| e.1);
        assert_eq!(end(5001, "1.1.1.1"), Some(5001));
        assert_eq!(end(6000, "1.1.1.1"), None);
        // A published port.
        assert_eq!(end(8080, "2.2.2.2"), Some(80));
        assert_eq!(end(8080, "3.3.3.3"), None);
        // Another program of this machine that talks to the same server.
        assert_eq!(near(8080, "2.2.2.2", true), None);
        c.now = FORGET;
        c.tidy();
        assert!(c.inside.is_empty());
    }

    #[test]
    fn a_named_interface_counts_what_this_machine_says_there() {
        let mut c = Counter::default();
        let side = Link {
            role: Role::Side,
            ..capture::tests::card()
        };
        c.links.insert(2, side);
        c.here.insert("10.77.0.9".parse().unwrap());
        // A device there asks this machine, and one asks the internet through it.
        c.packet(&capture::tests::incoming(
            "10.77.0.5",
            7000,
            "10.77.0.9",
            80,
        ));
        c.packet(&capture::tests::incoming("10.77.0.5", 7001, "9.9.9.9", 443));
        c.packet(&capture::tests::outgoing(
            "10.77.0.9",
            7002,
            "10.77.0.5",
            22,
        ));
        c.packet(&capture::tests::outgoing("9.9.9.9", 443, "10.77.0.5", 7001));
        let mut ports: Vec<u16> = c.flows.keys().map(|k| k.local.1).collect();
        ports.sort_unstable();
        assert_eq!(ports, [80, 7002]);
        // The second one can still be named where it crosses the card.
        let k = key(TCP, 7001, "9.9.9.9", 443);
        assert_eq!(
            inside_end(&c.inside, &k, true),
            Some(("10.77.0.5".parse().unwrap(), 7001))
        );
    }

    #[test]
    fn what_netpulse_sends_is_its_own() {
        let mut c = Counter {
            own: Some(program("netpulse")),
            ..Counter::default()
        };
        let (ping, theirs) = (
            key(ICMP, OWN_PING, "1.1.1.1", 0),
            key(ICMP, 0, "1.1.1.1", 0),
        );
        c.moves(2, ping, 36, 36);
        c.moves(2, theirs, 84, 84);
        assert_eq!(c.tick(), [one("?", 84, 84), one("netpulse", 36, 36)]);
    }

    #[test]
    fn unknown_vpns_are_not_looked_into() {
        let mut c = Counter::default();
        let link = |index, role| Link {
            index,
            role,
            ..capture::tests::card()
        };
        let all = vec![
            link(1, Role::Card),
            link(2, Role::Tunnel { wireguard: false }),
        ];
        let (take, asks) = c.use_links(all.clone());
        assert_eq!((take.len(), asks.len()), (1, 1));
        c.answer(Answer::Tunnel(2, program("openvpn")));
        let (take, asks) = c.use_links(all);
        assert_eq!((take.len(), asks.len()), (2, 0));
        c.use_links(vec![]);
        assert!(c.tunnels.is_empty());
    }

    #[test]
    fn near_and_far() {
        let around = parse_networks(
            "20010db8000100020000000000000005 02 40 00 80     eth0\n\
             fe800000000000000000000000000005 02 40 20 80     eth0\n\
             00000000000000000000000000000001 01 80 10 80       lo\n",
        );
        for (ip, local) in [
            ("192.168.1.1", true),
            ("172.15.0.1", false),
            ("224.0.0.251", true),
            ("100.64.0.1", true),
            ("100.128.0.1", false),
            ("8.8.8.8", false),
            ("2001:db8:1:2::9", true),
            ("2001:db8:1:3::9", false),
            ("fe80::1", true),
            ("ff02::fb", true),
        ] {
            assert_eq!(is_local(ip.parse().unwrap(), &around), local, "{ip}");
        }
    }
}
