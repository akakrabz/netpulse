//! A small HTTP/1.1 server: one thread per connection, with firm limits on
//! how many there are, how long each may take, and how much it may send.
//! Requests are parsed by `httparse`.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::util::lock;

const MAX_CONNECTIONS: usize = 128;
const MAX_CONNECTIONS_PER_IP: usize = 32;
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 4 * 1024;
const MAX_HEADERS: usize = 64;
/// How long a connection may sit unused between requests.
const IDLE: Duration = Duration::from_secs(30);
/// How long a request may take to arrive once its first byte is here.
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Request {
    pub peer: IpAddr,
    pub method: String,
    pub path: String,
    pub query: String,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// `name` in lower case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn expects_continue(&self) -> bool {
        self.header("expect")
            .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"))
    }

    pub fn param(&self, key: &str) -> Option<&str> {
        self.query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }
}

pub struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    headers: Vec<(&'static str, String)>,
    delay: Duration,
}

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Response {
        Response {
            status,
            content_type,
            body: body.into(),
            headers: Vec::new(),
            delay: Duration::ZERO,
        }
    }

    pub fn text(status: u16, body: &str) -> Response {
        Response::new(status, "text/plain; charset=utf-8", body)
    }

    pub fn json(value: &impl serde::Serialize) -> Response {
        Response::raw_json(serde_json::to_vec(value))
    }

    /// An answer that is JSON already.
    pub fn raw_json(encoded: serde_json::Result<Vec<u8>>) -> Response {
        match encoded {
            Ok(body) => Response::new(200, "application/json", body),
            Err(e) => Response::text(500, &format!("cannot encode the answer: {e}")),
        }
    }

    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Response {
        self.headers.push((name, value.into()));
        self
    }

    /// Holds the answer back for a while.
    pub fn after(mut self, delay: Duration) -> Response {
        self.delay = delay;
        self
    }

    #[cfg(test)]
    pub fn status(&self) -> u16 {
        self.status
    }

    fn write(&self, out: &mut impl Write, head_only: bool, close: bool) -> io::Result<()> {
        let reason = match self.status {
            200 => "OK",
            202 => "Accepted",
            204 => "No Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            409 => "Conflict",
            411 => "Length Required",
            413 => "Content Too Large",
            421 => "Misdirected Request",
            431 => "Request Header Fields Too Large",
            _ => "Internal Server Error",
        };
        let mut head = format!("HTTP/1.1 {} {reason}\r\n", self.status);
        for (k, v) in [
            ("Content-Type", self.content_type),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            (
                "Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                 img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
            ("Connection", if close { "close" } else { "keep-alive" }),
        ] {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        for (k, v) in &self.headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", self.body.len()));
        let mut bytes = head.into_bytes();
        if !head_only {
            bytes.extend_from_slice(&self.body);
        }
        out.write_all(&bytes)?;
        out.flush()
    }
}

type Handler = dyn Fn(&Request) -> Response + Send + Sync;

/// Accepts connections until the process ends.
pub fn serve(listener: TcpListener, handler: Arc<Handler>) {
    let open = Arc::new(Open::default());
    loop {
        let (stream, peer) = match listener.accept() {
            Ok(c) => c,
            Err(_) => {
                // Out of file descriptors, or the client is already gone.
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let Some(slot) = Open::enter(&open, stream, peer) else {
            continue; // everyone is busy: hang up
        };
        let handler = handler.clone();
        // If no thread can be started, dropping the closure closes the
        // connection and frees the slot.
        let _ = thread::Builder::new()
            .name("http".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let _ = connection(&slot, &*handler);
            });
    }
}

/// The open connections.
#[derive(Default)]
struct Open {
    list: Mutex<Vec<Conn>>,
    next_id: AtomicU64,
}

struct Conn {
    id: u64,
    ip: IpAddr,
    stream: Arc<TcpStream>,
    /// Since when it has been waiting for the client to send or to read; `None`
    /// while an answer is being worked out.
    waiting: Option<Instant>,
}

/// One counted connection; dropping it frees the place.
struct Slot {
    open: Arc<Open>,
    id: u64,
    ip: IpAddr,
    stream: Arc<TcpStream>,
}

impl Open {
    /// Enters a connection. When there are too many, the one that has kept us
    /// waiting longest is closed to make room: a real client sends its request
    /// at once, so somebody hoarding connections only loses their own.
    fn enter(open: &Arc<Open>, stream: TcpStream, peer: SocketAddr) -> Option<Slot> {
        let stream = Arc::new(stream);
        let ip = peer.ip();
        let mut list = lock(&open.list);
        let from_here = list.iter().filter(|c| c.ip == ip).count();
        if list.len() >= MAX_CONNECTIONS || from_here >= MAX_CONNECTIONS_PER_IP {
            let idlest = list
                .iter()
                .enumerate()
                .filter(|(_, c)| from_here < MAX_CONNECTIONS_PER_IP || c.ip == ip)
                .filter_map(|(i, c)| Some((c.waiting?, i)))
                .min()?;
            let out = list.swap_remove(idlest.1);
            let _ = out.stream.shutdown(Shutdown::Both);
        }
        let id = open.next_id.fetch_add(1, Ordering::Relaxed);
        list.push(Conn {
            id,
            ip,
            stream: stream.clone(),
            waiting: Some(Instant::now()),
        });
        drop(list);
        Some(Slot {
            open: open.clone(),
            id,
            ip,
            stream,
        })
    }
}

impl Slot {
    fn set_waiting(&self, waiting: bool) {
        if let Some(c) = lock(&self.open.list).iter_mut().find(|c| c.id == self.id) {
            c.waiting = waiting.then(Instant::now);
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.open.list).retain(|c| c.id != self.id);
    }
}

fn connection(slot: &Slot, handler: &Handler) -> io::Result<()> {
    let mut stream = &*slot.stream;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_nodelay(true)?;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        slot.set_waiting(true);
        match read_request(stream, slot.ip, &mut buf) {
            Ok(Some((req, close))) => {
                slot.set_waiting(false);
                let resp = handler(&req);
                // From here on it is the client that holds the connection, so
                // it may be closed if others need the place.
                slot.set_waiting(true);
                thread::sleep(resp.delay);
                resp.write(&mut stream, req.method == "HEAD", close)?;
                if close {
                    return Ok(());
                }
            }
            Ok(None) => return Ok(()),
            Err(Refused::Io(e)) => return Err(e),
            Err(Refused::Status(code, why)) => {
                Response::text(code, why).write(&mut stream, false, true)?;
                // Let the client read the answer before the connection resets.
                stream.shutdown(Shutdown::Write)?;
                stream.set_read_timeout(Some(Duration::from_millis(500)))?;
                let mut sink = [0u8; 4096];
                for _ in 0..64 {
                    if !matches!(stream.read(&mut sink), Ok(n) if n > 0) {
                        break;
                    }
                }
                return Ok(());
            }
        }
    }
}

enum Refused {
    Io(io::Error),
    Status(u16, &'static str),
}

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Self {
        Refused::Io(e)
    }
}

/// Reads one request, leaving what follows it in `buf`. `None` means the
/// client hung up or went quiet between requests. The flag says whether the
/// connection ends after the answer.
fn read_request(
    mut stream: &TcpStream,
    peer: IpAddr,
    buf: &mut Vec<u8>,
) -> Result<Option<(Request, bool)>, Refused> {
    let mut deadline = Instant::now()
        + if buf.is_empty() {
            IDLE
        } else {
            REQUEST_DEADLINE
        };
    let mut parsed: Option<(Request, bool, usize, usize)> = None;
    loop {
        if parsed.is_none() && !buf.is_empty() {
            parsed = parse_head(buf, peer)?;
            let waits = parsed
                .as_ref()
                .is_some_and(|(r, _, head, body)| r.expects_continue() && buf.len() < head + body);
            if waits {
                stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            }
        }
        if let Some((_, _, head, body)) = parsed {
            if buf.len() >= head + body {
                let (mut req, close, ..) = parsed.take().expect("checked above");
                req.body = buf[head..head + body].to_vec();
                buf.drain(..head + body);
                return Ok(Some((req, close)));
            }
        } else if buf.len() >= MAX_HEAD {
            return Err(Refused::Status(431, "request headers are too large"));
        }

        let was_empty = buf.is_empty();
        let left = deadline.saturating_duration_since(Instant::now());
        let mut chunk = [0u8; 4096];
        let n = if left.is_zero() {
            0
        } else {
            stream.set_read_timeout(Some(left))?;
            match stream.read(&mut chunk) {
                Ok(0) => return Ok(None),
                Ok(n) => n,
                Err(e) => match e.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => 0,
                    _ => return Err(e.into()),
                },
            }
        };
        if n == 0 {
            return if was_empty {
                Ok(None)
            } else {
                Err(Refused::Status(408, "the request took too long"))
            };
        }
        buf.extend_from_slice(&chunk[..n]);
        if was_empty {
            deadline = Instant::now() + REQUEST_DEADLINE;
        }
    }
}

/// The request without its body, whether to close, and both lengths.
fn parse_head(buf: &[u8], peer: IpAddr) -> Result<Option<(Request, bool, usize, usize)>, Refused> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut r = httparse::Request::new(&mut headers);
    let head = match r.parse(buf) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => {
            return Err(Refused::Status(431, "too many request headers"))
        }
        Err(_) => return Err(Refused::Status(400, "malformed request")),
    };
    // The parser also takes a bare line feed as a line end; proxies may not.
    let bare_lf = |i: usize| buf[i] == b'\n' && (i == 0 || buf[i - 1] != b'\r');
    if (0..head).any(bare_lf) {
        return Err(Refused::Status(400, "malformed request"));
    }
    // Proxies may send the whole URL instead of just the path.
    let target = r.path.unwrap_or("/");
    let target = match target.split_once("://") {
        Some((_, rest)) if !target.starts_with('/') => rest.find('/').map_or("/", |i| &rest[i..]),
        _ => target,
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let headers: Vec<(String, String)> = r
        .headers
        .iter()
        .map(|h| {
            let value = String::from_utf8_lossy(h.value).trim().to_string();
            (h.name.to_ascii_lowercase(), value)
        })
        .collect();
    let all = |name: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    };

    // Anything two HTTP implementations could read differently is refused.
    if !all("transfer-encoding").is_empty() {
        return Err(Refused::Status(411, "send a Content-Length instead"));
    }
    if all("host").len() > 1 {
        return Err(Refused::Status(400, "more than one Host header"));
    }
    let body = match all("content-length")[..] {
        [] => 0,
        [n] if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            n.parse::<usize>().unwrap_or(usize::MAX)
        }
        _ => return Err(Refused::Status(400, "bad Content-Length")),
    };
    if body > MAX_BODY {
        return Err(Refused::Status(413, "request body is too large"));
    }
    let connection = all("connection").join(",").to_ascii_lowercase();
    let close = match r.version {
        Some(1) => connection.contains("close"),
        _ => true,
    };
    let req = Request {
        peer,
        method: r.method.unwrap_or("").to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body: Vec::new(),
    };
    Ok(Some((req, close, head, body)))
}

#[cfg(test)]
pub fn test_request(method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Request {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    Request {
        peer: IpAddr::from([127, 0, 0, 1]),
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        body: body.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        thread::spawn(move || {
            serve(
                l,
                Arc::new(|r: &Request| {
                    let body = String::from_utf8_lossy(&r.body).into_owned();
                    Response::text(200, &format!("{} {} [{body}]", r.method, r.path))
                }),
            )
        });
        addr
    }

    /// Sends raw bytes and returns everything that comes back.
    fn talk(addr: SocketAddr, bytes: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(bytes).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn answers_pipelined_requests_in_order() {
        let out = talk(
            start(),
            b"POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabcGET /b HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 2);
        assert!(out.find("POST /a [abc]").unwrap() < out.find("GET /b []").unwrap());
    }

    #[test]
    fn full_urls_and_expect_are_understood() {
        let out = talk(start(), b"GET http://x:1/a/b?c HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(out.contains("GET /a/b []"), "{out}");

        let mut s = TcpStream::connect(start()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"POST /p HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 100 "));
        s.write_all(b"hi").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        assert!(out.contains("POST /p [hi]"), "{out}");
    }

    #[test]
    fn head_has_no_body() {
        let out = talk(start(), b"HEAD / HTTP/1.1\r\nHost: x\r\n\r\n");
        assert!(out.contains("Content-Length: 9\r\n"));
        assert!(out.ends_with("\r\n\r\n"));
    }

    #[test]
    fn refuses_bad_and_oversized_requests() {
        let addr = start();
        for (req, code) in [
            (&b"nonsense\r\n\r\n"[..], "400"),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 99999999999\r\n\r\n",
                "413",
            ),
            (b"POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n", "400"),
            (
                b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
                "400",
            ),
            (
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                "411",
            ),
            (b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "400"),
            (b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\nY: 2\r\n\r\n", "400"),
        ] {
            let out = talk(addr, req);
            assert!(
                out.starts_with(&format!("HTTP/1.1 {code} ")),
                "{code}: {out}"
            );
        }
        let long = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert!(talk(addr, long.as_bytes()).starts_with("HTTP/1.1 431 "));
    }

    #[test]
    fn hoarded_connections_do_not_lock_others_out() {
        let addr = start();
        let mut held: Vec<TcpStream> = Vec::new();
        for i in 0..MAX_CONNECTIONS_PER_IP * 3 {
            let mut s = TcpStream::connect(addr).unwrap();
            if i % 2 == 0 {
                s.write_all(b"GET / HT").unwrap(); // half a request
            }
            held.push(s);
        }
        thread::sleep(Duration::from_millis(100));
        for _ in 0..50 {
            assert!(talk(addr, b"GET / HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 200"));
        }
        // The oldest ones were closed to make room.
        held[0]
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(matches!(held[0].read(&mut [0; 1]), Ok(0) | Err(_)));
    }
}
