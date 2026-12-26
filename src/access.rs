//! Who may talk to the dashboard: the password, and the checks that keep other
//! web sites from using a visitor's browser to reach it.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::http::{Request, Response};
use crate::util::lock;

/// Sent by the dashboard's own requests. A page on another site cannot add it
/// without the browser first asking us for permission, which is never given.
const REQUEST_HEADER: &str = "x-netpulse";

/// How long a wrong password takes to be refused.
const WRONG_PASSWORD_DELAY: Duration = Duration::from_secs(1);
/// Failed logins are reported at most this often.
const REPORT_EVERY: Duration = Duration::from_secs(10);

pub struct Access {
    password: Option<String>,
    /// Names the dashboard may be opened under, in lower case.
    hosts: Vec<String>,
    /// Those of them that were given by --allow-host.
    extra_hosts: Vec<String>,
    /// Failed logins not reported yet, and when the last report was.
    failed: Mutex<(u64, Option<Instant>)>,
}

impl Access {
    pub fn new(password: Option<String>, hostname: &str, extra_hosts: &[String]) -> Access {
        let hostname = hostname.to_ascii_lowercase();
        let short = hostname.split('.').next().unwrap_or("").to_string();
        let mut hosts = vec!["localhost".to_string()];
        for h in [hostname, format!("{short}.local"), short] {
            if !h.is_empty() && !h.starts_with('.') {
                hosts.push(h);
            }
        }
        let extra_hosts: Vec<String> = extra_hosts.iter().map(|h| h.to_ascii_lowercase()).collect();
        hosts.extend(extra_hosts.iter().cloned());
        Access {
            password,
            hosts,
            extra_hosts,
            failed: Mutex::default(),
        }
    }

    fn report_failure(&self, req: &Request) {
        let mut f = lock(&self.failed);
        f.0 += 1;
        if f.1.is_none_or(|t| t.elapsed() >= REPORT_EVERY) {
            log!(
                "netpulse: wrong password from {} ({} since the last report)",
                req.peer,
                f.0
            );
            *f = (0, Some(Instant::now()));
        }
    }

    /// `Err` holds the refusal to send.
    pub fn check(&self, req: &Request) -> Result<(), Response> {
        // A site can point its own name at 127.0.0.1 and then read answers as
        // if they were its own (DNS rebinding). It cannot fake this header.
        let host = req.header("host").unwrap_or("");
        if !self.host_allowed(host) {
            return Err(Response::text(
                421,
                "This name is not one netpulse answers to. Open it by IP address, or start \
                 netpulse with --allow-host NAME.",
            ));
        }
        if let Some(password) = &self.password {
            let given = req.header("authorization").and_then(basic_password);
            if !given.is_some_and(|g| same(g.as_bytes(), password.as_bytes())) {
                let refusal = Response::text(401, "password required").with(
                    "WWW-Authenticate",
                    "Basic realm=\"netpulse\", charset=\"UTF-8\"",
                );
                if req.header("authorization").is_none() {
                    return Err(refusal);
                }
                self.report_failure(req);
                return Err(refusal.after(WRONG_PASSWORD_DELAY));
            }
        }
        if req.method == "POST" && !self.same_site(req, host) {
            return Err(Response::text(403, "cross-site request refused"));
        }
        Ok(())
    }

    fn host_allowed(&self, host: &str) -> bool {
        if host.parse::<SocketAddr>().is_ok() || host.parse::<IpAddr>().is_ok() {
            return true;
        }
        if host.starts_with('[') && host.ends_with(']') {
            return host[1..host.len() - 1].parse::<IpAddr>().is_ok();
        }
        let name = match host.rsplit_once(':') {
            Some((n, port)) if port.bytes().all(|b| b.is_ascii_digit()) => n,
            Some(_) => return false,
            None => host,
        };
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.hosts.contains(&name)
    }

    /// True for a request the dashboard's own page made.
    fn same_site(&self, req: &Request, host: &str) -> bool {
        if req.header(REQUEST_HEADER).is_none() {
            return false;
        }
        if req
            .header("sec-fetch-site")
            .is_some_and(|s| s != "same-origin")
        {
            return false;
        }
        let Some(origin) = req.header("origin") else {
            return true;
        };
        let origin = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"));
        // A proxy may replace the Host header, but the browser's idea of where
        // the page came from is then a name that --allow-host lists.
        origin.is_some_and(|o| {
            let name = o.split(':').next().unwrap_or("").to_ascii_lowercase();
            o.eq_ignore_ascii_case(host) || self.extra_hosts.contains(&name)
        })
    }
}

/// Compares without revealing through timing how much of a guess was right.
fn same(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for (i, x) in a.iter().enumerate() {
        diff |= usize::from(x ^ b.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

/// The password of an `Authorization: Basic` header. The user name is ignored.
fn basic_password(header: &str) -> Option<String> {
    let (scheme, data) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let text = String::from_utf8(base64_decode(data.trim())?).ok()?;
    Some(text.split_once(':')?.1.to_string())
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::test_request;

    fn status(a: &Access, method: &str, headers: &[(&str, &str)]) -> u16 {
        match a.check(&test_request(method, "/", headers, "")) {
            Ok(()) => 200,
            Err(r) => r.status(),
        }
    }

    #[test]
    fn only_known_names_are_answered() {
        let a = Access::new(None, "Desk.example.org", &["Net.Example.com".into()]);
        for ok in [
            "localhost:8080",
            "LOCALHOST",
            "127.0.0.1:8080",
            "192.168.1.5",
            "[::1]:8080",
            "[fe80::1]",
            "desk:8080",
            "desk.local",
            "desk.example.org.",
            "net.example.com",
        ] {
            assert_eq!(status(&a, "GET", &[("host", ok)]), 200, "{ok}");
        }
        for bad in [
            "evil.com",
            "evil.com:8080",
            "localhost.evil.com",
            "",
            "[evil]",
            "a:b",
        ] {
            assert_eq!(status(&a, "GET", &[("host", bad)]), 421, "{bad}");
        }
        assert_eq!(status(&a, "GET", &[]), 421);
    }

    #[test]
    fn posts_must_come_from_the_dashboard() {
        let a = Access::new(None, "desk", &[]);
        let h = ("host", "localhost:8080");
        let own = ("x-netpulse", "1");
        assert_eq!(status(&a, "POST", &[h]), 403);
        assert_eq!(status(&a, "POST", &[h, own]), 200);
        assert_eq!(
            status(&a, "POST", &[h, own, ("origin", "http://localhost:8080")]),
            200
        );
        assert_eq!(
            status(&a, "POST", &[h, own, ("origin", "http://localhost:9999")]),
            403
        );
        assert_eq!(
            status(&a, "POST", &[h, own, ("origin", "https://evil.com")]),
            403
        );
        assert_eq!(status(&a, "POST", &[h, own, ("origin", "null")]), 403);
        assert_eq!(
            status(&a, "POST", &[h, own, ("sec-fetch-site", "cross-site")]),
            403
        );
    }

    #[test]
    fn a_proxy_that_replaces_the_host_header_works() {
        let a = Access::new(None, "desk", &["net.example.com".into()]);
        let h = [("host", "127.0.0.1:8080"), ("x-netpulse", "1")];
        let from = |o: &'static str| [h[0], h[1], ("origin", o)];
        assert_eq!(status(&a, "POST", &from("https://net.example.com")), 200);
        assert_eq!(status(&a, "POST", &from("https://evil.com")), 403);
        assert_eq!(status(&a, "POST", &from("https://localhost")), 403);
    }

    #[test]
    fn password_is_required_when_set() {
        let a = Access::new(Some("s3cret:ü".into()), "desk", &[]);
        let h = ("host", "localhost");
        assert_eq!(status(&a, "GET", &[h]), 401);
        // admin:s3cret:ü
        assert_eq!(
            status(
                &a,
                "GET",
                &[h, ("authorization", "Basic YWRtaW46czNjcmV0OsO8")]
            ),
            200
        );
        assert_eq!(
            status(&a, "GET", &[h, ("authorization", "Basic YWRtaW46czNjcmV0")]),
            401
        );
        assert_eq!(
            status(&a, "GET", &[h, ("authorization", "Basic !!!!")]),
            401
        );
        assert_eq!(status(&a, "GET", &[h, ("authorization", "Bearer x")]), 401);
    }

    #[test]
    fn base64_matches_the_rfc_examples() {
        for (text, code) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_decode(code).unwrap(), text.as_bytes());
        }
    }
}
