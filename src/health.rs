//! `netpulse health`: does the dashboard on this machine answer? For the health
//! check of the container, which has no shell and no curl.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const PATIENCE: Duration = Duration::from_secs(3);

pub fn check(at: SocketAddr) -> Result<(), String> {
    let status = ask(at).map_err(|e| format!("nothing answers at {at}: {e}"))?;
    if status.starts_with(b"HTTP/1.1 200 ") {
        Ok(())
    } else {
        Err(format!("what answers at {at} is not well, or not netpulse"))
    }
}

/// The beginning of the answer.
fn ask(at: SocketAddr) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&at, PATIENCE)?;
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    write!(
        stream,
        "GET /healthz HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"
    )?;
    let mut start = Vec::new();
    stream
        .take(b"HTTP/1.1 200 ".len() as u64)
        .read_to_end(&mut start)?;
    Ok(start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn only_200_is_healthy() {
        for (answer, healthy) in [
            ("HTTP/1.1 200 OK\r\n\r\nok\n", true),
            ("HTTP/1.1 503 Busy\r\n\r\n", false),
            ("SSH-2.0-OpenSSH_9.7\r\n", false),
            ("", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0u8; 256];
                let n = stream.read(&mut request).unwrap();
                assert!(request[..n].starts_with(b"GET /healthz HTTP/1.1\r\n"));
                stream.write_all(answer.as_bytes()).unwrap();
            });
            assert_eq!(check(at).is_ok(), healthy, "{answer:?}");
            server.join().unwrap();
        }
        assert!(check(SocketAddr::from(([127, 0, 0, 1], 1))).is_err());
    }
}
