//! Container health checks. Each one needs an answer from the running process. A file or
//! socket left behind by an earlier one is not enough.
use std::{
    fs,
    io::{self, Read, Write},
    net::TcpStream,
    os::unix::net::{UnixDatagram, UnixStream},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const LIMIT: Duration = Duration::from_secs(2);
const STALE: u64 = 10;

fn answers(mut stream: impl Read + Write, path: &str) -> io::Result<()> {
    // One write, so that the server never sees part of a request.
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    let mut status = [0; 12];
    stream.read_exact(&mut status)?;
    if status.starts_with(b"HTTP/1.1 2") {
        return Ok(());
    }
    Err(io::Error::other("Unexpected answer"))
}

fn agent(socket: &Path) -> io::Result<()> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(LIMIT))?;
    stream.set_write_timeout(Some(LIMIT))?;
    answers(stream, "/health")
}

fn control(address: &str) -> io::Result<()> {
    let address = address.parse().map_err(io::Error::other)?;
    let stream = TcpStream::connect_timeout(&address, LIMIT)?;
    stream.set_read_timeout(Some(LIMIT))?;
    stream.set_write_timeout(Some(LIMIT))?;
    answers(stream, "/v1/login")
}

// Nothing is sent, because the collector would count it. Connecting proves that a process
// holds the socket, and the status file proves that its main loop still runs.
fn collector(socket: &Path, status: &Path, now: u64) -> io::Result<()> {
    UnixDatagram::unbound()?.connect(socket)?;
    let status: serde_json::Value = serde_json::from_slice(&fs::read(status)?)?;
    let at = status["at"].as_u64().unwrap_or_default();
    if now.saturating_sub(at) < STALE {
        return Ok(());
    }
    Err(io::Error::other("The status file is out of date"))
}

fn main() -> io::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("agent") => agent(Path::new("/run/waf/agent.sock")),
        Some("control") => control("127.0.0.1:8000"),
        Some("collector") => collector(
            Path::new("/telemetry/edge.sock"),
            Path::new("/buffer/status.json"),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        ),
        _ => Err(io::Error::other(
            "Usage: healthcheck agent | control | collector",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::TcpListener, os::unix::net::UnixListener};

    fn reply(mut stream: impl Read + Write, status: &str) {
        let mut request = [0; 512];
        let _ = stream.read(&mut request);
        let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
    }

    #[test]
    fn a_leftover_socket_is_not_a_healthy_agent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        assert!(agent(&path).is_err());
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            for status in ["204 No Content", "503 Service Unavailable"] {
                reply(listener.accept().unwrap().0, status);
            }
        });
        assert!(agent(&path).is_ok());
        assert!(agent(&path).is_err());
        server.join().unwrap();
        // The file outlives its process.
        assert!(path.exists());
        assert!(agent(&path).is_err());
    }

    #[test]
    fn control_must_answer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = std::thread::spawn(move || {
            reply(listener.accept().unwrap().0, "200 OK");
        });
        assert!(control(&address).is_ok());
        server.join().unwrap();
        assert!(control(&address).is_err());
    }

    #[test]
    fn collector_needs_a_live_socket_and_a_recent_status() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, status) = (dir.path().join("edge"), dir.path().join("status.json"));
        fs::write(&status, br#"{"at":100}"#).unwrap();
        assert!(collector(&socket, &status, 105).is_err());
        let live = UnixDatagram::bind(&socket).unwrap();
        assert!(collector(&socket, &status, 105).is_ok());
        assert!(collector(&socket, &status, 110).is_err());
        drop(live);
        assert!(socket.exists());
        assert!(collector(&socket, &status, 105).is_err());
    }
}
