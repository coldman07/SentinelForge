//! Both sensors keep network I/O off the kernel event processing threads.
mod integrity;
mod spool;
use reqwest::{Certificate, Identity, StatusCode, Url, blocking::Client, redirect, tls};
use spool::Spool;
use std::{
    env, fs, io,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub const LOCAL_URL: &str = "http://127.0.0.1:8080/v1/events";
pub fn version() -> &'static str {
    include_str!("../../VERSION").trim()
}
type Error = Box<dyn std::error::Error + Send + Sync>;

struct Gateway {
    client: Client,
    url: Url,
}

impl Gateway {
    fn new(
        endpoint: &str,
        required: bool,
        ca: Option<PathBuf>,
        cert: Option<PathBuf>,
        key: Option<PathBuf>,
    ) -> Result<Self, Error> {
        let url = Url::parse(endpoint)?;
        if url.path() != "/v1/events"
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("expected a gateway URL ending in /v1/events without credentials or query parameters".into());
        }
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if required || !local || ca.is_some() || cert.is_some() || key.is_some() {
            if url.scheme() != "https" || ca.is_none() || cert.is_none() || key.is_none() {
                return Err("remote or mTLS delivery requires HTTPS, SF_GATEWAY_CA_FILE, SF_GATEWAY_CERT_FILE and SF_GATEWAY_KEY_FILE".into());
            }
        } else if !matches!(url.scheme(), "http" | "https") {
            return Err("unsupported gateway URL scheme".into());
        }
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .tls_version_min(tls::Version::TLS_1_3);
        if let (Some(ca), Some(cert), Some(key)) = (ca, cert, key) {
            let roots = Certificate::from_pem_bundle(&fs::read(ca)?)?;
            if roots.is_empty() {
                return Err("empty gateway CA bundle".into());
            }
            let mut pem = fs::read(cert)?;
            pem.push(b'\n');
            pem.extend(fs::read(key)?);
            builder = builder
                .tls_certs_only(roots)
                .identity(Identity::from_pem(&pem)?);
        }
        Ok(Self {
            client: builder.build()?,
            url,
        })
    }

    fn post(&self, path: &str, body: String) -> Result<StatusCode, Error> {
        Ok(self
            .client
            .post(self.url.join(path)?)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()?
            .status())
    }

    fn publish(&self, events: &[String]) -> Result<StatusCode, Error> {
        if events.len() == 1 {
            self.post("/v1/events", events[0].clone())
        } else {
            self.post("/v1/events/batch", format!("[{}]", events.join(",")))
        }
    }
}

fn configured_gateway(endpoint: &str) -> io::Result<Gateway> {
    let required = match env::var("SF_MTLS_REQUIRED").as_deref() {
        Ok(v) if v.eq_ignore_ascii_case("true") => true,
        Ok(v) if v.eq_ignore_ascii_case("false") => false,
        Err(env::VarError::NotPresent) => false,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid SF_MTLS_REQUIRED",
            ));
        }
    };
    let path = |name| env::var_os(name).map(PathBuf::from);
    Gateway::new(
        endpoint,
        required,
        path("SF_GATEWAY_CA_FILE"),
        path("SF_GATEWAY_CERT_FILE"),
        path("SF_GATEWAY_KEY_FILE"),
    )
    .map_err(io::Error::other)
}

/// Validate enrollment without attaching kernel probes or sending telemetry.
pub fn check(host_id: &str) -> io::Result<()> {
    let url = env::var("SF_GATEWAY_URL").map_err(io::Error::other)?;
    let gateway = configured_gateway(&url)?;
    let health = gateway.url.join("/healthz").map_err(io::Error::other)?;
    let status = gateway
        .client
        .get(health)
        .header("X-SentinelForge-Host", host_id)
        .send()
        .map_err(io::Error::other)?
        .status();
    if status != StatusCode::NO_CONTENT {
        return Err(io::Error::other(format!("agent check failed: {status}")));
    }
    println!("Gateway accepted host identity {host_id}");
    Ok(())
}

#[derive(Default)]
struct Stats {
    identity: OnceLock<(String, String)>,
    dropped: AtomicU64,
    degraded: AtomicBool,
}

#[derive(Clone)]
pub struct EventSender {
    tx: SyncSender<String>,
    stats: Arc<Stats>,
}

impl EventSender {
    pub fn try_send(&self, json: String) -> Result<(), mpsc::TrySendError<String>> {
        self.tx.try_send(json).inspect_err(|_| {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        })
    }

    /// Enable heartbeats only after the primary kernel sessions have attached.
    pub fn ready(&self, host: &str, version: &str) {
        let _ = self.stats.identity.set((host.into(), version.into()));
        if let Err(error) = integrity::signal_ready() {
            eprintln!("could not record sensor readiness: {error}");
            self.degraded();
        }
    }

    pub fn degraded(&self) {
        self.stats.degraded.store(true, Ordering::Relaxed);
    }
}

pub fn start(
    endpoint: &str,
    running: Arc<AtomicBool>,
) -> io::Result<(EventSender, JoinHandle<()>)> {
    let gateway = configured_gateway(endpoint)?;
    integrity::verify_installed()?;
    let path = env::var_os("SF_SPOOL_PATH").map(PathBuf::from);
    if let Some(file) = &path
        && (!file.is_absolute() || file.is_symlink())
    {
        return Err(io::Error::other(
            "SF_SPOOL_PATH must be an absolute, non-symlink file path",
        ));
    }
    let spool = Spool::open(path.as_deref()).map_err(io::Error::other)?;
    start_workers(gateway, spool, running)
}

fn start_workers(
    gateway: Gateway,
    spool: Spool,
    running: Arc<AtomicBool>,
) -> io::Result<(EventSender, JoinHandle<()>)> {
    let (tx, rx) = mpsc::sync_channel(4096);
    let stats = Arc::new(Stats::default());
    let sender = EventSender {
        tx,
        stats: stats.clone(),
    };
    let spool = Arc::new(Mutex::new(spool));
    let queue = spool.clone();
    let active = running.clone();
    let report = stats.clone();
    let forwarder = thread::Builder::new()
        .name("gateway-publisher".into())
        .spawn(move || forward(gateway, queue, active, report))?;
    let worker = thread::Builder::new()
        .name("event-spool".into())
        .spawn(move || {
            let mut pending = Vec::with_capacity(256);
            loop {
                if forwarder.is_finished() && running.load(Ordering::Acquire) {
                    break;
                }
                match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(event) => pending.push(event),
                    Err(mpsc::RecvTimeoutError::Timeout) if running.load(Ordering::Acquire) => {
                        continue;
                    }
                    Err(_) => break,
                }
                let deadline = Instant::now() + Duration::from_millis(15);
                while pending.len() < 256 {
                    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                        Ok(event) => pending.push(event),
                        Err(_) => break,
                    }
                }
                let lost = match spool.lock().unwrap().append(&pending) {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("cannot persist telemetry: {e}");
                        pending.len()
                    }
                };
                if lost > 0 {
                    stats.dropped.fetch_add(lost as u64, Ordering::Relaxed);
                    eprintln!("outbox limited; lost {lost} events");
                }
                pending.clear();
                forwarder.thread().unpark();
            }
            running.store(false, Ordering::Release);
            forwarder.thread().unpark();
            forwarder.join().expect("gateway publisher failed");
        })?;
    Ok((sender, worker))
}

fn forward(
    gateway: Gateway,
    spool: Arc<Mutex<Spool>>,
    running: Arc<AtomicBool>,
    stats: Arc<Stats>,
) {
    let mut next_heartbeat = Instant::now();
    let mut next_integrity_check = Instant::now() + Duration::from_secs(60);
    let mut retry_at = Instant::now();
    let mut backoff = 1;
    let mut singles = 0;
    let mut delivered = 0u64;
    let secure = gateway.url.scheme() == "https";
    while running.load(Ordering::Acquire) {
        if Instant::now() >= next_integrity_check {
            if let Err(error) = integrity::verify_installed() {
                // Preserve the existing process to keep reporting evidence.
                eprintln!("sensor integrity check failed: {error}");
                stats.degraded.store(true, Ordering::Relaxed);
            }
            next_integrity_check = Instant::now() + Duration::from_secs(60);
        }
        if secure
            && Instant::now() >= next_heartbeat
            && let Some((host, version)) = stats.identity.get()
        {
            let queued = spool.lock().unwrap().depth;
            let data = serde_json::json!({
                "host_id": host, "os": env::consts::OS, "version": version,
                "queued": queued, "delivered": delivered,
                "dropped": stats.dropped.load(Ordering::Relaxed),
                "degraded": stats.degraded.load(Ordering::Relaxed),
            });
            match gateway.post("/v1/heartbeat", data.to_string()) {
                Ok(StatusCode::NO_CONTENT) => {}
                result => eprintln!("heartbeat failed: {result:?}"),
            }
            next_heartbeat = Instant::now() + Duration::from_secs(30);
        }
        if !running.load(Ordering::Acquire) {
            break;
        }
        if Instant::now() < retry_at {
            thread::park_timeout(Duration::from_millis(250));
            continue;
        }
        let limit = if secure && singles == 0 { 64 } else { 1 };
        let result = spool.lock().unwrap().peek(limit);
        let batch = match result {
            Ok(batch) if batch.events.is_empty() => {
                thread::park_timeout(Duration::from_millis(250));
                continue;
            }
            Ok(batch) => batch,
            Err(e) => {
                eprintln!("outbox read failed: {e}");
                retry_at = Instant::now() + Duration::from_secs(1);
                continue;
            }
        };
        let count = batch.events.len();
        // Never hold the outbox lock across a network call. A failure to
        // confirm delivery leaves the same event IDs available for replay.
        match gateway.publish(&batch.events) {
            Ok(StatusCode::ACCEPTED) => delivered += count as u64,
            Ok(
                StatusCode::BAD_REQUEST
                | StatusCode::PAYLOAD_TOO_LARGE
                | StatusCode::UNPROCESSABLE_ENTITY,
            ) => {
                if count > 1 {
                    singles = count;
                    continue;
                }
                eprintln!("gateway rejected invalid event");
                stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
            result => {
                eprintln!("delivery unconfirmed; retrying in {backoff}s: {result:?}");
                retry_at = Instant::now() + Duration::from_secs(backoff);
                backoff = (backoff * 2).min(30);
                continue;
            }
        }
        backoff = 1;
        singles = singles.saturating_sub(1);
        if let Err(e) = spool.lock().unwrap().remove(batch) {
            eprintln!("outbox commit failed: {e}");
            retry_at = Instant::now() + Duration::from_secs(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    #[test]
    fn rejects_unsafe_configuration() {
        for url in [
            "http://sensor.example/v1/events",
            "https://sensor.example/v1/events",
            "http://localhost/other",
            "http://user@localhost/v1/events",
        ] {
            assert!(Gateway::new(url, false, None, None, None).is_err());
        }
        assert!(Gateway::new(LOCAL_URL, true, None, None, None).is_err());
        assert!(Gateway::new(LOCAL_URL, false, Some("ca".into()), None, None).is_err());
    }

    #[test]
    fn retains_unconfirmed_events_until_explicit_acknowledgment() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/events", listener.local_addr().unwrap());
        let gateway = Gateway::new(&url, false, None, None, None).unwrap();
        let server = thread::spawn(move || {
            for (status, n) in [(503, 1), (307, 1), (200, 1), (202, 1), (400, 2), (202, 3)] {
                let (mut conn, _) = listener.accept().unwrap();
                let mut buf = [0; 1024];
                let mut used = 0;
                while !buf[..used].ends_with(b"}") {
                    let n = conn.read(&mut buf[used..]).unwrap();
                    assert!(n > 0);
                    used += n;
                }
                assert!(buf.starts_with(b"POST /v1/events "));
                assert!(buf[..used].ends_with(format!("{{\"n\":{n}}}").as_bytes()));
                write!(conn, "HTTP/1.1 {status} Test\r\nLocation: /other\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        let running = Arc::new(AtomicBool::new(true));
        let (tx, worker) =
            start_workers(gateway, Spool::open(None).unwrap(), running.clone()).unwrap();
        for n in 1..=3 {
            tx.try_send(format!("{{\"n\":{n}}}")).unwrap();
        }
        server.join().unwrap();
        running.store(false, Ordering::Release);
        worker.join().unwrap();
        assert_eq!(tx.stats.dropped.load(Ordering::Relaxed), 1);
    }
}
