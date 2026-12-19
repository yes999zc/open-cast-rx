//! Clean-room UPnP GENA (`SUBSCRIBE` / `UNSUBSCRIBE` / coalesced `NOTIFY`) eventing manager.
//!
//! Security & liveness invariants:
//! - Hard cap on active subscriptions (`MAX_GENA_SUBSCRIBERS = 32`) with automatic expiry pruning.
//! - Clamped subscription lifetime (`10..=1800` seconds).
//! - Every callback URL (and its resolved IP addresses) is validated through [`crate::UrlGuard`]
//!   with self-listen-port blocking.
//! - Non-blocking coalesced delivery with a short per-request timeout (`<= 3 s`); failing or
//!   expired subscribers are pruned cleanly and never stall SOAP or audio playback.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Method;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio::time::timeout;
use url::Url;

use crate::{CastCancelToken, CastError, UrlGuard};

/// Hard cap on concurrent GENA subscriptions across all services.
pub const MAX_GENA_SUBSCRIBERS: usize = 32;

/// Maximum permitted GENA subscription lifetime (seconds).
pub const MAX_GENA_TIMEOUT_SECS: u64 = 1_800;

/// Minimum permitted GENA subscription lifetime (seconds).
pub const MIN_GENA_TIMEOUT_SECS: u64 = 10;

/// Default GENA subscription lifetime when client omits `TIMEOUT` or requests `Second-infinite`.
pub const DEFAULT_GENA_TIMEOUT_SECS: u64 = 300;

/// Upper bound for each outbound GENA `NOTIFY` HTTP request.
pub const GENA_NOTIFY_TIMEOUT: Duration = Duration::from_secs(3);

/// Default debounce window for coalescing rapid state transitions into one `LastChange` event.
pub const DEFAULT_GENA_COALESCE_WINDOW: Duration = Duration::from_millis(60);

/// UPnP service event endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenaService {
    /// `/evt/avtransport`
    AvTransport,
    /// `/evt/renderingcontrol`
    RenderingControl,
    /// `/evt/connectionmanager`
    ConnectionManager,
}

impl GenaService {
    fn dirty_bit(self) -> u8 {
        match self {
            Self::AvTransport => 0b001,
            Self::RenderingControl => 0b010,
            Self::ConnectionManager => 0b100,
        }
    }
}

/// Error returned by GENA subscription HTTP handlers with corresponding HTTP status code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenaHttpError {
    /// HTTP status code (`400`, `412`, `503`).
    pub status: u16,
    /// Short HTTP status reason / diagnostic message.
    pub reason: String,
}

impl GenaHttpError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            reason: msg.into(),
        }
    }

    fn precondition_failed(msg: impl Into<String>) -> Self {
        Self {
            status: 412,
            reason: msg.into(),
        }
    }

    fn service_unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: 503,
            reason: msg.into(),
        }
    }
}

/// Confirmed GENA subscription lease returned in HTTP `200 OK` headers (`SID`, `TIMEOUT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenaLease {
    /// Generated subscription identifier (`uuid:...`).
    pub sid: String,
    /// Granted subscription lifetime in seconds (`<= MAX_GENA_TIMEOUT_SECS`).
    pub timeout_secs: u64,
}

#[derive(Debug, Clone)]
struct Subscription {
    sid: String,
    service: GenaService,
    callback: Url,
    expires_at: Instant,
    next_seq: u32,
}

struct GenaInner {
    subs: HashMap<String, Subscription>,
    avt_xml: String,
    rcs_xml: String,
    cm_xml: String,
    dirty_mask: u8,
}

/// Shared GENA subscription registry and coalesced event dispatcher.
#[derive(Clone)]
pub struct GenaHub {
    inner: Arc<Mutex<GenaInner>>,
    url_guard: Arc<UrlGuard>,
    notify: Arc<Notify>,
    initial_tx: mpsc::Sender<String>,
    max_subscribers: usize,
    coalesce_window: Duration,
}

impl GenaHub {
    /// Construct a GENA hub and spawn its background coalescing notifier task.
    pub fn spawn(
        url_guard: UrlGuard,
        initial_avt_xml: String,
        initial_rcs_xml: String,
        initial_cm_xml: String,
        coalesce_window: Duration,
        cancel: CastCancelToken,
    ) -> Result<(Self, tokio::task::JoinHandle<()>), CastError> {
        let http_client = reqwest::Client::builder()
            .timeout(GENA_NOTIFY_TIMEOUT)
            .connect_timeout(GENA_NOTIFY_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| CastError::Transport(format!("GENA HTTP client init failed: {e}")))?;

        let (initial_tx, initial_rx) = mpsc::channel(MAX_GENA_SUBSCRIBERS * 2);
        let hub = Self {
            inner: Arc::new(Mutex::new(GenaInner {
                subs: HashMap::new(),
                avt_xml: initial_avt_xml,
                rcs_xml: initial_rcs_xml,
                cm_xml: initial_cm_xml,
                dirty_mask: 0,
            })),
            url_guard: Arc::new(url_guard),
            notify: Arc::new(Notify::new()),
            initial_tx,
            max_subscribers: MAX_GENA_SUBSCRIBERS,
            coalesce_window,
        };

        let worker_hub = hub.clone();
        let handle = tokio::spawn(async move {
            run_gena_dispatcher(worker_hub, http_client, initial_rx, cancel).await;
        });
        Ok((hub, handle))
    }

    /// Update the latest XML event body for `service` and schedule coalesced delivery.
    pub async fn publish(&self, service: GenaService, xml: String) {
        let mut guard = self.inner.lock().await;
        match service {
            GenaService::AvTransport => guard.avt_xml = xml,
            GenaService::RenderingControl => guard.rcs_xml = xml,
            GenaService::ConnectionManager => guard.cm_xml = xml,
        }
        guard.dirty_mask |= service.dirty_bit();
        drop(guard);
        self.notify.notify_one();
    }

    /// Current active (non-expired) subscriber count.
    pub async fn subscriber_count(&self) -> usize {
        let mut guard = self.inner.lock().await;
        prune_expired(&mut guard.subs, Instant::now());
        guard.subs.len()
    }

    /// Register a new GENA subscription after validating `CALLBACK` via [`UrlGuard`] and DNS.
    pub async fn subscribe(
        &self,
        service: GenaService,
        nt_header: Option<&str>,
        callback_header: Option<&str>,
        timeout_header: Option<&str>,
    ) -> Result<GenaLease, GenaHttpError> {
        let nt = nt_header
            .map(str::trim)
            .filter(|v| v.eq_ignore_ascii_case("upnp:event"));
        if nt.is_none() {
            return Err(GenaHttpError::precondition_failed(
                "missing or invalid NT header",
            ));
        }

        let raw_cb = callback_header
            .and_then(parse_callback_url)
            .ok_or_else(|| GenaHttpError::precondition_failed("missing or malformed CALLBACK"))?;

        let validated = validate_callback_url(raw_cb, &self.url_guard)
            .await
            .map_err(|e| GenaHttpError::precondition_failed(format!("blocked callback: {e}")))?;

        let timeout_secs = parse_timeout_secs(timeout_header);
        let sid = generate_uuid_sid();
        let now = Instant::now();

        {
            let mut guard = self.inner.lock().await;
            prune_expired(&mut guard.subs, now);
            if guard.subs.len() >= self.max_subscribers {
                return Err(GenaHttpError::service_unavailable(
                    "maximum GENA subscribers reached",
                ));
            }
            guard.subs.insert(
                sid.clone(),
                Subscription {
                    sid: sid.clone(),
                    service,
                    callback: validated,
                    expires_at: now + Duration::from_secs(timeout_secs),
                    next_seq: 0,
                },
            );
        }

        // Queue initial SEQ: 0 event on the background dispatcher (never stalls SUBSCRIBE).
        let _ = self.initial_tx.try_send(sid.clone());
        Ok(GenaLease { sid, timeout_secs })
    }

    /// Renew an existing GENA subscription lease.
    pub async fn renew(
        &self,
        service: GenaService,
        sid: &str,
        timeout_header: Option<&str>,
    ) -> Result<GenaLease, GenaHttpError> {
        let timeout_secs = parse_timeout_secs(timeout_header);
        let now = Instant::now();
        let mut guard = self.inner.lock().await;
        prune_expired(&mut guard.subs, now);
        let Some(sub) = guard.subs.get_mut(sid.trim()) else {
            return Err(GenaHttpError::precondition_failed("unknown or expired SID"));
        };
        if sub.service != service {
            return Err(GenaHttpError::precondition_failed(
                "SID does not match service",
            ));
        }
        sub.expires_at = now + Duration::from_secs(timeout_secs);
        Ok(GenaLease {
            sid: sub.sid.clone(),
            timeout_secs,
        })
    }

    /// Remove an existing GENA subscription.
    pub async fn unsubscribe(&self, service: GenaService, sid: &str) -> Result<(), GenaHttpError> {
        let trimmed = sid.trim();
        if trimmed.is_empty() {
            return Err(GenaHttpError::bad_request("missing SID header"));
        }
        let mut guard = self.inner.lock().await;
        prune_expired(&mut guard.subs, Instant::now());
        match guard.subs.get(trimmed) {
            Some(sub) if sub.service == service => {
                guard.subs.remove(trimmed);
                Ok(())
            }
            _ => Err(GenaHttpError::precondition_failed("unknown or expired SID")),
        }
    }

    async fn remove_sid(&self, sid: &str) {
        let mut guard = self.inner.lock().await;
        guard.subs.remove(sid);
    }
}

/// Extract the first `<http://...>` or `<https://...>` callback URL from a GENA `CALLBACK` header.
#[must_use]
pub fn parse_callback_url(header: &str) -> Option<&str> {
    let start = header.find('<')?;
    let rest = &header[start + 1..];
    let end = rest.find('>')?;
    let inner = rest[..end].trim();
    if inner.is_empty() {
        None
    } else {
        Some(inner)
    }
}

/// Parse and clamp a GENA `TIMEOUT` header (`Second-300`, `Second-infinite`, etc.).
#[must_use]
pub fn parse_timeout_secs(header: Option<&str>) -> u64 {
    let Some(raw) = header.map(str::trim) else {
        return DEFAULT_GENA_TIMEOUT_SECS;
    };
    let lower = raw.to_ascii_lowercase();
    let Some(val) = lower.strip_prefix("second-") else {
        return DEFAULT_GENA_TIMEOUT_SECS;
    };
    if val == "infinite" {
        return MAX_GENA_TIMEOUT_SECS;
    }
    match val.parse::<u64>() {
        Ok(secs) => secs.clamp(MIN_GENA_TIMEOUT_SECS, MAX_GENA_TIMEOUT_SECS),
        Err(_) => DEFAULT_GENA_TIMEOUT_SECS,
    }
}

async fn validate_callback_url(raw: &str, guard: &UrlGuard) -> Result<Url, CastError> {
    let parsed = guard.validate(raw)?;
    validate_resolved_host(&parsed, guard).await?;
    Ok(parsed)
}

pub(crate) async fn validate_resolved_host(url: &Url, guard: &UrlGuard) -> Result<(), CastError> {
    let port = url
        .port_or_known_default()
        .ok_or_else(|| CastError::InvalidUrl("missing port".to_owned()))?;
    match url.host() {
        Some(url::Host::Ipv4(v4)) => guard.validate_ip(std::net::IpAddr::V4(v4), Some(port)),
        Some(url::Host::Ipv6(v6)) => guard.validate_ip(std::net::IpAddr::V6(v6), Some(port)),
        Some(url::Host::Domain(host)) => {
            let addrs = timeout(
                Duration::from_secs(2),
                tokio::net::lookup_host((host, port)),
            )
            .await
            .map_err(|_| CastError::Timeout(format!("DNS lookup timed out for {host}")))?
            .map_err(|e| CastError::InvalidUrl(format!("DNS lookup failed for {host}: {e}")))?;

            let mut any = false;
            for addr in addrs {
                any = true;
                guard.validate_ip(addr.ip(), Some(port))?;
            }
            if !any {
                return Err(CastError::InvalidUrl(format!(
                    "DNS lookup returned zero addresses for {host}"
                )));
            }
            Ok(())
        }
        None => Err(CastError::InvalidUrl("missing host".to_owned())),
    }
}

fn prune_expired(subs: &mut HashMap<String, Subscription>, now: Instant) {
    subs.retain(|_, s| s.expires_at > now);
}

fn next_gena_seq(cur: u32) -> u32 {
    if cur == u32::MAX {
        1
    } else {
        cur + 1
    }
}

pub(crate) fn generate_uuid_sid() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    // RFC 4122 v4 variant bits.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

struct DeliveryJob {
    sid: String,
    callback: Url,
    seq: u32,
    xml: String,
}

async fn run_gena_dispatcher(
    hub: GenaHub,
    client: reqwest::Client,
    mut initial_rx: mpsc::Receiver<String>,
    cancel: CastCancelToken,
) {
    let notify_method = Method::from_bytes(b"NOTIFY").unwrap_or(Method::POST);

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            Some(sid) = initial_rx.recv() => {
                if let Some(job) = take_initial_job(&hub, &sid).await {
                    deliver_job(&hub, &client, &notify_method, job).await;
                }
            }
            () = hub.notify.notified() => {
                // Coalesce rapid bursts over the debounce window.
                if !hub.coalesce_window.is_zero() {
                    tokio::select! {
                        () = cancel.cancelled() => break,
                        () = tokio::time::sleep(hub.coalesce_window) => {}
                    }
                }
                let jobs = take_dirty_jobs(&hub).await;
                for job in jobs {
                    if cancel.is_cancelled() {
                        break;
                    }
                    deliver_job(&hub, &client, &notify_method, job).await;
                }
            }
        }
    }
}

async fn take_initial_job(hub: &GenaHub, sid: &str) -> Option<DeliveryJob> {
    let now = Instant::now();
    let mut guard = hub.inner.lock().await;
    prune_expired(&mut guard.subs, now);
    let (service, callback, seq) = {
        let sub = guard.subs.get_mut(sid)?;
        if sub.next_seq != 0 {
            return None;
        }
        let seq = sub.next_seq;
        sub.next_seq = next_gena_seq(seq);
        (sub.service, sub.callback.clone(), seq)
    };
    let xml = match service {
        GenaService::AvTransport => guard.avt_xml.clone(),
        GenaService::RenderingControl => guard.rcs_xml.clone(),
        GenaService::ConnectionManager => guard.cm_xml.clone(),
    };
    Some(DeliveryJob {
        sid: sid.to_owned(),
        callback,
        seq,
        xml,
    })
}

async fn take_dirty_jobs(hub: &GenaHub) -> Vec<DeliveryJob> {
    let now = Instant::now();
    let mut guard = hub.inner.lock().await;
    prune_expired(&mut guard.subs, now);
    let mask = guard.dirty_mask;
    guard.dirty_mask = 0;
    if mask == 0 {
        return Vec::new();
    }
    let avt_xml = guard.avt_xml.clone();
    let rcs_xml = guard.rcs_xml.clone();
    let cm_xml = guard.cm_xml.clone();

    let mut jobs = Vec::new();
    for sub in guard.subs.values_mut() {
        if (mask & sub.service.dirty_bit()) == 0 {
            continue;
        }
        let seq = sub.next_seq;
        sub.next_seq = next_gena_seq(seq);
        let xml = match sub.service {
            GenaService::AvTransport => avt_xml.clone(),
            GenaService::RenderingControl => rcs_xml.clone(),
            GenaService::ConnectionManager => cm_xml.clone(),
        };
        jobs.push(DeliveryJob {
            sid: sub.sid.clone(),
            callback: sub.callback.clone(),
            seq,
            xml,
        });
    }
    jobs
}

async fn deliver_job(hub: &GenaHub, client: &reqwest::Client, method: &Method, job: DeliveryJob) {
    if validate_resolved_host(&job.callback, &hub.url_guard)
        .await
        .is_err()
    {
        hub.remove_sid(&job.sid).await;
        return;
    }

    let req = client
        .request(method.clone(), job.callback.clone())
        .header("NT", "upnp:event")
        .header("NTS", "upnp:propchange")
        .header("SID", &job.sid)
        .header("SEQ", job.seq.to_string())
        .header("CONTENT-TYPE", "text/xml; charset=\"utf-8\"")
        .body(job.xml);

    let ok = match timeout(GENA_NOTIFY_TIMEOUT, req.send()).await {
        Ok(Ok(resp)) => {
            let remote_ok = match resp.remote_addr() {
                Some(remote) => hub
                    .url_guard
                    .validate_ip(remote.ip(), Some(remote.port()))
                    .is_ok(),
                None => true,
            };
            remote_ok && resp.status().is_success()
        }
        _ => false,
    };
    if !ok {
        hub.remove_sid(&job.sid).await;
    }
}
