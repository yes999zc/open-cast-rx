//! SSRF-hardened HTTP audio stream opener with manual `<= 3` hop redirects, monotonic
//! `PublicOnly` SSRF latch, self-listen-port blocking, and audio MIME/payload validation.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use reqwest::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use reqwest::StatusCode;
use tokio::time::timeout;
use url::{Host, Url};

use crate::{CastError, UrlGuard, UrlPolicy};

/// Maximum number of HTTP redirects followed when opening a DLNA media URI.
pub const MAX_REDIRECT_HOPS: usize = 3;

/// Connect/header timeout when opening an upstream media HTTP stream.
const HTTP_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Opened and SSRF/MIME-validated HTTP audio stream ready for decoding.
pub struct ValidatedAudioStream {
    /// Final resolved URL after validated redirects.
    pub final_url: Url,
    /// Raw `Content-Type` header if provided by the server.
    pub content_type: Option<String>,
    /// Total byte length if advertised by `Content-Length`.
    pub content_length: Option<u64>,
    /// `true` when the server advertised `Accept-Ranges: bytes` or a finite `Content-Length`.
    pub seekable: bool,
    /// First non-empty audio chunk peeked and content-sniffed during open.
    pub(crate) first_chunk: Vec<u8>,
    /// Remaining streaming HTTP response body.
    pub(crate) response: reqwest::Response,
}

/// Returns `true` when `ip` is a public routable address (neither loopback, link-local,
/// unspecified, multicast, RFC 1918 private, RFC 6598 CGNAT, nor RFC 4193 IPv6 ULA).
#[must_use]
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ipv4(mapped);
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            !v6.is_unspecified()
                && !v6.is_loopback()
                && !v6.is_multicast()
                && !is_link_local
                && !is_ula
        }
    }
}

fn is_public_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    !v4.is_unspecified()
        && o[0] != 0
        && !v4.is_loopback()
        && !v4.is_private()
        && !v4.is_link_local()
        && !v4.is_multicast()
        && !v4.is_broadcast()
        && !is_cgnat
}

/// Validate a single URL hop under `base_guard` with a monotonic `PublicOnly` SSRF latch.
///
/// Once any hop resolves to a public address, `*public_latch` latches to `true` permanently for
/// the redirect chain so a public server can never `302`-redirect into LAN or loopback endpoints.
pub async fn validate_redirect_hop(
    url: &Url,
    base_guard: &UrlGuard,
    listen_port: u16,
    public_latch: &mut bool,
) -> Result<(), CastError> {
    let active_guard = effective_hop_guard(base_guard, listen_port, *public_latch);
    active_guard.validate_url(url)?;

    let port = url
        .port_or_known_default()
        .ok_or_else(|| CastError::InvalidUrl("URL missing port".to_owned()))?;

    let mut saw_public = false;
    match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            active_guard.validate_ip(ip, Some(port))?;
            if is_public_ip(ip) {
                saw_public = true;
            }
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            active_guard.validate_ip(ip, Some(port))?;
            if is_public_ip(ip) {
                saw_public = true;
            }
        }
        Some(Host::Domain(domain)) => {
            let addrs = timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((domain, port)),
            )
            .await
            .map_err(|_| CastError::Timeout(format!("DNS lookup timed out for '{domain}'")))?
            .map_err(|e| CastError::InvalidUrl(format!("DNS lookup failed for '{domain}': {e}")))?;

            let mut any = false;
            for addr in addrs {
                any = true;
                active_guard.validate_ip(addr.ip(), Some(port))?;
                if is_public_ip(addr.ip()) {
                    saw_public = true;
                }
            }
            if !any {
                return Err(CastError::InvalidUrl(format!(
                    "DNS lookup returned zero addresses for '{domain}'"
                )));
            }
        }
        None => return Err(CastError::InvalidUrl("URL missing host".to_owned())),
    }

    if saw_public {
        *public_latch = true;
    }
    Ok(())
}

fn effective_hop_guard(base_guard: &UrlGuard, listen_port: u16, public_latch: bool) -> UrlGuard {
    let guard = if public_latch {
        UrlGuard::new(UrlPolicy::PublicOnly)
            .with_schemes(&["http", "https"])
            .with_block_loopback(true)
            .with_self_ips(base_guard.blocked_self_ips())
    } else {
        base_guard.clone()
    };
    if listen_port != 0 {
        guard.block_self_port(listen_port)
    } else {
        guard
    }
}

/// Validate `Content-Type` header for DLNA audio playback (rejects HTML/JSON/XML/HLS/text/image).
pub fn validate_audio_content_type(content_type: Option<&str>) -> Result<(), CastError> {
    let Some(raw) = content_type else {
        return Ok(());
    };
    let mime = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime.is_empty() {
        return Ok(());
    }
    if matches!(
        mime.as_str(),
        "application/vnd.apple.mpegurl"
            | "application/x-mpegurl"
            | "audio/mpegurl"
            | "audio/x-mpegurl"
    ) {
        return Err(CastError::Protocol(format!(
            "HLS/M3U playlist MIME '{mime}' is not a direct audio stream"
        )));
    }
    if mime.starts_with("audio/")
        || matches!(
            mime.as_str(),
            "application/ogg" | "application/octet-stream" | "application/flac"
        )
    {
        return Ok(());
    }
    Err(CastError::Protocol(format!(
        "rejected non-audio Content-Type '{mime}'"
    )))
}

/// Reject obvious non-audio text/HTML/JSON/XML/HLS payloads even if sent with `octet-stream`.
pub fn sniff_reject_non_audio(prefix: &[u8]) -> Result<(), CastError> {
    let trimmed = prefix
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .take(32)
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Ok(());
    }
    let upper = String::from_utf8_lossy(&trimmed).to_ascii_uppercase();
    if upper.starts_with("#EXTM3U")
        || upper.starts_with("<!DOCTYPE")
        || upper.starts_with("<HTML")
        || upper.starts_with("<?XML")
        || upper.starts_with("{\"")
        || upper.starts_with("[{\"")
    {
        return Err(CastError::Protocol(
            "rejected non-audio payload (HTML/JSON/XML/HLS detected)".to_owned(),
        ));
    }
    Ok(())
}

/// Open an upstream media URI with manual `<= 3` hop redirects, monotonic `Public` SSRF latch,
/// self-port blocking, `2xx` enforcement, and audio MIME/payload validation.
pub async fn open_validated_audio_stream(
    client: &reqwest::Client,
    raw_uri: &str,
    base_guard: &UrlGuard,
    listen_port: u16,
    initial_public_latch: bool,
) -> Result<ValidatedAudioStream, CastError> {
    let mut current = Url::parse(raw_uri)
        .map_err(|e| CastError::InvalidUrl(format!("malformed media URI: {e}")))?;
    let mut public_latch = initial_public_latch;

    for hop in 0..=MAX_REDIRECT_HOPS {
        validate_redirect_hop(&current, base_guard, listen_port, &mut public_latch).await?;

        let resp = timeout(HTTP_OPEN_TIMEOUT, client.get(current.clone()).send())
            .await
            .map_err(|_| CastError::Timeout("upstream media HTTP open timed out".to_owned()))?
            .map_err(|e| CastError::Transport(format!("upstream media HTTP error: {e}")))?;

        if let Some(remote) = resp.remote_addr() {
            let hop_guard = effective_hop_guard(base_guard, listen_port, public_latch);
            hop_guard.validate_ip(remote.ip(), Some(remote.port()))?;
            if is_public_ip(remote.ip()) {
                public_latch = true;
            }
        }

        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if hop >= MAX_REDIRECT_HOPS {
                return Err(CastError::Transport(format!(
                    "media URI exceeded maximum {MAX_REDIRECT_HOPS} redirects"
                )));
            }
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    CastError::Transport("redirect response missing Location header".to_owned())
                })?;
            current = current
                .join(loc)
                .map_err(|e| CastError::InvalidUrl(format!("invalid redirect Location: {e}")))?;
            continue;
        }

        if status != StatusCode::OK && status != StatusCode::PARTIAL_CONTENT {
            return Err(CastError::Transport(format!(
                "upstream media HTTP status {status}"
            )));
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        validate_audio_content_type(content_type.as_deref())?;

        let content_length = resp
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let accept_ranges = resp
            .headers()
            .get(ACCEPT_RANGES)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("bytes"));
        let seekable = accept_ranges || content_length.is_some();

        let mut resp = resp;
        let first_chunk = match timeout(HTTP_OPEN_TIMEOUT, resp.chunk()).await {
            Ok(Ok(Some(bytes))) if !bytes.is_empty() => bytes.to_vec(),
            Ok(Ok(_)) => {
                return Err(CastError::Transport(
                    "upstream media returned empty body".to_owned(),
                ));
            }
            Ok(Err(e)) => {
                return Err(CastError::Transport(format!(
                    "failed reading initial media chunk: {e}"
                )));
            }
            Err(_) => {
                return Err(CastError::Timeout(
                    "timed out waiting for initial media bytes".to_owned(),
                ));
            }
        };
        sniff_reject_non_audio(&first_chunk)?;

        return Ok(ValidatedAudioStream {
            final_url: current,
            content_type,
            content_length,
            seekable,
            first_chunk,
            response: resp,
        });
    }

    Err(CastError::Transport(
        "media redirect loop terminated unexpectedly".to_owned(),
    ))
}
