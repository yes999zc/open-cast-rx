//! Clean-room SSDP multicast discovery (`M-SEARCH`) and lifecycle advertisement
//! (`NOTIFY ssdp:alive` / `NOTIFY ssdp:byebye`) for UPnP MediaRenderer:1.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::time::{interval, sleep, timeout, MissedTickBehavior};

use crate::dlna::xml::{
    DEVICE_MEDIA_RENDERER, SERVICE_AV_TRANSPORT, SERVICE_CONNECTION_MANAGER,
    SERVICE_RENDERING_CONTROL,
};
use crate::{CastCancelToken, CastError};

/// Standard IPv4 SSDP multicast group (`239.255.255.250`).
pub const SSDP_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Standard SSDP UDP port (`1900`).
pub const SSDP_PORT: u16 = 1900;

/// Default `CACHE-CONTROL: max-age` advertised in SSDP packets (seconds).
pub const DEFAULT_CACHE_MAX_AGE_SECS: u32 = 1800;

/// Delay between the first and second startup `NOTIFY ssdp:alive` bursts.
const STARTUP_SECOND_BURST_DELAY: Duration = Duration::from_millis(100);

/// Maximum concurrent delayed `M-SEARCH` reply tasks to bound memory under floods.
const MAX_INFLIGHT_MSEARCH_REPLIES: usize = 32;

/// Upper bound for sending `NOTIFY ssdp:byebye` packets during shutdown.
const BYEBYE_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(500);

/// UPnP `SERVER` header value.
pub const SSDP_SERVER_HEADER: &str = "open-cast-rx/0.1 UPnP/1.0 DLNA-DMR/1.5";

/// SSDP transport and timing configuration.
#[derive(Debug, Clone)]
pub struct SsdpConfig {
    /// Multicast destination for `NOTIFY` packets (default `239.255.255.250:1900`).
    pub multicast_addr: SocketAddr,
    /// Optional explicit UDP bind address.
    ///
    /// When `None`, binds `0.0.0.0:1900` with `SO_REUSEADDR`/`SO_REUSEPORT` and joins the IPv4
    /// SSDP multicast group. When `Some(addr)` (for example `127.0.0.1:0` in deterministic
    /// loopback tests), binds `addr` directly without joining LAN multicast.
    pub bind_addr: Option<SocketAddr>,
    /// Optional explicit destination for `NOTIFY ssdp:alive` / `ssdp:byebye` packets
    /// (defaults to `multicast_addr`; useful for deterministic loopback tests).
    pub notify_target: Option<SocketAddr>,
    /// `CACHE-CONTROL: max-age` value in seconds.
    pub max_age_secs: u32,
    /// Periodic interval between `NOTIFY ssdp:alive` refresh bursts.
    pub notify_interval: Duration,
    /// Upper bound on randomized `M-SEARCH` response jitter (clamped by request `MX`).
    pub max_jitter_ms: u64,
}

impl Default for SsdpConfig {
    fn default() -> Self {
        Self {
            multicast_addr: SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST_V4, SSDP_PORT)),
            bind_addr: None,
            notify_target: None,
            max_age_secs: DEFAULT_CACHE_MAX_AGE_SECS,
            notify_interval: Duration::from_secs(60),
            max_jitter_ms: 250,
        }
    }
}

/// A single SSDP advertisement target `(NT/ST, USN)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpTarget {
    /// Notification Type (`NT`) or Search Target (`ST`).
    pub target: String,
    /// Unique Service Name (`USN`).
    pub usn: String,
}

/// Build the canonical 6 SSDP targets for a UPnP `MediaRenderer:1` device.
#[must_use]
pub fn build_dmr_targets(udn: &str) -> Vec<SsdpTarget> {
    vec![
        SsdpTarget {
            target: "upnp:rootdevice".to_owned(),
            usn: format!("{udn}::upnp:rootdevice"),
        },
        SsdpTarget {
            target: udn.to_owned(),
            usn: udn.to_owned(),
        },
        SsdpTarget {
            target: DEVICE_MEDIA_RENDERER.to_owned(),
            usn: format!("{udn}::{DEVICE_MEDIA_RENDERER}"),
        },
        SsdpTarget {
            target: SERVICE_AV_TRANSPORT.to_owned(),
            usn: format!("{udn}::{SERVICE_AV_TRANSPORT}"),
        },
        SsdpTarget {
            target: SERVICE_RENDERING_CONTROL.to_owned(),
            usn: format!("{udn}::{SERVICE_RENDERING_CONTROL}"),
        },
        SsdpTarget {
            target: SERVICE_CONNECTION_MANAGER.to_owned(),
            usn: format!("{udn}::{SERVICE_CONNECTION_MANAGER}"),
        },
    ]
}

/// Format the HTTP `LOCATION` URL advertised by SSDP (bracketed for IPv6).
#[must_use]
pub fn format_location_url(advertise_ip: IpAddr, http_port: u16) -> String {
    match advertise_ip {
        IpAddr::V4(v4) => format!("http://{v4}:{http_port}/description.xml"),
        IpAddr::V6(v6) => format!("http://[{v6}]:{http_port}/description.xml"),
    }
}

/// Resolve a non-loopback IP address to advertise in SSDP `LOCATION`.
///
/// Never silently falls back to `127.0.0.1` in production multicast mode. When `allow_loopback`
/// is `true` (explicit unicast/loopback test mode), a configured loopback IP is permitted.
pub fn resolve_advertise_ip(
    configured: Option<IpAddr>,
    allow_loopback: bool,
) -> Result<IpAddr, CastError> {
    if let Some(ip) = configured {
        if ip.is_unspecified() {
            return Err(CastError::Transport(
                "SSDP advertise_ip cannot be unspecified (0.0.0.0 / ::)".to_owned(),
            ));
        }
        if ip.is_loopback() && !allow_loopback {
            return Err(CastError::Transport(
                "SSDP advertise_ip cannot be loopback in multicast mode".to_owned(),
            ));
        }
        return Ok(ip);
    }

    // Non-sending UDP route probe using RFC 5737 TEST-NET-1 and SSDP multicast group.
    for probe in ["192.0.2.1:80", "239.255.255.250:1900"] {
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(probe).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    let ip = local.ip();
                    if !ip.is_unspecified() && !ip.is_loopback() {
                        return Ok(ip);
                    }
                }
            }
        }
    }

    Err(CastError::Transport(
        "unable to detect a non-loopback local IP for SSDP LOCATION; set DlnaRendererConfig::advertise_ip"
            .to_owned(),
    ))
}

/// Parsed SSDP `M-SEARCH` request fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMSearch {
    /// Requested Search Target (`ST`).
    pub st: String,
    /// Requested maximum delay in seconds (`MX`), clamped to `1..=5`.
    pub mx_secs: u64,
}

/// Parse an incoming UDP datagram as an SSDP `M-SEARCH` request.
#[must_use]
pub fn parse_msearch(datagram: &[u8]) -> Option<ParsedMSearch> {
    let text = std::str::from_utf8(datagram).ok()?;
    let mut lines = text.lines();
    let req_line = lines.next()?.trim();
    if !req_line.eq_ignore_ascii_case("M-SEARCH * HTTP/1.1") {
        return None;
    }

    let mut man_ok = false;
    let mut st: Option<String> = None;
    let mut mx_secs: u64 = 1;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("MAN") {
            if val.eq_ignore_ascii_case("\"ssdp:discover\"")
                || val.eq_ignore_ascii_case("ssdp:discover")
            {
                man_ok = true;
            }
        } else if key.eq_ignore_ascii_case("ST") {
            st = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("MX") {
            if let Ok(parsed) = val.parse::<u64>() {
                mx_secs = parsed.clamp(1, 5);
            }
        }
    }

    if !man_ok {
        return None;
    }
    let st = st.filter(|s| !s.is_empty())?;
    Some(ParsedMSearch { st, mx_secs })
}

/// Return all matching [`SsdpTarget`]s for an incoming `M-SEARCH` `ST` header.
#[must_use]
pub fn match_msearch_targets(udn: &str, st: &str) -> Vec<SsdpTarget> {
    let all = build_dmr_targets(udn);
    if st.eq_ignore_ascii_case("ssdp:all") {
        return all;
    }
    all.into_iter()
        .filter(|t| t.target.eq_ignore_ascii_case(st))
        .collect()
}

/// Format an SSDP `M-SEARCH` unicast `HTTP/1.1 200 OK` response datagram.
#[must_use]
pub fn format_msearch_response(location: &str, max_age_secs: u32, target: &SsdpTarget) -> String {
    format!(
        "HTTP/1.1 200 OK\r\n\
CACHE-CONTROL: max-age={max_age_secs}\r\n\
EXT:\r\n\
LOCATION: {location}\r\n\
SERVER: {SSDP_SERVER_HEADER}\r\n\
ST: {st}\r\n\
USN: {usn}\r\n\
BOOTID.UPNP.ORG: 1\r\n\
CONFIGID.UPNP.ORG: 1\r\n\
\r\n",
        st = target.target,
        usn = target.usn,
    )
}

/// Format an SSDP `NOTIFY ssdp:alive` datagram.
#[must_use]
pub fn format_notify_alive(
    host: SocketAddr,
    location: &str,
    max_age_secs: u32,
    target: &SsdpTarget,
) -> String {
    format!(
        "NOTIFY * HTTP/1.1\r\n\
HOST: {host}\r\n\
CACHE-CONTROL: max-age={max_age_secs}\r\n\
LOCATION: {location}\r\n\
NT: {nt}\r\n\
NTS: ssdp:alive\r\n\
SERVER: {SSDP_SERVER_HEADER}\r\n\
USN: {usn}\r\n\
BOOTID.UPNP.ORG: 1\r\n\
CONFIGID.UPNP.ORG: 1\r\n\
\r\n",
        nt = target.target,
        usn = target.usn,
    )
}

/// Format an SSDP `NOTIFY ssdp:byebye` datagram.
#[must_use]
pub fn format_notify_byebye(host: SocketAddr, target: &SsdpTarget) -> String {
    format!(
        "NOTIFY * HTTP/1.1\r\n\
HOST: {host}\r\n\
NT: {nt}\r\n\
NTS: ssdp:byebye\r\n\
USN: {usn}\r\n\
BOOTID.UPNP.ORG: 1\r\n\
CONFIGID.UPNP.ORG: 1\r\n\
\r\n",
        nt = target.target,
        usn = target.usn,
    )
}

/// Bind the SSDP UDP socket (multicast with `SO_REUSEADDR`/`SO_REUSEPORT` or injected unicast).
pub(crate) fn bind_ssdp_socket(
    cfg: &SsdpConfig,
    advertise_ip: IpAddr,
) -> Result<UdpSocket, CastError> {
    if let Some(unicast_addr) = cfg.bind_addr {
        let domain = match unicast_addr {
            SocketAddr::V4(_) => Domain::IPV4,
            SocketAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        sock.bind(&unicast_addr.into())?;
        let std_sock: std::net::UdpSocket = sock.into();
        return Ok(UdpSocket::from_std(std_sock)?);
    }

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    {
        let _ = sock.set_reuse_port(true);
    }
    sock.set_nonblocking(true)?;
    let bind_v4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, cfg.multicast_addr.port());
    sock.bind(&SocketAddr::V4(bind_v4).into())?;

    let mcast_v4 = match cfg.multicast_addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => SSDP_MULTICAST_V4,
    };
    let iface_v4 = match advertise_ip {
        IpAddr::V4(v4) if !v4.is_loopback() => v4,
        _ => Ipv4Addr::UNSPECIFIED,
    };
    let _ = sock.set_multicast_loop_v4(true);
    let _ = sock.set_multicast_ttl_v4(4);
    if iface_v4 != Ipv4Addr::UNSPECIFIED {
        let _ = sock.set_multicast_if_v4(&iface_v4);
    }
    if let Err(err) = sock.join_multicast_v4(&mcast_v4, &iface_v4) {
        sock.join_multicast_v4(&mcast_v4, &Ipv4Addr::UNSPECIFIED)
            .map_err(|e| {
                CastError::Transport(format!("SSDP multicast join failed ({err}; fallback: {e})"))
            })?;
    }

    let std_sock: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

fn random_jitter_ms(max_ms: u64) -> u64 {
    if max_ms == 0 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return max_ms / 2;
    }
    u64::from_le_bytes(bytes) % (max_ms + 1)
}

async fn send_notify_burst(
    socket: &UdpSocket,
    dest: SocketAddr,
    host_header: SocketAddr,
    location: &str,
    max_age_secs: u32,
    targets: &[SsdpTarget],
    alive: bool,
) {
    for target in targets {
        let pkt = if alive {
            format_notify_alive(host_header, location, max_age_secs, target)
        } else {
            format_notify_byebye(host_header, target)
        };
        let _ = socket.send_to(pkt.as_bytes(), dest).await;
    }
}

/// Run the SSDP responder and periodic `NOTIFY` loop until `cancel` triggers.
pub(crate) async fn run_ssdp_loop(
    socket: Arc<UdpSocket>,
    cfg: SsdpConfig,
    udn: String,
    location: String,
    cancel: CastCancelToken,
) {
    let targets = build_dmr_targets(&udn);
    let notify_dest = cfg.notify_target.unwrap_or(cfg.multicast_addr);
    let reply_permits = Arc::new(Semaphore::new(MAX_INFLIGHT_MSEARCH_REPLIES));

    // Initial ssdp:alive announcement burst #1; schedule burst #2 (100 ms later) inside select!
    // so incoming M-SEARCH requests and cancellation remain immediately responsive.
    send_notify_burst(
        &socket,
        notify_dest,
        cfg.multicast_addr,
        &location,
        cfg.max_age_secs,
        &targets,
        true,
    )
    .await;

    let second_burst = sleep(STARTUP_SECOND_BURST_DELAY);
    tokio::pin!(second_burst);
    let mut second_burst_pending = true;

    let refresh_period = cfg
        .notify_interval
        .min(Duration::from_secs(u64::from(cfg.max_age_secs / 2).max(1)))
        .max(Duration::from_millis(50));
    let mut refresh = interval(refresh_period);
    refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
    refresh.tick().await; // consume immediate tick

    let mut buf = [0u8; 2048];
    loop {
        tokio::select! {
            () = cancel.cancelled() => {
                let _ = timeout(
                    BYEBYE_SHUTDOWN_TIMEOUT,
                    send_notify_burst(
                        &socket,
                        notify_dest,
                        cfg.multicast_addr,
                        &location,
                        cfg.max_age_secs,
                        &targets,
                        false,
                    ),
                ).await;
                break;
            }
            () = &mut second_burst, if second_burst_pending => {
                second_burst_pending = false;
                send_notify_burst(
                    &socket,
                    notify_dest,
                    cfg.multicast_addr,
                    &location,
                    cfg.max_age_secs,
                    &targets,
                    true,
                ).await;
            }
            _ = refresh.tick() => {
                send_notify_burst(
                    &socket,
                    notify_dest,
                    cfg.multicast_addr,
                    &location,
                    cfg.max_age_secs,
                    &targets,
                    true,
                ).await;
            }
            recv = socket.recv_from(&mut buf) => {
                let Ok((n, peer)) = recv else {
                    continue;
                };
                let Some(msearch) = parse_msearch(&buf[..n]) else {
                    continue;
                };
                let matched = match_msearch_targets(&udn, &msearch.st);
                if matched.is_empty() {
                    continue;
                }
                let Ok(permit) = Arc::clone(&reply_permits).try_acquire_owned() else {
                    continue;
                };
                let max_delay_ms = (msearch.mx_secs.saturating_mul(1_000)).min(cfg.max_jitter_ms);
                let delay = Duration::from_millis(random_jitter_ms(max_delay_ms));
                let sock_clone = Arc::clone(&socket);
                let loc_clone = location.clone();
                let max_age = cfg.max_age_secs;
                let task_cancel = cancel.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    if !delay.is_zero() {
                        tokio::select! {
                            () = task_cancel.cancelled() => return,
                            () = tokio::time::sleep(delay) => {}
                        }
                    }
                    for target in &matched {
                        let resp = format_msearch_response(&loc_clone, max_age, target);
                        let _ = sock_clone.send_to(resp.as_bytes(), peer).await;
                    }
                });
            }
        }
    }
}
