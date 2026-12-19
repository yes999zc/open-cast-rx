//! Clean-room UPnP / DLNA Digital Media Renderer (DMR) receiver plugin.
//!
//! Provides a pure-Rust UPnP `MediaRenderer:1` receiver wired directly to [`crate::CastSink`],
//! [`crate::CastStateFeedbackReceiver`], [`crate::CastCancelToken`], and [`crate::UrlGuard`]:
//! - [`xml`]: Bounded, XXE/DTD-free SOAP & DIDL-Lite XML parsing and UPnP SCPD generation.
//! - [`ssdp`]: Multicast SSDP `M-SEARCH` responder and `NOTIFY ssdp:alive` / `ssdp:byebye`.
//! - [`gena`]: Bounded GENA `SUBSCRIBE` / `UNSUBSCRIBE` and coalesced `LastChange` eventing.
//! - [`player`]: SSRF-guarded HTTP audio fetcher (manual `<= 3` hop redirects with monotonic
//!   `PublicOnly` latch) and `symphonia` pure-Rust decoder (`MP3`/`FLAC`/`WAV`/`PCM`/`OGG`/
//!   `Vorbis`/`M4A`/`AAC` + raw `audio/L16`).
//! - [`transport`]: Authoritative `AVTransport:1`, `RenderingControl:1`, `ConnectionManager:1`
//!   state machine and reverse host feedback bridge.
//! - [`server`]: Hardened minimal async HTTP/1.1 server.

pub mod fetch;
pub mod gena;
pub mod player;
pub mod scpd;
pub mod server;
pub mod soap;
pub mod ssdp;
pub mod transport;
pub mod xml;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;

use crate::dlna::gena::{generate_uuid_sid, GenaHub, DEFAULT_GENA_COALESCE_WINDOW};
use crate::dlna::server::{run_http_server, HttpServerState};
use crate::dlna::soap::SINK_PROTOCOL_INFO;
use crate::dlna::ssdp::{
    bind_ssdp_socket, format_location_url, resolve_advertise_ip, run_ssdp_loop, SsdpConfig,
};
use crate::dlna::transport::DlnaTransport;
use crate::dlna::xml::{
    build_connectionmanager_event, build_renderingcontrol_last_change, DlnaDeviceInfo,
};
use crate::{CastCancelToken, CastError, CastSink, CastStateFeedbackReceiver, UrlGuard, UrlPolicy};

pub use crate::dlna::gena::{
    GenaHttpError, GenaLease, GenaService, MAX_GENA_SUBSCRIBERS, MAX_GENA_TIMEOUT_SECS,
};
pub use crate::dlna::player::{
    is_public_ip, open_validated_audio_stream, sniff_reject_non_audio, validate_audio_content_type,
    validate_redirect_hop, MAX_REDIRECT_HOPS,
};
pub use crate::dlna::ssdp::{
    build_dmr_targets, match_msearch_targets, parse_msearch, SsdpTarget, SSDP_MULTICAST_V4,
    SSDP_PORT,
};
pub use crate::dlna::transport::TransportState;
pub use crate::dlna::xml::{
    build_device_description_xml, build_soap_fault, build_soap_response, format_upnp_time,
    parse_didl_lite, parse_soap_request, parse_upnp_time, xml_escape, xml_unescape, DidlMetadata,
    SoapFault, SoapRequest, MAX_DIDL_BYTES, MAX_SOAP_BODY_BYTES,
};

/// Configuration for a [`DlnaRenderer`] instance.
#[derive(Debug, Clone)]
pub struct DlnaRendererConfig {
    /// Friendly name shown by UPnP/DLNA controllers.
    pub friendly_name: String,
    /// Persistent UPnP Unique Device Name (`uuid:...`).
    pub udn: String,
    /// Manufacturer string advertised in `/description.xml`.
    pub manufacturer: String,
    /// Model name advertised in `/description.xml`.
    pub model_name: String,
    /// Local TCP bind address for HTTP XML/SOAP/GENA endpoints (port `0` binds an ephemeral port).
    pub http_bind_addr: SocketAddr,
    /// Explicit IP address advertised in SSDP `LOCATION`.
    ///
    /// When `None`, the renderer probes the host's default outbound route and refuses to advertise
    /// loopback (`127.0.0.1` / `::1`) in multicast mode.
    pub advertise_ip: Option<IpAddr>,
    /// Enable SSDP discovery (`M-SEARCH`) and lifecycle announcements (`NOTIFY`).
    pub enable_ssdp: bool,
    /// SSDP multicast/unicast transport and timing parameters.
    pub ssdp: SsdpConfig,
    /// SSRF guard applied to incoming `CurrentURI`, `NextURI`, redirects, and `albumArtURI`.
    ///
    /// Defaults to [`UrlPolicy::PublicOrLan`] (`http`/`https`), blocking loopback, link-local,
    /// cloud IMDS, and the renderer's own HTTP listen port.
    pub media_url_guard: UrlGuard,
    /// SSRF guard applied to GENA `SUBSCRIBE` `CALLBACK` URLs.
    ///
    /// Defaults to [`UrlPolicy::PublicOrLan`] (`http`/`https`), blocking loopback, link-local,
    /// cloud IMDS, and the renderer's own HTTP listen port.
    pub gena_url_guard: UrlGuard,
    /// Debounce window for coalescing rapid GENA `LastChange` notifications.
    pub gena_coalesce_window: Duration,
}

impl DlnaRendererConfig {
    /// Create a hardened default DLNA DMR configuration with a freshly generated RFC 4122 UUID.
    #[must_use]
    pub fn new(friendly_name: impl Into<String>) -> Self {
        let default_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
            .with_schemes(&["http", "https"])
            .with_block_loopback(true);
        Self {
            friendly_name: friendly_name.into(),
            udn: generate_uuid_sid(),
            manufacturer: "open-cast-rx".to_owned(),
            model_name: "open-cast-rx DLNA DMR".to_owned(),
            http_bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
            advertise_ip: None,
            enable_ssdp: true,
            ssdp: SsdpConfig::default(),
            media_url_guard: default_guard.clone(),
            gena_url_guard: default_guard,
            gena_coalesce_window: DEFAULT_GENA_COALESCE_WINDOW,
        }
    }
}

/// Handle to a running [`DlnaRenderer`] instance exposing its bound addresses and clean shutdown.
pub struct DlnaRendererHandle {
    http_addr: SocketAddr,
    ssdp_addr: Option<SocketAddr>,
    location_url: Option<String>,
    udn: String,
    transport: DlnaTransport,
    cancel: CastCancelToken,
    http_task: tokio::task::JoinHandle<()>,
    ssdp_task: Option<tokio::task::JoinHandle<()>>,
    gena_task: tokio::task::JoinHandle<()>,
    feedback_task: tokio::task::JoinHandle<()>,
}

impl DlnaRendererHandle {
    /// Bound HTTP/1.1 TCP address serving `/description.xml`, `/scpd/*`, `/ctl/*`, and `/evt/*`.
    #[must_use]
    pub const fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// Bound SSDP UDP address, when SSDP is enabled.
    #[must_use]
    pub const fn ssdp_addr(&self) -> Option<SocketAddr> {
        self.ssdp_addr
    }

    /// Advertised SSDP `LOCATION` URL, when SSDP is enabled.
    #[must_use]
    pub fn location_url(&self) -> Option<&str> {
        self.location_url.as_deref()
    }

    /// Renderer Unique Device Name (`uuid:...`).
    #[must_use]
    pub fn udn(&self) -> &str {
        &self.udn
    }

    /// Wait until `cancel` triggers and all DLNA subtasks complete clean teardown (including
    /// `NOTIFY ssdp:byebye` and `CastSink::on_session_disconnected`).
    pub async fn wait(self) -> Result<(), CastError> {
        self.cancel.cancelled().await;
        let _ = self.http_task.await;
        let _ = self.feedback_task.await;
        self.transport.shutdown().await;
        if let Some(ssdp_task) = self.ssdp_task {
            let _ = ssdp_task.await;
        }
        let _ = self.gena_task.await;
        Ok(())
    }
}

/// Clean-room UPnP / DLNA Digital Media Renderer (DMR).
pub struct DlnaRenderer;

impl DlnaRenderer {
    /// Bind HTTP (and optional SSDP) sockets immediately and launch all DLNA DMR tasks.
    pub async fn start(
        config: DlnaRendererConfig,
        sink: Arc<dyn CastSink>,
        feedback_rx: CastStateFeedbackReceiver,
        cancel: CastCancelToken,
    ) -> Result<DlnaRendererHandle, CastError> {
        let listener = TcpListener::bind(config.http_bind_addr).await?;
        let http_addr = listener.local_addr()?;
        let listen_port = http_addr.port();

        let (ssdp_setup, ssdp_addr, location_url, resolved_adv_ip) = if config.enable_ssdp {
            let allow_loopback = config
                .ssdp
                .bind_addr
                .is_some_and(|addr| addr.ip().is_loopback());
            let adv_ip = resolve_advertise_ip(config.advertise_ip, allow_loopback)?;
            let sock = bind_ssdp_socket(&config.ssdp, adv_ip)?;
            let bound = sock.local_addr()?;
            let loc = format_location_url(adv_ip, listen_port);
            (
                Some((Arc::new(sock), loc.clone())),
                Some(bound),
                Some(loc),
                Some(adv_ip),
            )
        } else {
            (None, None, None, None)
        };

        let mut self_ips = Vec::new();
        if !http_addr.ip().is_unspecified() {
            self_ips.push(http_addr.ip());
        }
        if let Some(ip) = config.advertise_ip {
            if !ip.is_unspecified() {
                self_ips.push(ip);
            }
        }
        if let Some(ip) = resolved_adv_ip {
            if !ip.is_unspecified() {
                self_ips.push(ip);
            }
        } else if let Ok(ip) = resolve_advertise_ip(None, false) {
            self_ips.push(ip);
        }

        let (initial_vol, initial_muted) = feedback_rx.current_volume();
        let gena_guard = config
            .gena_url_guard
            .with_self_ips(&self_ips)
            .block_self_port(listen_port);
        let (gena, gena_task) = GenaHub::spawn(
            gena_guard,
            DlnaTransport::initial_avtransport_xml(),
            build_renderingcontrol_last_change(initial_vol, initial_muted),
            build_connectionmanager_event(SINK_PROTOCOL_INFO),
            config.gena_coalesce_window,
            cancel.clone(),
        )?;

        let media_guard = config
            .media_url_guard
            .with_self_ips(&self_ips)
            .block_self_port(listen_port);
        let transport = DlnaTransport::new(
            sink,
            gena.clone(),
            media_guard,
            listen_port,
            initial_vol,
            initial_muted,
        )?;

        let device_info = DlnaDeviceInfo {
            friendly_name: config.friendly_name,
            udn: config.udn.clone(),
            manufacturer: config.manufacturer,
            model_name: config.model_name,
        };
        let server_state = HttpServerState::new(&device_info, transport.clone(), gena);

        let http_cancel = cancel.clone();
        let http_task = tokio::spawn(async move {
            run_http_server(listener, server_state, http_cancel).await;
        });

        let fb_transport = transport.clone();
        let fb_cancel = cancel.clone();
        let feedback_task = tokio::spawn(async move {
            fb_transport.run_feedback_loop(feedback_rx, fb_cancel).await;
        });

        let ssdp_task = ssdp_setup.map(|(sock, loc)| {
            let ssdp_cfg = config.ssdp;
            let udn = config.udn.clone();
            let ssdp_cancel = cancel.clone();
            tokio::spawn(async move {
                run_ssdp_loop(sock, ssdp_cfg, udn, loc, ssdp_cancel).await;
            })
        });

        Ok(DlnaRendererHandle {
            http_addr,
            ssdp_addr,
            location_url,
            udn: config.udn,
            transport,
            cancel,
            http_task,
            ssdp_task,
            gena_task,
            feedback_task,
        })
    }

    /// Start the DLNA DMR and run until `cancel` triggers, completing clean teardown before return.
    pub async fn run(
        config: DlnaRendererConfig,
        sink: Arc<dyn CastSink>,
        feedback_rx: CastStateFeedbackReceiver,
        cancel: CastCancelToken,
    ) -> Result<(), CastError> {
        let handle = Self::start(config, sink, feedback_rx, cancel).await?;
        handle.wait().await
    }
}
