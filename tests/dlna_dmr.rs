//! Deterministic loopback integration tests for the clean-room `dlna` DMR receiver plugin.
//!
//! Zero LAN dependencies, zero `sleep`-based polling, zero private `192.168.*`/`10.*` literals.

#![cfg(feature = "dlna")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use open_cast_rx::dlna::ssdp::{resolve_advertise_ip, SsdpConfig};
use open_cast_rx::dlna::{
    build_device_description_xml, open_validated_audio_stream, parse_didl_lite, parse_soap_request,
    validate_redirect_hop, xml_escape, xml_unescape, DlnaRenderer, DlnaRendererConfig,
    MAX_GENA_SUBSCRIBERS, MAX_SOAP_BODY_BYTES,
};
use open_cast_rx::{
    AudioStreamPacket, BoxFuture, CastCancelToken, CastClockAnchor, CastError, CastMetadata,
    CastProtocolKind, CastSink, CastStateFeedback, HostLifecycleEvent, StopReason, UrlGuard,
    UrlPolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, Notify};
use tokio::time::timeout;
use url::Url;

// ---------------------------------------------------------------------------
// Deterministic test helpers (mock CastSink, WAV generator, SOAP HTTP helper)
// ---------------------------------------------------------------------------

struct MockDlnaSink {
    volume_cap: u8,
    volume: AtomicU8,
    muted: AtomicBool,
    connected_count: AtomicU32,
    disconnected_count: AtomicU32,
    last_disconnect_reason: Mutex<Option<String>>,
    stream_starts: AtomicU32,
    stream_clears: AtomicU32,
    stream_ends: AtomicU32,
    received_packets: Mutex<Vec<AudioStreamPacket>>,
    received_metadata: Mutex<Vec<CastMetadata>>,
    received_seeks: Mutex<Vec<u64>>,
    audio_gate: Option<Arc<Notify>>,
    pcm_notify: Arc<Notify>,
    disconnect_notify: Arc<Notify>,
}

impl MockDlnaSink {
    fn new(volume_cap: u8, initial_vol: u8, pace_audio: bool) -> Self {
        Self {
            volume_cap,
            volume: AtomicU8::new(initial_vol.min(volume_cap)),
            muted: AtomicBool::new(false),
            connected_count: AtomicU32::new(0),
            disconnected_count: AtomicU32::new(0),
            last_disconnect_reason: Mutex::new(None),
            stream_starts: AtomicU32::new(0),
            stream_clears: AtomicU32::new(0),
            stream_ends: AtomicU32::new(0),
            received_packets: Mutex::new(Vec::new()),
            received_metadata: Mutex::new(Vec::new()),
            received_seeks: Mutex::new(Vec::new()),
            audio_gate: if pace_audio {
                Some(Arc::new(Notify::new()))
            } else {
                None
            },
            pcm_notify: Arc::new(Notify::new()),
            disconnect_notify: Arc::new(Notify::new()),
        }
    }

    fn packet_count(&self) -> usize {
        self.received_packets.lock().unwrap().len()
    }

    async fn wait_for_packets(&self, min_count: usize) {
        timeout(Duration::from_secs(5), async {
            loop {
                let notified = self.pcm_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.packet_count() >= min_count {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("timed out waiting for decoded PCM packets");
    }

    async fn wait_for_disconnect(&self, expected_count: u32) {
        timeout(Duration::from_secs(5), async {
            loop {
                let notified = self.disconnect_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.disconnected_count.load(Ordering::Acquire) >= expected_count {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("timed out waiting for on_session_disconnected");
    }
}

impl CastSink for MockDlnaSink {
    fn on_stream_start<'a>(
        &'a self,
        protocol: CastProtocolKind,
        _stream_id: u64,
        _sample_rate_hz: u32,
        _channels: u8,
        _initial_anchor: Option<CastClockAnchor>,
    ) -> BoxFuture<'a, Result<(), CastError>> {
        assert_eq!(protocol, CastProtocolKind::Dlna);
        self.stream_starts.fetch_add(1, Ordering::Release);
        Box::pin(async { Ok(()) })
    }

    fn push_audio<'a>(&'a self, packet: AudioStreamPacket) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async move {
            let count = {
                let mut g = self.received_packets.lock().unwrap();
                g.push(packet);
                g.len()
            };
            self.pcm_notify.notify_waiters();
            if count >= 4 {
                if let Some(ref gate) = self.audio_gate {
                    gate.notified().await;
                }
            }
            Ok(())
        })
    }

    fn on_stream_clear<'a>(
        &'a self,
        _stream_id: u64,
        _from_local_us: Option<u64>,
    ) -> BoxFuture<'a, Result<(), CastError>> {
        self.stream_clears.fetch_add(1, Ordering::Release);
        if let Some(ref gate) = self.audio_gate {
            gate.notify_waiters();
        }
        Box::pin(async { Ok(()) })
    }

    fn on_stream_end<'a>(&'a self, _stream_id: u64) -> BoxFuture<'a, Result<(), CastError>> {
        self.stream_ends.fetch_add(1, Ordering::Release);
        Box::pin(async { Ok(()) })
    }

    fn on_remote_volume<'a>(
        &'a self,
        volume_percent: Option<u8>,
        muted: Option<bool>,
    ) -> BoxFuture<'a, Result<(u8, bool), CastError>> {
        Box::pin(async move {
            let vol = match volume_percent {
                Some(v) => {
                    let clamped = v.min(self.volume_cap);
                    self.volume.store(clamped, Ordering::Release);
                    clamped
                }
                None => self.volume.load(Ordering::Acquire),
            };
            let mute = match muted {
                Some(m) => {
                    self.muted.store(m, Ordering::Release);
                    m
                }
                None => self.muted.load(Ordering::Acquire),
            };
            Ok((vol, mute))
        })
    }

    fn on_metadata<'a>(&'a self, meta: CastMetadata) -> BoxFuture<'a, ()> {
        self.received_metadata.lock().unwrap().push(meta);
        Box::pin(async {})
    }

    fn on_seek<'a>(&'a self, position_ms: u64) -> BoxFuture<'a, ()> {
        self.received_seeks.lock().unwrap().push(position_ms);
        Box::pin(async {})
    }

    fn on_session_connected<'a>(
        &'a self,
        protocol: CastProtocolKind,
        _peer_name: &'a str,
    ) -> BoxFuture<'a, ()> {
        assert_eq!(protocol, CastProtocolKind::Dlna);
        self.connected_count.fetch_add(1, Ordering::Release);
        Box::pin(async {})
    }

    fn on_session_disconnected<'a>(
        &'a self,
        protocol: CastProtocolKind,
        reason: &'a str,
    ) -> BoxFuture<'a, ()> {
        assert_eq!(protocol, CastProtocolKind::Dlna);
        *self.last_disconnect_reason.lock().unwrap() = Some(reason.to_owned());
        self.disconnected_count.fetch_add(1, Ordering::Release);
        self.disconnect_notify.notify_waiters();
        Box::pin(async {})
    }
}

/// Build a valid 16-bit stereo PCM WAV buffer with a 440 Hz sine wave.
fn build_test_wav(sample_rate: u32, channels: u16, duration_ms: u32) -> Vec<u8> {
    let total_frames = (u64::from(sample_rate) * u64::from(duration_ms) / 1_000) as usize;
    let data_bytes = total_frames * usize::from(channels) * 2;
    let riff_size = (36 + data_bytes) as u32;
    let byte_rate = sample_rate * u32::from(channels) * 2;
    let block_align = channels * 2;

    let mut out = Vec::with_capacity(44 + data_bytes);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&(data_bytes as u32).to_le_bytes());

    for f in 0..total_frames {
        let t = (f as f64) / f64::from(sample_rate);
        let sample = ((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 12_000.0) as i16;
        for _ in 0..channels {
            out.extend_from_slice(&sample.to_le_bytes());
        }
    }
    out
}

fn soap_envelope(service: &str, action: &str, args: &[(&str, &str)]) -> String {
    let mut body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<s:Body><u:{action} xmlns:u=\"{service}\">"
    );
    for (k, v) in args {
        body.push_str(&format!("<{k}>{}</{k}>", xml_escape(v)));
    }
    body.push_str(&format!("</u:{action}></s:Body></s:Envelope>"));
    body
}

async fn send_soap(
    client: &reqwest::Client,
    addr: SocketAddr,
    path: &str,
    service: &str,
    action: &str,
    args: &[(&str, &str)],
) -> (u16, String) {
    let url = format!("http://{addr}{path}");
    let body = soap_envelope(service, action, args);
    let resp = client
        .post(url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header("SOAPACTION", format!("\"{service}#{action}\""))
        .body(body)
        .send()
        .await
        .expect("SOAP HTTP request failed");
    let status = resp.status().as_u16();
    let text = resp.text().await.expect("SOAP body read failed");
    (status, text)
}

async fn spawn_fixture_http_server(
    wav_bytes: Arc<Vec<u8>>,
    self_port: u16,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let flaky_hits = Arc::new(AtomicU32::new(0));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let wav = Arc::clone(&wav_bytes);
            let flaky_counter = Arc::clone(&flaky_hits);
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let Ok(n) = stream.read(&mut req_buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                match path {
                    "/track.wav" | "/next.wav" => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            wav.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&wav).await;
                    }
                    "/flaky-seek.wav" => {
                        let hit = flaky_counter.fetch_add(1, Ordering::AcqRel);
                        if hit == 0 {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                wav.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes()).await;
                            let _ = stream.write_all(&wav).await;
                        } else {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                    }
                    "/truncated.wav" => {
                        let declared_len = wav.len().max(65_536);
                        let partial_len = wav.len().min(4_096);
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nContent-Length: {declared_len}\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(&wav[..partial_len]).await;
                        // Abruptly close socket mid-body to trigger HTTP read error.
                        return;
                    }
                    "/live.wav" => {
                        // Unseekable chunked stream (no Content-Length, no Accept-Ranges).
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: audio/wav\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        for chunk in wav.chunks(4096) {
                            let c_hdr = format!("{:x}\r\n", chunk.len());
                            if stream.write_all(c_hdr.as_bytes()).await.is_err()
                                || stream.write_all(chunk).await.is_err()
                                || stream.write_all(b"\r\n").await.is_err()
                            {
                                return;
                            }
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                    }
                    "/html" => {
                        let body = "<!DOCTYPE html><html><body>not audio</body></html>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/disguised-hls" => {
                        let body = "#EXTM3U\n#EXT-X-VERSION:3\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/redir-self" => {
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{self_port}/description.xml\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/redir-imds" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/redir-ula" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: http://[fd00::1]/private.wav\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    "/redir-loop" => {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: /redir-loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                    _ => {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                }
                let _ = stream.flush().await;
            });
        }
    });
    (addr, handle)
}

// ---------------------------------------------------------------------------
// 1. XML escaping, XXE/DTD rejection, oversized SOAP, DIDL-Lite extraction
// ---------------------------------------------------------------------------

#[test]
fn xml_escaping_xxe_rejection_oversized_soap_and_didl_extraction() {
    // Escaping & single-pass unescaping.
    let raw = "Rock & Roll <\"Live\"> '2026'\x01\x02";
    let escaped = xml_escape(raw);
    assert_eq!(
        escaped,
        "Rock &amp; Roll &lt;&quot;Live&quot;&gt; &apos;2026&apos;"
    );
    assert_eq!(
        xml_unescape(&escaped).unwrap(),
        "Rock & Roll <\"Live\"> '2026'"
    );
    assert!(
        xml_unescape("&lol;").is_err(),
        "custom entity must be rejected"
    );

    // Device description XML escapes special characters.
    let desc = build_device_description_xml(&open_cast_rx::dlna::xml::DlnaDeviceInfo {
        friendly_name: "Living <Room> & \"Den\"".to_owned(),
        udn: "uuid:test-udn-1".to_owned(),
        manufacturer: "open-cast-rx".to_owned(),
        model_name: "DMR".to_owned(),
    });
    assert!(desc.contains("<friendlyName>Living &lt;Room&gt; &amp; &quot;Den&quot;</friendlyName>"));
    assert!(desc.contains("urn:schemas-upnp-org:device:MediaRenderer:1"));
    assert!(desc.contains(
        "<dlna:X_DLNADOC xmlns:dlna=\"urn:schemas-dlna-org:device-1-0\">DMR-1.50</dlna:X_DLNADOC>"
    ));
    assert!(desc.contains(
        "<dlna:X_DLNACAP xmlns:dlna=\"urn:schemas-dlna-org:device-1-0\">,</dlna:X_DLNACAP>"
    ));
    assert!(desc.contains("urn:schemas-upnp-org:service:AVTransport:1"));
    assert!(desc.contains("urn:schemas-upnp-org:service:RenderingControl:1"));
    assert!(desc.contains("urn:schemas-upnp-org:service:ConnectionManager:1"));

    // XXE & billion-laughs DTD rejection.
    let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:Play xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><InstanceID>&xxe;</InstanceID></u:Play></s:Body></s:Envelope>"#;
    let err = parse_soap_request(None, xxe.as_bytes()).unwrap_err();
    assert_eq!(err.code, 402);

    // Oversized SOAP body rejected cleanly.
    let huge = vec![b' '; MAX_SOAP_BODY_BYTES + 1];
    let err = parse_soap_request(None, &huge).unwrap_err();
    assert_eq!(err.code, 402);

    // DIDL-Lite extraction.
    let didl = r#"<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">
  <item id="1" parentID="0" restricted="1">
    <dc:title>Blue &amp; Green</dc:title>
    <upnp:artist>Miles &amp; Bill</upnp:artist>
    <upnp:album>Kind of Blue</upnp:album>
    <upnp:albumArtURI>http://203.0.113.10/cover.jpg</upnp:albumArtURI>
    <res protocolInfo="http-get:*:audio/flac:*" duration="0:05:37.500">http://203.0.113.10/track.flac</res>
  </item>
</DIDL-Lite>"#;
    let meta = parse_didl_lite(didl).expect("valid DIDL-Lite parses");
    assert_eq!(meta.title.as_deref(), Some("Blue & Green"));
    assert_eq!(meta.artist.as_deref(), Some("Miles & Bill"));
    assert_eq!(meta.album.as_deref(), Some("Kind of Blue"));
    assert_eq!(
        meta.album_art_uri.as_deref(),
        Some("http://203.0.113.10/cover.jpg")
    );
    assert_eq!(meta.duration_ms, Some(337_500));
    assert_eq!(
        meta.protocol_info.as_deref(),
        Some("http-get:*:audio/flac:*")
    );

    // DIDL-Lite XXE rejection.
    let bad_didl = "<!DOCTYPE x [<!ENTITY a \"b\">]><DIDL-Lite/>";
    assert!(parse_didl_lite(bad_didl).is_err());
}

// ---------------------------------------------------------------------------
// 2. SSDP M-SEARCH matching & LOCATION formatting + NOTIFY alive/byebye
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssdp_msearch_matching_and_loopback_notify_alive_byebye() {
    // Verify UPnP 1.1 / Android interoperability defaults.
    let defaults = SsdpConfig::default();
    assert_eq!(defaults.max_age_secs, 1800);
    assert_eq!(defaults.notify_interval, Duration::from_secs(60));
    assert_eq!(defaults.max_jitter_ms, 250);

    // Production multicast mode MUST refuse loopback advertise IP.
    assert!(resolve_advertise_ip(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), false).is_err());
    assert!(resolve_advertise_ip(Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), true).is_err());
    assert_eq!(
        resolve_advertise_ip(Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))), false).unwrap(),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
    );

    // Observer socket to capture NOTIFY alive/byebye deterministically on loopback.
    let observer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let observer_addr = observer.local_addr().unwrap();

    let (_fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 16);
    let sink = Arc::new(MockDlnaSink::new(100, 50, false));
    let cancel = CastCancelToken::new();

    let mut cfg = DlnaRendererConfig::new("Loopback SSDP DMR");
    cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    cfg.advertise_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    cfg.enable_ssdp = true;
    cfg.ssdp = SsdpConfig {
        bind_addr: Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))),
        notify_target: Some(observer_addr),
        max_jitter_ms: 5,
        ..SsdpConfig::default()
    };

    let handle = DlnaRenderer::start(cfg, sink, fb_rx, cancel.clone())
        .await
        .expect("DLNA renderer started");
    let expected_loc = format!("http://{}/description.xml", handle.http_addr());
    assert_eq!(handle.location_url(), Some(expected_loc.as_str()));
    let ssdp_addr = handle.ssdp_addr().expect("SSDP socket bound");

    // 1) Collect both startup NOTIFY ssdp:alive bursts (2 x 6 = 12 datagrams).
    let mut alive_pkts = Vec::new();
    let mut buf = [0u8; 2048];
    for _ in 0..12 {
        let (n, _) = timeout(Duration::from_secs(2), observer.recv_from(&mut buf))
            .await
            .expect("expected ssdp:alive datagram")
            .unwrap();
        alive_pkts.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    assert!(alive_pkts.iter().all(|p| {
        p.contains("NTS: ssdp:alive")
            && p.contains(&format!("LOCATION: {expected_loc}"))
            && p.contains("BOOTID.UPNP.ORG: 1\r\n")
            && p.contains("CONFIGID.UPNP.ORG: 1\r\n")
    }));
    assert_eq!(
        alive_pkts
            .iter()
            .filter(|p| p.contains("NT: urn:schemas-upnp-org:device:MediaRenderer:1"))
            .count(),
        2
    );

    // 2) Send M-SEARCH for MediaRenderer:1 from a separate unicast client.
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let msearch = "M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 1\r\n\
ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n";
    client.send_to(msearch.as_bytes(), ssdp_addr).await.unwrap();

    let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
        .await
        .expect("expected M-SEARCH 200 OK reply")
        .unwrap();
    let reply = String::from_utf8_lossy(&buf[..n]);
    assert!(reply.starts_with("HTTP/1.1 200 OK"));
    assert!(reply.contains(&format!("LOCATION: {expected_loc}")));
    assert!(reply.contains("ST: urn:schemas-upnp-org:device:MediaRenderer:1"));
    assert!(reply.contains("BOOTID.UPNP.ORG: 1\r\n"));
    assert!(reply.contains("CONFIGID.UPNP.ORG: 1\r\n"));
    assert!(reply.contains(handle.udn()));

    // 3) Cancel -> receive NOTIFY ssdp:byebye cleanly.
    cancel.cancel();
    let mut byebye_pkts = Vec::new();
    for _ in 0..6 {
        let (n, _) = timeout(Duration::from_secs(2), observer.recv_from(&mut buf))
            .await
            .expect("expected ssdp:byebye datagram")
            .unwrap();
        byebye_pkts.push(String::from_utf8_lossy(&buf[..n]).into_owned());
    }
    assert!(byebye_pkts.iter().all(|p| {
        p.contains("NTS: ssdp:byebye")
            && p.contains("BOOTID.UPNP.ORG: 1\r\n")
            && p.contains("CONFIGID.UPNP.ORG: 1\r\n")
    }));

    timeout(Duration::from_secs(2), handle.wait())
        .await
        .expect("clean shutdown timed out")
        .unwrap();
}

// ---------------------------------------------------------------------------
// 3. Full SOAP end-to-end loopback playback + volume/mute + Pause + Stop
// ---------------------------------------------------------------------------

#[tokio::test]
async fn soap_loopback_e2e_playback_volume_pause_stop_and_session_callbacks_once() {
    let wav = Arc::new(build_test_wav(48_000, 2, 2_000));
    let (_fb_tx, fb_rx) = CastStateFeedback::channel(40, false, 0, 16);
    let sink = Arc::new(MockDlnaSink::new(80, 40, true));
    let cancel = CastCancelToken::new();

    let mut cfg = DlnaRendererConfig::new("E2E DLNA Speaker");
    cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    cfg.enable_ssdp = false;
    cfg.media_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(false);

    let handle = DlnaRenderer::start(
        cfg,
        Arc::clone(&sink) as Arc<dyn CastSink>,
        fb_rx,
        cancel.clone(),
    )
    .await
    .unwrap();
    let dlna_addr = handle.http_addr();
    let (media_addr, media_task) = spawn_fixture_http_server(wav, dlna_addr.port()).await;
    let client = reqwest::Client::new();

    // Check description & SCPD endpoints + ConnectionManager protocol info.
    for path in [
        "/description.xml",
        "/scpd/avtransport.xml",
        "/scpd/renderingcontrol.xml",
        "/scpd/connectionmanager.xml",
    ] {
        let resp = client
            .get(format!("http://{dlna_addr}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200, "GET {path} failed");
    }
    let (st, proto_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/connectionmanager",
        "urn:schemas-upnp-org:service:ConnectionManager:1",
        "GetProtocolInfo",
        &[],
    )
    .await;
    assert_eq!(st, 200);
    assert!(proto_xml.contains("audio/mpeg"));
    assert!(proto_xml.contains("audio/flac"));
    assert!(proto_xml.contains("audio/wav"));
    assert!(proto_xml.contains("audio/mp4"));
    assert!(proto_xml.contains("audio/aac"));
    assert!(proto_xml.contains("audio/ogg"));

    // Oversized HTTP body rejected with 413 Payload Too Large.
    let big_resp = client
        .post(format!("http://{dlna_addr}/ctl/avtransport"))
        .body(vec![b'x'; MAX_SOAP_BODY_BYTES + 128])
        .send()
        .await
        .unwrap();
    assert_eq!(big_resp.status().as_u16(), 413);

    // SetAVTransportURI with DIDL-Lite metadata.
    let track_uri = format!("http://{media_addr}/track.wav");
    let didl = "<DIDL-Lite xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmlns:upnp=\"urn:schemas-upnp-org:metadata-1-0/upnp/\"><item><dc:title>Sine 440</dc:title><upnp:artist>Test Synth</upnp:artist><upnp:album>Bench</upnp:album><res duration=\"0:00:02\">http://203.0.113.1/x.wav</res></item></DIDL-Lite>";
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &track_uri),
            ("CurrentURIMetaData", didl),
        ],
    )
    .await;
    assert_eq!(st, 200);
    {
        let metas = sink.received_metadata.lock().unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].title.as_deref(), Some("Sine 440"));
        assert_eq!(metas[0].artist.as_deref(), Some("Test Synth"));
    }

    // Play -> wait for real decoded PCM packets on CastSink.
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await;
    assert_eq!(st, 200);
    sink.wait_for_packets(3).await;
    assert_eq!(sink.connected_count.load(Ordering::Acquire), 1);
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 0);

    {
        let pkts = sink.received_packets.lock().unwrap();
        assert_eq!(pkts[0].sample_rate_hz, 48_000);
        assert_eq!(pkts[0].channels, 2);
        assert!(pkts[0].samples.iter().any(|&s| s.abs() > 1_000));
    }

    // GetTransportInfo & GetPositionInfo while playing.
    let (st, info_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "GetTransportInfo",
        &[("InstanceID", "0")],
    )
    .await;
    assert_eq!(st, 200);
    assert!(info_xml.contains("<CurrentTransportState>PLAYING</CurrentTransportState>"));

    let (st, pos_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "GetPositionInfo",
        &[("InstanceID", "0")],
    )
    .await;
    assert_eq!(st, 200);
    assert!(pos_xml.contains(&format!("<TrackURI>{track_uri}</TrackURI>")));
    assert!(pos_xml.contains("<TrackDuration>0:00:02</TrackDuration>"));

    // SetVolume / SetMute / GetVolume / GetMute (volume_cap=80 clamps 95->80, mute orthogonal).
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/renderingcontrol",
        "urn:schemas-upnp-org:service:RenderingControl:1",
        "SetVolume",
        &[
            ("InstanceID", "0"),
            ("Channel", "Master"),
            ("DesiredVolume", "95"),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/renderingcontrol",
        "urn:schemas-upnp-org:service:RenderingControl:1",
        "SetMute",
        &[
            ("InstanceID", "0"),
            ("Channel", "Master"),
            ("DesiredMute", "1"),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let (_, vol_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/renderingcontrol",
        "urn:schemas-upnp-org:service:RenderingControl:1",
        "GetVolume",
        &[("InstanceID", "0"), ("Channel", "Master")],
    )
    .await;
    assert!(vol_xml.contains("<CurrentVolume>80</CurrentVolume>"));
    let (_, mute_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/renderingcontrol",
        "urn:schemas-upnp-org:service:RenderingControl:1",
        "GetMute",
        &[("InstanceID", "0"), ("Channel", "Master")],
    )
    .await;
    assert!(mute_xml.contains("<CurrentMute>1</CurrentMute>"));

    // Pause -> verify PAUSED_PLAYBACK.
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Pause",
        &[("InstanceID", "0")],
    )
    .await;
    assert_eq!(st, 200);
    let (_, info_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "GetTransportInfo",
        &[("InstanceID", "0")],
    )
    .await;
    assert!(info_xml.contains("<CurrentTransportState>PAUSED_PLAYBACK</CurrentTransportState>"));

    // Stop -> verify STOPPED and on_session_disconnected fired exactly once.
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Stop",
        &[("InstanceID", "0")],
    )
    .await;
    assert_eq!(st, 200);
    let (_, info_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "GetTransportInfo",
        &[("InstanceID", "0")],
    )
    .await;
    assert!(info_xml.contains("<CurrentTransportState>STOPPED</CurrentTransportState>"));

    cancel.cancel();
    timeout(Duration::from_secs(2), handle.wait())
        .await
        .expect("shutdown completed")
        .unwrap();
    media_task.abort();

    assert_eq!(sink.connected_count.load(Ordering::Acquire), 1);
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 1);
    assert!(sink.stream_starts.load(Ordering::Acquire) >= 1);
    assert!(sink.stream_ends.load(Ordering::Acquire) >= 1);
}

// ---------------------------------------------------------------------------
// 4. Reverse CastStateFeedback preemption (Retreat) + Seek / Live-701
// ---------------------------------------------------------------------------

#[tokio::test]
async fn feedback_retreat_preempts_playback_and_seek_handles_seekable_vs_live() {
    let wav = Arc::new(build_test_wav(48_000, 2, 2_000));
    let (fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 16);
    let sink = Arc::new(MockDlnaSink::new(100, 50, true));
    let cancel = CastCancelToken::new();

    let mut cfg = DlnaRendererConfig::new("Feedback & Seek DMR");
    cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    cfg.enable_ssdp = false;
    cfg.media_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(false);

    let handle = DlnaRenderer::start(
        cfg,
        Arc::clone(&sink) as Arc<dyn CastSink>,
        fb_rx,
        cancel.clone(),
    )
    .await
    .unwrap();
    let dlna_addr = handle.http_addr();
    let (media_addr, media_task) = spawn_fixture_http_server(wav, dlna_addr.port()).await;
    let client = reqwest::Client::new();

    // Load seekable WAV, play, then Seek(REL_TIME, 0:00:01).
    let seekable_uri = format!("http://{media_addr}/track.wav");
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &seekable_uri),
            ("CurrentURIMetaData", ""),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await;
    assert_eq!(st, 200);
    sink.wait_for_packets(2).await;

    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Seek",
        &[
            ("InstanceID", "0"),
            ("Unit", "REL_TIME"),
            ("Target", "0:00:01"),
        ],
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(*sink.received_seeks.lock().unwrap(), vec![1_000]);

    // Host Retreat stop preempts playback immediately without fighting.
    fb_tx
        .send_lifecycle(HostLifecycleEvent::LocalStopped {
            reason: StopReason::Retreat,
            at_local_us: 123_456,
        })
        .await
        .unwrap();
    sink.wait_for_disconnect(1).await;
    assert_eq!(
        sink.last_disconnect_reason.lock().unwrap().as_deref(),
        Some("retreat")
    );

    // Unseekable live chunked stream returns UPnP 701 cleanly on Seek.
    let live_uri = format!("http://{media_addr}/live.wav");
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &live_uri),
            ("CurrentURIMetaData", ""),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await;
    assert_eq!(st, 200);

    let (st, fault_xml) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Seek",
        &[
            ("InstanceID", "0"),
            ("Unit", "REL_TIME"),
            ("Target", "0:00:01"),
        ],
    )
    .await;
    assert_eq!(st, 500);
    assert!(fault_xml.contains("<errorCode>701</errorCode>"));

    cancel.cancel();
    timeout(Duration::from_secs(2), handle.wait())
        .await
        .unwrap()
        .unwrap();
    media_task.abort();
}

// ---------------------------------------------------------------------------
// 5. SSRF guard tests (IMDS, loopback, self-port, 302->LAN latch, HTML/HLS)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ssrf_guard_blocks_imds_loopback_self_port_redirects_and_non_audio() {
    // 5a) Monotonic PublicOnly SSRF latch across redirect hops.
    let base_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(true);
    let mut public_latch = false;
    let pub_url = Url::parse("http://203.0.113.10/audio.mp3").unwrap();
    validate_redirect_hop(&pub_url, &base_guard, 49152, &mut public_latch)
        .await
        .expect("RFC 5737 public hop succeeds and engages latch");
    assert!(
        public_latch,
        "public hop MUST engage monotonic PublicOnly latch"
    );

    for private_target in [
        "http://172.16.0.5/secret.mp3",
        "http://100.64.0.1/secret.mp3",
        "http://[fd00::1]/secret.mp3",
        "http://127.0.0.1:8080/secret.mp3",
        "http://169.254.169.254/latest/meta-data/",
    ] {
        let target = Url::parse(private_target).unwrap();
        assert!(
            validate_redirect_hop(&target, &base_guard, 49152, &mut public_latch)
                .await
                .is_err(),
            "monotonic PublicOnly latch MUST block {private_target}"
        );
    }

    // 5b) Default production config blocks IMDS & loopback on SetAVTransportURI & GENA SUBSCRIBE.
    let (_fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 16);
    let sink = Arc::new(MockDlnaSink::new(100, 50, false));
    let cancel_default = CastCancelToken::new();
    let mut default_cfg = DlnaRendererConfig::new("Hardened Default DMR");
    default_cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    default_cfg.enable_ssdp = false;

    let default_handle = DlnaRenderer::start(
        default_cfg,
        Arc::clone(&sink) as Arc<dyn CastSink>,
        fb_rx,
        cancel_default.clone(),
    )
    .await
    .unwrap();
    let default_addr = default_handle.http_addr();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://127.0.0.1:8080/track.wav",
        &format!("http://{default_addr}/description.xml"),
    ] {
        let (st, fault) = send_soap(
            &client,
            default_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "SetAVTransportURI",
            &[
                ("InstanceID", "0"),
                ("CurrentURI", blocked),
                ("CurrentURIMetaData", ""),
            ],
        )
        .await;
        assert_eq!(st, 500, "default guard MUST reject {blocked}");
        assert!(fault.contains("<errorCode>716</errorCode>"));
    }

    // GENA SUBSCRIBE with loopback or IMDS callback rejected with 412.
    let sub_method = reqwest::Method::from_bytes(b"SUBSCRIBE").unwrap();
    for bad_cb in [
        "<http://169.254.169.254/evt>",
        "<http://127.0.0.1:9999/evt>",
        &format!("<http://{default_addr}/description.xml>"),
    ] {
        let resp = client
            .request(
                sub_method.clone(),
                format!("http://{default_addr}/evt/avtransport"),
            )
            .header("NT", "upnp:event")
            .header("CALLBACK", bad_cb)
            .header("TIMEOUT", "Second-300")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 412, "GENA MUST block {bad_cb}");
    }

    cancel_default.cancel();
    default_handle.wait().await.unwrap();

    // 5c) Live loopback HTTP tests for self-port redirect, IMDS redirect, >3 hops, HTML, HLS, and
    // public-latched 302 -> private ULA rejection.
    let wav = Arc::new(build_test_wav(48_000, 2, 200));
    let (_fb2_tx, fb2_rx) = CastStateFeedback::channel(50, false, 0, 16);
    let sink2 = Arc::new(MockDlnaSink::new(100, 50, false));
    let cancel2 = CastCancelToken::new();
    let mut test_cfg = DlnaRendererConfig::new("Redirect Audit DMR");
    test_cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    test_cfg.enable_ssdp = false;
    test_cfg.media_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(false);

    let handle2 = DlnaRenderer::start(
        test_cfg,
        Arc::clone(&sink2) as Arc<dyn CastSink>,
        fb2_rx,
        cancel2.clone(),
    )
    .await
    .unwrap();
    let dlna2 = handle2.http_addr();
    let (fixture_addr, fixture_task) = spawn_fixture_http_server(wav, dlna2.port()).await;

    // Self-listen-port blocked even when loopback is enabled for tests.
    let (st, fault) = send_soap(
        &client,
        dlna2,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &format!("http://{dlna2}/description.xml")),
            ("CurrentURIMetaData", ""),
        ],
    )
    .await;
    assert_eq!(st, 500);
    assert!(fault.contains("<errorCode>716</errorCode>"));

    // Play against 302->self-port, 302->IMDS, 302-loop (>3 hops), 200 OK text/html, disguised HLS, 404.
    for (path, expected_code) in [
        ("/redir-self", "716"),
        ("/redir-imds", "716"),
        ("/redir-loop", "716"),
        ("/html", "714"),
        ("/disguised-hls", "714"),
        ("/missing", "716"),
    ] {
        let uri = format!("http://{fixture_addr}{path}");
        let (st, _) = send_soap(
            &client,
            dlna2,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "SetAVTransportURI",
            &[
                ("InstanceID", "0"),
                ("CurrentURI", &uri),
                ("CurrentURIMetaData", ""),
            ],
        )
        .await;
        assert_eq!(st, 200);
        let (st, fault) = send_soap(
            &client,
            dlna2,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "Play",
            &[("InstanceID", "0"), ("Speed", "1")],
        )
        .await;
        assert_eq!(st, 500, "Play MUST fail for {path}");
        assert!(
            fault.contains(&format!("<errorCode>{expected_code}</errorCode>")),
            "expected fault {expected_code} for {path}, got {fault}"
        );
    }

    // Live HTTP 302 -> private IPv6 ULA blocked when public_latch is engaged.
    let loopback_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(false);
    let err = open_validated_audio_stream(
        &client,
        &format!("http://{fixture_addr}/redir-ula"),
        &loopback_guard,
        dlna2.port(),
        true,
    )
    .await;
    assert!(
        err.is_err(),
        "public-latched 302 to ULA LAN MUST be rejected"
    );

    assert_eq!(sink2.connected_count.load(Ordering::Acquire), 0);
    cancel2.cancel();
    handle2.wait().await.unwrap();
    fixture_task.abort();
}

// ---------------------------------------------------------------------------
// 6. GENA SUBSCRIBE -> coalesced LastChange -> UNSUBSCRIBE + max cap (32)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ReceivedGenaNotify {
    sid: String,
    seq: u32,
    body: String,
}

async fn spawn_gena_callback_server() -> (
    SocketAddr,
    mpsc::UnboundedReceiver<ReceivedGenaNotify>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let tx_c = tx.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                };
                let hdr_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut sid = String::new();
                let mut seq = 0u32;
                let mut content_len = 0usize;
                for line in hdr_text.split("\r\n").skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("sid") {
                            sid = v.trim().to_owned();
                        } else if k.eq_ignore_ascii_case("seq") {
                            seq = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut body = raw.split_off(header_end + 4);
                while body.len() < content_len {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&buf[..n]);
                }
                body.truncate(content_len);
                let _ = tx_c.send(ReceivedGenaNotify {
                    sid,
                    seq,
                    body: String::from_utf8_lossy(&body).into_owned(),
                });
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    (addr, rx, handle)
}

#[tokio::test]
async fn gena_subscribe_coalesced_last_change_unsubscribe_and_max_subscriber_cap() {
    let (cb_addr, mut notify_rx, cb_task) = spawn_gena_callback_server().await;
    let (_fb_tx, fb_rx) = CastStateFeedback::channel(25, false, 0, 16);
    let sink = Arc::new(MockDlnaSink::new(100, 25, false));
    let cancel = CastCancelToken::new();

    let mut cfg = DlnaRendererConfig::new("GENA Test DMR");
    cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    cfg.enable_ssdp = false;
    cfg.gena_coalesce_window = Duration::from_millis(60);
    cfg.gena_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(false);

    let handle = DlnaRenderer::start(cfg, sink, fb_rx, cancel.clone())
        .await
        .unwrap();
    let dlna_addr = handle.http_addr();
    let client = reqwest::Client::new();
    let sub_method = reqwest::Method::from_bytes(b"SUBSCRIBE").unwrap();
    let unsub_method = reqwest::Method::from_bytes(b"UNSUBSCRIBE").unwrap();

    // 1) SUBSCRIBE with excessive TIMEOUT -> clamped to <= 1800s; receive initial SEQ: 0 event.
    let resp = client
        .request(
            sub_method.clone(),
            format!("http://{dlna_addr}/evt/renderingcontrol"),
        )
        .header("NT", "upnp:event")
        .header("CALLBACK", format!("<http://{cb_addr}/cb>"))
        .header("TIMEOUT", "Second-999999")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let sid = resp
        .headers()
        .get("sid")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        resp.headers().get("timeout").unwrap().to_str().unwrap(),
        "Second-1800"
    );

    let init_ev = timeout(Duration::from_secs(2), notify_rx.recv())
        .await
        .expect("initial GENA SEQ:0 event")
        .unwrap();
    assert_eq!(init_ev.sid, sid);
    assert_eq!(init_ev.seq, 0);
    assert!(init_ev.body.contains("val=&quot;25&quot;"));

    // 2) Rapid burst of 3 SetVolume calls -> coalesced LastChange carries final volume 72.
    for vol in ["35", "55", "72"] {
        let (st, _) = send_soap(
            &client,
            dlna_addr,
            "/ctl/renderingcontrol",
            "urn:schemas-upnp-org:service:RenderingControl:1",
            "SetVolume",
            &[
                ("InstanceID", "0"),
                ("Channel", "Master"),
                ("DesiredVolume", vol),
            ],
        )
        .await;
        assert_eq!(st, 200);
    }

    let mut coalesced_hits = 0usize;
    let mut saw_final_vol = false;
    while let Ok(Some(ev)) = timeout(Duration::from_millis(250), notify_rx.recv()).await {
        if ev.sid == sid && ev.seq >= 1 {
            coalesced_hits += 1;
            if ev.body.contains("val=&quot;72&quot;") {
                saw_final_vol = true;
            }
        }
    }
    assert!(
        saw_final_vol,
        "expected coalesced LastChange with volume 72"
    );
    assert!(
        coalesced_hits < 3,
        "expected coalesced delivery (< 3 events for 3 rapid updates), got {coalesced_hits}"
    );

    // 3) UNSUBSCRIBE -> further volume change produces ZERO callbacks for that SID.
    let unsub = client
        .request(
            unsub_method,
            format!("http://{dlna_addr}/evt/renderingcontrol"),
        )
        .header("SID", &sid)
        .send()
        .await
        .unwrap();
    assert_eq!(unsub.status().as_u16(), 200);

    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/renderingcontrol",
        "urn:schemas-upnp-org:service:RenderingControl:1",
        "SetVolume",
        &[
            ("InstanceID", "0"),
            ("Channel", "Master"),
            ("DesiredVolume", "40"),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let extra = timeout(Duration::from_millis(180), notify_rx.recv()).await;
    assert!(
        extra.is_err(),
        "unsubscribed SID MUST receive no further callbacks"
    );

    // 4) Enforce MAX_GENA_SUBSCRIBERS (32) cap -> 33rd returns 503 Service Unavailable.
    for i in 0..MAX_GENA_SUBSCRIBERS {
        let r = client
            .request(
                sub_method.clone(),
                format!("http://{dlna_addr}/evt/avtransport"),
            )
            .header("NT", "upnp:event")
            .header("CALLBACK", format!("<http://{cb_addr}/sub-{i}>"))
            .header("TIMEOUT", "Second-120")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200, "subscription {i} should succeed");
    }
    let overflow = client
        .request(sub_method, format!("http://{dlna_addr}/evt/avtransport"))
        .header("NT", "upnp:event")
        .header("CALLBACK", format!("<http://{cb_addr}/sub-overflow>"))
        .header("TIMEOUT", "Second-120")
        .send()
        .await
        .unwrap();
    assert_eq!(overflow.status().as_u16(), 503);

    cancel.cancel();
    timeout(Duration::from_secs(2), handle.wait())
        .await
        .unwrap()
        .unwrap();
    cb_task.abort();
}

// ---------------------------------------------------------------------------
// 7. Natural EOF, cancel-while-playing, reverse host volume, and chunked SOAP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn natural_eof_cancel_while_playing_host_volume_and_chunked_soap() {
    let short_wav = Arc::new(build_test_wav(48_000, 2, 160));
    let (fb_tx, fb_rx) = CastStateFeedback::channel(30, false, 0, 16);
    let sink = Arc::new(MockDlnaSink::new(100, 30, false));
    let cancel = CastCancelToken::new();

    let mut cfg = DlnaRendererConfig::new("EOF & Chunked DMR");
    cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    cfg.enable_ssdp = false;
    cfg.media_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(false);

    let handle = DlnaRenderer::start(
        cfg,
        Arc::clone(&sink) as Arc<dyn CastSink>,
        fb_rx,
        cancel.clone(),
    )
    .await
    .unwrap();
    let dlna_addr = handle.http_addr();
    let (media_addr, media_task) = spawn_fixture_http_server(short_wav, dlna_addr.port()).await;
    let client = reqwest::Client::new();

    // Reverse host volume report updates RenderingControl state without looping.
    fb_tx.report_volume(63, true);
    let vol_updated = timeout(Duration::from_secs(2), async {
        loop {
            let (_, vol_xml) = send_soap(
                &client,
                dlna_addr,
                "/ctl/renderingcontrol",
                "urn:schemas-upnp-org:service:RenderingControl:1",
                "GetVolume",
                &[("InstanceID", "0"), ("Channel", "Master")],
            )
            .await;
            if vol_xml.contains("<CurrentVolume>63</CurrentVolume>") {
                return true;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("host volume feedback propagated");
    assert!(vol_updated);

    // Chunked SOAP request works cleanly; oversized chunked SOAP returns 413.
    {
        let mut s = tokio::net::TcpStream::connect(dlna_addr).await.unwrap();
        let soap = soap_envelope(
            "urn:schemas-upnp-org:service:AVTransport:1",
            "GetTransportInfo",
            &[("InstanceID", "0")],
        );
        let req = format!(
            "POST /ctl/avtransport HTTP/1.1\r\nHost: {dlna_addr}\r\nTransfer-Encoding: chunked\r\nContent-Type: text/xml\r\n\r\n{:x}\r\n{soap}\r\n0\r\n\r\n",
            soap.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains("NO_MEDIA_PRESENT"));
    }
    {
        let mut s = tokio::net::TcpStream::connect(dlna_addr).await.unwrap();
        let oversize = format!("{:x}", MAX_SOAP_BODY_BYTES + 16);
        let req = format!(
            "POST /ctl/avtransport HTTP/1.1\r\nHost: {dlna_addr}\r\nTransfer-Encoding: chunked\r\n\r\n{oversize}\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 413 "), "got: {resp}");
    }

    // Play short 160 ms WAV to natural EOF -> on_session_connected(1) & on_session_disconnected(1).
    let uri = format!("http://{media_addr}/track.wav");
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &uri),
            ("CurrentURIMetaData", ""),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await;
    assert_eq!(st, 200);
    sink.wait_for_disconnect(1).await;
    assert_eq!(sink.connected_count.load(Ordering::Acquire), 1);
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 1);
    assert_eq!(
        sink.last_disconnect_reason.lock().unwrap().as_deref(),
        Some("end_of_stream")
    );

    cancel.cancel();
    handle.wait().await.unwrap();
    // Already disconnected on EOF -> shutdown must not double-fire.
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 1);
    media_task.abort();
}

// ---------------------------------------------------------------------------
// 8. P1-1 regressions: failed Seek re-open and track-switch Play failure
// ---------------------------------------------------------------------------

#[tokio::test]
async fn failed_seek_reopen_and_track_switch_play_fire_disconnect_once() {
    let wav = Arc::new(build_test_wav(48_000, 2, 2_000));
    let (_fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 16);
    let sink = Arc::new(MockDlnaSink::new(100, 50, true));
    let cancel = CastCancelToken::new();

    let mut cfg = DlnaRendererConfig::new("P1 Disconnect Regression DMR");
    cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    cfg.enable_ssdp = false;
    cfg.media_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_block_loopback(false);

    let handle = DlnaRenderer::start(
        cfg,
        Arc::clone(&sink) as Arc<dyn CastSink>,
        fb_rx,
        cancel.clone(),
    )
    .await
    .unwrap();
    let dlna_addr = handle.http_addr();
    let (media_addr, media_task) = spawn_fixture_http_server(wav, dlna_addr.port()).await;
    let client = reqwest::Client::new();

    // (a) Failed Seek re-open clears session_connected and fires on_session_disconnected once.
    let flaky_uri = format!("http://{media_addr}/flaky-seek.wav");
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &flaky_uri),
            ("CurrentURIMetaData", ""),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await;
    assert_eq!(st, 200);
    sink.wait_for_packets(2).await;
    assert_eq!(sink.connected_count.load(Ordering::Acquire), 1);
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 0);

    let (st, fault) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Seek",
        &[
            ("InstanceID", "0"),
            ("Unit", "REL_TIME"),
            ("Target", "0:00:01"),
        ],
    )
    .await;
    assert_eq!(st, 500);
    assert!(fault.contains("<errorCode>716</errorCode>"));
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 1);
    assert_eq!(
        sink.last_disconnect_reason.lock().unwrap().as_deref(),
        Some("open_failed")
    );
    let (_, info) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "GetTransportInfo",
        &[("InstanceID", "0")],
    )
    .await;
    assert!(info.contains("<CurrentTransportState>STOPPED</CurrentTransportState>"));
    assert!(info.contains("<CurrentTransportStatus>ERROR_OCCURRED</CurrentTransportStatus>"));

    // (b) Active playback -> SetAVTransportURI(bad_track) -> Play fails -> disconnects once.
    let good_uri = format!("http://{media_addr}/track.wav");
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &good_uri),
            ("CurrentURIMetaData", ""),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let before_pkts = sink.packet_count();
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await;
    assert_eq!(st, 200);
    sink.wait_for_packets(before_pkts + 1).await;
    assert_eq!(sink.connected_count.load(Ordering::Acquire), 2);
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 1);

    let bad_uri = format!("http://{media_addr}/missing");
    let (st, _) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "SetAVTransportURI",
        &[
            ("InstanceID", "0"),
            ("CurrentURI", &bad_uri),
            ("CurrentURIMetaData", ""),
        ],
    )
    .await;
    assert_eq!(st, 200);
    let (st, fault) = send_soap(
        &client,
        dlna_addr,
        "/ctl/avtransport",
        "urn:schemas-upnp-org:service:AVTransport:1",
        "Play",
        &[("InstanceID", "0"), ("Speed", "1")],
    )
    .await;
    assert_eq!(st, 500);
    assert!(fault.contains("<errorCode>716</errorCode>"));
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 2);
    assert_eq!(
        sink.last_disconnect_reason.lock().unwrap().as_deref(),
        Some("open_failed")
    );

    cancel.cancel();
    handle.wait().await.unwrap();
    assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 2);
    media_task.abort();
}

// ---------------------------------------------------------------------------
// 9. P2 hardenings: mid-playback cancel, truncated stream error, NextURI meta,
//    duplicate Content-Length, trailing XML, self-IP port, SSDP loopback guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p2_mid_playback_cancel_truncated_stream_next_uri_meta_and_protocol_hardenings() {
    // P2-5: Trailing non-whitespace XML rejected.
    let trailing_xml = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:Stop xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"><InstanceID>0</InstanceID></u:Stop></s:Body></s:Envelope><junk/>"#;
    assert_eq!(
        parse_soap_request(None, trailing_xml.as_bytes())
            .unwrap_err()
            .code,
        402
    );

    // P2-1: Self advertise/LAN IP blocked on self-listen-port even under PublicOnly latch.
    let self_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
    let guard_with_self = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_schemes(&["http", "https"])
        .with_self_ip(self_ip)
        .block_self_port(49152);
    let mut latch = true;
    assert!(validate_redirect_hop(
        &Url::parse("http://203.0.113.42:49152/description.xml").unwrap(),
        &guard_with_self,
        49152,
        &mut latch,
    )
    .await
    .is_err());

    // P2-3: SSDP refuses loopback advertise_ip when bind_addr is 0.0.0.0:0 (non-loopback).
    {
        let (_fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 8);
        let sink = Arc::new(MockDlnaSink::new(100, 50, false));
        let mut bad_ssdp = DlnaRendererConfig::new("Bad SSDP Config");
        bad_ssdp.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        bad_ssdp.enable_ssdp = true;
        bad_ssdp.advertise_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        bad_ssdp.ssdp.bind_addr = Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
        assert!(
            DlnaRenderer::start(bad_ssdp, sink, fb_rx, CastCancelToken::new())
                .await
                .is_err()
        );
    }

    // P2-6: Mid-playback cancel.cancel() while actively streaming fires disconnect("cancelled") once.
    {
        let long_wav = Arc::new(build_test_wav(48_000, 2, 2_000));
        let (_fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 16);
        let sink = Arc::new(MockDlnaSink::new(100, 50, true));
        let cancel = CastCancelToken::new();

        let mut cfg = DlnaRendererConfig::new("Mid-Playback Cancel DMR");
        cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        cfg.enable_ssdp = false;
        cfg.media_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
            .with_schemes(&["http", "https"])
            .with_block_loopback(false);

        let handle = DlnaRenderer::start(
            cfg,
            Arc::clone(&sink) as Arc<dyn CastSink>,
            fb_rx,
            cancel.clone(),
        )
        .await
        .unwrap();
        let dlna_addr = handle.http_addr();
        let (media_addr, media_task) = spawn_fixture_http_server(long_wav, dlna_addr.port()).await;
        let client = reqwest::Client::new();

        // P2-5: Duplicate conflicting Content-Length returns 400 Bad Request.
        {
            let mut s = tokio::net::TcpStream::connect(dlna_addr).await.unwrap();
            let raw_req = format!(
                "POST /ctl/avtransport HTTP/1.1\r\nHost: {dlna_addr}\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
            );
            s.write_all(raw_req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 400 "), "got: {resp}");
        }

        let uri = format!("http://{media_addr}/track.wav");
        send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "SetAVTransportURI",
            &[
                ("InstanceID", "0"),
                ("CurrentURI", &uri),
                ("CurrentURIMetaData", ""),
            ],
        )
        .await;
        send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "Play",
            &[("InstanceID", "0"), ("Speed", "1")],
        )
        .await;
        // Wait until actively streaming & backpressured (NOT EOF!).
        sink.wait_for_packets(4).await;
        assert_eq!(sink.connected_count.load(Ordering::Acquire), 1);
        assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 0);

        cancel.cancel();
        timeout(Duration::from_secs(2), handle.wait())
            .await
            .expect("mid-playback cancel completed promptly")
            .unwrap();
        assert_eq!(sink.connected_count.load(Ordering::Acquire), 1);
        assert_eq!(sink.disconnected_count.load(Ordering::Acquire), 1);
        assert_eq!(
            sink.last_disconnect_reason.lock().unwrap().as_deref(),
            Some("cancelled")
        );
        media_task.abort();
    }

    // P2-2 & P2-5: Truncated HTTP stream fails (does NOT advance NextURI); clean EOF DOES advance
    // NextURI and emits CastSink::on_metadata for Track Two.
    {
        let short_wav = Arc::new(build_test_wav(48_000, 2, 160));
        let (_fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 16);
        let sink = Arc::new(MockDlnaSink::new(100, 50, false));
        let cancel = CastCancelToken::new();

        let mut cfg = DlnaRendererConfig::new("NextURI & Truncated DMR");
        cfg.http_bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        cfg.enable_ssdp = false;
        cfg.media_url_guard = UrlGuard::new(UrlPolicy::PublicOrLan)
            .with_schemes(&["http", "https"])
            .with_block_loopback(false);

        let handle = DlnaRenderer::start(
            cfg,
            Arc::clone(&sink) as Arc<dyn CastSink>,
            fb_rx,
            cancel.clone(),
        )
        .await
        .unwrap();
        let dlna_addr = handle.http_addr();
        let (media_addr, media_task) = spawn_fixture_http_server(short_wav, dlna_addr.port()).await;
        let client = reqwest::Client::new();

        let trunc_uri = format!("http://{media_addr}/truncated.wav");
        let next_uri = format!("http://{media_addr}/next.wav");
        let next_didl = "<DIDL-Lite xmlns:dc=\"http://purl.org/dc/elements/1.1/\"><item><dc:title>Track Two</dc:title></item></DIDL-Lite>";

        send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "SetAVTransportURI",
            &[
                ("InstanceID", "0"),
                ("CurrentURI", &trunc_uri),
                ("CurrentURIMetaData", ""),
            ],
        )
        .await;
        send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "SetNextAVTransportURI",
            &[
                ("InstanceID", "0"),
                ("NextURI", &next_uri),
                ("NextURIMetaData", next_didl),
            ],
        )
        .await;
        send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "Play",
            &[("InstanceID", "0"), ("Speed", "1")],
        )
        .await;

        sink.wait_for_disconnect(1).await;
        assert_eq!(
            sink.last_disconnect_reason.lock().unwrap().as_deref(),
            Some("playback_error"),
            "mid-stream HTTP truncation MUST report playback_error, not silent EOF"
        );
        let (_, media_info) = send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "GetMediaInfo",
            &[("InstanceID", "0")],
        )
        .await;
        assert!(
            media_info.contains(&format!("<NextURI>{next_uri}</NextURI>")),
            "NextURI MUST NOT advance after a mid-stream read error"
        );

        // Now play clean short track with NextURI -> auto-advances and calls on_metadata("Track Two").
        let track1_uri = format!("http://{media_addr}/track.wav");
        send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "SetAVTransportURI",
            &[
                ("InstanceID", "0"),
                ("CurrentURI", &track1_uri),
                ("CurrentURIMetaData", ""),
            ],
        )
        .await;
        send_soap(
            &client,
            dlna_addr,
            "/ctl/avtransport",
            "urn:schemas-upnp-org:service:AVTransport:1",
            "Play",
            &[("InstanceID", "0"), ("Speed", "1")],
        )
        .await;

        sink.wait_for_disconnect(2).await;
        assert_eq!(
            sink.last_disconnect_reason.lock().unwrap().as_deref(),
            Some("end_of_stream")
        );
        {
            let metas = sink.received_metadata.lock().unwrap();
            assert!(
                metas
                    .iter()
                    .any(|m| m.title.as_deref() == Some("Track Two")),
                "NextURI auto-advance MUST emit CastSink::on_metadata for Track Two"
            );
        }

        cancel.cancel();
        handle.wait().await.unwrap();
        media_task.abort();
    }
}
