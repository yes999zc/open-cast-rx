//! Integration tests for core `--no-default-features` contracts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use open_cast_rx::{
    is_rfc3986_path_absolute, AudioStreamPacket, BoxFuture, CastCancelToken, CastClockAnchor,
    CastError, CastProtocolKind, CastSink, CastStateFeedback, CastTimeSyncSample,
    HostLifecycleEvent, MonotonicClock, StdMonotonicClock, StopReason, UrlGuard, UrlPolicy,
};

#[tokio::test]
async fn cancel_token_drop_clones_never_false_cancels() {
    let token = CastCancelToken::new();
    {
        let clone_a = token.clone();
        let clone_b = token.clone();
        assert!(!clone_a.is_cancelled());
        drop(clone_a);
        drop(clone_b);
    }
    assert!(!token.is_cancelled());

    let waiter_token = token.clone();
    let waiter = tokio::spawn(async move {
        waiter_token.cancelled().await;
        true
    });

    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(!waiter.is_finished());

    token.cancel();
    assert!(token.is_cancelled());
    let done = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter woke promptly")
        .expect("waiter task joined");
    assert!(done);

    // Calling cancelled() after cancellation resolves immediately.
    tokio::time::timeout(Duration::from_millis(50), token.cancelled())
        .await
        .expect("post-cancel future resolves immediately");
}

#[test]
fn monotonic_clock_is_non_decreasing() {
    let clock = StdMonotonicClock::new();
    let t0 = clock.now_us();
    std::thread::sleep(Duration::from_millis(2));
    let t1 = clock.now_us();
    assert!(t1 >= t0);
}

#[tokio::test]
async fn feedback_volume_burst_never_drops_retreat_stop() {
    let (tx, mut rx) = CastStateFeedback::channel(40, false, 10, 4);

    // Simulate an aggressive 10,000-step hardware volume knob burst + output delay updates.
    for i in 0..10_000u32 {
        let vol = (i % 120) as u8; // includes >100 values to test clamping
        tx.report_volume(vol, i % 2 == 0);
        tx.report_output_delay_ms(i % 500);
    }
    // Final orthogonal volume/mute state: 75%, muted = true.
    tx.report_volume(75, true);
    tx.report_output_delay_ms(42);

    // Tier-1 Retreat stop must enqueue immediately without being blocked by the burst.
    tx.try_send_lifecycle(HostLifecycleEvent::LocalStopped {
        reason: StopReason::Retreat,
        at_local_us: 999_001,
    })
    .expect("retreat lifecycle event must never be blocked by volume bursts");

    // Verify orthogonal channels deliver both the exact Retreat event and latest coalesced state.
    let ev = tokio::time::timeout(Duration::from_millis(100), rx.recv_lifecycle())
        .await
        .expect("retreat received promptly")
        .expect("lifecycle stream open");
    assert_eq!(
        ev,
        HostLifecycleEvent::LocalStopped {
            reason: StopReason::Retreat,
            at_local_us: 999_001,
        }
    );

    let (vol, muted) = rx.volume_changed().await.expect("volume watch updated");
    assert_eq!((vol, muted), (75, true));
    let delay = rx.delay_changed().await.expect("delay watch updated");
    assert_eq!(delay, 42);

    // Clamping > 100 preserves mute state orthogonally.
    tx.report_volume(255, false);
    assert_eq!(tx.current_volume(), (100, false));
}

#[test]
fn url_guard_adversarial_ssrf_blocklist_and_positive_passthrough() {
    let pub_or_lan = UrlGuard::new(UrlPolicy::PublicOrLan).block_self_port(8928);
    let lan_only = UrlGuard::new(UrlPolicy::LanOnly);
    let pub_only = UrlGuard::new(UrlPolicy::PublicOnly);
    let mdns_guard = UrlGuard::new(UrlPolicy::LanOnly).with_block_loopback(true);

    // --- Always blocked adversarial targets ---
    let always_blocked = [
        "http://169.254.169.254/latest/meta-data/",
        "ws://169.254.1.1:8927/sendspin",
        "http://[fe80::1]:8095/ws",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://0.0.0.0:8095/api",
        "http://[::]:8095/api",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://user:pass@192.168.1.50:8095/api",
        "ws://admin@192.168.1.50:8927/sendspin",
        "file:///etc/passwd",
        "ftp://192.168.1.50/music.mp3",
        "gopher://127.0.0.1:70/",
        "javascript:alert(1)",
        "http://224.0.0.251:5353/",
        "http://255.255.255.255/",
    ];
    for url in always_blocked {
        assert!(
            pub_or_lan.validate(url).is_err(),
            "PublicOrLan MUST block {url}"
        );
        assert!(lan_only.validate(url).is_err(), "LanOnly MUST block {url}");
        assert!(
            pub_only.validate(url).is_err(),
            "PublicOnly MUST block {url}"
        );
    }

    // --- Self-port loopback block ---
    assert!(pub_or_lan.validate("ws://127.0.0.1:8928/sendspin").is_err());
    assert!(pub_or_lan.validate("ws://localhost:8928/sendspin").is_err());
    assert!(pub_or_lan.validate("ws://[::1]:8928/sendspin").is_err());
    assert!(pub_or_lan.validate("ws://127.0.0.1:8927/sendspin").is_ok());

    // --- Self-port block on configured host LAN/advertise IP (and IPv4-mapped IPv6) ---
    let self_lan = UrlGuard::new(UrlPolicy::PublicOrLan)
        .with_self_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 42)))
        .block_self_port(49152);
    assert!(self_lan
        .validate("http://172.16.0.42:49152/description.xml")
        .is_err());
    assert!(self_lan
        .validate("http://[::ffff:172.16.0.42]:49152/description.xml")
        .is_err());
    assert!(self_lan
        .validate("http://172.16.0.42:8080/audio.wav")
        .is_ok());
    assert!(self_lan
        .validate("http://172.16.0.99:49152/audio.wav")
        .is_ok());

    // --- mDNS loopback block (including IPv4-mapped IPv6) ---
    assert!(mdns_guard
        .validate_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), Some(8927))
        .is_err());
    assert!(mdns_guard
        .validate_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), Some(8927))
        .is_err());
    assert!(mdns_guard
        .validate_ip(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), Some(8927))
        .is_err());
    assert!(mdns_guard
        .validate_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), Some(8927))
        .is_ok());

    // --- Bilateral policy pass-through checks ---
    assert!(pub_or_lan
        .validate("ws://192.168.1.50:8927/sendspin")
        .is_ok());
    assert!(pub_or_lan.validate("https://example.com/stream").is_ok());

    assert!(lan_only.validate("ws://192.168.1.50:8927/sendspin").is_ok());
    assert!(lan_only.validate("http://10.0.0.5:8095/api").is_ok());
    assert!(lan_only
        .validate("http://musicassistant.local:8095/info")
        .is_ok());
    assert!(lan_only.validate("https://8.8.8.8/dns").is_err());
    assert!(lan_only.validate("https://example.com/api").is_err());

    assert!(pub_only.validate("https://example.com/api").is_ok());
    assert!(pub_only.validate("http://93.184.216.34/audio.mp3").is_ok());
    assert!(pub_only
        .validate("ws://192.168.1.50:8927/sendspin")
        .is_err());
    assert!(pub_only.validate("http://127.0.0.1:8095/info").is_err());
    assert!(pub_only.validate("http://localhost:8095/info").is_err());
    assert!(pub_only
        .validate("http://musicassistant.local:8095/info")
        .is_err());
}

#[test]
fn rfc3986_path_absolute_validation() {
    assert!(is_rfc3986_path_absolute("/sendspin"));
    assert!(is_rfc3986_path_absolute("/"));
    assert!(is_rfc3986_path_absolute("/v1/sendspin%20endpoint"));

    assert!(!is_rfc3986_path_absolute(""));
    assert!(!is_rfc3986_path_absolute("sendspin"));
    assert!(!is_rfc3986_path_absolute("//evil.host/sendspin"));
    assert!(!is_rfc3986_path_absolute("/sendspin?foo=bar"));
    assert!(!is_rfc3986_path_absolute("/sendspin#frag"));
    assert!(!is_rfc3986_path_absolute("/bad space"));
    assert!(!is_rfc3986_path_absolute("/bad%2"));
}

struct MinimalNoOpSink;

impl CastSink for MinimalNoOpSink {
    fn on_stream_start<'a>(
        &'a self,
        _protocol: CastProtocolKind,
        _stream_id: u64,
        _sample_rate_hz: u32,
        _channels: u8,
        _initial_anchor: Option<CastClockAnchor>,
    ) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async { Ok(()) })
    }

    fn push_audio<'a>(
        &'a self,
        _packet: AudioStreamPacket,
    ) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async { Ok(()) })
    }

    fn on_stream_clear<'a>(
        &'a self,
        _stream_id: u64,
        _from_local_us: Option<u64>,
    ) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async { Ok(()) })
    }

    fn on_stream_end<'a>(&'a self, _stream_id: u64) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async { Ok(()) })
    }

    fn on_remote_volume<'a>(
        &'a self,
        volume_percent: Option<u8>,
        muted: Option<bool>,
    ) -> BoxFuture<'a, Result<(u8, bool), CastError>> {
        Box::pin(async move { Ok((volume_percent.unwrap_or(50), muted.unwrap_or(false))) })
    }
}

#[tokio::test]
async fn cast_sink_session_and_time_sync_defaults_are_object_safe_and_backwards_compatible() {
    let sink = MinimalNoOpSink;
    let dyn_sink: &dyn CastSink = &sink;

    let sample = CastTimeSyncSample {
        offset_us: -12_345,
        uncertainty_us: 245,
        rtt_us: 980,
        synced: true,
    };
    assert_eq!(sample, sample);

    dyn_sink
        .on_session_connected(CastProtocolKind::Sendspin, "Test Server")
        .await;
    dyn_sink.on_time_sync(sample).await;
    dyn_sink
        .on_session_disconnected(CastProtocolKind::Sendspin, "shutdown")
        .await;
}
