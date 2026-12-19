//! Comprehensive unit and loopback tests for Sendspin v1 (`feature = "sendspin"`).

#![cfg(feature = "sendspin")]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{accept_async, client_async, connect_async};

use open_cast_rx::sendspin::{
    compute_pair_commit_b, compute_psk_id, decode_b64url_32, derive_dynamic_code_digits,
    derive_dynamic_code_qr, format_digits_presentation, fragment_message, ArtworkChannelConfig,
    ArtworkFormat, ArtworkFrame, ArtworkReassembler, ArtworkSource, AudioChunkFrame, DecodedFrame,
    DecodedPcmChunk, DefaultPairingHandler, Defragmenter, InMemoryPairingStore, JsonEnvelope,
    NoiseHandshakePayload, NoiseInitiatorHandshake, NoiseResponderHandshake, PairingRecord,
    PairingStore, PairingToken, PcmPacketizer, PlayerBufferAccounting, PskCategory, SendspinClient,
    SendspinConfig, SendspinServerListener, StaticKeypair, SyncCorrectionAction,
    TimeBurstCollector, TimeFilter, ValidatedFlacHeader, MAX_NOISE_APP_PAYLOAD, MSG_TYPE_JSON,
    MSG_TYPE_PLAYER_AUDIO, PACKET_DURATION_US, SENTINEL_PSK, SENTINEL_PSK_ID,
};
use open_cast_rx::{
    AudioStreamPacket, BoxFuture, CastArtwork, CastCancelToken, CastClockAnchor, CastError,
    CastMetadata, CastProtocolKind, CastSink, CastStateFeedback, CastTimeSyncSample,
    HostLifecycleEvent, MonotonicClock, StdMonotonicClock, StopReason,
};

#[test]
fn normative_sentinel_psk_and_pairing_token_vectors() {
    // Verify Sentinel PSK matches SHA-256("sendspin-sentinel-psk-v1").
    let computed_sentinel: [u8; 32] = Sha256::digest(b"sendspin-sentinel-psk-v1").into();
    assert_eq!(computed_sentinel, SENTINEL_PSK);
    assert_eq!(compute_psk_id(&SENTINEL_PSK), SENTINEL_PSK_ID);

    // Exact reference vector from Sendspin/spec/pairing.md (version 0):
    let mut client_key = [0u8; 32];
    let mut pairing_psk = [0u8; 32];
    for i in 0..32u8 {
        client_key[usize::from(i)] = i;
        pairing_psk[usize::from(i)] = 0xe0 + i;
    }
    let tok_v0 = PairingToken::V0PairingPsk {
        client_key,
        pairing_psk: pairing_psk.into(),
    };
    let encoded_v0 = tok_v0.encode();
    assert_eq!(
        encoded_v0,
        "SP:0AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYP6BYPC4PSOLZXH5DU6V97M5XXO74HR6LZ7J5PW674PT6X37T6757Y"
    );
    assert_eq!(
        PairingToken::decode(&encoded_v0).expect("decode v0"),
        tok_v0
    );
    // Lenient decoding: lowercase, whitespace, without SP: prefix.
    assert_eq!(
        PairingToken::decode(&format!(
            "  {} \n",
            encoded_v0.to_lowercase().trim_start_matches("sp:")
        ))
        .expect("lenient decode v0"),
        tok_v0
    );

    // Exact reference vector from Sendspin/spec/pairing.md (version 1):
    let mut code = [0u8; 24];
    for i in 0..24u8 {
        code[usize::from(i)] = 0xe0 + i;
    }
    let tok_v1 = PairingToken::V1QrCode { code: code.into() };
    let encoded_v1 = tok_v1.encode();
    assert_eq!(encoded_v1, "SP:14DQ6FY7E4XTOP9HJ5LV6Z3PO57YPD4XT6T97N5Y");
    assert_eq!(
        PairingToken::decode(&encoded_v1).expect("decode v1"),
        tok_v1
    );

    // Dynamic pairing code derivation + commit_B checks.
    let h = [0x11u8; 32];
    let na = [0x22u8; 32];
    let nb = [0x33u8; 32];
    let digits = derive_dynamic_code_digits(&h, &na, &nb);
    assert_eq!(digits.len(), 6);
    assert!(digits.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(format_digits_presentation(&digits).len(), 7);
    assert_eq!(derive_dynamic_code_qr(&h, &na, &nb).len(), 24);
    assert_ne!(compute_pair_commit_b(&nb), [0u8; 32]);
}

#[test]
fn static_keypair_deterministic_derivation_and_redacted_debug() {
    let kp1 = StaticKeypair::generate().expect("generate keypair");
    let kp2 = StaticKeypair::from_private_bytes(*kp1.private_bytes()).expect("derive keypair");
    assert_eq!(kp1.public_bytes(), kp2.public_bytes());
    assert_eq!(kp1.id(), kp2.id());
    assert_eq!(kp1.id().len(), 43);
    assert_eq!(
        decode_b64url_32(&kp1.id()).expect("decode id"),
        *kp1.public_bytes()
    );

    let dbg = format!("{kp1:?}");
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn noise_kkpsk2_handshake_wrong_psk_misbinding_and_rehandshake() {
    let server_kp = StaticKeypair::generate().expect("server kp");
    let client_kp = StaticKeypair::generate().expect("client kp");
    let store = InMemoryPairingStore::new_random(5).expect("store");

    let client_init = br#"{"type":"client/init","payload":{"client_id":"a","version":1,"suite":"25519_ChaChaPoly_SHA256"}}"#;
    let server_init = br#"{"type":"server/init","payload":{"server_id":"b","version":1}}"#;
    let mut prologue = Vec::new();
    prologue.extend_from_slice(client_init);
    prologue.extend_from_slice(server_init);

    // 1. Successful Sentinel PSK handshake + bidirectional transport.
    let mut init = NoiseInitiatorHandshake::new(
        &server_kp,
        client_kp.public_bytes(),
        &prologue,
        SENTINEL_PSK,
        PskCategory::Sentinel,
    )
    .expect("initiator");
    let msg1 = init.build_msg1().expect("msg1");
    let resp = NoiseResponderHandshake::new_initial(
        &client_kp,
        server_kp.public_bytes(),
        client_init,
        server_init,
    )
    .expect("responder");
    let (msg2, mut client_sess) = resp.process_msg1_and_finish(&msg1, &store).expect("msg2");
    let mut server_sess = init.process_msg2_and_finish(&msg2).expect("server finish");

    assert_eq!(client_sess.handshake_hash(), server_sess.handshake_hash());
    assert_eq!(client_sess.matched_psk_category(), PskCategory::Sentinel);
    assert!(!client_sess.credential_mismatch_fallback());

    let ct = server_sess
        .encrypt(b"\x00{\"type\":\"ping\",\"payload\":{}}")
        .expect("enc");
    let pt = client_sess.decrypt(&ct).expect("dec");
    assert_eq!(pt, b"\x00{\"type\":\"ping\",\"payload\":{}}");

    // 2. Tampered prologue MUST fail.
    let mut bad_init = NoiseInitiatorHandshake::new(
        &server_kp,
        client_kp.public_bytes(),
        b"tampered-prologue",
        SENTINEL_PSK,
        PskCategory::Sentinel,
    )
    .expect("bad init");
    let bad_msg1 = bad_init.build_msg1().expect("bad msg1");
    let bad_resp = NoiseResponderHandshake::new_initial(
        &client_kp,
        server_kp.public_bytes(),
        client_init,
        server_init,
    )
    .expect("resp");
    assert!(bad_resp.process_msg1_and_finish(&bad_msg1, &store).is_err());

    // 3. Initial lookup miss falls back to Sentinel PSK, and initiator expecting wrong PSK rejects msg2.
    let unknown_lt_psk = [0xAAu8; 32];
    let mut lt_init = NoiseInitiatorHandshake::new(
        &server_kp,
        client_kp.public_bytes(),
        &prologue,
        unknown_lt_psk,
        PskCategory::LongTerm,
    )
    .expect("lt init");
    let lt_msg1 = lt_init.build_msg1().expect("lt msg1");
    let lt_resp = NoiseResponderHandshake::new_initial(
        &client_kp,
        server_kp.public_bytes(),
        client_init,
        server_init,
    )
    .expect("lt resp");
    let (lt_msg2, fallback_sess) = lt_resp
        .process_msg1_and_finish(&lt_msg1, &store)
        .expect("initial miss falls back to sentinel");
    assert!(fallback_sess.credential_mismatch_fallback());
    assert_eq!(fallback_sess.matched_psk_category(), PskCategory::Sentinel);
    assert!(
        lt_init.process_msg2_and_finish(&lt_msg2).is_err(),
        "server expecting unknown_lt_psk MUST reject sentinel-keyed msg2"
    );

    // 4. Stored long-term PSK bound to DIFFERENT server_id MUST hard-fail (no Sentinel fallback!).
    let wrong_server_kp = StaticKeypair::generate().expect("wrong server");
    let shared_lt_psk = [0x55u8; 32];
    store
        .save_pairing_record(PairingRecord {
            server_id: wrong_server_kp.id(),
            long_term_psk: shared_lt_psk.into(),
        })
        .expect("save misbound record");
    let mut mis_init = NoiseInitiatorHandshake::new(
        &server_kp,
        client_kp.public_bytes(),
        &prologue,
        shared_lt_psk,
        PskCategory::LongTerm,
    )
    .expect("mis init");
    let mis_msg1 = mis_init.build_msg1().expect("mis msg1");
    let mis_resp = NoiseResponderHandshake::new_initial(
        &client_kp,
        server_kp.public_bytes(),
        client_init,
        server_init,
    )
    .expect("mis resp");
    assert!(
        mis_resp.process_msg1_and_finish(&mis_msg1, &store).is_err(),
        "server_id misbinding must fail handshake without sentinel fallback"
    );

    // 5. Re-handshake using prior handshake hash `h` as prologue -> succeeds with persisted record,
    //    and FAILS (no fallback!) on lookup miss.
    let good_lt_psk = [0x77u8; 32];
    store
        .save_pairing_record(PairingRecord {
            server_id: server_kp.id(),
            long_term_psk: good_lt_psk.into(),
        })
        .expect("save good record");

    let prior_h = *client_sess.handshake_hash();
    let mut re_init = NoiseInitiatorHandshake::new(
        &server_kp,
        client_kp.public_bytes(),
        &prior_h,
        good_lt_psk,
        PskCategory::LongTerm,
    )
    .expect("re init");
    let re_msg1 = re_init.build_msg1().expect("re msg1");
    let re_resp =
        NoiseResponderHandshake::new_rehandshake(&client_kp, server_kp.public_bytes(), &prior_h)
            .expect("re resp");
    let (re_msg2, re_client_sess) = re_resp
        .process_msg1_and_finish(&re_msg1, &store)
        .expect("rehandshake succeeds");
    let re_server_sess = re_init
        .process_msg2_and_finish(&re_msg2)
        .expect("re server finish");
    assert_eq!(
        re_client_sess.handshake_hash(),
        re_server_sess.handshake_hash()
    );
    assert_eq!(re_client_sess.matched_psk_category(), PskCategory::LongTerm);
    assert_ne!(re_client_sess.handshake_hash(), &prior_h);

    // Re-handshake miss MUST fail without Sentinel fallback.
    let mut re_miss_init = NoiseInitiatorHandshake::new(
        &server_kp,
        client_kp.public_bytes(),
        &prior_h,
        [0x99u8; 32],
        PskCategory::LongTerm,
    )
    .expect("re miss init");
    let re_miss_msg1 = re_miss_init.build_msg1().expect("re miss msg1");
    let re_miss_resp =
        NoiseResponderHandshake::new_rehandshake(&client_kp, server_kp.public_bytes(), &prior_h)
            .expect("re miss resp");
    assert!(re_miss_resp
        .process_msg1_and_finish(&re_miss_msg1, &store)
        .is_err());
}

#[test]
fn fragmentation_roundtrip_and_oversized_malformed_rejection() {
    // Boundary: exact MAX_NOISE_APP_PAYLOAD (65518 B) stays unfragmented.
    let exact_payload = vec![0xABu8; MAX_NOISE_APP_PAYLOAD];
    let single = fragment_message(MSG_TYPE_PLAYER_AUDIO, &exact_payload).expect("single");
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].len(), MAX_NOISE_APP_PAYLOAD + 1);

    // 200 KiB JSON message splits into 4 fragments and reassembles identically.
    let big_str = "x".repeat(200_000);
    let env = JsonEnvelope::new("test/big", &json!({ "blob": big_str })).expect("env");
    let raw = env.to_bytes().expect("bytes");
    let frags = fragment_message(MSG_TYPE_JSON, &raw).expect("fragment");
    assert!(frags.len() >= 4);
    for f in &frags {
        assert!(f.len() <= MAX_NOISE_APP_PAYLOAD + 1);
    }

    let mut defrag = Defragmenter::new(512 * 1024);
    let mut decoded = None;
    for (idx, f) in frags.iter().enumerate() {
        let res = defrag.push_plaintext(f).expect("push frag");
        if idx + 1 < frags.len() {
            assert!(res.is_none());
            assert!(defrag.is_in_flight());
        } else {
            decoded = res;
        }
    }
    assert!(!defrag.is_in_flight());
    assert_eq!(decoded, Some(DecodedFrame::Json(env)));

    // Oversized reassembly rejected cleanly without OOM.
    let mut tiny_defrag = Defragmenter::new(1024);
    let first_res = tiny_defrag.push_plaintext(&frags[0]);
    assert!(first_res.is_err());

    // Malformed sequences rejected per messaging.md.
    let mut d = Defragmenter::default();
    assert!(d.push_plaintext(&[]).is_err(), "empty plaintext");
    assert!(d.push_plaintext(&[1]).is_err(), "missing flags");
    assert!(
        d.push_plaintext(&[1, 0x04, 0]).is_err(),
        "reserved flag bit"
    );
    assert!(d.push_plaintext(&[1, 0x02]).is_err(), "missing orig_type");
    assert!(
        d.push_plaintext(&[1, 0x02, 1, 0]).is_err(),
        "orig_type == 1"
    );
    assert!(
        d.push_plaintext(&[1, 0x00, 0]).is_err(),
        "non-first with none in flight"
    );

    // Non-fragment while in-flight -> error.
    assert!(d.push_plaintext(&[1, 0x02, 4, 1, 2, 3]).unwrap().is_none());
    assert!(d
        .push_plaintext(&[4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .is_err());

    // Audio chunk < 13 bytes -> error.
    assert!(AudioChunkFrame::decode_payload(&[0u8; 11]).is_err());
}

#[test]
fn kalman_2d_synthetic_offset_drift_convergence_and_deadband_snap() {
    let mut filter = TimeFilter::default();

    // True server clock: t_server = t_client + 500_000 + 50e-6 * t_client (+50 ppm drift).
    let true_offset_0: f64 = 500_000.0;
    let true_drift: f64 = 50.0e-6; // +50 ppm

    // Invalid burst (< 8 samples) is rejected.
    let mut short_burst = TimeBurstCollector::new();
    for i in 0..7 {
        short_burst.push_exchange(
            1_000 + i * 100,
            501_100 + i * 100,
            501_110 + i * 100,
            1_210 + i * 100,
        );
    }
    assert!(short_burst.finish().is_none());

    // Feed 30 valid bursts spaced 2 seconds apart with realistic asymmetric LAN jitter.
    for burst_idx in 0..30i64 {
        let base_client = 1_000_000 + burst_idx * 2_000_000; // every 2 s
        let mut burst = TimeBurstCollector::new();
        for sample_idx in 0..8i64 {
            let t1 = base_client + sample_idx * 5_000;
            // Sample 3 has lowest RTT (400 us -> max_error = 200 us); others higher jitter.
            let half_rtt = if sample_idx == 3 {
                200
            } else {
                800 + sample_idx * 150
            };
            let asym = if sample_idx == 3 { 10 } else { 80 };
            let true_server_at_t1 = t1 + (true_offset_0 + true_drift * (t1 as f64)).round() as i64;
            let t2 = true_server_at_t1 + half_rtt + asym;
            let t3 = t2 + 20; // 20 us server processing
            let t4 = t1 + 2 * half_rtt + 20;
            burst.push_exchange(t1, t2, t3, t4);
        }
        assert!(filter.update_from_burst(&burst).is_some());
    }

    assert!(filter.is_ready());
    assert!(
        filter.use_drift(),
        "drift should become statistically significant"
    );
    assert!(
        (filter.drift_ppm() - 50.0).abs() < 2.0,
        "expected ~50 ppm drift, got {} ppm",
        filter.drift_ppm()
    );

    // Check forward & inverse time conversion at t_client = 65_000_000 us.
    let probe_client = 65_000_000i64;
    let expected_server =
        probe_client + (true_offset_0 + true_drift * (probe_client as f64)).round() as i64;
    let est_server = filter.compute_server_time(probe_client);
    assert!(
        (est_server - expected_server).abs() < 50,
        "server time error {} us too large",
        (est_server - expected_server).abs()
    );
    let roundtrip_client = filter.compute_client_time(est_server);
    assert!((roundtrip_client - probe_client).abs() <= 1);

    // Check derived deadband, soft-slip step, and hard-snap thresholds.
    let sigma = filter.sigma_o_us();
    assert!(sigma.is_finite() && sigma < 100.0);
    assert_eq!(filter.deadband_us(), 100.0_f64.max(3.0 * sigma));
    assert_eq!(TimeFilter::soft_slip_step_frames(48_000, 1920), 1);
    assert_eq!(TimeFilter::soft_slip_step_frames(44_100, 1764), 1);
    assert_eq!(TimeFilter::soft_slip_step_frames(96_000, 3840), 2);

    assert_eq!(
        filter.classify_error(50, 48_000, 1920, PACKET_DURATION_US),
        SyncCorrectionAction::InDeadband
    );
    assert_eq!(
        filter.classify_error(1_500, 48_000, 1920, PACKET_DURATION_US),
        SyncCorrectionAction::SoftSlip { frames: -1 }
    );
    assert_eq!(
        filter.classify_error(-1_500, 48_000, 1920, PACKET_DURATION_US),
        SyncCorrectionAction::SoftSlip { frames: 1 }
    );
    assert_eq!(
        filter.classify_error(25_000, 48_000, 1920, PACKET_DURATION_US),
        SyncCorrectionAction::HardSnap { error_us: 25_000 }
    );
}

#[test]
fn packetizer_40ms_rate_passthrough_flac_header_and_artwork_reassembly() {
    // 48 kHz stereo -> 1920 frames = 3840 i16 samples per 40 ms packet.
    let mut pktz = PcmPacketizer::new(7, 48_000, 2);
    assert_eq!(pktz.frames_per_packet(), 1920);
    let anchor = CastClockAnchor {
        local_play_at_us: 1_000_000,
        source_timestamp_us: 2_000_000,
        rx_local_us: 900_000,
        uncertainty_us: 40,
        hard_resync: true,
    };
    let chunk = DecodedPcmChunk {
        sample_rate_hz: 48_000,
        channels: 2,
        samples: vec![123i16; 1920 * 2 * 2 + 100], // 2 full packets + 50 leftover frames
    };
    let pkts = pktz.push_decoded(&chunk, Some(anchor));
    assert_eq!(pkts.len(), 2);
    assert_eq!(pkts[0].frame_count(), 1920);
    assert_eq!(pkts[0].sample_rate_hz, 48_000);
    assert_eq!(pkts[0].clock_anchor.unwrap().local_play_at_us, 1_000_000);
    assert!(pkts[0].clock_anchor.unwrap().hard_resync);
    assert_eq!(pkts[1].clock_anchor.unwrap().local_play_at_us, 1_040_000);
    assert!(!pkts[1].clock_anchor.unwrap().hard_resync);

    // Mid-stream actual decoded rate switch (e.g. 44.1 kHz) flushes leftover & emits 1764-frame packets.
    let chunk_44k = DecodedPcmChunk {
        sample_rate_hz: 44_100,
        channels: 2,
        samples: vec![456i16; 1764 * 2],
    };
    let pkts2 = pktz.push_decoded(&chunk_44k, None);
    assert_eq!(pkts2.len(), 2);
    assert_eq!(pkts2[0].sample_rate_hz, 48_000); // flushed tail
    assert_eq!(pkts2[1].sample_rate_hz, 44_100);
    assert_eq!(pkts2[1].frame_count(), 1764);

    // Buffer accounting tracks 13 + payload, prunes completed, and clears from_timestamp.
    let mut acct = PlayerBufferAccounting::new(65536, 10);
    acct.record_chunk(1000, 100_000, 40_000);
    acct.record_chunk(1000, 140_000, 40_000);
    assert_eq!(acct.outstanding_bytes(), 2026);
    acct.prune_completed(130_000); // completion of chunk 1 is 100k + 40k - 10k = 130k
    assert_eq!(acct.outstanding_bytes(), 1013);
    acct.clear(Some(140_000));
    assert_eq!(acct.outstanding_bytes(), 0);

    // FLAC 42-byte header validation (ignores last-metadata-block flag bit 7).
    let mut flac_hdr = [0u8; 42];
    flac_hdr[0..4].copy_from_slice(b"fLaC");
    flac_hdr[4] = 0x00; // STREAMINFO, last_flag=0 (must be ignored per spec)
    flac_hdr[7] = 34; // block length = 34
                      // Pack 48000 Hz (20b), 2 ch (3b => 1), 16 bit (5b => 15) into STREAMINFO bytes 10..14 (hdr[18..22]):
    let sr: u32 = 48_000;
    let ch_m1: u32 = 1;
    let bd_m1: u32 = 15;
    flac_hdr[18] = ((sr >> 12) & 0xFF) as u8;
    flac_hdr[19] = ((sr >> 4) & 0xFF) as u8;
    flac_hdr[20] = (((sr & 0x0F) << 4) | (ch_m1 << 1) | ((bd_m1 >> 4) & 0x01)) as u8;
    flac_hdr[21] = ((bd_m1 & 0x0F) << 4) as u8;
    let b64 = BASE64_STANDARD.encode(flac_hdr);
    let parsed =
        ValidatedFlacHeader::parse_and_validate(&b64, 48_000, 2, 16).expect("valid flac hdr");
    assert_eq!(parsed.sample_rate, 48_000);
    assert_eq!(parsed.channels, 2);
    assert_eq!(parsed.bit_depth, 16);
    // Mismatched rate -> error.
    assert!(ValidatedFlacHeader::parse_and_validate(&b64, 44_100, 2, 16).is_err());

    // Artwork reassembler: multi-part transfer + empty clear + malformed errors.
    let mut art = ArtworkReassembler::new(1024);
    art.configure(vec![ArtworkChannelConfig {
        source: ArtworkSource::Album,
        format: Some(ArtworkFormat::Png),
        width: Some(256),
        height: Some(256),
    }])
    .expect("cfg");
    assert!(art
        .push_frame(ArtworkFrame::Announce {
            channel: 0,
            timestamp_us: 1000,
            total_size: 6,
        })
        .unwrap()
        .is_none());
    // Announce while in-flight -> protocol error.
    assert!(art
        .push_frame(ArtworkFrame::Announce {
            channel: 1,
            timestamp_us: 1000,
            total_size: 2,
        })
        .is_err());
    // Wrong channel part -> protocol error.
    assert!(art
        .push_frame(ArtworkFrame::Part {
            channel: 1,
            data: vec![1, 2],
        })
        .is_err());
    assert!(art
        .push_frame(ArtworkFrame::Part {
            channel: 0,
            data: vec![1, 2, 3],
        })
        .unwrap()
        .is_none());
    let done = art
        .push_frame(ArtworkFrame::Part {
            channel: 0,
            data: vec![4, 5, 6],
        })
        .unwrap()
        .expect("complete artwork");
    assert_eq!(done.mime, "image/png");
    assert_eq!(done.bytes, vec![1, 2, 3, 4, 5, 6]);
    // Clear via total_size == 0.
    let cleared = art
        .push_frame(ArtworkFrame::Announce {
            channel: 0,
            timestamp_us: 2000,
            total_size: 0,
        })
        .unwrap()
        .expect("empty clear");
    assert!(cleared.bytes.is_empty());
}

struct RecordingSink {
    audio_tx: mpsc::Sender<AudioStreamPacket>,
    metadata: Mutex<Vec<CastMetadata>>,
    artworks: Mutex<Vec<CastArtwork>>,
    volume_cap: u8,
    volume: AtomicU8,
    muted: AtomicBool,
}

impl CastSink for RecordingSink {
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

    fn push_audio<'a>(&'a self, packet: AudioStreamPacket) -> BoxFuture<'a, Result<(), CastError>> {
        Box::pin(async move {
            self.audio_tx
                .send(packet)
                .await
                .map_err(|_| CastError::Sink("audio receiver dropped".to_owned()))
        })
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
        Box::pin(async move {
            let v = match volume_percent {
                Some(req) => {
                    let clamped = req.min(self.volume_cap);
                    self.volume.store(clamped, Ordering::Relaxed);
                    clamped
                }
                None => self.volume.load(Ordering::Relaxed),
            };
            let m = match muted {
                Some(req) => {
                    self.muted.store(req, Ordering::Relaxed);
                    req
                }
                None => self.muted.load(Ordering::Relaxed),
            };
            Ok((v, m))
        })
    }

    fn on_metadata<'a>(&'a self, meta: CastMetadata) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.metadata.lock().await.push(meta);
        })
    }

    fn on_artwork<'a>(&'a self, art: CastArtwork) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.artworks.lock().await.push(art);
        })
    }
}

#[tokio::test]
async fn sendspin_loopback_e2e_audio_backpressure_volume_cap_and_retreat() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server_kp = StaticKeypair::generate().expect("server kp");
    let client_kp = StaticKeypair::generate().expect("client kp");
    let clock = Arc::new(StdMonotonicClock::new());
    let server_clock = Arc::clone(&clock);

    // Mock Sendspin v1 server task.
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");

        // 1. Cleartext client/init -> server/init -> noise/handshake msg1 -> msg2.
        let client_init_raw = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t.as_bytes().to_vec(),
            other => panic!("expected text client/init, got {other:?}"),
        };
        let c_env = JsonEnvelope::parse_bytes(&client_init_raw).unwrap();
        assert_eq!(c_env.msg_type, "client/init");
        let client_pub = decode_b64url_32(c_env.payload["client_id"].as_str().unwrap()).unwrap();

        let server_init = JsonEnvelope::new(
            "server/init",
            &json!({ "server_id": server_kp.id(), "version": 1 }),
        )
        .unwrap();
        let server_init_raw = server_init.to_bytes().unwrap();
        ws.send(Message::Text(
            String::from_utf8(server_init_raw.clone()).unwrap().into(),
        ))
        .await
        .unwrap();

        let mut prologue = Vec::new();
        prologue.extend_from_slice(&client_init_raw);
        prologue.extend_from_slice(&server_init_raw);

        let mut init = NoiseInitiatorHandshake::new(
            &server_kp,
            &client_pub,
            &prologue,
            SENTINEL_PSK,
            PskCategory::Sentinel,
        )
        .unwrap();
        let msg1 = init.build_msg1().unwrap();
        let msg1_env = JsonEnvelope::new(
            "noise/handshake",
            &NoiseHandshakePayload {
                data: URL_SAFE_NO_PAD.encode(&msg1),
            },
        )
        .unwrap();
        ws.send(Message::Text(
            String::from_utf8(msg1_env.to_bytes().unwrap())
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

        let msg2_raw = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t.as_bytes().to_vec(),
            other => panic!("expected noise msg2 text, got {other:?}"),
        };
        let msg2_env = JsonEnvelope::parse_bytes(&msg2_raw).unwrap();
        let msg2_bytes = URL_SAFE_NO_PAD
            .decode(msg2_env.payload["data"].as_str().unwrap())
            .unwrap();
        let mut noise = init.process_msg2_and_finish(&msg2_bytes).unwrap();
        let mut defrag = Defragmenter::default();

        async fn send_json(
            ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
            noise: &mut open_cast_rx::sendspin::NoiseSession,
            env: JsonEnvelope,
        ) {
            let frames = fragment_message(MSG_TYPE_JSON, &env.to_bytes().unwrap()).unwrap();
            for pt in frames {
                let ct = noise.encrypt(&pt).unwrap();
                ws.send(Message::Binary(ct.into())).await.unwrap();
            }
        }

        // 2. server/hello -> receive client/hello -> send server/activate.
        let hello = JsonEnvelope::new("server/hello", &json!({ "name": "Mock MA" })).unwrap();
        send_json(&mut ws, &mut noise, hello).await;

        let ch_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            other => panic!("expected encrypted client/hello, got {other:?}"),
        };
        let DecodedFrame::Json(ch) = defrag
            .push_plaintext(&noise.decrypt(&ch_bin).unwrap())
            .unwrap()
            .unwrap()
        else {
            panic!("expected json client/hello");
        };
        assert_eq!(ch.msg_type, "client/hello");

        let act = JsonEnvelope::new(
            "server/activate",
            &json!({
                "activities": ["playback"],
                "active_roles": ["player@v1", "metadata@v1", "artwork@v1", "controller@v1"]
            }),
        )
        .unwrap();
        send_json(&mut ws, &mut noise, act).await;

        // 3. Answer 8 client/time messages, then receive initial client/state!
        let mut saw_initial_state = false;
        while !saw_initial_state {
            let bin = match ws.next().await.unwrap().unwrap() {
                Message::Binary(b) => b,
                other => panic!("expected binary msg, got {other:?}"),
            };
            let DecodedFrame::Json(env) = defrag
                .push_plaintext(&noise.decrypt(&bin).unwrap())
                .unwrap()
                .unwrap()
            else {
                panic!("expected json");
            };
            match env.msg_type.as_str() {
                "client/time" => {
                    let t1 = env.payload["client_transmitted"].as_i64().unwrap();
                    let now_srv = server_clock.now_us() as i64 + 500_000;
                    let reply = JsonEnvelope::new(
                        "server/time",
                        &json!({
                            "client_transmitted": t1,
                            "server_received": now_srv + 100,
                            "server_transmitted": now_srv + 120,
                        }),
                    )
                    .unwrap();
                    send_json(&mut ws, &mut noise, reply).await;
                }
                "client/state" => {
                    assert_eq!(env.payload["available"], json!(true));
                    saw_initial_state = true;
                }
                other => panic!("unexpected msg before client/state: {other}"),
            }
        }

        // 4. Send server/state (controller + metadata), stream/start (player + artwork), audio, artwork, volume cmd.
        let srv_state = JsonEnvelope::new(
            "server/state",
            &json!({
                "controller": {
                    "supported_commands": ["play", "pause", "stop", "next"],
                    "volume": 50,
                    "muted": false,
                    "repeat": "off",
                    "shuffle": false
                },
                "metadata": {
                    "timestamp": 1000,
                    "title": "Clean Room Sonata",
                    "artist": "Open Cast",
                    "progress": { "track_progress": 500, "track_duration": 180000, "playback_speed": 1000 }
                }
            }),
        )
        .unwrap();
        send_json(&mut ws, &mut noise, srv_state).await;

        let s_start = JsonEnvelope::new(
            "stream/start",
            &json!({
                "server_transmitted": server_clock.now_us() as i64 + 500_000,
                "player": { "codec": "pcm", "sample_rate": 48000, "channels": 2, "bit_depth": 16 },
                "artwork": { "channels": [{ "source": "album", "format": "jpeg", "width": 256, "height": 256 }] }
            }),
        )
        .unwrap();
        send_json(&mut ws, &mut noise, s_start).await;

        // Send 1 full 40 ms stereo PCM16 chunk (1920 frames * 4 bytes = 7680 B).
        let pcm_bytes = vec![0x22u8; 1920 * 4];
        let audio = AudioChunkFrame {
            timestamp_us: server_clock.now_us() as i64 + 900_000,
            send_ahead_us: 400_000,
            encoded_audio: pcm_bytes,
        };
        let ct = noise.encrypt(&audio.encode()).unwrap();
        ws.send(Message::Binary(ct.into())).await.unwrap();

        // Send artwork announce + part.
        let ann = ArtworkFrame::Announce {
            channel: 0,
            timestamp_us: 1000,
            total_size: 4,
        };
        ws.send(Message::Binary(
            noise.encrypt(&ann.encode().unwrap()).unwrap().into(),
        ))
        .await
        .unwrap();
        let part = ArtworkFrame::Part {
            channel: 0,
            data: vec![0xFF, 0xD8, 0xFF, 0xD9],
        };
        ws.send(Message::Binary(
            noise.encrypt(&part.encode().unwrap()).unwrap().into(),
        ))
        .await
        .unwrap();

        // Send remote volume=95 -> client has volume_cap=80, must report back 80!
        let vol_cmd = JsonEnvelope::new(
            "server/command",
            &json!({ "player": { "command": "volume", "volume": 95 } }),
        )
        .unwrap();
        send_json(&mut ws, &mut noise, vol_cmd).await;

        let mut saw_clamped_vol = false;
        let mut saw_retreat_stop = false;
        while !(saw_clamped_vol && saw_retreat_stop) {
            let bin = match ws.next().await.unwrap().unwrap() {
                Message::Binary(b) => b,
                Message::Close(_) => break,
                _ => continue,
            };
            let DecodedFrame::Json(env) = defrag
                .push_plaintext(&noise.decrypt(&bin).unwrap())
                .unwrap()
                .unwrap()
            else {
                continue;
            };
            if env.msg_type == "client/state" && env.payload["player"]["volume"] == json!(80) {
                saw_clamped_vol = true;
            }
            if env.msg_type == "client/command"
                && env.payload["controller"]["command"] == json!("stop")
            {
                saw_retreat_stop = true;
            }
        }
        (saw_clamped_vol, saw_retreat_stop)
    });

    // Connect client with bounded backpressure channel depth = 1!
    let (audio_tx, mut audio_rx) = mpsc::channel(1);
    let sink = Arc::new(RecordingSink {
        audio_tx,
        metadata: Mutex::new(Vec::new()),
        artworks: Mutex::new(Vec::new()),
        volume_cap: 80,
        volume: AtomicU8::new(50),
        muted: AtomicBool::new(false),
    });
    let (fb_tx, mut fb_rx) = CastStateFeedback::channel(50, false, 0, 16);
    let cancel = CastCancelToken::new();
    let cfg = SendspinConfig::new("Vesta Test", client_kp);
    let store = Arc::new(InMemoryPairingStore::new_random(5).unwrap());
    let pairing = Arc::new(DefaultPairingHandler);

    let (ws, _) = connect_async(format!("ws://{addr}/sendspin"))
        .await
        .expect("connect");

    let sink_c = Arc::clone(&sink);
    let clock_c = Arc::clone(&clock);
    let cancel_c = cancel.clone();
    let client_task = tokio::spawn(async move {
        let _ = SendspinClient::run_single_session(
            ws,
            &cfg,
            sink_c.as_ref(),
            &mut fb_rx,
            clock_c.as_ref(),
            store.as_ref(),
            pairing.as_ref(),
            &cancel_c,
        )
        .await;
    });

    // Wait for the 40 ms audio packet on bounded channel.
    let pkt = tokio::time::timeout(Duration::from_secs(3), audio_rx.recv())
        .await
        .expect("audio packet timeout")
        .expect("audio packet");
    assert_eq!(pkt.sample_rate_hz, 48_000);
    assert_eq!(pkt.channels, 2);
    assert_eq!(pkt.frame_count(), 1920);
    assert!(pkt.clock_anchor.is_some());

    // Fire a Tier-1 Retreat stop via reverse feedback!
    fb_tx
        .send_lifecycle(HostLifecycleEvent::LocalStopped {
            reason: StopReason::Retreat,
            at_local_us: clock.now_us(),
        })
        .await
        .unwrap();

    let (saw_clamped_vol, saw_retreat_stop) =
        tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("server finished")
            .expect("server join");
    assert!(
        saw_clamped_vol,
        "clamped volume=80 reported via client/state"
    );
    assert!(saw_retreat_stop, "retreat forwarded as controller stop");

    let metas = sink.metadata.lock().await;
    assert_eq!(metas.len(), 1);
    assert_eq!(metas[0].title.as_deref(), Some("Clean Room Sonata"));

    let arts = sink.artworks.lock().await;
    assert_eq!(arts.len(), 1);
    assert_eq!(arts[0].bytes, vec![0xFF, 0xD8, 0xFF, 0xD9]);

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;
}

#[tokio::test]
async fn server_initiated_listener_rejects_browser_origin_header() {
    let listener = SendspinServerListener::bind("127.0.0.1:0".parse().unwrap(), "/sendspin")
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");

    let accept_task = tokio::spawn(async move {
        // First connection carries Origin -> must be rejected (Err).
        let first = listener.accept_one().await;
        // Second connection omits Origin -> must succeed (Ok).
        let second = listener.accept_one().await;
        (first.is_err(), second.is_ok())
    });

    // 1. Attempt upgrade WITH browser Origin header -> MUST fail with HTTP 403.
    let mut bad_req = format!("ws://{addr}/sendspin")
        .into_client_request()
        .expect("req");
    bad_req
        .headers_mut()
        .insert("Origin", HeaderValue::from_static("https://evil.example"));
    let bad_res = connect_async(bad_req).await;
    assert!(
        bad_res.is_err(),
        "listener MUST reject WebSocket upgrades carrying an Origin header"
    );

    // 2. Attempt upgrade WITHOUT Origin header -> MUST succeed.
    let good_res = connect_async(format!("ws://{addr}/sendspin")).await;
    assert!(
        good_res.is_ok(),
        "clean server upgrade without Origin must succeed"
    );

    let (first_rejected, second_accepted) = accept_task.await.expect("join");
    assert!(first_rejected);
    assert!(second_accepted);
}

#[cfg(feature = "sendspin-mdns")]
#[test]
fn mdns_server_record_parser_validates_id_path_and_blocks_loopback() {
    use open_cast_rx::sendspin::parse_discovered_server;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let valid_id = StaticKeypair::generate().unwrap().id();
    let fullname = format!("{valid_id}._sendspin-server._tcp.local.");

    let ok = parse_discovered_server(
        &fullname,
        &[
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        ],
        8927,
        Some("/sendspin"),
        Some("Music Assistant (Example-NAS)"),
    )
    .expect("valid LAN record");
    assert_eq!(ok.server_id, valid_id);
    assert_eq!(
        ok.ws_url().as_deref(),
        Some("ws://192.168.1.50:8927/sendspin")
    );

    // Only loopback / IPv4-mapped loopback -> rejected per connection.md.
    assert!(parse_discovered_server(
        &fullname,
        &[
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ],
        8927,
        Some("/sendspin"),
        None,
    )
    .is_err());

    // Invalid path or missing path -> rejected.
    assert!(parse_discovered_server(
        &fullname,
        &[IpAddr::V4(Ipv4Addr::new(192, 168, 5, 168))],
        8927,
        None,
        None,
    )
    .is_err());
    assert!(parse_discovered_server(
        &fullname,
        &[IpAddr::V4(Ipv4Addr::new(192, 168, 5, 168))],
        8927,
        Some("//evil/sendspin"),
        None,
    )
    .is_err());
}

#[tokio::test]
async fn sendspin_loopback_pairing_psk_and_inband_rehandshake() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server_kp = StaticKeypair::generate().expect("server kp");
    let client_kp = StaticKeypair::generate().expect("client kp");
    let pairing_psk = [0x42u8; 32];
    let store = Arc::new(InMemoryPairingStore::with_pairing_psk(pairing_psk, 5));
    let expected_server_id = server_kp.id();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");

        let client_init_raw = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t.as_bytes().to_vec(),
            other => panic!("expected client/init, got {other:?}"),
        };
        let c_env = JsonEnvelope::parse_bytes(&client_init_raw).unwrap();
        let client_pub = decode_b64url_32(c_env.payload["client_id"].as_str().unwrap()).unwrap();

        let server_init = JsonEnvelope::new(
            "server/init",
            &json!({ "server_id": server_kp.id(), "version": 1 }),
        )
        .unwrap();
        let server_init_raw = server_init.to_bytes().unwrap();
        ws.send(Message::Text(
            String::from_utf8(server_init_raw.clone()).unwrap().into(),
        ))
        .await
        .unwrap();

        let mut prologue = Vec::new();
        prologue.extend_from_slice(&client_init_raw);
        prologue.extend_from_slice(&server_init_raw);

        // Initial handshake with pairing PSK ('pr').
        let mut init = NoiseInitiatorHandshake::new(
            &server_kp,
            &client_pub,
            &prologue,
            pairing_psk,
            PskCategory::Pairing,
        )
        .unwrap();
        let msg1 = init.build_msg1().unwrap();
        let m1_env = JsonEnvelope::new(
            "noise/handshake",
            &NoiseHandshakePayload {
                data: URL_SAFE_NO_PAD.encode(&msg1),
            },
        )
        .unwrap();
        ws.send(Message::Text(
            String::from_utf8(m1_env.to_bytes().unwrap())
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

        let msg2_raw = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t.as_bytes().to_vec(),
            other => panic!("expected msg2, got {other:?}"),
        };
        let msg2_env = JsonEnvelope::parse_bytes(&msg2_raw).unwrap();
        let msg2_bytes = URL_SAFE_NO_PAD
            .decode(msg2_env.payload["data"].as_str().unwrap())
            .unwrap();
        let mut noise = init.process_msg2_and_finish(&msg2_bytes).unwrap();
        let mut defrag = Defragmenter::default();

        async fn send_json(
            ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
            noise: &mut open_cast_rx::sendspin::NoiseSession,
            env: JsonEnvelope,
        ) {
            let frames = fragment_message(MSG_TYPE_JSON, &env.to_bytes().unwrap()).unwrap();
            for pt in frames {
                ws.send(Message::Binary(noise.encrypt(&pt).unwrap().into()))
                    .await
                    .unwrap();
            }
        }

        // server/hello -> client/hello -> server/activate(pairing_psk).
        send_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new("server/hello", &json!({ "name": "Pair Server" })).unwrap(),
        )
        .await;
        let ch_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            _ => panic!("expected client/hello"),
        };
        let _ = defrag
            .push_plaintext(&noise.decrypt(&ch_bin).unwrap())
            .unwrap()
            .unwrap();

        send_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new(
                "server/activate",
                &json!({
                    "activities": ["pairing"],
                    "active_roles": [],
                    "pairing": { "method": "pairing_psk" }
                }),
            )
            .unwrap(),
        )
        .await;

        // Expect client/pair-init followed immediately by client/pair-finalize (long_term_psk).
        let pi_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            _ => panic!("expected client/pair-init"),
        };
        let DecodedFrame::Json(pi) = defrag
            .push_plaintext(&noise.decrypt(&pi_bin).unwrap())
            .unwrap()
            .unwrap()
        else {
            panic!("expected json");
        };
        assert_eq!(pi.msg_type, "client/pair-init");

        let pf_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            _ => panic!("expected client/pair-finalize"),
        };
        let DecodedFrame::Json(pf) = defrag
            .push_plaintext(&noise.decrypt(&pf_bin).unwrap())
            .unwrap()
            .unwrap()
        else {
            panic!("expected json");
        };
        assert_eq!(pf.msg_type, "client/pair-finalize");
        let lt_psk = decode_b64url_32(pf.payload["long_term_psk"].as_str().unwrap()).unwrap();

        // Acknowledge persistence -> client persists pairing record.
        send_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::empty("server/pair-finalize"),
        )
        .await;

        // Immediately perform in-band re-handshake with prior handshake hash `h` and new long_term_psk!
        let prior_h = *noise.handshake_hash();
        let mut re_init = NoiseInitiatorHandshake::new(
            &server_kp,
            &client_pub,
            &prior_h,
            lt_psk,
            PskCategory::LongTerm,
        )
        .unwrap();
        let re_msg1 = re_init.build_msg1().unwrap();
        send_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new(
                "noise/handshake",
                &NoiseHandshakePayload {
                    data: URL_SAFE_NO_PAD.encode(&re_msg1),
                },
            )
            .unwrap(),
        )
        .await;

        // Client replies encrypted under OLD keys.
        let re_msg2_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            _ => panic!("expected encrypted re-handshake msg2"),
        };
        let DecodedFrame::Json(re_msg2_env) = defrag
            .push_plaintext(&noise.decrypt(&re_msg2_bin).unwrap())
            .unwrap()
            .unwrap()
        else {
            panic!("expected json");
        };
        assert_eq!(re_msg2_env.msg_type, "noise/handshake");
        let re_msg2_bytes = URL_SAFE_NO_PAD
            .decode(re_msg2_env.payload["data"].as_str().unwrap())
            .unwrap();

        // Swap to NEW paired transport keys and send server/activate(['playback'])!
        let mut new_noise = re_init.process_msg2_and_finish(&re_msg2_bytes).unwrap();
        send_json(
            &mut ws,
            &mut new_noise,
            JsonEnvelope::new(
                "server/activate",
                &json!({ "activities": ["playback"], "active_roles": ["metadata@v1"] }),
            )
            .unwrap(),
        )
        .await;

        // Verify client accepts post-rehandshake encrypted activation cleanly.
        let next_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            _ => panic!("expected encrypted msg under new keys"),
        };
        let DecodedFrame::Json(post_env) = defrag
            .push_plaintext(&new_noise.decrypt(&next_bin).unwrap())
            .unwrap()
            .unwrap()
        else {
            panic!("expected json");
        };
        (lt_psk, post_env.msg_type)
    });

    let (audio_tx, _audio_rx) = mpsc::channel(4);
    let sink = Arc::new(RecordingSink {
        audio_tx,
        metadata: Mutex::new(Vec::new()),
        artworks: Mutex::new(Vec::new()),
        volume_cap: 100,
        volume: AtomicU8::new(50),
        muted: AtomicBool::new(false),
    });
    let (_fb_tx, mut fb_rx) = CastStateFeedback::channel(50, false, 0, 8);
    let cancel = CastCancelToken::new();
    let mut cfg = SendspinConfig::new("Pairing Client", client_kp);
    cfg.unpaired_access = false; // Explicitly disallow unpaired playback: only paired LT session may activate playback!
    let clock = Arc::new(StdMonotonicClock::new());
    let pairing = Arc::new(DefaultPairingHandler);

    let (ws, _) = connect_async(format!("ws://{addr}/sendspin"))
        .await
        .expect("connect");

    let store_c = Arc::clone(&store);
    let cancel_c = cancel.clone();
    let client_task = tokio::spawn(async move {
        let _ = SendspinClient::run_single_session(
            ws,
            &cfg,
            sink.as_ref(),
            &mut fb_rx,
            clock.as_ref(),
            store_c.as_ref(),
            pairing.as_ref(),
            &cancel_c,
        )
        .await;
    });

    // Wait for pairing + re-handshake + post-rehandshake activation to succeed, then trigger goodbye.
    tokio::time::sleep(Duration::from_millis(200)).await;
    cancel.cancel();

    let (lt_psk, post_msg_type) = tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server finished")
        .expect("server join");
    let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;

    assert_eq!(post_msg_type, "client/goodbye");
    let saved = store
        .load_by_server_id(&expected_server_id)
        .expect("long-term pairing record must be persisted");
    assert_eq!(*saved.long_term_psk, lt_psk);
}

/// Read-only live Sendspin v1 Noise KKpsk2 handshake probe against a LAN server.
/// Stops immediately after decrypting `server/hello` (never sends `client/hello`, never
/// registers a player, never mutates server state, never plays audio).
///
/// Invoke manually with:
/// `SENDSPIN_LIVE_URL=ws://192.168.1.50:8927/sendspin cargo test --features sendspin -- --ignored --nocapture`
#[tokio::test]
#[ignore = "requires live LAN Sendspin server via SENDSPIN_LIVE_URL"]
async fn live_readonly_sendspin_noise_handshake_probe() {
    let url = std::env::var("SENDSPIN_LIVE_URL")
        .expect("set SENDSPIN_LIVE_URL to run live Sendspin probe");
    let kp = StaticKeypair::generate().expect("ephemeral probe kp");
    let store = InMemoryPairingStore::new_random(5).expect("store");

    let (mut ws, _) = tokio::time::timeout(Duration::from_secs(5), connect_async(&url))
        .await
        .expect("connect timeout")
        .expect("ws connect");

    // 1. Send normative client/init and capture exact raw bytes.
    let client_init = JsonEnvelope::new(
        "client/init",
        &open_cast_rx::sendspin::ClientInitPayload {
            client_id: kp.id(),
            version: 1,
            suite: open_cast_rx::sendspin::SUITE_CHACHA20_SHA256.to_owned(),
        },
    )
    .expect("client/init");
    let client_init_raw = client_init.to_bytes().expect("bytes");
    ws.send(Message::Text(
        String::from_utf8(client_init_raw.clone()).unwrap().into(),
    ))
    .await
    .expect("send client/init");

    // 2. Receive server/init.
    let server_init_raw = match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("server/init timeout")
        .expect("ws stream")
        .expect("ws msg")
    {
        Message::Text(t) => t.as_bytes().to_vec(),
        other => panic!("expected server/init text, got {other:?}"),
    };
    let s_env = JsonEnvelope::parse_bytes(&server_init_raw).expect("parse server/init");
    assert_eq!(s_env.msg_type, "server/init", "got envelope: {s_env:?}");
    let server_id = s_env.payload["server_id"].as_str().expect("server_id");
    let server_pub = decode_b64url_32(server_id).expect("valid 43-char server_id");

    // 3. Receive cleartext noise/handshake msg 1.
    let msg1_raw = match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("msg1 timeout")
        .expect("ws stream")
        .expect("ws msg")
    {
        Message::Text(t) => t.as_bytes().to_vec(),
        other => panic!("expected noise msg1 text, got {other:?}"),
    };
    let m1_env = JsonEnvelope::parse_bytes(&msg1_raw).expect("parse msg1");
    assert_eq!(m1_env.msg_type, "noise/handshake");
    let msg1_bytes = URL_SAFE_NO_PAD
        .decode(m1_env.payload["data"].as_str().expect("data"))
        .expect("b64url msg1");

    // 4. Complete Noise KKpsk2 responder handshake -> send msg 2.
    let responder =
        NoiseResponderHandshake::new_initial(&kp, &server_pub, &client_init_raw, &server_init_raw)
            .expect("responder");
    let (msg2_bytes, mut noise) = responder
        .process_msg1_and_finish(&msg1_bytes, &store)
        .expect("process live msg1");
    let msg2_env = JsonEnvelope::new(
        "noise/handshake",
        &NoiseHandshakePayload {
            data: URL_SAFE_NO_PAD.encode(&msg2_bytes),
        },
    )
    .expect("msg2 env");
    ws.send(Message::Text(
        String::from_utf8(msg2_env.to_bytes().unwrap())
            .unwrap()
            .into(),
    ))
    .await
    .expect("send msg2");

    // 5. Decrypt live encrypted server/hello and IMMEDIATELY close without sending client/hello!
    let hello_ct = match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("server/hello timeout")
        .expect("ws stream")
        .expect("ws msg")
    {
        Message::Binary(b) => b,
        other => panic!("expected encrypted binary server/hello, got {other:?}"),
    };
    let hello_pt = noise.decrypt(&hello_ct).expect("decrypt live server/hello");
    let mut defrag = Defragmenter::default();
    let DecodedFrame::Json(hello_env) = defrag
        .push_plaintext(&hello_pt)
        .expect("defrag")
        .expect("complete")
    else {
        panic!("expected json server/hello");
    };
    assert_eq!(hello_env.msg_type, "server/hello");
    println!(
        "LIVE READ-ONLY SENDSPIN HANDSHAKE VERIFIED: server_id={server_id}, psk_category={:?}, server/hello={}",
        noise.matched_psk_category(),
        hello_env.payload
    );

    // Close immediately without sending client/hello (zero player registration, zero state mutation).
    let _ = ws.close(None).await;
}

#[test]
fn noise_msg1_oversized_rejected_and_kalman_accepts_zero_first_timestamp() {
    let server_kp = StaticKeypair::generate().unwrap();
    let client_kp = StaticKeypair::generate().unwrap();
    let store = InMemoryPairingStore::new_random(5).unwrap();

    // Oversized Noise msg1 (> 65535 B) MUST be rejected before allocating payload_buf.
    let resp =
        NoiseResponderHandshake::new_initial(&client_kp, server_kp.public_bytes(), b"a", b"b")
            .unwrap();
    let oversized = vec![0u8; open_cast_rx::sendspin::NOISE_MAX_MESSAGE_LEN + 1];
    assert!(resp.process_msg1_and_finish(&oversized, &store).is_err());

    // Kalman filter accepts time_added_us == 0 as first measurement and stays finite.
    let mut filter = TimeFilter::default();
    assert!(filter.update(open_cast_rx::sendspin::TimeMeasurement {
        measurement_us: 1000,
        max_error_us: 200,
        time_added_us: 0,
    }));
    assert_eq!(filter.count(), 1);
    assert!(filter.is_ready());
    // Non-monotonic timestamp after initialization is still rejected.
    assert!(!filter.update(open_cast_rx::sendspin::TimeMeasurement {
        measurement_us: 1000,
        max_error_us: 200,
        time_added_us: 0,
    }));
}

#[cfg(feature = "codec-flac")]
fn flac_crc8(data: &[u8]) -> u8 {
    let mut crc: u8 = 0;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            crc = if (crc & 0x80) != 0 {
                (crc << 1) ^ 0x07
            } else {
                crc << 1
            };
        }
    }
    crc
}

#[cfg(feature = "codec-flac")]
fn flac_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if (crc & 0x8000) != 0 {
                (crc << 1) ^ 0x8005
            } else {
                crc << 1
            };
        }
    }
    crc
}

/// Build a valid 42-byte FLAC `codec_header` + one RFC 9639 verbatim stereo 48 kHz FLAC frame.
#[cfg(feature = "codec-flac")]
fn build_verbatim_flac_48k_stereo(bit_depth: u8, left: &[i32], right: &[i32]) -> (String, Vec<u8>) {
    assert_eq!(left.len(), right.len());
    let block_size = left.len();
    assert_eq!(block_size, 256);

    // 42-byte codec_header: "fLaC" + STREAMINFO (34 B).
    let mut hdr = [0u8; 42];
    hdr[0..4].copy_from_slice(b"fLaC");
    hdr[4] = 0x80; // last=1, type=0 (STREAMINFO)
    hdr[7] = 34;
    let si = &mut hdr[8..42];
    si[0..2].copy_from_slice(&(block_size as u16).to_be_bytes()); // min blocksize
    si[2..4].copy_from_slice(&(block_size as u16).to_be_bytes()); // max blocksize
    let sr: u32 = 48_000;
    let ch_m1: u32 = 1; // 2 channels
    let bd_m1: u32 = u32::from(bit_depth - 1);
    si[10] = ((sr >> 12) & 0xFF) as u8;
    si[11] = ((sr >> 4) & 0xFF) as u8;
    si[12] = (((sr & 0x0F) << 4) | (ch_m1 << 1) | ((bd_m1 >> 4) & 0x01)) as u8;
    si[13] = ((bd_m1 & 0x0F) << 4) as u8;
    si[17] = (block_size & 0xFF) as u8; // total samples = 256
    si[16] = ((block_size >> 8) & 0xFF) as u8;

    // Frame header:
    // byte 0..2: sync 0xFFF8 (fixed blocksize)
    // byte 2: blocksize code 0b1000 (256) | sample_rate code 0b1010 (48 kHz) = 0x8A
    // byte 3: channel assignment 0b0001 (2ch independent) | sample size code (16b=0b100, 24b=0b110) | reserved 0
    let ss_code: u8 = match bit_depth {
        16 => 0b100,
        24 => 0b110,
        _ => panic!("unsupported test bit depth"),
    };
    let mut frame = vec![
        0xFF,
        0xF8,
        0x8A,
        (0b0001 << 4) | (ss_code << 1),
        0x00, // UTF-8 coded frame number 0
    ];
    let crc8 = flac_crc8(&frame);
    frame.push(crc8);

    // Two verbatim subframes (left then right):
    // Subframe header byte: 0 (pad) | 000001 (verbatim) | 0 (no wasted bits) = 0x02.
    // Because 16-bit and 24-bit are whole bytes, verbatim samples align directly on byte boundaries!
    for ch_samples in [left, right] {
        frame.push(0x02);
        for &s in ch_samples {
            if bit_depth == 16 {
                frame.extend_from_slice(&(s as i16).to_be_bytes());
            } else {
                let b = s.to_be_bytes();
                frame.extend_from_slice(&b[1..4]);
            }
        }
    }

    let crc16 = flac_crc16(&frame);
    frame.extend_from_slice(&crc16.to_be_bytes());
    (BASE64_STANDARD.encode(hdr), frame)
}

#[cfg(feature = "codec-flac")]
#[test]
fn codec_flac_decodes_real_16bit_and_24bit_sine_without_clipping() {
    use open_cast_rx::sendspin::{ActiveAudioDecoder, SendspinCodec, StreamStartPlayer};

    let n = 256usize;
    let peak_16 = 16_384.0f64; // -6 dBFS (well below 32767 so any wrong shift clips immediately!)
    let mut left_16 = Vec::with_capacity(n);
    let mut right_16 = Vec::with_capacity(n);
    let mut left_24 = Vec::with_capacity(n);
    let mut right_24 = Vec::with_capacity(n);

    for i in 0..n {
        let phase = 2.0 * std::f64::consts::PI * 440.0 * (i as f64) / 48_000.0;
        let l16 = (phase.sin() * peak_16).round() as i32;
        let r16 = (phase.cos() * (peak_16 * 0.5)).round() as i32;
        left_16.push(l16);
        right_16.push(r16);
        left_24.push(l16 << 8);
        right_24.push(r16 << 8);
    }

    // 1. 16-bit FLAC real decode test
    let (hdr16, frame16) = build_verbatim_flac_48k_stereo(16, &left_16, &right_16);
    let mut dec16 = ActiveAudioDecoder::from_stream_start(&StreamStartPlayer {
        codec: SendspinCodec::Flac,
        sample_rate: 48_000,
        channels: 2,
        bit_depth: 16,
        codec_header: Some(hdr16),
    })
    .expect("16-bit flac decoder init");
    let out16 = dec16.decode_chunk(&frame16).expect("16-bit flac decode");
    assert_eq!(out16.sample_rate_hz, 48_000);
    assert_eq!(out16.channels, 2);
    assert_eq!(out16.samples.len(), n * 2);
    let max_abs_16 = out16
        .samples
        .iter()
        .map(|&s| i32::from(s).abs())
        .max()
        .unwrap();
    assert!(
        max_abs_16 < 20_000 && max_abs_16 > 15_000,
        "16-bit FLAC peak corrupted/clipped: {max_abs_16}"
    );
    for i in 0..n {
        assert!((i32::from(out16.samples[i * 2]) - left_16[i]).abs() <= 1);
        assert!((i32::from(out16.samples[i * 2 + 1]) - right_16[i]).abs() <= 1);
    }

    // 2. 24-bit FLAC real decode test
    let (hdr24, frame24) = build_verbatim_flac_48k_stereo(24, &left_24, &right_24);
    let mut dec24 = ActiveAudioDecoder::from_stream_start(&StreamStartPlayer {
        codec: SendspinCodec::Flac,
        sample_rate: 48_000,
        channels: 2,
        bit_depth: 24,
        codec_header: Some(hdr24),
    })
    .expect("24-bit flac decoder init");
    let out24 = dec24.decode_chunk(&frame24).expect("24-bit flac decode");
    assert_eq!(out24.sample_rate_hz, 48_000);
    assert_eq!(out24.channels, 2);
    assert_eq!(out24.samples.len(), n * 2);
    let max_abs_24 = out24
        .samples
        .iter()
        .map(|&s| i32::from(s).abs())
        .max()
        .unwrap();
    assert!(
        max_abs_24 < 20_000 && max_abs_24 > 15_000,
        "24-bit FLAC peak corrupted/clipped: {max_abs_24}"
    );
    for i in 0..n {
        assert!((i32::from(out24.samples[i * 2]) - left_16[i]).abs() <= 1);
        assert!((i32::from(out24.samples[i * 2 + 1]) - right_16[i]).abs() <= 1);
    }
}

#[cfg(feature = "codec-opus")]
#[test]
fn codec_opus_decodes_real_48khz_stereo_frame() {
    use open_cast_rx::sendspin::{ActiveAudioDecoder, SendspinCodec, StreamStartPlayer};

    let mut dec = ActiveAudioDecoder::from_stream_start(&StreamStartPlayer {
        codec: SendspinCodec::Opus,
        sample_rate: 48_000,
        channels: 2,
        bit_depth: 16,
        codec_header: None,
    })
    .expect("opus decoder init");

    // Standard RFC 6716 48 kHz stereo 20 ms Opus silence frame (TOC 0xFC: CELT FB 20 ms stereo).
    let opus_packet = [0xFCu8, 0xFF, 0xFE];
    let out = dec.decode_chunk(&opus_packet).expect("opus decode");
    assert_eq!(out.sample_rate_hz, 48_000);
    assert_eq!(out.channels, 2);
    assert_eq!(out.samples.len(), 960 * 2);
}

#[tokio::test]
async fn sendspin_dropped_server_time_recovers_via_burst_timeout_and_sends_client_state() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server_kp = StaticKeypair::generate().expect("server kp");
    let client_kp = StaticKeypair::generate().expect("client kp");
    let clock = Arc::new(StdMonotonicClock::new());
    let server_clock = Arc::clone(&clock);

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");

        let client_init_raw = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t.as_bytes().to_vec(),
            other => panic!("expected client/init, got {other:?}"),
        };
        let c_env = JsonEnvelope::parse_bytes(&client_init_raw).unwrap();
        let client_pub = decode_b64url_32(c_env.payload["client_id"].as_str().unwrap()).unwrap();

        let server_init = JsonEnvelope::new(
            "server/init",
            &json!({ "server_id": server_kp.id(), "version": 1 }),
        )
        .unwrap();
        let server_init_raw = server_init.to_bytes().unwrap();
        ws.send(Message::Text(
            String::from_utf8(server_init_raw.clone()).unwrap().into(),
        ))
        .await
        .unwrap();

        let mut prologue = Vec::new();
        prologue.extend_from_slice(&client_init_raw);
        prologue.extend_from_slice(&server_init_raw);

        let mut init = NoiseInitiatorHandshake::new(
            &server_kp,
            &client_pub,
            &prologue,
            SENTINEL_PSK,
            PskCategory::Sentinel,
        )
        .unwrap();
        let msg1 = init.build_msg1().unwrap();
        let m1_env = JsonEnvelope::new(
            "noise/handshake",
            &NoiseHandshakePayload {
                data: URL_SAFE_NO_PAD.encode(&msg1),
            },
        )
        .unwrap();
        ws.send(Message::Text(
            String::from_utf8(m1_env.to_bytes().unwrap())
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();

        let msg2_raw = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t.as_bytes().to_vec(),
            other => panic!("expected msg2, got {other:?}"),
        };
        let msg2_env = JsonEnvelope::parse_bytes(&msg2_raw).unwrap();
        let msg2_bytes = URL_SAFE_NO_PAD
            .decode(msg2_env.payload["data"].as_str().unwrap())
            .unwrap();
        let mut noise = init.process_msg2_and_finish(&msg2_bytes).unwrap();
        let mut defrag = Defragmenter::default();

        async fn send_json(
            ws: &mut tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
            noise: &mut open_cast_rx::sendspin::NoiseSession,
            env: JsonEnvelope,
        ) {
            let frames = fragment_message(MSG_TYPE_JSON, &env.to_bytes().unwrap()).unwrap();
            for pt in frames {
                ws.send(Message::Binary(noise.encrypt(&pt).unwrap().into()))
                    .await
                    .unwrap();
            }
        }

        send_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new("server/hello", &json!({ "name": "Drop Test" })).unwrap(),
        )
        .await;
        let ch_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            _ => panic!("expected client/hello"),
        };
        let _ = defrag
            .push_plaintext(&noise.decrypt(&ch_bin).unwrap())
            .unwrap()
            .unwrap();

        send_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new(
                "server/activate",
                &json!({ "activities": ["playback"], "active_roles": ["player@v1"] }),
            )
            .unwrap(),
        )
        .await;

        let mut time_requests = 0usize;
        let mut saw_client_state = false;
        while !saw_client_state {
            let bin = match ws.next().await.unwrap().unwrap() {
                Message::Binary(b) => b,
                Message::Close(_) => break,
                _ => continue,
            };
            let DecodedFrame::Json(env) = defrag
                .push_plaintext(&noise.decrypt(&bin).unwrap())
                .unwrap()
                .unwrap()
            else {
                continue;
            };
            match env.msg_type.as_str() {
                "client/time" => {
                    time_requests += 1;
                    // Intentionally drop reply #3 of burst 1!
                    if time_requests == 3 {
                        continue;
                    }
                    let t1 = env.payload["client_transmitted"].as_i64().unwrap();
                    let now_srv = server_clock.now_us() as i64 + 100_000;
                    let reply = JsonEnvelope::new(
                        "server/time",
                        &json!({
                            "client_transmitted": t1,
                            "server_received": now_srv + 50,
                            "server_transmitted": now_srv + 70,
                        }),
                    )
                    .unwrap();
                    send_json(&mut ws, &mut noise, reply).await;
                }
                "client/state" => {
                    saw_client_state = true;
                }
                _ => {}
            }
        }
        (time_requests, saw_client_state)
    });

    let (audio_tx, _audio_rx) = mpsc::channel(4);
    let sink = Arc::new(RecordingSink {
        audio_tx,
        metadata: Mutex::new(Vec::new()),
        artworks: Mutex::new(Vec::new()),
        volume_cap: 100,
        volume: AtomicU8::new(50),
        muted: AtomicBool::new(false),
    });
    let (_fb_tx, mut fb_rx) = CastStateFeedback::channel(50, false, 0, 8);
    let cancel = CastCancelToken::new();
    let mut cfg = SendspinConfig::new("Recovery Client", client_kp);
    cfg.time_sync_reply_timeout = Duration::from_millis(80);
    let store = Arc::new(InMemoryPairingStore::new_random(5).unwrap());
    let pairing = Arc::new(DefaultPairingHandler);

    let (ws, _) = connect_async(format!("ws://{addr}/sendspin"))
        .await
        .expect("connect");

    let cancel_c = cancel.clone();
    let client_task = tokio::spawn(async move {
        let _ = SendspinClient::run_single_session(
            ws,
            &cfg,
            sink.as_ref(),
            &mut fb_rx,
            clock.as_ref(),
            store.as_ref(),
            pairing.as_ref(),
            &cancel_c,
        )
        .await;
    });

    let (time_requests, saw_client_state) =
        tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("client must recover from dropped server/time within 3s")
            .expect("server join");

    assert!(
        saw_client_state,
        "client/state MUST be sent after recovery burst"
    );
    assert_eq!(
        time_requests, 11,
        "expected 3 requests in aborted burst + 8 requests in recovered burst"
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), client_task).await;
}

struct SteppedClock {
    now_us: AtomicU64,
    step_us: u64,
}

impl SteppedClock {
    fn new(start_us: u64, step_us: u64) -> Self {
        Self {
            now_us: AtomicU64::new(start_us),
            step_us,
        }
    }
}

impl MonotonicClock for SteppedClock {
    fn now_us(&self) -> u64 {
        self.now_us.fetch_add(self.step_us, Ordering::Relaxed)
    }
}

struct SessionObservingSink {
    connected: Mutex<Vec<(CastProtocolKind, String)>>,
    disconnected: Mutex<Vec<(CastProtocolKind, String)>>,
    time_syncs: Mutex<Vec<CastTimeSyncSample>>,
    disconnect_notify: Notify,
}

impl SessionObservingSink {
    fn new() -> Self {
        Self {
            connected: Mutex::new(Vec::new()),
            disconnected: Mutex::new(Vec::new()),
            time_syncs: Mutex::new(Vec::new()),
            disconnect_notify: Notify::new(),
        }
    }
}

impl CastSink for SessionObservingSink {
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

    fn on_session_connected<'a>(
        &'a self,
        protocol: CastProtocolKind,
        peer_name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.connected
                .lock()
                .await
                .push((protocol, peer_name.to_owned()));
        })
    }

    fn on_session_disconnected<'a>(
        &'a self,
        protocol: CastProtocolKind,
        reason: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.disconnected
                .lock()
                .await
                .push((protocol, reason.to_owned()));
            self.disconnect_notify.notify_one();
        })
    }

    fn on_time_sync<'a>(&'a self, sample: CastTimeSyncSample) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.time_syncs.lock().await.push(sample);
        })
    }
}

async fn run_mock_sendspin_noise_handshake<T>(
    ws: &mut tokio_tungstenite::WebSocketStream<T>,
    server_kp: &StaticKeypair,
) -> open_cast_rx::sendspin::NoiseSession
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let client_init_raw = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => t.as_bytes().to_vec(),
        other => panic!("expected client/init text, got {other:?}"),
    };
    let c_env = JsonEnvelope::parse_bytes(&client_init_raw).unwrap();
    let client_pub = decode_b64url_32(c_env.payload["client_id"].as_str().unwrap()).unwrap();

    let server_init_raw = JsonEnvelope::new(
        "server/init",
        &json!({ "server_id": server_kp.id(), "version": 1 }),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    ws.send(Message::Text(
        String::from_utf8(server_init_raw.clone()).unwrap().into(),
    ))
    .await
    .unwrap();

    let mut prologue = Vec::new();
    prologue.extend_from_slice(&client_init_raw);
    prologue.extend_from_slice(&server_init_raw);

    let mut init = NoiseInitiatorHandshake::new(
        server_kp,
        &client_pub,
        &prologue,
        SENTINEL_PSK,
        PskCategory::Sentinel,
    )
    .unwrap();
    let msg1 = init.build_msg1().unwrap();
    let m1_env = JsonEnvelope::new(
        "noise/handshake",
        &NoiseHandshakePayload {
            data: URL_SAFE_NO_PAD.encode(&msg1),
        },
    )
    .unwrap();
    ws.send(Message::Text(
        String::from_utf8(m1_env.to_bytes().unwrap())
            .unwrap()
            .into(),
    ))
    .await
    .unwrap();

    let msg2_raw = match ws.next().await.unwrap().unwrap() {
        Message::Text(t) => t.as_bytes().to_vec(),
        other => panic!("expected msg2 text, got {other:?}"),
    };
    let msg2_env = JsonEnvelope::parse_bytes(&msg2_raw).unwrap();
    let msg2_bytes = URL_SAFE_NO_PAD
        .decode(msg2_env.payload["data"].as_str().unwrap())
        .unwrap();
    init.process_msg2_and_finish(&msg2_bytes).unwrap()
}

async fn send_encrypted_test_json<T>(
    ws: &mut tokio_tungstenite::WebSocketStream<T>,
    noise: &mut open_cast_rx::sendspin::NoiseSession,
    env: JsonEnvelope,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let frames = fragment_message(MSG_TYPE_JSON, &env.to_bytes().unwrap()).unwrap();
    for pt in frames {
        ws.send(Message::Binary(noise.encrypt(&pt).unwrap().into()))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn idle_session_callbacks_clean_goodbye_and_real_time_sync() {
    const TRUE_OFFSET_US: i64 = 250_000;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_kp = StaticKeypair::generate().expect("server kp");
    let client_kp = StaticKeypair::generate().expect("client kp");
    let (state_seen_tx, state_seen_rx) = tokio::sync::oneshot::channel();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");
        let mut noise = run_mock_sendspin_noise_handshake(&mut ws, &server_kp).await;
        let mut defrag = Defragmenter::default();

        // Send encrypted server/hello (no audio will ever be streamed in this test).
        send_encrypted_test_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new("server/hello", &json!({ "name": "Music Assistant Idle" })).unwrap(),
        )
        .await;

        let ch_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            other => panic!("expected client/hello, got {other:?}"),
        };
        let DecodedFrame::Json(ch) = defrag
            .push_plaintext(&noise.decrypt(&ch_bin).unwrap())
            .unwrap()
            .unwrap()
        else {
            panic!("expected json client/hello");
        };
        assert_eq!(ch.msg_type, "client/hello");

        send_encrypted_test_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new(
                "server/activate",
                &json!({ "activities": ["playback"], "active_roles": ["player@v1"] }),
            )
            .unwrap(),
        )
        .await;

        let mut time_count = 0usize;
        let mut state_seen_tx = Some(state_seen_tx);
        let mut goodbye_reason = None;

        while let Some(Ok(msg)) = ws.next().await {
            let Message::Binary(bin) = msg else {
                if matches!(msg, Message::Close(_)) {
                    break;
                }
                continue;
            };
            let Some(DecodedFrame::Json(env)) = defrag
                .push_plaintext(&noise.decrypt(&bin).unwrap())
                .unwrap()
            else {
                continue;
            };
            match env.msg_type.as_str() {
                "client/time" => {
                    time_count += 1;
                    let t1 = env.payload["client_transmitted"].as_i64().unwrap();
                    let t2 = t1 + TRUE_OFFSET_US + 490;
                    let t3 = t2 + 20;
                    send_encrypted_test_json(
                        &mut ws,
                        &mut noise,
                        JsonEnvelope::new(
                            "server/time",
                            &json!({
                                "client_transmitted": t1,
                                "server_received": t2,
                                "server_transmitted": t3,
                            }),
                        )
                        .unwrap(),
                    )
                    .await;
                }
                "client/state" => {
                    if let Some(tx) = state_seen_tx.take() {
                        let _ = tx.send(());
                    }
                }
                "client/goodbye" => {
                    goodbye_reason = env
                        .payload
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    break;
                }
                _ => {}
            }
        }
        (time_count, goodbye_reason)
    });

    let sink = Arc::new(SessionObservingSink::new());
    let (_fb_tx, mut fb_rx) = CastStateFeedback::channel(50, false, 0, 8);
    let clock = Arc::new(SteppedClock::new(1_000_000, 500));
    let store = Arc::new(InMemoryPairingStore::new_random(5).unwrap());
    let pairing = Arc::new(DefaultPairingHandler);
    let cancel = CastCancelToken::new();
    let cfg = SendspinConfig::new("Idle Observer", client_kp);

    let (ws, _) = connect_async(format!("ws://{addr}/sendspin"))
        .await
        .expect("connect");

    let sink_c = Arc::clone(&sink);
    let cancel_c = cancel.clone();
    let client_task = tokio::spawn(async move {
        SendspinClient::run_single_session(
            ws,
            &cfg,
            sink_c.as_ref(),
            &mut fb_rx,
            clock.as_ref(),
            store.as_ref(),
            pairing.as_ref(),
            &cancel_c,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(3), state_seen_rx)
        .await
        .expect("initial time sync + client/state must complete promptly")
        .expect("server received client/state");

    // Verify callbacks fired while completely idle (zero audio streamed).
    assert_eq!(
        *sink.connected.lock().await,
        vec![(
            CastProtocolKind::Sendspin,
            "Music Assistant Idle".to_owned()
        )]
    );
    assert!(
        sink.disconnected.lock().await.is_empty(),
        "must not fire disconnect while session is active"
    );
    let syncs = sink.time_syncs.lock().await.clone();
    assert_eq!(syncs.len(), 1);
    assert_eq!(
        syncs[0],
        CastTimeSyncSample {
            offset_us: TRUE_OFFSET_US,
            uncertainty_us: 245,
            rtt_us: 980,
            synced: true,
        }
    );

    // Clean goodbye via cancellation token.
    cancel.cancel();
    let client_res = tokio::time::timeout(Duration::from_secs(3), client_task)
        .await
        .expect("client session exits cleanly")
        .expect("client join");
    assert!(client_res.is_ok());

    let (time_count, goodbye_reason) = tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server exits cleanly")
        .expect("server join");
    assert_eq!(time_count, 8);
    assert_eq!(goodbye_reason.as_deref(), Some("shutdown"));

    assert_eq!(
        *sink.disconnected.lock().await,
        vec![(CastProtocolKind::Sendspin, "shutdown".to_owned())]
    );
}

#[tokio::test]
async fn idle_session_abrupt_drop_fires_disconnect_once_and_pre_hello_drop_fires_never() {
    // Part A: Abrupt socket drop after server/hello + server/time burst (server-initiated path).
    let listener = SendspinServerListener::bind("127.0.0.1:0".parse().unwrap(), "/sendspin")
        .await
        .expect("bind listener");
    let listen_addr = listener.local_addr().expect("local_addr");
    let server_kp = StaticKeypair::generate().expect("server kp");
    let client_kp = StaticKeypair::generate().expect("client kp");

    let sink = Arc::new(SessionObservingSink::new());
    let (_fb_tx, fb_rx) = CastStateFeedback::channel(50, false, 0, 8);
    let clock = Arc::new(SteppedClock::new(2_000_000, 500));
    let store = Arc::new(InMemoryPairingStore::new_random(5).unwrap());
    let pairing = Arc::new(DefaultPairingHandler);
    let cancel = CastCancelToken::new();
    let cfg = SendspinConfig::new("Server-Init Idle", client_kp);

    let listener_task = tokio::spawn(listener.run(
        cfg,
        Arc::clone(&sink),
        fb_rx,
        clock,
        store,
        pairing,
        cancel.clone(),
    ));

    let server_task = tokio::spawn(async move {
        let (mut ws, _) = connect_async(format!("ws://{listen_addr}/sendspin"))
            .await
            .expect("server connects to client listener");
        let mut noise = run_mock_sendspin_noise_handshake(&mut ws, &server_kp).await;
        let mut defrag = Defragmenter::default();

        send_encrypted_test_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new("server/hello", &json!({ "name": "Abrupt Peer" })).unwrap(),
        )
        .await;

        let ch_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            other => panic!("expected client/hello, got {other:?}"),
        };
        let _ = defrag
            .push_plaintext(&noise.decrypt(&ch_bin).unwrap())
            .unwrap();

        send_encrypted_test_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new(
                "server/activate",
                &json!({ "activities": ["playback"], "active_roles": ["player@v1"] }),
            )
            .unwrap(),
        )
        .await;

        loop {
            let Message::Binary(bin) = ws.next().await.unwrap().unwrap() else {
                continue;
            };
            let Some(DecodedFrame::Json(env)) = defrag
                .push_plaintext(&noise.decrypt(&bin).unwrap())
                .unwrap()
            else {
                continue;
            };
            match env.msg_type.as_str() {
                "client/time" => {
                    let t1 = env.payload["client_transmitted"].as_i64().unwrap();
                    let t2 = t1 - 120_000 + 490;
                    let t3 = t2 + 20;
                    send_encrypted_test_json(
                        &mut ws,
                        &mut noise,
                        JsonEnvelope::new(
                            "server/time",
                            &json!({
                                "client_transmitted": t1,
                                "server_received": t2,
                                "server_transmitted": t3,
                            }),
                        )
                        .unwrap(),
                    )
                    .await;
                }
                "client/state" => {
                    // Abruptly drop TCP socket without sending WS Close or server/goodbye.
                    drop(ws);
                    break;
                }
                _ => {}
            }
        }
    });

    let disconnected_notified = sink.disconnect_notify.notified();
    tokio::pin!(disconnected_notified);

    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server completes burst and drops")
        .expect("server join");

    if sink.disconnected.lock().await.is_empty() {
        tokio::time::timeout(Duration::from_secs(2), disconnected_notified)
            .await
            .expect("timed out waiting for on_session_disconnected after abrupt drop");
    }

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), listener_task).await;

    assert_eq!(
        *sink.connected.lock().await,
        vec![(CastProtocolKind::Sendspin, "Abrupt Peer".to_owned())]
    );
    assert_eq!(
        *sink.disconnected.lock().await,
        vec![(CastProtocolKind::Sendspin, "transport_closed".to_owned())]
    );
    let syncs = sink.time_syncs.lock().await.clone();
    assert_eq!(syncs.len(), 1);
    assert_eq!(
        syncs[0],
        CastTimeSyncSample {
            offset_us: -120_000,
            uncertainty_us: 245,
            rtt_us: 980,
            synced: true,
        }
    );

    // Part B: Abrupt drop BEFORE server/hello must fire NEITHER connected NOR disconnected.
    let pre_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let pre_addr = pre_listener.local_addr().expect("addr");
    let pre_server_kp = StaticKeypair::generate().expect("server kp");
    let pre_client_kp = StaticKeypair::generate().expect("client kp");

    let pre_server = tokio::spawn(async move {
        let (tcp, _) = pre_listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");
        let _noise = run_mock_sendspin_noise_handshake(&mut ws, &pre_server_kp).await;
        // Drop immediately before sending server/hello.
        drop(ws);
    });

    let pre_sink = Arc::new(SessionObservingSink::new());
    let (_pre_fb_tx, mut pre_fb_rx) = CastStateFeedback::channel(50, false, 0, 8);
    let pre_clock = Arc::new(SteppedClock::new(3_000_000, 500));
    let pre_store = Arc::new(InMemoryPairingStore::new_random(5).unwrap());
    let pre_pairing = Arc::new(DefaultPairingHandler);
    let pre_cancel = CastCancelToken::new();
    let pre_cfg = SendspinConfig::new("Pre-Hello Drop", pre_client_kp);

    let (pre_ws, _) = connect_async(format!("ws://{pre_addr}/sendspin"))
        .await
        .expect("connect");
    let pre_res = SendspinClient::run_single_session(
        pre_ws,
        &pre_cfg,
        pre_sink.as_ref(),
        &mut pre_fb_rx,
        pre_clock.as_ref(),
        pre_store.as_ref(),
        pre_pairing.as_ref(),
        &pre_cancel,
    )
    .await;
    assert!(pre_res.is_err());
    let _ = pre_server.await;

    assert!(
        pre_sink.connected.lock().await.is_empty(),
        "on_session_connected must not fire before server/hello"
    );
    assert!(
        pre_sink.disconnected.lock().await.is_empty(),
        "on_session_disconnected must never fire if on_session_connected did not fire"
    );
    assert!(pre_sink.time_syncs.lock().await.is_empty());
}

struct StallableStream<T> {
    inner: T,
    stalled: Arc<AtomicBool>,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for StallableStream<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.stalled.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for StallableStream<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.stalled.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.stalled.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.stalled.load(Ordering::SeqCst) {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn stalled_peer_graceful_cancel_returns_promptly_and_fires_disconnect_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_kp = StaticKeypair::generate().expect("server kp");
    let client_kp = StaticKeypair::generate().expect("client kp");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (release_server_tx, release_server_rx) = tokio::sync::oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");
        let mut noise = run_mock_sendspin_noise_handshake(&mut ws, &server_kp).await;
        let mut defrag = Defragmenter::default();

        send_encrypted_test_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new("server/hello", &json!({ "name": "Stalled Peer" })).unwrap(),
        )
        .await;

        let ch_bin = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b,
            other => panic!("expected client/hello, got {other:?}"),
        };
        let _ = defrag
            .push_plaintext(&noise.decrypt(&ch_bin).unwrap())
            .unwrap();

        send_encrypted_test_json(
            &mut ws,
            &mut noise,
            JsonEnvelope::new(
                "server/activate",
                &json!({ "activities": ["playback"], "active_roles": ["player@v1"] }),
            )
            .unwrap(),
        )
        .await;

        // Wait for the client's first client/time so we know it entered the active loop,
        // then stop reading/replying entirely to stall graceful shutdown.
        let _ = ws.next().await;
        let _ = ready_tx.send(());
        let _ = release_server_rx.await;
        drop(ws);
    });

    let stalled = Arc::new(AtomicBool::new(false));
    let tcp = tokio::net::TcpStream::connect(addr).await.expect("tcp");
    let stream = StallableStream {
        inner: tcp,
        stalled: Arc::clone(&stalled),
    };
    let (ws, _) = client_async(format!("ws://{addr}/sendspin"), stream)
        .await
        .expect("ws client handshake");

    let sink = Arc::new(SessionObservingSink::new());
    let (_fb_tx, mut fb_rx) = CastStateFeedback::channel(50, false, 0, 8);
    let clock = Arc::new(SteppedClock::new(4_000_000, 500));
    let store = Arc::new(InMemoryPairingStore::new_random(5).unwrap());
    let pairing = Arc::new(DefaultPairingHandler);
    let cancel = CastCancelToken::new();
    let cfg = SendspinConfig::new("Stall Observer", client_kp);

    let sink_c = Arc::clone(&sink);
    let cancel_c = cancel.clone();
    let client_task = tokio::spawn(async move {
        SendspinClient::run_single_session(
            ws,
            &cfg,
            sink_c.as_ref(),
            &mut fb_rx,
            clock.as_ref(),
            store.as_ref(),
            pairing.as_ref(),
            &cancel_c,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(3), ready_rx)
        .await
        .expect("session reached active loop")
        .expect("ready signal");

    // Simulate a blackholed TCP peer whose writes/flush/close stall indefinitely.
    stalled.store(true, Ordering::SeqCst);
    cancel.cancel();

    let client_res = tokio::time::timeout(Duration::from_secs(3), client_task)
        .await
        .expect("bounded graceful close must return promptly even when peer stalls")
        .expect("client join");
    assert!(client_res.is_ok());

    assert_eq!(
        *sink.connected.lock().await,
        vec![(CastProtocolKind::Sendspin, "Stalled Peer".to_owned())]
    );
    assert_eq!(
        *sink.disconnected.lock().await,
        vec![(CastProtocolKind::Sendspin, "shutdown".to_owned())]
    );

    let _ = release_server_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
}
