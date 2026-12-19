//! Integration tests for Music Assistant WS/HTTP control client (`feature = "ma-control"`).

#![cfg(feature = "ma-control")]

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio_tungstenite::accept_async;
use tokio_tungstenite::tungstenite::Message;

use open_cast_rx::ma_control::{
    MaBearerToken, MaControlClient, MaControlConfig, MaMediaType, MaPushEvent, MaQueueCommand,
    MaQueueOption,
};
use open_cast_rx::{CastCancelToken, CastControl, CastControlCmd, CastError};

#[tokio::test]
async fn ma_ws_client_auth_rpc_push_events_and_token_redaction() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let secret_token = "ma_super_secret_long_lived_token_987654321";

    let expected_token = secret_token.to_owned();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");

        // 1. Unsolicited server_info banner matching live MA 2.11.1.
        let banner = json!({
            "server_id": "61e1e0594dd849d69b4059e7e9ae9244",
            "server_version": "2.11.1",
            "schema_version": 133,
            "min_supported_schema_version": 28,
            "name": "Music Assistant (Mock)",
            "onboard_done": true
        });
        ws.send(Message::Text(banner.to_string().into()))
            .await
            .unwrap();

        let mut authenticated = false;
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(txt) = msg else { continue };
            let req: Value = serde_json::from_str(&txt).unwrap();
            let msg_id = req["message_id"].as_str().unwrap().to_owned();
            let cmd = req["command"].as_str().unwrap();

            if cmd == "auth" {
                let tok = req["args"]["token"].as_str().unwrap_or("");
                if tok == expected_token {
                    authenticated = true;
                    let resp = json!({ "message_id": msg_id, "result": { "authenticated": true } });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                } else {
                    let resp = json!({
                        "message_id": msg_id,
                        "error_code": 20,
                        "details": "Invalid token"
                    });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
                continue;
            }

            assert!(authenticated, "RPC '{cmd}' arrived before auth");
            match cmd {
                "players/all" => {
                    let resp = json!({
                        "message_id": msg_id,
                        "result": [{
                            "player_id": "vesta_living_room",
                            "display_name": "Vesta Living Room",
                            "provider": "sendspin",
                            "available": true,
                            "volume_level": 45,
                            "volume_muted": false
                        }]
                    });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
                "music/search" => {
                    assert_eq!(req["args"]["search_query"], json!("Nocturne"));
                    assert_eq!(req["args"]["library_only"], json!(false));
                    let resp = json!({
                        "message_id": msg_id,
                        "result": {
                            "tracks": [{
                                "item_id": "42",
                                "provider": "library",
                                "name": "Nocturne Op. 9 No. 2",
                                "uri": "library://track/42",
                                "media_type": "track"
                            }]
                        }
                    });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
                "player_queues/play_media" => {
                    assert_eq!(req["args"]["queue_id"], json!("vesta_living_room"));
                    assert_eq!(req["args"]["media"], json!(["library://track/42"]));
                    let resp = json!({ "message_id": msg_id, "result": null });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();

                    // Push player_updated + queue_updated events after play_media.
                    let ev1 = json!({
                        "event": "player_updated",
                        "object_id": "vesta_living_room",
                        "data": {
                            "player_id": "vesta_living_room",
                            "display_name": "Vesta Living Room",
                            "provider": "sendspin",
                            "available": true,
                            "state": "playing",
                            "volume_level": 45,
                            "volume_muted": false
                        }
                    });
                    let ev2 = json!({
                        "event": "queue_updated",
                        "object_id": "vesta_living_room",
                        "data": { "queue_id": "vesta_living_room", "state": "playing" }
                    });
                    ws.send(Message::Text(ev1.to_string().into()))
                        .await
                        .unwrap();
                    ws.send(Message::Text(ev2.to_string().into()))
                        .await
                        .unwrap();
                }
                "player_queues/pause"
                | "players/cmd/volume_set"
                | "players/cmd/volume_mute"
                | "player_queues/next" => {
                    let resp = json!({ "message_id": msg_id, "result": null });
                    ws.send(Message::Text(resp.to_string().into()))
                        .await
                        .unwrap();
                }
                other => panic!("unexpected MA RPC command: {other}"),
            }
        }
    });

    let token = MaBearerToken::new(secret_token);
    let cfg = MaControlConfig::new(format!("ws://{addr}/ws")).with_bearer_token(token.clone());

    // Verify token NEVER leaks in Debug output of token, config, or client.
    assert!(!format!("{token:?}").contains(secret_token));
    assert!(!format!("{cfg:?}").contains(secret_token));

    let cancel = CastCancelToken::new();
    let client = MaControlClient::connect(cfg, cancel.clone())
        .await
        .expect("connect ma client");
    assert!(!format!("{client:?}").contains(secret_token));

    let mut events = client.subscribe_events();

    let info = client.server_info().await.expect("server_info");
    assert_eq!(info.server_version, "2.11.1");
    assert_eq!(info.schema_version, 133);

    let players = client.list_players().await.expect("list_players");
    assert_eq!(players.len(), 1);
    assert_eq!(players[0].player_id, "vesta_living_room");

    let search = client
        .search("Nocturne", &[MaMediaType::Track], 5)
        .await
        .expect("search");
    assert_eq!(search.tracks.len(), 1);
    assert_eq!(search.tracks[0].uri, "library://track/42");

    client
        .play_media(
            "vesta_living_room",
            "library://track/42",
            MaQueueOption::Replace,
        )
        .await
        .expect("play_media");

    let ev1 = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("ev1 timeout")
        .expect("ev1");
    assert!(matches!(
        ev1,
        MaPushEvent::PlayerUpdated {
            object_id: Some(ref id),
            player: Some(ref p),
            ..
        } if id == "vesta_living_room" && p.state.as_deref() == Some("playing")
    ));

    let ev2 = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("ev2 timeout")
        .expect("ev2");
    assert!(matches!(ev2, MaPushEvent::QueueUpdated { .. }));

    client
        .queue_command("vesta_living_room", MaQueueCommand::Pause)
        .await
        .expect("pause");
    client
        .set_volume("vesta_living_room", 60)
        .await
        .expect("set_volume");
    client
        .set_mute("vesta_living_room", true)
        .await
        .expect("set_mute");

    // CastControl trait adapter check.
    let ctrl = client.player_control("vesta_living_room");
    ctrl.send_command(CastControlCmd::Next)
        .await
        .expect("CastControl::Next");

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn ma_ws_client_auth_failure_redacts_secret_and_blocks_ssrf() {
    // 1. SSRF URL rejected before dialing.
    let ssrf_cfg = MaControlConfig::new("ws://169.254.169.254:8095/ws");
    let err = MaControlClient::connect(ssrf_cfg, CastCancelToken::new())
        .await
        .expect_err("metadata URL must be blocked");
    assert!(matches!(err, CastError::InvalidUrl(_)));

    // 2. Rejected Bearer token returns Auth error without leaking the token string.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let bad_secret = "ma_bad_secret_never_leak_12345";

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        ws.send(Message::Text(
            json!({ "server_id": "srv", "server_version": "2.11.1" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        if let Some(Ok(Message::Text(txt))) = ws.next().await {
            let req: Value = serde_json::from_str(&txt).unwrap();
            let id = req["message_id"].as_str().unwrap();
            ws.send(Message::Text(
                json!({
                    "message_id": id,
                    "error_code": 20,
                    "details": format!("Authentication failed for token {bad_secret}")
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        }
    });

    let cfg = MaControlConfig::new(format!("ws://{addr}/ws"))
        .with_bearer_token(MaBearerToken::new(bad_secret));
    let err = MaControlClient::connect(cfg, CastCancelToken::new())
        .await
        .expect_err("bad token must fail auth");
    assert!(matches!(err, CastError::Auth(_)));
    assert!(!format!("{err}").contains(bad_secret));
    assert!(!format!("{err:?}").contains(bad_secret));
}

#[tokio::test]
async fn ma_ws_client_prunes_timed_out_rpcs_without_leak() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        ws.send(Message::Text(
            json!({ "server_id": "srv", "server_version": "2.11.1" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

        let mut rpc_seen = 0usize;
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            let req: Value = serde_json::from_str(&txt).unwrap();
            let id = req["message_id"].as_str().unwrap().to_owned();
            let cmd = req["command"].as_str().unwrap();
            if cmd == "auth" {
                ws.send(Message::Text(
                    json!({ "message_id": id, "result": { "authenticated": true } })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                continue;
            }
            rpc_seen += 1;
            // Drop first 5 RPCs to trigger timeouts; answer the 6th cleanly.
            if rpc_seen <= 5 {
                continue;
            }
            ws.send(Message::Text(
                json!({ "message_id": id, "result": [] }).to_string().into(),
            ))
            .await
            .unwrap();
        }
    });

    let mut cfg = MaControlConfig::new(format!("ws://{addr}/ws"))
        .with_bearer_token(MaBearerToken::new("tok"));
    cfg.rpc_timeout = Duration::from_millis(80);

    let cancel = CastCancelToken::new();
    let client = MaControlClient::connect(cfg, cancel.clone())
        .await
        .expect("connect");

    for _ in 0..5 {
        let err = client.list_players().await.expect_err("must time out");
        assert!(matches!(err, CastError::Timeout(_)));
    }

    // Give supervisor a brief moment to process CancelRpc messages.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        client.pending_rpc_count(),
        0,
        "timed-out RPC entries MUST be pruned without leaking"
    );

    let players = client.list_players().await.expect("6th rpc succeeds");
    assert!(players.is_empty());
    assert_eq!(client.pending_rpc_count(), 0);

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn ma_ws_client_outer_timeout_drop_cancels_pending_rpc() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");
        ws.send(Message::Text(
            json!({
                "server_id": "test",
                "server_version": "2.11.1",
                "schema_version": 133,
                "min_supported_schema_version": 28,
                "name": "Mock",
                "onboard_done": true
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        while let Some(Ok(msg)) = ws.next().await {
            let Message::Text(txt) = msg else { continue };
            let req: Value = serde_json::from_str(&txt).unwrap();
            let id = req["message_id"].as_str().unwrap().to_owned();
            if req["command"] == "auth" {
                ws.send(Message::Text(
                    json!({ "message_id": id, "result": { "authenticated": true } })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
            }
            // Intentionally drop all other RPCs to simulate a silent socket.
        }
    });

    let mut cfg = MaControlConfig::new(format!("ws://{addr}/ws"))
        .with_bearer_token(MaBearerToken::new("tok"));
    // Inner RPC timeout is much longer than the outer caller timeout below.
    cfg.rpc_timeout = Duration::from_secs(30);

    let cancel = CastCancelToken::new();
    let client = MaControlClient::connect(cfg, cancel.clone())
        .await
        .expect("connect");

    let outer = tokio::time::timeout(
        Duration::from_millis(60),
        client.search("Nocturne", &[MaMediaType::Track], 5),
    )
    .await;
    assert!(outer.is_err(), "outer timeout must expire first");

    let mut pruned = false;
    for _ in 0..100 {
        if client.pending_rpc_count() == 0 {
            pruned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        pruned,
        "dropped send_rpc future MUST send CancelRpc and prune pending map (remaining={})",
        client.pending_rpc_count()
    );

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn ma_http_fallback_blocks_302_redirect_ssrf_and_handles_plain_401() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let http_server = tokio::spawn(async move {
        // 1. Respond with 302 redirect targeting cloud metadata IMDS.
        let (mut s1, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = s1.read(&mut buf).await;
        let resp_302 = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        s1.write_all(resp_302.as_bytes()).await.unwrap();

        // 2. Respond with plain-text 401 Unauthorized (non-JSON body).
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = s2.read(&mut buf).await;
        let resp_401 = "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\nAuthentication required";
        s2.write_all(resp_401.as_bytes()).await.unwrap();
    });

    let cfg = MaControlConfig::new("ws://127.0.0.1:1/ws")
        .with_http_fallback(format!("http://{addr}/api"))
        .with_bearer_token(MaBearerToken::new("secret_token_never_leak"));

    let cancel = CastCancelToken::new();
    let client = MaControlClient::new_with_http_fallback(cfg, cancel).expect("http fallback");

    // 302 redirect MUST be blocked without following!
    let err_302 = client
        .list_players()
        .await
        .expect_err("302 redirect MUST be rejected");
    assert!(
        matches!(err_302, CastError::InvalidUrl(_)),
        "expected InvalidUrl on 302 redirect, got {err_302:?}"
    );

    // Plain-text 401 MUST return CastError::Auth (not Protocol JSON parse error)!
    let err_401 = client
        .list_players()
        .await
        .expect_err("401 MUST return Auth error");
    assert!(
        matches!(err_401, CastError::Auth(_)),
        "expected Auth on plain-text 401, got {err_401:?}"
    );
    assert!(!format!("{err_401}").contains("secret_token_never_leak"));

    let _ = tokio::time::timeout(Duration::from_secs(2), http_server).await;
}

#[tokio::test]
async fn ma_ws_client_search_podcasts_audiobooks_and_radio() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");
        ws.send(Message::Text(
            json!({ "server_id": "srv", "server_version": "2.11.1" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            let req: Value = serde_json::from_str(&txt).unwrap();
            let id = req["message_id"].as_str().unwrap().to_owned();
            let cmd = req["command"].as_str().unwrap();

            if cmd == "auth" {
                ws.send(Message::Text(
                    json!({ "message_id": id, "result": { "authenticated": true } })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                continue;
            }

            assert_eq!(cmd, "music/search");
            let query = req["args"]["search_query"].as_str().unwrap();
            let resp = match query {
                "History" => {
                    assert_eq!(req["args"]["media_types"], json!(["podcast", "audiobook"]));
                    assert_eq!(req["args"]["limit"], json!(10));
                    json!({
                        "message_id": id,
                        "result": {
                            "podcasts": [{
                                "item_id": "pod-7",
                                "provider": "podcastfeed",
                                "name": "History Daily",
                                "uri": "podcastfeed://podcast/pod-7",
                                "media_type": "podcast"
                            }],
                            "audiobooks": [{
                                "item_id": "ab-9",
                                "provider": "audiobookshelf",
                                "name": "A Short History",
                                "uri": "audiobookshelf://audiobook/ab-9",
                                "media_type": "audiobook"
                            }]
                        }
                    })
                }
                "News" => {
                    assert_eq!(req["args"]["media_types"], json!(["radio"]));
                    assert_eq!(req["args"]["limit"], json!(5));
                    json!({
                        "message_id": id,
                        "result": {
                            "radio": [{
                                "item_id": "rad-3",
                                "provider": "radiobrowser",
                                "name": "World News Radio",
                                "uri": "radiobrowser://radio/rad-3",
                                "media_type": "radio"
                            }]
                        }
                    })
                }
                "Nothing" => {
                    assert_eq!(req["args"]["media_types"], json!(["podcast", "audiobook"]));
                    json!({ "message_id": id, "result": {} })
                }
                "Malformed" => {
                    json!({ "message_id": id, "result": "unexpected-string-payload" })
                }
                other => panic!("unexpected search query: {other}"),
            };
            ws.send(Message::Text(resp.to_string().into()))
                .await
                .unwrap();
        }
    });

    let cfg = MaControlConfig::new(format!("ws://{addr}/ws"))
        .with_bearer_token(MaBearerToken::new("tok"));
    let cancel = CastCancelToken::new();
    let client = MaControlClient::connect(cfg, cancel.clone())
        .await
        .expect("connect");

    let spoken = client
        .search(
            "History",
            &[MaMediaType::Podcast, MaMediaType::Audiobook],
            10,
        )
        .await
        .expect("search podcasts and audiobooks");
    assert!(!spoken.is_empty());
    assert!(spoken.tracks.is_empty());
    assert!(spoken.radio.is_empty());
    assert_eq!(spoken.podcasts.len(), 1);
    assert_eq!(spoken.podcasts[0].uri, "podcastfeed://podcast/pod-7");
    assert_eq!(spoken.audiobooks.len(), 1);
    assert_eq!(spoken.audiobooks[0].uri, "audiobookshelf://audiobook/ab-9");

    let radio = client
        .search("News", &[MaMediaType::Radio], 5)
        .await
        .expect("search radio");
    assert!(!radio.is_empty());
    assert_eq!(radio.radio.len(), 1);
    assert_eq!(radio.radio[0].name, "World News Radio");
    assert!(radio.podcasts.is_empty());
    assert!(radio.audiobooks.is_empty());

    let empty = client
        .search(
            "Nothing",
            &[MaMediaType::Podcast, MaMediaType::Audiobook],
            5,
        )
        .await
        .expect("empty search");
    assert!(empty.is_empty());

    let malformed = client
        .search("Malformed", &[MaMediaType::Podcast], 5)
        .await
        .expect_err("malformed search payload must fail");
    assert!(matches!(malformed, CastError::Protocol(_)));

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn ma_ws_client_radio_library_items_round_trip_bounds_and_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let secret_token = "ma_radio_secret_token_never_leak_999";
    let server_secret = secret_token.to_owned();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = accept_async(tcp).await.expect("ws accept");
        ws.send(Message::Text(
            json!({ "server_id": "srv", "server_version": "2.11.1" })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

        let mut call_index = 0usize;
        while let Some(Ok(Message::Text(txt))) = ws.next().await {
            let req: Value = serde_json::from_str(&txt).unwrap();
            let id = req["message_id"].as_str().unwrap().to_owned();
            let cmd = req["command"].as_str().unwrap();

            if cmd == "auth" {
                ws.send(Message::Text(
                    json!({ "message_id": id, "result": { "authenticated": true } })
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
                continue;
            }

            assert_eq!(cmd, "music/radios/library_items");
            call_index += 1;
            let resp = match call_index {
                1 => {
                    assert_eq!(req["args"]["limit"], json!(25));
                    json!({
                        "message_id": id,
                        "result": [
                            {
                                "item_id": "10",
                                "provider": "library",
                                "name": "Classical FM",
                                "uri": "library://radio/10",
                                "media_type": "radio",
                                "favorite": true
                            },
                            {
                                "item_id": "11",
                                "provider": "library",
                                "name": "Traffic Radio",
                                "uri": "library://radio/11",
                                "media_type": "radio"
                            }
                        ]
                    })
                }
                2 => {
                    // limit=0 clamped to 1, empty library array.
                    assert_eq!(req["args"]["limit"], json!(1));
                    json!({ "message_id": id, "result": [] })
                }
                3 => {
                    // limit=10_000 clamped to 500.
                    assert_eq!(req["args"]["limit"], json!(500));
                    json!({ "message_id": id, "result": [] })
                }
                4 => {
                    // Malformed non-array payload must return Protocol error.
                    json!({ "message_id": id, "result": { "items": [] } })
                }
                5 => {
                    // RPC error must return Control error.
                    json!({
                        "message_id": id,
                        "error_code": 1,
                        "details": "radio provider unavailable"
                    })
                }
                6 => {
                    // Auth error echoing secret must redact details.
                    json!({
                        "message_id": id,
                        "error_code": 20,
                        "details": format!("token rejected: {server_secret}")
                    })
                }
                other => panic!("unexpected radio_library_items call #{other}"),
            };
            ws.send(Message::Text(resp.to_string().into()))
                .await
                .unwrap();
        }
    });

    let cfg = MaControlConfig::new(format!("ws://{addr}/ws"))
        .with_bearer_token(MaBearerToken::new(secret_token));
    let cancel = CastCancelToken::new();
    let client = MaControlClient::connect(cfg, cancel.clone())
        .await
        .expect("connect");

    let items = client
        .radio_library_items(25)
        .await
        .expect("radio_library_items populated");
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].item_id, "10");
    assert_eq!(items[0].name, "Classical FM");
    assert_eq!(items[0].uri, "library://radio/10");
    assert_eq!(items[1].uri, "library://radio/11");

    let empty_min = client
        .radio_library_items(0)
        .await
        .expect("limit 0 clamped to 1");
    assert!(empty_min.is_empty());

    let empty_max = client
        .radio_library_items(10_000)
        .await
        .expect("limit 10_000 clamped to 500");
    assert!(empty_max.is_empty());

    let malformed = client
        .radio_library_items(10)
        .await
        .expect_err("malformed non-array response must fail");
    assert!(matches!(malformed, CastError::Protocol(_)));

    let rpc_err = client
        .radio_library_items(10)
        .await
        .expect_err("rpc error must propagate");
    assert!(matches!(rpc_err, CastError::Control(_)));

    let auth_err = client
        .radio_library_items(10)
        .await
        .expect_err("auth error must fail and redact token");
    assert!(matches!(auth_err, CastError::Auth(_)));
    assert!(!format!("{auth_err}").contains(secret_token));
    assert!(!format!("{auth_err:?}").contains(secret_token));

    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}
