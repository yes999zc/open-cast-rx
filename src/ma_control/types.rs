//! Strongly typed Music Assistant `2.11.1+` WS/HTTP JSON-RPC models and secret-redacted config.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{UrlGuard, UrlPolicy};

/// Redacted wrapper for a Music Assistant Long-Lived Access Token (Bearer token).
///
/// Guarantees the raw token is zeroized on drop and NEVER printed in `Debug` or `Display`.
#[derive(Clone)]
pub struct MaBearerToken(Zeroizing<String>);

impl MaBearerToken {
    /// Wrap a raw Bearer token string.
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self(Zeroizing::new(token.into()))
    }

    /// Borrow the raw secret solely for wire serialization / HTTP Authorization header construction.
    #[must_use]
    pub(crate) fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for MaBearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MaBearerToken([REDACTED])")
    }
}

/// Configuration for [`crate::ma_control::MaControlClient`].
#[derive(Clone)]
pub struct MaControlConfig {
    /// Music Assistant WebSocket endpoint (e.g., `ws://192.168.1.50:8095/ws`).
    pub ws_url: String,
    /// Optional HTTP JSON-RPC fallback endpoint (e.g., `http://192.168.1.50:8095/api`).
    pub http_fallback_url: Option<String>,
    /// Optional Bearer access token (required on MA `2.11.1+` auth-enabled servers).
    pub bearer_token: Option<MaBearerToken>,
    /// Per-RPC response timeout.
    pub rpc_timeout: Duration,
    /// Bounded push-event broadcast channel capacity.
    pub event_capacity: usize,
    /// Outbound URL validation guard.
    pub url_guard: UrlGuard,
}

impl std::fmt::Debug for MaControlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MaControlConfig")
            .field("ws_url", &self.ws_url)
            .field("http_fallback_url", &self.http_fallback_url)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("rpc_timeout", &self.rpc_timeout)
            .field("event_capacity", &self.event_capacity)
            .finish()
    }
}

impl MaControlConfig {
    /// Create a default configuration targeting a Music Assistant WS URL.
    #[must_use]
    pub fn new(ws_url: impl Into<String>) -> Self {
        Self {
            ws_url: ws_url.into(),
            http_fallback_url: None,
            bearer_token: None,
            rpc_timeout: Duration::from_secs(10),
            event_capacity: 64,
            url_guard: UrlGuard::new(UrlPolicy::PublicOrLan),
        }
    }

    /// Attach a redacted Bearer token.
    #[must_use]
    pub fn with_bearer_token(mut self, token: MaBearerToken) -> Self {
        self.bearer_token = Some(token);
        self
    }

    /// Configure an optional `POST :8095/api` fallback URL.
    #[must_use]
    pub fn with_http_fallback(mut self, api_url: impl Into<String>) -> Self {
        self.http_fallback_url = Some(api_url.into());
        self
    }

    /// Override the [`UrlGuard`].
    #[must_use]
    pub fn with_url_guard(mut self, guard: UrlGuard) -> Self {
        self.url_guard = guard;
        self
    }
}

/// Unsolicited `server_info` banner emitted by Music Assistant on WS connect (`:8095/ws`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaServerInfo {
    /// Unique server identifier.
    #[serde(default)]
    pub server_id: String,
    /// Server software version (e.g., `"2.11.1"`).
    #[serde(default)]
    pub server_version: String,
    /// Current WS API schema version.
    #[serde(default)]
    pub schema_version: u32,
    /// Minimum supported client schema version.
    #[serde(default)]
    pub min_supported_schema_version: u32,
    /// Optional friendly server name.
    #[serde(default)]
    pub name: Option<String>,
    /// Base URL announced by the server.
    #[serde(default)]
    pub base_url: Option<String>,
    /// Whether initial server onboarding has completed.
    #[serde(default)]
    pub onboard_done: Option<bool>,
}

/// Summary representation of a Music Assistant player (`players/all`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaPlayer {
    /// Unique player / queue identifier.
    pub player_id: String,
    /// Display name of the player.
    #[serde(default)]
    pub display_name: String,
    /// Provider domain/instance (e.g., `"sendspin"`).
    #[serde(default)]
    pub provider: String,
    /// Whether the player is online and available.
    #[serde(default)]
    pub available: bool,
    /// Whether the player is powered on.
    #[serde(default)]
    pub powered: Option<bool>,
    /// Current playback state (`"idle"`, `"playing"`, `"paused"`, etc.).
    #[serde(default)]
    pub state: Option<String>,
    /// Current volume (`0..=100`).
    #[serde(default)]
    pub volume_level: Option<u8>,
    /// Current mute state.
    #[serde(default)]
    pub volume_muted: Option<bool>,
}

/// Media type filter for `music/search`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaMediaType {
    /// Audio track.
    Track,
    /// Album.
    Album,
    /// Artist.
    Artist,
    /// Playlist.
    Playlist,
    /// Live radio station.
    Radio,
    /// Podcast.
    Podcast,
    /// Audiobook.
    Audiobook,
}

/// Single playable search hit returned by `music/search`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaMediaItem {
    /// Item identifier within its provider.
    #[serde(default)]
    pub item_id: String,
    /// Provider instance or domain.
    #[serde(default)]
    pub provider: String,
    /// Display title / name.
    #[serde(default)]
    pub name: String,
    /// Playable URI passed to `player_queues/play_media` (e.g., `"library://track/12"`).
    #[serde(default)]
    pub uri: String,
    /// Media type string.
    #[serde(default)]
    pub media_type: String,
}

/// Structured search results returned by `music/search`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaSearchResults {
    /// Matching artists.
    #[serde(default)]
    pub artists: Vec<MaMediaItem>,
    /// Matching albums.
    #[serde(default)]
    pub albums: Vec<MaMediaItem>,
    /// Matching tracks.
    #[serde(default)]
    pub tracks: Vec<MaMediaItem>,
    /// Matching playlists.
    #[serde(default)]
    pub playlists: Vec<MaMediaItem>,
    /// Matching radio stations.
    #[serde(default)]
    pub radio: Vec<MaMediaItem>,
    /// Matching podcasts.
    #[serde(default)]
    pub podcasts: Vec<MaMediaItem>,
    /// Matching audiobooks.
    #[serde(default)]
    pub audiobooks: Vec<MaMediaItem>,
}

impl MaSearchResults {
    /// Return `true` when all search result categories are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.artists.is_empty()
            && self.albums.is_empty()
            && self.tracks.is_empty()
            && self.playlists.is_empty()
            && self.radio.is_empty()
            && self.podcasts.is_empty()
            && self.audiobooks.is_empty()
    }
}

/// Queue insertion mode for `player_queues/play_media`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaQueueOption {
    /// Play immediately, keeping upcoming queue items.
    Play,
    /// Replace current queue and play immediately.
    Replace,
    /// Insert immediately after the currently playing item.
    Next,
    /// Replace upcoming items after current track.
    ReplaceNext,
    /// Append to the end of the queue.
    Add,
}

/// Queue transport command issued via `player_queues/*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaQueueCommand {
    /// `player_queues/play`
    Play,
    /// `player_queues/pause`
    Pause,
    /// `player_queues/stop`
    Stop,
    /// `player_queues/next`
    Next,
    /// `player_queues/previous`
    Previous,
    /// `player_queues/clear`
    Clear,
    /// `player_queues/seek` (position in seconds).
    SeekSeconds(u64),
}

/// Push event emitted by Music Assistant over `:8095/ws`.
#[derive(Debug, Clone, PartialEq)]
pub enum MaPushEvent {
    /// `player_updated` event carrying updated player state.
    PlayerUpdated {
        /// Optional `object_id` (typically `player_id`).
        object_id: Option<String>,
        /// Parsed player snapshot if it matches [`MaPlayer`], otherwise raw JSON in `raw`.
        player: Option<MaPlayer>,
        /// Full event `data` JSON.
        raw: Value,
    },
    /// `queue_updated` event carrying updated queue state.
    QueueUpdated {
        /// Optional `object_id` (typically `queue_id`).
        object_id: Option<String>,
        /// Full event `data` JSON.
        raw: Value,
    },
    /// Any other MA server event (`player_added`, `queue_items_updated`, etc.).
    Other {
        /// Event name string.
        event: String,
        /// Optional `object_id`.
        object_id: Option<String>,
        /// Event `data` payload.
        data: Value,
    },
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{MaMediaItem, MaMediaType, MaSearchResults};

    #[test]
    fn search_results_deserializes_podcasts_and_audiobooks_with_unknown_fields() {
        let payload = json!({
            "radio": [{
                "item_id": "r1",
                "provider": "radiobrowser",
                "name": "Jazz FM",
                "uri": "radiobrowser://radio/r1",
                "media_type": "radio",
                "provider_mappings": []
            }],
            "podcasts": [{
                "item_id": "p1",
                "provider": "podcastfeed",
                "name": "Science Weekly",
                "uri": "podcastfeed://podcast/p1",
                "media_type": "podcast",
                "metadata": { "description": "Weekly science news" }
            }],
            "audiobooks": [{
                "item_id": "a1",
                "provider": "audiobookshelf",
                "name": "Dune",
                "uri": "audiobookshelf://audiobook/a1",
                "media_type": "audiobook",
                "authors": ["Frank Herbert"]
            }]
        });

        let parsed: MaSearchResults = serde_json::from_value(payload).expect("deserialize");
        assert!(!parsed.is_empty());
        assert!(parsed.artists.is_empty());
        assert!(parsed.albums.is_empty());
        assert!(parsed.tracks.is_empty());
        assert!(parsed.playlists.is_empty());
        assert_eq!(parsed.radio.len(), 1);
        assert_eq!(parsed.radio[0].uri, "radiobrowser://radio/r1");
        assert_eq!(parsed.podcasts.len(), 1);
        assert_eq!(parsed.podcasts[0].item_id, "p1");
        assert_eq!(parsed.podcasts[0].name, "Science Weekly");
        assert_eq!(parsed.podcasts[0].uri, "podcastfeed://podcast/p1");
        assert_eq!(parsed.podcasts[0].media_type, "podcast");
        assert_eq!(parsed.audiobooks.len(), 1);
        assert_eq!(parsed.audiobooks[0].item_id, "a1");
        assert_eq!(parsed.audiobooks[0].name, "Dune");
        assert_eq!(parsed.audiobooks[0].uri, "audiobookshelf://audiobook/a1");
        assert_eq!(parsed.audiobooks[0].media_type, "audiobook");
    }

    #[test]
    fn search_results_omitted_fields_default_empty_and_is_empty_covers_all_buckets() {
        let empty: MaSearchResults = serde_json::from_value(json!({})).expect("empty object");
        assert!(empty.is_empty());
        assert_eq!(empty, MaSearchResults::default());

        let legacy_payload = json!({
            "tracks": [{
                "item_id": "1",
                "provider": "library",
                "name": "Track One",
                "uri": "library://track/1",
                "media_type": "track"
            }]
        });
        let legacy: MaSearchResults =
            serde_json::from_value(legacy_payload).expect("legacy search payload");
        assert!(!legacy.is_empty());
        assert!(legacy.podcasts.is_empty());
        assert!(legacy.audiobooks.is_empty());

        let sample = MaMediaItem {
            item_id: "id".to_owned(),
            provider: "library".to_owned(),
            name: "Sample".to_owned(),
            uri: "library://item/id".to_owned(),
            media_type: "podcast".to_owned(),
        };

        let mut only_podcasts = MaSearchResults::default();
        only_podcasts.podcasts.push(sample.clone());
        assert!(!only_podcasts.is_empty());

        let mut only_audiobooks = MaSearchResults::default();
        only_audiobooks.audiobooks.push(sample.clone());
        assert!(!only_audiobooks.is_empty());

        let mut only_radio = MaSearchResults::default();
        only_radio.radio.push(sample);
        assert!(!only_radio.is_empty());
    }

    #[test]
    fn media_type_serde_matches_ma_wire_names() {
        let types = [
            MaMediaType::Track,
            MaMediaType::Album,
            MaMediaType::Artist,
            MaMediaType::Playlist,
            MaMediaType::Radio,
            MaMediaType::Podcast,
            MaMediaType::Audiobook,
        ];
        let encoded = serde_json::to_value(types).expect("serialize media types");
        assert_eq!(
            encoded,
            json!([
                "track",
                "album",
                "artist",
                "playlist",
                "radio",
                "podcast",
                "audiobook"
            ])
        );
        let decoded: Vec<MaMediaType> =
            serde_json::from_value(encoded).expect("deserialize media types");
        assert_eq!(decoded, types);
    }
}
