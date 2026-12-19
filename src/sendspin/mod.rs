//! Clean-room Sendspin v1 protocol receiver (`feature = "sendspin"`).

pub mod audio;
pub mod client;
pub(crate) mod dispatch;
pub mod framing;
pub mod kalman;
#[cfg(feature = "sendspin-mdns")]
pub mod mdns;
pub mod noise;
pub mod pairing;
pub mod roles;
pub(crate) mod session;

pub use client::{DeviceInfo, SendspinClient, SendspinConfig, SendspinServerListener};
pub use framing::{
    fragment_message, ArtworkFrame, AudioChunkFrame, DecodedFrame, Defragmenter, JsonEnvelope,
    DEFAULT_MAX_REASSEMBLED_BYTES, MSG_TYPE_ARTWORK_BASE, MSG_TYPE_ARTWORK_MAX, MSG_TYPE_FRAGMENT,
    MSG_TYPE_JSON, MSG_TYPE_PLAYER_AUDIO, PLAYER_AUDIO_HEADER_LEN,
};
pub use kalman::{
    KalmanParams, SyncCorrectionAction, TimeBurstCollector, TimeFilter, TimeMeasurement,
    MAX_TIME_SYNC_BURST_INTERVAL_SECS, MIN_TIME_SYNC_BURST_SAMPLES,
};
#[cfg(feature = "sendspin-mdns")]
pub use mdns::{
    parse_discovered_server, DiscoveredSendspinServer, SendspinMdnsAdvertiser, SendspinMdnsBrowser,
    SendspinMdnsEvent, DEFAULT_CLIENT_PORT, DEFAULT_ENDPOINT_PATH, SERVICE_TYPE_CLIENT,
    SERVICE_TYPE_SERVER,
};
pub use noise::{
    compute_psk_id, decode_b64url_32, encode_b64url_32, ClientInitPayload, InMemoryPairingStore,
    NoiseHandshakePayload, NoiseInitiatorHandshake, NoiseMsg1Inner, NoiseResponderHandshake,
    NoiseSession, PairingRecord, PairingStore, PskCategory, ServerErrorPayload, ServerInitPayload,
    StaticKeypair, HANDSHAKE_TIMEOUT, MAX_NOISE_APP_PAYLOAD, NOISE_MAX_MESSAGE_LEN,
    NOISE_PATTERN_CHACHA20_SHA256, SENDSPIN_PROTOCOL_VERSION, SENTINEL_PSK, SENTINEL_PSK_ID,
    SUITE_CHACHA20_SHA256,
};
pub use pairing::{
    compute_pair_commit_b, derive_dynamic_code_digits, derive_dynamic_code_qr,
    format_digits_presentation, DefaultPairingHandler, DynamicCodeFormat, PairingHandler,
    PairingOutChannel, PairingSecretLocation, PairingToken, PendingPairingPskAttempt,
    SupportedPairMethods,
};
pub use roles::{
    default_supported_formats, derive_buffer_budget, ActiveAudioDecoder, ArtworkChannelConfig,
    ArtworkFormat, ArtworkReassembler, ArtworkSource, AudioFormatSpec, ControllerState,
    DecodedPcmChunk, MetadataProgress, PcmPacketizer, PlayerBufferAccounting, PlayerStatePayload,
    PlayerSupport, ScheduledMetadataTracker, SendspinCodec, SendspinMetadata, ServerPlayerCommand,
    StreamStartPlayer, ValidatedFlacHeader, PACKET_DURATION_MS, PACKET_DURATION_US,
};
