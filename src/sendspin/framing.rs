//! Normative Sendspin v1 binary framing, fragmentation, and message dispatch.
//!
//! Implements `Sendspin/spec/messaging.md` §Binary message type structure & §Fragmentation,
//! `roles/player/v1.md` §Audio chunks, and `roles/artwork/v1.md` §Artwork (binary).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sendspin::noise::{MAX_NOISE_APP_PAYLOAD, NOISE_MAX_PLAINTEXT_LEN};
use crate::CastError;

/// Binary message type 0: UTF-8 JSON envelope.
pub const MSG_TYPE_JSON: u8 = 0;
/// Binary message type 1: Fragmentation envelope.
pub const MSG_TYPE_FRAGMENT: u8 = 1;
/// Binary message type 4: Player audio chunk (`player@v1`).
pub const MSG_TYPE_PLAYER_AUDIO: u8 = 4;
/// Binary message types 8..=11: Artwork channels 0..=3 (`artwork@v1`).
pub const MSG_TYPE_ARTWORK_BASE: u8 = 8;
/// Highest valid artwork binary message type (channel 3).
pub const MSG_TYPE_ARTWORK_MAX: u8 = 11;

/// Minimum wire length of a player audio chunk: 1 B type + 8 B timestamp + 4 B send_ahead.
pub const PLAYER_AUDIO_HEADER_LEN: usize = 13;

/// Exact wire length of an artwork announce frame: 1 B type + 1 B flags + 8 B ts + 4 B total_size.
pub const ARTWORK_ANNOUNCE_LEN: usize = 14;

/// Exact wire length of an artwork cancel frame: 1 B type + 1 B flags.
pub const ARTWORK_CANCEL_LEN: usize = 2;

/// Normative maximum size of a single artwork binary message (`roles/artwork/v1.md`).
pub const MAX_ARTWORK_MESSAGE_LEN: usize = NOISE_MAX_PLAINTEXT_LEN;

/// Fragmentation flag bit 1: first fragment of a fragmented message.
const FRAG_FLAG_FIRST: u8 = 0x02;
/// Fragmentation flag bit 0: last fragment of a fragmented message.
const FRAG_FLAG_LAST: u8 = 0x01;
/// Mask of reserved fragment flag bits (bits 2-7 MUST be zero).
const FRAG_FLAG_RESERVED_MASK: u8 = 0xFC;

/// Artwork flag bit 1: announce message.
const ARTWORK_FLAG_ANNOUNCE: u8 = 0x02;
/// Artwork flag bit 0: cancel message.
const ARTWORK_FLAG_CANCEL: u8 = 0x01;
/// Mask of reserved artwork flag bits (bits 2-7 MUST be zero).
const ARTWORK_FLAG_RESERVED_MASK: u8 = 0xFC;

/// Default upper bound on a reassembled fragmented message (4 MiB).
pub const DEFAULT_MAX_REASSEMBLED_BYTES: usize = 4 * 1024 * 1024;

/// Normative Sendspin JSON message envelope (`{ "type": "...", "payload": { ... } }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonEnvelope {
    /// Message type identifier (e.g., `"stream/start"`, `"client/time"`).
    #[serde(rename = "type")]
    pub msg_type: String,
    /// Message-specific JSON object payload.
    pub payload: Value,
}

impl JsonEnvelope {
    /// Create a new JSON envelope from a serializable payload.
    pub fn new<T: Serialize>(msg_type: impl Into<String>, payload: &T) -> Result<Self, CastError> {
        let value = serde_json::to_value(payload)
            .map_err(|e| CastError::Protocol(format!("json payload serialize: {e}")))?;
        if !value.is_object() {
            return Err(CastError::Protocol(
                "sendspin json payload must be an object".to_owned(),
            ));
        }
        Ok(Self {
            msg_type: msg_type.into(),
            payload: value,
        })
    }

    /// Create an envelope with an empty `{}` payload object.
    #[must_use]
    pub fn empty(msg_type: impl Into<String>) -> Self {
        Self {
            msg_type: msg_type.into(),
            payload: Value::Object(serde_json::Map::new()),
        }
    }

    /// Parse and validate a UTF-8 JSON envelope (`type` string + `payload` JSON object).
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self, CastError> {
        let val: Value = serde_json::from_slice(bytes)
            .map_err(|e| CastError::Protocol(format!("invalid json envelope: {e}")))?;
        let obj = val
            .as_object()
            .ok_or_else(|| CastError::Protocol("json message must be an object".to_owned()))?;
        let msg_type = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| CastError::Protocol("json envelope missing string 'type'".to_owned()))?
            .to_owned();
        let payload = obj
            .get("payload")
            .filter(|v| v.is_object())
            .cloned()
            .ok_or_else(|| {
                CastError::Protocol("json envelope missing object 'payload'".to_owned())
            })?;
        Ok(Self { msg_type, payload })
    }

    /// Serialize this envelope to compact UTF-8 JSON bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CastError> {
        serde_json::to_vec(self)
            .map_err(|e| CastError::Protocol(format!("json envelope encode: {e}")))
    }
}

/// Decoded binary player audio chunk (`type = 4`, 13-byte header + encoded audio).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioChunkFrame {
    /// Server clock timestamp in microseconds when the first sample should be output.
    pub timestamp_us: i64,
    /// Microseconds from server transmission to `timestamp_us` (`0` and `u32::MAX` are saturated).
    pub send_ahead_us: u32,
    /// Encoded audio bytes (whole codec units).
    pub encoded_audio: Vec<u8>,
}

impl AudioChunkFrame {
    /// Returns `true` when `send_ahead_us` is usable for arrival-delay statistics (not saturated).
    #[must_use]
    pub fn has_valid_send_ahead(&self) -> bool {
        self.send_ahead_us != 0 && self.send_ahead_us != u32::MAX
    }

    /// Encode this chunk into a full binary frame `[4][be i64][be u32][encoded_audio]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PLAYER_AUDIO_HEADER_LEN + self.encoded_audio.len());
        out.push(MSG_TYPE_PLAYER_AUDIO);
        out.extend_from_slice(&self.timestamp_us.to_be_bytes());
        out.extend_from_slice(&self.send_ahead_us.to_be_bytes());
        out.extend_from_slice(&self.encoded_audio);
        out
    }

    /// Decode a player audio chunk from payload bytes (excluding the leading type byte `4`).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CastError> {
        if payload.len() < PLAYER_AUDIO_HEADER_LEN - 1 {
            return Err(CastError::Protocol(format!(
                "audio chunk shorter than {PLAYER_AUDIO_HEADER_LEN} bytes (got {})",
                payload.len() + 1
            )));
        }
        let ts_bytes: [u8; 8] = payload[0..8]
            .try_into()
            .map_err(|_| CastError::Protocol("invalid audio timestamp slice".to_owned()))?;
        let sa_bytes: [u8; 4] = payload[8..12]
            .try_into()
            .map_err(|_| CastError::Protocol("invalid audio send_ahead slice".to_owned()))?;
        Ok(Self {
            timestamp_us: i64::from_be_bytes(ts_bytes),
            send_ahead_us: u32::from_be_bytes(sa_bytes),
            encoded_audio: payload[12..].to_vec(),
        })
    }
}

/// Decoded binary artwork message (`types 8..=11`, channels `0..=3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArtworkFrame {
    /// Announce start of an artwork transfer (`flags = 0x02`, exact total len 14 bytes).
    Announce {
        /// Artwork channel (`0..=3`).
        channel: u8,
        /// Server clock timestamp in microseconds when the image should be displayed.
        timestamp_us: i64,
        /// Total encoded image length in bytes (`0` clears the channel).
        total_size: u32,
    },
    /// Data part of the in-flight artwork transfer (`flags = 0x00`).
    Part {
        /// Artwork channel (`0..=3`).
        channel: u8,
        /// Next slice of encoded image bytes.
        data: Vec<u8>,
    },
    /// Cancel pending artwork transfer on `channel` (`flags = 0x01`, exact total len 2 bytes).
    Cancel {
        /// Artwork channel (`0..=3`).
        channel: u8,
    },
}

impl ArtworkFrame {
    /// Encode this artwork frame (including the leading binary type byte `8 + channel`).
    pub fn encode(&self) -> Result<Vec<u8>, CastError> {
        let out = match self {
            Self::Announce {
                channel,
                timestamp_us,
                total_size,
            } => {
                if *channel > 3 {
                    return Err(CastError::Protocol(format!(
                        "artwork channel {channel} out of range 0..=3"
                    )));
                }
                let mut v = Vec::with_capacity(ARTWORK_ANNOUNCE_LEN);
                v.push(MSG_TYPE_ARTWORK_BASE + *channel);
                v.push(ARTWORK_FLAG_ANNOUNCE);
                v.extend_from_slice(&timestamp_us.to_be_bytes());
                v.extend_from_slice(&total_size.to_be_bytes());
                v
            }
            Self::Part { channel, data } => {
                if *channel > 3 {
                    return Err(CastError::Protocol(format!(
                        "artwork channel {channel} out of range 0..=3"
                    )));
                }
                let total_len = 2 + data.len();
                if total_len > MAX_ARTWORK_MESSAGE_LEN {
                    return Err(CastError::Protocol(format!(
                        "artwork part length {total_len} exceeds max {MAX_ARTWORK_MESSAGE_LEN}"
                    )));
                }
                let mut v = Vec::with_capacity(total_len);
                v.push(MSG_TYPE_ARTWORK_BASE + *channel);
                v.push(0x00);
                v.extend_from_slice(data);
                v
            }
            Self::Cancel { channel } => {
                if *channel > 3 {
                    return Err(CastError::Protocol(format!(
                        "artwork channel {channel} out of range 0..=3"
                    )));
                }
                vec![MSG_TYPE_ARTWORK_BASE + *channel, ARTWORK_FLAG_CANCEL]
            }
        };
        Ok(out)
    }

    /// Decode an artwork message from its binary message type (`8..=11`) and payload bytes
    /// (bytes after byte 0).
    pub fn decode_payload(msg_type: u8, payload: &[u8]) -> Result<Self, CastError> {
        if !(MSG_TYPE_ARTWORK_BASE..=MSG_TYPE_ARTWORK_MAX).contains(&msg_type) {
            return Err(CastError::Protocol(format!(
                "invalid artwork msg_type {msg_type}"
            )));
        }
        let total_len = payload.len() + 1;
        if !(2..=MAX_ARTWORK_MESSAGE_LEN).contains(&total_len) {
            return Err(CastError::Protocol(format!(
                "artwork message length {total_len} out of bounds [2, {MAX_ARTWORK_MESSAGE_LEN}]"
            )));
        }
        let channel = msg_type - MSG_TYPE_ARTWORK_BASE;
        let flags = payload[0];
        if (flags & ARTWORK_FLAG_RESERVED_MASK) != 0 {
            return Err(CastError::Protocol(format!(
                "artwork message has non-zero reserved flag bits: 0x{flags:02x}"
            )));
        }
        let is_announce = (flags & ARTWORK_FLAG_ANNOUNCE) != 0;
        let is_cancel = (flags & ARTWORK_FLAG_CANCEL) != 0;
        if is_announce && is_cancel {
            return Err(CastError::Protocol(
                "artwork message cannot set both announce and cancel flags".to_owned(),
            ));
        }

        if is_announce {
            if total_len != ARTWORK_ANNOUNCE_LEN {
                return Err(CastError::Protocol(format!(
                    "artwork announce must be {ARTWORK_ANNOUNCE_LEN} bytes, got {total_len}"
                )));
            }
            let ts: [u8; 8] = payload[1..9]
                .try_into()
                .map_err(|_| CastError::Protocol("artwork announce timestamp slice".to_owned()))?;
            let sz: [u8; 4] = payload[9..13]
                .try_into()
                .map_err(|_| CastError::Protocol("artwork announce size slice".to_owned()))?;
            Ok(Self::Announce {
                channel,
                timestamp_us: i64::from_be_bytes(ts),
                total_size: u32::from_be_bytes(sz),
            })
        } else if is_cancel {
            if total_len != ARTWORK_CANCEL_LEN {
                return Err(CastError::Protocol(format!(
                    "artwork cancel must be {ARTWORK_CANCEL_LEN} bytes, got {total_len}"
                )));
            }
            Ok(Self::Cancel { channel })
        } else {
            Ok(Self::Part {
                channel,
                data: payload[1..].to_vec(),
            })
        }
    }
}

/// High-level decoded Sendspin binary message after AEAD decryption and defragmentation.
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedFrame {
    /// Binary message type `0` (JSON envelope).
    Json(JsonEnvelope),
    /// Binary message type `4` (Player audio chunk).
    PlayerAudio(AudioChunkFrame),
    /// Binary message types `8..=11` (Artwork announce/part/cancel).
    Artwork(ArtworkFrame),
    /// Unimplemented binary message type (MUST be ignored after initial `server/activate`).
    Unknown {
        /// Binary message type byte.
        msg_type: u8,
        /// Raw payload bytes (excluding byte 0).
        payload: Vec<u8>,
    },
}

/// Split an application message `(msg_type, payload)` into one or more Noise plaintext frames
/// strictly honoring the `65518 B` payload cap and `messaging.md` §Fragmentation format.
pub fn fragment_message(msg_type: u8, payload: &[u8]) -> Result<Vec<Vec<u8>>, CastError> {
    if msg_type == MSG_TYPE_FRAGMENT {
        return Err(CastError::Protocol(
            "cannot fragment a message whose orig_type is 1".to_owned(),
        ));
    }

    if payload.len() <= MAX_NOISE_APP_PAYLOAD {
        let mut single = Vec::with_capacity(1 + payload.len());
        single.push(msg_type);
        single.extend_from_slice(payload);
        return Ok(vec![single]);
    }

    // First fragment overhead: [1][flags][orig_type] = 3 bytes -> max data = 65519 - 3 = 65516.
    // Subsequent fragment overhead: [1][flags] = 2 bytes -> max data = 65519 - 2 = 65517.
    let first_cap = NOISE_MAX_PLAINTEXT_LEN - 3;
    let next_cap = NOISE_MAX_PLAINTEXT_LEN - 2;

    let mut frames = Vec::new();
    let (first_slice, mut rest) = payload.split_at(first_cap.min(payload.len()));

    let mut first = Vec::with_capacity(3 + first_slice.len());
    first.push(MSG_TYPE_FRAGMENT);
    let mut flags = FRAG_FLAG_FIRST;
    if rest.is_empty() {
        flags |= FRAG_FLAG_LAST;
    }
    first.push(flags);
    first.push(msg_type);
    first.extend_from_slice(first_slice);
    frames.push(first);

    while !rest.is_empty() {
        let take = next_cap.min(rest.len());
        let (chunk, next_rest) = rest.split_at(take);
        rest = next_rest;
        let mut f = Vec::with_capacity(2 + chunk.len());
        f.push(MSG_TYPE_FRAGMENT);
        f.push(if rest.is_empty() {
            FRAG_FLAG_LAST
        } else {
            0x00
        });
        f.extend_from_slice(chunk);
        frames.push(f);
    }

    Ok(frames)
}

/// Stateful per-direction Sendspin defragmenter enforcing all `messaging.md` malformed-sequence
/// rules and bounded memory limits.
#[derive(Debug)]
pub struct Defragmenter {
    max_reassembled_bytes: usize,
    in_flight: Option<InFlightFragment>,
}

#[derive(Debug)]
struct InFlightFragment {
    orig_type: u8,
    buf: Vec<u8>,
}

impl Defragmenter {
    /// Create a new defragmenter capping reassembled payload size at `max_reassembled_bytes`.
    #[must_use]
    pub fn new(max_reassembled_bytes: usize) -> Self {
        Self {
            max_reassembled_bytes,
            in_flight: None,
        }
    }

    /// Returns `true` if a fragmented message is currently in flight.
    #[must_use]
    pub fn is_in_flight(&self) -> bool {
        self.in_flight.is_some()
    }

    /// Feed one decrypted Noise transport plaintext into the defragmenter.
    ///
    /// Returns `Ok(None)` when waiting for subsequent fragments, `Ok(Some(frame))` when a complete
    /// message is ready, or `Err(CastError::Protocol(..))` on any protocol violation.
    pub fn push_plaintext(&mut self, plaintext: &[u8]) -> Result<Option<DecodedFrame>, CastError> {
        if plaintext.is_empty() {
            return Err(CastError::Protocol(
                "empty AEAD plaintext is a protocol error".to_owned(),
            ));
        }
        if plaintext.len() > NOISE_MAX_PLAINTEXT_LEN {
            return Err(CastError::Protocol(format!(
                "plaintext length {} exceeds max {}",
                plaintext.len(),
                NOISE_MAX_PLAINTEXT_LEN
            )));
        }

        let msg_type = plaintext[0];
        let body = &plaintext[1..];

        if msg_type != MSG_TYPE_FRAGMENT {
            if self.in_flight.is_some() {
                return Err(CastError::Protocol(
                    "received non-fragment message while fragmented message is in flight"
                        .to_owned(),
                ));
            }
            return Self::decode_complete(msg_type, body).map(Some);
        }

        // Fragment message (`type = 1`):
        if body.is_empty() {
            return Err(CastError::Protocol(
                "fragment missing flags byte".to_owned(),
            ));
        }
        let flags = body[0];
        if (flags & FRAG_FLAG_RESERVED_MASK) != 0 {
            return Err(CastError::Protocol(format!(
                "fragment has nonzero reserved flag bits: 0x{flags:02x}"
            )));
        }
        let is_first = (flags & FRAG_FLAG_FIRST) != 0;
        let is_last = (flags & FRAG_FLAG_LAST) != 0;

        if is_first {
            if self.in_flight.is_some() {
                return Err(CastError::Protocol(
                    "received first fragment while another fragmented message is in flight"
                        .to_owned(),
                ));
            }
            if body.len() < 2 {
                return Err(CastError::Protocol(
                    "first fragment missing orig_type byte".to_owned(),
                ));
            }
            let orig_type = body[1];
            if orig_type == MSG_TYPE_FRAGMENT {
                return Err(CastError::Protocol(
                    "fragment orig_type MUST NOT be 1".to_owned(),
                ));
            }
            let data = &body[2..];
            if data.len() > self.max_reassembled_bytes {
                return Err(CastError::Protocol(format!(
                    "fragment payload {} exceeds max reassembled size {}",
                    data.len(),
                    self.max_reassembled_bytes
                )));
            }
            if is_last {
                return Self::decode_complete(orig_type, data).map(Some);
            }
            let mut buf = Vec::with_capacity(data.len());
            buf.extend_from_slice(data);
            self.in_flight = Some(InFlightFragment { orig_type, buf });
            Ok(None)
        } else {
            let state = self.in_flight.as_mut().ok_or_else(|| {
                CastError::Protocol("received non-first fragment with none in flight".to_owned())
            })?;
            let data = &body[1..];
            let new_len = state
                .buf
                .len()
                .checked_add(data.len())
                .ok_or_else(|| CastError::Protocol("fragment size overflow".to_owned()))?;
            if new_len > self.max_reassembled_bytes {
                self.in_flight = None;
                return Err(CastError::Protocol(format!(
                    "reassembled fragment size {new_len} exceeds limit {}",
                    self.max_reassembled_bytes
                )));
            }
            state.buf.extend_from_slice(data);
            if is_last {
                let completed = self.in_flight.take().ok_or_else(|| {
                    CastError::Protocol("in-flight fragment disappeared".to_owned())
                })?;
                Self::decode_complete(completed.orig_type, &completed.buf).map(Some)
            } else {
                Ok(None)
            }
        }
    }

    fn decode_complete(msg_type: u8, payload: &[u8]) -> Result<DecodedFrame, CastError> {
        match msg_type {
            MSG_TYPE_JSON => Ok(DecodedFrame::Json(JsonEnvelope::parse_bytes(payload)?)),
            MSG_TYPE_PLAYER_AUDIO => Ok(DecodedFrame::PlayerAudio(
                AudioChunkFrame::decode_payload(payload)?,
            )),
            MSG_TYPE_ARTWORK_BASE..=MSG_TYPE_ARTWORK_MAX => Ok(DecodedFrame::Artwork(
                ArtworkFrame::decode_payload(msg_type, payload)?,
            )),
            other => Ok(DecodedFrame::Unknown {
                msg_type: other,
                payload: payload.to_vec(),
            }),
        }
    }
}

impl Default for Defragmenter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_REASSEMBLED_BYTES)
    }
}
