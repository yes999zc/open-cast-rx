//! Normative Sendspin v1 pairing primitives, token codec, and handler traits.
//!
//! Implements `Sendspin/spec/pairing.md`:
//! - `PairingToken` (`SP:<version><base32_2_to_9>`) v0 (`client_key || pairing_psk`) & v1 (`qr_code`)
//! - Dynamic pairing code derivation (`SHA-256("sendspin-pairing-code-derive-v1" || h || nonce_A || nonce_B)`)
//! - Commitment helper (`SHA-256("sendspin-pair-commit-v1" || nonce_B)`)
//! - `PairingHandler` trait for host UI / 6-digit code / pairing window integration
//! - Pairing PSK flow helper producing fresh CSPRNG `long_term_psk` with spec safety checks.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::sendspin::noise::{
    encode_b64url_32, random_32, PairingRecord, PairingStore, PskCategory, SENTINEL_PSK,
};
use crate::{BoxFuture, CastError};

/// Normative recommended pairing attempt timeout (`pairing.md`: 2 minutes).
pub const PAIRING_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Normative recommended pairing window lifetime (`pairing.md`: 5 minutes).
pub const PAIRING_WINDOW_LIFETIME: Duration = Duration::from_secs(300);

/// Normative maximum failed rounds within a dynamic pairing window (`pairing.md`).
pub const PAIRING_MAX_ROUNDS: u32 = 20;

const PAIR_COMMIT_LABEL: &[u8] = b"sendspin-pair-commit-v1";
const PAIR_CODE_DERIVE_LABEL: &[u8] = b"sendspin-pairing-code-derive-v1";
const RFC4648_BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Emission format for `dynamic_pairing_code` (`pairing.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynamicCodeFormat {
    /// 6-digit decimal code presented as `XXX-XXX`.
    Digits,
    /// 24-byte binary code rendered as a version-1 pairing token QR code.
    QrCode,
}

/// Out-channel advertised for `dynamic_pairing_code` (`pairing.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingOutChannel {
    /// Visual display (screen / Web UI).
    Display,
    /// Spoken audio output.
    Speaker,
}

/// Hint location where a static secret or pairing PSK token can be found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingSecretLocation {
    /// Printed on the device.
    Device,
    /// Printed on a leaflet.
    Leaflet,
    /// Configured or shown by the operator UI.
    Operator,
}

/// Pairing method descriptor advertised by the client in `client/hello` (`supported_pair_methods`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportedPairMethods {
    /// Locations where the operator can obtain the client's pairing PSK token.
    pub pairing_psk_locations: Vec<PairingSecretLocation>,
    /// Optional dynamic pairing code capability (`(out_channels, formats)`).
    pub dynamic_pairing_code: Option<(Vec<PairingOutChannel>, Vec<DynamicCodeFormat>)>,
    /// Optional static pairing code locations.
    pub static_pairing_code_locations: Option<Vec<PairingSecretLocation>>,
}

impl Default for SupportedPairMethods {
    fn default() -> Self {
        Self {
            pairing_psk_locations: vec![PairingSecretLocation::Operator],
            dynamic_pairing_code: None,
            static_pairing_code_locations: None,
        }
    }
}

impl SupportedPairMethods {
    /// Serialize into the normative `supported_pair_methods` JSON object for `client/hello`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        let psk_obj = if self.pairing_psk_locations.is_empty() {
            json!({})
        } else {
            json!({ "locations": self.pairing_psk_locations })
        };
        map.insert("pairing_psk".to_owned(), psk_obj);

        if let Some((channels, formats)) = &self.dynamic_pairing_code {
            if !channels.is_empty() && !formats.is_empty() {
                map.insert(
                    "dynamic_pairing_code".to_owned(),
                    json!({
                        "out_channels": channels,
                        "formats": formats,
                    }),
                );
            }
        }

        if let Some(locs) = &self.static_pairing_code_locations {
            let static_obj = if locs.is_empty() {
                json!({})
            } else {
                json!({ "locations": locs })
            };
            map.insert("static_pairing_code".to_owned(), static_obj);
        }

        Value::Object(map)
    }

    /// Check whether a server-selected `(method, format)` pair is offered by this client.
    #[must_use]
    pub fn supports(&self, method: &str, format: Option<DynamicCodeFormat>) -> bool {
        match method {
            "pairing_psk" => format.is_none(),
            "static_pairing_code" => {
                self.static_pairing_code_locations.is_some() && format.is_none()
            }
            "dynamic_pairing_code" => match (&self.dynamic_pairing_code, format) {
                (Some((ch, fmts)), Some(fmt)) => !ch.is_empty() && fmts.contains(&fmt),
                _ => false,
            },
            _ => false,
        }
    }
}

/// Decoded Sendspin pairing token (`SP:<version><body_base32_2_to_9>`).
#[derive(Clone, PartialEq, Eq)]
pub enum PairingToken {
    /// Version `0`: `client_key (32 B) || pairing_psk (32 B)`.
    V0PairingPsk {
        /// Client's 32-byte Curve25519 static public key.
        client_key: [u8; 32],
        /// Client's 32-byte pairing PSK.
        pairing_psk: Zeroizing<[u8; 32]>,
    },
    /// Version `1`: 24-byte dynamic QR pairing code.
    V1QrCode {
        /// 24-byte binary pairing code (`digest[0..24]`).
        code: Zeroizing<[u8; 24]>,
    },
}

impl std::fmt::Debug for PairingToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V0PairingPsk { client_key, .. } => f
                .debug_struct("V0PairingPsk")
                .field("client_id", &encode_b64url_32(client_key))
                .field("pairing_psk", &"[REDACTED]")
                .finish(),
            Self::V1QrCode { .. } => f
                .debug_struct("V1QrCode")
                .field("code", &"[REDACTED]")
                .finish(),
        }
    }
}

impl PairingToken {
    /// Encode this token into the normative `SP:<version><body>` string (`pairing.md` §Pairing token).
    #[must_use]
    pub fn encode(&self) -> String {
        match self {
            Self::V0PairingPsk {
                client_key,
                pairing_psk,
            } => {
                let mut payload = [0u8; 64];
                payload[..32].copy_from_slice(client_key);
                payload[32..].copy_from_slice(&**pairing_psk);
                format!("SP:0{}", encode_token_body(&payload))
            }
            Self::V1QrCode { code } => {
                format!("SP:1{}", encode_token_body(&**code))
            }
        }
    }

    /// Leniently decode an operator-supplied pairing token per `pairing.md`.
    pub fn decode(input: &str) -> Result<Self, CastError> {
        let upper = input.trim().to_ascii_uppercase();
        let rest = upper.strip_prefix("SP:").unwrap_or(&upper);
        let mut chars = rest.chars();
        let version = chars
            .next()
            .ok_or_else(|| CastError::Protocol("empty pairing token".to_owned()))?;
        let body = chars.as_str();
        let payload = decode_token_body(body)?;

        match version {
            '0' => {
                if payload.len() < 64 {
                    return Err(CastError::Protocol(format!(
                        "v0 pairing token payload too short: {} < 64",
                        payload.len()
                    )));
                }
                let mut client_key = [0u8; 32];
                let mut pairing_psk = [0u8; 32];
                client_key.copy_from_slice(&payload[..32]);
                pairing_psk.copy_from_slice(&payload[32..64]);
                Ok(Self::V0PairingPsk {
                    client_key,
                    pairing_psk: Zeroizing::new(pairing_psk),
                })
            }
            '1' => {
                if payload.len() < 24 {
                    return Err(CastError::Protocol(format!(
                        "v1 pairing token payload too short: {} < 24",
                        payload.len()
                    )));
                }
                let mut code = [0u8; 24];
                code.copy_from_slice(&payload[..24]);
                Ok(Self::V1QrCode {
                    code: Zeroizing::new(code),
                })
            }
            other => Err(CastError::Protocol(format!(
                "unsupported pairing token version '{other}'"
            ))),
        }
    }
}

fn encode_token_body(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            let ch = RFC4648_BASE32_ALPHABET[idx] as char;
            out.push(if ch == '2' { '9' } else { ch });
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        let ch = RFC4648_BASE32_ALPHABET[idx] as char;
        out.push(if ch == '2' { '9' } else { ch });
    }
    out
}

fn decode_token_body(body: &str) -> Result<Vec<u8>, CastError> {
    if body.is_empty() {
        return Err(CastError::Protocol("empty pairing token body".to_owned()));
    }
    let mut out = Vec::with_capacity(body.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for ch in body.chars() {
        if ch == '=' {
            break;
        }
        let normalized = if ch == '9' { '2' } else { ch };
        let val: u32 = match normalized {
            'A'..='Z' => (normalized as u32) - ('A' as u32),
            '2'..='7' => (normalized as u32) - ('2' as u32) + 26,
            _ => {
                return Err(CastError::Protocol(format!(
                    "invalid character '{ch}' in pairing token"
                )));
            }
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        return Err(CastError::Protocol(
            "non-zero trailing bits in pairing token".to_owned(),
        ));
    }
    Ok(out)
}

/// Compute `commit_B = SHA-256("sendspin-pair-commit-v1" || nonce_B)` (`pairing.md`).
#[must_use]
pub fn compute_pair_commit_b(nonce_b: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PAIR_COMMIT_LABEL);
    hasher.update(nonce_b);
    hasher.finalize().into()
}

/// Derive the 6-digit decimal dynamic pairing code from `(h, nonce_A, nonce_B)` (`pairing.md`):
/// `uint256_be(SHA-256("sendspin-pairing-code-derive-v1" || h || nonce_A || nonce_B)) mod 10^6`.
#[must_use]
pub fn derive_dynamic_code_digits(
    handshake_hash: &[u8; 32],
    nonce_a: &[u8; 32],
    nonce_b: &[u8; 32],
) -> String {
    let digest = derive_dynamic_code_digest(handshake_hash, nonce_a, nonce_b);
    // Exact big-endian uint256 mod 1_000_000 without allocating BigUint.
    let mut rem: u64 = 0;
    for byte in digest {
        rem = (rem * 256 + u64::from(byte)) % 1_000_000;
    }
    format!("{rem:06}")
}

/// Format a 6-digit code as normative `3-3` presentation (`"123-456"`).
#[must_use]
pub fn format_digits_presentation(digits: &str) -> String {
    if digits.len() == 6 {
        format!("{}-{}", &digits[..3], &digits[3..])
    } else if digits.len() == 8 {
        format!("{}-{}", &digits[..4], &digits[4..])
    } else {
        digits.to_owned()
    }
}

/// Derive the 24-byte QR-code dynamic pairing code (`digest[0..24]`, `pairing.md`).
#[must_use]
pub fn derive_dynamic_code_qr(
    handshake_hash: &[u8; 32],
    nonce_a: &[u8; 32],
    nonce_b: &[u8; 32],
) -> Zeroizing<[u8; 24]> {
    let digest = derive_dynamic_code_digest(handshake_hash, nonce_a, nonce_b);
    let mut code = [0u8; 24];
    code.copy_from_slice(&digest[..24]);
    Zeroizing::new(code)
}

fn derive_dynamic_code_digest(
    handshake_hash: &[u8; 32],
    nonce_a: &[u8; 32],
    nonce_b: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(PAIR_CODE_DERIVE_LABEL);
    hasher.update(handshake_hash);
    hasher.update(nonce_a);
    hasher.update(nonce_b);
    hasher.finalize().into()
}

/// Host callback trait for Sendspin pairing UX (pairing window, 6-digit code display, status).
pub trait PairingHandler: Send + Sync + 'static {
    /// Pairing methods currently offered by this host.
    fn supported_methods(&self) -> SupportedPairMethods {
        SupportedPairMethods::default()
    }

    /// Whether a local operator pairing window is currently open (gates code-based flows).
    fn is_pairing_window_open(&self) -> bool {
        false
    }

    /// Optional short plain-text hint for `client/pair-pending` (`<= 200` UTF-8 bytes).
    fn pending_message(&self, _server_id: &str) -> Option<String> {
        None
    }

    /// Notify the host UI to emit a per-session pairing code (e.g., 6-digit code or QR token).
    fn on_emit_pairing_code<'a>(
        &'a self,
        _server_id: &'a str,
        _code_display: &'a str,
        _format: DynamicCodeFormat,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Notify the host UI that pairing succeeded and the long-term record was persisted.
    fn on_pairing_complete<'a>(&'a self, _server_id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    /// Notify the host UI that pairing was aborted.
    fn on_pairing_aborted<'a>(
        &'a self,
        _server_id: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// Default headless pairing handler supporting `pairing_psk` out of the box.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPairingHandler;

impl PairingHandler for DefaultPairingHandler {}

/// In-progress client-side Pairing PSK attempt awaiting `server/pair-finalize`.
#[derive(Debug)]
pub struct PendingPairingPskAttempt {
    server_id: String,
    proposed_long_term_psk: Zeroizing<[u8; 32]>,
}

impl PendingPairingPskAttempt {
    /// Validate invariants (`matched_category == PskCategory::Pairing`) and generate a fresh
    /// CSPRNG `long_term_psk` guaranteed distinct from [`SENTINEL_PSK`] and the client's pairing PSK.
    pub fn start(
        server_id: impl Into<String>,
        matched_category: PskCategory,
        store: &dyn PairingStore,
    ) -> Result<(Self, String), CastError> {
        if matched_category != PskCategory::Pairing {
            return Err(CastError::Protocol(
                "pairing_psk flow requires session keyed with pairing PSK".to_owned(),
            ));
        }
        let pairing_psk = store.pairing_psk();
        let long_term_psk = loop {
            let candidate = random_32()?;
            if *candidate != SENTINEL_PSK && *candidate != *pairing_psk {
                break candidate;
            }
        };
        let encoded = encode_b64url_32(&long_term_psk);
        Ok((
            Self {
                server_id: server_id.into(),
                proposed_long_term_psk: long_term_psk,
            },
            encoded,
        ))
    }

    /// Commit the negotiated pairing record to `store` upon receiving `server/pair-finalize`.
    pub fn commit(self, store: &dyn PairingStore) -> Result<PairingRecord, CastError> {
        let record = PairingRecord {
            server_id: self.server_id,
            long_term_psk: self.proposed_long_term_psk,
        };
        store.save_pairing_record(record.clone())?;
        Ok(record)
    }
}
