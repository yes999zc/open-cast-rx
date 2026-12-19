//! Normative Sendspin v1 Noise `KKpsk2` handshake and transport encryption.
//!
//! Implements `Sendspin/spec/connection.md` §Encryption:
//! - Pattern: `Noise_KKpsk2_25519_ChaChaPoly_SHA256`
//! - Role assignment: server is ALWAYS the Noise initiator; client is ALWAYS the Noise responder,
//!   regardless of which side initiated the WebSocket connection.
//! - Prologue: exact raw wire bytes of `client/init || server/init` on initial handshake, or prior
//!   handshake hash `h` (32 raw bytes) on in-band re-handshake.
//! - PSK selection: decrypted from Noise message 1 payload `{ "psk_id", "psk_category" }` before
//!   mixing the PSK into Noise message 2 (`psk2` position).

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use snow::params::{DHChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::{Builder, HandshakeState, TransportState};
use zeroize::Zeroizing;

use crate::CastError;

/// Normative Sendspin core protocol version.
pub const SENDSPIN_PROTOCOL_VERSION: u32 = 1;

/// Normative software-friendly Noise cipher suite name announced in `client/init`.
pub const SUITE_CHACHA20_SHA256: &str = "25519_ChaChaPoly_SHA256";

/// Full Noise protocol name for [`SUITE_CHACHA20_SHA256`].
pub const NOISE_PATTERN_CHACHA20_SHA256: &str = "Noise_KKpsk2_25519_ChaChaPoly_SHA256";

/// Maximum Noise transport message length in bytes (Noise spec §3).
pub const NOISE_MAX_MESSAGE_LEN: usize = 65_535;

/// AEAD authentication tag length in bytes (Poly1305 / GCM).
pub const NOISE_AEAD_TAG_LEN: usize = 16;

/// Maximum Noise plaintext payload (`65535 - 16 = 65519` bytes, including binary message type byte).
pub const NOISE_MAX_PLAINTEXT_LEN: usize = NOISE_MAX_MESSAGE_LEN - NOISE_AEAD_TAG_LEN;

/// Maximum unfragmented application payload after the 1-byte message type (`65535 - 16 - 1 = 65518`).
pub const MAX_NOISE_APP_PAYLOAD: usize = NOISE_MAX_MESSAGE_LEN - NOISE_AEAD_TAG_LEN - 1;

/// Normative SHOULD timeout bound during prologue and Noise handshake phases (`connection.md`).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Normative published Sentinel PSK: `SHA-256("sendspin-sentinel-psk-v1")`.
pub const SENTINEL_PSK: [u8; 32] = [
    0x1b, 0x5e, 0x24, 0xdb, 0xc1, 0xae, 0xd9, 0x5f, 0xc2, 0xa5, 0xa3, 0x38, 0xa9, 0x0c, 0x05, 0xdf,
    0x44, 0xbd, 0x10, 0xf5, 0xec, 0x1f, 0x4c, 0xd6, 0x6c, 0xbf, 0x86, 0x27, 0x27, 0x67, 0xb9, 0xd3,
];

/// Normative published `psk_id` of [`SENTINEL_PSK`].
pub const SENTINEL_PSK_ID: &str = "GFsV9tLaSQm9HcFWpKsgYQOr7wFTvNUtkmFwuVz3zoo";

/// Normative `psk_id` domain separation label (`connection.md` §Pre-shared key).
const PSK_ID_LABEL: &[u8] = b"sendspin-psk-id-v1";

/// Minimum number of pairing records a compliant client MUST store (`pairing.md`).
pub const MIN_PAIRING_RECORD_CAPACITY: usize = 5;

/// Compute the 43-character base64url `psk_id` for a 32-byte PSK:
/// `base64url(SHA-256("sendspin-psk-id-v1" || PSK))`.
#[must_use]
pub fn compute_psk_id(psk: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PSK_ID_LABEL);
    hasher.update(psk);
    let digest: [u8; 32] = hasher.finalize().into();
    encode_b64url_32(&digest)
}

/// Encode 32 raw bytes as a 43-character base64url string without padding.
#[must_use]
pub fn encode_b64url_32(bytes: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decode a 43-character base64url (no padding) string into exactly 32 bytes.
pub fn decode_b64url_32(encoded: &str) -> Result<[u8; 32], CastError> {
    if encoded.len() != 43 {
        return Err(CastError::Protocol(format!(
            "expected 43-char base64url value, got {} chars",
            encoded.len()
        )));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| CastError::Protocol(format!("invalid base64url: {e}")))?;
    decoded
        .try_into()
        .map_err(|_| CastError::Protocol("decoded base64url value is not 32 bytes".to_owned()))
}

/// Fill a 32-byte array from the OS CSPRNG.
pub fn random_32() -> Result<Zeroizing<[u8; 32]>, CastError> {
    let mut buf = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *buf)
        .map_err(|e| CastError::Crypto(format!("csprng fill failed: {e}")))?;
    Ok(buf)
}

/// Long-lived Curve25519 static keypair identifying a Sendspin client or server.
#[derive(Clone)]
pub struct StaticKeypair {
    private: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

impl std::fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("id", &self.id())
            .field("private", &"[REDACTED]")
            .finish()
    }
}

impl StaticKeypair {
    /// Generate a fresh random Curve25519 static keypair from the OS CSPRNG.
    pub fn generate() -> Result<Self, CastError> {
        let params: NoiseParams = NOISE_PATTERN_CHACHA20_SHA256
            .parse()
            .map_err(|e| CastError::Crypto(format!("noise params parse: {e}")))?;
        let kp = Builder::new(params)
            .generate_keypair()
            .map_err(|e| CastError::Crypto(format!("keypair generation failed: {e}")))?;
        let private: [u8; 32] = kp
            .private
            .try_into()
            .map_err(|_| CastError::Crypto("unexpected private key length".to_owned()))?;
        let public: [u8; 32] = kp
            .public
            .try_into()
            .map_err(|_| CastError::Crypto("unexpected public key length".to_owned()))?;
        Ok(Self {
            private: Zeroizing::new(private),
            public,
        })
    }

    /// Deterministically derive a Curve25519 static keypair from persisted 32-byte private key bytes.
    pub fn from_private_bytes(private: [u8; 32]) -> Result<Self, CastError> {
        let mut dh = DefaultResolver
            .resolve_dh(&DHChoice::Curve25519)
            .ok_or_else(|| CastError::Crypto("curve25519 resolver unavailable".to_owned()))?;
        dh.set(&private);
        let public: [u8; 32] = dh
            .pubkey()
            .try_into()
            .map_err(|_| CastError::Crypto("unexpected curve25519 pubkey length".to_owned()))?;
        Ok(Self {
            private: Zeroizing::new(private),
            public,
        })
    }

    /// Raw 32-byte private key material (for `0o600` persistence by the host).
    #[must_use]
    pub fn private_bytes(&self) -> &[u8; 32] {
        &self.private
    }

    /// Raw 32-byte Curve25519 public key.
    #[must_use]
    pub fn public_bytes(&self) -> &[u8; 32] {
        &self.public
    }

    /// Normative 43-character base64url `client_id` / `server_id`.
    #[must_use]
    pub fn id(&self) -> String {
        encode_b64url_32(&self.public)
    }
}

/// Normative `psk_category` values in Noise message 1 (`connection.md` §Pre-shared key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PskCategory {
    /// Long-term paired PSK (`'lt'`).
    #[serde(rename = "lt")]
    LongTerm,
    /// Pairing PSK (`'pr'`).
    #[serde(rename = "pr")]
    Pairing,
    /// Public Sentinel PSK (`'sn'`).
    #[serde(rename = "sn")]
    Sentinel,
}

/// Cleartext `client/init` payload (`messaging.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInitPayload {
    /// Client's 43-char base64url Curve25519 static public key.
    pub client_id: String,
    /// Core protocol version (MUST be `1`).
    pub version: u32,
    /// Chosen Noise cipher suite (`"25519_ChaChaPoly_SHA256"`).
    pub suite: String,
}

/// Cleartext `server/init` payload (`messaging.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInitPayload {
    /// Server's 43-char base64url Curve25519 static public key.
    pub server_id: String,
    /// Core protocol version (MUST be `1`).
    pub version: u32,
}

/// Cleartext `server/error` payload sent on init failure (`messaging.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerErrorPayload {
    /// Error reason (`"unsupported_version"`, `"unsupported_suite"`, `"malformed"`).
    pub reason: String,
}

/// `noise/handshake` JSON payload carrying one base64url-encoded Noise message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseHandshakePayload {
    /// Base64url-encoded (no padding) Noise handshake message bytes.
    pub data: String,
}

/// Inner JSON payload encrypted inside Noise message 1 (server -> client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoiseMsg1Inner {
    /// 43-character base64url `psk_id` identifying the PSK the server will mix in message 2.
    pub psk_id: String,
    /// Category of the referenced PSK (`"lt"`, `"pr"`, or `"sn"`).
    pub psk_category: PskCategory,
}

/// Stored pairing record binding a server's static identity to a long-term PSK.
#[derive(Clone)]
pub struct PairingRecord {
    /// Server's 43-character base64url Curve25519 static public key (`server_id`).
    pub server_id: String,
    /// Persisted 32-byte long-term PSK.
    pub long_term_psk: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for PairingRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingRecord")
            .field("server_id", &self.server_id)
            .field("long_term_psk", &"[REDACTED]")
            .finish()
    }
}

/// Persistence interface for Sendspin pairing records and the client's pairing PSK.
pub trait PairingStore: Send + Sync {
    /// Client's persistent per-device 32-byte pairing PSK (`pairing.md` §Pairing PSK flow).
    fn pairing_psk(&self) -> Zeroizing<[u8; 32]>;

    /// Look up a long-term pairing record by its computed `psk_id`.
    fn load_by_psk_id(&self, psk_id: &str) -> Option<PairingRecord>;

    /// Look up a long-term pairing record by `server_id`.
    fn load_by_server_id(&self, server_id: &str) -> Option<PairingRecord>;

    /// Persist a pairing record, replacing any existing entry for the same `server_id`.
    fn save_pairing_record(&self, record: PairingRecord) -> Result<(), CastError>;

    /// Remove a pairing record by `server_id`. Returns `true` if a record existed.
    fn remove_pairing_record(&self, server_id: &str) -> Result<bool, CastError>;

    /// Returns `true` if the client currently holds at least one pairing record.
    fn has_any_pairing_records(&self) -> bool;
}

/// In-memory [`PairingStore`] with LRU eviction and a CSPRNG pairing PSK.
#[derive(Debug)]
pub struct InMemoryPairingStore {
    pairing_psk: Zeroizing<[u8; 32]>,
    capacity: usize,
    records: Mutex<VecDeque<PairingRecord>>,
}

impl InMemoryPairingStore {
    /// Create an empty store with a freshly generated CSPRNG pairing PSK.
    pub fn new_random(capacity: usize) -> Result<Self, CastError> {
        Ok(Self {
            pairing_psk: random_32()?,
            capacity: capacity.max(MIN_PAIRING_RECORD_CAPACITY),
            records: Mutex::new(VecDeque::new()),
        })
    }

    /// Create an empty store with an explicit pairing PSK (e.g., loaded from host storage).
    #[must_use]
    pub fn with_pairing_psk(pairing_psk: [u8; 32], capacity: usize) -> Self {
        Self {
            pairing_psk: Zeroizing::new(pairing_psk),
            capacity: capacity.max(MIN_PAIRING_RECORD_CAPACITY),
            records: Mutex::new(VecDeque::new()),
        }
    }
}

impl PairingStore for InMemoryPairingStore {
    fn pairing_psk(&self) -> Zeroizing<[u8; 32]> {
        self.pairing_psk.clone()
    }

    fn load_by_psk_id(&self, target_psk_id: &str) -> Option<PairingRecord> {
        let guard = self.records.lock().ok()?;
        guard
            .iter()
            .find(|r| compute_psk_id(&r.long_term_psk) == target_psk_id)
            .cloned()
    }

    fn load_by_server_id(&self, server_id: &str) -> Option<PairingRecord> {
        let guard = self.records.lock().ok()?;
        guard.iter().find(|r| r.server_id == server_id).cloned()
    }

    fn save_pairing_record(&self, record: PairingRecord) -> Result<(), CastError> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| CastError::Crypto("pairing store lock poisoned".to_owned()))?;
        guard.retain(|r| r.server_id != record.server_id);
        while guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(record);
        Ok(())
    }

    fn remove_pairing_record(&self, server_id: &str) -> Result<bool, CastError> {
        let mut guard = self
            .records
            .lock()
            .map_err(|_| CastError::Crypto("pairing store lock poisoned".to_owned()))?;
        let before = guard.len();
        guard.retain(|r| r.server_id != server_id);
        Ok(guard.len() < before)
    }

    fn has_any_pairing_records(&self) -> bool {
        self.records
            .lock()
            .map(|guard| !guard.is_empty())
            .unwrap_or(false)
    }
}

/// Active Noise transport session after completing a `KKpsk2` handshake.
pub struct NoiseSession {
    transport: TransportState,
    handshake_hash: [u8; 32],
    matched_category: PskCategory,
    credential_mismatch_fallback: bool,
    peer_id: String,
}

impl std::fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseSession")
            .field("peer_id", &self.peer_id)
            .field("matched_category", &self.matched_category)
            .field(
                "credential_mismatch_fallback",
                &self.credential_mismatch_fallback,
            )
            .finish()
    }
}

impl NoiseSession {
    /// Encrypt one Sendspin binary message plaintext (`<= 65519` bytes) into a Noise ciphertext.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CastError> {
        if plaintext.len() > NOISE_MAX_PLAINTEXT_LEN {
            return Err(CastError::Protocol(format!(
                "noise plaintext {} exceeds max {}",
                plaintext.len(),
                NOISE_MAX_PLAINTEXT_LEN
            )));
        }
        let mut out = vec![0u8; plaintext.len() + NOISE_AEAD_TAG_LEN];
        let written = self
            .transport
            .write_message(plaintext, &mut out)
            .map_err(|e| CastError::Crypto(format!("noise encrypt failed: {e}")))?;
        out.truncate(written);
        Ok(out)
    }

    /// Decrypt one Noise transport ciphertext into Sendspin binary message plaintext.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CastError> {
        if ciphertext.len() < NOISE_AEAD_TAG_LEN || ciphertext.len() > NOISE_MAX_MESSAGE_LEN {
            return Err(CastError::Crypto(format!(
                "noise ciphertext length {} out of bounds",
                ciphertext.len()
            )));
        }
        let mut out = vec![0u8; ciphertext.len()];
        let read = self
            .transport
            .read_message(ciphertext, &mut out)
            .map_err(|e| CastError::Crypto(format!("noise decrypt failed: {e}")))?;
        out.truncate(read);
        Ok(out)
    }

    /// 32-byte Noise handshake hash `h`, used as re-handshake prologue and CPace pairing `sid`.
    #[must_use]
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Category of the PSK actually matched during this handshake.
    #[must_use]
    pub fn matched_psk_category(&self) -> PskCategory {
        self.matched_category
    }

    /// `true` if the client fell back to [`SENTINEL_PSK`] on an initial `psk_id` lookup miss.
    #[must_use]
    pub fn credential_mismatch_fallback(&self) -> bool {
        self.credential_mismatch_fallback
    }

    /// Peer's 43-char base64url static public key (`server_id` for clients, `client_id` for servers).
    #[must_use]
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }
}

/// Client-side Noise `KKpsk2` responder handshake (both initial and in-band re-handshake).
pub struct NoiseResponderHandshake {
    state: HandshakeState,
    server_id: String,
    is_rehandshake: bool,
}

impl NoiseResponderHandshake {
    /// Construct an initial client responder handshake with exact raw prologue `client/init || server/init`.
    pub fn new_initial(
        local: &StaticKeypair,
        server_public: &[u8; 32],
        client_init_raw: &[u8],
        server_init_raw: &[u8],
    ) -> Result<Self, CastError> {
        let mut prologue = Vec::with_capacity(client_init_raw.len() + server_init_raw.len());
        prologue.extend_from_slice(client_init_raw);
        prologue.extend_from_slice(server_init_raw);
        Self::new_with_prologue(local, server_public, &prologue, false)
    }

    /// Construct an in-band re-handshake responder using the prior handshake hash `h` as prologue.
    pub fn new_rehandshake(
        local: &StaticKeypair,
        server_public: &[u8; 32],
        prior_handshake_hash: &[u8; 32],
    ) -> Result<Self, CastError> {
        Self::new_with_prologue(local, server_public, prior_handshake_hash, true)
    }

    fn new_with_prologue(
        local: &StaticKeypair,
        server_public: &[u8; 32],
        prologue: &[u8],
        is_rehandshake: bool,
    ) -> Result<Self, CastError> {
        let params: NoiseParams = NOISE_PATTERN_CHACHA20_SHA256
            .parse()
            .map_err(|e| CastError::Crypto(format!("noise params: {e}")))?;
        let state = Builder::new(params)
            .local_private_key(local.private_bytes())
            .map_err(|e| CastError::Crypto(format!("local key: {e}")))?
            .remote_public_key(server_public)
            .map_err(|e| CastError::Crypto(format!("remote key: {e}")))?
            .prologue(prologue)
            .map_err(|e| CastError::Crypto(format!("prologue: {e}")))?
            .build_responder()
            .map_err(|e| CastError::Crypto(format!("build responder: {e}")))?;
        Ok(Self {
            state,
            server_id: encode_b64url_32(server_public),
            is_rehandshake,
        })
    }

    /// Process server Noise message 1, resolve PSK from `store` (applying normative Sentinel
    /// fallback rules), produce Noise message 2 (`{}` inner payload), and transition into
    /// [`NoiseSession`].
    pub fn process_msg1_and_finish(
        mut self,
        msg1_bytes: &[u8],
        store: &dyn PairingStore,
    ) -> Result<(Vec<u8>, NoiseSession), CastError> {
        if msg1_bytes.len() > NOISE_MAX_MESSAGE_LEN {
            return Err(CastError::Crypto(format!(
                "noise msg1 length {} exceeds max {NOISE_MAX_MESSAGE_LEN}",
                msg1_bytes.len()
            )));
        }
        let mut payload_buf = vec![0u8; msg1_bytes.len()];
        let n = self
            .state
            .read_message(msg1_bytes, &mut payload_buf)
            .map_err(|e| CastError::Crypto(format!("noise msg1 decrypt failed: {e}")))?;
        payload_buf.truncate(n);

        let inner: NoiseMsg1Inner = serde_json::from_slice(&payload_buf)
            .map_err(|e| CastError::Crypto(format!("malformed noise msg1 inner json: {e}")))?;
        // Enforce exact 43-char base64url psk_id format.
        let _ = decode_b64url_32(&inner.psk_id)?;

        let (selected_psk, matched_category, fallback) = self.select_psk(&inner, store)?;

        self.state
            .set_psk(2, &selected_psk[..])
            .map_err(|e| CastError::Crypto(format!("set_psk(2) failed: {e}")))?;

        // Normative messaging.md: Noise message 2 payload is the literal two bytes `{}`.
        let mut msg2_buf = vec![0u8; 128];
        let m2_len = self
            .state
            .write_message(b"{}", &mut msg2_buf)
            .map_err(|e| CastError::Crypto(format!("noise msg2 write failed: {e}")))?;
        msg2_buf.truncate(m2_len);

        let handshake_hash: [u8; 32] = self
            .state
            .get_handshake_hash()
            .try_into()
            .map_err(|_| CastError::Crypto("unexpected handshake hash length".to_owned()))?;
        let transport = self
            .state
            .into_transport_mode()
            .map_err(|e| CastError::Crypto(format!("noise transport transition failed: {e}")))?;

        Ok((
            msg2_buf,
            NoiseSession {
                transport,
                handshake_hash,
                matched_category,
                credential_mismatch_fallback: fallback,
                peer_id: self.server_id,
            },
        ))
    }

    fn select_psk(
        &self,
        inner: &NoiseMsg1Inner,
        store: &dyn PairingStore,
    ) -> Result<(Zeroizing<[u8; 32]>, PskCategory, bool), CastError> {
        match inner.psk_category {
            PskCategory::Sentinel => {
                if inner.psk_id == SENTINEL_PSK_ID {
                    Ok((Zeroizing::new(SENTINEL_PSK), PskCategory::Sentinel, false))
                } else if !self.is_rehandshake {
                    Ok((Zeroizing::new(SENTINEL_PSK), PskCategory::Sentinel, true))
                } else {
                    Err(CastError::Crypto(
                        "re-handshake sentinel psk_id mismatch".to_owned(),
                    ))
                }
            }
            PskCategory::Pairing => {
                let candidate = store.pairing_psk();
                if compute_psk_id(&candidate) == inner.psk_id {
                    Ok((candidate, PskCategory::Pairing, false))
                } else if !self.is_rehandshake {
                    Ok((Zeroizing::new(SENTINEL_PSK), PskCategory::Sentinel, true))
                } else {
                    Err(CastError::Crypto(
                        "re-handshake pairing psk lookup miss".to_owned(),
                    ))
                }
            }
            PskCategory::LongTerm => {
                if let Some(record) = store.load_by_psk_id(&inner.psk_id) {
                    // Normative connection.md: misbound server_id MUST fail the handshake (no fallback).
                    if record.server_id != self.server_id {
                        return Err(CastError::Crypto(
                            "long-term psk server_id misbinding".to_owned(),
                        ));
                    }
                    Ok((record.long_term_psk, PskCategory::LongTerm, false))
                } else if !self.is_rehandshake {
                    Ok((Zeroizing::new(SENTINEL_PSK), PskCategory::Sentinel, true))
                } else {
                    Err(CastError::Crypto(
                        "re-handshake long-term psk lookup miss".to_owned(),
                    ))
                }
            }
        }
    }
}

/// Server-side Noise `KKpsk2` initiator handshake (used for tests and peer simulation).
pub struct NoiseInitiatorHandshake {
    state: HandshakeState,
    psk: Zeroizing<[u8; 32]>,
    category: PskCategory,
    client_id: String,
}

impl NoiseInitiatorHandshake {
    /// Construct an initiator handshake with exact raw prologue bytes.
    pub fn new(
        local: &StaticKeypair,
        client_public: &[u8; 32],
        prologue: &[u8],
        psk: [u8; 32],
        category: PskCategory,
    ) -> Result<Self, CastError> {
        let params: NoiseParams = NOISE_PATTERN_CHACHA20_SHA256
            .parse()
            .map_err(|e| CastError::Crypto(format!("noise params: {e}")))?;
        let state = Builder::new(params)
            .local_private_key(local.private_bytes())
            .map_err(|e| CastError::Crypto(format!("local key: {e}")))?
            .remote_public_key(client_public)
            .map_err(|e| CastError::Crypto(format!("remote key: {e}")))?
            .prologue(prologue)
            .map_err(|e| CastError::Crypto(format!("prologue: {e}")))?
            .psk(2, &psk)
            .map_err(|e| CastError::Crypto(format!("psk(2): {e}")))?
            .build_initiator()
            .map_err(|e| CastError::Crypto(format!("build initiator: {e}")))?;
        Ok(Self {
            state,
            psk: Zeroizing::new(psk),
            category,
            client_id: encode_b64url_32(client_public),
        })
    }

    /// Build Noise message 1 carrying `{ "psk_id", "psk_category" }`.
    pub fn build_msg1(&mut self) -> Result<Vec<u8>, CastError> {
        let inner = NoiseMsg1Inner {
            psk_id: compute_psk_id(&self.psk),
            psk_category: self.category,
        };
        let payload = serde_json::to_vec(&inner)
            .map_err(|e| CastError::Protocol(format!("serialize msg1 inner: {e}")))?;
        let mut out = vec![0u8; payload.len() + 128];
        let n = self
            .state
            .write_message(&payload, &mut out)
            .map_err(|e| CastError::Crypto(format!("noise msg1 write failed: {e}")))?;
        out.truncate(n);
        Ok(out)
    }

    /// Process client Noise message 2, verify literal `{}` inner payload, and transition to transport.
    pub fn process_msg2_and_finish(mut self, msg2_bytes: &[u8]) -> Result<NoiseSession, CastError> {
        let mut payload = vec![0u8; msg2_bytes.len()];
        let n = self
            .state
            .read_message(msg2_bytes, &mut payload)
            .map_err(|e| CastError::Crypto(format!("noise msg2 decrypt failed: {e}")))?;
        payload.truncate(n);
        if payload != b"{}" {
            return Err(CastError::Crypto(
                "noise msg2 inner payload was not literal '{}'".to_owned(),
            ));
        }
        let handshake_hash: [u8; 32] = self
            .state
            .get_handshake_hash()
            .try_into()
            .map_err(|_| CastError::Crypto("unexpected handshake hash length".to_owned()))?;
        let transport = self
            .state
            .into_transport_mode()
            .map_err(|e| CastError::Crypto(format!("noise transport transition failed: {e}")))?;
        Ok(NoiseSession {
            transport,
            handshake_hash,
            matched_category: self.category,
            credential_mismatch_fallback: false,
            peer_id: self.client_id,
        })
    }
}
