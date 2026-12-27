#![forbid(unsafe_code)]

//! Ember: zero-knowledge end-to-end encrypted family status protocol (strictly read-only).
//!
//! Embers pass between hearths: each home keeps its own device protection (Tirion Hearth,
//! Graphein, or another Tirion app), and tiny encrypted check-ins pass through a stateless
//! zero-knowledge relay (`https://ember.tirion.tools` by default, or any self-hosted
//! `ember-relay`). A device that stops checking in has gone cold.
//!
//! Zero network I/O, zero filesystem I/O, `#![forbid(unsafe_code)]`. Callers supply their own
//! HTTPS transport (e.g. `ureq` in Hearth, brokered HTTPS in Graphein).
//!
//! Cryptography:
//! - Per-device 256-bit random `circle_key` exchanged out-of-band via pairing code (`ember-v1:...`).
//! - Per-device 256-bit random `write_token` kept strictly on the sharing device (never in the
//!   pairing code) for relay-enforced TOFU write protection (`X-Write-Token`).
//! - Anonymous 32-hex relay `mailbox_id = hex(HMAC-SHA256(circle_key, domain || device_id))[..32]`.
//! - Authenticated encryption: `AES-256-GCM` with HMAC-derived 256-bit key, fresh 96-bit OS
//!   CSPRNG nonce per publish, and AAD binding `(mailbox_id, device_id, schema)`.
//! - Monotonic sequence number (`seq`) checked by helpers against replay/rollback attacks.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_RELAY_URL: &str = "https://ember.tirion.tools";
pub const PAIRING_CODE_PREFIX: &str = "ember-v1:";
pub const LEGACY_HEARTH_PAIRING_PREFIX: &str = "hearth-family-v1:";
pub const ENVELOPE_VERSION: u32 = 1;
pub const SCHEMA_VERSION: u32 = 2;
pub const LEGACY_HEARTH_SCHEMA_VERSION: u32 = 1;
pub const MAX_BEACON_CIPHERTEXT_BYTES: usize = 16 * 1024;
pub const MAX_ALERTS: usize = 8;
pub const DEFAULT_OFFLINE_AFTER_HOURS: u64 = 24;
pub const MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Which Tirion application published a status ember.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmberApp {
    #[default]
    Hearth,
    Graphein,
}

impl EmberApp {
    pub fn label(self) -> &'static str {
        match self {
            EmberApp::Hearth => "Hearth",
            EmberApp::Graphein => "Graphein",
        }
    }
}

/// Overall calm status level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusColor {
    #[default]
    Green,
    Yellow,
    Red,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EmberTransport {
    /// Stateless zero-knowledge HTTPS relay (default: `https://ember.tirion.tools`,
    /// or any self-hosted `ember-relay` URL).
    Relay { base_url: String },
}

impl Default for EmberTransport {
    fn default() -> Self {
        Self::Relay {
            base_url: DEFAULT_RELAY_URL.to_string(),
        }
    }
}

/// Local sharing configuration kept on the device that publishes encrypted status embers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareConfig {
    #[serde(default)]
    pub app: EmberApp,
    pub device_id: String,
    pub device_name: String,
    pub helper_name: String,
    pub circle_key_b64: String,
    /// Local-only 256-bit write token sent as `X-Write-Token` to `ember-relay`.
    /// NEVER included in pairing codes.
    #[serde(default)]
    pub write_token_b64: String,
    pub transport: EmberTransport,
    pub next_seq: u64,
    #[serde(default)]
    pub last_published_unix_secs: Option<u64>,
    /// True only when migrated from a legacy `hearth-family-v1:` share config.
    #[serde(default)]
    pub legacy_hearth_v1: bool,
}

/// Helper-side configuration for one watched family device (strictly read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchedMember {
    #[serde(default)]
    pub app: EmberApp,
    pub device_id: String,
    pub device_name: String,
    pub circle_key_b64: String,
    pub transport: EmberTransport,
    #[serde(default = "default_offline_hours")]
    pub offline_after_hours: u64,
    #[serde(default)]
    pub last_seen_seq: u64,
    /// True when added via a legacy `hearth-family-v1:` pairing code.
    #[serde(default)]
    pub legacy_hearth_v1: bool,
}

fn default_offline_hours() -> u64 {
    DEFAULT_OFFLINE_AFTER_HOURS
}

/// Combined per-device configuration (can share its own status, watch family members, or both).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub sharing: Option<ShareConfig>,
    #[serde(default)]
    pub watched_members: Vec<WatchedMember>,
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

impl Default for FamilyConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            sharing: None,
            watched_members: Vec::new(),
        }
    }
}

/// Out-of-band pairing code payload (`ember-v1:<base64url>`).
/// Never carries `write_token_b64` so helpers remain cryptographically read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPayload {
    pub v: u32,
    #[serde(default)]
    pub app: EmberApp,
    pub device_id: String,
    pub device_name: String,
    pub circle_key_b64: String,
    pub transport: EmberTransport,
    /// Derived on decode (not serialized in new codes): true for legacy `hearth-family-v1:` codes.
    #[serde(skip)]
    pub legacy_hearth_v1: bool,
}

/// Strictly sanitized short alert summary — NEVER carries URLs, paths, IPs, emails, or message text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSummary {
    pub category: String,
    pub urgent: bool,
    pub title: String,
}

/// Plaintext payload encrypted end-to-end inside [`EncryptedEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusBeacon {
    pub schema_version: u32,
    #[serde(default)]
    pub app: EmberApp,
    #[serde(default, alias = "hearth_version")]
    pub app_version: String,
    pub device_id: String,
    pub device_name: String,
    pub os_family: String,
    pub seq: u64,
    pub published_unix_secs: u64,
    pub overall_color: StatusColor,
    pub overall_headline: String,
    #[serde(default, alias = "shield_active")]
    pub protection_active: bool,
    #[serde(default)]
    pub tamper_lock_active: bool,
    #[serde(default)]
    pub guardian_locked: bool,
    #[serde(default)]
    pub urgent_count: usize,
    #[serde(default)]
    pub warning_count: usize,
    #[serde(default)]
    pub alerts: Vec<AlertSummary>,
}

/// Opaque authenticated ciphertext stored on `ember-relay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub v: u32,
    pub mailbox_id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Read-only transparency notice displayed on a device that is sharing its status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharingNotice {
    pub active: bool,
    pub app: EmberApp,
    pub device_name: String,
    pub helper_name: String,
    pub transport_label: String,
    pub last_published_unix_secs: Option<u64>,
}

/// Decrypted & staleness-evaluated status card rendered in the helper's Family Status view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    pub app: EmberApp,
    pub device_id: String,
    pub device_name: String,
    pub status_color: StatusColor,
    pub status_label: String,
    pub headline: String,
    pub cold: bool,
    pub last_seen_unix_secs: Option<u64>,
    pub age_label: String,
    pub os_family: Option<String>,
    pub app_version: Option<String>,
    pub protection_active: bool,
    pub guardian_locked: bool,
    pub urgent_count: usize,
    pub warning_count: usize,
    pub alerts: Vec<AlertSummary>,
    pub error: Option<String>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validate a relay URL (HTTPS required; HTTP allowed strictly for loopback testing).
pub fn validate_relay_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid relay URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("relay URL must not contain embedded credentials".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "relay URL missing host".to_string())?
        .to_ascii_lowercase();
    match parsed.scheme() {
        "https" => Ok(trimmed.to_string()),
        "http"
            if host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]" =>
        {
            Ok(trimmed.to_string())
        }
        other => Err(format!(
            "relay URL must use https:// (refusing insecure scheme '{other}')"
        )),
    }
}

/// Build the validated relay endpoint URL `{base_url}/v1/box/{mailbox_id}`.
pub fn relay_box_url(transport: &EmberTransport, mailbox_id: &str) -> Result<String, String> {
    if mailbox_id.len() != 32
        || !mailbox_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("mailbox_id must be 32 lowercase hex characters".to_string());
    }
    let EmberTransport::Relay { base_url } = transport;
    let clean = validate_relay_url(base_url)?;
    Ok(format!("{clean}/v1/box/{mailbox_id}"))
}

pub fn transport_label(t: &EmberTransport) -> String {
    match t {
        EmberTransport::Relay { base_url } => format!("Encrypted relay ({base_url})"),
    }
}

fn looks_like_bare_domain_with_path(tok: &str) -> bool {
    let Some((host, rest)) = tok.split_once('/') else {
        return false;
    };
    if host.is_empty() || rest.is_empty() || !host.contains('.') {
        return false;
    }
    let host_no_port = host.split(':').next().unwrap_or(host);
    let mut parts = host_no_port.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(last) = parts.next_back() else {
        return false;
    };
    !first.is_empty()
        && last.len() >= 2
        && last.bytes().all(|b| b.is_ascii_alphabetic())
        && host_no_port
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Structurally sanitize any alert title or headline before it can leave a device.
/// Strips URLs, schemes, bare domain/paths, file paths, email addresses, raw IPv4/IPv6
/// addresses (including ip:port), and control chars; caps at 120 Unicode scalar values.
pub fn sanitize_title(raw: &str) -> String {
    let mut cleaned_tokens = Vec::new();
    for tok in raw.split_whitespace() {
        let low = tok.to_ascii_lowercase();
        let trimmed = tok.trim_matches(|c: char| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | '"' | '\''
            )
        });
        let trimmed_low = trimmed.to_ascii_lowercase();
        if low.contains("http://")
            || low.contains("https://")
            || low.contains("file://")
            || low.contains("ftp://")
            || low.contains("ssh://")
            || low.contains("smb://")
            || low.contains("mailto:")
            || trimmed_low.starts_with("tel:")
            || trimmed_low.starts_with("data:")
            || trimmed_low.starts_with("javascript:")
            || trimmed.starts_with('/')
            || trimmed.starts_with("~/")
            || (trimmed.len() >= 3
                && trimmed.as_bytes()[1] == b':'
                && (trimmed.as_bytes()[2] == b'\\' || trimmed.as_bytes()[2] == b'/'))
            || trimmed.contains('\\')
            || (trimmed.contains('@') && trimmed.contains('.'))
            || trimmed.parse::<Ipv4Addr>().is_ok()
            || trimmed.parse::<Ipv6Addr>().is_ok()
            || trimmed.parse::<SocketAddr>().is_ok()
            || looks_like_bare_domain_with_path(trimmed)
        {
            continue;
        }
        cleaned_tokens.push(tok);
    }
    let joined = cleaned_tokens.join(" ");
    let compact: String = joined
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    if compact.trim().is_empty() {
        "Security alert needs review".to_string()
    } else {
        compact.trim().to_string()
    }
}

/// Generate a fresh random 128-bit `device_id`, 256-bit `circle_key`, and 256-bit `write_token`.
pub fn generate_share_credentials(
    app: EmberApp,
    device_name: &str,
    helper_name: &str,
    transport: EmberTransport,
) -> Result<ShareConfig, String> {
    let EmberTransport::Relay { ref base_url } = transport;
    let _ = validate_relay_url(base_url)?;
    let clean_name = device_name.trim();
    if clean_name.is_empty() || clean_name.len() > 64 {
        return Err("device name must be 1 to 64 characters".to_string());
    }
    let clean_helper = helper_name.trim();
    if clean_helper.is_empty() || clean_helper.len() > 64 {
        return Err("helper name must be 1 to 64 characters".to_string());
    }

    let mut id_bytes = [0u8; 16];
    let mut key_bytes = [0u8; 32];
    let mut write_bytes = [0u8; 32];
    getrandom::getrandom(&mut id_bytes)
        .map_err(|e| format!("OS CSPRNG failed generating device ID: {e}"))?;
    getrandom::getrandom(&mut key_bytes)
        .map_err(|e| format!("OS CSPRNG failed generating circle key: {e}"))?;
    getrandom::getrandom(&mut write_bytes)
        .map_err(|e| format!("OS CSPRNG failed generating write token: {e}"))?;

    Ok(ShareConfig {
        app,
        device_id: hex::encode(id_bytes),
        device_name: clean_name.to_string(),
        helper_name: clean_helper.to_string(),
        circle_key_b64: B64URL.encode(key_bytes),
        write_token_b64: B64URL.encode(write_bytes),
        transport,
        next_seq: 1,
        last_published_unix_secs: None,
        legacy_hearth_v1: false,
    })
}

/// Encode a sharing device's credentials into a read-only out-of-band pairing code (`ember-v1:...`).
pub fn encode_pairing_code(share: &ShareConfig) -> Result<String, String> {
    let payload = PairingPayload {
        v: SCHEMA_VERSION,
        app: share.app,
        device_id: share.device_id.clone(),
        device_name: share.device_name.clone(),
        circle_key_b64: share.circle_key_b64.clone(),
        transport: share.transport.clone(),
        legacy_hearth_v1: share.legacy_hearth_v1,
    };
    let (prefix, version) = if share.legacy_hearth_v1 {
        (LEGACY_HEARTH_PAIRING_PREFIX, LEGACY_HEARTH_SCHEMA_VERSION)
    } else {
        (PAIRING_CODE_PREFIX, SCHEMA_VERSION)
    };
    let wire = PairingPayload {
        v: version,
        ..payload
    };
    let json = serde_json::to_string(&wire).map_err(|e| e.to_string())?;
    let b64 = B64URL.encode(json.as_bytes());
    Ok(format!("{prefix}{b64}"))
}

/// Decode an `ember-v1:...` (or legacy `hearth-family-v1:...`) pairing code.
pub fn decode_pairing_code(code: &str) -> Result<PairingPayload, String> {
    let trimmed = code.trim();
    let (b64, legacy) = if let Some(rest) = trimmed.strip_prefix(PAIRING_CODE_PREFIX) {
        (rest, false)
    } else if let Some(rest) = trimmed.strip_prefix(LEGACY_HEARTH_PAIRING_PREFIX) {
        (rest, true)
    } else {
        return Err(format!(
            "pairing code must start with '{PAIRING_CODE_PREFIX}' or '{LEGACY_HEARTH_PAIRING_PREFIX}'"
        ));
    };

    let raw = B64URL
        .decode(b64)
        .map_err(|e| format!("invalid pairing code base64: {e}"))?;
    if raw.len() > 4096 {
        return Err("pairing code exceeds maximum allowed size".to_string());
    }
    let mut payload: PairingPayload =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid pairing code JSON: {e}"))?;
    let expected_v = if legacy {
        LEGACY_HEARTH_SCHEMA_VERSION
    } else {
        SCHEMA_VERSION
    };
    if payload.v != expected_v {
        return Err(format!("unsupported pairing code version {}", payload.v));
    }
    if legacy {
        payload.app = EmberApp::Hearth;
    }
    payload.legacy_hearth_v1 = legacy;

    let _ = decode_circle_key(&payload.circle_key_b64)?;
    let EmberTransport::Relay { ref base_url } = payload.transport;
    let _ = validate_relay_url(base_url)?;
    if payload.device_id.is_empty() || payload.device_id.len() > 64 {
        return Err("invalid device_id in pairing code".to_string());
    }
    if payload.device_name.trim().is_empty() || payload.device_name.len() > 64 {
        return Err("invalid device_name in pairing code".to_string());
    }
    Ok(payload)
}

/// Convert a decoded [`PairingPayload`] into a [`WatchedMember`] with default offline threshold.
pub fn watched_member_from_pairing(
    payload: PairingPayload,
    offline_after_hours: u64,
) -> WatchedMember {
    WatchedMember {
        app: payload.app,
        device_id: payload.device_id,
        device_name: payload.device_name,
        circle_key_b64: payload.circle_key_b64,
        transport: payload.transport,
        offline_after_hours: offline_after_hours.max(1),
        last_seen_seq: 0,
        legacy_hearth_v1: payload.legacy_hearth_v1,
    }
}

fn decode_circle_key(b64: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let raw = B64URL
        .decode(b64.trim())
        .map_err(|e| format!("invalid circle key base64: {e}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| "circle key must be exactly 32 bytes".to_string())?;
    Ok(Zeroizing::new(arr))
}

fn hmac_sha256(key: &[u8; 32], prefix: &[u8], device_id: &str) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(prefix);
    mac.update(device_id.as_bytes());
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// Derive the anonymous 32-hex relay mailbox identifier for `(circle_key, device_id)`.
pub fn derive_mailbox_id(
    circle_key_b64: &str,
    device_id: &str,
    legacy_hearth_v1: bool,
) -> Result<String, String> {
    let ck = decode_circle_key(circle_key_b64)?;
    let prefix: &[u8] = if legacy_hearth_v1 {
        b"hearth-family-mailbox-v1:"
    } else {
        b"ember-mailbox-v1:"
    };
    let tag = hmac_sha256(&ck, prefix, device_id);
    Ok(hex::encode(&tag[..16]))
}

/// Derive the read-only doorbell push auth token (`X-Push-Token`) from `(circle_key, device_id)`.
/// Both the sharing device and paired helpers (who hold `circle_key`) can derive this token,
/// while unauthenticated third parties cannot register or evict push subscriptions on the relay.
pub fn derive_push_token(circle_key_b64: &str, device_id: &str) -> Result<String, String> {
    let ck = decode_circle_key(circle_key_b64)?;
    let tag = hmac_sha256(&ck, b"ember-push-v1:", device_id);
    Ok(B64URL.encode(*tag))
}

/// Derive the 64-hex SHA-256 hash (`X-Push-Hash`) of the doorbell push token, sent by the
/// sharing device on `PUT /v1/box/<mailbox_id>` so `ember-relay` can authenticate helper
/// `POST/DELETE /v1/push/<mailbox_id>` calls without ever seeing `circle_key`.
pub fn derive_push_token_hash(circle_key_b64: &str, device_id: &str) -> Result<String, String> {
    let tok = Zeroizing::new(derive_push_token(circle_key_b64, device_id)?);
    let mut hasher = Sha256::new();
    hasher.update(tok.as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

fn derive_aead_cipher(circle_key: &[u8; 32], device_id: &str, legacy_hearth_v1: bool) -> Aes256Gcm {
    let prefix: &[u8] = if legacy_hearth_v1 {
        b"hearth-family-aead-v1:"
    } else {
        b"ember-aead-v1:"
    };
    let derived = hmac_sha256(circle_key, prefix, device_id);
    let key = Key::<Aes256Gcm>::from_slice(&*derived);
    Aes256Gcm::new(key)
}

fn beacon_aad(mailbox_id: &str, device_id: &str, legacy_hearth_v1: bool) -> Vec<u8> {
    if legacy_hearth_v1 {
        format!("hearth-family-beacon-v{LEGACY_HEARTH_SCHEMA_VERSION}:{mailbox_id}:{device_id}")
            .into_bytes()
    } else {
        format!("ember-beacon-v{SCHEMA_VERSION}:{mailbox_id}:{device_id}").into_bytes()
    }
}

/// Encrypt a sanitized [`StatusBeacon`] into an opaque authenticated `AES-256-GCM` envelope.
pub fn encrypt_beacon(
    beacon: &StatusBeacon,
    circle_key_b64: &str,
    legacy_hearth_v1: bool,
) -> Result<EncryptedEnvelope, String> {
    let ck = decode_circle_key(circle_key_b64)?;
    let mailbox_id = derive_mailbox_id(circle_key_b64, &beacon.device_id, legacy_hearth_v1)?;
    let cipher = derive_aead_cipher(&ck, &beacon.device_id, legacy_hearth_v1);

    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes)
        .map_err(|e| format!("OS CSPRNG failed generating AES-GCM nonce: {e}"))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = serde_json::to_vec(beacon).map_err(|e| e.to_string())?;
    if plaintext.len() > MAX_BEACON_CIPHERTEXT_BYTES - 128 {
        return Err("beacon payload exceeds maximum allowed size".to_string());
    }
    let aad = beacon_aad(&mailbox_id, &beacon.device_id, legacy_hearth_v1);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    Ok(EncryptedEnvelope {
        v: ENVELOPE_VERSION,
        mailbox_id,
        nonce_b64: B64URL.encode(nonce_bytes),
        ciphertext_b64: B64URL.encode(&ct),
    })
}

/// Decrypt and authenticate an [`EncryptedEnvelope`], enforcing mailbox/device binding and
/// anti-replay `min_seq` verification.
pub fn decrypt_beacon(
    env: &EncryptedEnvelope,
    circle_key_b64: &str,
    expected_device_id: &str,
    min_seq: u64,
    legacy_hearth_v1: bool,
) -> Result<StatusBeacon, String> {
    if env.v != ENVELOPE_VERSION {
        return Err(format!("unsupported beacon envelope version {}", env.v));
    }
    let ck = decode_circle_key(circle_key_b64)?;
    let expected_mailbox = derive_mailbox_id(circle_key_b64, expected_device_id, legacy_hearth_v1)?;
    if env.mailbox_id != expected_mailbox {
        return Err("beacon mailbox_id does not match expected family device".to_string());
    }

    let nonce_raw = B64URL
        .decode(env.nonce_b64.trim())
        .map_err(|e| format!("invalid beacon nonce base64: {e}"))?;
    let nonce_arr: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| "beacon nonce must be 12 bytes".to_string())?;
    let ct = B64URL
        .decode(env.ciphertext_b64.trim())
        .map_err(|e| format!("invalid beacon ciphertext base64: {e}"))?;
    if ct.len() > MAX_BEACON_CIPHERTEXT_BYTES {
        return Err("beacon ciphertext exceeds maximum allowed size".to_string());
    }

    let cipher = derive_aead_cipher(&ck, expected_device_id, legacy_hearth_v1);
    let aad = beacon_aad(&expected_mailbox, expected_device_id, legacy_hearth_v1);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_arr),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| {
            "beacon authentication failed (wrong key or tampered ciphertext)".to_string()
        })?;

    let beacon: StatusBeacon =
        serde_json::from_slice(&plaintext).map_err(|e| format!("invalid beacon JSON: {e}"))?;
    if beacon.device_id != expected_device_id {
        return Err("beacon device_id mismatch".to_string());
    }
    if beacon.seq < min_seq {
        return Err(format!(
            "replayed or rolled-back beacon rejected (seq {} < last seen {})",
            beacon.seq, min_seq
        ));
    }
    Ok(beacon)
}

/// Evaluate a watched member from a fetched envelope (or fetch error / missing 404) into a calm
/// [`MemberView`]. Updates `member.last_seen_seq` on valid newer beacons.
pub fn evaluate_member(
    member: &mut WatchedMember,
    fetched: Result<Option<&EncryptedEnvelope>, &str>,
    now_secs: u64,
) -> MemberView {
    match fetched {
        Ok(None) => {
            if member.last_seen_seq > 0 {
                MemberView {
                    app: member.app,
                    device_id: member.device_id.clone(),
                    device_name: member.device_name.clone(),
                    status_color: StatusColor::Yellow,
                    status_label: "Gone cold".to_string(),
                    headline: format!(
                        "No recent check-in (relay slot empty or expired). Check if {} stopped or sharing was turned off.",
                        member.app.label()
                    ),
                    cold: true,
                    last_seen_unix_secs: None,
                    age_label: "Expired / missing".to_string(),
                    os_family: None,
                    app_version: None,
                    protection_active: false,
                    guardian_locked: false,
                    urgent_count: 0,
                    warning_count: 0,
                    alerts: Vec::new(),
                    error: None,
                }
            } else {
                MemberView {
                    app: member.app,
                    device_id: member.device_id.clone(),
                    device_name: member.device_name.clone(),
                    status_color: StatusColor::Yellow,
                    status_label: "Waiting".to_string(),
                    headline: "Waiting for first encrypted check-in from this device".to_string(),
                    cold: true,
                    last_seen_unix_secs: None,
                    age_label: "Not yet checked in".to_string(),
                    os_family: None,
                    app_version: None,
                    protection_active: false,
                    guardian_locked: false,
                    urgent_count: 0,
                    warning_count: 0,
                    alerts: Vec::new(),
                    error: None,
                }
            }
        }
        Err(err) => MemberView {
            app: member.app,
            device_id: member.device_id.clone(),
            device_name: member.device_name.clone(),
            status_color: StatusColor::Yellow,
            status_label: "Unreachable".to_string(),
            headline: "Could not check status right now".to_string(),
            cold: true,
            last_seen_unix_secs: None,
            age_label: "Check connection".to_string(),
            os_family: None,
            app_version: None,
            protection_active: false,
            guardian_locked: false,
            urgent_count: 0,
            warning_count: 0,
            alerts: Vec::new(),
            error: Some(err.to_string()),
        },
        Ok(Some(env)) => match decrypt_beacon(
            env,
            &member.circle_key_b64,
            &member.device_id,
            member.last_seen_seq,
            member.legacy_hearth_v1,
        ) {
            Err(e) => MemberView {
                app: member.app,
                device_id: member.device_id.clone(),
                device_name: member.device_name.clone(),
                status_color: StatusColor::Red,
                status_label: "Tamper warning".to_string(),
                headline: "Status check failed cryptographic verification".to_string(),
                cold: true,
                last_seen_unix_secs: None,
                age_label: "Verification failed".to_string(),
                os_family: None,
                app_version: None,
                protection_active: false,
                guardian_locked: false,
                urgent_count: 0,
                warning_count: 0,
                alerts: Vec::new(),
                error: Some(e),
            },
            Ok(beacon) => {
                if beacon.published_unix_secs > now_secs.saturating_add(MAX_FUTURE_SKEW_SECS) {
                    return MemberView {
                        app: member.app,
                        device_id: member.device_id.clone(),
                        device_name: member.device_name.clone(),
                        status_color: StatusColor::Red,
                        status_label: "Tamper warning".to_string(),
                        headline: "Status check failed timestamp verification".to_string(),
                        cold: true,
                        last_seen_unix_secs: None,
                        age_label: "Clock mismatch".to_string(),
                        os_family: None,
                        app_version: None,
                        protection_active: false,
                        guardian_locked: false,
                        urgent_count: 0,
                        warning_count: 0,
                        alerts: Vec::new(),
                        error: Some("beacon timestamp is too far in the future".to_string()),
                    };
                }
                if beacon.seq > member.last_seen_seq {
                    member.last_seen_seq = beacon.seq;
                }
                member.app = beacon.app;
                let age_secs = now_secs.saturating_sub(beacon.published_unix_secs);
                let threshold_secs = member.offline_after_hours.max(1) * 3600;
                let cold = age_secs > threshold_secs;
                let age_label = format_age_label(age_secs);

                let (status_color, status_label, headline) = if cold {
                    (
                        if beacon.overall_color == StatusColor::Red {
                            StatusColor::Red
                        } else {
                            StatusColor::Yellow
                        },
                        "Gone cold".to_string(),
                        format!(
                            "No check-in for {age_label}. Check if the computer is off or if {} stopped.",
                            beacon.app.label()
                        ),
                    )
                } else {
                    let label = match beacon.overall_color {
                        StatusColor::Green => "Protected".to_string(),
                        StatusColor::Yellow => "Needs look".to_string(),
                        StatusColor::Red => "Needs attention".to_string(),
                    };
                    (beacon.overall_color, label, beacon.overall_headline.clone())
                };

                MemberView {
                    app: beacon.app,
                    device_id: member.device_id.clone(),
                    device_name: member.device_name.clone(),
                    status_color,
                    status_label,
                    headline,
                    cold,
                    last_seen_unix_secs: Some(beacon.published_unix_secs),
                    age_label,
                    os_family: Some(beacon.os_family),
                    app_version: Some(beacon.app_version),
                    protection_active: beacon.protection_active,
                    guardian_locked: beacon.guardian_locked,
                    urgent_count: beacon.urgent_count,
                    warning_count: beacon.warning_count,
                    alerts: beacon.alerts,
                    error: None,
                }
            }
        },
    }
}

pub fn format_age_label(age_secs: u64) -> String {
    if age_secs < 60 {
        "Just now".to_string()
    } else if age_secs < 3600 {
        format!("{} min ago", age_secs / 60)
    } else if age_secs < 86_400 {
        let hrs = age_secs / 3600;
        if hrs == 1 {
            "1 hour ago".to_string()
        } else {
            format!("{hrs} hours ago")
        }
    } else {
        let days = age_secs / 86_400;
        if days == 1 {
            "1 day ago".to_string()
        } else {
            format!("{days} days ago")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_title_strips_urls_paths_ips_and_emails() {
        let raw = "Blocked stealer from https://evil.example/steal and evil-bank.com/verify touching /home/mom/.ssh/id_rsa and C:\\Users\\Mom\\doc.txt and 192.168.1.50 and 10.0.0.5:8080 and tel:+15551234567 for mom@example.com";
        let clean = sanitize_title(raw);
        assert!(!clean.contains("https://"));
        assert!(!clean.contains("evil-bank.com"));
        assert!(!clean.contains("/home/mom"));
        assert!(!clean.contains("C:\\Users"));
        assert!(!clean.contains("192.168.1.50"));
        assert!(!clean.contains("10.0.0.5:8080"));
        assert!(!clean.contains("5551234567"));
        assert!(!clean.contains("mom@example.com"));
        assert!(clean.contains("Blocked stealer"));
    }

    #[test]
    fn future_timestamp_rejected_and_404_after_checkin_goes_cold_and_push_token() {
        let share = generate_share_credentials(
            EmberApp::Graphein,
            "Mom's Laptop",
            "Sarah",
            EmberTransport::default(),
        )
        .unwrap();
        let tok = derive_push_token(&share.circle_key_b64, &share.device_id).unwrap();
        let hash = derive_push_token_hash(&share.circle_key_b64, &share.device_id).unwrap();
        assert_eq!(hash.len(), 64);
        assert_ne!(tok, share.write_token_b64);

        let code = encode_pairing_code(&share).unwrap();
        let mut member = watched_member_from_pairing(decode_pairing_code(&code).unwrap(), 24);

        // Before first check-in: 404 -> "Waiting"
        let v0 = evaluate_member(&mut member, Ok(None), 1_800_000_000);
        assert_eq!(v0.status_label, "Waiting");

        // Future-dated beacon (+1 year) must be rejected so "Gone cold" cannot be bypassed
        let future_beacon = StatusBeacon {
            schema_version: SCHEMA_VERSION,
            app: EmberApp::Graphein,
            app_version: "0.6.2".to_string(),
            device_id: share.device_id.clone(),
            device_name: share.device_name.clone(),
            os_family: "linux".to_string(),
            seq: 1,
            published_unix_secs: 1_800_000_000 + 365 * 86_400,
            overall_color: StatusColor::Green,
            overall_headline: "All quiet".to_string(),
            protection_active: true,
            tamper_lock_active: false,
            guardian_locked: false,
            urgent_count: 0,
            warning_count: 0,
            alerts: Vec::new(),
        };
        let fenv = encrypt_beacon(&future_beacon, &share.circle_key_b64, false).unwrap();
        let v_future = evaluate_member(&mut member, Ok(Some(&fenv)), 1_800_000_000);
        assert_eq!(v_future.status_color, StatusColor::Red);
        assert_eq!(v_future.status_label, "Tamper warning");
        assert_eq!(member.last_seen_seq, 0);

        // Valid beacon advances last_seen_seq -> subsequent 404 reports "Gone cold"
        let ok_beacon = StatusBeacon {
            published_unix_secs: 1_800_000_000,
            ..future_beacon
        };
        let oenv = encrypt_beacon(&ok_beacon, &share.circle_key_b64, false).unwrap();
        let v_ok = evaluate_member(&mut member, Ok(Some(&oenv)), 1_800_000_010);
        assert_eq!(v_ok.status_label, "Protected");
        assert_eq!(member.last_seen_seq, 1);

        let v_404 = evaluate_member(&mut member, Ok(None), 1_800_000_100);
        assert_eq!(v_404.status_label, "Gone cold");
        assert!(v_404.cold);
    }

    #[test]
    fn pairing_encrypt_decrypt_anti_replay_and_cross_app() {
        let share = generate_share_credentials(
            EmberApp::Graphein,
            "Mom's Laptop",
            "Arun",
            EmberTransport::default(),
        )
        .unwrap();
        assert!(!share.write_token_b64.is_empty());

        let code = encode_pairing_code(&share).unwrap();
        assert!(code.starts_with(PAIRING_CODE_PREFIX));
        assert!(!code.contains(&share.write_token_b64));

        let decoded = decode_pairing_code(&code).unwrap();
        assert_eq!(decoded.app, EmberApp::Graphein);
        assert_eq!(decoded.device_name, "Mom's Laptop");
        assert!(!decoded.legacy_hearth_v1);

        let beacon = StatusBeacon {
            schema_version: SCHEMA_VERSION,
            app: EmberApp::Graphein,
            app_version: "0.6.2".to_string(),
            device_id: share.device_id.clone(),
            device_name: share.device_name.clone(),
            os_family: "windows".to_string(),
            seq: 2,
            published_unix_secs: 1_800_000_000,
            overall_color: StatusColor::Green,
            overall_headline: "Email protection is active".to_string(),
            protection_active: true,
            tamper_lock_active: true,
            guardian_locked: false,
            urgent_count: 0,
            warning_count: 0,
            alerts: Vec::new(),
        };

        let env = encrypt_beacon(&beacon, &share.circle_key_b64, false).unwrap();
        let mut member = watched_member_from_pairing(decoded, 24);

        let view = evaluate_member(&mut member, Ok(Some(&env)), 1_800_000_120);
        assert_eq!(view.app, EmberApp::Graphein);
        assert_eq!(view.status_color, StatusColor::Green);
        assert_eq!(view.status_label, "Protected");
        assert!(!view.cold);
        assert_eq!(member.last_seen_seq, 2);

        // Gone cold after 25 hours
        let cold_view = evaluate_member(&mut member, Ok(Some(&env)), 1_800_000_000 + 25 * 3600);
        assert!(cold_view.cold);
        assert_eq!(cold_view.status_label, "Gone cold");
        assert!(cold_view.headline.contains("Graphein"));

        // Replay older seq=1 rejected
        let old = StatusBeacon { seq: 1, ..beacon };
        let old_env = encrypt_beacon(&old, &share.circle_key_b64, false).unwrap();
        let replay = evaluate_member(&mut member, Ok(Some(&old_env)), 1_800_000_200);
        assert_eq!(replay.status_color, StatusColor::Red);
        assert_eq!(replay.status_label, "Tamper warning");
    }

    #[test]
    fn legacy_hearth_v1_pairing_and_beacon_compat() {
        let mut share = generate_share_credentials(
            EmberApp::Hearth,
            "Dad's PC",
            "Arun",
            EmberTransport::default(),
        )
        .unwrap();
        share.legacy_hearth_v1 = true;

        let code = encode_pairing_code(&share).unwrap();
        assert!(code.starts_with(LEGACY_HEARTH_PAIRING_PREFIX));
        let decoded = decode_pairing_code(&code).unwrap();
        assert!(decoded.legacy_hearth_v1);
        assert_eq!(decoded.app, EmberApp::Hearth);

        // Legacy Hearth v1 JSON uses `hearth_version` and `shield_active`.
        let legacy_json = serde_json::json!({
            "schema_version": 1,
            "device_id": share.device_id,
            "device_name": "Dad's PC",
            "os_family": "linux",
            "hearth_version": "0.1.0",
            "seq": 1,
            "published_unix_secs": 1_800_000_000u64,
            "overall_color": "green",
            "overall_headline": "All protections active",
            "shield_active": true,
            "tamper_lock_active": true,
            "guardian_locked": false,
            "urgent_count": 0,
            "warning_count": 0,
            "alerts": []
        });
        let beacon: StatusBeacon = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(beacon.app, EmberApp::Hearth);
        assert_eq!(beacon.app_version, "0.1.0");
        assert!(beacon.protection_active);

        let env = encrypt_beacon(&beacon, &share.circle_key_b64, true).unwrap();
        let dec = decrypt_beacon(&env, &share.circle_key_b64, &share.device_id, 1, true).unwrap();
        assert_eq!(dec.app_version, "0.1.0");
    }

    #[test]
    fn relay_url_validation_enforces_https() {
        assert!(validate_relay_url(DEFAULT_RELAY_URL).is_ok());
        assert!(validate_relay_url("http://127.0.0.1:8787").is_ok());
        assert!(validate_relay_url("http://example.com").is_err());
        assert!(validate_relay_url("https://user:pass@ember.tirion.tools").is_err());
    }
}
