use std::collections::HashMap;
use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use ureq::{Agent, Error as UreqError};

mod messages;
mod offline;

pub use messages::{AppMessage, MessageCallback};
pub use offline::{
    format_activation_request, parse_iso8601_ms, parse_license_file, verify_license_file,
    ActivationRequestOptions, OfflineHwidPolicy, OfflineLicense, OfflineLicenseError,
    ParsedLicenseFile, VerifyLicenseFileOptions, OFFLINE_LICENSE_FILE_VERSION,
};

const DEFAULT_API_BASE_URL: &str = "https://auth.authforge.cc";
/// Sent on every API request so the server can tell SDK builds apart.
const SDK_HEADER_NAME: &str = "X-AuthForge-SDK";
// Derived from Cargo.toml so a version bump cannot leave this behind.
const SDK_HEADER_VALUE: &str = concat!("authforge-rust/", env!("CARGO_PKG_VERSION"));
const NONCE_BYTES: usize = 16;

/// Thread-safe hook for logging or metrics when the SDK surfaces a failure string.
pub type FailureCallback = dyn Fn(&str) + Send + Sync;

/// Receives background check failures as the typed error; see
/// [`AuthForgeConfig::on_heartbeat_failure`].
pub type HeartbeatFailureCallback = dyn Fn(&AuthForgeError) + Send + Sync;

#[derive(Debug, Clone)]
#[deprecated(
    note = "use online_heartbeat: true for online check-ins; the default is the grace period behavior"
)]
pub enum HeartbeatMode {
    Local,
    Server,
}

pub struct AuthForgeConfig {
    pub app_id: String,
    /// Application secret. Optional: needed only while the app requires its
    /// app secret (the app's Settings, General, "App secret requirement" in
    /// the dashboard); such an app answers a request without it
    /// `app_secret_required`. Leave it empty (the default) for an app that
    /// does not require it, and the client sends no secret on `login`,
    /// `validate_license`, a renewal, `self_ban` and `activate_offline`; the
    /// build then contains nothing secret. Also leave it empty for
    /// offline-only clients (`login_from_file`). A value that is empty or
    /// only whitespace counts as no secret. When set, it is sent as before.
    pub app_secret: String,
    /// Trusted Ed25519 public key in base64. Use `public_keys` instead for
    /// rotation set support; `public_key` remains for the single-key
    /// historical contract and is merged into the trust list at construction.
    pub public_key: String,
    /// Optional rotation set. When non-empty its entries are merged ahead of
    /// `public_key` so the SDK trusts both the previous and the current
    /// server-side key during a cutover. A signature that matches *any*
    /// entry verifies successfully.
    pub public_keys: Vec<String>,
    /// Deprecated policy selector kept for compatibility. Prefer
    /// [`Self::online_heartbeat`]. `HeartbeatMode::Server` still maps to
    /// online check-ins at construction; `HeartbeatMode::Local` matches the
    /// default grace period behavior.
    #[deprecated(
        note = "use online_heartbeat: true for online check-ins; the default is the grace period behavior"
    )]
    #[allow(deprecated)]
    pub heartbeat_mode: HeartbeatMode,
    /// Opt into online check-ins: periodic `POST /auth/heartbeat` calls, so a
    /// revocation, an expiry or a device reset takes effect at the next
    /// check-in. When `false` (the default), the client runs through the
    /// grace period instead: it keeps running on the signed session without
    /// contacting AuthForge until the session nears its end (see
    /// [`Self::auto_renew`]).
    pub online_heartbeat: bool,
    /// Keep the session going past its lifetime (on by default). In the
    /// default mode the SDK checks in once (`POST /auth/heartbeat`, priced as
    /// a check-in) when a fifth of the session, or two `heartbeat_interval`s,
    /// is left, and asks for a new session (`POST /auth/renew`, 1 credit, as
    /// a login) when the session has run out (a long sleep, offline near the
    /// end) or a check-in is answered `session_expired`. With online
    /// check-ins a check-in answered `session_expired` renews the same way.
    /// A renewal never takes a new seat. `false` keeps the 2.0.1 behaviour:
    /// the session ends with `SessionExpired` at the end of its lifetime.
    pub auto_renew: bool,
    /// Seconds between background checks (minimum `10`, `0` means `900`).
    /// At half the session TTL or more, sessions may lapse between checks
    /// and the SDK warns once on stderr.
    pub heartbeat_interval: u64,
    /// `https://auth.authforge.cc` by default. A plain `http://` URL is
    /// accepted only for this machine (`localhost`, `127.0.0.1`, `[::1]`),
    /// for tests against a local server; for any other host every request
    /// fails with the code `insecure_api_base_url` (definitive) without
    /// being sent, since the app secret and session tokens would cross the
    /// network in clear text.
    pub api_base_url: String,
    pub on_failure: Option<Box<FailureCallback>>,
    /// When set, receives background check failures instead of `on_failure`,
    /// as the [`AuthForgeError`] itself: use [`AuthForgeError::code`] and
    /// [`AuthForgeError::is_transient`]. Fatal failures have already cleared
    /// the session when it runs; transient ones keep checking in. It runs on
    /// the heartbeat thread with no SDK lock held, so it may call
    /// [`AuthForgeClient::logout`], [`AuthForgeClient::is_authenticated`] or
    /// drop the client. With neither callback set, a transient failure prints
    /// a one-line warning to stderr and a fatal one clears the session
    /// silently.
    pub on_heartbeat_failure: Option<Box<HeartbeatFailureCallback>>,
    pub request_timeout: u64,
    /// HTTP timeout in seconds for the background requests (`/auth/heartbeat`
    /// and `/auth/renew`). Use a value smaller than [`Self::request_timeout`]
    /// so a stuck background request is given up sooner than a login. `None`
    /// or `0` resolves to **8** seconds at runtime.
    pub heartbeat_request_timeout: Option<u64>,
    /// Requested grace period duration (seconds), forwarded to `/auth/validate`
    /// as the session token lifetime. This controls how long the app keeps
    /// running on the signed session without contacting AuthForge. `None`
    /// means "use the server default" (24h today). Server clamps to
    /// `[3600, 604800]` (1h to 7d); out-of-range values are silently clamped.
    pub session_ttl_seconds: Option<u64>,
    pub hwid_override: Option<String>,
}

impl Default for AuthForgeConfig {
    #[allow(deprecated)]
    fn default() -> Self {
        Self {
            app_id: String::new(),
            app_secret: String::new(),
            public_key: String::new(),
            public_keys: Vec::new(),
            heartbeat_mode: HeartbeatMode::Local,
            online_heartbeat: false,
            auto_renew: true,
            heartbeat_interval: 900,
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            on_failure: None,
            on_heartbeat_failure: None,
            request_timeout: 15,
            heartbeat_request_timeout: None,
            session_ttl_seconds: None,
            hwid_override: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoginResult {
    pub session_token: String,
    pub expires_in: u64,
    pub session_expires_at: Option<String>,
    pub license_expires_at: Option<String>,
    pub max_hwid_slots: Option<u64>,
    pub hwid_count: Option<u64>,
    pub license_label: Option<String>,
    pub app_variables: Option<HashMap<String, Value>>,
    pub license_variables: Option<HashMap<String, Value>>,
    pub request_id: String,
}

#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum AuthForgeError {
    InvalidApp,
    /// `app_secret_required`: the app requires its app secret and the
    /// request sent none. Definitive: retrying cannot help until the client
    /// is given the secret ([`AuthForgeConfig::app_secret`]) or the app's
    /// owner stops requiring it in the dashboard (the app's Settings,
    /// General, "App secret requirement"). [`Self::code`] is
    /// `"app_secret_required"`; the `Display` form is the code followed by
    /// what to change.
    AppSecretRequired,
    InvalidKey,
    Expired,
    Revoked,
    HwidMismatch,
    NoCredits,
    AppBurnCapReached,
    Blocked,
    /// `rate_limited` without an explanation (an older server, or an
    /// explanation with no valid field). A server that says which limit was
    /// hit answers with [`Self::RateLimitedWithDetail`] instead: to handle a
    /// rate limit, compare `err.code()` with `"rate_limited"` or match both
    /// variants.
    RateLimited,
    /// `rate_limited` with the server's explanation: which limit was hit
    /// and when its one-minute window ends. The string is the whole message
    /// (the `Display` form), for example `rate_limited: this license was
    /// checked more than 20 times in the last minute; retry in 37 seconds`.
    /// [`Self::code`] is `"rate_limited"` and the failure is transient, as
    /// for [`Self::RateLimited`]. The explanation is not signed: show it,
    /// decide nothing from it. The SDK does not wait on it either: its
    /// retries (after 2 s, then 5 s) are the same with and without it.
    RateLimitedWithDetail(String),
    ReplayDetected,
    AppDisabled,
    SessionExpired,
    RevokeRequiresSession,
    BadRequest,
    MalformedRequest,
    SystemError,
    /// The response was not signed by a trusted key, or it was signed for a
    /// different HWID or license key than this client sent.
    SignatureMismatch,
    /// `kill_switch`: the app's owner switched the app off for its users (the
    /// kill switch in the dashboard). The value is the text the owner wrote
    /// for them, plain text of up to 200 characters, or `None` when there is
    /// none; [`Self::kill_switch_message`] reads it. Definitive: a login, a
    /// validate-only call, a renewal, a check-in and `activate_offline` fail
    /// with it while the switch is on, and a session ends. The SDK does not
    /// end the process.
    ///
    /// The SDK builds this variant only from a refusal that the server
    /// signed for this app, license, device and request. An answer that
    /// carries the code without a valid signature is the transient
    /// `unexpected_response` and ends no session.
    KillSwitch(Option<String>),
    /// `signed_out`: "sign out everywhere" on the license ended the sessions
    /// issued before it; this one was refused at its check-in or renewal.
    /// Definitive for the session; the license is still active and a new
    /// [`AuthForgeClient::login`] works. Like [`Self::KillSwitch`], only
    /// from a refusal the server signed for this request.
    SignedOut,
    NetworkError(String),
    Other(String),
}

impl AuthForgeError {
    /// Machine-readable code: the server's error code (`"revoked"`,
    /// `"hwid_mismatch"`, ...; the `offline_activation_*` codes and unknown
    /// codes arrive as `Other(code)`) or an SDK code
    /// (`"network_error"`, `"timeout"`, `"http_error_502"`,
    /// `"unexpected_response"`, `"offline_file_rejected"`, ...). Always the
    /// bare code: for [`Self::AppSecretRequired`] it is
    /// `"app_secret_required"`, and only the `Display` form carries the
    /// longer message. [`Self::KillSwitch`] is `"kill_switch"` with and
    /// without a message, and [`Self::SignedOut`] is `"signed_out"`.
    pub fn code(&self) -> &str {
        match self {
            Self::InvalidApp => "invalid_app",
            Self::AppSecretRequired => "app_secret_required",
            Self::InvalidKey => "invalid_key",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::HwidMismatch => "hwid_mismatch",
            Self::NoCredits => "no_credits",
            Self::AppBurnCapReached => "app_burn_cap_reached",
            Self::Blocked => "blocked",
            Self::RateLimited | Self::RateLimitedWithDetail(_) => "rate_limited",
            Self::ReplayDetected => "replay_detected",
            Self::AppDisabled => "app_disabled",
            Self::SessionExpired => "session_expired",
            Self::RevokeRequiresSession => "revoke_requires_session",
            Self::BadRequest => "bad_request",
            Self::MalformedRequest => "malformed_request",
            Self::SystemError => "system_error",
            Self::SignatureMismatch => "signature_mismatch",
            Self::KillSwitch(_) => "kill_switch",
            Self::SignedOut => "signed_out",
            Self::NetworkError(detail) => {
                if detail.starts_with("timeout") {
                    "timeout"
                } else if detail.starts_with("invalid_json_response") {
                    "invalid_json_response"
                } else {
                    "network_error"
                }
            }
            Self::Other(detail) => other_code(detail),
        }
    }

    /// `true` unless the code is in [`DEFINITIVE_ERROR_CODES`]: network
    /// errors, timeouts, `rate_limited`, `system_error`, `no_credits`,
    /// unparseable or unexpected responses, every `http_error_N` and any
    /// code this SDK version doesn't know.
    pub fn is_transient(&self) -> bool {
        is_transient_error_code(self.code())
    }

    /// `true` when AuthForge definitively rejected the session or license:
    /// the code is in [`DEFINITIVE_ERROR_CODES`].
    pub fn is_fatal(&self) -> bool {
        !self.is_transient()
    }

    /// For [`Self::KillSwitch`]: the text the app's owner wrote for the
    /// app's users when switching the app off, taken from the refusal
    /// AuthForge signed. Plain text of up to 200 characters: show it as
    /// text, never as HTML or Markdown. `None` when the owner wrote none,
    /// and for every other error. The `Display` form holds it too, after
    /// `kill_switch: `.
    pub fn kill_switch_message(&self) -> Option<&str> {
        match self {
            Self::KillSwitch(Some(text)) if !text.is_empty() => Some(text),
            _ => None,
        }
    }
}

/// The code of an [`AuthForgeError::Other`]: its text up to the first colon,
/// without surrounding whitespace.
fn other_code(detail: &str) -> &str {
    detail.split(':').next().unwrap_or_default().trim()
}

/// The message (`Display` form) of [`AuthForgeError::AppSecretRequired`]:
/// the app requires its app secret and this client sent none. Final until
/// the client is given the secret or the app's setting is changed, so the
/// message names both.
const APP_SECRET_REQUIRED_MESSAGE: &str = "app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

impl fmt::Display for AuthForgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AppSecretRequired => f.write_str(APP_SECRET_REQUIRED_MESSAGE),
            Self::NetworkError(detail) | Self::Other(detail)
                if !detail.starts_with(self.code()) =>
            {
                write!(f, "{}: {detail}", self.code())
            }
            Self::NetworkError(detail) | Self::Other(detail) => f.write_str(detail),
            Self::RateLimitedWithDetail(message) => f.write_str(message),
            Self::KillSwitch(_) => match self.kill_switch_message() {
                Some(text) => write!(f, "kill_switch: {text}"),
                None => f.write_str("kill_switch"),
            },
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for AuthForgeError {}

/// Codes that definitively end the session. Every other code, including
/// codes this SDK version doesn't know, is transient.
///
/// `kill_switch` (the app was switched off for its users) and `signed_out`
/// ("sign out everywhere" on the license) are reported only from a refusal
/// the server signed for the request at hand; an answer that carries either
/// without a valid signature is `unexpected_response`, which is transient.
pub const DEFINITIVE_ERROR_CODES: &[&str] = &[
    "revoked",
    "expired",
    "hwid_mismatch",
    "blocked",
    "session_expired",
    "malformed_request",
    "app_disabled",
    "invalid_app",
    // The app requires its app secret and the client has none.
    "app_secret_required",
    "signature_mismatch",
    // Only from a refusal the server signed (see `read_signed_failure`).
    "kill_switch",
    "signed_out",
    // Self-serve offline activation (`activate_offline`).
    "offline_activation_disabled",
    "offline_activation_requires_perpetual",
    "offline_activation_requires_seats",
    "offline_activation_limit_reached",
    "offline_file_rejected",
    // A plain-http `api_base_url` to another machine (see `AuthForgeConfig`).
    "insecure_api_base_url",
];

/// Classifies an [`AuthForgeError::code`] value: `false` for the codes in
/// [`DEFINITIVE_ERROR_CODES`], `true` for everything else.
pub fn is_transient_error_code(code: &str) -> bool {
    !DEFINITIVE_ERROR_CODES.contains(&code)
}

fn warn_to_stderr(message: &str) {
    // eprintln! panics when stderr is closed; a warning must not stop check-ins.
    let _ = writeln!(io::stderr(), "{message}");
}

#[derive(Clone)]
struct RuntimeConfig {
    app_id: String,
    app_secret: String,
    /// Canonical trust list — never empty after construction.
    public_keys: Vec<String>,
    /// Effective policy: `true` runs online check-ins (`/auth/heartbeat`),
    /// `false` runs the grace period check (no network until the session
    /// nears its end).
    online_heartbeat: bool,
    auto_renew: bool,
    heartbeat_interval: u64,
    api_base_url: String,
    /// `api_base_url` is plain http to another machine: every request is
    /// refused with `insecure_api_base_url`.
    refused_api_base_url: bool,
    request_timeout: u64,
    heartbeat_request_timeout: u64,
    on_failure: Option<Arc<FailureCallback>>,
    on_heartbeat_failure: Option<Arc<HeartbeatFailureCallback>>,
    session_ttl_seconds: Option<u64>,
}

impl RuntimeConfig {
    /// The `appSecret` field of a request body: the secret as configured
    /// when the client has one, `None` when it has none (empty or only
    /// whitespace), so that the field is left out and never sent empty.
    fn app_secret_field(&self) -> Option<&str> {
        (!self.app_secret.trim().is_empty()).then_some(self.app_secret.as_str())
    }
}

/// How the client authenticated: a server session from [`AuthForgeClient::login`]
/// or a locally verified `.authforge` file from [`AuthForgeClient::login_from_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Online,
    Offline,
}

#[derive(Debug, Clone)]
struct SessionState {
    authenticated: bool,
    /// Drives `is_authenticated`, `self_ban` and the heartbeat guard so an
    /// offline file session can never be mistaken for a server session.
    session_kind: Option<SessionKind>,
    license_key: Option<String>,
    session_token: Option<String>,
    expires_in: Option<u64>,
    session_data: Option<Value>,
    app_variables: Option<HashMap<String, Value>>,
    license_variables: Option<HashMap<String, Value>>,
    /// Set when the client authenticated via `login_from_file`.
    offline_license: Option<OfflineLicense>,
    /// How long the online session lasts and when it was received; `None`
    /// without an online session.
    clocks: Option<SessionClocks>,
    /// Bumped by `logout` and `login` (and kept by `clear`) so a heartbeat
    /// still in flight for an earlier session never writes to the current one.
    generation: u64,
}

/// A signed session's lifetime (see [`session_lifetime`]) and the readings
/// of the wall clock (Unix seconds) and the monotonic clock (seconds) when
/// it was received.
#[derive(Debug, Clone, Copy)]
struct SessionClocks {
    lifetime: f64,
    wall: f64,
    monotonic: f64,
}

impl SessionState {
    fn clear(&mut self) {
        self.authenticated = false;
        self.session_kind = None;
        self.license_key = None;
        self.session_token = None;
        self.expires_in = None;
        self.session_data = None;
        self.app_variables = None;
        self.license_variables = None;
        self.offline_license = None;
        self.clocks = None;
    }

    /// Logged in online, and not ended since.
    fn has_online_session(&self) -> bool {
        self.authenticated
            && self.session_kind == Some(SessionKind::Online)
            && self.session_token.is_some()
    }

    /// Takes a verified signed session: its token, expiry, payload (as the
    /// session data) and clocks. The variable maps are the caller's.
    fn take_session(&mut self, payload: &SignedPayload, clocks: SessionClocks) {
        self.authenticated = true;
        self.session_token = Some(payload.session_token.clone());
        self.expires_in = Some(payload.expires_in);
        self.session_data = Some(serde_json::to_value(payload).unwrap_or(Value::Null));
        self.clocks = Some(clocks);
    }
}

/// Seconds a signed session lasts: from the payload's `timestamp` (an ISO
/// 8601 time or Unix seconds; the local wall clock `wall_now` when it has
/// neither) to its `expiresIn`, or to the license's `licenseExpiresAt` when
/// that comes first. Measured from the server's own clock, so a local clock
/// that is off by a constant amount does not change it.
fn session_lifetime(payload: &SignedPayload, wall_now: f64) -> f64 {
    let mut end = payload.expires_in as f64;
    if let Some(Value::String(text)) = &payload.license_expires_at {
        if let Some(ms) = parse_iso8601_ms(text) {
            end = end.min(ms as f64 / 1000.0);
        }
    }
    end - signed_at(payload.other.get("timestamp")).unwrap_or(wall_now)
}

/// A signed `timestamp` (an ISO 8601 time or Unix seconds) in Unix seconds.
fn signed_at(timestamp: Option<&Value>) -> Option<f64> {
    match timestamp {
        Some(Value::String(text)) => parse_iso8601_ms(text).map(|ms| ms as f64 / 1000.0),
        Some(Value::Number(seconds)) => seconds.as_f64(),
        _ => None,
    }
}

/// The wall clock as Unix seconds (negative before 1970).
fn wall_clock_now() -> f64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_secs_f64(),
        Err(err) => -err.duration().as_secs_f64(),
    }
}

/// Seconds on a clock that never goes back, from the first call in the
/// process. It may stop while the machine sleeps; the wall clock covers that.
fn monotonic_clock_now() -> f64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_secs_f64()
}

/// The server's default session TTL, and the range it clamps requests to.
const DEFAULT_SESSION_TTL_SECONDS: u64 = 86_400;
const MIN_SESSION_TTL_SECONDS: u64 = 3_600;
const MAX_SESSION_TTL_SECONDS: u64 = 604_800;

/// The stderr warning for a check interval of half the session TTL or more,
/// or `None` when the interval fits.
fn interval_warning(heartbeat_interval: u64, session_ttl_seconds: Option<u64>) -> Option<String> {
    let ttl = session_ttl_seconds
        .map(|ttl| ttl.clamp(MIN_SESSION_TTL_SECONDS, MAX_SESSION_TTL_SECONDS))
        .unwrap_or(DEFAULT_SESSION_TTL_SECONDS);
    (heartbeat_interval.saturating_mul(2) >= ttl).then(|| {
        format!(
            "AuthForge: heartbeatInterval {heartbeat_interval}s is at least half the session TTL {ttl}s; sessions may lapse between background checks"
        )
    })
}

struct ClientInner {
    cfg: RuntimeConfig,
    /// The app's own version ([`AuthForgeClient::with_app_version`]).
    app_version: Mutex<Option<String>>,
    messages: Mutex<messages::Messages>,
    /// The HWID with its source. Empty while it is pending: the machine id
    /// could not be read at construction, and the first use reads it once
    /// more before any fallback. See [`ClientInner::hwid_state`].
    hwid: OnceLock<HwidState>,
    hwid_probe: HwidProbe,
    state: Arc<Mutex<SessionState>>,
    stop_signal: Arc<AtomicBool>,
    /// Wakes the heartbeat thread from a timed wait (logout, drop, restart).
    heartbeat_wake: Mutex<()>,
    heartbeat_wake_cvar: Condvar,
    heartbeat_handle: Mutex<Option<JoinHandle<()>>>,
    /// Test seam: replaces every retry pause (see [`Self::retry_pause`]).
    sleep: Option<fn(Duration)>,
    warn: fn(&str),
    /// The two clocks the session's lifetime is measured with (test seams,
    /// like `sleep` and `warn`): Unix seconds, and seconds that never go back.
    wall_clock: Box<dyn Fn() -> f64 + Send + Sync>,
    monotonic_clock: Box<dyn Fn() -> f64 + Send + Sync>,
    /// `false` keeps `login` from starting the background thread, for tests
    /// that run the checks themselves.
    start_background_checks: bool,
}

impl ClientInner {
    /// The HWID with its source, fixed from here on. A client whose machine
    /// id could not be read at construction settles it at the first use:
    /// once, whichever thread gets here first, while the others wait. One
    /// client never reports two HWIDs.
    fn hwid_state(&self) -> &HwidState {
        self.hwid
            .get_or_init(|| settle_hwid(&self.cfg.app_id, &self.hwid_probe, self.warn))
    }

    /// The settled HWID. Reading it settles a pending one.
    fn hwid(&self) -> &str {
        &self.hwid_state().hwid
    }

    /// What a validation, a renewal and an offline activation say about the
    /// HWID they carry. The server records it in the auth log and decides
    /// nothing from it.
    fn hwid_report(&self) -> HwidReport {
        hwid_report(self.hwid_state())
    }

    fn app_version(&self) -> Option<String> {
        self.app_version
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Seconds left in the online session. The time passed since it was
    /// received is the larger reading of the two clocks: setting the wall
    /// clock back does not stretch the session (the monotonic clock keeps
    /// counting), and a sleep the monotonic clock misses still counts (the
    /// wall clock keeps counting). Without a recorded lifetime, the stored
    /// expiry against the wall clock.
    fn seconds_left(&self, state: &SessionState) -> f64 {
        match state.clocks {
            Some(clocks) => {
                let wall = (self.wall_clock)() - clocks.wall;
                let monotonic = (self.monotonic_clock)() - clocks.monotonic;
                clocks.lifetime - wall.max(monotonic)
            }
            None => state
                .expires_in
                .map_or(0.0, |expires| expires as f64 - (self.wall_clock)()),
        }
    }

    /// `true` once the online session's lifetime has run out.
    fn session_ran_out(&self, state: &SessionState) -> bool {
        self.seconds_left(state) <= 0.0
    }

    /// The clocks of a signed session received now. A session whose
    /// lifetime is not positive was over when it arrived: `SessionExpired`.
    fn receive_session(&self, payload: &SignedPayload) -> Result<SessionClocks, AuthForgeError> {
        let wall = (self.wall_clock)();
        let monotonic = (self.monotonic_clock)();
        let lifetime = session_lifetime(payload, wall);
        if lifetime.is_nan() || lifetime <= 0.0 {
            return Err(AuthForgeError::SessionExpired);
        }
        Ok(SessionClocks {
            lifetime,
            wall,
            monotonic,
        })
    }

    /// `false` once the offline file's own `expiresAt` has passed.
    fn offline_file_in_date(&self, state: &SessionState) -> bool {
        let expires_at = state
            .offline_license
            .as_ref()
            .and_then(|license| license.expires_at.as_deref());
        match expires_at {
            None => true,
            Some(text) => {
                parse_iso8601_ms(text).is_some_and(|ms| ms as f64 > (self.wall_clock)() * 1000.0)
            }
        }
    }

    /// Waits until `deadline` or until stop is requested; `true` when stop
    /// was requested. The flag is read under `heartbeat_wake`, and
    /// [`Self::request_stop`] sets it under the same lock, so a stop that
    /// comes just before the wait still ends it at once.
    fn wait_until_heartbeat_deadline(&self, deadline: Instant) -> bool {
        let mut guard = self
            .heartbeat_wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.stop_signal.load(Ordering::SeqCst) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            guard = self
                .heartbeat_wake_cvar
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Stops background checks: sets the stop flag and wakes the worker
    /// from its wait between checks or before a retry.
    fn request_stop(&self) {
        let _wake = self
            .heartbeat_wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.stop_signal.store(true, Ordering::SeqCst);
        self.heartbeat_wake_cvar.notify_all();
    }

    /// The pause before a retry. A background request's pause (check-in,
    /// renewal) ends at once when stop is requested, and `false` then gives
    /// the request up; a foreground one (login, self-ban) just sleeps.
    fn retry_pause(&self, duration: Duration, background: bool) -> bool {
        if let Some(sleep) = self.sleep {
            sleep(duration);
        } else if background {
            return !self.wait_until_heartbeat_deadline(Instant::now() + duration);
        } else {
            thread::sleep(duration);
        }
        !(background && self.stop_signal.load(Ordering::SeqCst))
    }
}

pub struct AuthForgeClient {
    inner: Arc<ClientInner>,
    /// Set on the heartbeat thread's own handle so dropping it when the
    /// thread exits doesn't stop (and join) the worker it belongs to.
    worker: bool,
}

#[derive(Deserialize)]
struct SignedResponse {
    #[serde(default)]
    status: Value,
    /// The signed part: both are base64 text in every answer the server
    /// sends. Raw JSON, so that a refusal whose signed part has another
    /// shape is read as a refusal that does not verify
    /// ([`read_signed_failure`]); an answer that says success with such a
    /// part is unparseable, as before ([`parse_signed_response`]). Absent
    /// and `null` are both `None`.
    payload: Option<Value>,
    signature: Option<Value>,
    error: Option<String>,
    /// `/auth/offline/activate` only: the armored `.authforge` file and
    /// whether this machine already had it. Kept as raw JSON so an odd value
    /// never breaks parsing of the other endpoints' responses.
    file: Option<Value>,
    replay: Option<Value>,
    /// A `rate_limited` answer's explanation (see [`rate_limit_message`]).
    /// Raw JSON, so a value of the wrong type is left out of the message
    /// and never makes the response unparseable.
    limit: Option<Value>,
    #[serde(rename = "limitPerMinute")]
    limit_per_minute: Option<Value>,
    #[serde(rename = "retryAfter")]
    retry_after: Option<Value>,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct SignedPayload {
    session_token: String,
    expires_in: u64,
    nonce: String,
    request_id: Option<String>,
    session_expires_at: Option<String>,
    license_expires_at: Option<Value>,
    max_hwid_slots: Option<u64>,
    hwid_count: Option<u64>,
    license_label: Option<String>,
    app_variables: Option<HashMap<String, Value>>,
    license_variables: Option<HashMap<String, Value>>,
    #[serde(flatten)]
    other: HashMap<String, Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct ValidateRequest<'a> {
    app_id: &'a str,
    /// Left out of the body when the client has no app secret.
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    app_secret: Option<&'a str>,
    license_key: &'a str,
    hwid: &'a str,
    nonce: &'a str,
    /// A renewal only: the token of the session it renews, expired or not.
    /// A login and a validate-only call never send it, and a renewal by a
    /// client that holds no token leaves it out.
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    session_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u64>,
    /// Left out of the body when the app did not give its version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_version: Option<String>,
    /// Where the HWID came from: [`HwidReport`], member for member.
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_source: Option<&'a str>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_read: Option<&'a str>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_fallback_reason: Option<&'a str>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_fallback_address: Option<&'a str>,
}

/// Body of `POST /auth/offline/activate`: these fields, without the app
/// secret when the client has none and without the version when the app did
/// not give one. The last four say where the HWID came from ([`HwidReport`]).
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct OfflineActivateRequest<'a> {
    app_id: &'a str,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    app_secret: Option<&'a str>,
    license_key: &'a str,
    hwid: &'a str,
    nonce: &'a str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_version: Option<String>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_source: Option<&'a str>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_read: Option<&'a str>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_fallback_reason: Option<&'a str>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    hwid_fallback_address: Option<&'a str>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct HeartbeatRequest<'a> {
    app_id: &'a str,
    session_token: &'a str,
    nonce: &'a str,
    hwid: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SelfBanPreSessionRequest<'a> {
    app_id: &'a str,
    /// Left out of the body when the client has no app secret.
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    app_secret: Option<&'a str>,
    license_key: &'a str,
    hwid: &'a str,
    nonce: &'a str,
    revoke_license: bool,
    blacklist_hwid: bool,
    blacklist_ip: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct SelfBanPostSessionRequest<'a> {
    app_id: &'a str,
    session_token: &'a str,
    hwid: &'a str,
    revoke_license: bool,
    blacklist_hwid: bool,
    blacklist_ip: bool,
}

fn license_expires_from_payload(value: &Option<Value>) -> Option<String> {
    match value {
        None => None,
        Some(Value::Null) => Some(String::new()),
        Some(Value::String(s)) => Some(s.clone()),
        _ => None,
    }
}

impl AuthForgeClient {
    pub fn new(config: AuthForgeConfig) -> Self {
        Self::with_warn(config, warn_to_stderr)
    }

    /// [`Self::new`] with the stderr warnings sent to `warn` instead (tests
    /// read the warnings through it).
    fn with_warn(config: AuthForgeConfig, warn: fn(&str)) -> Self {
        Self::with_probe(config, warn, HwidProbe::system())
    }

    /// [`Self::with_warn`] on the machine `hwid_probe` describes (tests put
    /// a pretend machine there).
    fn with_probe(config: AuthForgeConfig, warn: fn(&str), hwid_probe: HwidProbe) -> Self {
        let on_failure = config.on_failure.map(Arc::<FailureCallback>::from);
        let on_heartbeat_failure = config
            .on_heartbeat_failure
            .map(Arc::<HeartbeatFailureCallback>::from);
        let public_keys = collect_public_keys(&config.public_keys, &config.public_key);
        // Effective policy: the deprecated HeartbeatMode::Server shim still
        // opts into online check-ins.
        #[allow(deprecated)]
        let online_heartbeat =
            config.online_heartbeat || matches!(config.heartbeat_mode, HeartbeatMode::Server);
        // An override or a machine id that was read settles the HWID here.
        // Otherwise it stays pending, with no warning and no fallback, until
        // its first use: see ClientInner::hwid_state.
        let hwid = OnceLock::new();
        if let Some(state) = resolve_hwid(&config.app_id, config.hwid_override, &hwid_probe) {
            let _ = hwid.set(state);
        }
        let heartbeat_interval = match config.heartbeat_interval {
            0 => 900,
            secs => secs.max(10),
        };
        if let Some(message) = interval_warning(heartbeat_interval, config.session_ttl_seconds) {
            warn(&message);
        }
        let api_base_url = if config.api_base_url.trim().is_empty() {
            DEFAULT_API_BASE_URL.to_string()
        } else {
            config.api_base_url.trim_end_matches('/').to_string()
        };
        let runtime_cfg = RuntimeConfig {
            app_id: config.app_id,
            app_secret: config.app_secret,
            public_keys,
            online_heartbeat,
            auto_renew: config.auto_renew,
            heartbeat_interval,
            refused_api_base_url: is_refused_base_url(&api_base_url),
            api_base_url,
            request_timeout: if config.request_timeout == 0 {
                15
            } else {
                config.request_timeout
            },
            heartbeat_request_timeout: match config.heartbeat_request_timeout {
                None | Some(0) => 8,
                Some(secs) => secs,
            },
            on_failure,
            on_heartbeat_failure,
            session_ttl_seconds: config.session_ttl_seconds,
        };

        let messages = messages::Messages::new(&runtime_cfg.app_id);
        let inner = ClientInner {
            cfg: runtime_cfg,
            app_version: Mutex::new(None),
            messages: Mutex::new(messages),
            hwid,
            hwid_probe,
            state: Arc::new(Mutex::new(SessionState {
                authenticated: false,
                session_kind: None,
                license_key: None,
                session_token: None,
                expires_in: None,
                session_data: None,
                app_variables: None,
                license_variables: None,
                offline_license: None,
                clocks: None,
                generation: 0,
            })),
            stop_signal: Arc::new(AtomicBool::new(false)),
            heartbeat_wake: Mutex::new(()),
            heartbeat_wake_cvar: Condvar::new(),
            heartbeat_handle: Mutex::new(None),
            sleep: None,
            warn,
            wall_clock: Box::new(wall_clock_now),
            monotonic_clock: Box::new(monotonic_clock_now),
            start_background_checks: true,
        };

        Self {
            inner: Arc::new(inner),
            worker: false,
        }
    }

    /// Gives the client the version of your own app, for example `2.4.1`:
    ///
    /// ```no_run
    /// # use authforge::{AuthForgeClient, AuthForgeConfig};
    /// # let config = AuthForgeConfig::default();
    /// let client = AuthForgeClient::new(config).with_app_version(env!("CARGO_PKG_VERSION"));
    /// ```
    ///
    /// It is sent with [`Self::login`], [`Self::validate_license`], a renewal
    /// and [`Self::activate_offline`] and recorded in the app's auth log;
    /// AuthForge decides nothing from it. Up to 64 characters: ASCII
    /// letters, digits, spaces and `. _ + - ( )`, starting with a letter or a
    /// digit; the server ignores a value of another form. Without this call,
    /// or with an empty text, nothing is sent. Clones of a client share the
    /// value, as they share everything else.
    ///
    /// It is a method because a new field in [`AuthForgeConfig`] would break
    /// code that lists every field.
    #[must_use]
    pub fn with_app_version(self, version: impl AsRef<str>) -> Self {
        let version = version.as_ref().trim();
        *self
            .inner
            .app_version
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            (!version.is_empty()).then(|| version.to_string());
        self
    }

    pub fn login(&self, license_key: &str) -> Result<LoginResult, AuthForgeError> {
        if self.inner.cfg.app_id.trim().is_empty() || self.inner.cfg.public_keys.is_empty() {
            return Err(AuthForgeError::InvalidApp);
        }
        if license_key.trim().is_empty() {
            return Err(AuthForgeError::InvalidKey);
        }

        let result = self.validate_once(license_key)?;
        self.start_heartbeat_thread();
        self.deliver_messages();
        Ok(result)
    }

    /// Same `/auth/validate` request and signature verification as [`Self::login`], without
    /// updating session state or starting the heartbeat thread.
    ///
    /// On transport failure after retries, returns [`AuthForgeError::NetworkError`] without
    /// invoking `on_failure` (unlike [`Self::login`], which uses the network-failure hook).
    pub fn validate_license(&self, license_key: &str) -> Result<LoginResult, AuthForgeError> {
        self.validate_license_with_updates_until(license_key)
            .map(|(result, _)| result)
    }

    /// [`Self::validate_license`], and with it the end of the license's
    /// update window (ISO 8601) from the same signed payload: `None` when
    /// the license has none. Starts no session, so
    /// [`Self::get_updates_until`] does not change. The SDK decides nothing
    /// from the date: a license whose window has ended validates like any
    /// other.
    ///
    /// The date is returned beside the result because a new field in
    /// [`LoginResult`] would break code that builds one; it becomes a field
    /// in the next major version.
    pub fn validate_license_with_updates_until(
        &self,
        license_key: &str,
    ) -> Result<(LoginResult, Option<String>), AuthForgeError> {
        if self.inner.cfg.app_id.trim().is_empty() || self.inner.cfg.public_keys.is_empty() {
            return Err(AuthForgeError::InvalidApp);
        }
        if license_key.trim().is_empty() {
            return Err(AuthForgeError::InvalidKey);
        }

        let (result, payload, _) = self.validate_payload_only(license_key, false)?;
        let updates_until = offline::updates_until_from(payload.other.get("updatesUntil"));
        Ok((result, updates_until))
    }

    /// Tamper response: reports this device to AuthForge, which can revoke
    /// the license (`revoke_license`, only with a session), blacklist this
    /// HWID (`blacklist_hwid`) and blacklist the public IP address the
    /// request comes from (`blacklist_ip`). Pass `false` for `blacklist_ip`
    /// unless you mean it: an IP blacklist blocks every user behind that
    /// address (an office, a school, a mobile carrier or a VPN), for every
    /// license of the app. Uses the session when there is one, otherwise a
    /// pre-session request with `license_key` (which can never revoke, and
    /// which carries the app secret only when the client has one).
    pub fn self_ban(
        &self,
        license_key: Option<&str>,
        session_token: Option<&str>,
        revoke_license: bool,
        blacklist_hwid: bool,
        blacklist_ip: bool,
    ) -> Result<(), AuthForgeError> {
        let (current_session, current_license, current_kind) = {
            let state = self
                .inner
                .state
                .lock()
                .map_err(|_| AuthForgeError::Other("state_lock_failed".to_string()))?;
            (
                state.session_token.clone(),
                state.license_key.clone(),
                state.session_kind,
            )
        };

        let explicit_session = session_token
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);
        let explicit_license = license_key
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);

        // An offline session has no server session and must never phone home
        // on its own. Callers who pass an explicit license key / session token
        // are asking about a *different* credential and get the normal paths.
        if current_kind == Some(SessionKind::Offline)
            && explicit_session.is_none()
            && explicit_license.is_none()
        {
            return Err(AuthForgeError::Other("offline_session".to_string()));
        }

        let resolved_session = explicit_session.or(current_session);
        if let Some(session) = resolved_session {
            let request = SelfBanPostSessionRequest {
                app_id: &self.inner.cfg.app_id,
                session_token: &session,
                hwid: self.inner.hwid(),
                revoke_license,
                blacklist_hwid,
                blacklist_ip,
            };
            let (response, _) = self.post_json(
                "/auth/selfban",
                &request,
                true,
                self.inner.cfg.request_timeout,
                false,
            )?;
            if !is_success_status(&response.status) {
                let code = response
                    .error
                    .clone()
                    .unwrap_or_else(|| "unknown_error".to_string());
                return Err(response_error(&code, &response));
            }
            return Ok(());
        }

        let resolved_license = explicit_license
            .or(current_license)
            .ok_or_else(|| AuthForgeError::Other("missing_license_key".to_string()))?;
        let nonce = generate_nonce()?;
        let request = SelfBanPreSessionRequest {
            app_id: &self.inner.cfg.app_id,
            app_secret: self.inner.cfg.app_secret_field(),
            license_key: &resolved_license,
            hwid: self.inner.hwid(),
            nonce: &nonce,
            // Pre-session self-ban cannot revoke licenses.
            revoke_license: false,
            blacklist_hwid,
            blacklist_ip,
        };
        let (response, _) = self.post_json(
            "/auth/selfban",
            &request,
            true,
            self.inner.cfg.request_timeout,
            false,
        )?;
        if !is_success_status(&response.status) {
            let code = response
                .error
                .clone()
                .unwrap_or_else(|| "unknown_error".to_string());
            return Err(response_error(&code, &response));
        }
        Ok(())
    }

    pub fn logout(&self) {
        self.inner.request_stop();
        {
            let mut state = self
                .inner
                .state
                .lock()
                .expect("authforge state mutex poisoned in logout");
            state.generation += 1;
            state.clear();
        }
        self.detach_heartbeat_worker_if_running();
    }

    /// `true` for an online session ([`Self::login`]) whose lifetime has not
    /// run out, or an offline one ([`Self::login_from_file`]) whose file has
    /// no expiry or has not reached it. A pure query: an expired session
    /// reads `false` at once, even before the next background check ends it,
    /// and asking never ends a session or calls a callback.
    pub fn is_authenticated(&self) -> bool {
        self.inner
            .state
            .lock()
            .map(|state| {
                state.authenticated
                    && match state.session_kind {
                        Some(SessionKind::Online) => {
                            state.session_token.is_some() && !self.inner.session_ran_out(&state)
                        }
                        Some(SessionKind::Offline) => self.inner.offline_file_in_date(&state),
                        None => false,
                    }
            })
            .unwrap_or(false)
    }

    /// How the client authenticated: [`SessionKind::Online`] after
    /// [`Self::login`], [`SessionKind::Offline`] after [`Self::login_from_file`],
    /// `None` when logged out. [`Self::self_ban`] without an explicit license
    /// key / session token fails with `Other("offline_session")` on an offline
    /// session and never contacts the server.
    pub fn get_session_kind(&self) -> Option<SessionKind> {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|state| state.session_kind)
    }

    pub fn get_session_data(&self) -> Option<Value> {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|state| state.session_data.clone())
    }

    /// The end of the license's update window (ISO 8601), or `None` when
    /// the license has none or the client holds no session. It comes from
    /// the latest signed payload: a login, a renewal, a check-in (so it
    /// follows a renewal of the customer's subscription while the app runs
    /// with online check-ins), or the offline file, where it is the value at
    /// the time the file was made. The SDK decides nothing from it: a license
    /// whose window has ended logs in like any other. Compare it with the
    /// date of your build.
    pub fn get_updates_until(&self) -> Option<String> {
        self.inner.state.lock().ok().and_then(|state| {
            state
                .session_data
                .as_ref()
                .and_then(|data| offline::updates_until_from(data.get("updatesUntil")))
        })
    }

    pub fn get_app_variables(&self) -> Option<HashMap<String, Value>> {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|state| state.app_variables.clone())
    }

    pub fn get_license_variables(&self) -> Option<HashMap<String, Value>> {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|state| state.license_variables.clone())
    }

    /// The HWID this client sends to AuthForge (or `hwid_override`).
    ///
    /// Customers on air-gapped machines report this value to the operator so
    /// an offline `.authforge` file can be bound to it.
    ///
    /// When the OS machine id could not be read at construction, the first
    /// call that needs the HWID (this one included) reads it once more,
    /// which on macOS can take up to 5 s, before the SDK falls back to the
    /// legacy fingerprint. After that the HWID never changes for this client.
    pub fn hwid(&self) -> &str {
        self.inner.hwid()
    }

    /// Where [`Self::hwid`] comes from: `"machine-id"` (the operating
    /// system's machine id), `"override"` (`hwid_override`) or `"legacy"`:
    /// no OS machine id could be read at construction and again at the first
    /// use of the HWID, so the HWID is derived from the pre-2.0 fingerprint
    /// of hostname, OS and MAC address, which changes when any of them does.
    /// The SDK prints one warning on stderr, with the reason, when it falls
    /// back.
    pub fn hwid_source(&self) -> &str {
        self.inner.hwid_state().source
    }

    /// Build an activation request (`.authforge-request`) for this machine.
    /// No network, no session, no app secret. `machine_name` is omitted
    /// unless `opts.include_machine_name` is true.
    pub fn create_activation_request(&self, opts: ActivationRequestOptions) -> String {
        let created_at = opts.created_at.unwrap_or_else(offline::now_iso_ms);
        let machine_name = if opts.include_machine_name {
            opts.machine_name
                .or_else(|| hostname::get().ok().and_then(|h| h.into_string().ok()))
        } else {
            None
        };
        let os = if opts.omit_os {
            None
        } else {
            Some(opts.os.unwrap_or_else(offline::default_os_label))
        };
        let sdk = if opts.omit_sdk {
            None
        } else {
            Some(opts.sdk.unwrap_or_else(|| offline::sdk_tag().to_string()))
        };
        let license_key = match opts.license_key {
            Some(key) => {
                if key.is_empty() {
                    None
                } else {
                    Some(key)
                }
            }
            None => self
                .inner
                .state
                .lock()
                .ok()
                .and_then(|state| state.license_key.clone()),
        };
        format_activation_request(
            &self.inner.cfg.app_id,
            self.inner.hwid(),
            &created_at,
            machine_name.as_deref(),
            os.as_deref(),
            sdk.as_deref(),
            license_key.as_deref(),
        )
    }

    /// Authorize from a cloud-minted offline license file (`.authforge`) with
    /// NO network access. Accepts a filesystem path or the armored text.
    ///
    /// On success the client is authenticated ([`Self::is_authenticated`],
    /// [`Self::get_session_data`], [`Self::get_app_variables`],
    /// [`Self::get_license_variables`] work) and [`Self::get_offline_license`]
    /// describes the file. No grace-period thread and no online check-ins are
    /// started - the file's own `expires_at` is the only clock. Online
    /// [`Self::login`] is untouched.
    ///
    /// Failures are returned as [`OfflineLicenseError`] and echoed to
    /// `on_failure` as `offline_login_failed: <code>`.
    pub fn login_from_file(
        &self,
        path_or_text: &str,
    ) -> Result<OfflineLicense, OfflineLicenseError> {
        let text = read_license_file_input(path_or_text).inspect_err(|err| {
            self.notify_failure(&format!("offline_login_failed: {err}"));
        })?;
        let lic = self
            .verify_license_file_text(&text, None)
            .inspect_err(|err| {
                self.notify_failure(&format!("offline_login_failed: {}", err.code()));
            })?;
        self.apply_offline_license(&lic);
        self.deliver_messages();
        Ok(lic)
    }

    /// Verify a `.authforge` file (filesystem path or armored text) with this
    /// client's app id, public key(s) and HWID, without touching session state.
    pub fn verify_license_file(
        &self,
        path_or_text: &str,
    ) -> Result<OfflineLicense, OfflineLicenseError> {
        let text = read_license_file_input(path_or_text)?;
        self.verify_license_file_text(&text, None)
    }

    /// The offline file the client authenticated with, or `None`.
    pub fn get_offline_license(&self) -> Option<OfflineLicense> {
        self.inner
            .state
            .lock()
            .ok()
            .and_then(|state| state.offline_license.clone())
    }

    /// Self-serve offline activation: turn a license key into a lifetime,
    /// HWID-bound `.authforge` file with ONE online call
    /// (`POST /auth/offline/activate`), then run from the file with no network.
    ///
    /// An online call (unlike air-gapped builds): it sends the app secret
    /// when the client has one, and an app that requires its app secret
    /// refuses a call without it (`app_secret_required`). Needs the app's
    /// self-serve opt-in. A new machine costs the app owner 2 credits; the
    /// same machine activating again gets the identical file back for free.
    ///
    /// The returned file is verified locally (signature against the
    /// configured public key(s), app id, this machine's HWID) before anything
    /// is written. With `path`, the file is then written byte-for-byte and
    /// atomically (temp file + rename), creating parent directories. On
    /// success the client is authenticated exactly as after
    /// [`Self::login_from_file`]: [`SessionKind::Offline`], variables,
    /// [`Self::get_offline_license`], no background checks.
    ///
    /// Errors are [`AuthForgeError`], returned only (`on_failure` is never
    /// called): `InvalidKey` for an empty key, then `InvalidApp` when the app
    /// id or the public key is missing, both without a request; the
    /// server's code otherwise (`offline_activation_disabled`,
    /// `offline_activation_requires_perpetual`,
    /// `offline_activation_requires_seats`, `offline_activation_limit_reached`
    /// arrive as `Other(code)` and are fatal; `hwid_mismatch` here means no
    /// free seat; [`AuthForgeError::KillSwitch`] while the app's kill switch
    /// is on); `offline_file_rejected: <reason>` when the returned file
    /// fails verification; `unexpected_response` for a success without a
    /// file; `file_write_failed` (transient) when `path` cannot be written.
    /// On any error nothing is written to `path` and session state is left
    /// as it was: an existing session is not logged out, and a client that
    /// was not authenticated stays unauthenticated.
    pub fn activate_offline(
        &self,
        license_key: &str,
        path: Option<&Path>,
    ) -> Result<(), AuthForgeError> {
        self.activate_offline_inner(license_key, path)?;
        self.deliver_messages();
        Ok(())
    }

    /// [`Self::activate_offline`], returning the server's `replay` flag.
    fn activate_offline_inner(
        &self,
        license_key: &str,
        path: Option<&Path>,
    ) -> Result<bool, AuthForgeError> {
        // Fail-fast order: the license key, then the app id and public key.
        if license_key.trim().is_empty() {
            return Err(AuthForgeError::InvalidKey);
        }
        if self.inner.cfg.app_id.trim().is_empty() || self.inner.cfg.public_keys.is_empty() {
            return Err(AuthForgeError::InvalidApp);
        }

        let nonce = generate_nonce()?;
        let report = self.inner.hwid_report();
        let request = OfflineActivateRequest {
            app_id: &self.inner.cfg.app_id,
            app_secret: self.inner.cfg.app_secret_field(),
            license_key,
            hwid: self.inner.hwid(),
            nonce: &nonce,
            app_version: self.inner.app_version(),
            hwid_source: report.hwid_source,
            hwid_read: report.hwid_read,
            hwid_fallback_reason: report.hwid_fallback_reason,
            hwid_fallback_address: report.hwid_fallback_address,
        };
        // Errors are reported only through the return value: no `on_failure`,
        // not even for network failures.
        let (response, used_nonce) = self.post_json(
            "/auth/offline/activate",
            &request,
            false,
            self.inner.cfg.request_timeout,
            false,
        )?;
        if !is_success_status(&response.status) {
            return Err(self.failure_from(
                &response,
                license_key,
                used_nonce.as_deref().unwrap_or(&nonce),
            ));
        }
        let file = response
            .file
            .as_ref()
            .and_then(Value::as_str)
            .filter(|file| !file.trim().is_empty())
            .ok_or_else(|| {
                AuthForgeError::Other("unexpected_response: success without a file".to_string())
            })?;

        // The file is the signed artifact; check it before writing anything.
        // The verifier's reason goes in the message only: its `hwid_mismatch`
        // must not be confused with the server's (no free seat).
        let lic = self.verify_license_file_text(file, None).map_err(|err| {
            AuthForgeError::Other(format!("offline_file_rejected: {}", err.code()))
        })?;
        if let Some(path) = path {
            offline::write_file_atomic(path, file.as_bytes())
                .map_err(|err| AuthForgeError::Other(format!("file_write_failed: {err}")))?;
        }
        self.apply_offline_license(&lic);
        Ok(response
            .replay
            .as_ref()
            .and_then(Value::as_bool)
            .unwrap_or(false))
    }

    fn verify_license_file_text(
        &self,
        text: &str,
        now_epoch_ms: Option<i64>,
    ) -> Result<OfflineLicense, OfflineLicenseError> {
        verify_license_file(
            text,
            &VerifyLicenseFileOptions {
                app_id: self.inner.cfg.app_id.clone(),
                public_keys: self.inner.cfg.public_keys.clone(),
                hwid: Some(self.inner.hwid().to_string()),
                now_epoch_ms,
            },
        )
    }

    fn apply_offline_license(&self, lic: &OfflineLicense) {
        // Stop any online session first so the two modes never overlap.
        self.logout();
        let expires_in = lic
            .expires_at
            .as_deref()
            .and_then(parse_iso8601_ms)
            .map(|ms| (ms / 1000).max(0) as u64);
        let mut state = self
            .inner
            .state
            .lock()
            .expect("authforge state mutex poisoned in login_from_file");
        state.authenticated = true;
        state.license_key = Some(lic.license_key.clone());
        // Offline files carry no server session token. The explicit session
        // kind (not a token sentinel) is what makes is_authenticated true and
        // keeps self_ban/heartbeats from ever contacting the server.
        state.session_token = None;
        state.session_kind = Some(SessionKind::Offline);
        state.expires_in = expires_in;
        state.session_data = Some(lic.payload.clone());
        state.app_variables = lic.app_variables.clone();
        state.license_variables = lic.license_variables.clone();
        state.offline_license = Some(lic.clone());
    }

    fn notify_failure(&self, message: &str) {
        if let Some(callback) = &self.inner.cfg.on_failure {
            callback(message);
        }
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, SessionState>, AuthForgeError> {
        self.inner
            .state
            .lock()
            .map_err(|_| AuthForgeError::Other("state_lock_failed".to_string()))
    }

    fn validate_payload_only(
        &self,
        license_key: &str,
        invoke_on_network_failure: bool,
    ) -> Result<(LoginResult, SignedPayload, SessionClocks), AuthForgeError> {
        let nonce = generate_nonce()?;
        let report = self.inner.hwid_report();
        let request = ValidateRequest {
            app_id: &self.inner.cfg.app_id,
            app_secret: self.inner.cfg.app_secret_field(),
            license_key,
            hwid: self.inner.hwid(),
            nonce: &nonce,
            session_token: None,
            ttl_seconds: self.inner.cfg.session_ttl_seconds,
            app_version: self.inner.app_version(),
            hwid_source: report.hwid_source,
            hwid_read: report.hwid_read,
            hwid_fallback_reason: report.hwid_fallback_reason,
            hwid_fallback_address: report.hwid_fallback_address,
        };

        let (response, used_nonce) = self.post_json(
            "/auth/validate",
            &request,
            invoke_on_network_failure,
            self.inner.cfg.request_timeout,
            false,
        )?;
        let payload = self.verify_signed_response(
            response,
            used_nonce.as_deref().unwrap_or(&nonce),
            license_key,
        )?;
        let clocks = self.inner.receive_session(&payload)?;
        let request_id = payload.request_id.clone().unwrap_or_default();

        let result = LoginResult {
            session_token: payload.session_token.clone(),
            expires_in: payload.expires_in,
            session_expires_at: payload.session_expires_at.clone(),
            license_expires_at: license_expires_from_payload(&payload.license_expires_at),
            max_hwid_slots: payload.max_hwid_slots,
            hwid_count: payload.hwid_count,
            license_label: payload.license_label.clone(),
            app_variables: payload.app_variables.clone(),
            license_variables: payload.license_variables.clone(),
            request_id,
        };
        Ok((result, payload, clocks))
    }

    fn validate_once(&self, license_key: &str) -> Result<LoginResult, AuthForgeError> {
        let (result, payload, clocks) = self.validate_payload_only(license_key, true)?;

        let mut state = self.lock_state()?;
        state.generation += 1;
        state.session_kind = Some(SessionKind::Online);
        state.license_key = Some(license_key.to_string());
        state.take_session(&payload, clocks);
        state.app_variables = payload.app_variables.clone();
        state.license_variables = payload.license_variables.clone();

        Ok(result)
    }

    /// One online check-in (`POST /auth/heartbeat`) for the session
    /// `generation` identifies. A success replaces the token, the expiry and
    /// the lifetime, and the variable maps the response carries (the others
    /// are kept). Returns `Ok(())` without touching state once that session
    /// was replaced.
    fn server_heartbeat_with_retry(&self, generation: u64) -> Result<(), AuthForgeError> {
        let (session_token, license_key) = {
            let state = self.lock_state()?;
            if state.generation != generation {
                return Ok(());
            }
            let token = state
                .session_token
                .clone()
                .ok_or_else(|| AuthForgeError::Other("missing_session_token".to_string()))?;
            (token, state.license_key.clone().unwrap_or_default())
        };

        let nonce = generate_nonce()?;
        let request = HeartbeatRequest {
            app_id: &self.inner.cfg.app_id,
            session_token: &session_token,
            nonce: &nonce,
            hwid: self.inner.hwid(),
        };

        // Network failures surface once, through the heartbeat failure callback.
        let (response, used_nonce) = self.post_json(
            "/auth/heartbeat",
            &request,
            false,
            self.inner.cfg.heartbeat_request_timeout,
            true,
        )?;
        if self.is_stale_heartbeat(generation) {
            return Ok(());
        }
        if !is_success_status(&response.status) {
            // First the shape of a verdict, then its signed part, if any.
            if let Some(malformed) = malformed_check_in_failure(&response) {
                return Err(malformed);
            }
            return Err(self.failure_from(
                &response,
                &license_key,
                used_nonce.as_deref().unwrap_or(&nonce),
            ));
        }
        let payload = self.verify_signed_response(
            response,
            used_nonce.as_deref().unwrap_or(&nonce),
            &license_key,
        )?;
        let clocks = self.inner.receive_session(&payload)?;
        let mut state = self.lock_state()?;
        if state.generation != generation || self.inner.stop_signal.load(Ordering::SeqCst) {
            return Ok(());
        }
        state.take_session(&payload, clocks);
        if payload.app_variables.is_some() {
            state.app_variables = payload.app_variables;
        }
        if payload.license_variables.is_some() {
            state.license_variables = payload.license_variables;
        }
        Ok(())
    }

    /// One renewal (`POST /auth/renew`) for the session `generation`
    /// identifies: a new signed session for the same license key and HWID
    /// (with the app secret when the client has one, and with the token of
    /// the session it renews), checked as a login
    /// response is. A success replaces the token, the
    /// expiry, the lifetime, the session data and both variable maps (a map
    /// the response does not carry is gone). Returns `Ok(())` without
    /// touching state once that session was replaced.
    fn renew_session(&self, generation: u64) -> Result<(), AuthForgeError> {
        let (license_key, session_token) = {
            let state = self.lock_state()?;
            if state.generation != generation {
                return Ok(());
            }
            let license_key = state
                .license_key
                .clone()
                .ok_or_else(|| AuthForgeError::Other("missing_license_key".to_string()))?;
            (license_key, state.session_token.clone())
        };

        let nonce = generate_nonce()?;
        let report = self.inner.hwid_report();
        let request = ValidateRequest {
            app_id: &self.inner.cfg.app_id,
            app_secret: self.inner.cfg.app_secret_field(),
            license_key: &license_key,
            hwid: self.inner.hwid(),
            nonce: &nonce,
            // The session being renewed, expired or not, exactly as held.
            // After "sign out everywhere" the server renews only for a
            // device that shows a session issued since then; without it
            // every later renewal of that license would be refused.
            session_token: session_token.as_deref().filter(|token| !token.is_empty()),
            ttl_seconds: self.inner.cfg.session_ttl_seconds,
            app_version: self.inner.app_version(),
            hwid_source: report.hwid_source,
            hwid_read: report.hwid_read,
            hwid_fallback_reason: report.hwid_fallback_reason,
            hwid_fallback_address: report.hwid_fallback_address,
        };
        let (response, used_nonce) = self.post_json(
            "/auth/renew",
            &request,
            false,
            self.inner.cfg.heartbeat_request_timeout,
            true,
        )?;
        if self.is_stale_heartbeat(generation) {
            return Ok(());
        }
        let payload = self.verify_signed_response(
            response,
            used_nonce.as_deref().unwrap_or(&nonce),
            &license_key,
        )?;
        let clocks = self.inner.receive_session(&payload)?;
        let mut state = self.lock_state()?;
        if state.generation != generation || self.inner.stop_signal.load(Ordering::SeqCst) {
            return Ok(());
        }
        state.take_session(&payload, clocks);
        state.app_variables = payload.app_variables;
        state.license_variables = payload.license_variables;
        Ok(())
    }

    /// A renewal, and what of its failure gets reported: a definitive code
    /// ends the session with it; a transient failure keeps the session while
    /// its lifetime lasts (reported only when `report_transient`) and ends
    /// it with `SessionExpired` once the lifetime has run out.
    fn renew(&self, generation: u64, report_transient: bool) -> Result<(), AuthForgeError> {
        match self.renew_session(generation) {
            Ok(()) => Ok(()),
            Err(err) if err.is_fatal() => Err(err),
            Err(_) if self.lifetime_over() => Err(AuthForgeError::SessionExpired),
            Err(err) if report_transient => Err(err),
            Err(_) => Ok(()),
        }
    }

    /// The background check with online check-ins: one `/auth/heartbeat`.
    /// With `auto_renew`, a `session_expired` answer, or a transient failure
    /// once the session's lifetime is over, renews the session instead of
    /// ending it.
    fn online_check(&self, generation: u64) -> Result<(), AuthForgeError> {
        let err = match self.server_heartbeat_with_retry(generation) {
            Ok(()) => return Ok(()),
            Err(err) => err,
        };
        let lifetime_over = self.lifetime_over();
        if self.inner.cfg.auto_renew
            && (matches!(err, AuthForgeError::SessionExpired)
                || (err.is_transient() && lifetime_over))
        {
            return self.renew(generation, true);
        }
        // A transient failure can't extend the session past its lifetime.
        if err.is_transient() && lifetime_over {
            return Err(AuthForgeError::SessionExpired);
        }
        Err(err)
    }

    /// The background check in the default mode. Without `auto_renew`, no
    /// request: the session ends with `SessionExpired` once its lifetime has
    /// run out. With it: nothing while the session is young; one
    /// `/auth/heartbeat` when at most a fifth of the lifetime (or two check
    /// intervals, if more) is left; a renewal once the lifetime has run out
    /// or a check-in is answered `session_expired`. Only definitive failures
    /// are reported: a failed refresh is tried again at the next check.
    fn default_mode_check(&self, generation: u64) -> Result<(), AuthForgeError> {
        let (left, lifetime) = {
            let state = self.lock_state()?;
            (
                self.inner.seconds_left(&state),
                state.clocks.map_or(0.0, |clocks| clocks.lifetime),
            )
        };
        if !self.inner.cfg.auto_renew {
            return if left <= 0.0 {
                Err(AuthForgeError::SessionExpired)
            } else {
                Ok(())
            };
        }
        if left <= 0.0 {
            return self.renew(generation, false);
        }
        let refresh_window = (lifetime / 5.0).max(2.0 * self.inner.cfg.heartbeat_interval as f64);
        if left > refresh_window {
            return Ok(());
        }
        match self.server_heartbeat_with_retry(generation) {
            Err(AuthForgeError::SessionExpired) => self.renew(generation, false),
            Err(err) if err.is_fatal() => Err(err),
            _ => Ok(()),
        }
    }

    /// `true` once the online session's lifetime has run out, or there is no
    /// online session.
    fn lifetime_over(&self) -> bool {
        self.inner
            .state
            .lock()
            .map(|state| self.inner.session_ran_out(&state))
            .unwrap_or(true)
    }

    fn post_json<T: Serialize>(
        &self,
        path: &str,
        body: &T,
        invoke_on_network_failure: bool,
        timeout_secs: u64,
        background: bool,
    ) -> Result<(SignedResponse, Option<String>), AuthForgeError> {
        if self.inner.cfg.refused_api_base_url {
            return Err(AuthForgeError::Other(format!(
                "insecure_api_base_url: {} is plain http to another machine; use https (plain http is accepted only for localhost, 127.0.0.1 and ::1)",
                self.inner.cfg.api_base_url
            )));
        }
        let agent = build_agent(timeout_secs);
        let url = format!("{}{}", self.inner.cfg.api_base_url, path);
        let base_value = serde_json::to_value(body)
            .map_err(|err| AuthForgeError::Other(format!("serialize_request_failed: {err}")))?;

        let mut rate_attempt = 0;
        let mut network_retried = false;
        let mut first_attempt = true;
        loop {
            // Every attempt carries a nonce of its own: the server records a
            // nonce before it answers, so a retry after a lost response (or
            // a rate limit) with the same nonce would be a replay. The
            // response is checked against the nonce of the attempt that got it.
            let mut request_value = base_value.clone();
            let used_nonce = if first_attempt {
                extract_nonce(&request_value)
            } else {
                refresh_nonce(&mut request_value)?
            };
            first_attempt = false;

            let response = agent
                .post(&url)
                .set(SDK_HEADER_NAME, SDK_HEADER_VALUE)
                .send_json(request_value);
            let (status_code, parsed) = match response {
                Ok(resp) => {
                    let status_code = resp.status();
                    (
                        status_code,
                        parse_signed_response(resp.into_string().unwrap_or_default())?,
                    )
                }
                Err(UreqError::Status(status_code, response)) => {
                    let body_text = response.into_string().unwrap_or_default();
                    let parsed = parse_signed_response(body_text)
                        .ok()
                        .filter(|parsed| !parsed.status.is_null() || parsed.error.is_some())
                        .ok_or_else(|| {
                            AuthForgeError::Other(format!("http_error_{status_code}"))
                        })?;
                    (status_code, parsed)
                }
                // No HTTP response at all (refused, reset, closed before an
                // answer, timed out): the only case retried once. Any HTTP
                // response is final, except a rate limit (below).
                Err(UreqError::Transport(err)) => {
                    if !network_retried {
                        network_retried = true;
                        if !self.inner.retry_pause(Duration::from_secs(2), background) {
                            return Err(stopped_error());
                        }
                        continue;
                    }
                    if invoke_on_network_failure {
                        if let Some(callback) = &self.inner.cfg.on_failure {
                            callback("network_error");
                        }
                    }
                    let detail = if is_timeout(&err) {
                        format!("timeout: {err}")
                    } else {
                        err.to_string()
                    };
                    return Err(AuthForgeError::NetworkError(detail));
                }
            };
            // no_credits / app_burn_cap_reached / demo_quota_exceeded also use
            // HTTP 429 but are not worth retrying; only retry a genuine rate limit.
            let has_error_code = parsed
                .error
                .as_deref()
                .is_some_and(|code| !code.trim().is_empty());
            let is_rate_limited = response_error_code(&parsed).as_deref() == Some("rate_limited")
                || (status_code == 429 && !has_error_code);
            if is_rate_limited && rate_attempt < 2 {
                let pause = Duration::from_secs(if rate_attempt == 0 { 2 } else { 5 });
                if !self.inner.retry_pause(pause, background) {
                    return Err(stopped_error());
                }
                rate_attempt += 1;
                continue;
            }
            return Ok((parsed, used_nonce));
        }
    }

    /// Checks the signature, then the nonce echo, then that the payload was
    /// issued for this client's HWID and `license_key` (the one sent, or the
    /// session's for a check-in): `/auth/validate`, `/auth/renew` and
    /// `/auth/heartbeat` sign both. A payload issued for another device or
    /// license fails with `SignatureMismatch`, like a payload the server
    /// never signed.
    fn verify_signed_response(
        &self,
        response: SignedResponse,
        expected_nonce: &str,
        license_key: &str,
    ) -> Result<SignedPayload, AuthForgeError> {
        if !is_success_status(&response.status) {
            return Err(self.failure_from(&response, license_key, expected_nonce));
        }

        let payload_b64 = signed_part_text(response.payload, "missing_payload")?;
        let signature = signed_part_text(response.signature, "missing_signature")?;

        if !verify_payload_signature_ed25519_any(
            &payload_b64,
            &signature,
            &self.inner.cfg.public_keys,
        )? {
            return Err(AuthForgeError::SignatureMismatch);
        }

        let payload_bytes = decode_base64_any(&payload_b64)?;
        // A refusal the server signed (the kill switch, a sign-out) says
        // "status":"failed" inside the payload. It is never a session,
        // whatever the unsigned status beside the payload says: that one can
        // be changed on the way. It is no verdict on the license either, so
        // the code is a transient one.
        if signed_status_is_failed(&payload_bytes) {
            return Err(AuthForgeError::Other(
                "unexpected_response: the signed payload is a refusal, the answer says success"
                    .to_string(),
            ));
        }
        let payload: SignedPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|err| AuthForgeError::Other(format!("invalid_payload_json: {err}")))?;

        if payload.nonce != expected_nonce {
            return Err(AuthForgeError::ReplayDetected);
        }

        // A valid signature only proves the server issued this response to
        // someone. Without this check a proxy could answer every machine
        // with the response to one purchased license.
        if !payload_echoes(&payload, "hwid", self.inner.hwid())
            || !payload_echoes(&payload, "licenseKey", license_key)
        {
            return Err(AuthForgeError::SignatureMismatch);
        }

        Ok(payload)
    }

    /// The failure of an answer whose unsigned `status` is not a success, to
    /// the request this client sent with `license_key` (for a check-in, the
    /// license key of its session), its HWID and `nonce` (the nonce of the
    /// attempt that was answered). See [`failure_from`].
    fn failure_from(
        &self,
        response: &SignedResponse,
        license_key: &str,
        nonce: &str,
    ) -> AuthForgeError {
        failure_from(
            response,
            &self.inner.cfg.app_id,
            &self.inner.cfg.public_keys,
            &RefusedRequest {
                license_key,
                hwid: self.inner.hwid(),
                nonce: Some(nonce),
            },
        )
    }

    fn start_heartbeat_thread(&self) {
        // Offline sessions have no grace period and no online check-ins: the
        // file's own expires_at is the only clock. Never start a thread for them.
        let offline = self
            .inner
            .state
            .lock()
            .map(|state| state.session_kind == Some(SessionKind::Offline))
            .unwrap_or(false);
        if offline {
            return;
        }
        self.stop_heartbeat_thread();
        self.inner.stop_signal.store(false, Ordering::SeqCst);
        if !self.inner.start_background_checks {
            return;
        }

        let client = AuthForgeClient {
            inner: Arc::clone(&self.inner),
            worker: true,
        };
        let interval = self.inner.cfg.heartbeat_interval;
        // Held across spawn so the worker can't check whether it is still
        // the registered worker before its handle is stored.
        let mut lock = self
            .inner
            .heartbeat_handle
            .lock()
            .expect("authforge heartbeat mutex poisoned in start_heartbeat_thread");
        let handle = thread::spawn(move || {
            let inner = Arc::clone(&client.inner);
            let mut deadline = Instant::now() + Duration::from_secs(interval);

            while !inner.stop_signal.load(Ordering::SeqCst) {
                if inner.wait_until_heartbeat_deadline(deadline) {
                    break;
                }
                if inner.stop_signal.load(Ordering::SeqCst) {
                    break;
                }
                if !client.heartbeat_tick() || !client.is_current_heartbeat_worker() {
                    break;
                }
                deadline = Instant::now() + Duration::from_secs(interval);
            }
        });
        *lock = Some(handle);
    }

    /// Runs one background check ([`Self::online_check`] or
    /// [`Self::default_mode_check`]) and reports whether checks should
    /// continue. Without an online session (logged out, ended, or an offline
    /// file) it does nothing. A failure the check reports is passed to the
    /// callback once: a transient one keeps the session (with no callback
    /// set it prints a one-line warning to stderr), a definitive one clears
    /// the session first (as [`Self::logout`] does). A failure that arrives
    /// after `logout` or a new `login` is dropped.
    fn heartbeat_tick(&self) -> bool {
        let generation = match self.inner.state.lock() {
            Ok(state) if state.has_online_session() => state.generation,
            _ => return false,
        };
        let result = if self.inner.cfg.online_heartbeat {
            self.online_check(generation)
        } else {
            self.default_mode_check(generation)
        };
        let failure = match result {
            Ok(()) => {
                if !self.is_stale_heartbeat(generation) {
                    self.deliver_messages();
                }
                return !self.is_stale_heartbeat(generation);
            }
            Err(err) => err,
        };
        if self.is_stale_heartbeat(generation) {
            return false;
        }
        let fatal = failure.is_fatal();
        if fatal && !self.end_session(generation) {
            return false;
        }
        if let Some(callback) = &self.inner.cfg.on_heartbeat_failure {
            callback(&failure);
        } else if let Some(callback) = &self.inner.cfg.on_failure {
            callback(&failure.to_string());
        } else if !fatal {
            (self.inner.warn)(&format!(
                "AuthForge: background check failed ({}); retrying next interval",
                failure.code()
            ));
        }
        !fatal
    }

    fn session_generation(&self) -> u64 {
        self.inner
            .state
            .lock()
            .map(|state| state.generation)
            .unwrap_or_default()
    }

    /// `true` once `logout` or a new `login` replaced the session a check
    /// started for.
    fn is_stale_heartbeat(&self, generation: u64) -> bool {
        self.inner.stop_signal.load(Ordering::SeqCst) || self.session_generation() != generation
    }

    /// Clears the session and stops check-ins like [`Self::logout`], unless
    /// the session `generation` identifies was already replaced. The worker
    /// keeps its join handle; `logout`, `login` and drop reclaim it.
    fn end_session(&self, generation: u64) -> bool {
        {
            let Ok(mut state) = self.inner.state.lock() else {
                return false;
            };
            if state.generation != generation {
                return false;
            }
            state.generation += 1;
            state.clear();
            // Still under the state lock: a login that replaces this session
            // afterwards clears the flag for its own worker.
            self.inner.request_stop();
        }
        true
    }

    /// `false` once `logout` or a new `login` replaced this worker.
    fn is_current_heartbeat_worker(&self) -> bool {
        !self.inner.stop_signal.load(Ordering::SeqCst)
            && self
                .inner
                .heartbeat_handle
                .lock()
                .map(|slot| {
                    slot.as_ref()
                        .is_some_and(|handle| handle.thread().id() == thread::current().id())
                })
                .unwrap_or(false)
    }

    /// Removes the join handle quickly; caller must [`JoinHandle::join`] or drop
    /// (detach) without holding [`ClientInner::heartbeat_handle`].
    fn take_heartbeat_worker(&self) -> Option<JoinHandle<()>> {
        self.inner
            .heartbeat_handle
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    fn join_heartbeat_worker_if_running(&self) {
        if let Some(handle) = self.take_heartbeat_worker() {
            // Failure callbacks run on the worker, which can't join itself.
            if handle.thread().id() != thread::current().id() {
                let _ = handle.join();
            }
        }
    }

    /// Drops the join handle without blocking on the worker (typically stuck in
    /// HTTP). The worker still observes [`ClientInner::stop_signal`] and skips
    /// session writes after a late heartbeat response.
    fn detach_heartbeat_worker_if_running(&self) {
        if let Some(handle) = self.take_heartbeat_worker() {
            drop(handle);
        }
    }

    fn stop_heartbeat_thread(&self) {
        self.inner.request_stop();
        self.join_heartbeat_worker_if_running();
    }
}

impl Clone for AuthForgeClient {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            worker: false,
        }
    }
}

impl Drop for AuthForgeClient {
    /// Stops background checks without waiting for one in flight: the
    /// worker keeps its own reference to the client's state, writes nothing
    /// once stopped, and exits when its request returns (at most the
    /// background request timeout).
    fn drop(&mut self) {
        if !self.worker {
            self.inner.request_stop();
            self.detach_heartbeat_worker_if_running();
        }
    }
}

#[cfg(test)]
mod mock_http {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    /// Reads the whole request, headers plus `Content-Length` body. Closing a
    /// socket with unread request bytes resets the connection on Windows, and
    /// the client reports that as a network error.
    /// Returns the raw request bytes for tests that inspect them.
    pub(crate) fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(end) = data.windows(4).position(|window| window == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                let length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .and_then(|value| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if data.len() >= end + 4 + length {
                    return data;
                }
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return data,
                Ok(read) => data.extend_from_slice(&buf[..read]),
            }
        }
    }

    pub(crate) fn write_response(stream: &mut TcpStream, status: u16, body: &str) {
        let response = format!(
            "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
    }
}

#[cfg(test)]
mod self_serve_activation_tests;

#[cfg(test)]
mod wire_tests;

#[cfg(test)]
mod rate_limit_tests;

#[cfg(test)]
mod session_test_server;

#[cfg(test)]
mod renewal_tests;

#[cfg(test)]
mod signed_refusal_tests;

#[cfg(test)]
mod session_scenario_tests;

#[cfg(test)]
mod update_window_tests;

#[cfg(test)]
mod app_secret_tests;

#[cfg(test)]
mod message_tests;

#[cfg(test)]
mod hwid_report_tests;

#[cfg(test)]
mod validate_license_tests {
    use super::mock_http::{read_request, write_response};
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn validate_license_success_and_error_leave_session_inactive() {
        let raw = include_str!("../test_vectors.json");
        let vectors: Value = serde_json::from_str(raw).expect("vectors");
        let cases = vectors["cases"].as_array().expect("cases");
        let success = cases
            .iter()
            .find(|c| c["id"] == "validate_success")
            .expect("validate_success");
        let public_key = vectors["publicKey"].as_str().unwrap();

        let run_server = |body: String| {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().unwrap();
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                read_request(&mut stream);
                write_response(&mut stream, 200, &body);
            });
            addr
        };

        let ok_body = serde_json::json!({
            "status": "ok",
            "payload": success["payload"],
            "signature": success["signature"],
            "keyId": "signing-key-1",
        })
        .to_string();
        let addr_ok = run_server(ok_body);
        TEST_NONCE.with(|nonce| *nonce.borrow_mut() = Some("nonce-validate-001".to_string()));
        let client_ok = AuthForgeClient::new(AuthForgeConfig {
            app_id: "app".into(),
            app_secret: "secret".into(),
            public_key: public_key.into(),
            api_base_url: format!("http://{}", addr_ok),
            ..Default::default()
        });
        let result = client_ok.validate_license("key").expect("validate");
        assert_eq!(result.session_token, "session.validate.token");
        assert!(!client_ok.is_authenticated());
        TEST_NONCE.with(|nonce| *nonce.borrow_mut() = None);

        // Rotation set: bogus key first, real key second. validate_license
        // must succeed because the *second* key in the trust list matches
        // the server's signature — exercising the multi-key fallback path.
        let ok_body_rotation = serde_json::json!({
            "status": "ok",
            "payload": success["payload"],
            "signature": success["signature"],
            "keyId": "signing-key-1",
        })
        .to_string();
        let addr_rotation = run_server(ok_body_rotation);
        TEST_NONCE.with(|nonce| *nonce.borrow_mut() = Some("nonce-validate-001".to_string()));
        let client_rotation = AuthForgeClient::new(AuthForgeConfig {
            app_id: "app".into(),
            app_secret: "secret".into(),
            public_keys: vec![
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                public_key.into(),
            ],
            api_base_url: format!("http://{}", addr_rotation),
            ..Default::default()
        });
        let rotation_result = client_rotation
            .validate_license("key")
            .expect("validate with rotation set");
        assert_eq!(rotation_result.session_token, "session.validate.token");
        TEST_NONCE.with(|nonce| *nonce.borrow_mut() = None);

        let err_body = r#"{"status":"invalid_key","error":"invalid_key"}"#.to_string();
        let addr_err = run_server(err_body);
        let client_err = AuthForgeClient::new(AuthForgeConfig {
            app_id: "app".into(),
            app_secret: "secret".into(),
            public_key: "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=".into(),
            api_base_url: format!("http://{}", addr_err),
            ..Default::default()
        });
        let err = client_err.validate_license("bad").unwrap_err();
        assert!(matches!(err, AuthForgeError::InvalidKey), "{err:?}");
        assert!(!client_err.is_authenticated());
    }

    #[test]
    fn plain_http_is_refused_except_for_this_machine() {
        for url in [
            "https://auth.authforge.cc",
            "HTTPS://example.com/api",
            "http://127.0.0.1:8080",
            "http://localhost",
            "http://LOCALHOST:3000/base",
            "http://[::1]:9000",
            "http://user:pass@localhost:1/",
        ] {
            assert!(!is_refused_base_url(url), "{url}");
        }
        for url in [
            "http://auth.authforge.cc",
            "HTTP://example.com",
            "http://127.0.0.2",
            "http://10.0.0.1:80",
            "http://localhost.example.com",
            "http://[::2]:9000",
            "http://localhost@example.com",
            "http://",
        ] {
            assert!(is_refused_base_url(url), "{url}");
        }

        let client = AuthForgeClient::new(AuthForgeConfig {
            app_id: "app".into(),
            app_secret: "secret".into(),
            public_key: "0wRcYWn44wk9tHOisXgso1wbtUqpFdy0IeMk4HXDiNc=".into(),
            api_base_url: "http://auth.example.invalid/".into(),
            ..Default::default()
        });
        for err in [
            client.login("key").expect_err("login"),
            client.validate_license("key").expect_err("validate"),
            client
                .self_ban(Some("key"), None, false, true, false)
                .expect_err("self-ban"),
        ] {
            assert_eq!(err.code(), "insecure_api_base_url", "{err}");
            assert!(err.is_fatal());
        }
        assert!(!client.is_authenticated());
    }

    #[test]
    fn default_config_uses_grace_period() {
        let config = AuthForgeConfig::default();
        assert!(!config.online_heartbeat);
        let client = AuthForgeClient::new(config);
        assert!(!client.inner.cfg.online_heartbeat);
    }

    #[test]
    #[allow(deprecated)]
    fn deprecated_server_mode_maps_to_online_check_ins() {
        let client = AuthForgeClient::new(AuthForgeConfig {
            heartbeat_mode: HeartbeatMode::Server,
            ..Default::default()
        });
        assert!(client.inner.cfg.online_heartbeat);
    }

    #[test]
    fn online_heartbeat_flag_enables_online_check_ins() {
        let client = AuthForgeClient::new(AuthForgeConfig {
            online_heartbeat: true,
            ..Default::default()
        });
        assert!(client.inner.cfg.online_heartbeat);
    }
}

#[cfg(test)]
mod heartbeat_tests {
    use super::mock_http::{read_request, write_response};
    use super::*;
    use std::cell::RefCell;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    const HEARTBEAT_NONCE: &str = "nonce-heartbeat-001";
    const SEED_TOKEN: &str = "seed.session.token";
    const WAIT: Duration = Duration::from_secs(10);

    thread_local! {
        static SLEEPS: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
    }

    fn record_sleep(duration: Duration) {
        SLEEPS.with(|sleeps| sleeps.borrow_mut().push(duration));
    }

    fn take_sleeps() -> Vec<Duration> {
        SLEEPS.with(|sleeps| std::mem::take(&mut *sleeps.borrow_mut()))
    }

    thread_local! {
        static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    fn record_warning(message: &str) {
        WARNINGS.with(|warnings| warnings.borrow_mut().push(message.to_string()));
    }

    fn take_warnings() -> Vec<String> {
        WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()))
    }

    fn use_heartbeat_nonce() {
        TEST_NONCE.with(|nonce| *nonce.borrow_mut() = Some(HEARTBEAT_NONCE.to_string()));
    }

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../test_vectors.json")).expect("vectors")
    }

    fn signed_body(id: &str) -> String {
        let vectors = vectors();
        let case = vectors["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["id"] == id)
            .expect("vector case")
            .clone();
        serde_json::json!({
            "status": "ok",
            "payload": case["payload"],
            "signature": case["signature"]
        })
        .to_string()
    }

    enum Reply {
        Respond(u16, String),
        Hang(Duration),
        Gated {
            reached: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
            status: u16,
            body: String,
        },
    }

    fn raw(status: u16, body: &str) -> Reply {
        Reply::Respond(status, body.to_string())
    }

    fn failed(status: u16, code: &str) -> Reply {
        Reply::Respond(status, format!(r#"{{"status":"failed","error":"{code}"}}"#))
    }

    /// Serves one scripted reply per connection, then closes the port.
    struct MockServer {
        url: String,
        requests: Arc<AtomicUsize>,
    }

    impl MockServer {
        fn start(replies: Vec<Reply>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let url = format!("http://{}", listener.local_addr().expect("addr"));
            let requests = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&requests);
            thread::spawn(move || {
                for reply in replies {
                    let Ok((mut stream, _)) = listener.accept() else {
                        return;
                    };
                    read_request(&mut stream);
                    counter.fetch_add(1, Ordering::SeqCst);
                    match reply {
                        Reply::Respond(status, body) => write_response(&mut stream, status, &body),
                        Reply::Hang(duration) => {
                            thread::spawn(move || {
                                thread::sleep(duration);
                                drop(stream);
                            });
                        }
                        Reply::Gated {
                            reached,
                            release,
                            status,
                            body,
                        } => {
                            let _ = reached.send(());
                            let _ = release.recv_timeout(WAIT);
                            write_response(&mut stream, status, &body);
                        }
                    }
                }
            });
            Self { url, requests }
        }

        fn requests(&self) -> usize {
            self.requests.load(Ordering::SeqCst)
        }
    }

    fn closed_port_url() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        format!("http://{}", listener.local_addr().expect("addr"))
    }

    fn seed_session(client: &AuthForgeClient, token: &str, expires_in: u64) {
        let mut state = client.inner.state.lock().expect("state");
        state.generation += 1;
        state.authenticated = true;
        state.session_kind = Some(SessionKind::Online);
        state.license_key = Some("key".to_string());
        state.session_token = Some(token.to_string());
        state.expires_in = Some(expires_in);
    }

    fn session_token(client: &AuthForgeClient) -> Option<String> {
        client
            .inner
            .state
            .lock()
            .expect("state")
            .session_token
            .clone()
    }

    fn client_with(url: &str, configure: impl FnOnce(&mut AuthForgeConfig)) -> AuthForgeClient {
        let mut config = AuthForgeConfig {
            app_id: "app".into(),
            app_secret: "secret".into(),
            public_key: vectors()["publicKey"].as_str().expect("key").into(),
            online_heartbeat: true,
            api_base_url: url.into(),
            heartbeat_request_timeout: Some(5),
            // These tests pin the 2.0.1 behaviour; renewal has its own below.
            auto_renew: false,
            ..Default::default()
        };
        configure(&mut config);
        let mut client = AuthForgeClient::new(config);
        // These tests seed a session without a login. A session implies a
        // settled HWID, so settle it here, before the warnings are recorded:
        // on a machine without an OS machine id the fallback warning is
        // then not counted as a test's own.
        client.hwid();
        let inner = Arc::get_mut(&mut client.inner).expect("unique client");
        inner.sleep = Some(record_sleep);
        inner.warn = record_warning;
        seed_session(&client, SEED_TOKEN, epoch_now() + 3600);
        client
    }

    struct Harness {
        client: AuthForgeClient,
        server: MockServer,
        failures: Arc<Mutex<Vec<AuthForgeError>>>,
    }

    impl Harness {
        fn new(replies: Vec<Reply>) -> Self {
            Self::with(replies, |_| {})
        }

        fn with(replies: Vec<Reply>, configure: impl FnOnce(&mut AuthForgeConfig)) -> Self {
            let server = MockServer::start(replies);
            let failures = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&failures);
            let client = client_with(&server.url, |config| {
                config.on_heartbeat_failure = Some(Box::new(move |err: &AuthForgeError| {
                    recorded.lock().expect("failures").push(err.clone());
                }));
                configure(config);
            });
            Self {
                client,
                server,
                failures,
            }
        }

        fn tick(&self) -> bool {
            use_heartbeat_nonce();
            take_sleeps();
            self.client.heartbeat_tick()
        }

        fn only_failure(&self) -> AuthForgeError {
            let failures = self.failures.lock().expect("failures");
            assert_eq!(failures.len(), 1, "{failures:?}");
            failures[0].clone()
        }

        fn assert_fatal(&self, keep_checking: bool, code: &str, requests: usize) {
            let failure = self.only_failure();
            assert!(!keep_checking, "{code}: tick should stop check-ins");
            assert_eq!(failure.code(), code, "{failure:?}");
            assert!(failure.is_fatal(), "{failure:?}");
            assert!(!self.client.is_authenticated(), "{code}");
            assert_eq!(session_token(&self.client), None, "{code}");
            assert!(
                self.client.inner.stop_signal.load(Ordering::SeqCst),
                "{code}"
            );
            assert_eq!(self.server.requests(), requests, "{code}");
        }

        fn assert_transient(&self, keep_checking: bool, code: &str, requests: usize) {
            let failure = self.only_failure();
            assert!(keep_checking, "{code}: tick should keep checking in");
            assert_eq!(failure.code(), code, "{failure:?}");
            assert!(failure.is_transient(), "{failure:?}");
            assert!(self.client.is_authenticated(), "{code}");
            assert_eq!(
                session_token(&self.client).as_deref(),
                Some(SEED_TOKEN),
                "{code}"
            );
            assert_eq!(self.server.requests(), requests, "{code}");
        }
    }

    #[test]
    fn definitive_codes_clear_the_session_without_retrying() {
        let cases = [
            ("revoked", 410),
            ("expired", 410),
            ("hwid_mismatch", 403),
            ("blocked", 403),
            ("app_disabled", 403),
            ("session_expired", 401),
            ("invalid_app", 401),
            ("malformed_request", 400),
        ];
        for (code, status) in cases {
            for status in [status, 200] {
                let harness = Harness::new(vec![failed(status, code)]);
                let keep_checking = harness.tick();
                harness.assert_fatal(keep_checking, code, 1);
                assert!(take_sleeps().is_empty(), "{code} {status}");
            }
        }
    }

    #[test]
    fn verdict_status_and_code_are_normalized() {
        let harness = Harness::new(vec![raw(
            200,
            r#"{"status":" FAILED ","error":" Revoked "}"#,
        )]);
        let keep_checking = harness.tick();
        harness.assert_fatal(keep_checking, "revoked", 1);
    }

    #[test]
    fn malformed_request_keeps_its_code() {
        let err = map_server_error("malformed_request");
        assert!(matches!(&err, AuthForgeError::MalformedRequest));
        assert_eq!(err.code(), "malformed_request");
        assert_eq!(err.to_string(), "malformed_request");
        assert!(err.is_fatal());
        assert!(matches!(
            map_server_error("bad_request"),
            AuthForgeError::BadRequest
        ));
    }

    #[test]
    fn tampered_signature_is_definitive() {
        let harness = Harness::new(vec![raw(200, &signed_body("tampered_payload"))]);
        let keep_checking = harness.tick();
        harness.assert_fatal(keep_checking, "signature_mismatch", 1);
    }

    #[test]
    fn rate_limited_retries_then_stays_transient() {
        let harness = Harness::new(vec![
            failed(429, "rate_limited"),
            failed(429, "rate_limited"),
            failed(429, "rate_limited"),
        ]);
        let keep_checking = harness.tick();
        harness.assert_transient(keep_checking, "rate_limited", 3);
        assert_eq!(
            take_sleeps(),
            vec![Duration::from_secs(2), Duration::from_secs(5)]
        );
    }

    #[test]
    fn transient_codes_keep_the_session() {
        let cases = [
            ("system_error", 500),
            ("server_error", 500),
            ("no_credits", 429),
            ("demo_quota_exceeded", 429),
            ("app_burn_cap_reached", 429),
            ("bad_request", 400),
            ("invalid_key", 401),
            ("brand_new_code", 403),
        ];
        for (code, status) in cases {
            let harness = Harness::new(vec![failed(status, code)]);
            let keep_checking = harness.tick();
            harness.assert_transient(keep_checking, code, 1);
            assert!(take_sleeps().is_empty(), "{code}");
        }
    }

    #[test]
    fn unparseable_bodies_are_transient() {
        let cases = [
            (403, "Forbidden", "http_error_403"),
            (500, "<html>Internal Server Error</html>", "http_error_500"),
            (502, "Bad Gateway", "http_error_502"),
            (503, "", "http_error_503"),
            (403, r#""revoked""#, "http_error_403"),
            (200, "", "invalid_json_response"),
            (200, "not json", "invalid_json_response"),
            (200, r#"["failed","revoked"]"#, "invalid_json_response"),
            (200, "null", "invalid_json_response"),
        ];
        for (status, body, code) in cases {
            let harness = Harness::new(vec![raw(status, body)]);
            let keep_checking = harness.tick();
            harness.assert_transient(keep_checking, code, 1);
        }
    }

    #[test]
    fn malformed_failure_bodies_are_unexpected_responses() {
        let cases = [
            (403, r#"{"error":"revoked"}"#),
            (200, r#"{"error":"revoked"}"#),
            (403, r#"{"status":"revoked"}"#),
            (200, r#"{"status":"revoked"}"#),
            (200, r#"{"status":"failed"}"#),
            (410, r#"{"status":"failed","error":"  "}"#),
            (200, r#"{"status":false,"error":"revoked"}"#),
        ];
        for (status, body) in cases {
            let harness = Harness::new(vec![raw(status, body)]);
            let keep_checking = harness.tick();
            harness.assert_transient(keep_checking, "unexpected_response", 1);
        }
        let harness = Harness::new(vec![raw(403, r#"{"status":"revoked"}"#)]);
        harness.tick();
        assert_eq!(
            harness.only_failure().to_string(),
            r#"unexpected_response: status="revoked", error=null"#
        );
    }

    #[test]
    fn network_error_is_transient_and_reported_once() {
        let failures = Arc::new(Mutex::new(Vec::new()));
        let messages = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded = Arc::clone(&failures);
        let legacy = Arc::clone(&messages);
        let client = client_with(&closed_port_url(), |config| {
            config.heartbeat_request_timeout = Some(15);
            config.on_heartbeat_failure = Some(Box::new(move |err: &AuthForgeError| {
                recorded.lock().expect("failures").push(err.clone());
            }));
            config.on_failure = Some(Box::new(move |message: &str| {
                legacy.lock().expect("messages").push(message.to_string());
            }));
        });
        take_sleeps();
        assert!(client.heartbeat_tick());
        let failures = failures.lock().expect("failures");
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].code(), "network_error", "{:?}", failures[0]);
        assert!(failures[0].is_transient());
        assert!(messages.lock().expect("messages").is_empty());
        assert!(client.is_authenticated());
        assert_eq!(take_sleeps(), vec![Duration::from_secs(2)]);
    }

    #[test]
    fn timeout_is_transient_and_reported_once() {
        let harness = Harness::with(
            vec![
                Reply::Hang(Duration::from_secs(4)),
                Reply::Hang(Duration::from_secs(4)),
            ],
            |config| config.heartbeat_request_timeout = Some(1),
        );
        let keep_checking = harness.tick();
        harness.assert_transient(keep_checking, "timeout", 2);
        let failure = harness.only_failure();
        assert!(
            matches!(&failure, AuthForgeError::NetworkError(detail) if detail.starts_with("timeout: "))
        );
        assert_eq!(take_sleeps(), vec![Duration::from_secs(2)]);
    }

    #[test]
    fn transient_failure_after_ttl_becomes_session_expired() {
        let harness = Harness::new(vec![failed(500, "system_error")]);
        seed_session(&harness.client, SEED_TOKEN, epoch_now() - 1);
        let keep_checking = harness.tick();
        harness.assert_fatal(keep_checking, "session_expired", 1);
        assert!(matches!(
            harness.only_failure(),
            AuthForgeError::SessionExpired
        ));
    }

    #[test]
    fn success_after_transient_failure_refreshes_the_session() {
        let harness = Harness::new(vec![
            failed(500, "system_error"),
            raw(200, &signed_body("heartbeat_success")),
        ]);
        assert!(harness.tick());
        assert!(harness.tick());
        assert_eq!(harness.only_failure().code(), "system_error");
        assert!(harness.client.is_authenticated());
        assert_eq!(
            session_token(&harness.client).as_deref(),
            Some("session.heartbeat.token")
        );
        assert_eq!(
            harness.client.inner.state.lock().expect("state").expires_in,
            Some(1_900_000_300)
        );
        assert_eq!(harness.server.requests(), 2);
    }

    #[test]
    fn grace_period_expiry_is_session_expired() {
        let harness = Harness::with(Vec::new(), |config| config.online_heartbeat = false);
        assert!(harness.tick());
        assert!(harness.failures.lock().expect("failures").is_empty());

        seed_session(&harness.client, SEED_TOKEN, epoch_now() - 1);
        let keep_checking = harness.tick();
        harness.assert_fatal(keep_checking, "session_expired", 0);
        assert!(matches!(
            harness.only_failure(),
            AuthForgeError::SessionExpired
        ));

        // A session that has ended is not checked again: no request, no callback.
        let harness = Harness::with(Vec::new(), |config| config.online_heartbeat = false);
        harness
            .client
            .inner
            .state
            .lock()
            .expect("state")
            .authenticated = false;
        assert!(!harness.tick());
        assert!(harness.failures.lock().expect("failures").is_empty());
        assert_eq!(harness.server.requests(), 0);
    }

    #[test]
    fn legacy_on_failure_receives_the_display_form() {
        let server = MockServer::start(vec![failed(410, "revoked")]);
        let messages = Arc::new(Mutex::new(Vec::<String>::new()));
        let legacy = Arc::clone(&messages);
        let client = client_with(&server.url, |config| {
            config.on_failure = Some(Box::new(move |message: &str| {
                legacy.lock().expect("messages").push(message.to_string());
            }));
        });
        use_heartbeat_nonce();
        assert!(!client.heartbeat_tick());
        assert_eq!(
            *messages.lock().expect("messages"),
            vec!["revoked".to_string()]
        );
        assert!(!client.is_authenticated());
    }

    #[test]
    fn without_callbacks_a_transient_failure_warns_and_keeps_checking_in() {
        let server = MockServer::start(vec![failed(503, "system_error")]);
        let client = client_with(&server.url, |_| {});
        take_warnings();
        use_heartbeat_nonce();
        assert!(client.heartbeat_tick());
        assert_eq!(
            take_warnings(),
            vec![
                "AuthForge: background check failed (system_error); retrying next interval"
                    .to_string()
            ]
        );
        assert!(client.is_authenticated());
        assert_eq!(session_token(&client).as_deref(), Some(SEED_TOKEN));
    }

    /// The Rust SDK never exits the process: with no callback a definitive
    /// failure, including the TTL-promoted `SessionExpired`, ends the session silently.
    #[test]
    fn without_callbacks_a_definitive_failure_ends_the_session_silently() {
        let cases = [
            (failed(410, "revoked"), epoch_now() + 3600),
            (failed(503, "system_error"), epoch_now() - 1),
        ];
        for (reply, expires_in) in cases {
            let server = MockServer::start(vec![reply]);
            let client = client_with(&server.url, |_| {});
            seed_session(&client, SEED_TOKEN, expires_in);
            take_warnings();
            use_heartbeat_nonce();
            assert!(!client.heartbeat_tick());
            assert!(take_warnings().is_empty());
            assert!(!client.is_authenticated());
            assert_eq!(session_token(&client), None);
        }
    }

    #[test]
    fn error_code_classification() {
        for code in DEFINITIVE_ERROR_CODES {
            assert!(!is_transient_error_code(code), "{code}");
        }
        for code in [
            "network_error",
            "timeout",
            "rate_limited",
            "system_error",
            "server_error",
            "invalid_json_response",
            "unexpected_response",
            "http_error_400",
            "http_error_403",
            "http_error_404",
            "http_error_500",
            "http_error_502",
            "no_credits",
            "demo_quota_exceeded",
            "app_burn_cap_reached",
            "bad_request",
            "invalid_key",
            "replay_detected",
            "revoke_requires_session",
            "missing_session_token",
            "state_lock_failed",
            "missing_payload",
            "brand_new_code",
            "",
        ] {
            assert!(is_transient_error_code(code), "{code}");
        }
        assert!(AuthForgeError::Revoked.is_fatal());
        assert!(AuthForgeError::SessionExpired.is_fatal());
        assert!(AuthForgeError::MalformedRequest.is_fatal());
        assert!(AuthForgeError::BadRequest.is_transient());
        assert!(AuthForgeError::SignatureMismatch.is_fatal());
        assert!(AuthForgeError::NoCredits.is_transient());
        assert!(AuthForgeError::ReplayDetected.is_transient());
        assert!(AuthForgeError::Other("brand_new_code".into()).is_transient());
        let timeout = AuthForgeError::NetworkError("timeout: read timed out".into());
        assert_eq!(timeout.code(), "timeout");
        assert_eq!(timeout.to_string(), "timeout: read timed out");
        let network = AuthForgeError::NetworkError("connection refused".into());
        assert_eq!(network.code(), "network_error");
        assert_eq!(network.to_string(), "network_error: connection refused");
        assert_eq!(AuthForgeError::HwidMismatch.to_string(), "hwid_mismatch");
    }

    #[test]
    fn callback_can_logout_and_query_the_client() {
        for (reply, fatal) in [
            (failed(500, "system_error"), false),
            (failed(403, "revoked"), true),
        ] {
            let server = MockServer::start(vec![reply]);
            let slot = Arc::new(Mutex::new(None::<AuthForgeClient>));
            let (seen_tx, seen_rx) = mpsc::channel::<(bool, bool)>();
            let seen_tx = Mutex::new(seen_tx);
            let callback_slot = Arc::clone(&slot);
            let client = client_with(&server.url, |config| {
                config.on_heartbeat_failure = Some(Box::new(move |_err: &AuthForgeError| {
                    let guard = callback_slot.lock().expect("slot");
                    let client = guard.as_ref().expect("client");
                    let before = client.is_authenticated();
                    client.logout();
                    let after = client.is_authenticated();
                    let _ = seen_tx.lock().expect("sender").send((before, after));
                }));
            });
            let ticker = client.clone();
            *slot.lock().expect("slot") = Some(client);

            let (done_tx, done_rx) = mpsc::channel();
            thread::spawn(move || {
                use_heartbeat_nonce();
                let _ = done_tx.send(ticker.heartbeat_tick());
            });
            let keep_checking = done_rx
                .recv_timeout(WAIT)
                .expect("tick finished without deadlock");
            let (before, after) = seen_rx.recv_timeout(WAIT).expect("callback ran");
            assert_eq!(keep_checking, !fatal);
            assert_eq!(before, !fatal);
            assert!(!after);
            slot.lock().expect("slot").take();
        }
    }

    struct DropSignal(Mutex<mpsc::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            if let Ok(sender) = self.0.lock() {
                let _ = sender.send(());
            }
        }
    }

    #[test]
    fn callback_can_drop_the_last_client_on_the_worker() {
        for (online, reply) in [(false, None), (true, Some(failed(500, "system_error")))] {
            let server = MockServer::start(reply.into_iter().collect());
            let slot = Arc::new(Mutex::new(None::<AuthForgeClient>));
            let (called_tx, called_rx) = mpsc::channel::<()>();
            let called_tx = Mutex::new(called_tx);
            let (dropped_tx, dropped_rx) = mpsc::channel::<()>();
            let dropped = DropSignal(Mutex::new(dropped_tx));
            let callback_slot = Arc::clone(&slot);
            let mut client = client_with(&server.url, |config| {
                config.online_heartbeat = online;
                config.on_heartbeat_failure = Some(Box::new(move |_err: &AuthForgeError| {
                    let _ = &dropped;
                    let client = callback_slot.lock().expect("slot").take();
                    drop(client);
                    let _ = called_tx.lock().expect("sender").send(());
                }));
            });
            Arc::get_mut(&mut client.inner)
                .expect("unique client")
                .cfg
                .heartbeat_interval = 0;
            if !online {
                seed_session(&client, SEED_TOKEN, epoch_now() - 1);
            }

            let mut guard = slot.lock().expect("slot");
            guard.insert(client).start_heartbeat_thread();
            drop(guard);

            called_rx
                .recv_timeout(WAIT)
                .expect("callback dropped the client");
            dropped_rx
                .recv_timeout(WAIT)
                .expect("worker exited and released the client");
            assert!(slot.lock().expect("slot").is_none());
        }
    }

    /// SDK-CPP-DTOR-1, Rust part: dropping the client never waits for the
    /// background thread's request.
    #[test]
    fn dropping_the_client_does_not_wait_for_a_check_in_in_flight() {
        let (reached_tx, reached_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let server = MockServer::start(vec![Reply::Gated {
            reached: reached_tx,
            release: release_rx,
            status: 500,
            body: r#"{"status":"failed","error":"system_error"}"#.to_string(),
        }]);
        let mut client = client_with(&server.url, |config| {
            config.heartbeat_request_timeout = Some(30);
        });
        Arc::get_mut(&mut client.inner)
            .expect("unique client")
            .cfg
            .heartbeat_interval = 0;
        client.start_heartbeat_thread();
        reached_rx.recv_timeout(WAIT).expect("check-in in flight");
        let started = Instant::now();
        drop(client);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "drop waited {:?}",
            started.elapsed()
        );
        let _ = release_tx.send(());
    }

    /// A stop during the pause before a retry ends the pause at once, and
    /// the retry is not sent.
    #[test]
    fn stopping_wakes_a_check_in_waiting_to_retry() {
        let server = MockServer::start(vec![failed(429, "rate_limited")]);
        let mut client = client_with(&server.url, |_| {});
        let inner = Arc::get_mut(&mut client.inner).expect("unique client");
        inner.cfg.heartbeat_interval = 0;
        inner.sleep = None;
        client.start_heartbeat_thread();
        let deadline = Instant::now() + WAIT;
        while server.requests() == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(server.requests(), 1);
        let started = Instant::now();
        client.stop_heartbeat_thread();
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "the retry pause was not interrupted: {:?}",
            started.elapsed()
        );
        assert_eq!(server.requests(), 1);
    }

    #[test]
    fn late_heartbeat_response_cannot_restore_a_replaced_session() {
        for body in [
            signed_body("heartbeat_success"),
            r#"{"status":"failed","error":"revoked"}"#.to_string(),
        ] {
            for relogin in [false, true] {
                let (reached_tx, reached_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel();
                let harness = Harness::new(vec![Reply::Gated {
                    reached: reached_tx,
                    release: release_rx,
                    status: 200,
                    body: body.clone(),
                }]);
                let ticker = harness.client.clone();
                let tick = thread::spawn(move || {
                    use_heartbeat_nonce();
                    ticker.heartbeat_tick()
                });
                reached_rx.recv_timeout(WAIT).expect("heartbeat in flight");
                harness.client.logout();
                if relogin {
                    seed_session(
                        &harness.client,
                        "replacement.session.token",
                        epoch_now() + 3600,
                    );
                    harness
                        .client
                        .inner
                        .stop_signal
                        .store(false, Ordering::SeqCst);
                }
                release_tx.send(()).expect("release");
                tick.join().expect("tick thread");

                assert!(harness.failures.lock().expect("failures").is_empty());
                if relogin {
                    assert!(harness.client.is_authenticated());
                    assert_eq!(
                        session_token(&harness.client).as_deref(),
                        Some("replacement.session.token")
                    );
                } else {
                    assert!(!harness.client.is_authenticated());
                    assert_eq!(session_token(&harness.client), None);
                }
            }
        }
    }
}

pub fn verify_payload_signature_ed25519(
    payload_base64: &str,
    signature_base64: &str,
    public_key_base64: &str,
) -> Result<bool, AuthForgeError> {
    let public_key_bytes = decode_base64_any(public_key_base64).map_err(|err| {
        AuthForgeError::Other(format!("public_key_base64_decode_failed: {err:?}"))
    })?;
    if public_key_bytes.len() != 32 {
        return Err(AuthForgeError::Other(
            "invalid_public_key_length".to_string(),
        ));
    }
    let key_array: [u8; 32] = public_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| AuthForgeError::Other("invalid_public_key_bytes".to_string()))?;
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|err| AuthForgeError::Other(format!("invalid_public_key: {err}")))?;

    let signature_bytes = decode_base64_any(signature_base64)
        .map_err(|err| AuthForgeError::Other(format!("signature_base64_decode_failed: {err:?}")))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|err| AuthForgeError::Other(format!("invalid_signature_bytes: {err}")))?;

    Ok(verifying_key
        .verify(payload_base64.as_bytes(), &signature)
        .is_ok())
}

/// Multi-key variant: returns `Ok(true)` if the signature matches *any* key
/// in `public_keys`. Used internally so the SDK keeps verifying during a
/// server-side rotation; entries that are malformed are skipped rather than
/// causing the whole call to fail.
pub fn verify_payload_signature_ed25519_any(
    payload_base64: &str,
    signature_base64: &str,
    public_keys: &[String],
) -> Result<bool, AuthForgeError> {
    if public_keys.is_empty() {
        return Ok(false);
    }
    let signature_bytes = decode_base64_any(signature_base64)
        .map_err(|err| AuthForgeError::Other(format!("signature_base64_decode_failed: {err:?}")))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|err| AuthForgeError::Other(format!("invalid_signature_bytes: {err}")))?;

    let payload_bytes = payload_base64.as_bytes();
    for key_b64 in public_keys {
        let public_key_bytes = match decode_base64_any(key_b64) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        if public_key_bytes.len() != 32 {
            continue;
        }
        let key_array: [u8; 32] = match public_key_bytes.as_slice().try_into() {
            Ok(arr) => arr,
            Err(_) => continue,
        };
        let verifying_key = match VerifyingKey::from_bytes(&key_array) {
            Ok(vk) => vk,
            Err(_) => continue,
        };
        if verifying_key.verify(payload_bytes, &signature).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Build the canonical trust list from the two public-key fields, in order
/// of preference. Trims, splits comma-separated `public_key` strings, and
/// deduplicates while preserving order.
fn collect_public_keys(rotation_set: &[String], primary: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        if !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    };
    for key in rotation_set {
        push(key);
    }
    if primary.contains(',') {
        for segment in primary.split(',') {
            push(segment);
        }
    } else {
        push(primary);
    }
    out
}

fn is_timeout(err: &ureq::Transport) -> bool {
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                return true;
            }
        }
        source = cause.source();
    }
    err.to_string().to_ascii_lowercase().contains("timed out")
}

fn parse_signed_response(body: String) -> Result<SignedResponse, AuthForgeError> {
    let value = serde_json::from_str::<Value>(&body)
        .map_err(|err| AuthForgeError::NetworkError(format!("invalid_json_response: {err}")))?;
    if !value.is_object() {
        return Err(AuthForgeError::NetworkError(
            "invalid_json_response: expected a JSON object".to_string(),
        ));
    }
    let invalid = |err: serde_json::Error| {
        AuthForgeError::NetworkError(format!("invalid_json_response: {err}"))
    };
    let response = serde_json::from_value::<SignedResponse>(value).map_err(invalid)?;
    // An answer that says success carries its signed part as text; with
    // anything else it is unparseable, as it was when both were typed as
    // text. In a refusal such a part is read by `read_signed_failure`.
    if is_success_status(&response.status) {
        for part in [&response.payload, &response.signature]
            .into_iter()
            .flatten()
            .filter(|part| !part.is_string())
        {
            serde_json::from_value::<String>(part.clone()).map_err(invalid)?;
        }
    }
    Ok(response)
}

/// The text of a signed part (`payload`, `signature`) of an answer that says
/// success, or the code `missing` without it.
fn signed_part_text(part: Option<Value>, missing: &str) -> Result<String, AuthForgeError> {
    match part {
        Some(Value::String(text)) => Ok(text),
        _ => Err(AuthForgeError::Other(missing.to_string())),
    }
}

/// A failed check-in is an AuthForge verdict only when the body carries
/// `"status": "failed"` and a non-empty `error`; for any other failure body
/// this returns the transient `unexpected_response`. `None` for a verdict,
/// which [`failure_from`] then reads.
fn malformed_check_in_failure(response: &SignedResponse) -> Option<AuthForgeError> {
    let failed = response
        .status
        .as_str()
        .is_some_and(|status| status.trim().eq_ignore_ascii_case("failed"));
    match response.error.as_deref().map(str::trim) {
        Some(code) if failed && !code.is_empty() => None,
        _ => Some(AuthForgeError::Other(format!(
            "unexpected_response: status={}, error={}",
            response.status,
            Value::from(response.error.clone())
        ))),
    }
}

/// What a failed answer has to be bound to: the license key, the HWID and
/// the nonce this client sent in the request it answers (after a retry, the
/// nonce of the attempt that was answered; for a check-in, the license key
/// of the client's session). The SDK always sends a nonce; `None` is a
/// request that carried none.
struct RefusedRequest<'a> {
    license_key: &'a str,
    hwid: &'a str,
    nonce: Option<&'a str>,
}

/// What [`read_signed_failure`] found in a failed answer.
#[derive(Debug, PartialEq, Eq)]
enum SignedFailure {
    /// No signed part: neither `payload` nor `signature`.
    Unsigned,
    /// A refusal that the server signed for this request: its code and, when
    /// the payload has a non-empty one, its message.
    Accepted {
        code: String,
        message: Option<String>,
    },
    /// A signed part that is not this request's refusal, and why.
    Rejected(&'static str),
}

const REFUSAL_INCOMPLETE: &str = "the refusal's signed part is incomplete";
const REFUSAL_NOT_VERIFIED: &str = "the refusal's signature does not verify";
const REFUSAL_NOT_A_REFUSAL: &str = "the signed payload is not a refusal";
const REFUSAL_NOT_THIS_REQUEST: &str = "the signed refusal is not for this request";

/// The codes of the kill switch and of "sign out everywhere". The server
/// sends them only inside a signed refusal, next to an unsigned code that
/// older SDKs know (`app_disabled`, `session_expired`). They end a session,
/// so this SDK takes them from a refusal it has verified and from nowhere
/// else: as the unsigned `error` of an answer they are `unexpected_response`.
const SIGNED_ONLY_ERROR_CODES: [&str; 2] = ["kill_switch", "signed_out"];

/// `true` for the form of a server error code: `^[a-z][a-z0-9_]{0,63}$`.
fn is_server_error_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

/// Reads the signed part of a refusal (the server's
/// public-auth/signed-failure.ts; the shared cases are in
/// `signed_failure_vectors.json`).
///
/// [`SignedFailure::Unsigned`] when the answer has none.
/// [`SignedFailure::Accepted`] means all of: `payload` and `signature` are
/// non-empty text; the Ed25519 signature over the payload text verifies with
/// one of `public_keys`; the payload decodes to a JSON object whose own
/// `status` is exactly `failed` and whose `error` has the form of a code;
/// its `appId`, `licenseKey` and `hwid` are strings equal to `app_id` and to
/// the request's values; its `nonce` is the request's (a request that sent
/// none accepts only a payload that has none). Everything else is
/// [`SignedFailure::Rejected`]. Comparisons are exact: no trimming, no case
/// folding. Nothing is taken from a payload before its signature has
/// verified, and the payload is read as plain JSON, never as a session
/// ([`SignedPayload`]).
fn read_signed_failure(
    response: &SignedResponse,
    app_id: &str,
    public_keys: &[String],
    request: &RefusedRequest<'_>,
) -> SignedFailure {
    let (payload, signature) = match (&response.payload, &response.signature) {
        (None, None) => return SignedFailure::Unsigned,
        (Some(Value::String(payload)), Some(Value::String(signature)))
            if !payload.is_empty() && !signature.is_empty() =>
        {
            (payload, signature)
        }
        _ => return SignedFailure::Rejected(REFUSAL_INCOMPLETE),
    };
    // A signature that cannot be decoded is one that does not verify.
    if !matches!(
        verify_payload_signature_ed25519_any(payload, signature, public_keys),
        Ok(true)
    ) {
        return SignedFailure::Rejected(REFUSAL_NOT_VERIFIED);
    }

    let decoded = decode_base64_any(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    let Some(Value::Object(body)) = decoded else {
        return SignedFailure::Rejected(REFUSAL_NOT_A_REFUSAL);
    };
    if body.get("status").and_then(Value::as_str) != Some("failed") {
        return SignedFailure::Rejected(REFUSAL_NOT_A_REFUSAL);
    }
    let Some(code) = body
        .get("error")
        .and_then(Value::as_str)
        .filter(|code| is_server_error_code(code))
    else {
        return SignedFailure::Rejected(REFUSAL_NOT_A_REFUSAL);
    };

    let same = |member: &str, sent: &str| body.get(member).and_then(Value::as_str) == Some(sent);
    let nonce_matches = match request.nonce {
        Some(nonce) => same("nonce", nonce),
        None => !body.contains_key("nonce"),
    };
    if !same("appId", app_id)
        || !same("licenseKey", request.license_key)
        || !same("hwid", request.hwid)
        || !nonce_matches
    {
        return SignedFailure::Rejected(REFUSAL_NOT_THIS_REQUEST);
    }

    let message = body
        .get("message")
        .and_then(Value::as_str)
        .filter(|message| !message.is_empty())
        .map(str::to_string);
    SignedFailure::Accepted {
        code: code.to_string(),
        message,
    }
}

/// The failure of an answer whose unsigned `status` is not a success: a
/// login, a validate-only call, a renewal, a check-in or an offline
/// activation. `request` is what the answer has to be bound to.
///
/// - No signed part (no `payload`, no `signature`): the unsigned `error`, as
///   in every release before 3.2.0 ([`server_verdict_error`]). The two codes
///   that only a signed refusal may carry are `unexpected_response` there.
/// - A signed part that verifies and is bound to this request: the code
///   inside it (`kill_switch`, `signed_out`), and for the kill switch the
///   owner's message. The unsigned `error` beside it is ignored.
/// - A signed part that does not verify, or that was signed for another
///   request, device, license or app, or that is no refusal:
///   `unexpected_response`, a transient code. It is treated as an answer
///   that got damaged on the way, so it ends no session.
fn failure_from(
    response: &SignedResponse,
    app_id: &str,
    public_keys: &[String],
    request: &RefusedRequest<'_>,
) -> AuthForgeError {
    match read_signed_failure(response, app_id, public_keys, request) {
        SignedFailure::Accepted { code, message } => signed_refusal_error(&code, message),
        SignedFailure::Rejected(reason) => {
            AuthForgeError::Other(format!("unexpected_response: {reason}"))
        }
        SignedFailure::Unsigned => server_verdict_error(response),
    }
}

/// The error for the code of a refusal that [`read_signed_failure`]
/// accepted, and the only place that builds [`AuthForgeError::KillSwitch`]
/// and [`AuthForgeError::SignedOut`]. The message belongs to the kill switch
/// alone: for any other code it is dropped, and the error is the one that
/// code has everywhere else, without any detail from the unsigned answer.
fn signed_refusal_error(code: &str, message: Option<String>) -> AuthForgeError {
    match code {
        "kill_switch" => AuthForgeError::KillSwitch(message),
        "signed_out" => AuthForgeError::SignedOut,
        _ => map_server_error(code),
    }
}

/// The error for the unsigned `error` of a failed response (a login, a
/// validate-only call, a renewal, a check-in, an offline activation): the
/// normalized server code, or `unknown_error` without one.
fn server_verdict_error(response: &SignedResponse) -> AuthForgeError {
    let code = response
        .error
        .as_deref()
        .map(|code| code.trim().to_ascii_lowercase())
        .filter(|code| !code.is_empty())
        .unwrap_or_else(|| "unknown_error".to_string());
    response_error(&code, response)
}

/// The error for the server code `code` of `response`: [`map_server_error`],
/// and for `rate_limited` the explanation the response carries, if any.
fn response_error(code: &str, response: &SignedResponse) -> AuthForgeError {
    match map_server_error(code) {
        AuthForgeError::RateLimited => match rate_limit_message(response) {
            Some(message) => AuthForgeError::RateLimitedWithDetail(message),
            None => AuthForgeError::RateLimited,
        },
        err => err,
    }
}

/// The message for a `rate_limited` answer that says which limit was hit
/// (`limit` with `limitPerMinute`) or when its one-minute window ends
/// (`retryAfter`), or `None` when it carries neither in a valid form, as
/// from an older server.
///
/// These fields are not signed, so anyone on the network path can forge
/// them. They are used for this text only: nothing waits on `retryAfter`,
/// and no text from the response is copied (`limit` only selects one of the
/// sentences below). `limit` counts when it is exactly one of the five
/// names, `limitPerMinute` when it is a whole number from 1 to 100000 and
/// `retryAfter` when it is a whole number from 1 to 60; a string, a
/// fraction or any other value does not count.
fn rate_limit_message(response: &SignedResponse) -> Option<String> {
    let whole_number = |value: &Option<Value>, max: u64| {
        value
            .as_ref()
            .and_then(Value::as_u64)
            .filter(|number| (1..=max).contains(number))
    };
    let limit = response.limit.as_ref().and_then(Value::as_str);
    let limit_part = match (limit, whole_number(&response.limit_per_minute, 100_000)) {
        (Some("license"), Some(n)) => Some(format!(
            "this license was checked more than {n} times in the last minute"
        )),
        (Some("seat" | "device"), Some(n)) => Some(format!(
            "this device checked this license more than {n} times in the last minute"
        )),
        (Some("shared_license"), Some(n)) => Some(format!(
            "this license was checked more than {n} times in the last minute across all its devices"
        )),
        (Some("ip"), Some(n)) => Some(format!(
            "this IP address sent more than {n} requests in the last minute"
        )),
        _ => None,
    };
    let retry_part = whole_number(&response.retry_after, 60).map(|seconds| match seconds {
        1 => "retry in 1 second".to_string(),
        _ => format!("retry in {seconds} seconds"),
    });
    match (limit_part, retry_part) {
        (Some(limit), Some(retry)) => Some(format!("rate_limited: {limit}; {retry}")),
        (Some(part), None) | (None, Some(part)) => Some(format!("rate_limited: {part}")),
        (None, None) => None,
    }
}

/// The error for a server code that came without a signature (the unsigned
/// `error` of an answer). The codes in [`SIGNED_ONLY_ERROR_CODES`] are not a
/// verdict here: only [`signed_refusal_error`] reports them. That holds for
/// every text that [`AuthForgeError::code`] would read as one of the two,
/// such as the code in capitals or followed by a colon and more text.
fn map_server_error(error: &str) -> AuthForgeError {
    if let Some(code) = SIGNED_ONLY_ERROR_CODES
        .iter()
        .find(|code| code.eq_ignore_ascii_case(other_code(error)))
    {
        return AuthForgeError::Other(format!(
            "unexpected_response: {code} without a signed refusal"
        ));
    }
    match error {
        "invalid_app" => AuthForgeError::InvalidApp,
        "app_secret_required" => AuthForgeError::AppSecretRequired,
        "app_disabled" => AuthForgeError::AppDisabled,
        "invalid_key" => AuthForgeError::InvalidKey,
        "expired" => AuthForgeError::Expired,
        "session_expired" => AuthForgeError::SessionExpired,
        "revoked" => AuthForgeError::Revoked,
        "hwid_mismatch" => AuthForgeError::HwidMismatch,
        "no_credits" => AuthForgeError::NoCredits,
        "app_burn_cap_reached" => AuthForgeError::AppBurnCapReached,
        "blocked" => AuthForgeError::Blocked,
        "rate_limited" => AuthForgeError::RateLimited,
        "replay_detected" => AuthForgeError::ReplayDetected,
        "revoke_requires_session" => AuthForgeError::RevokeRequiresSession,
        "bad_request" => AuthForgeError::BadRequest,
        "malformed_request" => AuthForgeError::MalformedRequest,
        "system_error" => AuthForgeError::SystemError,
        _ => AuthForgeError::Other(error.to_string()),
    }
}

/// `false` only when the signed payload carries `field` as a string that
/// differs from the value this client sent. The server echoes request values
/// byte for byte; payloads without the field (older servers) pass.
fn payload_echoes(payload: &SignedPayload, field: &str, sent: &str) -> bool {
    match payload.other.get(field).and_then(Value::as_str) {
        Some(echoed) => echoed == sent,
        None => true,
    }
}

/// `true` when the signed payload is a JSON object whose own `status` is the
/// text `failed`: a refusal the server signed, not a session.
fn signed_status_is_failed(payload_bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(payload_bytes)
        .ok()
        .and_then(|payload| {
            payload
                .get("status")
                .and_then(Value::as_str)
                .map(|status| status.trim().eq_ignore_ascii_case("failed"))
        })
        .unwrap_or(false)
}

fn is_success_status(status: &Value) -> bool {
    match status {
        Value::Bool(value) => *value,
        Value::String(value) => {
            let text = value.trim().to_ascii_lowercase();
            text == "ok" || text == "success" || text == "valid" || text == "true" || text == "1"
        }
        Value::Number(value) => value.as_i64() == Some(1),
        _ => false,
    }
}

fn decode_base64_any(value: &str) -> Result<Vec<u8>, AuthForgeError> {
    STANDARD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .map_err(|err| AuthForgeError::Other(format!("payload_base64_decode_failed: {err}")))
}

/// `true` for a plain `http://` base URL whose host is not this machine
/// (`localhost`, `127.0.0.1` or `::1`). Other schemes are left to the HTTP
/// client.
fn is_refused_base_url(url: &str) -> bool {
    let Some(rest) = url
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
        .and_then(|_| url.get(7..))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_and_port = authority.rsplit('@').next().unwrap_or_default();
    let host = match host_and_port.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => host_and_port.split(':').next().unwrap_or_default(),
    };
    !(host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1")
}

/// A background request given up because the client was stopped (logout,
/// drop) during its retry pause. Never reported: the stopped session's
/// background check drops it.
fn stopped_error() -> AuthForgeError {
    AuthForgeError::NetworkError("stopped: the client was logged out or dropped".to_string())
}

fn read_license_file_input(path_or_text: &str) -> Result<String, OfflineLicenseError> {
    if path_or_text.trim().is_empty() {
        return Err(OfflineLicenseError::ReadError(
            "license file must be a path or the armored text".to_string(),
        ));
    }
    if offline::contains_armor(path_or_text) {
        return Ok(path_or_text.to_string());
    }
    std::fs::read_to_string(path_or_text)
        .map_err(|err| OfflineLicenseError::ReadError(err.to_string()))
}

// HWID v2: sha256("authforge-hwid-v2|" + app_id + "|" + machine_id), where machine_id is
// the OS machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid).
// Every SDK derives the same value; conformance is pinned by hwid_vectors.json.
const HWID_V2_PREFIX: &str = "authforge-hwid-v2|";
#[cfg(target_os = "macos")]
const MACHINE_ID_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(target_os = "linux")]
const LINUX_MACHINE_ID_PATHS: [&str; 2] = ["/etc/machine-id", "/var/lib/dbus/machine-id"];

/// Derive the HWID from an already-normalized machine id (or a `legacy:` fallback id).
fn hwid_from_machine_id(app_id: &str, machine_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(HWID_V2_PREFIX.as_bytes());
    hasher.update(app_id.as_bytes());
    hasher.update(b"|");
    hasher.update(machine_id.as_bytes());
    hex_lower(&hasher.finalize())
}

/// Trim and lowercase an OS machine id; `None` when it is not a usable id.
fn normalize_machine_id(raw: &str) -> Option<String> {
    let value = raw
        .trim_matches([' ', '\t', '\r', '\n'])
        .to_ascii_lowercase();
    if value.len() < 8 || value.len() > 128 {
        return None;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
    {
        return None;
    }
    if value.bytes().all(|b| b == b'0' || b == b'-') {
        return None;
    }
    Some(value)
}

/// Extract IOPlatformUUID from `ioreg -rd1 -c IOPlatformExpertDevice` output.
/// Same semantics as the regex `"IOPlatformUUID"\s*=\s*"([^"]+)"` (first match).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_ioreg_platform_uuid(output: &str) -> Option<String> {
    const KEY: &str = "\"IOPlatformUUID\"";
    // Regex `\s` (JS/Python/RE2) covers ASCII whitespace plus Unicode spaces;
    // char::is_whitespace is the Rust equivalent.
    let mut search_from = 0;
    while let Some(pos) = output[search_from..].find(KEY) {
        let after_key = search_from + pos + KEY.len();
        search_from = search_from + pos + 1;
        let rest = output[after_key..].trim_start_matches(char::is_whitespace);
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start_matches(char::is_whitespace);
        let Some(rest) = rest.strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else { continue };
        if end == 0 {
            continue;
        }
        return Some(rest[..end].to_string());
    }
    None
}

/// Extract MachineGuid from `reg.exe query ... /v MachineGuid` output. The
/// SDK reads the registry directly; this parser stays for the shared
/// `hwid_vectors.json` cases and the live Windows test.
#[cfg(test)]
fn parse_reg_query_machine_guid(output: &str) -> Option<String> {
    for line in output.split('\n') {
        let tokens: Vec<&str> = line
            .split([' ', '\t', '\r', '\n'])
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("MachineGuid")
            && tokens[1] == "REG_SZ"
        {
            return Some(tokens[2].to_string());
        }
    }
    None
}

/// One successful read of the OS machine id (normalized).
#[derive(Debug, Clone, PartialEq, Eq)]
struct MachineIdRead {
    machine_id: String,
    /// 2 when the second run of a command gave the id, else 1.
    attempt: u8,
}

/// A read of the OS machine id that gave none: the `hwidFallbackReason`
/// word a request reports, and the text for the fallback warning.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MachineIdFailure {
    code: &'static str,
    reason: String,
}

impl MachineIdFailure {
    fn new(code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

/// Run a command with stdout captured, stderr/stdin discarded, and a hard
/// timeout. The error says what went wrong (for the fallback warning).
#[cfg(any(target_os = "macos", test))]
fn run_machine_id_command(
    mut command: std::process::Command,
    timeout: Duration,
) -> Result<String, MachineIdFailure> {
    use std::io::Read;
    use std::process::Stdio;

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|err| {
        MachineIdFailure::new("not-started", format!("could not run ioreg: {err}"))
    })?;
    // Drain stdout on a thread so a large output cannot block the child on a full pipe.
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(MachineIdFailure::new(
            "error",
            "could not read the ioreg output",
        ));
    };
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            outcome => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(match outcome {
                    Err(err) => {
                        MachineIdFailure::new("failed", format!("could not wait for ioreg: {err}"))
                    }
                    _ => MachineIdFailure::new(
                        "timeout",
                        format!("ioreg did not finish within {} s", timeout.as_secs()),
                    ),
                });
            }
        }
    };
    let output = reader
        .join()
        .map_err(|_| MachineIdFailure::new("error", "could not read the ioreg output"))?;
    let status = status?;
    if !status.success() {
        return Err(MachineIdFailure::new(
            "failed",
            format!("ioreg failed ({status})"),
        ));
    }
    String::from_utf8(output)
        .map_err(|_| MachineIdFailure::new("no-id", "the ioreg output is not UTF-8"))
}

/// `IOPlatformUUID` from the output of `run` (one run of `ioreg`). At
/// construction `ioreg` is asked twice before giving up: a busy machine at
/// login can be slow to answer the first time. The late read, at the first
/// use of the HWID, asks once. A run that ended cleanly without a valid id
/// in its output is not repeated.
#[cfg(any(target_os = "macos", test))]
fn read_ioreg_machine_id(
    late: bool,
    run: impl Fn() -> Result<String, MachineIdFailure>,
) -> Result<MachineIdRead, MachineIdFailure> {
    let attempts = if late { 1 } else { 2 };
    let mut failure = MachineIdFailure::new("error", "ioreg was not run");
    for attempt in 1..=attempts {
        match run() {
            Ok(output) => {
                let uuid = parse_ioreg_platform_uuid(&output).ok_or_else(|| {
                    MachineIdFailure::new("no-id", "no IOPlatformUUID in the ioreg output")
                })?;
                let machine_id = normalize_machine_id(&uuid).ok_or_else(|| {
                    MachineIdFailure::new("no-id", "IOPlatformUUID is not a valid machine id")
                })?;
                return Ok(MachineIdRead {
                    machine_id,
                    attempt,
                });
            }
            Err(reason) => failure = reason,
        }
    }
    Err(failure)
}

#[cfg(target_os = "macos")]
fn read_os_machine_id(late: bool) -> Result<MachineIdRead, MachineIdFailure> {
    read_ioreg_machine_id(late, || {
        let mut command = std::process::Command::new("/usr/sbin/ioreg");
        command.args(["-rd1", "-c", "IOPlatformExpertDevice"]);
        run_machine_id_command(command, MACHINE_ID_COMMAND_TIMEOUT)
    })
}

/// The first valid machine id in `paths`, each read with `read`. Without
/// one, the reason is `bad-file` when a file was read and held no valid id,
/// and `no-file` when none could be read.
#[cfg(any(target_os = "linux", test))]
fn read_machine_id_files(
    paths: &[&str],
    read: impl Fn(&str) -> io::Result<String>,
) -> Result<MachineIdRead, MachineIdFailure> {
    let mut code = "no-file";
    for path in paths {
        if let Ok(raw) = read(path) {
            if let Some(machine_id) = normalize_machine_id(&raw) {
                return Ok(MachineIdRead {
                    machine_id,
                    attempt: 1,
                });
            }
            code = "bad-file";
        }
    }
    Err(MachineIdFailure::new(
        code,
        format!("no valid machine id in {}", paths.join(" or ")),
    ))
}

/// The files are read at construction and, when they gave no id, once more
/// at the first use of the HWID.
#[cfg(target_os = "linux")]
fn read_os_machine_id(_late: bool) -> Result<MachineIdRead, MachineIdFailure> {
    read_machine_id_files(&LINUX_MACHINE_ID_PATHS, |path| {
        std::fs::read_to_string(path)
    })
}

/// `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` in the 64-bit view of
/// the registry, read in-process (no `reg.exe`, no console window). Read at
/// construction and, when that gave no id, once more at the first use of
/// the HWID.
#[cfg(target_os = "windows")]
fn read_os_machine_id(_late: bool) -> Result<MachineIdRead, MachineIdFailure> {
    use std::ffi::c_void;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            sub_key: *const u16,
            value: *const u16,
            flags: u32,
            value_type: *mut u32,
            data: *mut c_void,
            data_size: *mut u32,
        ) -> i32;
    }
    // HKEY_LOCAL_MACHINE is the sign-extended 0x80000002.
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002_u32 as i32 as isize;
    const RRF_RT_REG_SZ: u32 = 0x0000_0002;
    const RRF_SUBKEY_WOW6464KEY: u32 = 0x0001_0000;

    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let sub_key = wide("SOFTWARE\\Microsoft\\Cryptography");
    let value = wide("MachineGuid");
    let mut data = [0u16; 128];
    let mut data_size = std::mem::size_of_val(&data) as u32;
    // SAFETY: both names are NUL-terminated UTF-16 strings that outlive the
    // call; `data` is writable for `data_size` bytes, and RegGetValueW writes
    // at most that many and stores the length it wrote in `data_size`.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            sub_key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut data_size,
        )
    };
    if status != 0 {
        return Err(MachineIdFailure::new(
            "registry",
            format!("reading MachineGuid from the registry failed with error {status}"),
        ));
    }
    let length = (data_size as usize / 2).min(data.len());
    let text = String::from_utf16_lossy(&data[..length]);
    normalize_machine_id(text.trim_end_matches('\0'))
        .map(|machine_id| MachineIdRead {
            machine_id,
            attempt: 1,
        })
        .ok_or_else(|| MachineIdFailure::new("no-id", "MachineGuid is not a valid machine id"))
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn read_os_machine_id(_late: bool) -> Result<MachineIdRead, MachineIdFailure> {
    Err(MachineIdFailure::new(
        "no-source",
        format!("no machine id source on {}", std::env::consts::OS),
    ))
}

/// The pre-2.0 fingerprint with whether it has a network address.
struct LegacyFingerprint {
    fingerprint: String,
    /// `found` or `none`: a word of [`HWID_FALLBACK_ADDRESSES`].
    address: &'static str,
}

/// The network address input of the pre-2.0 fingerprint when the machine
/// shows none.
const LEGACY_UNKNOWN_MAC: &str = "unknown-mac";

/// The host name input of the pre-2.0 fingerprint when the name cannot be
/// read or is not Unicode.
const LEGACY_UNKNOWN_HOST: &str = "unknown-host";

/// The host name input of the pre-2.0 fingerprint, from what the operating
/// system answered: the name exactly as given (no trimming, no change of
/// case), or [`LEGACY_UNKNOWN_HOST`]. Its output must not change.
fn legacy_host_input<E>(name: Result<std::ffi::OsString, E>) -> String {
    name.ok()
        .and_then(|name| name.into_string().ok())
        .unwrap_or_else(|| LEGACY_UNKNOWN_HOST.to_string())
}

/// The network address input of the pre-2.0 fingerprint, from what the
/// `mac_address` crate answered: the address in that crate's text form, six
/// pairs of upper-case hexadecimal digits joined by colons
/// (`0A:00:27:DD:EE:0F`), or [`LEGACY_UNKNOWN_MAC`] when there is none or
/// the lookup failed. Its output must not change.
fn legacy_mac_input<E>(address: Result<Option<mac_address::MacAddress>, E>) -> String {
    address
        .ok()
        .and_then(|value| value)
        .map(|value| value.to_string())
        .unwrap_or_else(|| LEGACY_UNKNOWN_MAC.to_string())
}

/// The pre-2.0 fingerprint from what the operating system answered for the
/// host name and the network address, and the name of the operating system.
/// Everything that is done to those answers happens here, so that the tests
/// can pin it without the computer they run on. Its output must not change.
fn legacy_fingerprint_from<H, M>(
    host: Result<std::ffi::OsString, H>,
    os: &str,
    address: Result<Option<mac_address::MacAddress>, M>,
) -> LegacyFingerprint {
    let host = legacy_host_input(host);
    let mac = legacy_mac_input(address);
    LegacyFingerprint {
        fingerprint: legacy_fingerprint_of(&host, os, &mac),
        address: legacy_address_word(&mac),
    }
}

/// The pre-2.0 fingerprint of these three inputs. Its output must not change.
fn legacy_fingerprint_of(host: &str, os: &str, mac: &str) -> String {
    let material = format!("{host}|{os}|{mac}");
    let mut hasher = Sha256::new();
    hasher.update(material.as_bytes());
    hex_lower(&hasher.finalize())
}

/// Pre-2.0 fingerprint, kept only as the fallback when no OS machine id is readable.
/// Its output must not change.
fn legacy_fingerprint() -> LegacyFingerprint {
    legacy_fingerprint_from(
        hostname::get(),
        std::env::consts::OS,
        mac_address::get_mac_address(),
    )
}

/// `none` for the "no address" input and for an address of zeros only.
fn legacy_address_word(mac: &str) -> &'static str {
    if mac == LEGACY_UNKNOWN_MAC || !mac.bytes().any(|b| b.is_ascii_hexdigit() && b != b'0') {
        "none"
    } else {
        "found"
    }
}

/// [`AuthForgeClient::hwid_source`] values.
const HWID_SOURCE_MACHINE_ID: &str = "machine-id";
const HWID_SOURCE_LEGACY: &str = "legacy";
const HWID_SOURCE_OVERRIDE: &str = "override";

// What a request says about the HWID it carries (hwid_vectors.json,
// "report"). Fixed words only: the server records them and decides nothing
// from them.
const HWID_SOURCES: [&str; 3] = [
    HWID_SOURCE_MACHINE_ID,
    HWID_SOURCE_LEGACY,
    HWID_SOURCE_OVERRIDE,
];
const HWID_READS: [&str; 3] = ["first", "retry", "late"];
const HWID_FALLBACK_REASONS: [&str; 9] = [
    "no-source",
    "no-file",
    "bad-file",
    "not-started",
    "timeout",
    "failed",
    "no-id",
    "registry",
    "error",
];
const HWID_FALLBACK_ADDRESSES: [&str; 2] = ["found", "none"];

/// `value` as the list's own word, or `None` when it is not in the list.
fn report_word(list: &'static [&'static str], value: &str) -> Option<&'static str> {
    list.iter().copied().find(|word| *word == value)
}

/// The HWID of a client with where it came from. Fixed for the life of the
/// client once it exists.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HwidState {
    hwid: String,
    source: &'static str,
    /// With `machine-id`: which read gave the id (a word of [`HWID_READS`]).
    read: Option<&'static str>,
    /// With `legacy`: why the late read gave no id.
    reason: Option<&'static str>,
    /// With `legacy`: whether the fingerprint has a network address.
    address: Option<&'static str>,
}

/// The request fields that say where an HWID came from: `hwidSource`, and
/// with it `hwidRead` (which read gave the machine id) or
/// `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back to
/// the legacy fingerprint, and whether that has a network address).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct HwidReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    hwid_source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hwid_read: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hwid_fallback_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hwid_fallback_address: Option<&'static str>,
}

/// The report for a settled HWID. Every value is a word of the fixed lists
/// above: a reason outside them is sent as `error`, any other word outside
/// them is left out, so no text of this machine can reach a request.
fn hwid_report(state: &HwidState) -> HwidReport {
    let mut report = HwidReport {
        hwid_source: report_word(&HWID_SOURCES, state.source),
        ..HwidReport::default()
    };
    match report.hwid_source {
        Some(HWID_SOURCE_MACHINE_ID) => {
            report.hwid_read = state.read.and_then(|read| report_word(&HWID_READS, read));
        }
        Some(HWID_SOURCE_LEGACY) => {
            report.hwid_fallback_reason = Some(
                state
                    .reason
                    .and_then(|reason| report_word(&HWID_FALLBACK_REASONS, reason))
                    .unwrap_or("error"),
            );
            report.hwid_fallback_address = state
                .address
                .and_then(|address| report_word(&HWID_FALLBACK_ADDRESSES, address));
        }
        _ => {}
    }
    report
}

/// What a client asks of the machine for its HWID: the OS machine id (the
/// argument says whether this is the late read) and the legacy fingerprint.
/// Tests put a pretend machine here.
struct HwidProbe {
    read: Box<dyn Fn(bool) -> Result<MachineIdRead, MachineIdFailure> + Send + Sync>,
    legacy: Box<dyn Fn() -> LegacyFingerprint + Send + Sync>,
}

impl HwidProbe {
    /// This machine.
    fn system() -> Self {
        Self {
            read: Box::new(read_os_machine_id),
            legacy: Box::new(legacy_fingerprint),
        }
    }
}

/// At construction: the settled HWID for an override (trimmed) or for a
/// machine id that was read, or `None` (pending) when the machine id could
/// not be read. Nothing is decided then: see [`settle_hwid`].
fn resolve_hwid(
    app_id: &str,
    hwid_override: Option<String>,
    probe: &HwidProbe,
) -> Option<HwidState> {
    if let Some(value) = hwid_override {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Some(HwidState {
                hwid: trimmed.to_string(),
                source: HWID_SOURCE_OVERRIDE,
                read: None,
                reason: None,
                address: None,
            });
        }
    }
    let read = (probe.read)(false).ok()?;
    Some(HwidState {
        hwid: hwid_from_machine_id(app_id, &read.machine_id),
        source: HWID_SOURCE_MACHINE_ID,
        read: Some(if read.attempt >= 2 { "retry" } else { "first" }),
        reason: None,
        address: None,
    })
}

/// The HWID of a client whose machine id could not be read at construction,
/// decided at the first use of the HWID: the machine id is read once more (a
/// slow start at logon may be over by then), and only when that fails too is
/// the HWID the legacy fingerprint, with one warning that names the reason.
fn settle_hwid(app_id: &str, probe: &HwidProbe, warn: fn(&str)) -> HwidState {
    match (probe.read)(true) {
        Ok(read) => HwidState {
            hwid: hwid_from_machine_id(app_id, &read.machine_id),
            source: HWID_SOURCE_MACHINE_ID,
            read: Some("late"),
            reason: None,
            address: None,
        },
        Err(failure) => {
            let legacy = (probe.legacy)();
            warn(&format!(
                "AuthForge: could not read the OS machine id ({}); using the legacy fingerprint as the HWID",
                failure.reason
            ));
            HwidState {
                hwid: hwid_from_machine_id(app_id, &format!("legacy:{}", legacy.fingerprint)),
                source: HWID_SOURCE_LEGACY,
                reason: Some(failure.code),
                address: Some(legacy.address),
                read: None,
            }
        }
    }
}

#[cfg(test)]
mod hwid_tests {
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../hwid_vectors.json")).expect("hwid vectors")
    }

    fn cases<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
        let arr = v[key].as_array().expect("vector array");
        assert!(!arr.is_empty(), "{key} vectors empty");
        arr
    }

    fn expect_opt(case: &Value) -> Option<String> {
        case["expect"].as_str().map(str::to_string)
    }

    #[test]
    fn vectors_header() {
        let v = vectors();
        assert_eq!(v["version"].as_u64(), Some(3));
        assert_eq!(v["prefix"].as_str(), Some(HWID_V2_PREFIX));
    }

    #[test]
    fn hwid_vectors() {
        let v = vectors();
        for case in cases(&v, "hwid") {
            let got = hwid_from_machine_id(
                case["appId"].as_str().unwrap(),
                case["machineId"].as_str().unwrap(),
            );
            assert_eq!(
                got,
                case["hwid"].as_str().unwrap(),
                "hwid case {}",
                case["name"]
            );
        }
    }

    #[test]
    fn normalize_vectors() {
        let v = vectors();
        for case in cases(&v, "normalize") {
            let got = normalize_machine_id(case["raw"].as_str().unwrap());
            assert_eq!(got, expect_opt(case), "normalize case {}", case["name"]);
        }
    }

    #[test]
    fn ioreg_vectors() {
        let v = vectors();
        for case in cases(&v, "ioreg") {
            let got = parse_ioreg_platform_uuid(case["output"].as_str().unwrap());
            assert_eq!(got, expect_opt(case), "ioreg case {}", case["name"]);
        }
    }

    #[test]
    fn reg_query_vectors() {
        let v = vectors();
        for case in cases(&v, "regQuery") {
            let got = parse_reg_query_machine_guid(case["output"].as_str().unwrap());
            assert_eq!(got, expect_opt(case), "regQuery case {}", case["name"]);
        }
    }

    #[test]
    fn ioreg_parser_skips_non_matching_occurrences() {
        // Regex semantics: an earlier `"IOPlatformUUID"` that is not followed by
        // `= "value"` does not stop the search.
        let out =
            "\"IOPlatformUUID\" <x>\n\"IOPlatformUUID\" = \"\"\n\"IOPlatformUUID\" =\t\"ABC12345\"";
        assert_eq!(parse_ioreg_platform_uuid(out).as_deref(), Some("ABC12345"));
        assert_eq!(
            parse_ioreg_platform_uuid("\"IOPlatformUUID\" = \"unterminated"),
            None
        );
    }

    #[test]
    fn override_is_used_verbatim_after_trim() {
        let probe = HwidProbe::system();
        let state = resolve_hwid("app", Some("  my-hwid \n".into()), &probe).expect("settled");
        assert_eq!((state.hwid.as_str(), state.source), ("my-hwid", "override"));
        // A blank override is no override.
        assert_eq!(
            resolve_hwid("app", Some("   ".into()), &probe),
            resolve_hwid("app", None, &probe)
        );
        let client = AuthForgeClient::new(AuthForgeConfig {
            hwid_override: Some("tg:42".into()),
            ..Default::default()
        });
        assert_eq!(client.hwid(), "tg:42");
        assert_eq!(client.hwid_source(), "override");
    }

    #[test]
    fn hwid_is_app_scoped_and_stable() {
        let hwid = |app_id: &str| {
            AuthForgeClient::new(AuthForgeConfig {
                app_id: app_id.into(),
                ..Default::default()
            })
            .hwid()
            .to_string()
        };
        let a = hwid("app-a");
        assert_eq!(a, hwid("app-a"));
        assert_ne!(a, hwid("app-b"));
        assert_eq!(a.len(), 64);
    }

    thread_local! {
        static WARNINGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    fn record_warning(message: &str) {
        WARNINGS.with(|warnings| warnings.borrow_mut().push(message.to_string()));
    }

    /// The machines the tests run on (developer machines, CI on Windows,
    /// macOS and Linux) all have an OS machine id: the legacy fallback must
    /// not be taken, and nothing is printed.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    #[test]
    fn the_os_machine_id_is_used_where_it_exists() {
        let machine_id = read_os_machine_id(false)
            .expect("the OS machine id")
            .machine_id;
        let client = AuthForgeClient::with_warn(
            AuthForgeConfig {
                app_id: "live-test-app".into(),
                ..Default::default()
            },
            record_warning,
        );
        assert_eq!(client.hwid_source(), "machine-id");
        assert_eq!(
            client.hwid(),
            hwid_from_machine_id("live-test-app", &machine_id)
        );
        WARNINGS.with(|warnings| {
            let warnings = warnings.borrow();
            assert!(warnings.is_empty(), "{warnings:?}");
        });
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn live_windows_hwid_matches_reg_query() {
        // reg.exe only as an independent reading to compare with; the SDK
        // reads the registry itself.
        let output = std::process::Command::new("reg")
            .args([
                "query",
                "HKLM\\SOFTWARE\\Microsoft\\Cryptography",
                "/v",
                "MachineGuid",
                "/reg:64",
            ])
            .output()
            .expect("run reg.exe");
        let raw = parse_reg_query_machine_guid(&String::from_utf8_lossy(&output.stdout))
            .expect("MachineGuid");
        let expected = normalize_machine_id(&raw).expect("valid MachineGuid");
        for late in [false, true] {
            let read = read_os_machine_id(late).expect("the OS machine id");
            assert_eq!(
                (read.machine_id.as_str(), read.attempt),
                (expected.as_str(), 1)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn live_linux_hwid_matches_the_machine_id_file() {
        let expected = LINUX_MACHINE_ID_PATHS
            .iter()
            .find_map(|path| std::fs::read_to_string(path).ok())
            .and_then(|raw| normalize_machine_id(&raw))
            .expect("a machine id file");
        for late in [false, true] {
            let read = read_os_machine_id(late).expect("the OS machine id");
            assert_eq!(
                (read.machine_id.as_str(), read.attempt),
                (expected.as_str(), 1)
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_hwid_matches_ioreg() {
        let output = std::process::Command::new("/usr/sbin/ioreg")
            .args(["-rd1", "-c", "IOPlatformExpertDevice"])
            .output()
            .expect("run ioreg");
        let raw = parse_ioreg_platform_uuid(&String::from_utf8_lossy(&output.stdout))
            .expect("IOPlatformUUID");
        let machine_id = normalize_machine_id(&raw).expect("valid IOPlatformUUID");
        let expected = hwid_from_machine_id("live-test-app", &machine_id);

        let make = || {
            AuthForgeClient::new(AuthForgeConfig {
                app_id: "live-test-app".into(),
                app_secret: "secret".into(),
                public_key: "".into(),
                ..AuthForgeConfig::default()
            })
        };
        let first = make();
        let second = make();
        assert_eq!(first.hwid(), second.hwid());
        assert_eq!(first.hwid(), expected);
    }
}

fn build_agent(timeout_secs: u64) -> Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
}

#[cfg(test)]
thread_local! {
    static TEST_NONCE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

fn generate_nonce() -> Result<String, AuthForgeError> {
    #[cfg(test)]
    if let Some(v) = TEST_NONCE.with(|nonce| nonce.borrow().clone()) {
        return Ok(v);
    }

    random_nonce()
}

/// 16 bytes from the operating system's random source as 32 lowercase hex
/// characters. The nonce is what stops a recorded response from being
/// replayed, so it must not be guessable from the clock or the process.
fn random_nonce() -> Result<String, AuthForgeError> {
    let mut bytes = [0u8; NONCE_BYTES];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| AuthForgeError::Other(format!("nonce_generation_failed: {err}")))?;
    Ok(hex_lower(&bytes))
}

#[cfg(test)]
fn epoch_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|_| Duration::from_secs(0))
        .as_secs()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push_str(&format!("{byte:02x}"));
    }
    output
}

fn extract_nonce(value: &Value) -> Option<String> {
    value
        .get("nonce")
        .and_then(Value::as_str)
        .map(|nonce| nonce.to_string())
}

fn refresh_nonce(value: &mut Value) -> Result<Option<String>, AuthForgeError> {
    let next_nonce = generate_nonce()?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("nonce".to_string(), Value::String(next_nonce.clone()));
        return Ok(Some(next_nonce));
    }
    Ok(None)
}

fn response_error_code(response: &SignedResponse) -> Option<String> {
    if let Some(error) = &response.error {
        let lower = error.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            return Some(lower);
        }
    }

    if let Value::String(status) = &response.status {
        let lower = status.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            return Some(lower);
        }
    }

    None
}
