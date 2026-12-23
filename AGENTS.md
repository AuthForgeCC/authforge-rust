# AuthForge SDK: AI Agent Reference

> This file is optimized for AI coding agents (Cursor, Copilot, Claude Code, etc.).
> It contains everything needed to correctly integrate AuthForge licensing into a project.

## What AuthForge does

AuthForge is a license key validation service. Your app activates online: it sends a license key + hardware ID to `POST /auth/validate`, and the server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session with a TTL. By default the app then runs through the **grace period**: it keeps running on the signed session with no network calls until the session (server default 24h, clamped 1h to 7d) nears its end; then the SDK continues it with one check-in, and renews it (`POST /auth/renew`, 1 credit) once it has run out (`auto_renew`, on by default). Optionally, enable **online check-ins** (`online_heartbeat: true`) to send periodic `POST /auth/heartbeat` requests, so a revocation, an expiry or a device reset takes effect at the next check-in. When the session ends or a check-in fails, `on_heartbeat_failure` (or `on_failure`) is invoked. Definitive failures (`err.is_fatal()`) have already cleared the session, and you handle them (typically exit the app); transient ones (`err.is_transient()`) keep the session and check in again next interval.

There is also a **separate** mode for machines that can never reach the internet: **offline license files (`.authforge`)**. The operator mints a signed file in the AuthForge cloud; `login_from_file` verifies it locally with the app public key and the machine HWID, with zero network calls. Those builds never need the App Secret (leave `app_secret` empty). Only use it when the user explicitly asks for air-gapped / offline-file licensing. The default integration is always online `login` + grace period. To collect the HWID for a bound file, write an **activation request** (`.authforge-request`) with `create_activation_request`. It is not a license, is not signed, and does not mint anything. Prefer it over printing the raw HWID.

A third mode, **self-serve offline activation**, is for apps sold with a lifetime license that should then run without the network. The app calls `activate_offline(license_key, Some(path))` once: one online call (`POST /auth/offline/activate`) returns a lifetime, HWID-bound `.authforge` file, the SDK verifies it, writes it to `path` and starts an offline session. Every later launch uses `login_from_file(path)` with no network. Unlike air-gapped files (operator-minted, never online), self-serve activation is an online call: it sends the App Secret when the client has one, and an app that requires its app secret refuses it without (`app_secret_required`). Only use it when the user asks for self-serve / lifetime offline activation; the app must opt in in its settings, and the license must be perpetual and seat-limited.

## Billing model (so you can pick sensible intervals)

- **1 `login()` or `validate_license()` = 1 credit** (one `/auth/validate` debit each).
- **10 check-ins = 1 credit** (billed on every 10th successful check-in per license). In the default mode the SDK checks in about once per session lifetime, near its end.
- **1 renewal (`/auth/renew`) = 1 credit**, as a login, only when a session has run out or a check-in is answered `session_expired`.
- **1 offline file mint = 1 credit** (charged to the operator when the file is minted). `login_from_file` / `verify_license_file` cost nothing.
- **1 new offline activation = 2 credits; re-activating the same machine is free** (`activate_offline`, charged to the app owner; a refused activation costs nothing).
- Keep `heartbeat_interval` at `>= 10` seconds (`900` / 15 min is the common desktop default). `/auth/heartbeat` is limited to 6 requests/minute per license key, and revocations take effect on the **next** check-in.

## Installation

The crate is **`authforge`** on [crates.io](https://crates.io/crates/authforge). Prefer `cargo add authforge` or a semver dependency in `Cargo.toml`. For git or path dependencies, see the repository README.

## Minimal working integration

Activate online once at startup; the default grace period handles the rest (one check-in near the end of each session, a renewal if a session ran out):

```rust
use authforge::{AuthForgeClient, AuthForgeConfig, AuthForgeError};
use std::process;
use std::sync::mpsc;

fn main() {
    // Receives the failure that ended the license; main saves work, then exits.
    let (license_lost, lost) = mpsc::channel::<AuthForgeError>();
    let client = AuthForgeClient::new(AuthForgeConfig {
        app_id: "YOUR_APP_ID".into(),
        public_key: "YOUR_PUBLIC_KEY".into(), // required: base64 Ed25519 key from the dashboard
        on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
            if err.is_transient() {
                return; // network blip / rate_limited: the SDK checks in again next interval
            }
            eprintln!("AuthForge: {}", err.code());
            // Runs on the heartbeat thread: signal main, do not process::exit here.
            let _ = license_lost.send(err.clone());
        })),
        ..Default::default()
    });

    let license_key = "XXXX-XXXX-XXXX-XXXX";
    match client.login(license_key) {
        Ok(result) => {
            // expires_in is the session's end as a Unix time, not seconds remaining.
            eprintln!("Activated; session runs until {}", result.expires_in);
        }
        Err(e) => {
            eprintln!("Activation failed: {e:?}");
            process::exit(1);
        }
    }

    // --- Your application code starts here ---
    let license_was_lost = run_app(&lost);
    // --- Your application code ends here ---

    client.logout();
    if license_was_lost {
        process::exit(1);
    }
}

/// Returns `true` if it stopped because the license was lost.
fn run_app(lost: &mpsc::Receiver<AuthForgeError>) -> bool {
    println!("Running with a valid license.");
    // Do the work in short units and check for the signal between them.
    loop {
        if lost.try_recv().is_ok() {
            // Save the user's work here before returning.
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}
```

If the app requires its app secret, add `app_secret: "YOUR_APP_SECRET".into()`. A new app does not require it; ask the user if unsure.

To enable online check-ins, add `online_heartbeat: true` (and optionally set `heartbeat_interval`).

## Constructor parameters (`AuthForgeConfig`)

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `app_id` | `String` | yes | empty | Application ID |
| `app_secret` | `String` | no | empty | Application secret. Needed only while the app requires it (dashboard: the app's Settings, General, "App secret requirement"); such an app answers a request without it `app_secret_required`. Leave it empty (the default; only whitespace counts as empty) for an app that does not require it: the client then sends no secret on `login` / `validate_license` / renewal / `self_ban` / `activate_offline`, and the build contains nothing secret. Also leave it empty for `login_from_file`-only builds. |
| `public_key` | `String` | yes* | empty | Base64 Ed25519 public key from the dashboard. Accepts a comma-separated trust list. *Required unless `public_keys` is set; with neither, `login` returns `InvalidApp` |
| `public_keys` | `Vec<String>` | no | empty | Rotation set; merged ahead of `public_key`. The SDK trusts a signature matching **any** entry |
| `online_heartbeat` | `bool` | no | `false` | `true` enables online check-ins (periodic `/auth/heartbeat`). `false` (default) runs through the grace period: no request until the last fifth of the session |
| `auto_renew` | `bool` | no | `true` | Keeps the session going past its lifetime: a check-in near its end (default mode), a renewal (`/auth/renew`, 1 credit) once it ran out or a check-in is answered `session_expired`. `false` = 2.0.1 behaviour (`SessionExpired` at the end). New public field: struct literals need `..Default::default()` |
| `heartbeat_mode` | `HeartbeatMode` | no | `Local` | **Deprecated**: see [Migrating from HeartbeatMode](#migrating-from-heartbeatmode) |
| `heartbeat_interval` | `u64` | no | `900` | Seconds between online check-ins or grace period checks (minimum `10`; `0` coerced to `900`). At half the session TTL or more the SDK warns once on stderr |
| `api_base_url` | `String` | no | `https://auth.authforge.cc` | API base URL. Plain `http://` only for `localhost` / `127.0.0.1` / `[::1]`; any other host fails every request with `insecure_api_base_url` |
| `on_failure` | `Option<Box<dyn Fn(&str) + Send + Sync>>` | no | `None` | Invoked on background check failure with the error's `Display` string (`"revoked"`, `"network_error: ..."`) unless `on_heartbeat_failure` is set, and on `login` network failure after retry; **not** invoked for `validate_license` network errors |
| `on_heartbeat_failure` | `Option<Box<dyn Fn(&AuthForgeError) + Send + Sync>>` | no | `None` | Receives background check failures as the typed error instead of `on_failure`; use `err.code()` and `err.is_transient()` |
| `request_timeout` | `u64` | no | `15` | HTTP timeout seconds (`0` coerced to `15`) |
| `heartbeat_request_timeout` | `Option<u64>` | no | `None` (8 seconds) | HTTP timeout seconds for the background requests `/auth/heartbeat` and `/auth/renew` (`0` coerced to `8`); keep it below `request_timeout` |
| `session_ttl_seconds` | `Option<u64>` | no | `None` (server default: 86400) | Requested grace period duration in seconds. Server clamps to `[3600, 604800]` (1h to 7d); preserved across check-in refreshes. |
| `hwid_override` | `Option<String>` | no | `None` | Optional custom HWID/subject string. When set to `Some(non-empty)` (for example `tg:123456789`), the SDK sends it verbatim instead of deriving the HWID from the OS machine id. |

For Telegram/Discord bot flows, prefer immutable IDs (`tg:<user_id>`, `discord:<user_id>`) instead of usernames.

## Migrating from HeartbeatMode

`heartbeat_mode` and the `HeartbeatMode` enum are `#[deprecated]`. The old field still works, but new code should use `online_heartbeat`:

- `HeartbeatMode::Local` maps to the default (the grace period): remove the field entirely.
- `HeartbeatMode::Server` maps to `online_heartbeat: true`.
- If both are set, either `online_heartbeat: true` or `HeartbeatMode::Server` enables online check-ins.

## Methods

| Method | Returns | Description |
|--------|---------|-------------|
| `with_app_version(self, version: impl AsRef<str>)` | `Self` | The version of your own app, for example `2.4.1`. Sent with `login()`, `validate_license()`, a renewal and `activate_offline()`, and recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Without it nothing is sent. Call it on the new client: `AuthForgeClient::new(config).with_app_version(env!("CARGO_PKG_VERSION"))` |
| `with_on_message(self, on_message: impl Fn(&AppMessage) + Send + Sync + 'static)` | `Self` | Receives each new message you wrote to your users in the dashboard. Call it on the new client, before `login`; also called from the background thread |
| `with_message_state_path(self, path: impl Into<PathBuf>)` | `Self` | The file in which the SDK remembers which show-once messages were delivered. By default one file per app in the user's own data folder; `with_message_state_path("")` writes no file, and such a message then comes once per start |
| `login(&self, license_key: &str)` | `Result<LoginResult, AuthForgeError>` | Activates online and starts the background check thread |
| `validate_license(&self, license_key: &str)` | `Result<LoginResult, AuthForgeError>` | Same validate + signatures; no session/background thread; no `on_failure` on transport failure |
| `validate_license_with_updates_until(&self, license_key: &str)` | `Result<(LoginResult, Option<String>), AuthForgeError>` | `validate_license`, with the end of the license's update window from the same signed payload beside the result; `None` when the license has none |
| `login_from_file(&self, path_or_text: &str)` | `Result<OfflineLicense, OfflineLicenseError>` | Offline mode: verifies a `.authforge` file locally (no network), authenticates the client, never starts the background thread. Errors echoed to `on_failure` as `offline_login_failed: <code>` |
| `activate_offline(&self, license_key: &str, path: Option<&Path>)` | `Result<(), AuthForgeError>` | Self-serve offline activation: one online call returns a lifetime `.authforge` file for this machine; verified, then written atomically to `path` (if `Some`), then an offline session starts exactly as `login_from_file`. Errors only via `Err` (never `on_failure`); on error nothing is written and session state is unchanged |
| `verify_license_file(&self, path_or_text: &str)` | `Result<OfflineLicense, OfflineLicenseError>` | Same offline checks without changing client state |
| `get_offline_license(&self)` | `Option<OfflineLicense>` | `jti`, `expires_at`, `hwid_policy`, … of the offline file in use |
| `get_session_kind(&self)` | `Option<SessionKind>` | `Some(Online)`, `Some(Offline)`, or `None` when logged out |
| `hwid(&self)` | `&str` | HWID this client sends; the customer reports it so the operator can mint a bound file |
| `hwid_source(&self)` | `&str` | `"machine-id"`, `"legacy"` (no OS machine id could be read in `new` and again at the first use of the HWID; one stderr warning then names the reason) or `"override"` |
| `create_activation_request(&self, opts)` | `String` | Unsigned `.authforge-request` for this machine. No network, no secret, callable before `login`. Hostname omitted unless `include_machine_name` |
| `logout(&self)` | `()` | Stops background checks and clears state |
| `is_authenticated(&self)` | `bool` | Whether authenticated; `false` as soon as the session's lifetime (or the offline file's expiry) has passed. A pure query |
| `get_session_data(&self)` | `Option<serde_json::Value>` | Session payload |
| `get_app_variables(&self)` | `Option<HashMap<String, Value>>` | App variables |
| `get_license_variables(&self)` | `Option<HashMap<String, Value>>` | License variables |
| `get_updates_until(&self)` | `Option<String>` | End of the license's update window (ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file; `None` when the license has none or there is no session. The SDK decides nothing from it |
| `get_app_messages(&self)` | `Vec<AppMessage>` | The current messages of the app's owner, in the dashboard's order, delivered ones included |
| `get_min_app_version(&self)`, `get_latest_app_version(&self)` | `Option<String>` | The oldest version of the app still supported and the newest one, as its owner set them |
| `is_update_required(&self)`, `is_update_available(&self)` | `Option<bool>` | Whether `with_app_version` is older than the minimum and than the newest version; `None` when the SDK cannot tell. Only reported |

## Error codes the server can return

Full set: invalid_app, app_secret_required, invalid_key, expired, revoked, hwid_mismatch, no_credits, app_burn_cap_reached, blocked, rate_limited, replay_detected, app_disabled, session_expired, revoke_requires_session, bad_request, malformed_request, system_error, and kill_switch and signed_out (only inside a refusal the server signed)

`activate_offline` only: offline_activation_disabled, offline_activation_requires_perpetual, offline_activation_requires_seats, offline_activation_limit_reached (all fatal). The SDK adds `offline_file_rejected` (fatal; the returned file failed local verification, reason in the message), `file_write_failed` (transient) and uses `unexpected_response` (transient) for a success without a file.

(Maps to `AuthForgeError` variants; `app_secret_required` maps to `AppSecretRequired`, `bad_request` to `BadRequest`, `malformed_request` to `MalformedRequest`, `kill_switch` to `KillSwitch(Option<String>)` and `signed_out` to `SignedOut`, while the `offline_activation_*` codes and unknown strings map to `AuthForgeError::Other(code)`. The enum is `#[non_exhaustive]`: a `match` on it needs a `_ =>` arm. `err.code()` returns the code string for every variant.)

Notes:
- `replay_detected` comes from `/auth/validate` and `/auth/renew` (a renewal runs validate's checks), never from `/auth/heartbeat`. `rate_limited` can be returned by `/auth/validate`, `/auth/renew` (validate's limits) and `/auth/heartbeat` (heartbeat is license-limited at 6/min and has no app-layer IP limit).
- `rate_limited` has two variants: `AuthForgeError::RateLimited` (no explanation, as an older server answers) and `AuthForgeError::RateLimitedWithDetail(message)` when the server says which limit was hit and when its one-minute window ends (`err.to_string()` is then for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`). Test `err.code() == "rate_limited"` or match both variants, never `RateLimited` alone, and show `err.to_string()` to the user. The explanation is unsigned and for display only: do not parse it or sleep on it. The SDK's own retries (after 2 s, then 5 s) do not depend on it.
- On check-ins, `hwid_mismatch` means this HWID is no longer bound to the license (for example after an HWID reset), and `blocked` means the HWID or IP is blacklisted or not on the app's whitelist.
- `signature_mismatch` (`AuthForgeError::SignatureMismatch`, SDK code, fatal) means the response was not signed by a configured public key, or it is a signed `/auth/validate`, `/auth/renew` or `/auth/heartbeat` response for a different HWID or license key than this client's.
- `app_secret_required` (`AuthForgeError::AppSecretRequired`, fatal) means the app requires its app secret and the client sent none: set `app_secret`, or the app owner stops requiring it in the dashboard (the app's Settings, General, "App secret requirement"). `err.code()` is exactly `app_secret_required`; `err.to_string()` is the code followed by what to change (`app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`), and that is also what the legacy `on_failure` callback receives for a background failure. It is never retried, and a renewal answered with it ends the session. An AuthForge backend from before this setting answers a request without the secret `bad_request`.
- `kill_switch` (`AuthForgeError::KillSwitch`: the app's owner switched the app off for its users) and `signed_out` (`AuthForgeError::SignedOut`: "sign out everywhere" on the license; a new `login()` works) are reported only from a refusal the server signed for this very request. Both are definitive. `err.kill_switch_message()` is the owner's text for the app's users, or `None`; `err.to_string()` is `kill_switch`, followed by that text when there is one. An answer that carries either code without a valid signature is `unexpected_response` (transient) and ends no session.

## Background check failures

| Classification | Codes | SDK behavior |
|----------------|-------|--------------|
| Definitive (`err.is_fatal()`) | `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required`, `signature_mismatch`, `kill_switch`, `signed_out` (`authforge::DEFINITIVE_ERROR_CODES`, which also lists the `activate_offline` codes `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`, `offline_file_rejected`, and `insecure_api_base_url`) | Clears the session (as `logout()`), stops background checks, then invokes the callback |
| Transient (`err.is_transient()`) | Everything else, including `network_error`, `timeout`, `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, `http_error_N`, `invalid_json_response`, `unexpected_response` and unknown codes | Keeps the session, invokes the callback, checks again next interval; after the session's lifetime is over it renews the session (with `auto_renew`), and becomes `SessionExpired` if that fails or without `auto_renew`. In the default mode transient failures are not reported at all |

A failed check-in is a server verdict only when the body is a JSON object with `"status": "failed"` and a non-empty `error`; anything else is the transient `unexpected_response`. Local session expiry (a session that ran out and could not be renewed, or ran out with `auto_renew: false`) reports `SessionExpired`, like the server's `session_expired`; `Expired` means the server returned `expired` (the license has expired). `authforge::is_transient_error_code(code)` classifies a code string.

Thread safety: callbacks run on the heartbeat thread with no SDK lock held, so calling `logout()` / `is_authenticated()` or dropping the client from inside them is safe. A check-in or renewal in flight during `logout()` or a new `login()` never writes to the new session, and dropping the client never waits for it.

## Common patterns

### Reading license variables (feature gating)

```rust
if let Some(vars) = client.get_license_variables() {
    let _tier = vars.get("tier");
}
```

### Update window (paid upgrades, a year of updates; only when asked)

A license can carry `updatesUntil`, the date up to which the customer gets new versions. It is signed and reported; the SDK never refuses a license because of it. Gate on it only when the user asks for paid upgrades or an update window, and compare it with a build date the build writes into the app, never with the current time:

```rust
use authforge::parse_iso8601_ms;

// after login(), login_from_file() or activate_offline()
if let Some(updates_until) = client.get_updates_until() {
    let (built, until) = (parse_iso8601_ms(BUILD_DATE), parse_iso8601_ms(&updates_until));
    if built.zip(until).is_some_and(|(built, until)| built > until) {
        // this build is outside the customer's update window
    }
}
```

`None` means the license has no window (do not treat it as ended). `validate_license_with_updates_until()` returns the same value beside the result of a validate-only call, `Ok((result, updates_until))`, and `OfflineLicense::updates_until()` reads it from a verified file. `LoginResult` and `OfflineLicense` have no `updates_until` field.

### Remote messages and the minimum version (only when asked)

The app's owner writes messages and sets a minimum version in the dashboard (the app's Settings, Messages). Both are signed and only reported; the app decides what to show or block:

```rust
let client = AuthForgeClient::new(config)
    .with_app_version(env!("CARGO_PKG_VERSION"))
    .with_on_message(move |message| {
        let _ = notices.send(message.clone()); // the UI shows title and body as plain text
    });
if client.login(license_key).is_ok() && client.is_update_required() == Some(true) {
    show_notice("Update needed", &client.get_min_app_version().unwrap_or_default());
}
```

`with_on_message` gets each message once per client, before the login call returns or from a background check. The SDK remembers delivered show-once messages in a file of its own in the user's data folder; `with_message_state_path` names another one, and `with_message_state_path("")` writes none. `get_app_messages()` lists all current ones. `is_update_required()` is `None` when the SDK cannot tell (no session, or `with_app_version` missing or not one to four whole numbers joined by dots); do not treat that as outdated.

### Kill switch (only when asked)

The app's owner can switch the app off for everyone in the dashboard, with a short message. The SDK reports it; the app decides what to do:

```rust
on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
    if err.code() == "kill_switch" {
        let text = err.kill_switch_message().unwrap_or("This app is not available at the moment.");
        let _ = notices.send(text.to_string()); // the UI shows it as plain text
        let _ = shutdown.send(()); // the SDK never ends the process for this
    }
})),
```

It arrives at the next `login()`, refresh or renewal in the default mode (at most one session lifetime later), and within one `heartbeat_interval` with `online_heartbeat: true`. An offline file never learns of it. `login()`, `validate_license()` and `activate_offline()` return the same error.

### Graceful shutdown

```rust
client.logout();
```

### Offline license file (air-gapped machine, only when asked)

```rust
// Step 1 (customer machine): print the HWID so the operator can bind the file to it.
println!("{}", client.hwid());

// Step 2 (operator): mint the .authforge file in the dashboard or via
// POST /v1/licenses/{licenseKey}/offline-files and deliver it out-of-band.

// Step 3 (customer machine): authorize with the file. No network, no check-ins.
let lic = client.login_from_file("license.authforge").unwrap_or_else(|err| {
    // OfflineLicenseError::{BadArmor, BadSignature, UnsupportedVersion, MalformedPayload,
    //                       WrongApp, Expired, HwidMismatch, ReadError(_)}; err.code() gives the string
    eprintln!("offline license rejected: {err}");
    std::process::exit(1);
});
let _ = lic.expires_at; // None = lifetime file
```

Offline file error variants (in check order): `BadArmor`, `BadSignature`, `UnsupportedVersion`, `MalformedPayload`, `WrongApp`, `Expired`, `HwidMismatch`; `ReadError(String)` when a path cannot be read.

### Self-serve offline activation (lifetime license, only when asked)

This is an online call, unlike air-gapped files (the build ships the App Secret only if the app requires it). Try the file first; activate only when there is no file or it fails:

```rust
use std::path::Path;

let license_path = Path::new("license.authforge");
let ready = license_path.exists() && client.login_from_file("license.authforge").is_ok();
if !ready {
    let key = prompt_for_key(); // your UI
    if let Err(err) = client.activate_offline(&key, Some(license_path)) {
        match err.code() {
            "offline_activation_limit_reached" => eprintln!("All machines on this license are used. Please contact the vendor."),
            "offline_activation_disabled" => eprintln!("Offline activation is not enabled for this app."),
            "offline_activation_requires_perpetual" | "offline_activation_requires_seats" => {
                eprintln!("This license cannot be activated offline. Please contact the vendor.")
            }
            "hwid_mismatch" => eprintln!("No free seat on this license for this machine."),
            code if err.is_transient() => eprintln!("Could not activate right now ({code}); try again."),
            code => eprintln!("Activation failed: {code}"),
        }
        std::process::exit(1);
    }
}
// Offline session: no network, no background thread.
```

- 2 credits per new machine, charged to the app owner; the same machine re-activating gets the identical file back for free.
- Each license activates at most `max_hwid_slots` distinct machines, ever; HWID resets do not free them. On `offline_activation_limit_reached` tell the user to contact the vendor.
- `hwid_mismatch` from `activate_offline` means no free seat (server). A returned file that fails local verification is `offline_file_rejected: <reason>` and is never written.
- A refund, chargeback or revoke cannot reach files already issued: a lifetime file keeps working.

### Custom error handling

Handle `AuthForgeError` from `login` or `validate_license`. Background check failures (a session that ran out and could not be renewed, a definitive answer, or a failed online check-in) invoke `on_heartbeat_failure` with the typed error, or `on_failure` with its `Display` string when `on_heartbeat_failure` is not set. `validate_license` transport failures return `Err(NetworkError)` without calling `on_failure`.

```rust
use authforge::{AuthForgeClient, AuthForgeConfig, AuthForgeError};
use std::sync::mpsc;

let (license_lost, lost) = mpsc::channel::<AuthForgeError>();

let client = AuthForgeClient::new(AuthForgeConfig {
    app_id: "YOUR_APP_ID".into(),
    app_secret: "YOUR_APP_SECRET".into(),
    public_key: "YOUR_PUBLIC_KEY".into(),
    online_heartbeat: true,
    on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
        if err.is_transient() {
            eprintln!("AuthForge: check-in failed ({}), retrying next interval", err.code());
            return;
        }
        eprintln!("AuthForge: license no longer valid: {}", err.code());
        let _ = license_lost.send(err.clone()); // main thread checks `lost`, saves, then exits
    })),
    ..Default::default()
});
```

`std::process::exit(1)` inside the callback is a last resort: no destructors run, so save the user's work first.

## Do NOT

- Do not render `err.kill_switch_message()` as HTML or Markdown, and do not exit before the user has seen it: it is plain text the app's owner wrote for them
- Do not treat `unexpected_response` as the kill switch: an answer that claims `kill_switch` without a valid signature is a transient failure, and the SDK keeps the session
- Do not render a message's `title` or `body` as HTML or Markdown: they are plain text
- Do not end the app because of `is_update_required()` unless the user asks for that; the usual reading is a notice with a way to update
- Do not add the app secret to a build whose app does not require it; leave `app_secret` empty (`Default` already does). The app ID and the public key are not secrets, and the build then contains nothing secret. Ask the user whether their app requires the app secret (a new app does not; dashboard: the app's Settings, General, "App secret requirement") instead of guessing
- Do not hardcode the app secret as a plain string literal in source when the app does require it; use environment variables or encrypted config
- Do not treat `app_secret_required` as a network blip or retry it; it is definitive: the app requires its app secret and the client has none; set `app_secret`, or the app owner stops requiring it in the dashboard
- Do not embed the App Secret in air-gapped / `login_from_file` builds; leave `app_secret` empty (`Default` already does); verification only needs app id + public key
- Do not omit `on_heartbeat_failure` (or `on_failure`) if you need controlled shutdown; checks run in a background thread and failures are reported through this callback. Without one, transient failures only print a stderr warning and fatal ones (including `SessionExpired`) clear the session silently; the SDK never exits the process for you
- Do not call `std::process::exit` from the callback as the normal shutdown path: send on an `mpsc` channel so the main thread can save work and exit
- Do not exit on transient background failures (`err.is_transient()`); the SDK keeps the session and checks in again, and only definitive failures end it
- Do not call `login` on every app action; call once at startup, the grace period (or online check-ins) handles the rest
- Do not enable `online_heartbeat` unless a revocation, an expiry or a device reset must take effect within one interval; the default grace period is cheaper and works without a persistent connection. Check-ins do not detect two copies running with one HWID
- Do not treat the grace period as persistent offline licensing; the session continues only while the app reaches AuthForge near the end of each session, and revocations are only picked up at the next check-in or renewal
- Do not turn `auto_renew` off to save credits: a refresh costs a tenth of a credit, and a renewal (1 credit) only happens when a session ran out; without renewal a long-running app stops at the end of its first session
- Do not pass `true` for `self_ban`'s `blacklist_ip` by default: it blocks everyone behind that IP address for every license of the app
- Do not reach for `login_from_file` unless the user explicitly needs air-gapped / offline-file licensing; the default is online `login` + grace period
- Do not use `activate_offline` in air-gapped builds (it needs the network; air-gapped builds use operator-minted files and make no call), and do not call it on every launch: try `login_from_file` first and activate only when there is no file or it fails
- Do not expect an online revoke to disable an offline file that is already on a customer machine; the file stays valid until its own `expires_at`; prefer short expiries and HWID-bound files
- Do not mint or accept `hwid.mode: "any"` files casually; anyone who copies an unbound file has a working license
- Do not call `login_from_file` with another app's public key or app id; the file is rejected with `BadSignature` / `WrongApp` by design
- Do not try to build `.authforge` files client-side; only the AuthForge cloud holds the signing key; there is no BYO issuer
- Do not call `self_ban` or any other online method after `login_from_file`; an offline session has no server session (`get_session_kind()` is `Some(SessionKind::Offline)`), so `self_ban` returns `Err(AuthForgeError::Other("offline_session"))` without contacting the server and online check-ins never start; machines that can reach AuthForge should use online `login`
- Do not bind an offline file to an HWID collected before upgrading to 2.0; HWID v2 replaced the old fingerprint, so pre-2.0 HWIDs no longer match; collect it again with `create_activation_request` (since 2.0 any AuthForge SDK gives the same HWID for the same app id and machine)

## HWID v2

The HWID is `sha256("authforge-hwid-v2|" + app_id + "|" + machine_id)` (lowercase hex), where `machine_id` is the trimmed, lowercased OS machine id: macOS `IOPlatformUUID`, Linux `/etc/machine-id` (then `/var/lib/dbus/machine-id`), Windows `MachineGuid` (64-bit registry view). A client that could not read the OS id in `new` decides nothing then: the first call that needs the HWID (`login()`, `validate_license()`, `hwid()`, `hwid_source()`, `create_activation_request()`, a file check, `activate_offline()`, `self_ban()`) reads it once more (on macOS one run of `ioreg`, blocking up to 5 s; no wait on Windows and Linux, where it is a registry value or a file) and uses it when that works. A computer that 3.2.0 put on the fallback only because the read in `new` failed therefore moves to its machine-id HWID with 3.3.0, once; on a full license that is one `hwid_mismatch` until the license's HWIDs are reset. Only when that fails too does the SDK fall back to `legacy:<pre-2.0 fingerprint>`, print one stderr line with the reason, and return `"legacy"` from `hwid_source()`. The HWID never changes during the life of a client. `login()`, `validate_license()`, a renewal and `activate_offline()` also send `hwidSource` and, with it, `hwidRead` (`first`, `retry`, `late`) or `hwidFallbackReason` and `hwidFallbackAddress`: fixed words that AuthForge records in the auth log and decides nothing from. Do not branch on them and do not send your own. Machines cloned from one image (containers, VM templates that were not generalized) share the machine id and so one HWID: for containers, use `hwid_override`.

## Session scenario vectors

`session_scenario_vectors.json` is generated by `authforge-node/generate_session_scenario_vectors.mjs`; `cargo test` runs its eight scenarios (`src/session_scenario_tests.rs`); a scenario with `withoutAppSecret: true` gets a client with no app secret. Regenerating it means copying the file unmodified into all six SDK repos in the same change.

`signed_failure_vectors.json` holds the signed refusals of the kill switch and of "sign out everywhere". It is the platform's `tests/fixtures/signed-failure-vectors.json`, copied unmodified into all six SDK repos; `src/signed_refusal_tests.rs` reads every case.

`hwid_vectors.json` (version 3; its `report` section pins the words above and what each state sends) is generated by `authforge-node/generate_hwid_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos in the same change.

## Activation request vectors

`activation_request_vectors.json` is generated by `authforge-node/generate_activation_request_vectors.mjs`. Regenerating it means copying the file unmodified into all six SDK repos and `platform/frontend/src/test/fixtures/activation_request_vectors.json` in the same change. The vector `sdk` value is a frozen encoding fixture, not the live SDK tag.
