# AuthForge Rust SDK

Official Rust SDK for [AuthForge](https://authforge.cc): online license activation, Ed25519 signed sessions with a grace period, HWID binding, and optional online check-ins.

## How it works

1. **Activate**: `login()` calls `POST /auth/validate` online. The server checks revocation, expiry, HWID binding, and credits, then returns an Ed25519-signed session with a TTL.
2. **Grace period** (the default): the app keeps running on the signed session without contacting AuthForge. The session lasts its TTL: the server default is 24h, and requested values are clamped to 1h to 7d. Near its end the SDK continues it with one check-in, and renews it once it has run out (see [Session renewal](#session-renewal)). With `auto_renew: false` the session ends instead: the SDK clears it and reports `SessionExpired` to `on_heartbeat_failure` (or `on_failure`).
3. **Online check-ins** (opt-in): set `online_heartbeat: true` to send periodic `POST /auth/heartbeat` requests instead. A revocation, an expiry or a device reset then takes effect at the next check-in rather than at the end of the session, at the cost of network traffic and check-in credits.

## Features

Everything in this list ships in `src/lib.rs` today:

- **Online activation** via `POST /auth/validate`, returning a signed `LoginResult`.
- **Ed25519 signature verification** on every `/auth/validate` and `/auth/heartbeat` response; tampered or unsigned responses are rejected. `verify_payload_signature_ed25519[_any]` is exported for standalone use.
- **Key rotation**: configure `public_key` (single key or comma-separated string) and/or `public_keys` (rotation set). The SDK trusts a signature that matches **any** configured key, so you can roll the server-side signing key without breaking deployed clients.
- **Nonce anti-replay**: every request carries a fresh nonce, 16 bytes from the operating system's random source as 32 hex characters, and the echoed nonce in the signed payload is checked; a mismatch returns `ReplayDetected`.
- **Response binding**: a signed `/auth/validate`, `/auth/renew` or `/auth/heartbeat` response must also be for the HWID and license key of this client (the server echoes both inside the signed payload). A response issued for another device or license is rejected with `SignatureMismatch`, so one valid license cannot be relayed to other machines through a proxy. Each field is checked only when the payload carries it.
- **HWID**: derived from the OS machine id (macOS `IOPlatformUUID`, Linux `/etc/machine-id`, Windows `MachineGuid`), identical across all AuthForge SDKs for the same app and machine. See [Hardware ID](#hardware-id).
- **`hwid_override`**: bind to any identity instead of the machine (for example `tg:<id>`, `discord:<id>`).
- **Seat enforcement**: the server binds each HWID into a license's free slots up to `max_hwid_slots`; `hwid_count` / `max_hwid_slots` are surfaced on `LoginResult`. A shared (unlimited-seat) key skips per-device binding.
- **Grace period by default, opt-in online check-ins** (see [Grace period and online check-ins](#grace-period-and-online-check-ins)).
- **Session renewal** (`auto_renew`, on by default): a running app stays licensed past the session TTL without a new `login()` (see [Session renewal](#session-renewal)).
- **Offline license files (`.authforge`)**: `login_from_file` / `verify_license_file` verify a cloud-minted, Ed25519-signed file with zero network access for air-gapped machines.
- **Self-serve offline activation** (`activate_offline(license_key, path)`): one online call (`POST /auth/offline/activate`) turns a license key into a lifetime, HWID-bound `.authforge` file for this machine, verified and written to `path`; the app then runs from the file with no network (see [Self-serve offline activation](#self-serve-offline-activation)).
- **Optional app secret**: for an app that does not require its app secret, leave `app_secret` empty; the client then sends none and the build contains nothing secret (see [Without the app secret](#without-the-app-secret)).
- **Activation requests** (`create_activation_request(opts)`): an unsigned `.authforge-request` text that carries this machine's HWID, which the customer sends you so you can mint an offline file bound to it. No network and no secret.
- **Self-ban** (`self_ban(...)`) for anti-tamper response, both pre-session and post-session.
- **Grace period duration control** (`session_ttl_seconds`) with server-side clamping to `[3600, 604800]` (1h to 7d).
- **App variables / license variables** for feature flags and tiered licensing.
- **Update windows**: `get_updates_until()` reports the signed end of the license's update window, for apps that charge for major upgrades or sell a year of updates (see [Update windows](#update-windows)).
- **Remote messages and the minimum version**: `with_on_message` and `get_app_messages()` hand your app the messages you write in the dashboard, and `is_update_required()` says when a copy is older than the oldest version you support (see [Remote messages](#remote-messages-and-the-minimum-version)).
- **Automatic retries**: once (after 2 s) when a request got no HTTP response, and up to twice (2 s, then 5 s) after a rate limit. Every attempt carries a fresh nonce.
- **SDK identification**: every request to the AuthForge API carries the header `X-AuthForge-SDK: authforge-rust/<crate version>`.
- **Returns `Result` instead of exiting**: unlike the Python/Node/C#/C++ SDKs, the Rust SDK never exits the process; `login`/`validate_license` return `Result` and background failures are reported through `on_heartbeat_failure` (typed) or `on_failure` (see [Background check failures](#background-check-failures)).

## Installation

The crate is published on [crates.io/crates/authforge](https://crates.io/crates/authforge) as **`authforge`**.

From your project root:

```bash
cargo add authforge
```

Or declare a semver range in `Cargo.toml` (for example `3.0.0` accepts 3.0.0 and later compatible releases, never a 4.x):

```toml
[dependencies]
authforge = "3.0.0"
```

### Git dependency (unreleased changes)

To track the GitHub repo instead of a crates.io release:

```toml
[dependencies]
authforge = { git = "https://github.com/AuthForgeCC/authforge-rust" }
```

Optional: pin a branch or revision with `branch = "main"` or `rev = "..."`.

### Path dependency (vendored / local checkout)

Clone or submodule this repo and point at the crate directory:

```toml
[dependencies]
authforge = { path = "../authforge-rust" }
```

Adjust the path to match your layout (for example `vendor/authforge-rust`).

## Quick start

Activate online once at startup; the app then runs through the grace period with no further network calls:

```rust
use authforge::{AuthForgeClient, AuthForgeConfig, AuthForgeError};
use std::sync::mpsc;

fn main() {
    let (license_lost, lost) = mpsc::channel::<AuthForgeError>();
    let client = AuthForgeClient::new(AuthForgeConfig {
        app_id: "your-app-id".into(),
        public_key: "your-public-key".into(),
        on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
            if err.is_fatal() {
                // Runs on the heartbeat thread: signal main instead of exiting here.
                let _ = license_lost.send(err.clone());
            }
        })),
        ..Default::default()
    });

    match client.login("XXXX-XXXX-XXXX-XXXX") {
        // expires_in is the session's end as a Unix time; the SDK renews the session itself.
        Ok(result) => println!("Activated; this session runs until {}", result.expires_in),
        Err(e) => {
            eprintln!("Activation failed: {:?}", e);
            std::process::exit(1);
        }
    }

    let err = lost.recv().expect("client dropped"); // your app's work runs elsewhere until this fires
    eprintln!("Auth failed: {}", err.code());
    // Save the user's work here, then exit.
    std::process::exit(1);
}
```

If your app requires its app secret, add `app_secret: "your-app-secret".into()`: see [Without the app secret](#without-the-app-secret).

To enable online check-ins instead, add `online_heartbeat: true` (and optionally tune `heartbeat_interval`).

## Config options

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `app_id` | `String` | required | Application ID from the dashboard |
| `app_secret` | `String` | empty | Optional. Needed only while your app requires its app secret; see [Without the app secret](#without-the-app-secret). Leave it empty (the default) for an app that does not require it, and for `login_from_file`-only builds. |
| `public_key` | `String` | required* | App Ed25519 public key (base64) from dashboard. Accepts a comma-separated trust list. *Required unless `public_keys` is set. |
| `public_keys` | `Vec<String>` | optional | Rotation set of trusted keys. Merged ahead of `public_key`; the SDK trusts a signature matching **any** entry (see [Key rotation](#key-rotation)). |
| `online_heartbeat` | `bool` | `false` | `true` enables online check-ins (periodic `/auth/heartbeat`). `false` (default) runs through the grace period: no request until the last fifth of the session (see [Session renewal](#session-renewal)). |
| `auto_renew` | `bool` | `true` | Keep the session going past its lifetime: a check-in near its end in the default mode, and a renewal (`POST /auth/renew`, 1 credit) once it has run out or a check-in is answered `session_expired`. `false` keeps the 2.0.1 behaviour: the session ends with `SessionExpired`. See [Session renewal](#session-renewal). |
| `heartbeat_mode` | `HeartbeatMode` | `Local` | **Deprecated**: see [Migrating from HeartbeatMode](#migrating-from-heartbeatmode). |
| `heartbeat_interval` | `u64` | `900` | Seconds between online check-ins or grace period checks (minimum `10`; default 15 min). At half the session TTL or more (the TTL is `session_ttl_seconds` clamped to 1h to 7d, else 24h) the SDK prints one warning on stderr at construction, since a session can run out between two checks |
| `api_base_url` | `String` | `https://auth.authforge.cc` | API base URL. Plain `http://` is accepted only for `localhost`, `127.0.0.1` or `[::1]` (a local test server); with any other host every request fails with `insecure_api_base_url` (definitive) and nothing is sent |
| `on_failure` | `Option<Box<dyn Fn(&str)+Send+Sync>>` | `None` | Callback invoked when auth fails. Background check failures arrive as the error's `Display` form (`"revoked"`, `"network_error: ..."`) unless `on_heartbeat_failure` is set |
| `on_heartbeat_failure` | `Option<Box<dyn Fn(&AuthForgeError)+Send+Sync>>` | `None` | Receives background check failures as the typed error, instead of `on_failure` (see [Background check failures](#background-check-failures)) |
| `request_timeout` | `u64` | `15` | Request timeout in seconds |
| `heartbeat_request_timeout` | `Option<u64>` | `None` (8 seconds) | HTTP timeout in seconds for the background requests (`/auth/heartbeat`, `/auth/renew`). Keep it below `request_timeout` |
| `session_ttl_seconds` | `Option<u64>` | `None` (server default: 86400) | Requested grace period duration in seconds. Server clamps to `[3600, 604800]` (1h to 7d); preserved across check-in refreshes and sent with renewals. |
| `hwid_override` | `Option<String>` | `None` | Optional custom hardware/subject identifier. When set to `Some(non-empty)`, the SDK sends it verbatim instead of deriving the HWID from the OS machine id, and `hwid_source()` returns `"override"`. |

`AuthForgeClient::new(config).with_app_version("2.4.1")` gives the client the version of your own app (`env!("CARGO_PKG_VERSION")` is the one in your `Cargo.toml`). It is sent with `login()`, `validate_license()`, a renewal and `activate_offline()`, and it is recorded in your app's auth log; AuthForge decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. Without the call nothing is sent. It is a method because a new config field would break code that lists every field.

`client.hwid_source()` says where the HWID came from: `"machine-id"`, `"legacy"` (a fallback, see [Hardware ID](#hardware-id)) or `"override"`.

### Identity-based binding example (Telegram/Discord)

```rust
let client = AuthForgeClient::new(AuthForgeConfig {
    app_id: "YOUR_APP_ID".into(),
    app_secret: "YOUR_APP_SECRET".into(),
    public_key: "YOUR_PUBLIC_KEY".into(),
    online_heartbeat: true,
    hwid_override: Some(format!("tg:{telegram_user_id}")), // or format!("discord:{discord_user_id}")
    ..Default::default()
});
```

### Key rotation

To rotate the server-side signing key without a flag-day, configure both the
**new** and **previous** keys; the SDK accepts a signature matching any entry:

```rust
let client = AuthForgeClient::new(AuthForgeConfig {
    app_id: "YOUR_APP_ID".into(),
    app_secret: "YOUR_APP_SECRET".into(),
    public_keys: vec!["NEW_PUBLIC_KEY".into(), "PREVIOUS_PUBLIC_KEY".into()],
    ..Default::default()
});
```

A comma-separated `public_key` (`"NEW,PREVIOUS"`) works too, for env-var convenience.

## Grace period and online check-ins

- **Grace period** (the default, no config needed): after a successful online activation, the app keeps running on the Ed25519-signed session without contacting AuthForge. On each `heartbeat_interval` the SDK checks how much of the session is left (the signature was verified when the session arrived and is not checked again). In the last fifth of the session, or the last two intervals if that is longer, it continues the session with one check-in; once the session has run out it renews it (see [Session renewal](#session-renewal)). With `auto_renew: false` it fails with `SessionExpired` once the session has run out. The session lasts its TTL: server default 24h, clamped to 1h to 7d via `session_ttl_seconds`.
- **Online check-ins** (`online_heartbeat: true`): the SDK sends `/auth/heartbeat` on each interval, verifies the signature, the nonce and that the response was signed for this device and license, and refreshes the stored session. Use this when a revocation, an expiry or a device reset must take effect within one interval rather than at the end of the session. A check-in answered `session_expired` (a laptop that slept past the TTL, a rotated signing secret) renews the session instead of ending it.

Either way, the session continues only while the app can reach AuthForge from time to time; it is not persistent offline licensing. A session that can be neither refreshed nor renewed ends at the end of its lifetime. For machines that can never reach AuthForge, use an [offline license file](#offline-license-files-authforge) instead.

## Session renewal

`auto_renew` (on by default) keeps a running app licensed past the session TTL without a new `login()`:

| Situation | Request | Price |
| --- | --- | --- |
| Default mode, at most a fifth of the session (or two `heartbeat_interval`s, if longer) left | one `POST /auth/heartbeat` per check | a check-in: 10 check-ins = 1 credit |
| The session has run out (a long sleep, offline near its end), or a check-in is answered `session_expired` | `POST /auth/renew` | 1 credit, as a login |
| Online check-ins | `POST /auth/heartbeat` on every interval, as before | 10 check-ins = 1 credit |

- A renewal sends what `login()` sends (license key, HWID, a fresh nonce, `session_ttl_seconds`, the app version when set, and the app secret when the client has one) and the session token it renews, never takes a new seat, and is checked as a login response is (signature, nonce, HWID and license key). It replaces the session and both variable maps: a variable map the renewal does not carry is gone afterwards. A check-in keeps the variables it does not resend.
- A device whose seat was reset loses its session at the renewal (`hwid_mismatch`); a revoked or expired license ends it with `revoked` or `expired`. Only `login()` can take a free seat again.
- In the default mode a failed refresh or renewal is not reported while the session lasts: the next check tries again. A definitive answer ends the session and is reported. When the session has run out and its renewal fails, the session ends with `SessionExpired`.
- With online check-ins a transient renewal failure is reported like a transient check-in failure.
- A server without the `/auth/renew` route answers 404, which is transient: the session then ends at the end of its lifetime, as before.
- `auto_renew: false` keeps the 2.0.1 behaviour: no request in the default mode, and `SessionExpired` at the end of the session or on a check-in answered `session_expired`.

### Clocks

The session's lifetime comes from the signed response: its `expiresIn` (or the license's `licenseExpiresAt`, if earlier) minus its `timestamp`, both on the server's clock, so a local clock that is off by a constant amount (a wrong time zone, a dual-boot offset) changes nothing. The time passed since the session arrived is the larger of the wall clock's and a monotonic clock's: setting the clock back does not stretch a session, and time asleep still counts. `is_authenticated()` is `false` as soon as that time is up, before the next background check notices, and asking never changes the session or calls a callback. A response whose lifetime is not positive is refused with `SessionExpired`, at `login()` too.

## Background check failures

Each failure a background check reports (a failed online check-in; in the default mode only the definitive ones, see [Session renewal](#session-renewal)) is reported once, to `on_heartbeat_failure` (or, if that isn't set, to `on_failure` as the error's `Display` string). Without a callback, a transient failure prints `AuthForge: background check failed (<code>); retrying next interval` to stderr and checks again next interval; a fatal one (including `SessionExpired`) clears the session and stops background checks without output, and the process keeps running, so check `is_authenticated()` or set a callback. The reason is `err.code()`, and `err.is_transient()` / `err.is_fatal()` tell you what the SDK did about it:

| Classification | Codes | What the SDK does |
| --- | --- | --- |
| Definitive (`is_fatal()`) | `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app`, `app_secret_required` (the app requires its app secret and the client has none), `signature_mismatch`, and `kill_switch` and `signed_out` from a [signed refusal](#kill-switch-and-sign-out-everywhere) (listed in `authforge::DEFINITIVE_ERROR_CODES`, which also holds the `activate_offline` codes `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached` and `offline_file_rejected`, and `insecure_api_base_url`) | Clears the session (as `logout()` does) and stops background checks, then invokes the callback. `is_authenticated()` is already `false` inside it. |
| Transient (`is_transient()`) | Everything else: `network_error`, `timeout`, `rate_limited`, `system_error`, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_N`, `invalid_json_response`, `unexpected_response`, and any code this SDK version doesn't know | Keeps the session, invokes the callback, and checks again at the next interval. After the session's lifetime is over, a transient failure renews the session (with `auto_renew`); if the renewal fails too, or without `auto_renew`, it is reported as `SessionExpired` instead (definitive). |

On check-ins, `hwid_mismatch` means this HWID is no longer bound to the license (for example after an HWID reset in the dashboard), and `blocked` means the HWID or IP is blacklisted, or isn't on the app's whitelist. A failed check-in only counts as a server verdict when its body is a JSON object with `"status": "failed"` and a non-empty `error`; any other failure body is the transient `unexpected_response`. `authforge::is_transient_error_code(code)` applies the same classification to a code string.

To tolerate short outages but shut down on a definitive answer, have the callback signal your main thread and let it save and exit:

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
            eprintln!("authforge: check-in failed ({}), retrying next interval", err.code());
            return;
        }
        eprintln!("authforge: license no longer valid: {}", err.code());
        // Runs on the heartbeat thread: signal the main thread instead of exiting here.
        let _ = license_lost.send(err.clone());
    })),
    ..Default::default()
});

// ... login ...

while lost.try_recv().is_err() {
    do_one_unit_of_work(); // keep units short so the loop notices the signal quickly
}
save_user_work();
client.logout();
std::process::exit(1);
```

Calling `std::process::exit(1)` inside the callback is a last resort: no destructors run on any thread, so save the user's work first.

**Thread safety**: session state is only read and written under the client's internal lock, and callbacks run on the heartbeat thread with no SDK lock held. Calling `logout()` or `is_authenticated()` from a callback, or dropping the client there, is safe. A check-in or renewal still in flight when `logout()` or a new `login()` runs never writes its result to the new session. Dropping the client stops background checks without waiting for a request in flight.

## Offline license files (`.authforge`)

For machines that never connect to the internet, the operator mints a **signed offline license file** in the AuthForge dashboard (License page -> *Mint .authforge file*) or via `POST /v1/licenses/{licenseKey}/offline-files`. The file is a standalone Ed25519-signed document; the SDK verifies it with **only** your app public key and the machine HWID. It never contacts AuthForge and never starts the background thread. These builds never need the app secret: leave `app_secret` empty.

| | Grace period (default) | Offline license file |
| --- | --- | --- |
| Needs network | Once, at `login()` | Never on the end machine |
| What is verified | Signed *session* from `/auth/validate` | Signed *document* minted in the cloud |
| Lifetime | Session TTL: 1h to 7d | Operator-chosen expiry or lifetime (perpetual licenses only) |
| Revocation | Picked up at the next online validate / check-in | **Not** reachable: the file stays valid until its own expiry |
| Cost | 1 credit per `login()` | 1 credit per mint; verifying is free |

```rust
use authforge::{AuthForgeClient, AuthForgeConfig, OfflineLicenseError};

let client = AuthForgeClient::new(AuthForgeConfig {
    app_id: "YOUR_APP_ID".into(),
    public_key: "YOUR_PUBLIC_KEY".into(),
    on_failure: Some(Box::new(|msg| eprintln!("authforge: {msg}"))),
    ..Default::default()
});

// 1. Write an activation request the operator drops into the mint dialog:
std::fs::write("machine.authforge-request", client.create_activation_request(Default::default())).expect("write request");

// 2. Later, authorize from the minted file (path or armored text). No network.
match client.login_from_file("license.authforge") {
    Ok(lic) => println!("Offline license OK until {:?}", lic.expires_at), // None = lifetime
    Err(OfflineLicenseError::Expired) => eprintln!("offline license expired - ask the operator for a new file"),
    Err(OfflineLicenseError::HwidMismatch) => eprintln!("this file is bound to a different machine"),
    Err(err) => eprintln!("offline license rejected: {err}"),
}
```

Since 2.0 every AuthForge SDK derives the same HWID for the same app and machine, so the HWID can come from any SDK build of the same app (the exception is the legacy fallback on machines without an OS machine id; see [Hardware ID](#hardware-id)). HWIDs collected before 2.0 no longer match. After `login_from_file`, `get_session_kind()` returns `Some(SessionKind::Offline)` (`Some(SessionKind::Online)` after `login`, `None` when logged out).

`authforge::verify_license_file(text, &opts)` (crate function) and `client.verify_license_file(path_or_text)` perform the same checks without touching client state. Errors are the `OfflineLicenseError` enum, in check order: `BadArmor`, `BadSignature`, `UnsupportedVersion`, `MalformedPayload`, `WrongApp`, `Expired`, `HwidMismatch` (plus `ReadError` when a path cannot be read); `.code()` gives the cross-SDK string. `login_from_file` also reports `offline_login_failed: <code>` through `on_failure`. These are separate from the `AuthForgeError` enum used by the online APIs.

File format (version 1): PEM-style armor with informational headers, a base64 JSON payload (`v`, `appId`, `licenseKey`, `jti`, `kid`, `issuedAt`, `expiresAt`, `hwid` policy, optional label, `updatesUntil` and variable snapshots) and a detached Ed25519 signature over the UTF-8 bytes of the base64 payload string - the same contract as `/auth/validate`. See `offline_license_vectors.json` for conformance vectors.

## Without the app secret

Each app has a setting in the AuthForge dashboard, under the app's Settings, General, "App secret requirement":

- **The app requires its app secret** (an app created while new apps still required it, until its owner changes the setting; or an app whose owner chose to require it): set `app_secret`. A request without it is answered `app_secret_required`.
- **The app does not require it** (every new app): leave `app_secret` empty. The client then sends no secret on `login()`, `validate_license()`, a renewal, `self_ban()` and `activate_offline()`, and the build contains nothing secret: the app ID and the public key are not secrets. The server admits a request once its license key is found to be one of the app's, and the SDK checks every answer with the public key as before.

```rust
let client = AuthForgeClient::new(AuthForgeConfig {
    app_id: "YOUR_APP_ID".into(),
    public_key: "YOUR_PUBLIC_KEY".into(),
    ..Default::default()
});
```

A client that has an app secret sends it exactly as before, whatever the app's setting, so existing code needs no change. An `app_secret` that is empty or only whitespace counts as no secret.

`app_secret_required` is a definitive failure: retrying cannot help until the client is given the secret or the setting is changed. It arrives as `AuthForgeError::AppSecretRequired`, and its message (`err.to_string()`) says so: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code (`err.code()`) is exactly `app_secret_required`. An AuthForge backend from before this setting answers a request without the secret `bad_request`.

## Self-serve offline activation

For apps sold with a lifetime license that should then run without the network: the app turns the buyer's license key into a lifetime, HWID-bound `.authforge` file with **one** online call, `activate_offline(license_key, path)` (`POST /auth/offline/activate`). From then on `login_from_file` succeeds with no network calls. This is separate from [air-gapped offline files](#offline-license-files-authforge): those are minted by the operator and the end machine never goes online, while self-serve activation **is an online call**. It sends `app_secret` when the client has one; an app that requires its app secret refuses the call without it (`app_secret_required`, see [Without the app secret](#without-the-app-secret)). Air-gapped builds never need the secret.

The app must opt in (app settings -> self-serve offline activation), and the license must be perpetual (no expiry) and seat-limited (not unlimited HWIDs). Each license can activate at most `max_hwid_slots` distinct machines, ever.

```rust
use std::path::Path;
use authforge::{AuthForgeClient, AuthForgeConfig};

let client = AuthForgeClient::new(AuthForgeConfig {
    app_id: "YOUR_APP_ID".into(),
    public_key: "YOUR_PUBLIC_KEY".into(),
    ..Default::default()
});
let license_path = Path::new("license.authforge");

let ready = license_path.exists() && client.login_from_file("license.authforge").is_ok();
if !ready {
    // No file yet, or it failed (e.g. HwidMismatch after a hardware change): ask for the key.
    let key = prompt_for_key();
    match client.activate_offline(&key, Some(license_path)) {
        Ok(()) => {} // file written and verified; the client is in an offline session
        Err(err) => {
            match err.code() {
                "offline_activation_limit_reached" => eprintln!("Every machine on this license is used. Please contact the vendor."),
                "offline_activation_disabled" => eprintln!("This app does not offer offline activation."),
                "offline_activation_requires_perpetual" | "offline_activation_requires_seats" => {
                    eprintln!("This license cannot be activated offline. Please contact the vendor.")
                }
                "hwid_mismatch" => eprintln!("No free seat on this license for this machine."),
                "invalid_key" | "revoked" | "expired" => eprintln!("That license key is not valid."),
                code if err.is_transient() => eprintln!("Could not reach AuthForge ({code}); try again."),
                code => eprintln!("Activation failed: {code}"),
            }
            std::process::exit(1);
        }
    }
}
// Run the app. No network calls, no background thread.
```

If your app requires its app secret, add `app_secret: "YOUR_APP_SECRET".into()`: see [Without the app secret](#without-the-app-secret).

What `activate_offline` does:

- Fails fast without a request: `InvalidKey` for an empty key, then `InvalidApp` when the app id or the public key is missing.
- Posts `appId`, `licenseKey`, the same HWID `login()` sends, and a fresh nonce (and `appSecret` when the client has one, and `appVersion` when the app gave one), with the same retry policy as `login()`.
- Verifies the returned file with your public key(s), app id and this machine's HWID **before** writing anything. A file that fails is refused with `offline_file_rejected: <reason>` (`bad_signature`, `wrong_app`, `hwid_mismatch`, ...).
- With `Some(path)`, writes the file byte-for-byte and atomically (temp file + rename), creating parent directories. A failed write is `file_write_failed` (transient). With `None`, nothing is written.
- On success the client is authenticated exactly as after `login_from_file` (`SessionKind::Offline`, variables, `get_offline_license()`, no background thread). On any error, nothing is written, an existing file at `path` is untouched, the session state is unchanged, and `on_failure` is not called.

| Code | Meaning | Class |
| --- | --- | --- |
| `offline_activation_disabled` | The app has not opted in to self-serve activation | fatal |
| `offline_activation_requires_perpetual` | The license has an expiry | fatal |
| `offline_activation_requires_seats` | The license has unlimited HWID slots | fatal |
| `offline_activation_limit_reached` | Every machine slot on the license is used. HWID resets do not free them; the buyer must contact the vendor | fatal |
| `offline_file_rejected` | The returned file failed local verification (SDK code; reason in the message) | fatal |
| `hwid_mismatch` | No free seat for this machine | fatal |

The new codes arrive as `AuthForgeError::Other(code)`; match on `err.code()`. Existing codes (`invalid_key`, `revoked`, `expired`, `blocked`, `app_disabled`, `invalid_app`, `app_secret_required`, `no_credits`, `rate_limited`, ...) keep their meaning and classification.

Billing and limits:

- **A new machine costs 2 credits**, charged to the app owner once. A refused activation costs nothing.
- **The same machine activating again is free**: the server returns the identical file (lost file, reinstall, double click).
- **Refunds, chargebacks and revokes cannot reach issued files.** They revoke the license online, but a lifetime file already on a machine keeps working.

## Hardware ID

The HWID (v2, since 2.0) is

`SHA256("authforge-hwid-v2|" + app_id + "|" + machine_id)` as lowercase hex,

where `machine_id` is the operating system's own machine id, trimmed and lowercased:

| OS | Source |
| -- | ------ |
| macOS | `IOPlatformUUID` (`/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice`, asked twice with 5 s each before falling back) |
| Linux | `/etc/machine-id`, then `/var/lib/dbus/machine-id` |
| Windows | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit registry view, read in-process) |

These ids survive network changes, renames, disk usage and USB devices. Including the app id means two different apps on the same machine get unrelated HWIDs. Every AuthForge SDK computes the same value for the same app id and machine; the shared `hwid_vectors.json` pins this (alongside `offline_license_vectors.json`, `activation_request_vectors.json` and `self_serve_activation_vectors.json`).

**When the OS id cannot be read.** A client that could not read it in `AuthForgeClient::new` decides nothing then. The first call that needs the HWID (`login()`, `validate_license()`, `hwid()`, `hwid_source()`, `create_activation_request()`, a license file check, `activate_offline()`, `self_ban()`) reads it once more and uses the OS id when that read works: a slow start at logon no longer gives a computer a second HWID. That call can block for up to 5 s on macOS, where the read is one run of `ioreg` (`new` already asks twice); on Windows and Linux the registry value or the files are read again in the process and there is no wait, and the fallback fingerprint adds none, since it runs no command. A computer on which 3.2.0 could not read the id in `new`, and on which this read works, was on its fallback HWID with 3.2.0 and moves to its machine-id HWID with 3.3.0, once: on a license with a free seat it takes one more seat, and on a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset (by you in the dashboard or through the Developer API, or by the customer in the self-service portal, where your reset policy allows it). Only when that read fails too (for example a container without `/etc/machine-id`) does the SDK fall back to `legacy:<the pre-2.0 fingerprint of hostname, OS and MAC>` as the machine id and print one line on stderr, with the reason: `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID`. `client.hwid_source()` then returns `"legacy"` (otherwise `"machine-id"`, or `"override"` with `hwid_override`). Once decided, the HWID stays the same for the life of the client. A legacy HWID changes whenever the hostname or the first network interface does, and it is new in every container, so give such machines a `hwid_override`.

**What the SDK reports about the HWID.** `login()`, `validate_license()`, a renewal and `activate_offline()` send, next to the HWID, where it came from: `hwidSource` (`machine-id`, `legacy` or `override`), and with it `hwidRead` (`first`, `retry` or `late`: which read gave the OS id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list such as `timeout` or `no-file`, and whether the fingerprint has a network address: `found` or `none`). No text, path or address is sent. AuthForge records these words in the app's auth log, where the dashboard shows a device on a fallback ID, and decides nothing from them. A check-in and `self_ban()` do not send them.

Machines cloned from one disk image share its machine id: containers built from one image, and virtual machines cloned from a template that was not generalized (Windows `sysprep /generalize`, an emptied `/etc/machine-id` on Linux). They all get the same HWID and so share one seat. Generalize images before cloning them, or use `hwid_override` with an identifier you control.

For non-device identities (for example Telegram users), pass `hwid_override` such as `tg:<user_id>`.

## Update windows

A license can carry `updatesUntil`: the date up to which the customer is entitled to new versions. You set it when you create the license, or a commerce mapping sets it from the purchase and moves it forward on each renewal. The SDK reports the date and decides nothing from it. A license whose window has ended logs in like any other, so what an out-of-window build does is your app's choice: compare the date with the build's own date.

```rust
use authforge::parse_iso8601_ms;

const BUILD_DATE: &str = "2027-02-10T00:00:00Z"; // written into the app by your build

client.login(license_key)?;
// An ISO 8601 string, or None: the license has no window.
if let Some(updates_until) = client.get_updates_until() {
    let built = parse_iso8601_ms(BUILD_DATE);
    let until = parse_iso8601_ms(&updates_until);
    if built.zip(until).is_some_and(|(built, until)| built > until) {
        // This build is newer than the customer's update window:
        // point them at the renewal, or at the last version they are entitled to.
    }
}
```

- `parse_iso8601_ms` is the SDK's own date parser: epoch milliseconds, or `None` for text that is not an ISO 8601 date and time.
- `get_updates_until()` reads the latest signed payload: the login, a renewal, and every check-in. With `online_heartbeat: true` a renewed subscription reaches a running app at its next check-in.
- `validate_license_with_updates_until(license_key)` is `validate_license` with the date beside the result: `Ok((result, updates_until))`, where `updates_until` is `None` when the license has no window. `LoginResult` has no field for it in this major version, because a new field would break code that builds a `LoginResult`; after `login`, use `get_updates_until()`.
- In an offline file it is the value at the time the file was made (`OfflineLicense::updates_until()` on the license `login_from_file`, `verify_license_file` and `get_offline_license` return; also `get_updates_until()`). A later renewal reaches that machine only with a new file.
- `None` means the license has no window, not that it has ended. The usual reading is "no limit".

## Remote messages and the minimum version

Write a message to everyone who runs your app, and set the oldest version you still support, in the dashboard (the app's Settings, Messages) or with the Developer API. The app gets both in the signed answer, so nobody on the way can change them. The SDK only reports them: it shows nothing, blocks nothing and never opens a link. More on [Remote messages](https://docs.authforge.cc/features/remote-messages) and [Minimum version](https://docs.authforge.cc/features/minimum-version).

```rust
let client = AuthForgeClient::new(config)
    .with_app_version(env!("CARGO_PKG_VERSION"))
    .with_on_message(|message| {
        // Called from a background thread too: hand it to your UI thread.
        println!("{}: {}\n{}", message.severity, message.title, message.body);
    });

if client.login(license_key).is_ok() && client.is_update_required() == Some(true) {
    let version = client.get_min_app_version().unwrap_or_default();
    println!("Please update to {version} or newer.");
}
```

- **Show the text as plain text.** `title` and `body` are text, whatever they look like. Never render them as HTML or Markdown.
- `with_on_message` receives each message once per client: during `login`, `login_from_file` and `activate_offline`, before they return, and from the background check that brings a new one. With `online_heartbeat: true` that is within one check-in interval. Editing a message does not deliver it again. If the callback panics, the SDK writes one line to stderr and goes on; a show-once message is then delivered again at the next start.
- **Show once.** A message marked **Show once** is delivered once on each computer (for each user of it). The SDK remembers its id in a file, which it creates when it delivers the first such message: `%LOCALAPPDATA%\AuthForge\messages` on Windows, `~/Library/Application Support/AuthForge/messages` on macOS, otherwise `$XDG_STATE_HOME/authforge/messages` or `~/.local/state/authforge/messages`, one file per app with nothing but ids in it. You can [choose another file or have none](#the-show-once-file). The SDK never overwrites a file it did not write. Copies of your app that start at the same moment can each receive the message.
- `get_app_messages()` lists the current messages, the delivered ones included, for example for a news page in your app. A message is left out once its end has passed.
- `is_update_required()` compares `with_app_version` with `get_min_app_version()`, and `is_update_available()` with `get_latest_app_version()`: `Some(true)` when your app is older, `Some(false)` when it is not, or when you set no such version. The answer is `None` without a session, or when you set one but the version your app gives is missing or is not one to four whole numbers joined by dots (`2.4.1` can be compared, `2.4.1-beta` cannot).
- `validate_license` delivers no message. An offline file holds the messages and versions from when it was made.

### The show-once file

You do not have to set anything up. To keep the file in your app's own folder, or to leave nothing on the computer, use one setting:

```rust
// Your own file:
let client = AuthForgeClient::new(config).with_message_state_path(data_dir.join("messages.json"));

// No file at all:
let client = AuthForgeClient::new(config).with_message_state_path("");
```

With your own file the SDK writes nothing in the default folder; it creates the file, and its folder if it is missing. Without a file, a show-once message is delivered once per start.

## Kill switch and sign out everywhere

Two things you do in the dashboard reach a running copy of your app as a refusal that AuthForge signs:

- **The kill switch** (the app's Settings, Danger zone; also the Developer API and the CLI) switches the app off for everyone who runs it, with an optional message of up to 200 characters for them. While it is on, every `login()`, `validate_license()`, renewal, check-in and `activate_offline()` fails with the code `kill_switch`.
- **Sign out everywhere** on a license ends the sessions that were issued before it. Their next check-in or renewal fails with `signed_out`. The license stays active, and a new `login()` works.

```rust
use authforge::{AuthForgeClient, AuthForgeConfig, AuthForgeError};

let client = AuthForgeClient::new(AuthForgeConfig {
    app_id: "YOUR_APP_ID".into(),
    public_key: "YOUR_PUBLIC_KEY".into(),
    // Runs on the background thread: hand the notice to your UI thread.
    on_heartbeat_failure: Some(Box::new(|err: &AuthForgeError| match err {
        AuthForgeError::KillSwitch(_) => {
            // Your text from the dashboard, or None when you wrote none. Plain text.
            show_notice(
                err.kill_switch_message()
                    .unwrap_or("This app is not available at the moment."),
            );
            request_shutdown(); // your decision: the SDK does not end the process
        }
        AuthForgeError::SignedOut => show_login(), // the license is still active
        _ => {} // every other failure, as before
    })),
    ..Default::default()
});

// A login while the switch is on fails the same way.
if let Err(err) = client.login(license_key) {
    if err.code() == "kill_switch" {
        show_notice(
            err.kill_switch_message()
                .unwrap_or("This app is not available at the moment."),
        );
    }
}
```

Both codes are definitive (`err.is_fatal()`). When a check-in or a renewal is refused with one, the session is cleared before the callback runs, and `is_authenticated()` is `false`. A `login()` that is refused returns the error and starts no session; if the same client still holds an earlier session, that one is left as it is, and it ends at its own next check-in or renewal. **The SDK does not close your app**, as with every other failure: the Rust SDK never ends the process. `login()`, `validate_license()` and `activate_offline()` return the error; a background check passes it to `on_heartbeat_failure`, or its `Display` text to `on_failure` when only that one is set. The error is `AuthForgeError::KillSwitch(Option<String>)` or `AuthForgeError::SignedOut`. `err.kill_switch_message()` is your text alone (`None` when you wrote none, and for every other error), and `err.to_string()` is `kill_switch`, followed by your text when there is one (`kill_switch: <your text>`).

**When it arrives:**

| Mode | The app learns of it |
|---|---|
| Default (grace period) | At the next `login()`, or when the session is refreshed or renewed: at most one session lifetime later (24 hours by default, 1 hour to 7 days with `session_ttl_seconds`) |
| Online check-ins (`online_heartbeat: true`) | At the next check-in: within one `heartbeat_interval` (15 minutes by default) |
| Offline license file (`login_from_file()`) | Never: the app makes no request |

**What the SDK checks.** It reports `kill_switch` and `signed_out` only from a refusal whose Ed25519 signature verifies with your public key and whose signed content names this app, this license, this device and the nonce of this very request. An answer that looks like one but does not pass (changed on the way, recorded from an earlier request or another device, or the bare code with no signature) is `unexpected_response`, a transient code: it is treated like a failed connection and ends no session. Other refusals (`revoked`, `app_disabled` for a paused app, ...) are not signed by the server yet and are taken as before. A message that holds half of an emoji (half a surrogate pair) cannot be read by this SDK's JSON parser, so a refusal with such a message is `unexpected_response` as well; the server refuses such a message when it is saved, so this needs a message stored before that check existed.

A renewal sends the session token it renews, so that a device that logged in after a sign-out keeps renewing. SDKs before 3.2.0 see the two refusals as `app_disabled` and `session_expired`.

## Migrating from HeartbeatMode

`AuthForgeConfig.heartbeat_mode` and the `HeartbeatMode` enum are deprecated. The old field still works but emits deprecation warnings. If both fields are set, either one enables online check-ins: `HeartbeatMode::Server` is not overridden by `online_heartbeat: false`.

- `heartbeat_mode: HeartbeatMode::Local` maps to the default behavior (the grace period). Just remove the field:

```rust
// Before
AuthForgeConfig { heartbeat_mode: HeartbeatMode::Local, ..Default::default() }
// After
AuthForgeConfig { ..Default::default() }
```

- `heartbeat_mode: HeartbeatMode::Server` maps to online check-ins:

```rust
// Before
AuthForgeConfig { heartbeat_mode: HeartbeatMode::Server, ..Default::default() }
// After
AuthForgeConfig { online_heartbeat: true, ..Default::default() }
```

If both are set, `online_heartbeat: true` or `HeartbeatMode::Server` (either one) enables online check-ins.

## Billing

- **1 `login()` or `validate_license()` call = 1 credit** (one `/auth/validate` debit each).
- **10 check-ins on the same license = 1 credit** (billed every 10th successful check-in). In the default mode the SDK checks in about once per session lifetime, near its end, so a long-running app pays a tenth of a credit per session instead of stopping.
- **1 renewal = 1 credit**, as a login: only when a session has run out or a check-in is answered `session_expired` (see [Session renewal](#session-renewal)).
- **1 new offline activation (`activate_offline`) = 2 credits**; re-activating the same machine is free.

With online check-ins, a desktop app running 6h/day at a 15-minute interval burns roughly 3 to 4 credits/day. `/auth/heartbeat` is limited to 6 requests/minute per license key, so keep intervals at 10 seconds or higher and choose cadence based on revocation speed needs (revocations always land on the **next** check-in).

## Methods

- `AuthForgeClient::new(config: AuthForgeConfig) -> Self`: builds the client from the [config](#config-options). It sends no request; the first one is `login`, `validate_license` or `activate_offline`.
- `login(&self, license_key: &str) -> Result<LoginResult, AuthForgeError>`
- `validate_license(&self, license_key: &str) -> Result<LoginResult, AuthForgeError>`: same `/auth/validate` + verification as `login`, without storing session or starting the background thread; **`on_failure` is not called** for network errors on this path
- `validate_license_with_updates_until(&self, license_key: &str) -> Result<(LoginResult, Option<String>), AuthForgeError>`: `validate_license`, with the end of the license's update window from the same signed payload (`None` when the license has none); see [Update windows](#update-windows)
- `self_ban(&self, license_key: Option<&str>, session_token: Option<&str>, revoke_license: bool, blacklist_hwid: bool, blacklist_ip: bool) -> Result<(), AuthForgeError>`: pass `false` for `blacklist_ip` unless you mean to block everyone behind that IP address (see [Self-ban](#self-ban-tamper-response))
- `login_from_file(&self, path_or_text: &str) -> Result<OfflineLicense, OfflineLicenseError>`: authorizes from an offline `.authforge` file with no network; never starts the background thread; failures are echoed to `on_failure` as `offline_login_failed: <code>`
- `activate_offline(&self, license_key: &str, path: Option<&Path>) -> Result<(), AuthForgeError>`: [self-serve offline activation](#self-serve-offline-activation). One online call returns a lifetime `.authforge` file for this machine; it is verified, written to `path` and starts an offline session
- `verify_license_file(&self, path_or_text: &str) -> Result<OfflineLicense, OfflineLicenseError>`: same checks without changing state
- `get_offline_license(&self) -> Option<OfflineLicense>`: the offline file in use (`jti`, `expires_at`, `hwid_policy`, …, and `updates_until()`: the file's update window)
- `get_session_kind(&self) -> Option<SessionKind>`: `Some(SessionKind::Online)`, `Some(SessionKind::Offline)`, or `None` when logged out
- `hwid(&self) -> &str`: the HWID this client sends (or `hwid_override`); customers share it to receive a bound file
- `hwid_source(&self) -> &str`: `"machine-id"`, `"legacy"` (fallback, see [Hardware ID](#hardware-id)) or `"override"`
- `create_activation_request(&self, opts) -> String`: unsigned `.authforge-request` for this machine. No network, no secret. Hostname omitted unless `include_machine_name`
- `logout(&self)`
- `is_authenticated(&self) -> bool`: `false` once the session's lifetime, or the offline file's expiry, has passed, even before the next background check; it never changes anything
- `get_session_data(&self) -> Option<serde_json::Value>`
- `get_app_variables(&self) -> Option<std::collections::HashMap<String, serde_json::Value>>`
- `get_license_variables(&self) -> Option<std::collections::HashMap<String, serde_json::Value>>`
- `get_updates_until(&self) -> Option<String>`: end of the license's update window (ISO 8601) from the latest signed payload or the offline file; `None` when the license has none or there is no session. Informational: see [Update windows](#update-windows)
- `with_on_message(self, on_message: impl Fn(&AppMessage) + Send + Sync + 'static) -> Self` and `with_message_state_path(self, path: impl Into<PathBuf>) -> Self`: call them on the new client, before `login`. See [Remote messages](#remote-messages-and-the-minimum-version)
- `get_app_messages(&self) -> Vec<AppMessage>`: the current messages of the app's owner, delivered ones included
- `get_min_app_version(&self) -> Option<String>` and `get_latest_app_version(&self) -> Option<String>`: the oldest version of the app still supported and the newest one, as its owner set them
- `is_update_required(&self) -> Option<bool>` and `is_update_available(&self) -> Option<bool>`: whether the version given with `with_app_version` is older than each; `None` when the SDK cannot tell. Only reported

Functions exported from the crate root, usable without a client:

- `parse_license_file(text: &str) -> Result<ParsedLicenseFile, OfflineLicenseError>`: splits armored `.authforge` text into its headers, the base64 payload the signature covers and the base64 signature. It checks nothing; `verify_license_file` is what verifies a file.
- `format_activation_request(app_id, hwid, created_at, machine_name, os, sdk, license_key) -> String`: the armored `.authforge-request` text from explicit fields. `create_activation_request` calls it with this machine's values.
- `parse_iso8601_ms(value: &str) -> Option<i64>`: `YYYY-MM-DDTHH:MM:SS[.fff][Z|±HH:MM]` as epoch milliseconds, or `None` for anything else. For comparing the dates the SDK reports without a date-time crate.

## Error handling

Errors are returned as `AuthForgeError`, including:

- `InvalidApp`
- `AppSecretRequired` (`app_secret_required`: the app requires its app secret and the request sent none; `to_string()` also says what to change, see [Without the app secret](#without-the-app-secret))
- `InvalidKey`
- `Expired` (the server's `expired`: the license has expired)
- `Revoked`
- `HwidMismatch`
- `NoCredits`
- `AppBurnCapReached`
- `Blocked`
- `RateLimited` (`rate_limited` without an explanation, as an older server answers)
- `RateLimitedWithDetail(String)` (`rate_limited` with the server's explanation; the string is the whole message)
- `ReplayDetected`
- `AppDisabled`
- `SessionExpired` (the server's `session_expired`, and also local session TTL expiry)
- `RevokeRequiresSession`
- `BadRequest` (`bad_request`)
- `MalformedRequest` (`malformed_request`)
- `SystemError`
- `SignatureMismatch` (the response was not signed by a configured public key, or it is a signed `/auth/validate` response for a different HWID or license key than the request)
- `KillSwitch(Option<String>)` (`kill_switch`: you switched the app off for its users; the value is your message for them, also `err.kill_switch_message()`. See [Kill switch and sign out everywhere](#kill-switch-and-sign-out-everywhere))
- `SignedOut` (`signed_out`: "sign out everywhere" on the license ended this session; a new `login()` works)
- `NetworkError(String)` (`code()` is `network_error`, `timeout` or `invalid_json_response`)
- `Other(String)` (the `offline_activation_*` codes, unknown server codes, and SDK codes such as `http_error_502`, `unexpected_response`, `offline_file_rejected`, `file_write_failed`, `nonce_generation_failed` or `insecure_api_base_url`)

`err.code()` returns the machine-readable code for any variant, `err.to_string()` its `Display` form (the code, followed by a detail for `NetworkError`, `Other` and `AppSecretRequired`, and by your message for a `KillSwitch` that has one), `err.kill_switch_message()` the kill switch's message alone, and `err.is_transient()` / `err.is_fatal()` its classification (see [Background check failures](#background-check-failures)). `AuthForgeError` implements `std::error::Error`. It is `#[non_exhaustive]`, so a `match` on it needs a `_ =>` arm; later minor releases may add variants for new server codes.

`KillSwitch` and `SignedOut` come only from a refusal the server signed for the request at hand. An answer that carries `kill_switch` or `signed_out` without a valid signature is `unexpected_response` (transient).

A rate limit has two variants and one code. When the server says which limit was hit and when its one-minute window ends, the failure is `RateLimitedWithDetail(message)`, and `err.to_string()` is for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. Without that (an older server) it is `RateLimited`, and `err.to_string()` is `rate_limited`. Both have the code `rate_limited` and are transient, so handle a rate limit with `err.code() == "rate_limited"` (or match both variants) and show `err.to_string()`. The explanation comes from the server's unsigned answer and is for display only: the SDK decides nothing from it, and your app should not either.

Retry behavior is handled inside the internal HTTP request layer:
- `rate_limited`, or a 429 without an error code: retry after 2s, then 5s (max 3 attempts total). A 429 with `no_credits`, `demo_quota_exceeded` or `app_burn_cap_reached` is not retried. The pauses are fixed: the SDK does not wait the `retryAfter` a `rate_limited` answer names
- no HTTP response at all (connection refused or reset, closed before an answer, timed out): retry once after 2s. Any other HTTP response is final
- every attempt carries a fresh nonce (the server records a nonce before it answers, so a retry with the same one would be refused as a replay), and its answer is checked against that attempt's nonce
- a background request (check-in, renewal) waiting to retry is given up at once when the client is logged out or dropped

## Self-ban (tamper response)

Use `self_ban(...)` when anti-tamper checks trigger:

```rust
// Post-session (authenticated): revoke + HWID blacklist, no IP blacklist.
client.self_ban(None, None, true, true, false)?;

// Pre-session: provide a license key; SDK forces revoke off client-side.
client.self_ban(Some("AF-XXXX-XXXX-XXXX"), None, true, true, false)?;

// Blacklist the HWID only:
client.self_ban(None, None, false, true, false)?;
```

`self_ban(...)` chooses request mode automatically:
- Uses post-session mode when a session token is available (`session_token` arg or current SDK session).
- Falls back to pre-session mode with `license_key` + nonce (and the app secret when the client has one).
- In pre-session mode, revoke is always disabled client-side to avoid unsafe key revocations.

`blacklist_ip` is a required argument: pass `false` unless you mean it. An IP blacklist blocks every user behind that address (an office, a school, a mobile carrier, a VPN exit) for every license of the app, while the HWID blacklist already stops this device.
- Not available after `login_from_file`: offline sessions have no server session, so `self_ban` with no explicit `license_key` / `session_token` returns `Err(AuthForgeError::Other("offline_session"))` without contacting the server.

## License

MIT
