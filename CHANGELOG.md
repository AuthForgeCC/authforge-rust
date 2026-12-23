# Changelog

## Unreleased

### Changed: check this when upgrading

- **A computer that was on its fallback HWID only because of a failed first read changes HWID once.** A computer on which 3.2.0 could not read the machine id when the client was created, but on which the read at the first use works, was on its fallback HWID with 3.2.0 and has its machine-id HWID from 3.3.0. On a license with a free seat the computer takes one more seat. On a license with no free seat it is refused with `hwid_mismatch` until the license's HWIDs are reset: by you in the dashboard or through the Developer API, or by the customer in the self-service portal, where your reset policy allows it. After that it stays on the machine id. This should be rare: it needs a machine id read that failed at every start of the app and works a moment later.

### Fixes

- **A slow start no longer gives a computer a second HWID.** When the OS machine id could not be read in `AuthForgeClient::new` (on macOS `ioreg` did not answer in time, for example at logon; on Windows or Linux the registry value or the file could not be read at that moment), the SDK fell back to the legacy fingerprint at once, and the license server saw a second device: a license with one seat answered `hwid_mismatch`, and one with free seats lost a seat. The client now decides nothing in `new` in that case. The first call that needs the HWID (`login()`, `validate_license()`, `hwid()`, `hwid_source()`, `create_activation_request()`, a license file check, `activate_offline()`, `self_ban()`) reads the machine id once more (on macOS one run of `ioreg` with a limit of 5 s) and uses it when that read works. Only when it fails too does the SDK fall back, and the warning on stderr is written then, not in `new`. A client whose first read works behaves as before, and a HWID never changes during the life of a client, also when several threads use it at once.
- The legacy fingerprint itself is computed as before: a machine on which the machine id cannot be read at the first use either keeps its HWID. Tests now hold how its three inputs are read (the host name, the name of the operating system, the network address), not only how they are joined.
- The first call that needs the HWID can block for up to 5 s on macOS when the machine id could not be read in `AuthForgeClient::new`: one more run of `ioreg`. On Windows the id is a registry value and on Linux a file, read in the process, and there is no wait. When that read fails too, the fingerprint adds no wait: it runs no command. A client whose first read worked never waits.

### Added

- **The SDK reports where the HWID came from.** `login()`, `validate_license()`, a renewal and `activate_offline()` send `hwidSource` (`machine-id`, `legacy`, `override`) and, with it, `hwidRead` (`first`, `retry`, `late`: which read gave the machine id) or `hwidFallbackReason` and `hwidFallbackAddress` (why the SDK fell back, as one word of a fixed list, and whether the fingerprint has a network address). The values are fixed words: no text, path or address. AuthForge records them in the app's auth log, the dashboard marks a device that is on a fallback ID, and nothing is decided from them. A check-in and `self_ban()` do not send them. Nothing changes in the SDK's API, and an older AuthForge backend ignores the fields.
- The shared vectors cover it: `hwid_vectors.json` is version 3 with a `report` section, a check-in in `session_scenario_vectors.json` must not carry the report, and the request of `self_serve_activation_vectors.json` carries `hwidSource`. `hwid_vectors.json` also has two sections for the Python, C# and C++ SDKs, whose fallback fingerprint has a disk input: `macosDiskInput` (what is hashed for the disk on macOS) and `unusable` (the fingerprints for which those SDKs fail with `hwid_override_required`). This SDK's fingerprint has neither, so it does not read them.

## 3.2.0

### Added

- **`AuthForgeClient::with_app_version()`**: gives the client the version of your own app, for example `2.4.1`: `AuthForgeClient::new(config).with_app_version(env!("CARGO_PKG_VERSION"))`. It is sent as `appVersion` with `login()`, `validate_license()`, a renewal and `activate_offline()`, and AuthForge records it in the app's auth log and decides nothing from it. Up to 64 characters: ASCII letters, digits, spaces and `. _ + - ( )`, starting with a letter or a digit; the server ignores a value of another form. It is a method and not a field of `AuthForgeConfig`, so a config that lists every field still compiles. An app that does not use it sends exactly what it sent before.
- **Remote messages**: `with_on_message` receives each message you write to your users in the dashboard, and `get_app_messages()` lists the current ones. They come with a login, a renewal, a check-in or an offline file, as plain text that your app shows as it likes. A show-once message is delivered once on each computer: the SDK remembers its id in a file in the user's own data folder. `with_message_state_path` names another file, and `with_message_state_path("")` writes none.
- **The minimum version**: `get_min_app_version()` and `get_latest_app_version()` return the versions you set in the dashboard, and `is_update_required()` and `is_update_available()` compare them with `with_app_version`. The SDK only reports them; the session goes on.
- **The kill switch and "sign out everywhere"**: when you switch your app off in the dashboard (Settings, Danger zone), `login()`, `validate_license()`, a renewal, a check-in and `activate_offline()` fail with the new code `kill_switch`, and `err.kill_switch_message()` holds the text you wrote for your users. "Sign out everywhere" on a license ends its older sessions at their next check-in or renewal with the new code `signed_out`; a new `login()` works. They arrive as the new variants `AuthForgeError::KillSwitch(Option<String>)` and `AuthForgeError::SignedOut`; the enum is `#[non_exhaustive]`, so nothing stops compiling. Both codes are definitive (`err.is_fatal()`) and are in `DEFINITIVE_ERROR_CODES`. `err.to_string()` is `kill_switch`, followed by your text when there is one, and that is also what the legacy `on_failure` callback receives. The SDK still never ends your process. Before 3.2.0 these two refusals were reported as `app_disabled` and `session_expired`.
- The SDK reports the two codes only from a refusal whose signature verifies with your public key and that was signed for this app, license, device and request. An answer that claims either without passing that check is `unexpected_response`, a transient failure, and ends no session. Refusals the server does not sign (`revoked`, `app_disabled` for a paused app, and the rest) are read as before. One thing is new for them: a failed answer that carries a signed part (`payload` or `signature`) which does not pass the check is `unexpected_response`, whatever the unsigned code beside it, also when that code is one the server does not sign, such as `revoked`. The server sends a signed part only with the two signed refusals, so this is seen only when an answer was changed on the way or the client cannot verify it (for example a build that does not hold the key the server signs with).
- A renewal (`POST /auth/renew`) now sends the session token it renews. After "sign out everywhere" the server renews only for a session issued since then; without the token, every later renewal of that license was refused.
- An app that uses none of this behaves as before: no callback, no file and the same requests, except for the renewal's session token.

### Fixes

- **A refusal that the server signed is never a session.** A refusal such as the kill switch's says `"status":"failed"` inside its signed payload. `login()`, `validate_license()`, a renewal and a check-in now refuse such a payload with `unexpected_response` when the unsigned `status` beside it says success: that one can be changed on the way. An answer whose unsigned `status` is `failed` is read as a refusal: the SDK reports the code inside a signed part that it has verified (see the kill switch above), and the unsigned code as before when the answer has none. Such an answer was already refused, with `invalid_payload_json`, because it holds no session token; the refusal no longer rests on that. `unexpected_response` is a transient code, so a check-in or a renewal that gets such an answer keeps the session it has.

## 3.1.0

### Added

- `get_updates_until()`: the end of the license's update window (`updatesUntil`, ISO 8601) from the latest signed payload (login, renewal, check-in) or the offline file, or `None` when the license has none. `validate_license_with_updates_until()` is `validate_license()` with the date beside the result, and `OfflineLicense::updates_until()` reports it for the file `verify_license_file()`, `login_from_file()` and `get_offline_license()` return. The SDK decides nothing from the date: a license whose window has ended logs in like any other. Needs no change in an app that does not use it.
- These are methods, not fields: `LoginResult` and `OfflineLicense` are unchanged, so code that builds either with a struct literal still compiles. `NEXT_MAJOR.md` lists the fields for the next major version.
- The shared vectors cover it: four cases in `offline_license_vectors.json` and the `update_window` scenario in `session_scenario_vectors.json`.
- **The app secret is optional.** A client whose `app_secret` is empty (the default; only whitespace counts as empty) now makes its online calls and sends no `appSecret` field: `login`, `validate_license`, a renewal, `self_ban` before a session and `activate_offline`. Use it for an app that does not require its app secret, which the app's owner sets in the dashboard under the app's Settings, General, "App secret requirement"; such a build contains nothing secret. Until now `login`, `validate_license`, `activate_offline` and `self_ban` before a session returned `InvalidApp` before any request; code that relied on that error for a missing secret now gets the server's answer instead. `InvalidApp` is still returned without a request when the app id or the public key is missing. A client that has an app secret sends it exactly as before, so code written for 3.0 needs no change. Needs an AuthForge backend with the setting; an older one answers a request without the secret `bad_request`.
- **`app_secret_required`**, a new definitive code (in `DEFINITIVE_ERROR_CODES`): the app requires its app secret and the client sent none. It arrives as the new variant `AuthForgeError::AppSecretRequired`; the enum is `#[non_exhaustive]`, so nothing stops compiling, and no other public item changes. It is not retried and ends a session when a renewal gets it. Its message (`err.to_string()`) says what to change: `app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement`. The code itself (`err.code()`) is exactly `app_secret_required`.
- The legacy `on_failure` callback receives a background failure's `Display` form, as for every code, so for `app_secret_required` it receives that message, which starts with `app_secret_required: `. `on_heartbeat_failure` receives the error as before.
- The shared vectors cover it: the `no_app_secret` scenario in `session_scenario_vectors.json`.

### Changes

- **A `rate_limited` failure says which limit was hit and when its window ends.** The server now explains the answer (`limit`, `limitPerMinute`, `retryAfter`), and `err.to_string()` shows it, for example `rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds`. The code is unchanged: `err.code()` is `rate_limited` and the failure is transient, on `login`, `validate_license`, `activate_offline`, `self_ban`, check-ins and renewals. An older server, or an answer without a valid field, gives the bare `rate_limited` exactly as before.
- **An explained rate limit is the new variant `AuthForgeError::RateLimitedWithDetail(String)`**; the string is the whole message. `RateLimited` is a unit variant and cannot carry text, and it still is what a bare answer arrives as. Code that matches `AuthForgeError::RateLimited` alone does not see an explained rate limit: compare `err.code()` with `"rate_limited"`, or match both variants. The enum is `#[non_exhaustive]`, so nothing stops compiling. `NEXT_MAJOR.md` lists one variant for both.
- The text comes from the server's unsigned answer and is for display only. The SDK decides nothing from it and copies no text out of the response: the message is one of the SDK's own sentences with two checked numbers. Nothing waits on `retryAfter`: the retries are unchanged (after 2 s, then 5 s, then the failure is reported).
- The legacy `on_failure` callback receives a background failure's `Display` form, so for an explained rate limit it receives the longer text, which starts with `rate_limited: `. `on_heartbeat_failure` receives the error as before, and the stderr warning printed without a callback still names the code only.

## 3.0.1

### Package

- The crate is filed under licensing on crates.io: the keyword `authentication` is replaced by `license-key`, and the categories are `api-bindings` and `development-tools` instead of `authentication` and `api-bindings`.
- No code changes: the SDK behaves exactly as 3.0.0 and only reports version 3.0.1 (`authforge-rust/3.0.1` in the `X-AuthForge-SDK` header).

## 3.0.0

### Breaking

- **Depends on `ed25519-dalek` 3 and so `curve25519-dalek` 5.1, and needs Rust 1.85 or newer.** `curve25519-dalek` 4.1.3, which `ed25519-dalek` 2 uses, is affected by [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620) (a scalar multiplication bug in the AVX-512 backend, which 4.x builds only with nightly Rust on a CPU with AVX-512; for signature checks the worst case was a valid signature rejected). The SDK's API is unchanged.
- **`AuthForgeConfig` has a new public field, `auto_renew`.** A struct literal that lists every field without `..Default::default()` no longer compiles; add `auto_renew: true` or `..Default::default()`.
- **Sessions renew by default.** A process that runs longer than the session TTL kept its session only with online check-ins, and lost it at the first check after expiry in the default mode. Now the default mode checks in once (`POST /auth/heartbeat`, priced as a check-in) when a fifth of the session, or two `heartbeat_interval`s, is left, and asks for a new session (`POST /auth/renew`, 1 credit, as a login; never takes a seat) once the session has run out or a check-in is answered `session_expired`; with online check-ins a `session_expired` answer, or a transient failure after the lifetime is over, renews instead of ending the session. A renewal replaces both variable maps. In the default mode only definitive failures are reported. `auto_renew: false` keeps the 2.0.1 behaviour. Needs the `/auth/renew` route on the server; against a server without it (404, transient) a session ends at the end of its lifetime as before.
- **A plain-http `api_base_url` is refused** unless the host is `localhost`, `127.0.0.1` or `::1`: every request fails with `Other("insecure_api_base_url: ...")` (definitive, listed in `DEFINITIVE_ERROR_CODES`) and nothing is sent. `new()` cannot return an error, so the refusal comes at the first request.
- **`is_authenticated()` is `false` as soon as the session has expired** (or an offline file's `expiresAt` has passed), not only after the next background check noticed. It never ends the session or calls a callback.
- **A background check does nothing once the session has ended** (logged out, ended by a definitive failure, offline file): 2.0.1 reported `SessionExpired` for a check on a session that was no longer authenticated.

### Fixes

- **The clocks.** The session's lifetime is its signed `expiresIn` (lowered to `licenseExpiresAt`) minus its signed `timestamp`, so a local clock that is off by a constant (a wrong time zone, a dual-boot offset) no longer shortens or stretches it; the time passed is the larger reading of the wall clock and a monotonic clock, so setting the clock back does not stretch a session and a sleep still counts. A login, check-in or renewal whose lifetime is not positive is refused with `SessionExpired`.
- **A retry after a lost response sends a fresh nonce.** The transport retry reused the nonce of the attempt whose response was lost; the server had already recorded it and refused the retry as a replay. Every attempt now carries its own nonce, and only a request that got no HTTP response at all is retried.
- **Check-in responses are bound to the session.** A signed `/auth/heartbeat` response whose `hwid` or `licenseKey` differs from the session's ends it with `signature_mismatch`, as login responses already did.
- **Dropping the client no longer waits for a check-in in flight** (up to the background timeout, more with retries): it stops the background thread and lets it finish on its own. Stopping now also wakes the thread when the stop comes just before it starts waiting (it could sleep a whole interval), and a check-in waiting to retry is woken and given up.
- **Windows reads `MachineGuid` in-process** (`RegGetValueW`, 64-bit view) instead of running `reg.exe`: no child process, no dependence on `SystemRoot`. macOS asks `ioreg` twice, 5 s each, before falling back.

### Changes

- `hwid_source()` returns `"machine-id"`, `"legacy"` or `"override"`. Falling back to the legacy fingerprint prints `AuthForge: could not read the OS machine id (<reason>); using the legacy fingerprint as the HWID` once on stderr.
- A `heartbeat_interval` of half the session TTL or more (`session_ttl_seconds` clamped to 1h to 7d, else 24h) prints `AuthForge: heartbeatInterval <n>s is at least half the session TTL <ttl>s; sessions may lapse between background checks` once at construction.
- `heartbeat_request_timeout` also applies to `/auth/renew`.
- `self_ban`'s `blacklist_ip` stays a required argument; the docs now recommend `false` (an IP blacklist blocks everyone behind the address).
- README and AGENTS.md: check-ins pick up a revocation, an expiry or a device reset; they do not detect two copies of the app (the old wording said "concurrent-use detection"). `LoginResult.expires_in` is the session's end as a Unix time, not seconds remaining.

### Tests

- `cargo test` runs the four shared session scenarios (`session_scenario_vectors.json`) against a local signing server, with the SDK's clocks moved by the test; unit tests cover each renewal and clock rule, the fresh nonce per attempt, the check-in binding, the base-URL rule, a drop during a check-in in flight and a stop during a retry pause.
- CI runs on Linux, Windows and macOS, with live HWID checks on each (registry, `/etc/machine-id`, `ioreg`), blocking `cargo clippy --all-targets -D warnings`, `cargo fmt --check` and `cargo audit`. The crate was formatted with rustfmt once (no code change).

## 2.0.1

### Fixes

- **Request nonces are random.** The nonce that protects each request against a replayed response was a hash of the clock (in seconds), a counter, the process id and the thread name, so it could be predicted. It is now 16 bytes from the operating system's random source, still sent as 32 lowercase hex characters. Affects every app on 2.0.0 or earlier; no code change is needed. If the OS random source fails, the call returns the transient `Other("nonce_generation_failed: ...")` without sending a request.
- **A signed login response must be for this device and this license.** `login` and `validate_license` checked the signature and the nonce of a `/auth/validate` response but not who it was issued to, so a proxy between the app and AuthForge could answer many machines with the genuine signed response to one purchased license. The SDK now also compares the `hwid` and `licenseKey` inside the signed payload with the values it sent (including an `hwid_override`), exactly, and fails with `AuthForgeError::SignatureMismatch` (`code()` is `"signature_mismatch"`, definitive) when either differs. Each field is checked only when the payload carries it as a string, so check-in responses and responses without the fields are accepted as before. Affects every app that uses `login` or `validate_license`; no code change is needed.
- **Offline helpers no longer panic on non-ASCII text.** `create_activation_request` and `format_activation_request` cut over-long fields (HWID at 256 bytes, machine name at 128, OS, SDK tag and license key at 64) at a fixed byte index and panicked when that index fell inside a multi-byte character; `parse_iso8601_ms` did the same on a malformed UTC offset such as `+1é2`. Fields are now cut at the last whole character that fits, and the date parser returns `None`. Affects apps that put a long non-ASCII `hwid_override`, machine name or license key into an activation request, or pass untrusted text to `parse_iso8601_ms`. Output for ASCII input is unchanged.

### Changes

- **SDK identification header.** Every request to the AuthForge API (`/auth/validate`, `/auth/heartbeat`, `/auth/selfban`, `/auth/offline/activate`) now carries `X-AuthForge-SDK: authforge-rust/<crate version>`.
- New direct dependency: `getrandom` 0.2, for the nonce. It was already in the dependency tree through `ureq`'s TLS stack, so nothing new is downloaded or compiled.

### Tests

- App and license variables across an online check-in: the check-in response carries none, and `get_app_variables()` / `get_license_variables()` keep the values from `login`. The Rust SDK already behaved this way; the test pins it.
- Nonce format and uniqueness, the response binding (other device, other license, fields absent), the `X-AuthForge-SDK` header on every endpoint and on retries, and the offline helpers with multi-byte text at each length limit.

## 2.0.0

### Breaking

- **HWID v2: the HWID is derived from the OS machine id.** `sha256("authforge-hwid-v2|" + app_id + "|" + machine_id)` as lowercase hex, where `machine_id` is the trimmed, lowercased OS id: macOS `IOPlatformUUID` (from `/usr/sbin/ioreg`), Linux `/etc/machine-id` then `/var/lib/dbus/machine-id`, Windows `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (64-bit view, via `reg.exe /reg:64`, hidden window). Each source has a 2 s timeout and any failure moves on silently. The previous hostname + OS + MAC fingerprint changed whenever the first network interface or the hostname changed (macOS rotates private Wi-Fi addresses per network); it is kept unchanged only as a fallback, as `legacy:<old fingerprint>`, when no valid OS id can be read.
- **Every bound HWID changes once on upgrade.** Online, a device rebinds into a free HWID slot, or the license needs an HWID reset. Offline `.authforge` files bound to a pre-2.0 HWID fail with `HwidMismatch` and must be re-issued (collect the new HWID with `create_activation_request`).
- HWIDs are now identical across all AuthForge SDKs for the same app id and machine, and different between apps on the same machine. Containers without a unique `/etc/machine-id` should set `hwid_override`.
- `hwid_override` behaves as before. No new crate dependencies.
- **Local session expiry reports `SessionExpired`.** When the grace period ends, or a transient check-in failure happens after the session TTL has passed, the background failure is now `AuthForgeError::SessionExpired` (`code()` is `"session_expired"`) instead of `Expired`, matching the other SDKs. `Expired` now only means the server's license-expired verdict; arms that matched `Expired` to detect the end of the grace period must match `SessionExpired`.
- **`AuthForgeError` is `#[non_exhaustive]`.** Every `match` on it needs a `_ =>` arm. Later minor releases can then give new server codes their own variants; until then they still arrive as `Other(String)`.
- **`malformed_request` has its own variant.** It maps to the new `AuthForgeError::MalformedRequest` (definitive, `code()` is `"malformed_request"`) instead of `Other("malformed_request")`. `BadRequest` stays the server's `bad_request` only, and stays transient.
- **Legacy `on_failure` receives the `Display` form.** Without `on_heartbeat_failure`, background check failures now reach `on_failure` as the error's `Display` string (`"revoked"`, `"network_error: ..."`), the stable code the other SDKs use, instead of its `Debug` string (`"Revoked"`, `"NetworkError(\"...\")"`). Callers comparing the string must compare the code.

### Tests

- Conformance tests against the shared `hwid_vectors.json` (derivation, normalization, `ioreg` and `reg query` parsing), plus a live check on macOS that `hwid()` matches the real `IOPlatformUUID`.

## 1.5.0

### Features

- **Self-serve offline activation**: `AuthForgeClient::activate_offline(&self, license_key: &str, path: Option<&Path>) -> Result<(), AuthForgeError>` calls `POST /auth/offline/activate` once and turns a license key into a lifetime, HWID-bound `.authforge` file. The SDK verifies the file with the configured public key(s), app id and local HWID before writing it, writes it atomically to `path` (temp file + rename, parent directories created), and starts an offline session exactly as `login_from_file` does (no background thread). Needs the app secret, unlike air-gapped files. A new machine costs the app owner 2 credits; the same machine re-activating gets the identical file back for free. Refunds and revokes cannot reach files already issued.
- Fails fast without a request: `InvalidKey` for an empty key, then `InvalidApp` when the app secret, app id or public key is missing. Uses the same HWID, nonce generator and retry policy as `login()`. Errors are only returned, never sent to `on_failure`; on error nothing is written to `path` and the session state is unchanged.
- New definitive codes in `DEFINITIVE_ERROR_CODES`: the server's `offline_activation_disabled`, `offline_activation_requires_perpetual`, `offline_activation_requires_seats`, `offline_activation_limit_reached`, and the SDK's `offline_file_rejected` (the returned file failed local verification; the verifier's reason is in the message, e.g. `offline_file_rejected: bad_signature`). They arrive as `AuthForgeError::Other(code)`, as `AuthForgeError` is still exhaustive (see `NEXT_MAJOR.md`). A success response without a file is the transient `unexpected_response`; a failed write to `path` is the transient `file_write_failed`.
- Conformance tests against the shared `self_serve_activation_vectors.json`.

## 1.4.1

### Fixes

- **Transient failures are no longer silent without a callback.** With neither `on_heartbeat_failure` nor `on_failure` set, a transient background check failure now writes one line to stderr, `AuthForge: background check failed (<code>); retrying next interval`, and checks in again on the next interval as before. Definitive failures, including the TTL-promoted `Expired`, still clear the session and stop background checks without output; the Rust SDK still never exits the process.

### Docs

- The README and `AGENTS.md` examples no longer call `std::process::exit(1)` from the failure callback. The callback sends on an `mpsc` channel that the main thread receives from, so it can save work and exit; exiting from the callback is kept as a last resort after saving.

## 1.4.0

### Behavior changes for callers

- **Typed errors**: `AuthForgeError` gains `code()`, `is_transient()` and `is_fatal()`, implements `Display` and `std::error::Error`, and the crate exports `is_transient_error_code(code)` and `DEFINITIVE_ERROR_CODES`.
- **`on_heartbeat_failure`**: new `AuthForgeConfig` field that receives background check failures as `&AuthForgeError`. When set, it replaces `on_failure` for background checks.
- **Classification**: only `revoked`, `expired`, `hwid_mismatch`, `blocked`, `session_expired`, `malformed_request`, `app_disabled`, `invalid_app` and `signature_mismatch` are definitive. Everything else is transient, including unknown codes, `no_credits`, `demo_quota_exceeded`, `app_burn_cap_reached`, `bad_request`, `invalid_key`, every `http_error_N` and unparseable responses.
- **Transient failures keep checking in**: previously the background thread stopped on any failure and set `authenticated = false`. Now the session is kept and the next check runs at the next interval. A transient failure after the session TTL has passed is reported as `Expired` (definitive).
- **Definitive failures clear the session** (as `logout()` does) before the callback runs, so `is_authenticated()` is already `false` inside it.
- **Grace period expiry** still reports `Expired`, unchanged from 1.3.x. The other SDKs report local expiry as `session_expired`. Rust keeps `Expired` so that 1.4 doesn't break `match` arms; the switch to `SessionExpired` is deferred to the next major (see `NEXT_MAJOR.md`).
- **Legacy `on_failure`** still receives the `Debug` form of background check failures (`"Revoked"`, `"NetworkError(\"...\")"`), unchanged from 1.3.x. Use `on_heartbeat_failure` for the typed error. Switching to the `Display` form is deferred to the next major (see `NEXT_MAJOR.md`).
- **`unexpected_response`**: a failed check-in counts as a server verdict only if its body is a JSON object with `"status": "failed"` and a non-empty `error`. Any other failure body is reported as the transient `Other("unexpected_response: status=..., error=...")`.
- **Rate-limit retry**: only `rate_limited`, or a 429 without an error code, is retried (after 2s, then 5s). A 429 carrying `no_credits`, `demo_quota_exceeded` or `app_burn_cap_reached` is no longer retried.
- **Check-in network failures** are reported once, through the background failure callback; they no longer also fire `on_failure("network_error")`. Timeouts are reported as `NetworkError("timeout: ...")` (`code()` is `"timeout"`).
- **Session replacement**: a check-in still in flight when `logout()` or a new `login()` runs no longer writes its result to the new session.

### Known differences from 1.3.x

- **`malformed_request`** is now `Other("malformed_request")` instead of `BadRequest`, so `matches!(err, AuthForgeError::BadRequest)` no longer catches it. `BadRequest` also carries the server's `bad_request`, which is transient, so it can't also stand for the definitive `malformed_request`. 2.0.0 gives it the dedicated `MalformedRequest` variant.
