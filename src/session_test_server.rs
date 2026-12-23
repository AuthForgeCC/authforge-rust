//! A scripted AuthForge server and fake clocks for the session tests
//! (`renewal_tests`, `session_scenario_tests`). The server follows the
//! `conventions` of `session_scenario_vectors.json`: plain HTTP on
//! 127.0.0.1, one connection per request, `Connection: close`. Each request
//! is recorded and answered with the next scripted reply; a success carries
//! a session signed with Ed25519 the way the AuthForge server signs it,
//! timed by the server's own clock.

use super::mock_http::{read_request, write_response};
use super::offline::civil_iso;
use super::{AuthForgeClient, AuthForgeConfig, ClientInner, HwidProbe};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::collections::VecDeque;
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

pub(crate) enum Reply {
    /// HTTP 200 with a session lasting `lifetime` seconds from the server
    /// clock, with these variable maps when given.
    Success {
        lifetime: i64,
        app_variables: Option<Value>,
        license_variables: Option<Value>,
    },
    /// A success whose signed payload also carries these fields, in this
    /// order, after the standard ones.
    SuccessWith {
        lifetime: i64,
        fields: Vec<(&'static str, Value)>,
    },
    /// A refusal the server signed for the request (the kill switch, "sign
    /// out everywhere"), or what someone between the app and the server
    /// makes of one.
    Refusal(Box<Refusal>),
    /// A session signed for the request as in a success, sent with HTTP
    /// `status` and with `unsigned` as the members of the answer beside
    /// `payload`, `signature` and `keyId`: a genuine session payload inside
    /// an answer that says it failed. It is not the server's last token.
    SessionAs {
        lifetime: i64,
        status: u16,
        unsigned: Vec<(&'static str, Value)>,
    },
    /// HTTP `status` with `{"status":"failed","error":error}`.
    Error { status: u16, error: String },
    /// HTTP `status` with this body as it is.
    Raw { status: u16, body: String },
    /// Read the whole request, then close without answering.
    Drop,
    /// Tell `reached` the request arrived, wait for `release`, then answer
    /// with `reply`.
    Gated {
        reached: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
        reply: Box<Reply>,
    },
}

impl Reply {
    pub(crate) fn success(lifetime: i64) -> Self {
        Self::Success {
            lifetime,
            app_variables: None,
            license_variables: None,
        }
    }

    pub(crate) fn error(status: u16, error: &str) -> Self {
        Self::Error {
            status,
            error: error.to_string(),
        }
    }

    pub(crate) fn refusal(refusal: Refusal) -> Self {
        Self::Refusal(Box::new(refusal))
    }
}

/// A signed refusal to a request, as the server writes it
/// (public-auth/signed-failure.ts): HTTP `status` with the JSON body
/// `{status, error, payload, signature, keyId}`, where `payload` is standard
/// base64 of the JSON of `{status: "failed", error, message, appId,
/// licenseKey, hwid, nonce, timestamp, requestId}` in that order (`hwid` and
/// `nonce` are the request's, `timestamp` is the server clock) and
/// `signature` is made over the payload text. The other fields change it
/// into an answer the server would not send.
pub(crate) struct Refusal {
    /// The HTTP status: the server's is 403 for the kill switch and 401 for
    /// a sign-out.
    pub(crate) status: u16,
    /// The members of the answer beside `payload`, `signature` and `keyId`:
    /// the server's are `status` `failed` and `error` `app_disabled` (the
    /// kill switch) or `session_expired` (a sign-out).
    pub(crate) unsigned: Vec<(&'static str, Value)>,
    /// The signed `error`.
    pub(crate) signed_error: String,
    /// The signed `message`; the member is left out for `None`.
    pub(crate) message: Option<String>,
    /// The JSON text of the signed `message` member, exactly as written
    /// here, in place of `message`: for text that `serde_json` cannot hold.
    pub(crate) raw_message: Option<&'static str>,
    /// The signed `licenseKey`; the issuer's for `None`.
    pub(crate) license_key: Option<String>,
    /// Changes to the payload's members before it is signed: `Some` sets a
    /// member (in its place, or at the end when it is new), `None` removes
    /// it.
    pub(crate) edit: Vec<(&'static str, Option<Value>)>,
    /// Sign with this key in place of the issuer's.
    pub(crate) signing_key: Option<SigningKey>,
    /// Sign the payload, then send in its place the payload of the same
    /// JSON with this message, with the signature of the original.
    pub(crate) message_after_signing: Option<String>,
    /// Changes to the members of the answer after signing, as `edit` makes
    /// them to the payload: `payload` as a number, no `signature`, ...
    pub(crate) outer: Vec<(&'static str, Option<Value>)>,
}

impl Refusal {
    /// The refusal with the signed code `signed_error` as the server sends
    /// it: 401 beside `session_expired` for `signed_out`, 403 beside
    /// `app_disabled` for every other code, and no message.
    pub(crate) fn signed(signed_error: &str) -> Self {
        let (status, unsigned_error) = match signed_error {
            "signed_out" => (401, "session_expired"),
            _ => (403, "app_disabled"),
        };
        Self {
            status,
            unsigned: vec![
                ("status", "failed".into()),
                ("error", unsigned_error.into()),
            ],
            signed_error: signed_error.to_string(),
            message: None,
            raw_message: None,
            license_key: None,
            edit: Vec::new(),
            signing_key: None,
            message_after_signing: None,
            outer: Vec::new(),
        }
    }

    /// The kill switch's refusal with the message
    /// `This version has been withdrawn.`
    pub(crate) fn kill_switch() -> Self {
        Self {
            message: Some(KILL_SWITCH_MESSAGE.to_string()),
            ..Self::signed("kill_switch")
        }
    }
}

/// The message of [`Refusal::kill_switch`].
pub(crate) const KILL_SWITCH_MESSAGE: &str = "This version has been withdrawn.";

/// A request as the server received it.
pub(crate) struct Request {
    pub(crate) path: String,
    pub(crate) body: Value,
    /// The session token of the last success sent before this request.
    pub(crate) last_token: Option<String>,
    /// `false` when no scripted reply was left for it: it was answered with
    /// 500 `system_error`.
    pub(crate) scripted: bool,
}

/// Who the server signs for: the signing key and the app and license it
/// issues sessions to.
pub(crate) struct Issuer {
    pub(crate) signing_key: SigningKey,
    pub(crate) key_id: String,
    pub(crate) app_id: String,
    pub(crate) license_key: String,
}

impl Issuer {
    pub(crate) fn public_key(&self) -> String {
        STANDARD.encode(self.signing_key.verifying_key().to_bytes())
    }
}

struct Shared {
    replies: VecDeque<Reply>,
    requests: Vec<Request>,
    /// The server clock, Unix seconds.
    clock: i64,
    successes: u64,
    last_token: Option<String>,
}

pub(crate) struct ScriptedServer {
    pub(crate) url: String,
    shared: Arc<Mutex<Shared>>,
}

impl ScriptedServer {
    pub(crate) fn start(issuer: Issuer, clock: i64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let shared = Arc::new(Mutex::new(Shared {
            replies: VecDeque::new(),
            requests: Vec::new(),
            clock,
            successes: 0,
            last_token: None,
        }));
        let issuer = Arc::new(issuer);
        let server_shared = Arc::clone(&shared);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    return;
                };
                let shared = Arc::clone(&server_shared);
                let issuer = Arc::clone(&issuer);
                // A connection of its own, so a gated reply holds up nothing else.
                thread::spawn(move || serve(stream, &shared, &issuer));
            }
        });
        Self { url, shared }
    }

    /// Replies for the next requests, in order, after any not yet used.
    pub(crate) fn script(&self, replies: Vec<Reply>) {
        self.lock().replies.extend(replies);
    }

    pub(crate) fn advance(&self, seconds: i64) {
        self.lock().clock += seconds;
    }

    pub(crate) fn take_requests(&self) -> Vec<Request> {
        std::mem::take(&mut self.lock().requests)
    }

    /// Scripted replies no request has used.
    pub(crate) fn unused_replies(&self) -> usize {
        self.lock().replies.len()
    }

    pub(crate) fn last_token(&self) -> Option<String> {
        self.lock().last_token.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
        self.shared.lock().expect("server state")
    }
}

fn serve(mut stream: TcpStream, shared: &Mutex<Shared>, issuer: &Issuer) {
    let raw = read_request(&mut stream);
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body_text) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let path = head
        .lines()
        .next()
        .and_then(|request_line| request_line.split(' ').nth(1))
        .unwrap_or_default()
        .to_string();
    let body: Value = serde_json::from_str(body_text).unwrap_or(Value::Null);

    let reply = {
        let mut shared = shared.lock().expect("server state");
        let reply = shared.replies.pop_front();
        let last_token = shared.last_token.clone();
        shared.requests.push(Request {
            path,
            body: body.clone(),
            last_token,
            scripted: reply.is_some(),
        });
        reply.unwrap_or_else(|| Reply::error(500, "system_error"))
    };
    answer(stream, reply, &body, shared, issuer);
}

fn answer(
    mut stream: TcpStream,
    reply: Reply,
    body: &Value,
    shared: &Mutex<Shared>,
    issuer: &Issuer,
) {
    match reply {
        Reply::Success {
            lifetime,
            app_variables,
            license_variables,
        } => {
            let fields = [
                ("appVariables", app_variables),
                ("licenseVariables", license_variables),
            ]
            .into_iter()
            .filter_map(|(name, value)| value.map(|value| (name, value)))
            .collect();
            answer(
                stream,
                Reply::SuccessWith { lifetime, fields },
                body,
                shared,
                issuer,
            );
        }
        Reply::SuccessWith { lifetime, fields } => {
            let response = {
                let mut shared = shared.lock().expect("server state");
                shared.successes += 1;
                let (response, token) = signed_session(
                    issuer,
                    body,
                    shared.clock,
                    lifetime,
                    shared.successes,
                    fields,
                    &[("status", "success".into())],
                );
                shared.last_token = Some(token);
                response
            };
            write_response(&mut stream, 200, &response);
        }
        Reply::SessionAs {
            lifetime,
            status,
            unsigned,
        } => {
            let response = {
                let mut shared = shared.lock().expect("server state");
                // A token of its own, so that a client that took it would
                // hold another one than before.
                shared.successes += 1;
                signed_session(
                    issuer,
                    body,
                    shared.clock,
                    lifetime,
                    shared.successes,
                    Vec::new(),
                    &unsigned,
                )
                .0
            };
            write_response(&mut stream, status, &response);
        }
        Reply::Refusal(refusal) => {
            let (clock, n) = {
                let shared = shared.lock().expect("server state");
                (shared.clock, shared.requests.len())
            };
            let response = signed_refusal(issuer, body, clock, n, &refusal);
            write_response(&mut stream, refusal.status, &response);
        }
        Reply::Error { status, error } => {
            let response = object(&[("status", "failed".into()), ("error", error.into())]);
            write_response(&mut stream, status, &response);
        }
        Reply::Raw { status, body } => write_response(&mut stream, status, &body),
        Reply::Drop => drop(stream),
        Reply::Gated {
            reached,
            release,
            reply,
        } => {
            let _ = reached.send(());
            let _ = release.recv_timeout(Duration::from_secs(10));
            answer(stream, *reply, body, shared, issuer);
        }
    }
}

/// The body with a signed session for the request `body`, and the session
/// token in it. `unsigned` are the members of the answer before `payload`:
/// `status` `success` in the server's.
fn signed_session(
    issuer: &Issuer,
    body: &Value,
    clock: i64,
    lifetime: i64,
    n: u64,
    more: Vec<(&'static str, Value)>,
    unsigned: &[(&'static str, Value)],
) -> (String, String) {
    let expires_in = clock + lifetime;
    let token_json = object(&[
        ("appId", issuer.app_id.as_str().into()),
        ("licenseKey", issuer.license_key.as_str().into()),
        ("hwid", body["hwid"].clone()),
        ("exp", expires_in.into()),
        ("n", n.into()),
    ]);
    let token = format!("{}.scenario", URL_SAFE_NO_PAD.encode(token_json));
    let mut fields: Vec<(&str, Value)> = vec![
        ("sessionToken", token.as_str().into()),
        ("timestamp", iso(clock).into()),
        ("expiresIn", expires_in.into()),
        ("sessionExpiresAt", iso(expires_in).into()),
        ("nonce", body["nonce"].clone()),
        ("requestId", format!("scenario-request-{n}").into()),
        ("hwid", body["hwid"].clone()),
        ("licenseKey", issuer.license_key.as_str().into()),
        ("licenseExpiresAt", Value::Null),
        ("maxHwidSlots", 1.into()),
        ("hwidCount", 1.into()),
    ];
    fields.extend(more);
    let payload = STANDARD.encode(object(&fields));
    let signature = STANDARD.encode(issuer.signing_key.sign(payload.as_bytes()).to_bytes());
    let mut answer: Vec<(&str, Value)> = unsigned.to_vec();
    answer.extend([
        ("payload", payload.into()),
        ("signature", signature.into()),
        ("keyId", issuer.key_id.as_str().into()),
    ]);
    (object(&answer), token)
}

/// The body of the refusal `refusal` to the request `body`, the server's
/// `n`th request.
fn signed_refusal(
    issuer: &Issuer,
    body: &Value,
    clock: i64,
    n: usize,
    refusal: &Refusal,
) -> String {
    let license_key = refusal
        .license_key
        .as_deref()
        .unwrap_or(&issuer.license_key);
    // The members as JSON text, so that `raw_message` can be any text.
    let text = |value: &str| Value::from(value).to_string();
    let mut members: Vec<(&str, String)> = vec![
        ("status", text("failed")),
        ("error", text(&refusal.signed_error)),
        ("sessionToken", text("")),
    ];
    match (refusal.raw_message, &refusal.message) {
        (Some(raw), _) => members.push(("message", raw.to_string())),
        (None, Some(message)) => members.push(("message", text(message))),
        (None, None) => {}
    }
    members.extend([
        ("appId", text(&issuer.app_id)),
        ("licenseKey", text(license_key)),
        ("hwid", body["hwid"].to_string()),
    ]);
    // A request without a nonce gets a payload without one, as the server's.
    if let Some(nonce) = body.get("nonce") {
        members.push(("nonce", nonce.to_string()));
    }
    members.extend([
        ("timestamp", text(&iso(clock))),
        ("requestId", text(&format!("scenario-refusal-{n}"))),
    ]);
    for (name, change) in &refusal.edit {
        change_member(&mut members, name, change.as_ref().map(Value::to_string));
    }

    let payload = STANDARD.encode(raw_object(&members));
    let signing_key = refusal.signing_key.as_ref().unwrap_or(&issuer.signing_key);
    let signature = STANDARD.encode(signing_key.sign(payload.as_bytes()).to_bytes());
    let payload = match &refusal.message_after_signing {
        None => payload,
        Some(message) => {
            change_member(&mut members, "message", Some(text(message)));
            STANDARD.encode(raw_object(&members))
        }
    };

    let mut answer: Vec<(&str, String)> = refusal
        .unsigned
        .iter()
        .map(|(name, value)| (*name, value.to_string()))
        .collect();
    answer.extend([
        ("payload", text(&payload)),
        ("signature", text(&signature)),
        ("keyId", text(&issuer.key_id)),
    ]);
    for (name, change) in &refusal.outer {
        change_member(&mut answer, name, change.as_ref().map(Value::to_string));
    }
    raw_object(&answer)
}

/// Sets the member `name` to the JSON text `change` (in its place, or at the
/// end when it is new), or removes it for `None`.
fn change_member<'a>(members: &mut Vec<(&'a str, String)>, name: &'a str, change: Option<String>) {
    let at = members.iter().position(|(member, _)| *member == name);
    match (at, change) {
        (Some(at), Some(value)) => members[at].1 = value,
        (None, Some(value)) => members.push((name, value)),
        (Some(at), None) => {
            members.remove(at);
        }
        (None, None) => {}
    }
}

/// A JSON object with its keys in this order (`serde_json` sorts them).
fn object(fields: &[(&str, Value)]) -> String {
    let members: Vec<(&str, String)> = fields
        .iter()
        .map(|(name, value)| (*name, value.to_string()))
        .collect();
    raw_object(&members)
}

/// A JSON object of members whose values are JSON text already, in this
/// order.
fn raw_object(members: &[(&str, String)]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(name, value)| format!("{}:{value}", Value::from(*name)))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// Unix seconds as ISO 8601 UTC with milliseconds.
pub(crate) fn iso(seconds: i64) -> String {
    civil_iso(u64::try_from(seconds).expect("a time after 1970"), 0)
}

/// The SDK's two clocks, moved by hand.
#[derive(Clone)]
pub(crate) struct FakeClocks(Arc<Mutex<(f64, f64)>>);

impl FakeClocks {
    pub(crate) fn new(wall: f64, monotonic: f64) -> Self {
        Self(Arc::new(Mutex::new((wall, monotonic))))
    }

    pub(crate) fn advance(&self, wall: f64, monotonic: f64) {
        let mut clocks = self.0.lock().expect("clocks");
        clocks.0 += wall;
        clocks.1 += monotonic;
    }

    fn install(&self, inner: &mut ClientInner) {
        let wall = Arc::clone(&self.0);
        let monotonic = Arc::clone(&self.0);
        inner.wall_clock = Box::new(move || wall.lock().expect("clocks").0);
        inner.monotonic_clock = Box::new(move || monotonic.lock().expect("clocks").1);
    }
}

/// A client whose background checks run only when a test calls
/// `heartbeat_tick`, with `clocks` as its clocks, no retry delays and its
/// stderr warnings sent to `warn`.
pub(crate) fn test_client(
    config: AuthForgeConfig,
    clocks: &FakeClocks,
    warn: fn(&str),
) -> AuthForgeClient {
    test_client_on(config, clocks, warn, HwidProbe::system())
}

/// [`test_client`] on the machine `hwid_probe` describes.
pub(crate) fn test_client_on(
    config: AuthForgeConfig,
    clocks: &FakeClocks,
    warn: fn(&str),
    hwid_probe: HwidProbe,
) -> AuthForgeClient {
    let mut client = AuthForgeClient::with_probe(config, warn, hwid_probe);
    let inner = Arc::get_mut(&mut client.inner).expect("unique client");
    inner.sleep = Some(|_| {});
    inner.start_background_checks = false;
    clocks.install(inner);
    client
}
