//! A scripted AuthForge server and fake clocks for the session tests
//! (`renewal_tests`, `session_scenario_tests`). The server follows the
//! `conventions` of `session_scenario_vectors.json`: plain HTTP on
//! 127.0.0.1, one connection per request, `Connection: close`. Each request
//! is recorded and answered with the next scripted reply; a success carries
//! a session signed with Ed25519 the way the AuthForge server signs it,
//! timed by the server's own clock.

use super::mock_http::{read_request, write_response};
use super::offline::civil_iso;
use super::{AuthForgeClient, AuthForgeConfig, ClientInner};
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
    /// HTTP 200 with the kill switch's signed refusal to the request, as the
    /// server writes it (public-auth/signed-failure.ts), for `license_key`
    /// (the issuer's when `None`). `unsigned` are the members of the answer
    /// beside `payload`, `signature` and `keyId`: the server's are `status`
    /// `failed` and `error` `app_disabled`, and someone between the app and
    /// the server can send others.
    Refusal {
        license_key: Option<String>,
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
}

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
                );
                shared.last_token = Some(token);
                response
            };
            write_response(&mut stream, 200, &response);
        }
        Reply::Refusal {
            license_key,
            unsigned,
        } => {
            let license_key = license_key.unwrap_or_else(|| issuer.license_key.clone());
            let payload = STANDARD.encode(object(&[
                ("status", "failed".into()),
                ("error", "kill_switch".into()),
                ("message", "This version has been withdrawn.".into()),
                ("appId", issuer.app_id.as_str().into()),
                ("licenseKey", license_key.into()),
                ("hwid", body["hwid"].clone()),
                ("nonce", body["nonce"].clone()),
                ("timestamp", "2026-12-15T12:00:00.000Z".into()),
                ("requestId", "00000000-0000-4000-8000-000000000001".into()),
            ]));
            let signature = STANDARD.encode(issuer.signing_key.sign(payload.as_bytes()).to_bytes());
            let mut fields: Vec<(&str, Value)> = unsigned;
            fields.extend([
                ("payload", payload.into()),
                ("signature", signature.into()),
                ("keyId", issuer.key_id.as_str().into()),
            ]);
            write_response(&mut stream, 200, &object(&fields));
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

/// The success body for the request `body` and the session token in it.
fn signed_session(
    issuer: &Issuer,
    body: &Value,
    clock: i64,
    lifetime: i64,
    n: u64,
    more: Vec<(&'static str, Value)>,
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
    let response = object(&[
        ("status", "success".into()),
        ("payload", payload.into()),
        ("signature", signature.into()),
        ("keyId", issuer.key_id.as_str().into()),
    ]);
    (response, token)
}

/// A JSON object with its keys in this order (`serde_json` sorts them).
fn object(fields: &[(&str, Value)]) -> String {
    let members: Vec<String> = fields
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
    let mut client = AuthForgeClient::with_warn(config, warn);
    let inner = Arc::get_mut(&mut client.inner).expect("unique client");
    inner.sleep = Some(|_| {});
    inner.start_background_checks = false;
    clocks.install(inner);
    client
}
