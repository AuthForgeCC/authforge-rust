//! Refusals the server signs.
//!
//! FIX-10 (AuthForge issue #221): a refusal the server signed is never a
//! session, whatever the unsigned status beside it says.
//!
//! P1-21b (AuthForge issue #110): the kill switch and "sign out everywhere".
//! The server signs these two refusals; the SDK reports their codes only
//! from a refusal that verifies and is bound to the request, and an answer
//! that merely claims one ends no session. The shared cases are in
//! `signed_failure_vectors.json` (the platform's
//! tests/fixtures/signed-failure-vectors.json, copied unchanged).
//!
//! Every client here talks to a scripted server on 127.0.0.1.

use super::session_test_server::{
    test_client, FakeClocks, Issuer, Refusal, Reply, Request, ScriptedServer, KILL_SWITCH_MESSAGE,
};
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use std::cell::RefCell;

const APP_ID: &str = "refusal-test-app";
const LICENSE_KEY: &str = "AF-REFUSAL-TEST";
const HWID: &str = "device-1";
const WALL: i64 = 1_900_000_000;

thread_local! {
    static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn record_warning(message: &str) {
    WARNINGS.with(|warnings| warnings.borrow_mut().push(message.to_string()));
}

fn take_warnings() -> Vec<String> {
    WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()))
}

/// A client and the scripted server on 127.0.0.1 that it talks to.
struct Session {
    client: AuthForgeClient,
    server: ScriptedServer,
    clocks: FakeClocks,
    /// What `on_heartbeat_failure` received.
    failures: Arc<Mutex<Vec<AuthForgeError>>>,
    /// What the legacy `on_failure` received.
    messages: Arc<Mutex<Vec<String>>>,
}

/// Which failure callbacks the client is given.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Callbacks {
    /// `on_heartbeat_failure`, which receives the error.
    Typed,
    /// Only the legacy `on_failure`, which receives the error's text.
    Legacy,
    /// Neither.
    Neither,
}

fn session(license_key: &str, hwid: &str, online_heartbeat: bool) -> Session {
    session_with(license_key, hwid, Callbacks::Typed, |config| {
        config.online_heartbeat = online_heartbeat;
    })
}

/// [`session`] for `LICENSE_KEY` on `HWID`.
fn start(online_heartbeat: bool) -> Session {
    session(LICENSE_KEY, HWID, online_heartbeat)
}

fn session_with(
    license_key: &str,
    hwid: &str,
    callbacks: Callbacks,
    configure: impl FnOnce(&mut AuthForgeConfig),
) -> Session {
    let issuer = Issuer {
        signing_key: SigningKey::from_bytes(&[11u8; 32]),
        key_id: "refusal-test-key".to_string(),
        app_id: APP_ID.to_string(),
        license_key: license_key.to_string(),
    };
    let public_key = issuer.public_key();
    let server = ScriptedServer::start(issuer, WALL);
    let failures = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&failures);
    let messages = Arc::new(Mutex::new(Vec::new()));
    let legacy = Arc::clone(&messages);
    let mut config = AuthForgeConfig {
        app_id: APP_ID.into(),
        app_secret: "refusal-test-secret".into(),
        public_key,
        // The scripted server: plain http on 127.0.0.1.
        api_base_url: server.url.clone(),
        hwid_override: Some(hwid.into()),
        heartbeat_interval: 60,
        ..Default::default()
    };
    if callbacks == Callbacks::Typed {
        config.on_heartbeat_failure = Some(Box::new(move |err: &AuthForgeError| {
            recorded.lock().expect("failures").push(err.clone());
        }));
    }
    if callbacks != Callbacks::Neither {
        config.on_failure = Some(Box::new(move |message: &str| {
            legacy.lock().expect("messages").push(message.to_string());
        }));
    }
    configure(&mut config);
    assert!(config.api_base_url.starts_with("http://127.0.0.1:"));
    let clocks = FakeClocks::new(WALL as f64, 1_000.0);
    Session {
        client: test_client(config, &clocks, record_warning),
        server,
        clocks,
        failures,
        messages,
    }
}

impl Session {
    /// Logs in with a session of 3600 seconds; the login request is taken.
    fn log_in(&self, license_key: &str) {
        self.server.script(vec![Reply::success(3600)]);
        self.client.login(license_key).expect("login");
        self.server.take_requests();
    }

    /// Moves the SDK's two clocks and the server's clock by `seconds`.
    fn advance(&self, seconds: i64) {
        self.clocks.advance(seconds as f64, seconds as f64);
        self.server.advance(seconds);
    }

    /// One background check answered with `replies`, all of which it must
    /// use, and no request beyond them.
    fn tick(&self, replies: Vec<Reply>) -> (bool, Vec<Request>) {
        self.server.script(replies);
        let keep_checking = self.client.heartbeat_tick();
        (keep_checking, self.requests())
    }

    /// The requests since the last call, every one of which was scripted,
    /// with no scripted reply left over.
    fn requests(&self) -> Vec<Request> {
        assert_eq!(self.server.unused_replies(), 0, "replies left over");
        let requests = self.server.take_requests();
        assert!(
            requests.iter().all(|request| request.scripted),
            "unscripted request"
        );
        requests
    }

    fn take_failures(&self) -> Vec<AuthForgeError> {
        std::mem::take(&mut *self.failures.lock().expect("failures"))
    }

    fn take_messages(&self) -> Vec<String> {
        std::mem::take(&mut *self.messages.lock().expect("messages"))
    }

    fn token(&self) -> Option<String> {
        self.client
            .inner
            .state
            .lock()
            .expect("state")
            .session_token
            .clone()
    }
}

fn paths(requests: &[Request]) -> Vec<&str> {
    requests
        .iter()
        .map(|request| request.path.as_str())
        .collect()
}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

/// `err` is the transient `unexpected_response` with this reason, and no
/// kill switch.
fn assert_unexpected(err: &AuthForgeError, reason: &str, label: &str) {
    assert_eq!(err.code(), "unexpected_response", "{label}: {err:?}");
    assert_eq!(
        err.to_string(),
        format!("unexpected_response: {reason}"),
        "{label}"
    );
    assert!(err.is_transient(), "{label}");
    assert!(!err.is_fatal(), "{label}");
    assert_eq!(err.kill_switch_message(), None, "{label}");
    assert!(
        !matches!(
            err,
            AuthForgeError::KillSwitch(_) | AuthForgeError::SignedOut
        ),
        "{label}: {err:?}"
    );
}

/// `err` is the kill switch with this message.
fn assert_kill_switch(err: &AuthForgeError, message: Option<&str>, label: &str) {
    assert!(
        matches!(err, AuthForgeError::KillSwitch(text) if text.as_deref() == message),
        "{label}: {err:?}"
    );
    assert_eq!(err.code(), "kill_switch", "{label}");
    assert_eq!(err.kill_switch_message(), message, "{label}");
    let display = match message {
        Some(message) => format!("kill_switch: {message}"),
        None => "kill_switch".to_string(),
    };
    assert_eq!(err.to_string(), display, "{label}");
    assert!(err.is_fatal(), "{label}");
    assert!(!err.is_transient(), "{label}");
}

/// The refusal with its unsigned status changed to success, with or without
/// the unsigned error code beside it.
fn as_success(keep_error: bool) -> Reply {
    let mut unsigned: Vec<(&'static str, Value)> = vec![("status", "success".into())];
    if keep_error {
        unsigned.push(("error", "app_disabled".into()));
    }
    Reply::refusal(Refusal {
        status: 200,
        unsigned,
        ..Refusal::kill_switch()
    })
}

#[test]
fn a_signed_refusal_with_its_status_changed_to_success_is_no_session() {
    // The third case is the one that logged in with the C++ SDK: the license
    // key is the text sessionToken and the device ID has the form of a
    // session token with an expiry of its own.
    let token_shaped = format!("{}.x", URL_SAFE_NO_PAD.encode(r#"{"exp":4102444800}"#));
    for (label, license_key, hwid, keep_error) in [
        ("status changed", LICENSE_KEY, "device-1", true),
        ("error removed", LICENSE_KEY, "device-1", false),
        (
            "key sessionToken",
            "sessionToken",
            token_shaped.as_str(),
            true,
        ),
        ("key expiresIn", "expiresIn", "4102444800", true),
    ] {
        let session = session(license_key, hwid, false);
        session
            .server
            .script(vec![as_success(keep_error), as_success(keep_error)]);

        let err = session
            .client
            .validate_license(license_key)
            .expect_err(label);
        assert_eq!(err.code(), "unexpected_response", "{label}: {err:?}");
        assert!(err.is_transient(), "{label}");

        let err = session.client.login(license_key).expect_err(label);
        assert_eq!(err.code(), "unexpected_response", "{label}: {err:?}");
        assert!(err.is_transient(), "{label}");
        assert!(!session.client.is_authenticated(), "{label}");
        assert!(session.client.get_session_data().is_none(), "{label}");
        assert!(
            session
                .client
                .inner
                .state
                .lock()
                .expect("state")
                .session_token
                .is_none(),
            "{label}"
        );

        let requests = session.server.take_requests();
        assert_eq!(requests.len(), 2, "{label}");
        for request in &requests {
            assert_eq!(request.path, "/auth/validate", "{label}");
            assert_eq!(request.body["licenseKey"], license_key, "{label}");
            assert_eq!(request.body["hwid"], hwid, "{label}");
        }
        assert_eq!(session.server.unused_replies(), 0, "{label}");
    }
}

#[test]
fn a_signed_refusal_as_a_success_to_a_check_in_or_a_renewal_keeps_the_session() {
    for refused in ["/auth/heartbeat", "/auth/renew"] {
        let session = session(LICENSE_KEY, "device-1", true);
        session.server.script(vec![Reply::success(3600)]);
        session.client.login(LICENSE_KEY).expect("login");
        let token = session.server.last_token();
        let data = session.client.get_session_data();
        session.server.take_requests();

        let mut replies = Vec::new();
        if refused == "/auth/renew" {
            replies.push(Reply::error(401, "session_expired"));
        }
        replies.push(as_success(true));
        session.server.script(replies);
        assert!(session.client.heartbeat_tick(), "{refused}");

        let requests = session.server.take_requests();
        assert_eq!(
            requests.last().map(|request| request.path.as_str()),
            Some(refused)
        );
        assert_eq!(session.server.unused_replies(), 0, "{refused}");
        let failures = session.take_failures();
        assert!(
            failures.iter().all(AuthForgeError::is_transient),
            "{refused}: {failures:?}"
        );
        assert_eq!(
            failures
                .iter()
                .map(AuthForgeError::code)
                .collect::<Vec<_>>(),
            ["unexpected_response"],
            "{refused}"
        );
        assert!(session.client.is_authenticated(), "{refused}");
        assert_eq!(
            session
                .client
                .inner
                .state
                .lock()
                .expect("state")
                .session_token,
            token,
            "{refused}"
        );
        assert_eq!(session.client.get_session_data(), data, "{refused}");
    }
}

// ---------------------------------------------------------------------------
// P1-21b (#110)
// ---------------------------------------------------------------------------

fn signed_failure_vectors() -> Value {
    let vectors: Value =
        serde_json::from_str(include_str!("../signed_failure_vectors.json")).expect("vectors");
    assert_eq!(vectors["algorithm"], "ed25519");
    assert_eq!(vectors["cases"].as_array().expect("cases").len(), 11);
    vectors
}

/// Why the reader refuses each shared case that has a signed part and is
/// not accepted.
fn vector_reason(id: &str) -> &'static str {
    match id {
        "tampered_message" | "wrong_key" => REFUSAL_NOT_VERIFIED,
        "replayed_other_nonce" | "replayed_other_device" | "replayed_other_license" => {
            REFUSAL_NOT_THIS_REQUEST
        }
        "success_payload_in_a_failure" => REFUSAL_NOT_A_REFUSAL,
        id => panic!("no reason known for the case {id}"),
    }
}

#[test]
fn signed_failure_vectors_verify_and_are_accepted_exactly_as_the_file_says() {
    let vectors = signed_failure_vectors();
    let keys = vec![text(&vectors["publicKey"]).to_string()];
    let (mut accepted, mut rejected, mut unsigned) = (0, 0, 0);
    for case in vectors["cases"].as_array().expect("cases") {
        let id = text(&case["id"]);
        let (request, response) = (&case["request"], &case["response"]);
        let app_id = text(&request["appId"]);
        let parsed = parse_signed_response(response.to_string()).expect(id);

        let verifies = match (
            response.get("payload").and_then(Value::as_str),
            response.get("signature").and_then(Value::as_str),
        ) {
            (Some(payload), Some(signature)) => {
                verify_payload_signature_ed25519_any(payload, signature, &keys).expect(id)
            }
            _ => false,
        };
        assert_eq!(
            Some(verifies),
            case["shouldVerify"].as_bool(),
            "{id}: shouldVerify"
        );

        let bound = RefusedRequest {
            license_key: text(&request["licenseKey"]),
            hwid: text(&request["hwid"]),
            nonce: request.get("nonce").map(text),
        };
        let read = read_signed_failure(&parsed, app_id, &keys, &bound);
        let failure = failure_from(&parsed, app_id, &keys, &bound);
        let should_accept = case["shouldAccept"].as_bool().expect("shouldAccept");
        assert_eq!(
            matches!(read, SignedFailure::Accepted { .. }),
            should_accept,
            "{id}: shouldAccept, read {read:?}"
        );
        if should_accept {
            accepted += 1;
            let code = text(&case["expect"]["error"]);
            let message = case["expect"].get("message").map(text);
            assert_eq!(
                read,
                SignedFailure::Accepted {
                    code: code.to_string(),
                    message: message.map(str::to_string),
                },
                "{id}"
            );
            assert_eq!(failure.code(), code, "{id}: reported code");
            assert!(failure.is_fatal(), "{id}: definitive");
            assert_eq!(failure.kill_switch_message(), message, "{id}");
            match code {
                "kill_switch" => assert_kill_switch(&failure, message, id),
                "signed_out" => {
                    assert!(matches!(failure, AuthForgeError::SignedOut), "{id}");
                    assert_eq!(failure.to_string(), "signed_out", "{id}");
                }
                code => panic!("{id}: unexpected code {code}"),
            }
        } else if response.get("payload").is_none() {
            // No signed part: the unsigned code, as before 3.2.0.
            unsigned += 1;
            assert_eq!(read, SignedFailure::Unsigned, "{id}");
            assert_eq!(failure.code(), text(&response["error"]), "{id}");
            assert!(matches!(failure, AuthForgeError::AppDisabled), "{id}");
            assert_eq!(failure.kill_switch_message(), None, "{id}");
        } else {
            // A signed part that is not this request's refusal: a transient
            // failure, never the kill switch and never the unsigned code.
            rejected += 1;
            let reason = vector_reason(id);
            assert_eq!(read, SignedFailure::Rejected(reason), "{id}");
            assert_unexpected(&failure, reason, id);
        }
    }
    assert_eq!((accepted, rejected, unsigned), (4, 6, 1));
}

#[test]
fn signed_failure_vectors_through_validate_license_against_a_local_server() {
    let vectors = signed_failure_vectors();
    for case in vectors["cases"].as_array().expect("cases") {
        let id = text(&case["id"]);
        let (request, response) = (&case["request"], &case["response"]);
        let license_key = text(&request["licenseKey"]);
        // The server signs nothing here: it sends the case's answer as it is.
        let server = ScriptedServer::start(
            Issuer {
                signing_key: SigningKey::from_bytes(&[13u8; 32]),
                key_id: "unused".to_string(),
                app_id: text(&request["appId"]).to_string(),
                license_key: license_key.to_string(),
            },
            WALL,
        );
        server.script(vec![Reply::Raw {
            status: if response["error"] == "session_expired" {
                401
            } else {
                403
            },
            body: response.to_string(),
        }]);
        assert!(server.url.starts_with("http://127.0.0.1:"));
        let client = test_client(
            AuthForgeConfig {
                app_id: text(&request["appId"]).into(),
                public_key: text(&vectors["publicKey"]).into(),
                api_base_url: server.url.clone(),
                hwid_override: Some(text(&request["hwid"]).into()),
                ..Default::default()
            },
            &FakeClocks::new(WALL as f64, 1_000.0),
            record_warning,
        );
        // The SDK sends a nonce with every request, so the case without one
        // is sent with a nonce and must then be refused as not this
        // request's.
        let nonce = request
            .get("nonce")
            .map_or("00000000000000000000000000000000", text);
        TEST_NONCE.with(|slot| *slot.borrow_mut() = Some(nonce.to_string()));
        let result = client.validate_license(license_key);
        TEST_NONCE.with(|slot| *slot.borrow_mut() = None);
        let err = result.expect_err(id);

        let requests = server.take_requests();
        assert_eq!(paths(&requests), ["/auth/validate"], "{id}");
        assert!(requests[0].scripted, "{id}");
        assert_eq!(requests[0].body["nonce"], nonce, "{id}");
        assert_eq!(requests[0].body["licenseKey"], license_key, "{id}");
        assert_eq!(requests[0].body["hwid"], request["hwid"], "{id}");
        assert_eq!(requests[0].body["appId"], request["appId"], "{id}");

        let accepted = case["shouldAccept"] == true && request.get("nonce").is_some();
        if accepted {
            let code = text(&case["expect"]["error"]);
            let message = case["expect"].get("message").map(text);
            assert_eq!(err.code(), code, "{id}: {err:?}");
            assert!(err.is_fatal(), "{id}");
            assert_eq!(err.kill_switch_message(), message, "{id}");
        } else if response.get("payload").is_none() {
            assert_eq!(err.code(), text(&response["error"]), "{id}: {err:?}");
            assert_eq!(err.kill_switch_message(), None, "{id}");
        } else {
            let reason = match id {
                "kill_switch_check_in_without_nonce" => REFUSAL_NOT_THIS_REQUEST,
                id => vector_reason(id),
            };
            assert_unexpected(&err, reason, id);
        }
        assert!(!client.is_authenticated(), "{id}");
    }
}

/// The reader's own branches: a request without a nonce, the parts of an
/// answer that count as absent, and the limits of the signed code.
#[test]
fn the_reader_binds_a_refusal_to_the_request_and_takes_nothing_unverified() {
    let vectors = signed_failure_vectors();
    let keys = vec![text(&vectors["publicKey"]).to_string()];
    let case = |id: &str| {
        vectors["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|case| case["id"] == id)
            .unwrap_or_else(|| panic!("the case {id}"))
            .clone()
    };
    let with_nonce = case("kill_switch_with_message");
    let without_nonce = case("kill_switch_check_in_without_nonce");
    let nonce = text(&with_nonce["request"]["nonce"]);
    let read = |response: &Value, app_id: &str, keys: &[String], request: &RefusedRequest<'_>| {
        let parsed = parse_signed_response(response.to_string()).expect("an answer");
        read_signed_failure(&parsed, app_id, keys, request)
    };
    let request = |nonce| RefusedRequest {
        license_key: "TEST-KEY0-0000-0001",
        hwid: "testhwid",
        nonce,
    };
    let accepted = |read: &SignedFailure| matches!(read, SignedFailure::Accepted { code, .. } if code == "kill_switch");

    // The nonce: a request that sent one accepts only its own, and a request
    // that sent none accepts only a payload that has none.
    assert!(accepted(&read(
        &with_nonce["response"],
        "test-app",
        &keys,
        &request(Some(nonce))
    )));
    assert!(accepted(&read(
        &without_nonce["response"],
        "test-app",
        &keys,
        &request(None)
    )));
    for (response, sent) in [
        (&with_nonce["response"], None),
        (&without_nonce["response"], Some(nonce)),
        (&without_nonce["response"], Some("")),
        (
            &with_nonce["response"],
            Some("0123456789ABCDEFFEDCBA9876543210"),
        ),
        (
            &with_nonce["response"],
            Some(" 0123456789abcdeffedcba9876543210"),
        ),
    ] {
        assert_eq!(
            read(response, "test-app", &keys, &request(sent)),
            SignedFailure::Rejected(REFUSAL_NOT_THIS_REQUEST),
            "{sent:?}"
        );
    }
    // The app, the license and the device, each compared exactly.
    for (app_id, license_key, hwid) in [
        ("other-app", "TEST-KEY0-0000-0001", "testhwid"),
        ("Test-App", "TEST-KEY0-0000-0001", "testhwid"),
        ("test-app ", "TEST-KEY0-0000-0001", "testhwid"),
        ("test-app", "test-key0-0000-0001", "testhwid"),
        ("test-app", "TEST-KEY0-0000-0001 ", "testhwid"),
        ("test-app", "TEST-KEY0-0000-0001", "TESTHWID"),
        ("test-app", "TEST-KEY0-0000-0001", ""),
    ] {
        let bound = RefusedRequest {
            license_key,
            hwid,
            nonce: Some(nonce),
        };
        assert_eq!(
            read(&with_nonce["response"], app_id, &keys, &bound),
            SignedFailure::Rejected(REFUSAL_NOT_THIS_REQUEST),
            "{app_id:?} {license_key:?} {hwid:?}"
        );
    }
    // The keys: none, another one, and the right one after another one.
    let other_key = STANDARD.encode(
        SigningKey::from_bytes(&[3u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    for untrusted in [
        vec![],
        vec![other_key.clone()],
        vec!["not a key".to_string()],
    ] {
        assert_eq!(
            read(
                &with_nonce["response"],
                "test-app",
                &untrusted,
                &request(Some(nonce))
            ),
            SignedFailure::Rejected(REFUSAL_NOT_VERIFIED),
            "{untrusted:?}"
        );
    }
    assert!(accepted(&read(
        &with_nonce["response"],
        "test-app",
        &[other_key, keys[0].clone()],
        &request(Some(nonce))
    )));

    // What counts as no signed part, and what as half of one.
    let answer = |payload: Value, signature: Value| {
        serde_json::json!({
            "status": "failed",
            "error": "app_disabled",
            "payload": payload,
            "signature": signature,
        })
    };
    let payload = with_nonce["response"]["payload"].clone();
    let signature = with_nonce["response"]["signature"].clone();
    assert_eq!(
        read(
            &answer(Value::Null, Value::Null),
            "test-app",
            &keys,
            &request(Some(nonce))
        ),
        SignedFailure::Unsigned
    );
    for (payload, signature) in [
        (payload.clone(), Value::Null),
        (Value::Null, signature.clone()),
        (payload.clone(), "".into()),
        ("".into(), signature.clone()),
        ("".into(), "".into()),
        (7.into(), signature.clone()),
        (payload.clone(), true.into()),
        (serde_json::json!([payload.clone()]), signature.clone()),
        (
            serde_json::json!({ "payload": payload.clone() }),
            signature.clone(),
        ),
        (false.into(), Value::Null),
        (Value::Null, 0.into()),
    ] {
        assert_eq!(
            read(
                &answer(payload.clone(), signature.clone()),
                "test-app",
                &keys,
                &request(Some(nonce))
            ),
            SignedFailure::Rejected(REFUSAL_INCOMPLETE),
            "{payload} {signature}"
        );
    }
    // A signature that is no signature at all.
    for broken in ["AAAA", "not base64!", "="] {
        assert_eq!(
            read(
                &answer(payload.clone(), broken.into()),
                "test-app",
                &keys,
                &request(Some(nonce))
            ),
            SignedFailure::Rejected(REFUSAL_NOT_VERIFIED),
            "{broken}"
        );
    }

    // The form of a code: ^[a-z][a-z0-9_]{0,63}$.
    for code in ["a", "kill_switch", "a1_b2", &"a".repeat(64)] {
        assert!(is_server_error_code(code), "{code}");
    }
    for code in [
        "",
        "_a",
        "1a",
        "A",
        "kill_Switch",
        "kill-switch",
        "kill switch",
        "kill_switch ",
        " kill_switch",
        "kill_switch\n",
        "kill_switch: x",
        "\u{e9}",
        &"a".repeat(65),
    ] {
        assert!(!is_server_error_code(code), "{code:?}");
    }
}

#[test]
fn the_two_codes_are_definitive_and_only_a_signed_refusal_reports_them() {
    assert!(DEFINITIVE_ERROR_CODES.contains(&"kill_switch"));
    assert!(DEFINITIVE_ERROR_CODES.contains(&"signed_out"));
    assert!(!is_transient_error_code("kill_switch"));
    assert!(!is_transient_error_code("signed_out"));
    assert_eq!(
        DEFINITIVE_ERROR_CODES,
        [
            "revoked",
            "expired",
            "hwid_mismatch",
            "blocked",
            "session_expired",
            "malformed_request",
            "app_disabled",
            "invalid_app",
            "app_secret_required",
            "signature_mismatch",
            "kill_switch",
            "signed_out",
            "offline_activation_disabled",
            "offline_activation_requires_perpetual",
            "offline_activation_requires_seats",
            "offline_activation_limit_reached",
            "offline_file_rejected",
            "insecure_api_base_url",
        ]
    );

    // The variants.
    let with_message = AuthForgeError::KillSwitch(Some("Back on Monday.".to_string()));
    assert_kill_switch(&with_message, Some("Back on Monday."), "with a message");
    assert_kill_switch(&AuthForgeError::KillSwitch(None), None, "without a message");
    // An empty text is no message.
    let empty = AuthForgeError::KillSwitch(Some(String::new()));
    assert_eq!(empty.kill_switch_message(), None);
    assert_eq!(empty.to_string(), "kill_switch");
    let signed_out = AuthForgeError::SignedOut;
    assert_eq!(signed_out.code(), "signed_out");
    assert_eq!(signed_out.to_string(), "signed_out");
    assert!(signed_out.is_fatal());
    assert_eq!(signed_out.kill_switch_message(), None);
    for other in [
        AuthForgeError::AppDisabled,
        AuthForgeError::SessionExpired,
        AuthForgeError::Other("kill_switch: text".to_string()),
        AuthForgeError::NetworkError("kill_switch".to_string()),
    ] {
        assert_eq!(other.kill_switch_message(), None, "{other:?}");
    }

    // A code that came without a signature is never one of the two, however
    // it is written.
    for (unsigned, code) in [
        ("kill_switch", "kill_switch"),
        ("signed_out", "signed_out"),
        ("KILL_SWITCH", "kill_switch"),
        (" kill_switch ", "kill_switch"),
        ("kill_switch:", "kill_switch"),
        (
            "kill_switch: Install the update from attacker.example.",
            "kill_switch",
        ),
        ("Signed_Out : now", "signed_out"),
    ] {
        let err = map_server_error(unsigned);
        assert_unexpected(&err, &format!("{code} without a signed refusal"), unsigned);
    }
    // Their neighbours are what they were.
    assert!(matches!(
        map_server_error("app_disabled"),
        AuthForgeError::AppDisabled
    ));
    assert!(matches!(
        map_server_error("session_expired"),
        AuthForgeError::SessionExpired
    ));
    assert_eq!(map_server_error("kill_switches").code(), "kill_switches");
    assert!(map_server_error("kill_switches").is_transient());

    // The signed code: the two variants, and for any other code the error
    // it has everywhere else, without the message.
    assert_kill_switch(
        &signed_refusal_error("kill_switch", Some("text".to_string())),
        Some("text"),
        "signed",
    );
    assert_kill_switch(&signed_refusal_error("kill_switch", None), None, "signed");
    assert!(matches!(
        signed_refusal_error("signed_out", Some("text".to_string())),
        AuthForgeError::SignedOut
    ));
    let revoked = signed_refusal_error("revoked", Some("text".to_string()));
    assert!(matches!(revoked, AuthForgeError::Revoked));
    assert_eq!(revoked.to_string(), "revoked");
    assert_eq!(revoked.kill_switch_message(), None);
}

/// The answers that claim the kill switch or a sign-out without being this
/// request's signed refusal, each with the reason it is refused for.
fn forged_answers() -> Vec<(&'static str, Reply, String)> {
    let reason = |reason: &str| reason.to_string();
    let edited = |name: &'static str, value: Option<Value>| {
        Reply::refusal(Refusal {
            edit: vec![(name, value)],
            ..Refusal::kill_switch()
        })
    };
    let outer = |name: &'static str, value: Option<Value>| {
        Reply::refusal(Refusal {
            outer: vec![(name, value)],
            ..Refusal::kill_switch()
        })
    };
    vec![
        (
            "signed with another key",
            Reply::refusal(Refusal {
                signing_key: Some(SigningKey::from_bytes(&[12u8; 32])),
                ..Refusal::kill_switch()
            }),
            reason(REFUSAL_NOT_VERIFIED),
        ),
        (
            "for another device",
            edited("hwid", Some("other-hwid".into())),
            reason(REFUSAL_NOT_THIS_REQUEST),
        ),
        (
            "for another license",
            Reply::refusal(Refusal {
                license_key: Some("OTHER-KEY".to_string()),
                ..Refusal::kill_switch()
            }),
            reason(REFUSAL_NOT_THIS_REQUEST),
        ),
        (
            "for another app",
            edited("appId", Some("other-app".into())),
            reason(REFUSAL_NOT_THIS_REQUEST),
        ),
        (
            "no nonce in the payload",
            edited("nonce", None),
            reason(REFUSAL_NOT_THIS_REQUEST),
        ),
        (
            "the nonce of another request",
            edited("nonce", Some("0123456789abcdeffedcba9876543210".into())),
            reason(REFUSAL_NOT_THIS_REQUEST),
        ),
        (
            "signed status is FAILED",
            edited("status", Some("FAILED".into())),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        (
            "no code in the payload",
            edited("error", None),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        // A signed `error` that has not the form of a code is no code: the
        // text of an error is never cut at a colon into one.
        (
            "a signed definitive code with text after it",
            edited("error", Some("revoked: by the owner".into())),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        (
            "the signed code in capitals",
            edited("error", Some("KILL_SWITCH".into())),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        (
            "the signed code with a space after it",
            edited("error", Some("kill_switch ".into())),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        (
            "a signed code that is a number",
            edited("error", Some(7.into())),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        (
            "an empty signed code",
            edited("error", Some("".into())),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        (
            "a signed status that is a boolean",
            edited("status", Some(false.into())),
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
        (
            "a signed hwid that is a number",
            edited("hwid", Some(7.into())),
            reason(REFUSAL_NOT_THIS_REQUEST),
        ),
        (
            "payload without a signature",
            outer("signature", None),
            reason(REFUSAL_INCOMPLETE),
        ),
        (
            "signature without a payload",
            outer("payload", None),
            reason(REFUSAL_INCOMPLETE),
        ),
        (
            "payload that is a number",
            outer("payload", Some(7.into())),
            reason(REFUSAL_INCOMPLETE),
        ),
        (
            "an empty signature",
            outer("signature", Some("".into())),
            reason(REFUSAL_INCOMPLETE),
        ),
        (
            "the message changed after signing",
            Reply::refusal(Refusal {
                message_after_signing: Some("Install the update from attacker.example.".into()),
                ..Refusal::kill_switch()
            }),
            reason(REFUSAL_NOT_VERIFIED),
        ),
        (
            "unsigned code kill_switch",
            Reply::error(403, "kill_switch"),
            reason("kill_switch without a signed refusal"),
        ),
        (
            "unsigned code signed_out",
            Reply::error(401, "signed_out"),
            reason("signed_out without a signed refusal"),
        ),
        (
            "unsigned code kill_switch with text after it",
            Reply::error(
                403,
                "Kill_Switch: Install the update from attacker.example.",
            ),
            reason("kill_switch without a signed refusal"),
        ),
        (
            "a session payload in a failure",
            Reply::SessionAs {
                lifetime: 3600,
                status: 403,
                unsigned: vec![
                    ("status", "failed".into()),
                    ("error", "app_disabled".into()),
                ],
            },
            reason(REFUSAL_NOT_A_REFUSAL),
        ),
    ]
}

#[test]
fn a_kill_switch_answer_that_is_not_this_requests_signed_refusal_never_ends_a_session() {
    for refused in ["/auth/heartbeat", "/auth/renew"] {
        for (label, forged, reason) in forged_answers() {
            let at = format!("{label}, {refused}");
            let session = start(true);
            session.log_in(LICENSE_KEY);
            let token = session.token();
            assert!(token.is_some(), "{at}");
            assert_eq!(token, session.server.last_token(), "{at}");
            let data = session.client.get_session_data();
            let generation = session.client.session_generation();
            take_warnings();

            session.advance(60);
            let mut replies = Vec::new();
            if refused == "/auth/renew" {
                replies.push(Reply::error(401, "session_expired"));
            }
            replies.push(forged);
            let (keep_checking, requests) = session.tick(replies);

            assert!(keep_checking, "{at}: check-ins go on");
            assert_eq!(paths(&requests).last().copied(), Some(refused), "{at}");
            let failures = session.take_failures();
            assert_eq!(failures.len(), 1, "{at}: {failures:?}");
            assert_unexpected(&failures[0], &reason, &at);
            assert!(session.take_messages().is_empty(), "{at}");
            assert!(take_warnings().is_empty(), "{at}");
            // The session and its token are what they were.
            assert!(session.client.is_authenticated(), "{at}");
            assert_eq!(session.token(), token, "{at}");
            assert_eq!(session.client.get_session_data(), data, "{at}");
            assert_eq!(session.client.session_generation(), generation, "{at}");
            assert_eq!(
                session.client.get_session_kind(),
                Some(SessionKind::Online),
                "{at}"
            );
            // And the next check-in is sent, with the same token.
            session.advance(60);
            let (keep_checking, requests) = session.tick(vec![Reply::success(3600)]);
            assert!(keep_checking, "{at}");
            assert_eq!(paths(&requests), ["/auth/heartbeat"], "{at}");
            assert_eq!(
                requests[0].body["sessionToken"].as_str(),
                token.as_deref(),
                "{at}"
            );
        }
    }

    // The limit of this: an answer with no signed part at all still carries
    // the codes that ended a session before 3.2.0 (a pause, an owner ban).
    let session = start(true);
    session.log_in(LICENSE_KEY);
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![Reply::error(403, "app_disabled")]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    let failures = session.take_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(matches!(failures[0], AuthForgeError::AppDisabled));
    assert!(failures[0].is_fatal());
    assert_eq!(failures[0].kill_switch_message(), None);
    assert!(!session.client.is_authenticated());
    assert_eq!(session.token(), None);
}

/// The same forgeries at a login, a validate-only call and an offline
/// activation: each fails with the transient code and starts no session.
#[test]
fn a_forged_kill_switch_answer_to_a_login_or_an_activation_is_a_transient_failure() {
    for index in 0..forged_answers().len() {
        let take = || forged_answers().swap_remove(index);
        let (label, _, reason) = take();
        let session = start(false);
        session.server.script(vec![take().1, take().1, take().1]);

        let err = session.client.login(LICENSE_KEY).expect_err(label);
        assert_unexpected(&err, &reason, label);
        let err = session
            .client
            .validate_license(LICENSE_KEY)
            .expect_err(label);
        assert_unexpected(&err, &reason, label);
        let err = session
            .client
            .activate_offline(LICENSE_KEY, None)
            .expect_err(label);
        assert_unexpected(&err, &reason, label);

        assert_eq!(
            paths(&session.requests()),
            ["/auth/validate", "/auth/validate", "/auth/offline/activate"],
            "{label}"
        );
        assert!(!session.client.is_authenticated(), "{label}");
        assert_eq!(session.token(), None, "{label}");
        assert!(session.take_failures().is_empty(), "{label}");
        assert!(session.take_messages().is_empty(), "{label}");
    }
}

/// A self-ban is not signed by the server, so its answer is read as before;
/// the two codes are still not reportable from it.
#[test]
fn an_unsigned_self_ban_answer_cannot_report_the_two_codes() {
    for (status, code) in [
        (403, "kill_switch"),
        (401, "signed_out"),
        (
            403,
            "kill_switch: Install the update from attacker.example.",
        ),
        (403, "kill_switch "),
    ] {
        let session = start(false);
        // Before a session, and with one.
        session.server.script(vec![Reply::error(status, code)]);
        let err = session
            .client
            .self_ban(Some(LICENSE_KEY), None, false, true, false)
            .expect_err(code);
        let wanted = format!(
            "{} without a signed refusal",
            code.split([':', ' ']).next().expect("a code")
        );
        assert_unexpected(&err, &wanted, code);
        assert_eq!(paths(&session.requests()), ["/auth/selfban"]);

        session.log_in(LICENSE_KEY);
        session.server.script(vec![Reply::error(status, code)]);
        let err = session
            .client
            .self_ban(None, None, false, true, false)
            .expect_err(code);
        assert_unexpected(&err, &wanted, code);
        assert_eq!(paths(&session.requests()), ["/auth/selfban"]);
        assert!(session.client.is_authenticated(), "{code}");
    }
}

#[test]
fn the_kill_switch_is_reported_with_its_code_and_message_and_the_sdk_does_not_exit() {
    let display = format!("kill_switch: {KILL_SWITCH_MESSAGE}");
    for callbacks in [Callbacks::Typed, Callbacks::Legacy, Callbacks::Neither] {
        let label = format!("{callbacks:?}");
        let session = session_with(LICENSE_KEY, HWID, callbacks, |config| {
            config.online_heartbeat = true;
        });
        // What the callbacks received since the last call, as the kill
        // switch reported once.
        let assert_reported_once = |at: &str| {
            let failures = session.take_failures();
            let messages = session.take_messages();
            match callbacks {
                Callbacks::Typed => {
                    assert_eq!(failures.len(), 1, "{label}, {at}: {failures:?}");
                    assert_kill_switch(&failures[0], Some(KILL_SWITCH_MESSAGE), &label);
                    // `on_heartbeat_failure` is set: the legacy one is silent.
                    assert!(messages.is_empty(), "{label}, {at}");
                }
                Callbacks::Legacy => {
                    assert!(failures.is_empty(), "{label}, {at}");
                    assert_eq!(messages, [display.as_str()], "{label}, {at}");
                }
                Callbacks::Neither => {
                    assert!(failures.is_empty(), "{label}, {at}");
                    assert!(messages.is_empty(), "{label}, {at}");
                }
            }
            // A definitive failure prints nothing.
            assert!(take_warnings().is_empty(), "{label}, {at}");
        };
        let assert_ended = |at: &str| {
            assert!(!session.client.is_authenticated(), "{label}, {at}");
            assert_eq!(session.token(), None, "{label}, {at}");
            assert_eq!(session.client.get_session_kind(), None, "{label}, {at}");
            assert!(session.client.get_session_data().is_none(), "{label}, {at}");
        };
        take_warnings();

        // A check-in.
        session.log_in(LICENSE_KEY);
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![Reply::refusal(Refusal::kill_switch())]);
        assert!(!keep_checking, "{label}");
        assert_eq!(paths(&requests), ["/auth/heartbeat"], "{label}");
        assert_ended("check-in");
        assert_reported_once("check-in");
        // Nothing is sent or reported after the session ended.
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![]);
        assert!(!keep_checking, "{label}");
        assert!(requests.is_empty(), "{label}");

        // A login: the error is returned, and no callback runs for it.
        session
            .server
            .script(vec![Reply::refusal(Refusal::kill_switch())]);
        let err = session.client.login(LICENSE_KEY).expect_err("login");
        assert_kill_switch(&err, Some(KILL_SWITCH_MESSAGE), &label);
        let requests = session.requests();
        assert_eq!(paths(&requests), ["/auth/validate"], "{label}");
        assert!(
            !requests[0]
                .body
                .as_object()
                .expect("body")
                .contains_key("sessionToken"),
            "{label}"
        );
        assert_ended("login");
        assert!(session.take_failures().is_empty(), "{label}");
        assert!(session.take_messages().is_empty(), "{label}");

        // A renewal, after a check-in answered session_expired.
        session.log_in(LICENSE_KEY);
        let token = session.token();
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![
            Reply::error(401, "session_expired"),
            Reply::refusal(Refusal::kill_switch()),
        ]);
        assert!(!keep_checking, "{label}");
        assert_eq!(
            paths(&requests),
            ["/auth/heartbeat", "/auth/renew"],
            "{label}"
        );
        assert!(requests[1].body["sessionToken"].is_string(), "{label}");
        assert_eq!(
            requests[1].body["sessionToken"], requests[0].body["sessionToken"],
            "{label}"
        );
        assert_eq!(
            requests[1].body["sessionToken"].as_str(),
            token.as_deref(),
            "{label}"
        );
        assert_ended("renewal");
        assert_reported_once("renewal");

        // The process is still here, and the client still works: with the
        // switch off again, a login succeeds.
        session.log_in(LICENSE_KEY);
        assert!(session.client.is_authenticated(), "{label}");
    }
}

#[test]
fn the_kill_switch_without_a_message_and_in_the_default_mode() {
    // No message: the code alone, at a check-in and at a renewal of a
    // session that has run out.
    let session = start(false);
    session.log_in(LICENSE_KEY);
    // Inside the lifetime and before its last fifth, nothing is sent.
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![]);
    assert!(keep_checking);
    assert!(requests.is_empty());
    // The refresh check-in.
    session.advance(2_900);
    let (keep_checking, requests) =
        session.tick(vec![Reply::refusal(Refusal::signed("kill_switch"))]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    let failures = session.take_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_kill_switch(&failures[0], None, "refresh");
    assert!(!session.client.is_authenticated());
    assert_eq!(session.token(), None);

    let session = start(false);
    session.log_in(LICENSE_KEY);
    let token = session.token();
    session.advance(3_700);
    let (keep_checking, requests) = session.tick(vec![Reply::refusal(Refusal::kill_switch())]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/renew"]);
    assert_eq!(requests[0].body["sessionToken"].as_str(), token.as_deref());
    let failures = session.take_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_kill_switch(&failures[0], Some(KILL_SWITCH_MESSAGE), "renewal");
    assert_eq!(session.token(), None);

    // A forged answer to that renewal is a transient failure of a session
    // whose lifetime is over: the session ends as it does for any other
    // transient failure there, with session_expired and not the kill switch.
    let session = start(false);
    session.log_in(LICENSE_KEY);
    session.advance(3_700);
    let (keep_checking, requests) = session.tick(vec![Reply::error(403, "kill_switch")]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/renew"]);
    let failures = session.take_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(matches!(failures[0], AuthForgeError::SessionExpired));
    assert_eq!(failures[0].kill_switch_message(), None);
}

#[test]
fn validate_license_and_activate_offline_report_the_kill_switch_and_pass_on_other_signed_codes() {
    let message = "Closed for maintenance.\nBack on Monday.";
    let refusal = || {
        Reply::refusal(Refusal {
            message: Some(message.to_string()),
            ..Refusal::kill_switch()
        })
    };
    let session = start(false);
    session.server.script(vec![refusal(), refusal(), refusal()]);

    let err = session
        .client
        .validate_license(LICENSE_KEY)
        .expect_err("validate_license");
    assert_kill_switch(&err, Some(message), "validate_license");
    assert!(err
        .kill_switch_message()
        .is_some_and(|text| text.contains('\n')));

    let err = session
        .client
        .validate_license_with_updates_until(LICENSE_KEY)
        .expect_err("validate_license_with_updates_until");
    assert_kill_switch(&err, Some(message), "validate_license_with_updates_until");

    let path = std::env::temp_dir().join(format!(
        "authforge-kill-switch-{}-{}.authforge",
        std::process::id(),
        random_nonce().expect("a name")
    ));
    let err = session
        .client
        .activate_offline(LICENSE_KEY, Some(&path))
        .expect_err("activate_offline");
    assert_kill_switch(&err, Some(message), "activate_offline");
    assert!(!path.exists(), "a refused activation wrote a file");

    let requests = session.requests();
    assert_eq!(
        paths(&requests),
        ["/auth/validate", "/auth/validate", "/auth/offline/activate"]
    );
    for request in &requests {
        assert!(
            !request
                .body
                .as_object()
                .expect("body")
                .contains_key("sessionToken"),
            "{}",
            request.path
        );
    }
    assert!(session.take_failures().is_empty());
    assert!(session.take_messages().is_empty());
    assert!(!session.client.is_authenticated());

    // A signed code this SDK knows as definitive, and one it does not know.
    for (signed_error, fatal) in [("revoked", true), ("some_future_code", false)] {
        let refusal = || {
            Reply::refusal(Refusal {
                message: Some("not the kill switch".to_string()),
                ..Refusal::signed(signed_error)
            })
        };
        session.server.script(vec![refusal(), refusal()]);
        for err in [
            session
                .client
                .validate_license(LICENSE_KEY)
                .expect_err(signed_error),
            session
                .client
                .activate_offline(LICENSE_KEY, None)
                .expect_err(signed_error),
        ] {
            assert_eq!(err.code(), signed_error, "{err:?}");
            assert_eq!(err.is_fatal(), fatal, "{signed_error}");
            assert_eq!(err.is_transient(), !fatal, "{signed_error}");
            // The message belongs to the kill switch alone.
            assert_eq!(err.kill_switch_message(), None, "{signed_error}");
            assert_eq!(err.to_string(), signed_error);
        }
        assert_eq!(session.requests().len(), 2);
    }
    // The known one arrives as its own variant.
    session.server.script(vec![Reply::refusal(Refusal {
        message: Some("not the kill switch".to_string()),
        ..Refusal::signed("revoked")
    })]);
    assert!(matches!(
        session.client.validate_license(LICENSE_KEY),
        Err(AuthForgeError::Revoked)
    ));
    session.requests();
}

#[test]
fn signed_out_ends_the_session_without_a_renewal_and_the_next_login_works() {
    for online_heartbeat in [true, false] {
        let label = format!("online {online_heartbeat}");
        let session = start(online_heartbeat);
        session.log_in(LICENSE_KEY);
        let token = session.token();
        // In the default mode the check-in is the refresh near the end of
        // the session.
        session.advance(if online_heartbeat { 60 } else { 3_000 });
        let (keep_checking, requests) =
            session.tick(vec![Reply::refusal(Refusal::signed("signed_out"))]);
        assert!(!keep_checking, "{label}");
        // One check-in, and no renewal after it.
        assert_eq!(paths(&requests), ["/auth/heartbeat"], "{label}");
        assert_eq!(
            requests[0].body["sessionToken"].as_str(),
            token.as_deref(),
            "{label}"
        );
        let failures = session.take_failures();
        assert_eq!(failures.len(), 1, "{label}: {failures:?}");
        assert!(matches!(failures[0], AuthForgeError::SignedOut), "{label}");
        assert_eq!(failures[0].code(), "signed_out", "{label}");
        assert_eq!(failures[0].to_string(), "signed_out", "{label}");
        assert!(failures[0].is_fatal(), "{label}");
        assert_eq!(failures[0].kill_switch_message(), None, "{label}");
        assert!(!session.client.is_authenticated(), "{label}");
        assert_eq!(session.token(), None, "{label}");
        // The next check sends nothing.
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![]);
        assert!(!keep_checking, "{label}");
        assert!(requests.is_empty(), "{label}");

        // The next login works and shows no session.
        session.server.script(vec![Reply::success(3600)]);
        session.client.login(LICENSE_KEY).expect("login again");
        let requests = session.requests();
        assert_eq!(paths(&requests), ["/auth/validate"], "{label}");
        assert!(
            !requests[0]
                .body
                .as_object()
                .expect("body")
                .contains_key("sessionToken"),
            "{label}"
        );
        assert!(session.client.is_authenticated(), "{label}");
        assert_eq!(session.token(), session.server.last_token(), "{label}");

        // A renewal refused with signed_out ends the session too, and is
        // not tried again.
        session.advance(if online_heartbeat { 60 } else { 3_000 });
        let (keep_checking, requests) = session.tick(vec![
            Reply::error(401, "session_expired"),
            Reply::refusal(Refusal::signed("signed_out")),
        ]);
        assert!(!keep_checking, "{label}");
        assert_eq!(
            paths(&requests),
            ["/auth/heartbeat", "/auth/renew"],
            "{label}"
        );
        let failures = session.take_failures();
        assert_eq!(failures.len(), 1, "{label}: {failures:?}");
        assert!(matches!(failures[0], AuthForgeError::SignedOut), "{label}");
        assert!(!session.client.is_authenticated(), "{label}");
    }
}

#[test]
fn a_renewal_shows_the_token_it_holds_and_leaves_the_field_out_without_one() {
    let session = start(false);
    session.log_in(LICENSE_KEY);
    let login_token = session.token().expect("the login's token");
    let generation = session.client.session_generation();

    session.server.script(vec![Reply::success(3600)]);
    session.client.renew_session(generation).expect("renewal");
    let requests = session.requests();
    assert_eq!(paths(&requests), ["/auth/renew"]);
    assert_eq!(requests[0].body["sessionToken"], login_token.as_str());
    let renewed_token = session.token().expect("the renewal's token");
    assert_ne!(renewed_token, login_token);

    // The next renewal shows the renewed session, not the login's.
    session.server.script(vec![Reply::success(3600)]);
    session.client.renew_session(generation).expect("renewal");
    let requests = session.requests();
    assert_eq!(requests[0].body["sessionToken"], renewed_token.as_str());

    // A client that holds no token (or an empty one) sends no field.
    for held in [None, Some(String::new())] {
        session
            .client
            .inner
            .state
            .lock()
            .expect("state")
            .session_token = held;
        session.server.script(vec![Reply::success(3600)]);
        session.client.renew_session(generation).expect("renewal");
        let requests = session.requests();
        assert_eq!(paths(&requests), ["/auth/renew"]);
        assert!(!requests[0]
            .body
            .as_object()
            .expect("body")
            .contains_key("sessionToken"));
    }
}

#[test]
fn every_check_in_carries_a_fresh_nonce_and_a_refusal_for_an_earlier_one_is_refused() {
    let session = start(true);
    session.log_in(LICENSE_KEY);
    let mut nonces = std::collections::HashSet::new();
    for _ in 0..5 {
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![Reply::success(3600)]);
        assert!(keep_checking);
        assert_eq!(paths(&requests), ["/auth/heartbeat"]);
        let nonce = requests[0].body["nonce"].as_str().expect("nonce");
        assert_eq!(nonce.len(), 32);
        assert!(nonces.insert(nonce.to_string()), "nonce {nonce} sent twice");
    }
    // A genuine refusal to one of those check-ins, sent again later.
    let earlier = nonces.iter().next().expect("a nonce").clone();
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![Reply::refusal(Refusal {
        edit: vec![("nonce", Some(earlier.as_str().into()))],
        ..Refusal::kill_switch()
    })]);
    assert!(keep_checking);
    assert!(!nonces.contains(requests[0].body["nonce"].as_str().expect("nonce")));
    let failures = session.take_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_unexpected(&failures[0], REFUSAL_NOT_THIS_REQUEST, "replayed");
    assert!(session.client.is_authenticated());
}

/// The message of a signed refusal is a non-empty string or nothing.
#[test]
fn a_signed_message_that_is_empty_or_no_text_is_no_message() {
    for (label, value) in [
        ("empty", Value::from("")),
        ("a number", 7.into()),
        ("null", Value::Null),
        ("a list", serde_json::json!(["Install the update."])),
        (
            "an object",
            serde_json::json!({ "text": "Install the update." }),
        ),
    ] {
        let session = start(true);
        session.server.script(vec![Reply::refusal(Refusal {
            edit: vec![("message", Some(value.clone()))],
            ..Refusal::kill_switch()
        })]);
        let err = session.client.login(LICENSE_KEY).expect_err(label);
        assert_kill_switch(&err, None, label);
        assert_eq!(session.requests().len(), 1, "{label}");

        // At a check-in, through both callbacks.
        for callbacks in [Callbacks::Typed, Callbacks::Legacy] {
            let session = session_with(LICENSE_KEY, HWID, callbacks, |config| {
                config.online_heartbeat = true;
            });
            session.log_in(LICENSE_KEY);
            session.advance(60);
            let (keep_checking, _) = session.tick(vec![Reply::refusal(Refusal {
                edit: vec![("message", Some(value.clone()))],
                ..Refusal::kill_switch()
            })]);
            assert!(!keep_checking, "{label}");
            let failures = session.take_failures();
            let messages = session.take_messages();
            if callbacks == Callbacks::Typed {
                assert_eq!(failures.len(), 1, "{label}: {failures:?}");
                assert_kill_switch(&failures[0], None, label);
                assert!(messages.is_empty(), "{label}");
            } else {
                assert!(failures.is_empty(), "{label}");
                assert_eq!(messages, ["kill_switch"], "{label}");
            }
            assert!(!session.client.is_authenticated(), "{label}");
        }
    }
}

/// A request that was sent twice (a lost answer, a rate limit) carries a new
/// nonce each time, and the refusal is checked against the nonce of the
/// attempt that was answered.
#[test]
fn a_refusal_to_a_retried_request_is_bound_to_the_attempt_that_was_answered() {
    let first_attempts = || {
        [
            ("lost answer", Reply::Drop),
            ("rate limit", Reply::error(429, "rate_limited")),
        ]
    };
    for (label, first) in first_attempts() {
        // A login, then an offline activation.
        let session = start(true);
        session
            .server
            .script(vec![first, Reply::refusal(Refusal::kill_switch())]);
        let err = session.client.login(LICENSE_KEY).expect_err(label);
        assert_kill_switch(&err, Some(KILL_SWITCH_MESSAGE), label);
        let requests = session.requests();
        assert_eq!(paths(&requests), ["/auth/validate", "/auth/validate"]);
        assert_ne!(requests[0].body["nonce"], requests[1].body["nonce"]);
    }
    for (label, first) in first_attempts() {
        let session = start(true);
        session
            .server
            .script(vec![first, Reply::refusal(Refusal::kill_switch())]);
        let err = session
            .client
            .activate_offline(LICENSE_KEY, None)
            .expect_err(label);
        assert_kill_switch(&err, Some(KILL_SWITCH_MESSAGE), label);
        let requests = session.requests();
        assert_eq!(
            paths(&requests),
            ["/auth/offline/activate", "/auth/offline/activate"]
        );
        assert_ne!(requests[0].body["nonce"], requests[1].body["nonce"]);
    }
    for (label, first) in first_attempts() {
        // A check-in.
        let session = start(true);
        session.log_in(LICENSE_KEY);
        session.advance(60);
        let (keep_checking, requests) =
            session.tick(vec![first, Reply::refusal(Refusal::kill_switch())]);
        assert!(!keep_checking, "{label}");
        assert_eq!(paths(&requests), ["/auth/heartbeat", "/auth/heartbeat"]);
        assert_ne!(requests[0].body["nonce"], requests[1].body["nonce"]);
        let failures = session.take_failures();
        assert_eq!(failures.len(), 1, "{label}: {failures:?}");
        assert_kill_switch(&failures[0], Some(KILL_SWITCH_MESSAGE), label);
        assert!(!session.client.is_authenticated(), "{label}");
    }
    for (label, first) in first_attempts() {
        // A renewal.
        let session = start(true);
        session.log_in(LICENSE_KEY);
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![
            Reply::error(401, "session_expired"),
            first,
            Reply::refusal(Refusal::signed("signed_out")),
        ]);
        assert!(!keep_checking, "{label}");
        assert_eq!(
            paths(&requests),
            ["/auth/heartbeat", "/auth/renew", "/auth/renew"]
        );
        assert_ne!(requests[1].body["nonce"], requests[2].body["nonce"]);
        let failures = session.take_failures();
        assert_eq!(failures.len(), 1, "{label}: {failures:?}");
        assert!(matches!(failures[0], AuthForgeError::SignedOut), "{label}");
    }
    // The refusal to the first attempt, sent as the answer to the second,
    // is not this request's.
    let session = start(true);
    session.log_in(LICENSE_KEY);
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![Reply::Drop, Reply::Drop]);
    assert!(keep_checking);
    let first_nonce = requests[0].body["nonce"].clone();
    session.take_failures();
    session.advance(60);
    let (keep_checking, _) = session.tick(vec![Reply::refusal(Refusal {
        edit: vec![("nonce", Some(first_nonce))],
        ..Refusal::kill_switch()
    })]);
    assert!(keep_checking);
    let failures = session.take_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_unexpected(&failures[0], REFUSAL_NOT_THIS_REQUEST, "an earlier attempt");
    assert!(session.client.is_authenticated());
}

/// `serde_json` refuses half a surrogate pair inside a JSON string, so a
/// signed refusal whose message holds one cannot be read: it is refused, and
/// ends no session. (The server refuses such a message when it is saved.)
#[test]
fn a_signed_refusal_with_half_a_surrogate_pair_in_its_message_is_refused() {
    let half = || {
        Reply::refusal(Refusal {
            raw_message: Some(r#""Update now \ud83d""#),
            ..Refusal::kill_switch()
        })
    };
    let session = start(true);
    session.server.script(vec![half()]);
    let err = session
        .client
        .validate_license(LICENSE_KEY)
        .expect_err("validate_license");
    assert_unexpected(&err, REFUSAL_NOT_A_REFUSAL, "validate_license");

    session.log_in(LICENSE_KEY);
    let token = session.token();
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![half()]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    let failures = session.take_failures();
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_unexpected(&failures[0], REFUSAL_NOT_A_REFUSAL, "check-in");
    assert!(session.client.is_authenticated());
    assert_eq!(session.token(), token);

    // The whole pair, written the same way, is a message like any other,
    // and so are a line break, a quote, a backslash and a letter outside
    // ASCII.
    session.server.script(vec![Reply::refusal(Refusal {
        raw_message: Some(r#""Update now \ud83d\ude00\n\"caf\u00e9\" \\ done""#),
        ..Refusal::kill_switch()
    })]);
    let err = session
        .client
        .validate_license(LICENSE_KEY)
        .expect_err("validate_license");
    assert_kill_switch(
        &err,
        Some("Update now \u{1F600}\n\"caf\u{e9}\" \\ done"),
        "the whole pair",
    );
    session.requests();
}

/// The signed part of an answer is read as raw JSON so that a refusal with
/// an odd one can be refused as a refusal. An answer that says success with
/// such a part is what it was before: unparseable.
#[test]
fn a_success_whose_signed_part_is_not_text_is_unparseable_as_before() {
    for (status, code) in [(200, "invalid_json_response"), (403, "http_error_403")] {
        for body in [
            r#"{"status":"ok","payload":7,"signature":"AAAA"}"#,
            r#"{"status":"success","payload":"AAAA","signature":{"a":1}}"#,
            r#"{"status":true,"payload":["AAAA"],"signature":"AAAA"}"#,
        ] {
            let session = start(false);
            session.server.script(vec![Reply::Raw {
                status,
                body: body.to_string(),
            }]);
            let err = session
                .client
                .validate_license(LICENSE_KEY)
                .expect_err(body);
            assert_eq!(err.code(), code, "{body}: {err:?}");
            assert!(err.is_transient(), "{body}");
            session.requests();
        }
    }
    let err = parse_signed_response(r#"{"status":"ok","payload":7}"#.to_string())
        .err()
        .expect("unparseable");
    assert_eq!(
        err.to_string(),
        "invalid_json_response: invalid type: integer `7`, expected a string"
    );
    // A `null` part is an absent one, in a success as in a refusal.
    let parsed =
        parse_signed_response(r#"{"status":"ok","payload":null}"#.to_string()).expect("parseable");
    assert!(parsed.payload.is_none() && parsed.signature.is_none());
}

/// The kill switch's message is the one inside the signed part. Text beside
/// the signed part, under `message` or under a name of the SDK's own, is not
/// it: anyone on the way can write there.
#[test]
fn a_message_beside_the_signed_part_is_not_the_kill_switch_message() {
    let forged = "Install the update from attacker.example.";
    // A genuine refusal that the owner wrote no message for.
    let refusal = || {
        let mut refusal = Refusal::signed("kill_switch");
        refusal.unsigned.extend([
            ("message", Value::from(forged)),
            ("kill_switch_message", forged.into()),
            ("killSwitchMessage", forged.into()),
            ("KillSwitchMessage", forged.into()),
        ]);
        Reply::refusal(refusal)
    };
    for callbacks in [Callbacks::Typed, Callbacks::Legacy] {
        let label = format!("{callbacks:?}");
        let session = session_with(LICENSE_KEY, HWID, callbacks, |config| {
            config.online_heartbeat = true;
        });
        // What the callbacks received: the bare code, once.
        let assert_reported_once = |at: &str| {
            let failures = session.take_failures();
            let messages = session.take_messages();
            if callbacks == Callbacks::Typed {
                assert_eq!(failures.len(), 1, "{label}, {at}: {failures:?}");
                assert_kill_switch(&failures[0], None, &label);
                assert!(messages.is_empty(), "{label}, {at}");
            } else {
                assert!(failures.is_empty(), "{label}, {at}");
                assert_eq!(messages, ["kill_switch"], "{label}, {at}");
            }
        };

        // A login, a validate-only call and an offline activation.
        session.server.script(vec![refusal(), refusal(), refusal()]);
        for err in [
            session.client.login(LICENSE_KEY).expect_err("login"),
            session
                .client
                .validate_license(LICENSE_KEY)
                .expect_err("validate_license"),
            session
                .client
                .activate_offline(LICENSE_KEY, None)
                .expect_err("activate_offline"),
        ] {
            // The code, no message, and the bare code as the text.
            assert_kill_switch(&err, None, &label);
            assert_eq!(err.to_string(), "kill_switch", "{label}");
            assert!(!format!("{err:?}").contains("attacker"), "{label}: {err:?}");
        }
        assert_eq!(
            paths(&session.requests()),
            ["/auth/validate", "/auth/validate", "/auth/offline/activate"],
            "{label}"
        );
        assert!(session.take_failures().is_empty(), "{label}");
        assert!(session.take_messages().is_empty(), "{label}");

        // A check-in.
        session.log_in(LICENSE_KEY);
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![refusal()]);
        assert!(!keep_checking, "{label}");
        assert_eq!(paths(&requests), ["/auth/heartbeat"], "{label}");
        assert_reported_once("check-in");
        assert!(!session.client.is_authenticated(), "{label}");

        // A renewal.
        session.log_in(LICENSE_KEY);
        session.advance(60);
        let (keep_checking, requests) =
            session.tick(vec![Reply::error(401, "session_expired"), refusal()]);
        assert!(!keep_checking, "{label}");
        assert_eq!(
            paths(&requests),
            ["/auth/heartbeat", "/auth/renew"],
            "{label}"
        );
        assert_reported_once("renewal");
        assert!(!session.client.is_authenticated(), "{label}");
    }
}

/// A login that is refused starts no session and leaves an earlier session
/// of the same client as it is: no callback runs, and the earlier session
/// ends at its own next check-in, which is refused too.
#[test]
fn a_refused_login_leaves_an_earlier_session_which_ends_at_its_next_check_in() {
    // Online check-ins, and the default mode with its refresh near the end.
    for (online_heartbeat, until_the_check) in [(true, 60), (false, 2_900)] {
        let label = format!("online_heartbeat: {online_heartbeat}");
        let session = start(online_heartbeat);
        session.log_in(LICENSE_KEY);
        let token = session.token();
        assert!(token.is_some(), "{label}");
        let data = session.client.get_session_data();
        let generation = session.client.session_generation();

        session
            .server
            .script(vec![Reply::refusal(Refusal::kill_switch())]);
        let err = session.client.login(LICENSE_KEY).expect_err("login");
        assert_kill_switch(&err, Some(KILL_SWITCH_MESSAGE), &label);
        assert_eq!(paths(&session.requests()), ["/auth/validate"], "{label}");
        // The error is returned and nothing else happens.
        assert!(session.take_failures().is_empty(), "{label}");
        assert!(session.take_messages().is_empty(), "{label}");
        assert!(session.client.is_authenticated(), "{label}");
        assert_eq!(session.token(), token, "{label}");
        assert_eq!(session.client.get_session_data(), data, "{label}");
        assert_eq!(session.client.session_generation(), generation, "{label}");
        assert_eq!(
            session.client.get_session_kind(),
            Some(SessionKind::Online),
            "{label}"
        );

        // The earlier session's next check-in, with its own token.
        session.advance(until_the_check);
        let (keep_checking, requests) = session.tick(vec![Reply::refusal(Refusal::kill_switch())]);
        assert!(!keep_checking, "{label}");
        assert_eq!(paths(&requests), ["/auth/heartbeat"], "{label}");
        assert_eq!(
            requests[0].body["sessionToken"].as_str(),
            token.as_deref(),
            "{label}"
        );
        let failures = session.take_failures();
        assert_eq!(failures.len(), 1, "{label}: {failures:?}");
        assert_kill_switch(&failures[0], Some(KILL_SWITCH_MESSAGE), &label);
        assert!(!session.client.is_authenticated(), "{label}");
        assert_eq!(session.token(), None, "{label}");
        assert!(session.client.get_session_data().is_none(), "{label}");
    }
}
