//! The app secret is optional. A client without one makes every online call
//! (login, `validate_license`, a renewal, `self_ban` before a session,
//! `activate_offline`) and sends no `appSecret` key; a client with one sends
//! it exactly as before. `app_secret_required`, the answer of an app that
//! requires its secret to a request without it, is definitive, is never
//! retried, and carries a message that says what to change while its code
//! stays bare.

use super::session_test_server::{test_client, FakeClocks, Issuer, Reply, Request, ScriptedServer};
use super::*;
use ed25519_dalek::SigningKey;

const APP_ID: &str = "app-secret-test-app";
const APP_SECRET: &str = "app-secret-test-secret";
const LICENSE_KEY: &str = "AF-APP-SECRET-TEST";
const HWID: &str = "app-secret-test-hwid";
const WALL: i64 = 1_900_000_000;
const MONOTONIC: f64 = 1_000.0;
const CODE: &str = "app_secret_required";

/// The sentence every SDK reports for `app_secret_required`, written out
/// here so a change to the SDK's constant fails a test.
const MESSAGE: &str = "app_secret_required: this app requires its app secret and the request sent none. Give the client the app secret, or stop requiring it in the AuthForge dashboard: the app's Settings, General, App secret requirement";

/// `hwidSource` is the whole HWID report of a client with an override.
const VALIDATE_KEYS: [&str; 5] = ["appId", "hwid", "hwidSource", "licenseKey", "nonce"];
/// What a renewal sends beside the keys of a login: the session it renews.
const RENEWAL_ONLY_KEYS: [&str; 1] = ["sessionToken"];
const SELF_BAN_KEYS: [&str; 7] = [
    "appId",
    "blacklistHwid",
    "blacklistIp",
    "hwid",
    "licenseKey",
    "nonce",
    "revokeLicense",
];

fn no_warning(_: &str) {}

fn refused() -> Reply {
    Reply::error(401, CODE)
}

fn ok() -> Reply {
    Reply::Raw {
        status: 200,
        body: r#"{"status":"ok"}"#.to_string(),
    }
}

/// A client and the scripted server it talks to, with clocks the test moves.
struct Session {
    client: AuthForgeClient,
    server: ScriptedServer,
    clocks: FakeClocks,
    /// What `on_heartbeat_failure` received: the code and the `Display` form.
    failures: Arc<Mutex<Vec<(String, String)>>>,
    /// What the legacy `on_failure` received.
    messages: Arc<Mutex<Vec<String>>>,
}

impl Session {
    /// `app_secret`: `None` leaves the field to `Default` (empty), as code
    /// that never mentions it does.
    fn start(app_secret: Option<&str>, configure: impl FnOnce(&mut AuthForgeConfig)) -> Self {
        let issuer = Issuer {
            signing_key: SigningKey::from_bytes(&[11u8; 32]),
            key_id: "app-secret-test-key".to_string(),
            app_id: APP_ID.to_string(),
            license_key: LICENSE_KEY.to_string(),
        };
        let public_key = issuer.public_key();
        let server = ScriptedServer::start(issuer, WALL);
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&failures);
        let messages = Arc::new(Mutex::new(Vec::new()));
        let legacy = Arc::clone(&messages);
        let mut config = AuthForgeConfig {
            app_id: APP_ID.into(),
            public_key,
            api_base_url: server.url.clone(),
            hwid_override: Some(HWID.into()),
            heartbeat_interval: 60,
            on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
                recorded
                    .lock()
                    .expect("failures")
                    .push((err.code().to_string(), err.to_string()));
            })),
            on_failure: Some(Box::new(move |message: &str| {
                legacy.lock().expect("messages").push(message.to_string());
            })),
            ..Default::default()
        };
        if let Some(secret) = app_secret {
            config.app_secret = secret.into();
        }
        configure(&mut config);
        let clocks = FakeClocks::new(WALL as f64, MONOTONIC);
        let client = test_client(config, &clocks, no_warning);
        Self {
            client,
            server,
            clocks,
            failures,
            messages,
        }
    }

    /// Logged in with a session of 3600 seconds; the login request is taken.
    fn logged_in(app_secret: Option<&str>, configure: impl FnOnce(&mut AuthForgeConfig)) -> Self {
        let session = Self::start(app_secret, configure);
        session.server.script(vec![Reply::success(3600)]);
        session.client.login(LICENSE_KEY).expect("login");
        session.server.take_requests();
        session
    }

    /// Moves the SDK's two clocks and the server's clock by `seconds`.
    fn advance(&self, seconds: i64) {
        self.clocks.advance(seconds as f64, seconds as f64);
        self.server.advance(seconds);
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

    /// One background check answered with `replies`, all of which it must use.
    fn tick(&self, replies: Vec<Reply>) -> (bool, Vec<Request>) {
        self.server.script(replies);
        let keep_checking = self.client.heartbeat_tick();
        (keep_checking, self.requests())
    }

    fn take_failures(&self) -> Vec<(String, String)> {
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

/// The keys of the JSON body as it was sent, sorted. A key sent with an
/// empty or `null` value is still a key.
fn body_keys(request: &Request) -> Vec<&str> {
    let mut keys: Vec<&str> = request
        .body
        .as_object()
        .expect("a JSON object body")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn sorted_with<'a>(keys: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
    let mut all: Vec<&str> = keys.iter().chain(extra).copied().collect();
    all.sort_unstable();
    all
}

/// `keys` for the request at `index` of [`five_requests`]: as they are for
/// the login and the validate-only call, with the session token for the
/// renewal (index 2).
fn keys_at<'a>(index: usize, keys: &[&'a str]) -> Vec<&'a str> {
    match index {
        2 => sorted_with(keys, &RENEWAL_ONLY_KEYS),
        _ => keys.to_vec(),
    }
}

/// The five requests that can carry the app secret, in this order: login,
/// `validate_license`, a renewal, `self_ban` before a session and
/// `activate_offline`.
fn five_requests(app_secret: Option<&str>, ttl_seconds: Option<u64>) -> Vec<Request> {
    five_requests_with(app_secret, ttl_seconds, None)
}

/// [`five_requests`] of a client that was given `app_version`.
fn five_requests_with(
    app_secret: Option<&str>,
    ttl_seconds: Option<u64>,
    app_version: Option<&str>,
) -> Vec<Request> {
    let mut session = Session::start(app_secret, |config| {
        config.session_ttl_seconds = ttl_seconds;
    });
    if let Some(version) = app_version {
        session.client = session.client.with_app_version(version);
    }
    session.server.script(vec![Reply::success(3600)]);
    session.client.login(LICENSE_KEY).expect("login");
    let login_token = session.server.last_token().expect("the login's token");
    session.server.script(vec![Reply::success(3600)]);
    session
        .client
        .validate_license(LICENSE_KEY)
        .expect("validate_license");
    let mut requests = session.requests();

    // The default mode renews once the session's lifetime has run out.
    session.advance(3_600);
    let (keep_checking, renewal) = session.tick(vec![Reply::success(3600)]);
    assert!(keep_checking);
    assert!(session.client.is_authenticated());
    // The renewal shows the session it renews: the login's, not the one the
    // validate-only call was answered with.
    assert_eq!(renewal[0].body["sessionToken"], login_token.as_str());
    requests.extend(renewal);

    // Logged out, so the self-ban takes the request without a session.
    session.client.logout();
    session.server.script(vec![ok()]);
    session
        .client
        .self_ban(Some(LICENSE_KEY), None, true, true, false)
        .expect("self-ban before a session");
    // The answer does not matter here: the request was sent.
    session
        .server
        .script(vec![Reply::error(403, "offline_activation_disabled")]);
    let err = session
        .client
        .activate_offline(LICENSE_KEY, None)
        .expect_err("activation refused");
    assert_eq!(err.code(), "offline_activation_disabled");
    requests.extend(session.requests());

    assert_eq!(
        paths(&requests),
        [
            "/auth/validate",
            "/auth/validate",
            "/auth/renew",
            "/auth/selfban",
            "/auth/offline/activate"
        ]
    );
    assert!(session.take_failures().is_empty());
    assert!(session.take_messages().is_empty());
    requests
}

#[test]
fn without_a_secret_the_five_requests_carry_no_app_secret_key() {
    // The ways this SDK is given no secret: the field left to `Default`,
    // the empty string, and a string of whitespace only.
    for app_secret in [None, Some(""), Some("   "), Some("\t\n")] {
        for ttl_seconds in [None, Some(7_200)] {
            let label = format!("{app_secret:?}, ttl {ttl_seconds:?}");
            let requests = five_requests(app_secret, ttl_seconds);
            for request in &requests {
                let body = request.body.as_object().expect("a JSON object body");
                assert!(
                    !body.contains_key("appSecret"),
                    "{label}: {} carries appSecret",
                    request.path
                );
                assert_eq!(body["appId"], APP_ID, "{label}: {}", request.path);
                assert_eq!(body["licenseKey"], LICENSE_KEY, "{label}: {}", request.path);
                assert_eq!(body["hwid"], HWID, "{label}: {}", request.path);
            }
            // Everything else is what a client with a secret sends.
            let validate_keys = match ttl_seconds {
                Some(_) => sorted_with(&VALIDATE_KEYS, &["ttlSeconds"]),
                None => VALIDATE_KEYS.to_vec(),
            };
            for (index, request) in requests[..3].iter().enumerate() {
                assert_eq!(
                    body_keys(request),
                    keys_at(index, &validate_keys),
                    "{label}: {}",
                    request.path
                );
                assert_eq!(
                    request.body.get("ttlSeconds").and_then(Value::as_u64),
                    ttl_seconds,
                    "{label}: {}",
                    request.path
                );
            }
            assert_eq!(body_keys(&requests[3]), SELF_BAN_KEYS, "{label}: self-ban");
            assert_eq!(requests[3].body["revokeLicense"], false, "{label}");
            assert_eq!(body_keys(&requests[4]), VALIDATE_KEYS, "{label}: activate");
        }
    }
}

#[test]
fn with_a_secret_the_five_requests_carry_it_as_before() {
    // A secret is sent as it was configured, surrounding whitespace included.
    for app_secret in [APP_SECRET, "  padded secret\t"] {
        for ttl_seconds in [None, Some(7_200)] {
            let label = format!("{app_secret:?}, ttl {ttl_seconds:?}");
            let requests = five_requests(Some(app_secret), ttl_seconds);
            for request in &requests {
                let body = request.body.as_object().expect("a JSON object body");
                assert_eq!(body["appSecret"], app_secret, "{label}: {}", request.path);
                assert_eq!(body["appId"], APP_ID, "{label}: {}", request.path);
                assert_eq!(body["licenseKey"], LICENSE_KEY, "{label}: {}", request.path);
                assert_eq!(body["hwid"], HWID, "{label}: {}", request.path);
            }
            // The same keys as before the secret became optional.
            let validate_keys = match ttl_seconds {
                Some(_) => sorted_with(&VALIDATE_KEYS, &["appSecret", "ttlSeconds"]),
                None => sorted_with(&VALIDATE_KEYS, &["appSecret"]),
            };
            for (index, request) in requests[..3].iter().enumerate() {
                assert_eq!(
                    body_keys(request),
                    keys_at(index, &validate_keys),
                    "{label}: {}",
                    request.path
                );
            }
            assert_eq!(
                body_keys(&requests[3]),
                sorted_with(&SELF_BAN_KEYS, &["appSecret"]),
                "{label}: self-ban"
            );
            assert_eq!(
                body_keys(&requests[4]),
                sorted_with(&VALIDATE_KEYS, &["appSecret"]),
                "{label}: activate"
            );
        }
    }
}

#[test]
fn the_app_version_is_sent_with_login_validate_renewal_and_activation() {
    for ttl_seconds in [None, Some(7_200)] {
        let requests = five_requests_with(
            Some(APP_SECRET),
            ttl_seconds,
            Some("  2.4.1-beta.2+build.7 "),
        );
        for index in [0, 1, 2, 4] {
            let request = &requests[index];
            assert_eq!(
                request.body["appVersion"], "2.4.1-beta.2+build.7",
                "{}",
                request.path
            );
            // The activation has never carried `ttlSeconds`.
            let extra: &[&str] = match ttl_seconds {
                Some(_) if index != 4 => &["appSecret", "appVersion", "ttlSeconds"],
                _ => &["appSecret", "appVersion"],
            };
            assert_eq!(
                body_keys(request),
                keys_at(index, &sorted_with(&VALIDATE_KEYS, extra)),
                "{}",
                request.path
            );
        }
        // A self-ban does not carry it.
        assert_eq!(
            body_keys(&requests[3]),
            sorted_with(&SELF_BAN_KEYS, &["appSecret"])
        );
    }
}

#[test]
fn a_blank_app_version_sends_no_field_and_a_check_in_never_carries_it() {
    for version in ["", "  \t"] {
        for request in five_requests_with(None, None, Some(version)) {
            assert!(
                !body_keys(&request).contains(&"appVersion"),
                "{}",
                request.path
            );
        }
    }
    let mut session = Session::start(None, |config| config.online_heartbeat = true);
    session.client = session.client.with_app_version("2.4.1");
    session.server.script(vec![Reply::success(3600)]);
    session.client.login(LICENSE_KEY).expect("login");
    assert_eq!(session.requests()[0].body["appVersion"], "2.4.1");
    let (keep_checking, requests) = session.tick(vec![Reply::success(3600)]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    assert_eq!(
        body_keys(&requests[0]),
        ["appId", "hwid", "nonce", "sessionToken"]
    );
}

/// The bodies as `post_json` serialises them (through `serde_json::Value`,
/// which orders the keys): with a secret, the text sent before the secret
/// became optional, key for key and in the same order; without, the same
/// text less the `appSecret` member.
#[test]
fn the_serialised_bodies_differ_only_in_the_app_secret_member() {
    let json = |body: &dyn Fn(Option<&'static str>) -> Value, secret| body(secret).to_string();

    let validate = |app_secret| {
        serde_json::to_value(ValidateRequest {
            app_id: "a",
            app_secret,
            license_key: "k",
            hwid: "h",
            nonce: "n",
            session_token: None,
            ttl_seconds: None,
            app_version: None,
            hwid_source: None,
            hwid_read: None,
            hwid_fallback_reason: None,
            hwid_fallback_address: None,
        })
        .expect("serialise")
    };
    assert_eq!(
        json(&validate, Some("s")),
        r#"{"appId":"a","appSecret":"s","hwid":"h","licenseKey":"k","nonce":"n"}"#
    );
    assert_eq!(
        json(&validate, None),
        r#"{"appId":"a","hwid":"h","licenseKey":"k","nonce":"n"}"#
    );

    // A renewal is the same body with the session token it renews.
    let renew = |app_secret| {
        serde_json::to_value(ValidateRequest {
            app_id: "a",
            app_secret,
            license_key: "k",
            hwid: "h",
            nonce: "n",
            session_token: Some("t"),
            ttl_seconds: None,
            app_version: None,
            hwid_source: None,
            hwid_read: None,
            hwid_fallback_reason: None,
            hwid_fallback_address: None,
        })
        .expect("serialise")
    };
    assert_eq!(
        json(&renew, Some("s")),
        r#"{"appId":"a","appSecret":"s","hwid":"h","licenseKey":"k","nonce":"n","sessionToken":"t"}"#
    );
    assert_eq!(
        json(&renew, None),
        r#"{"appId":"a","hwid":"h","licenseKey":"k","nonce":"n","sessionToken":"t"}"#
    );

    let activate = |app_secret| {
        serde_json::to_value(OfflineActivateRequest {
            app_id: "a",
            app_secret,
            license_key: "k",
            hwid: "h",
            nonce: "n",
            app_version: None,
            hwid_source: None,
            hwid_read: None,
            hwid_fallback_reason: None,
            hwid_fallback_address: None,
        })
        .expect("serialise")
    };
    assert_eq!(
        json(&activate, Some("s")),
        r#"{"appId":"a","appSecret":"s","hwid":"h","licenseKey":"k","nonce":"n"}"#
    );
    assert_eq!(
        json(&activate, None),
        r#"{"appId":"a","hwid":"h","licenseKey":"k","nonce":"n"}"#
    );

    let self_ban = |app_secret| {
        serde_json::to_value(SelfBanPreSessionRequest {
            app_id: "a",
            app_secret,
            license_key: "k",
            hwid: "h",
            nonce: "n",
            revoke_license: false,
            blacklist_hwid: true,
            blacklist_ip: false,
        })
        .expect("serialise")
    };
    assert_eq!(
        json(&self_ban, Some("s")),
        r#"{"appId":"a","appSecret":"s","blacklistHwid":true,"blacklistIp":false,"hwid":"h","licenseKey":"k","nonce":"n","revokeLicense":false}"#
    );
    assert_eq!(
        json(&self_ban, None),
        r#"{"appId":"a","blacklistHwid":true,"blacklistIp":false,"hwid":"h","licenseKey":"k","nonce":"n","revokeLicense":false}"#
    );

    // What decides between the two: empty or only whitespace is no secret.
    for (configured, field) in [
        ("", None),
        (" \t\r\n", None),
        ("s", Some("s")),
        (" s ", Some(" s ")),
    ] {
        let client = AuthForgeClient::new(AuthForgeConfig {
            app_secret: configured.into(),
            hwid_override: Some(HWID.into()),
            ..Default::default()
        });
        assert_eq!(client.inner.cfg.app_secret_field(), field, "{configured:?}");
    }
}

#[test]
fn app_secret_required_is_a_known_and_definitive_code() {
    assert_eq!(APP_SECRET_REQUIRED_MESSAGE, MESSAGE);
    assert!(DEFINITIVE_ERROR_CODES.contains(&CODE));
    assert!(!is_transient_error_code(CODE));

    let err = map_server_error(CODE);
    assert!(matches!(err, AuthForgeError::AppSecretRequired), "{err:?}");
    assert_eq!(err.code(), CODE);
    assert_eq!(err.to_string(), MESSAGE);
    assert!(err.is_fatal());
    assert!(!err.is_transient());
    // As `std::error::Error`, the same text.
    let boxed: Box<dyn std::error::Error> = Box::new(err);
    assert_eq!(boxed.to_string(), MESSAGE);

    // Its neighbours keep their own variants and bare text.
    assert_eq!(AuthForgeError::InvalidApp.to_string(), "invalid_app");
    assert_eq!(
        map_server_error("bad_request").to_string(),
        "bad_request",
        "what a backend from before the setting answers"
    );
}

#[test]
fn a_login_answered_app_secret_required_fails_after_one_request() {
    // 401 is what the server sends; a 200 with the same body reads the same.
    for status in [401, 200] {
        let session = Session::start(None, |_| {});
        session.server.script(vec![Reply::error(status, CODE)]);
        let err = session.client.login(LICENSE_KEY).expect_err("login");
        assert!(matches!(err, AuthForgeError::AppSecretRequired), "{err:?}");
        assert_eq!(err.code(), CODE);
        assert_eq!(err.to_string(), MESSAGE);
        assert!(err.is_fatal());

        // Exactly one request, without the secret: nothing was retried.
        let requests = session.requests();
        assert_eq!(paths(&requests), ["/auth/validate"]);
        assert_eq!(body_keys(&requests[0]), VALIDATE_KEYS);

        assert!(!session.client.is_authenticated());
        assert!(session.client.get_session_data().is_none());
        assert_eq!(session.token(), None);
        // No background check runs for a login that failed.
        assert!(!session.client.heartbeat_tick());
        assert!(session.server.take_requests().is_empty());
        // A failed login is reported through its return value only.
        assert!(session.take_failures().is_empty());
        assert!(session.take_messages().is_empty());
    }

    // The code is normalised like every other server code.
    let session = Session::start(None, |_| {});
    session.server.script(vec![Reply::Raw {
        status: 401,
        body: r#"{"status":"failed","error":" App_Secret_Required "}"#.to_string(),
    }]);
    let err = session.client.login(LICENSE_KEY).expect_err("login");
    assert!(matches!(err, AuthForgeError::AppSecretRequired), "{err:?}");
    assert_eq!(err.to_string(), MESSAGE);
    assert_eq!(session.requests().len(), 1);
}

#[test]
fn validate_license_reports_the_bare_code_and_the_message() {
    let session = Session::logged_in(None, |_| {});
    let token = session.token();
    session.server.script(vec![refused()]);
    let err = session
        .client
        .validate_license(LICENSE_KEY)
        .expect_err("validate_license");
    assert!(matches!(err, AuthForgeError::AppSecretRequired), "{err:?}");
    assert_eq!(err.code(), CODE);
    assert_eq!(err.to_string(), MESSAGE);
    let requests = session.requests();
    assert_eq!(paths(&requests), ["/auth/validate"]);
    assert_eq!(body_keys(&requests[0]), VALIDATE_KEYS);
    // `validate_license` never touches the session or a callback.
    assert!(session.client.is_authenticated());
    assert_eq!(session.token(), token);
    assert!(session.take_failures().is_empty());
    assert!(session.take_messages().is_empty());
}

#[test]
fn self_ban_before_a_session_and_offline_activation_fail_with_it() {
    let session = Session::start(None, |_| {});

    session.server.script(vec![refused()]);
    let err = session
        .client
        .self_ban(Some(LICENSE_KEY), None, false, true, false)
        .expect_err("self-ban");
    assert!(matches!(err, AuthForgeError::AppSecretRequired), "{err:?}");
    assert_eq!(err.code(), CODE);
    assert_eq!(err.to_string(), MESSAGE);
    let requests = session.requests();
    assert_eq!(paths(&requests), ["/auth/selfban"]);
    assert_eq!(body_keys(&requests[0]), SELF_BAN_KEYS);

    let path = std::env::temp_dir().join(format!(
        "authforge-app-secret-required-{}.authforge",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    session.server.script(vec![refused()]);
    let err = session
        .client
        .activate_offline(LICENSE_KEY, Some(&path))
        .expect_err("activate_offline");
    assert!(matches!(err, AuthForgeError::AppSecretRequired), "{err:?}");
    assert_eq!(err.code(), CODE);
    assert_eq!(err.to_string(), MESSAGE);
    assert!(err.is_fatal());
    let requests = session.requests();
    assert_eq!(paths(&requests), ["/auth/offline/activate"]);
    assert_eq!(body_keys(&requests[0]), VALIDATE_KEYS);
    assert!(!path.exists(), "a refused activation wrote a file");

    assert!(!session.client.is_authenticated());
    assert_eq!(session.client.get_session_kind(), None);
    assert!(session.take_failures().is_empty());
    assert!(session.take_messages().is_empty());
}

/// After a definitive failure: no session, and the next checks send and
/// report nothing.
fn assert_ended(session: &Session, label: &str) {
    assert!(!session.client.is_authenticated(), "{label}");
    assert_eq!(session.token(), None, "{label}");
    assert_eq!(session.client.get_session_kind(), None, "{label}");
    for _ in 0..2 {
        session.advance(60);
        let (keep_checking, requests) = session.tick(vec![]);
        assert!(!keep_checking, "{label}");
        assert!(requests.is_empty(), "{label}: {:?}", paths(&requests));
    }
    assert!(session.take_failures().is_empty(), "{label}");
    assert!(session.take_messages().is_empty(), "{label}");
}

#[test]
fn a_renewal_answered_app_secret_required_ends_the_session() {
    let failure = vec![(CODE.to_string(), MESSAGE.to_string())];

    // The default mode: the session has run out, so the check is a renewal.
    let session = Session::logged_in(None, |_| {});
    session.advance(3_600);
    let (keep_checking, requests) = session.tick(vec![refused()]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/renew"]);
    assert_eq!(
        body_keys(&requests[0]),
        sorted_with(&VALIDATE_KEYS, &RENEWAL_ONLY_KEYS)
    );
    assert_eq!(session.take_failures(), failure);
    // `on_heartbeat_failure` is set, so the legacy callback stays silent.
    assert!(session.take_messages().is_empty());
    assert_ended(&session, "default mode, session over");

    // The default mode, inside the lifetime: a refresh answered
    // `session_expired` renews, and the refused renewal is reported although
    // the session had time left (a transient one would not be).
    let session = Session::logged_in(None, |_| {});
    session.advance(2_880);
    let (keep_checking, requests) =
        session.tick(vec![Reply::error(401, "session_expired"), refused()]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat", "/auth/renew"]);
    assert_eq!(session.take_failures(), failure);
    assert_ended(&session, "default mode, refresh");

    // Online check-ins: the same, one check interval after login.
    let session = Session::logged_in(None, |config| config.online_heartbeat = true);
    session.advance(60);
    let (keep_checking, requests) =
        session.tick(vec![Reply::error(401, "session_expired"), refused()]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat", "/auth/renew"]);
    assert!(!requests[0]
        .body
        .as_object()
        .expect("body")
        .contains_key("appSecret"));
    assert_eq!(
        body_keys(&requests[1]),
        sorted_with(&VALIDATE_KEYS, &RENEWAL_ONLY_KEYS)
    );
    // The session the check-in before it showed.
    assert_eq!(
        requests[1].body["sessionToken"],
        requests[0].body["sessionToken"]
    );
    assert_eq!(session.take_failures(), failure);
    assert_ended(&session, "online check-ins");

    // A check-in never carries the secret, but the code is definitive
    // wherever it arrives: one request, no retry, no renewal.
    let session = Session::logged_in(None, |config| config.online_heartbeat = true);
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![refused()]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    assert_eq!(session.take_failures(), failure);
    assert_ended(&session, "check-in");
}

/// The legacy `on_failure` callback gets a background failure's `Display`
/// form, as for every other code: here the message, which starts with the
/// code.
#[test]
fn the_legacy_callback_receives_the_display_form() {
    let session = Session::logged_in(None, |config| config.on_heartbeat_failure = None);
    session.advance(3_600);
    let (keep_checking, requests) = session.tick(vec![refused()]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/renew"]);
    let messages = session.take_messages();
    assert_eq!(messages, [MESSAGE]);
    assert!(messages[0].starts_with("app_secret_required: "));
    assert!(session.take_failures().is_empty());
    assert_ended(&session, "legacy callback");
}

#[test]
fn the_other_argument_checks_stay_and_send_nothing() {
    type Configure = fn(&mut AuthForgeConfig);
    let cases: [(&str, Configure); 4] = [
        ("no app id", |config| config.app_id = String::new()),
        ("a blank app id", |config| config.app_id = "  ".into()),
        ("no public key", |config| config.public_key = String::new()),
        ("blank public keys", |config| {
            config.public_key = " ".into();
            config.public_keys = vec![String::new()];
        }),
    ];
    for app_secret in [None, Some(APP_SECRET)] {
        for (name, configure) in cases {
            let session = Session::start(app_secret, configure);
            let label = format!("{name}, secret {app_secret:?}");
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
                assert!(
                    matches!(err, AuthForgeError::InvalidApp),
                    "{label}: {err:?}"
                );
            }
            // The order: `login` and `validate_license` check the app first,
            // `activate_offline` the license key first.
            for err in [
                session.client.login("  ").expect_err("login"),
                session
                    .client
                    .validate_license("")
                    .expect_err("validate_license"),
            ] {
                assert!(
                    matches!(err, AuthForgeError::InvalidApp),
                    "{label}: {err:?}"
                );
            }
            let err = session
                .client
                .activate_offline(" ", None)
                .expect_err("activate_offline");
            assert!(
                matches!(err, AuthForgeError::InvalidKey),
                "{label}: {err:?}"
            );
            assert!(session.server.take_requests().is_empty(), "{label}");
        }

        // An empty license key is refused before any request, as before.
        let session = Session::start(app_secret, |_| {});
        for err in [
            session.client.login("").expect_err("login"),
            session
                .client
                .validate_license("   ")
                .expect_err("validate_license"),
            session
                .client
                .activate_offline("", None)
                .expect_err("activate_offline"),
        ] {
            assert!(matches!(err, AuthForgeError::InvalidKey), "{err:?}");
        }
        let err = session
            .client
            .self_ban(None, None, false, true, false)
            .expect_err("self-ban with no key and no session");
        assert_eq!(err.code(), "missing_license_key");
        assert!(session.server.take_requests().is_empty());
    }
}
