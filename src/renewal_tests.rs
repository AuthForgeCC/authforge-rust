//! Session renewal (`auto_renew`, on by default) and the session clocks:
//! what one background check sends and reports in each mode, the lifetime
//! measured from the signed payload with two local clocks, and
//! `is_authenticated` as a pure query. The cross-SDK scenarios in
//! `session_scenario_tests` cover the main paths once more.

use super::session_test_server::{
    iso, test_client, FakeClocks, Issuer, Reply, Request, ScriptedServer,
};
use super::*;
use ed25519_dalek::SigningKey;
use std::cell::RefCell;
use std::sync::mpsc;

const APP_ID: &str = "renewal-test-app";
const APP_SECRET: &str = "renewal-test-secret";
const LICENSE_KEY: &str = "AF-RENEWAL-TEST";
const HWID: &str = "renewal-test-hwid";
const WALL: i64 = 1_900_000_000;
const MONOTONIC: f64 = 1_000.0;

thread_local! {
    static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn record_warning(message: &str) {
    WARNINGS.with(|warnings| warnings.borrow_mut().push(message.to_string()));
}

fn take_warnings() -> Vec<String> {
    WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()))
}

fn issuer() -> Issuer {
    Issuer {
        signing_key: SigningKey::from_bytes(&[9u8; 32]),
        key_id: "renewal-test-key".to_string(),
        app_id: APP_ID.to_string(),
        license_key: LICENSE_KEY.to_string(),
    }
}

fn variables(name: &str, value: &str) -> Option<Value> {
    Some(serde_json::json!({ name: value }))
}

fn map(name: &str, value: &str) -> Option<HashMap<String, Value>> {
    Some(HashMap::from([(name.to_string(), Value::from(value))]))
}

/// A client and the server it talks to, with clocks the test moves.
struct Session {
    client: AuthForgeClient,
    server: ScriptedServer,
    clocks: FakeClocks,
    failures: Arc<Mutex<Vec<String>>>,
}

impl Session {
    fn start(configure: impl FnOnce(&mut AuthForgeConfig)) -> Self {
        let issuer = issuer();
        let public_key = issuer.public_key();
        let server = ScriptedServer::start(issuer, WALL);
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&failures);
        let mut config = AuthForgeConfig {
            app_id: APP_ID.into(),
            app_secret: APP_SECRET.into(),
            public_key,
            api_base_url: server.url.clone(),
            hwid_override: Some(HWID.into()),
            heartbeat_interval: 60,
            on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
                recorded
                    .lock()
                    .expect("failures")
                    .push(err.code().to_string());
            })),
            ..Default::default()
        };
        configure(&mut config);
        let clocks = FakeClocks::new(WALL as f64, MONOTONIC);
        let client = test_client(config, &clocks, record_warning);
        Self {
            client,
            server,
            clocks,
            failures,
        }
    }

    /// Logged in with a session of `lifetime` seconds that carries the app
    /// variable `tier: pro` and the license variable `seat: alpha`.
    fn logged_in(lifetime: i64, configure: impl FnOnce(&mut AuthForgeConfig)) -> Self {
        let session = Self::start(configure);
        session.server.script(vec![Reply::Success {
            lifetime,
            app_variables: variables("tier", "pro"),
            license_variables: variables("seat", "alpha"),
        }]);
        session.client.login(LICENSE_KEY).expect("login");
        session.server.take_requests();
        session
    }

    /// Moves the SDK's two clocks and the server's clock by `seconds`.
    fn advance(&self, seconds: i64) {
        self.clocks.advance(seconds as f64, seconds as f64);
        self.server.advance(seconds);
    }

    /// One background check answered with `replies`, all of which it must use.
    fn tick(&self, replies: Vec<Reply>) -> (bool, Vec<Request>) {
        self.server.script(replies);
        let keep_checking = self.client.heartbeat_tick();
        assert_eq!(self.server.unused_replies(), 0, "replies left over");
        let requests = self.server.take_requests();
        assert!(
            requests.iter().all(|request| request.scripted),
            "unscripted request"
        );
        (keep_checking, requests)
    }

    /// A check that sends nothing.
    fn assert_silent_tick(&self, keep_checking: bool) {
        let (keep, requests) = self.tick(vec![]);
        assert_eq!(keep, keep_checking);
        assert!(requests.is_empty(), "{:?}", paths(&requests));
    }

    fn take_failures(&self) -> Vec<String> {
        std::mem::take(&mut *self.failures.lock().expect("failures"))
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

fn payload(fields: Value) -> SignedPayload {
    let mut payload = serde_json::json!({
        "sessionToken": "token",
        "expiresIn": 1_900_003_600u64,
        "nonce": "nonce-0001"
    });
    for (name, value) in fields.as_object().expect("fields") {
        payload[name] = value.clone();
    }
    serde_json::from_value(payload).expect("payload")
}

#[test]
fn the_lifetime_is_measured_from_the_signed_timestamp() {
    // The server's clock, not the local one, so a local clock that is off
    // by a constant amount changes nothing.
    for wall_now in [0.0, 1_900_000_000.0, 1_900_007_200.0] {
        let signed = payload(serde_json::json!({ "timestamp": "2030-03-17T17:46:40.000Z" }));
        assert_eq!(session_lifetime(&signed, wall_now), 3600.0);
        let numeric = payload(serde_json::json!({ "timestamp": 1_900_000_000u64 }));
        assert_eq!(session_lifetime(&numeric, wall_now), 3600.0);
    }
    // Without a usable timestamp, from the local wall clock.
    let missing = payload(serde_json::json!({}));
    assert_eq!(session_lifetime(&missing, 1_900_001_000.0), 2600.0);
    let unusable = payload(serde_json::json!({ "timestamp": "yesterday" }));
    assert_eq!(session_lifetime(&unusable, 1_900_001_000.0), 2600.0);
    // Never past the license's own expiry.
    let cases = [
        (Value::from("2030-03-17T18:16:40.000Z"), 1800.0),
        (Value::from("2031-01-01T00:00:00.000Z"), 3600.0),
        (Value::Null, 3600.0),
        (Value::from("not a time"), 3600.0),
    ];
    for (license_expires_at, lifetime) in cases {
        let signed = payload(serde_json::json!({
            "timestamp": "2030-03-17T17:46:40.000Z",
            "licenseExpiresAt": license_expires_at
        }));
        assert_eq!(
            session_lifetime(&signed, 0.0),
            lifetime,
            "{license_expires_at}"
        );
    }
}

#[test]
fn an_interval_of_half_the_ttl_or_more_warns_once_at_construction() {
    let warning = |interval: u64, ttl: u64| {
        format!("AuthForge: heartbeatInterval {interval}s is at least half the session TTL {ttl}s; sessions may lapse between background checks")
    };
    assert_eq!(
        interval_warning(43_200, None),
        Some(warning(43_200, 86_400))
    );
    assert_eq!(interval_warning(43_199, None), None);
    // The TTL the server will grant: the request clamped to 1h..7d.
    assert_eq!(
        interval_warning(1_800, Some(100)),
        Some(warning(1_800, 3_600))
    );
    assert_eq!(interval_warning(1_799, Some(100)), None);
    assert_eq!(
        interval_warning(302_400, Some(10_000_000)),
        Some(warning(302_400, 604_800))
    );
    assert_eq!(
        interval_warning(5_000, Some(7_200)),
        Some(warning(5_000, 7_200))
    );

    take_warnings();
    for online_heartbeat in [false, true] {
        AuthForgeClient::with_warn(
            AuthForgeConfig {
                online_heartbeat,
                heartbeat_interval: 43_200,
                ..Default::default()
            },
            record_warning,
        );
        assert_eq!(take_warnings(), vec![warning(43_200, 86_400)]);
    }
    for heartbeat_interval in [0, 900, 43_199] {
        AuthForgeClient::with_warn(
            AuthForgeConfig {
                heartbeat_interval,
                ..Default::default()
            },
            record_warning,
        );
        assert!(take_warnings().is_empty(), "{heartbeat_interval}");
    }
}

#[test]
fn renewal_is_on_by_default() {
    assert!(AuthForgeConfig::default().auto_renew);
}

#[test]
fn a_session_with_no_time_left_is_refused_at_login() {
    for lifetime in [0, -60] {
        let session = Session::start(|_| {});
        session.server.script(vec![Reply::success(lifetime)]);
        let err = session.client.login(LICENSE_KEY).expect_err("login");
        assert!(matches!(err, AuthForgeError::SessionExpired), "{err:?}");
        assert_eq!(err.code(), "session_expired");
        assert!(!session.client.is_authenticated());
        assert!(session.client.get_session_data().is_none());
        assert_eq!(session.token(), None);

        session.server.script(vec![Reply::success(lifetime)]);
        let err = session
            .client
            .validate_license(LICENSE_KEY)
            .expect_err("validate");
        assert!(matches!(err, AuthForgeError::SessionExpired), "{err:?}");
    }
}

#[test]
fn is_authenticated_reads_both_clocks_and_changes_nothing() {
    // The clock set back a day does not stretch the session.
    let session = Session::logged_in(3600, |_| {});
    session.clocks.advance(-86_400.0, 3_599.0);
    assert!(session.client.is_authenticated());
    session.clocks.advance(0.0, 1.0);
    assert!(!session.client.is_authenticated());
    // A pure query: the session is still stored, nothing was sent or reported.
    assert!(session.token().is_some());
    assert!(session.server.take_requests().is_empty());
    assert!(session.take_failures().is_empty());

    // A sleep the monotonic clock missed still counts.
    let session = Session::logged_in(3600, |_| {});
    session.clocks.advance(3_599.0, 0.0);
    assert!(session.client.is_authenticated());
    session.clocks.advance(1.0, 0.0);
    assert!(!session.client.is_authenticated());

    // A local clock two hours ahead of the server's does not shorten it.
    let session = Session::start(|_| {});
    session.clocks.advance(7_200.0, 0.0);
    session.server.script(vec![Reply::success(3600)]);
    session.client.login(LICENSE_KEY).expect("login");
    session.clocks.advance(3_599.0, 3_599.0);
    assert!(session.client.is_authenticated());
    session.clocks.advance(1.0, 1.0);
    assert!(!session.client.is_authenticated());
}

#[test]
fn an_offline_file_is_authenticated_until_its_expiry() {
    let session = Session::start(|_| {});
    for (expires_at, authenticated_later) in [(Some(iso(WALL + 100)), false), (None, true)] {
        let license = OfflineLicense {
            app_id: APP_ID.to_string(),
            license_key: LICENSE_KEY.to_string(),
            jti: "jti".to_string(),
            key_id: "kid".to_string(),
            issued_at: iso(WALL - 100),
            expires_at,
            hwid_policy: OfflineHwidPolicy::Any,
            label: None,
            license_expires_at: None,
            license_variables: None,
            app_variables: None,
            payload: Value::Null,
            payload_base64: String::new(),
            signature_base64: String::new(),
        };
        session.client.apply_offline_license(&license);
        assert!(session.client.is_authenticated());
        session.clocks.advance(99.0, 0.0);
        assert!(session.client.is_authenticated());
        session.clocks.advance(1.0, 0.0);
        assert_eq!(session.client.is_authenticated(), authenticated_later);
        // Never a request or a callback: an offline session has no background check.
        assert!(!session.client.heartbeat_tick());
        assert!(session.take_failures().is_empty());
        session.clocks.advance(-100.0, 0.0);
    }
    assert!(session.server.take_requests().is_empty());
}

#[test]
fn the_default_mode_checks_in_once_near_the_end() {
    // A fifth of the lifetime: 720 s of 3600.
    let session = Session::logged_in(3600, |_| {});
    let login_token = session.token();
    session.advance(2_879);
    session.assert_silent_tick(true);
    session.advance(1);
    let (keep_checking, requests) = session.tick(vec![Reply::success(3600)]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    assert_eq!(
        requests[0].body["sessionToken"].as_str(),
        login_token.as_deref()
    );
    assert_eq!(requests[0].last_token, login_token);
    assert!(session.take_failures().is_empty());
    assert!(session.client.is_authenticated());
    assert_ne!(session.token(), login_token);
    // The check-in carried no variables: the login's are kept.
    assert_eq!(session.client.get_app_variables(), map("tier", "pro"));
    assert_eq!(session.client.get_license_variables(), map("seat", "alpha"));
    // The refreshed session is not due again until its own last fifth.
    session.advance(2_879);
    session.assert_silent_tick(true);

    // Two check-in intervals, when that is more: 1800 s with 900 s checks.
    let session = Session::logged_in(3600, |config| config.heartbeat_interval = 900);
    session.advance(1_799);
    session.assert_silent_tick(true);
    session.advance(1);
    let (_, requests) = session.tick(vec![Reply::success(3600)]);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
}

#[test]
fn a_failed_refresh_is_retried_quietly_and_a_definitive_one_ends_the_session() {
    for transient in [
        vec![Reply::error(500, "system_error")],
        vec![Reply::error(429, "no_credits")],
        vec![Reply::Drop, Reply::Drop],
        vec![Reply::Raw {
            status: 502,
            body: "Bad Gateway".to_string(),
        }],
    ] {
        let session = Session::logged_in(3600, |_| {});
        let login_token = session.token();
        session.advance(2_880);
        let attempts = transient.len();
        let (keep_checking, requests) = session.tick(transient);
        assert!(keep_checking);
        assert_eq!(requests.len(), attempts);
        assert!(
            session.take_failures().is_empty(),
            "a refresh failure is not reported"
        );
        assert!(session.client.is_authenticated());
        assert_eq!(session.token(), login_token);
        // The next check tries again.
        session.advance(60);
        let (_, requests) = session.tick(vec![Reply::success(3600)]);
        assert_eq!(paths(&requests), ["/auth/heartbeat"]);
        assert_ne!(session.token(), login_token);
    }

    for (status, code) in [(410, "revoked"), (403, "hwid_mismatch"), (403, "blocked")] {
        let session = Session::logged_in(3600, |_| {});
        session.advance(2_880);
        let (keep_checking, requests) = session.tick(vec![Reply::error(status, code)]);
        assert!(!keep_checking);
        assert_eq!(paths(&requests), ["/auth/heartbeat"]);
        assert_eq!(session.take_failures(), [code]);
        assert!(!session.client.is_authenticated());
        assert_eq!(session.token(), None);
        // Nothing is checked after the session ended.
        session.advance(60);
        session.assert_silent_tick(false);
        assert!(session.take_failures().is_empty());
    }
}

#[test]
fn a_refresh_answered_session_expired_renews() {
    let session = Session::logged_in(3600, |_| {});
    session.advance(2_880);
    let (keep_checking, requests) = session.tick(vec![
        Reply::error(401, "session_expired"),
        Reply::Success {
            lifetime: 3600,
            app_variables: variables("tier", "team"),
            license_variables: None,
        },
    ]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat", "/auth/renew"]);
    assert!(session.take_failures().is_empty());
    assert!(session.client.is_authenticated());
    assert_eq!(session.token(), session.server.last_token());
    // A renewal replaces both variable maps; one it does not carry is gone.
    assert_eq!(session.client.get_app_variables(), map("tier", "team"));
    assert_eq!(session.client.get_license_variables(), None);

    // A transient renewal failure while the session lasts is not reported.
    let session = Session::logged_in(3600, |_| {});
    let login_token = session.token();
    session.advance(2_880);
    let (keep_checking, requests) = session.tick(vec![
        Reply::error(401, "session_expired"),
        Reply::error(500, "system_error"),
    ]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat", "/auth/renew"]);
    assert!(session.take_failures().is_empty());
    assert!(session.client.is_authenticated());
    assert_eq!(session.token(), login_token);
}

#[test]
fn the_default_mode_renews_a_session_that_has_run_out() {
    for ttl_seconds in [None, Some(7_200)] {
        let session = Session::logged_in(3600, |config| config.session_ttl_seconds = ttl_seconds);
        let login_token = session.token();
        assert!(login_token.is_some());
        session.advance(3_600);
        assert!(!session.client.is_authenticated());
        let (keep_checking, requests) = session.tick(vec![Reply::Success {
            lifetime: 3600,
            app_variables: None,
            license_variables: variables("seat", "beta"),
        }]);
        assert!(keep_checking);
        assert_eq!(paths(&requests), ["/auth/renew"]);
        let body = requests[0].body.as_object().expect("body");
        assert_eq!(body["appId"], APP_ID);
        assert_eq!(body["appSecret"], APP_SECRET);
        assert_eq!(body["licenseKey"], LICENSE_KEY);
        assert_eq!(body["hwid"], HWID);
        assert!(body["nonce"].as_str().is_some_and(|nonce| nonce.len() >= 8));
        // The session being renewed, although its lifetime has run out.
        assert_eq!(
            body.get("sessionToken").and_then(Value::as_str),
            login_token.as_deref()
        );
        assert_eq!(requests[0].last_token, login_token);
        let mut keys: Vec<&str> = body.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut wanted = vec![
            "appId",
            "appSecret",
            "hwid",
            // The whole HWID report of a client with an override.
            "hwidSource",
            "licenseKey",
            "nonce",
            "sessionToken",
        ];
        if ttl_seconds.is_some() {
            wanted.push("ttlSeconds");
        }
        assert_eq!(keys, wanted);
        assert_eq!(body.get("ttlSeconds").and_then(Value::as_u64), ttl_seconds);
        assert!(session.take_failures().is_empty());
        assert!(session.client.is_authenticated());
        assert_eq!(session.token(), session.server.last_token());
        assert_eq!(session.client.get_app_variables(), None);
        assert_eq!(session.client.get_license_variables(), map("seat", "beta"));
    }
}

#[test]
fn a_renewal_that_fails_after_the_session_ran_out_ends_it() {
    let not_found = || Reply::Raw {
        status: 404,
        body: "Not Found".to_string(),
    };
    // A server without the route answers 404: transient, so the session ends
    // as it did before renewal existed.
    for (replies, code) in [
        (vec![not_found()], "session_expired"),
        (vec![Reply::error(500, "system_error")], "session_expired"),
        (vec![Reply::Drop, Reply::Drop], "session_expired"),
        (vec![Reply::error(403, "hwid_mismatch")], "hwid_mismatch"),
        (vec![Reply::error(410, "revoked")], "revoked"),
    ] {
        let session = Session::logged_in(3600, |_| {});
        session.advance(3_700);
        let (keep_checking, requests) = session.tick(replies);
        assert!(!keep_checking, "{code}");
        assert!(
            paths(&requests).iter().all(|path| *path == "/auth/renew"),
            "{code}"
        );
        assert_eq!(session.take_failures(), [code]);
        assert!(!session.client.is_authenticated(), "{code}");
        assert_eq!(session.token(), None, "{code}");
    }
}

#[test]
fn online_check_ins_renew_instead_of_ending_on_session_expired() {
    let session = Session::logged_in(3600, |config| config.online_heartbeat = true);
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![
        Reply::error(401, "session_expired"),
        Reply::success(3600),
    ]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat", "/auth/renew"]);
    assert!(session.take_failures().is_empty());
    assert_eq!(session.token(), session.server.last_token());

    // A transient renewal failure is reported while the session lasts.
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![
        Reply::error(401, "session_expired"),
        Reply::error(500, "system_error"),
    ]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat", "/auth/renew"]);
    assert_eq!(session.take_failures(), ["system_error"]);
    assert!(session.client.is_authenticated());

    // A transient check-in failure inside the lifetime: reported, no renewal.
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![Reply::error(500, "system_error")]);
    assert!(keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    assert_eq!(session.take_failures(), ["system_error"]);

    // Once the lifetime is over, a transient check-in failure renews...
    session.advance(3_600);
    let (keep_checking, requests) =
        session.tick(vec![Reply::Drop, Reply::Drop, Reply::success(3600)]);
    assert!(keep_checking);
    assert_eq!(
        paths(&requests),
        ["/auth/heartbeat", "/auth/heartbeat", "/auth/renew"]
    );
    assert!(session.take_failures().is_empty());
    assert!(session.client.is_authenticated());

    // ...and a renewal that fails too ends the session with session_expired.
    session.advance(3_600);
    let (keep_checking, requests) =
        session.tick(vec![Reply::Drop, Reply::Drop, Reply::Drop, Reply::Drop]);
    assert!(!keep_checking);
    assert_eq!(
        paths(&requests),
        [
            "/auth/heartbeat",
            "/auth/heartbeat",
            "/auth/renew",
            "/auth/renew"
        ]
    );
    assert_eq!(session.take_failures(), ["session_expired"]);
    assert!(!session.client.is_authenticated());
}

#[test]
fn without_auto_renew_nothing_is_renewed() {
    // Online check-ins: session_expired ends the session, as in 2.0.1.
    let session = Session::logged_in(3600, |config| {
        config.online_heartbeat = true;
        config.auto_renew = false;
    });
    session.advance(60);
    let (keep_checking, requests) = session.tick(vec![Reply::error(401, "session_expired")]);
    assert!(!keep_checking);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    assert_eq!(session.take_failures(), ["session_expired"]);

    // The default mode: no request at all; session_expired once the lifetime ran out.
    let session = Session::logged_in(3600, |config| config.auto_renew = false);
    session.advance(3_599);
    session.assert_silent_tick(true);
    assert!(session.take_failures().is_empty());
    session.advance(1);
    session.assert_silent_tick(false);
    assert_eq!(session.take_failures(), ["session_expired"]);
    assert!(!session.client.is_authenticated());
}

#[test]
fn a_check_in_keeps_the_variables_it_does_not_resend() {
    let session = Session::logged_in(3600, |config| config.online_heartbeat = true);
    session.advance(60);
    let (_, requests) = session.tick(vec![Reply::Success {
        lifetime: 3600,
        app_variables: variables("tier", "team"),
        license_variables: None,
    }]);
    assert_eq!(paths(&requests), ["/auth/heartbeat"]);
    assert_eq!(session.client.get_app_variables(), map("tier", "team"));
    assert_eq!(session.client.get_license_variables(), map("seat", "alpha"));
}

#[test]
fn a_renewal_in_flight_cannot_touch_a_replaced_session() {
    for relogin in [false, true] {
        let session = Session::logged_in(3600, |_| {});
        session.advance(3_600);
        let (reached_tx, reached_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        session.server.script(vec![Reply::Gated {
            reached: reached_tx,
            release: release_rx,
            reply: Box::new(Reply::Success {
                lifetime: 3600,
                app_variables: variables("tier", "late"),
                license_variables: None,
            }),
        }]);
        let ticker = session.client.clone();
        let tick = thread::spawn(move || ticker.heartbeat_tick());
        reached_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("renewal in flight");
        session.client.logout();
        if relogin {
            session.server.script(vec![Reply::success(3600)]);
            session.client.login(LICENSE_KEY).expect("login again");
        }
        let login_token = session.token();
        release_tx.send(()).expect("release");
        assert!(!tick.join().expect("tick thread"));

        assert!(session.take_failures().is_empty());
        assert_eq!(session.client.is_authenticated(), relogin);
        assert_eq!(session.token(), login_token);
        assert_eq!(session.client.get_app_variables(), None);
    }
}

#[test]
fn every_attempt_carries_a_fresh_nonce() {
    // A lost response or a rate limit: the retry has a nonce of its own, and
    // the answer is checked against the nonce of the attempt that got it.
    let retried = [
        Reply::Drop,
        Reply::error(429, "rate_limited"),
        Reply::Raw {
            status: 429,
            body: r#"{"status":"failed"}"#.to_string(),
        },
    ];
    for first in retried {
        let session = Session::start(|_| {});
        session.server.script(vec![first, Reply::success(3600)]);
        session.client.login(LICENSE_KEY).expect("login");
        let requests = session.server.take_requests();
        assert_eq!(paths(&requests), ["/auth/validate", "/auth/validate"]);
        assert_ne!(requests[0].body["nonce"], requests[1].body["nonce"]);
    }
    // Any other HTTP answer is final: no second attempt.
    let final_answers = [
        Reply::Raw {
            status: 502,
            body: "Bad Gateway".to_string(),
        },
        Reply::error(500, "system_error"),
        Reply::error(429, "no_credits"),
    ];
    for answer in final_answers {
        let session = Session::start(|_| {});
        session.server.script(vec![answer]);
        session.client.login(LICENSE_KEY).expect_err("login");
        assert_eq!(session.server.take_requests().len(), 1);
    }
}
