//! The update window (`updatesUntil` in a signed payload): what
//! `get_updates_until`, `validate_license_with_updates_until` and
//! `OfflineLicense::updates_until` report, and that nothing is decided from
//! the date. The cross-SDK vectors cover it once more: the `update_window`
//! scenario in `session_scenario_tests` and the `expectUpdatesUntil` cases
//! in `tests/offline_vectors.rs`.

use super::session_test_server::{test_client, FakeClocks, Issuer, Reply, ScriptedServer};
use super::*;
use ed25519_dalek::SigningKey;
use serde_json::json;

const APP_ID: &str = "update-window-test-app";
const APP_SECRET: &str = "update-window-test-secret";
const LICENSE_KEY: &str = "AF-UPDATE-WINDOW-TEST";
const HWID: &str = "update-window-test-hwid";
const WALL: i64 = 1_900_000_000;
const MONOTONIC: f64 = 1_000.0;

const WINDOW: &str = "2030-09-01T00:00:00.000Z";
const LATER_WINDOW: &str = "2031-09-01T00:00:00.000Z";
/// Long before `WALL`: a window that has ended.
const ENDED_WINDOW: &str = "2020-01-01T00:00:00.000Z";

fn no_warning(_: &str) {}

/// A success whose signed payload carries this `updatesUntil`.
fn success_with(updates_until: Value) -> Reply {
    Reply::SuccessWith {
        lifetime: 3600,
        fields: vec![("updatesUntil", updates_until)],
    }
}

/// Values of `updatesUntil` that are not a non-empty string: no window.
fn not_a_window() -> Vec<Value> {
    vec![
        json!(""),
        Value::Null,
        json!(1_803_340_800),
        json!(true),
        json!({ "date": WINDOW }),
        json!([WINDOW]),
    ]
}

/// A client with online check-ins and the server it talks to.
struct Session {
    client: AuthForgeClient,
    server: ScriptedServer,
    clocks: FakeClocks,
    failures: Arc<Mutex<Vec<String>>>,
}

impl Session {
    fn start() -> Self {
        let issuer = Issuer {
            signing_key: SigningKey::from_bytes(&[11u8; 32]),
            key_id: "update-window-test-key".to_string(),
            app_id: APP_ID.to_string(),
            license_key: LICENSE_KEY.to_string(),
        };
        let public_key = issuer.public_key();
        let server = ScriptedServer::start(issuer, WALL);
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&failures);
        let also_recorded = Arc::clone(&failures);
        let clocks = FakeClocks::new(WALL as f64, MONOTONIC);
        let client = test_client(
            AuthForgeConfig {
                app_id: APP_ID.into(),
                app_secret: APP_SECRET.into(),
                public_key,
                api_base_url: server.url.clone(),
                hwid_override: Some(HWID.into()),
                online_heartbeat: true,
                heartbeat_interval: 60,
                on_failure: Some(Box::new(move |message: &str| {
                    recorded.lock().expect("failures").push(message.to_string());
                })),
                on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
                    also_recorded
                        .lock()
                        .expect("failures")
                        .push(err.code().to_string());
                })),
                ..Default::default()
            },
            &clocks,
            no_warning,
        );
        Self {
            client,
            server,
            clocks,
            failures,
        }
    }

    /// One validate-only call answered with `reply`.
    fn validate(&self, reply: Reply) -> (LoginResult, Option<String>) {
        self.server.script(vec![reply]);
        let validated = self
            .client
            .validate_license_with_updates_until(LICENSE_KEY)
            .expect("validate");
        self.assert_one_request("/auth/validate");
        validated
    }

    fn login(&self, reply: Reply) {
        self.server.script(vec![reply]);
        self.client.login(LICENSE_KEY).expect("login");
        self.assert_one_request("/auth/validate");
    }

    /// The next online check-in, a minute later, answered with `reply`.
    fn check_in(&self, reply: Reply) {
        self.clocks.advance(60.0, 60.0);
        self.server.advance(60);
        self.server.script(vec![reply]);
        assert!(self.client.heartbeat_tick());
        self.assert_one_request("/auth/heartbeat");
    }

    fn assert_one_request(&self, path: &str) {
        assert_eq!(self.server.unused_replies(), 0, "replies left over");
        let requests = self.server.take_requests();
        let paths: Vec<&str> = requests.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, [path]);
        assert!(requests[0].scripted);
    }

    /// `updatesUntil` as the session data has it.
    fn session_data_updates_until(&self) -> Option<Value> {
        self.client
            .get_session_data()
            .and_then(|data| data.get("updatesUntil").cloned())
    }
}

#[test]
fn validate_license_and_login_report_updates_until_when_the_signed_payload_has_one_and_only_then() {
    let session = Session::start();
    let client = &session.client;
    assert_eq!(client.get_updates_until(), None);

    // No updatesUntil in the payload: no window.
    let (result, updates_until) = session.validate(Reply::success(3600));
    assert!(!result.session_token.is_empty());
    assert_eq!(updates_until, None);

    // With one: reported. A validate-only call starts no session, so the
    // client still reports none.
    let (_, updates_until) = session.validate(success_with(json!(WINDOW)));
    assert_eq!(updates_until.as_deref(), Some(WINDOW));
    assert!(!client.is_authenticated());
    assert_eq!(client.get_updates_until(), None);

    // `validate_license` itself is the same call without the date.
    session.server.script(vec![success_with(json!(WINDOW))]);
    assert!(client.validate_license(LICENSE_KEY).is_ok());
    session.assert_one_request("/auth/validate");

    // A window that has ended: the license validates and logs in like any
    // other, and the date is reported.
    let (_, updates_until) = session.validate(success_with(json!(ENDED_WINDOW)));
    assert_eq!(updates_until.as_deref(), Some(ENDED_WINDOW));
    session.login(success_with(json!(ENDED_WINDOW)));
    assert!(client.is_authenticated());
    assert_eq!(client.get_updates_until().as_deref(), Some(ENDED_WINDOW));
    assert_eq!(
        session.session_data_updates_until(),
        Some(json!(ENDED_WINDOW))
    );

    // A check-in with a later date replaces it.
    session.check_in(success_with(json!(LATER_WINDOW)));
    assert_eq!(client.get_updates_until().as_deref(), Some(LATER_WINDOW));

    // A check-in without one: the license has no window now. Still logged in.
    session.check_in(Reply::success(3600));
    assert_eq!(client.get_updates_until(), None);
    assert_eq!(session.session_data_updates_until(), None);
    assert!(client.is_authenticated());

    // Anything that is not a non-empty string is no window, and nothing
    // fails because of it.
    for value in not_a_window() {
        let (_, updates_until) = session.validate(success_with(value.clone()));
        assert_eq!(updates_until, None, "{value}");

        session.check_in(success_with(json!(WINDOW)));
        assert_eq!(client.get_updates_until().as_deref(), Some(WINDOW));
        session.check_in(success_with(value.clone()));
        assert_eq!(client.get_updates_until(), None, "{value}");
        assert!(client.is_authenticated(), "{value}");

        session.login(success_with(value.clone()));
        assert_eq!(client.get_updates_until(), None, "{value}");
        assert!(client.is_authenticated(), "{value}");
    }

    client.logout();
    assert_eq!(client.get_updates_until(), None);
    assert!(session.failures.lock().expect("failures").is_empty());
}

#[test]
fn an_offline_session_reports_the_files_update_window_also_one_that_has_ended() {
    let vectors: Value =
        serde_json::from_str(include_str!("../offline_license_vectors.json")).expect("vectors");
    let cases = vectors["cases"].as_array().expect("cases");
    for (name, expected) in [
        ("good_updates_until", Some("2027-03-01T00:00:00.000Z")),
        ("good_updates_until_ended", Some("2020-01-01T00:00:00.000Z")),
        ("good_updates_until_not_a_string", None),
        ("good_updates_until_empty", None),
        ("good_bound", None),
    ] {
        let case = cases
            .iter()
            .find(|case| case["name"] == name)
            .unwrap_or_else(|| panic!("case {name} missing"));
        let text = |key: &str| case[key].as_str().expect("a string").to_string();
        assert_eq!(
            case["expectUpdatesUntil"].as_str(),
            expected,
            "{name}: the vector's own expectation"
        );
        let now_ms = parse_iso8601_ms(&text("now")).expect("now");

        let failures = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded = Arc::clone(&failures);
        // The client's clock is the vector's `now`: the session of a file
        // that expires in 2027 is checked against it, whatever today is.
        let clocks = FakeClocks::new(now_ms as f64 / 1000.0, MONOTONIC);
        let client = test_client(
            AuthForgeConfig {
                app_id: text("appId"),
                public_key: text("publicKey"),
                hwid_override: Some(text("hwid")),
                // Any network call would hit a closed port and fail loudly.
                api_base_url: "http://127.0.0.1:9".to_string(),
                on_failure: Some(Box::new(move |message: &str| {
                    recorded.lock().expect("failures").push(message.to_string());
                })),
                ..Default::default()
            },
            &clocks,
            no_warning,
        );
        assert_eq!(client.get_updates_until(), None, "{name}: before login");

        // Verifying starts no session. `login_from_file` verifies with the
        // system clock, so the file is verified at the vector's `now` here
        // and handed to the step `login_from_file` takes next.
        let license = verify_license_file(
            &text("file"),
            &VerifyLicenseFileOptions {
                app_id: text("appId"),
                public_keys: vec![text("publicKey")],
                hwid: Some(text("hwid")),
                now_epoch_ms: Some(now_ms),
            },
        )
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(license.updates_until().as_deref(), expected, "{name}");
        assert_eq!(client.get_updates_until(), None, "{name}: after verifying");

        client.apply_offline_license(&license);
        assert!(client.is_authenticated(), "{name}");
        assert_eq!(client.get_session_kind(), Some(SessionKind::Offline));
        assert_eq!(client.get_updates_until().as_deref(), expected, "{name}");
        let held = client.get_offline_license().expect("the offline license");
        assert_eq!(held.updates_until().as_deref(), expected, "{name}");
        // No background check, so nothing replaces the file's value.
        assert!(!client.heartbeat_tick(), "{name}");
        assert_eq!(client.get_updates_until().as_deref(), expected, "{name}");

        client.logout();
        assert_eq!(client.get_updates_until(), None, "{name}: after logout");
        assert!(failures.lock().expect("failures").is_empty(), "{name}");
    }
}
