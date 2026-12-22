//! FIX-10 (AuthForge issue #221): a refusal the server signed is never a
//! session, whatever the unsigned status beside it says.

use super::session_test_server::{test_client, FakeClocks, Issuer, Reply, ScriptedServer};
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::SigningKey;

const APP_ID: &str = "refusal-test-app";
const LICENSE_KEY: &str = "AF-REFUSAL-TEST";
const WALL: i64 = 1_900_000_000;

fn ignore_warning(_: &str) {}

struct Session {
    client: AuthForgeClient,
    server: ScriptedServer,
    failures: Arc<Mutex<Vec<String>>>,
}

fn session(license_key: &str, hwid: &str, online_heartbeat: bool) -> Session {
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
    let config = AuthForgeConfig {
        app_id: APP_ID.into(),
        app_secret: "refusal-test-secret".into(),
        public_key,
        api_base_url: server.url.clone(),
        hwid_override: Some(hwid.into()),
        heartbeat_interval: 60,
        online_heartbeat,
        on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
            assert!(err.is_transient(), "{err:?}");
            recorded
                .lock()
                .expect("failures")
                .push(err.code().to_string());
        })),
        ..Default::default()
    };
    let clocks = FakeClocks::new(WALL as f64, 1_000.0);
    Session {
        client: test_client(config, &clocks, ignore_warning),
        server,
        failures,
    }
}

/// The refusal with its unsigned status changed to success, with or without
/// the unsigned error code beside it.
fn as_success(keep_error: bool) -> Reply {
    let mut unsigned: Vec<(&'static str, Value)> = vec![("status", "success".into())];
    if keep_error {
        unsigned.push(("error", "app_disabled".into()));
    }
    Reply::Refusal {
        license_key: None,
        unsigned,
    }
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
        assert_eq!(
            *session.failures.lock().expect("failures"),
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
