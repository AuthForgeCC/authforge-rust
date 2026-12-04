//! What the client sends and what it accepts back: the request nonce, the
//! SDK identification header, the binding of a signed `/auth/validate`
//! response to this device and license, and variables across check-ins.
//! In-crate so the tests can sign their own responses, read the request
//! headers and run a check-in directly.

use super::mock_http::{read_request, write_response};
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use std::collections::HashSet;
use std::net::TcpListener;

const HWID: &str = "wire-test-hwid";
const LICENSE_KEY: &str = "AF-WIRE-TEST-KEY";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn public_key() -> String {
    STANDARD.encode(signing_key().verifying_key().to_bytes())
}

struct Request {
    path: String,
    /// Header names lowercased, values trimmed.
    headers: Vec<(String, String)>,
    body: Value,
}

impl Request {
    fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

enum Reply {
    /// A success response: this payload plus the request's nonce, signed the
    /// way the server signs it.
    Signed(Value),
    Raw(u16, String),
}

/// Answers every request with what `respond` returns and records them.
struct SigningServer {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl SigningServer {
    fn start(respond: impl Fn(&Request) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    return;
                };
                let raw = read_request(&mut stream);
                let text = String::from_utf8_lossy(&raw).to_string();
                let (head, body_text) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let mut lines = head.lines();
                let path = lines
                    .next()
                    .and_then(|request_line| request_line.split(' ').nth(1))
                    .unwrap_or_default()
                    .to_string();
                let headers = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(name, value)| {
                        (name.trim().to_ascii_lowercase(), value.trim().to_string())
                    })
                    .collect();
                let request = Request {
                    path,
                    headers,
                    body: serde_json::from_str(body_text).unwrap_or(Value::Null),
                };
                let (status, body) = match respond(&request) {
                    Reply::Signed(payload) => (200, signed_body(payload, &request.body["nonce"])),
                    Reply::Raw(status, body) => (status, body),
                };
                // Recorded before the reply is written: once the client has
                // its answer, a test may read the requests at once.
                recorded.lock().expect("requests").push(request);
                write_response(&mut stream, status, &body);
            }
        });
        Self { url, requests }
    }

    fn take_requests(&self) -> Vec<Request> {
        std::mem::take(&mut *self.requests.lock().expect("requests"))
    }
}

fn signed_body(mut payload: Value, nonce: &Value) -> String {
    payload["nonce"] = nonce.clone();
    let payload_base64 = STANDARD.encode(payload.to_string());
    let signature = signing_key().sign(payload_base64.as_bytes());
    serde_json::json!({
        "status": "success",
        "payload": payload_base64,
        "signature": STANDARD.encode(signature.to_bytes()),
        "keyId": "wire-test-key"
    })
    .to_string()
}

/// The `/auth/validate` success payload as the server builds it: the
/// request's HWID and license key are echoed unchanged.
fn validate_payload(request: &Request) -> Value {
    serde_json::json!({
        "sessionToken": "session.validate.token",
        "timestamp": "2026-12-01T00:00:00.000Z",
        "expiresIn": epoch_now() + 3600,
        "requestId": "req-wire-test",
        "hwid": request.body["hwid"],
        "licenseKey": request.body["licenseKey"]
    })
}

/// The `/auth/heartbeat` success payload: no HWID, license key or variables.
fn heartbeat_payload() -> Value {
    serde_json::json!({
        "sessionToken": "session.heartbeat.token",
        "timestamp": "2026-12-01T00:01:00.000Z",
        "expiresIn": epoch_now() + 7200
    })
}

fn validate_server(tamper: impl Fn(&mut Value) + Send + 'static) -> SigningServer {
    SigningServer::start(move |request| {
        let mut payload = validate_payload(request);
        tamper(&mut payload);
        Reply::Signed(payload)
    })
}

fn client_for(url: &str, configure: impl FnOnce(&mut AuthForgeConfig)) -> AuthForgeClient {
    let mut config = AuthForgeConfig {
        app_id: "wire-test-app".into(),
        app_secret: "secret".into(),
        public_key: public_key(),
        api_base_url: url.into(),
        hwid_override: Some(HWID.into()),
        ..Default::default()
    };
    configure(&mut config);
    AuthForgeClient::new(config)
}

fn session_token(client: &AuthForgeClient) -> Option<String> {
    client
        .inner
        .state
        .lock()
        .expect("state")
        .session_token
        .clone()
}

fn remove_field(payload: &mut Value, field: &str) {
    payload
        .as_object_mut()
        .expect("payload object")
        .remove(field);
}

#[test]
fn nonces_are_random_and_keep_their_format() {
    let first = random_nonce().expect("nonce");
    let second = random_nonce().expect("nonce");
    assert_ne!(first, second);

    let mut seen = HashSet::new();
    for _ in 0..1000 {
        let nonce = random_nonce().expect("nonce");
        assert_eq!(nonce.len(), 32, "{nonce}");
        assert!(
            nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{nonce}"
        );
        assert!(seen.insert(nonce), "nonce repeated");
    }
}

#[test]
fn response_for_this_device_and_license_is_accepted() {
    let server = validate_server(|_| {});
    let client = client_for(&server.url, |_| {});
    let result = client.validate_license(LICENSE_KEY).expect("validate");
    assert_eq!(result.session_token, "session.validate.token");

    client.login(LICENSE_KEY).expect("login");
    assert!(client.is_authenticated());
    let session = client.get_session_data().expect("session data");
    assert_eq!(session["hwid"], HWID);
    assert_eq!(session["licenseKey"], LICENSE_KEY);
    server.take_requests();

    // Without an override, the machine's HWID is what is sent and compared.
    let client = client_for(&server.url, |config| config.hwid_override = None);
    assert_ne!(client.hwid(), HWID);
    client
        .validate_license(LICENSE_KEY)
        .expect("validate with the machine HWID");
    let requests = server.take_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].body["hwid"].as_str(), Some(client.hwid()));
}

fn assert_rejected(name: &str, tamper: impl Fn(&mut Value) + Send + 'static) {
    let server = validate_server(tamper);
    let client = client_for(&server.url, |_| {});
    for result in [
        client.validate_license(LICENSE_KEY),
        client.login(LICENSE_KEY),
    ] {
        let err = result.expect_err(name);
        assert!(
            matches!(err, AuthForgeError::SignatureMismatch),
            "{name}: {err:?}"
        );
        assert_eq!(err.code(), "signature_mismatch", "{name}");
        assert!(err.is_fatal(), "{name}");
    }
    assert!(!client.is_authenticated(), "{name}");
    assert!(client.get_session_data().is_none(), "{name}");
    assert_eq!(session_token(&client), None, "{name}");
    assert!(
        client
            .inner
            .heartbeat_handle
            .lock()
            .expect("handle")
            .is_none(),
        "{name}: background checks started"
    );
    // A rejected response is final: one request per call, no retry.
    assert_eq!(server.take_requests().len(), 2, "{name}");
}

#[test]
fn response_for_another_device_is_rejected() {
    // The comparison is exact: case and whitespace differences count.
    for hwid in ["another-device", "WIRE-TEST-HWID", "wire-test-hwid ", ""] {
        assert_rejected(hwid, move |payload| payload["hwid"] = hwid.into());
    }
}

#[test]
fn response_for_another_license_is_rejected() {
    for key in [
        "AF-ANOTHER-KEY",
        "af-wire-test-key",
        " AF-WIRE-TEST-KEY",
        "",
    ] {
        assert_rejected(key, move |payload| payload["licenseKey"] = key.into());
    }
}

#[test]
fn one_matching_field_does_not_excuse_the_other() {
    assert_rejected("hwid absent, other license", |payload| {
        remove_field(payload, "hwid");
        payload["licenseKey"] = "AF-ANOTHER-KEY".into();
    });
    assert_rejected("license absent, other device", |payload| {
        remove_field(payload, "licenseKey");
        payload["hwid"] = "another-device".into();
    });
}

#[test]
fn response_without_binding_fields_is_accepted() {
    type Tamper = fn(&mut Value);
    let cases: [(&str, Tamper); 4] = [
        ("neither field", |payload| {
            remove_field(payload, "hwid");
            remove_field(payload, "licenseKey");
        }),
        ("hwid only", |payload| remove_field(payload, "licenseKey")),
        ("licenseKey only", |payload| remove_field(payload, "hwid")),
        ("fields that are not strings", |payload| {
            payload["hwid"] = Value::Null;
            payload["licenseKey"] = 7.into();
        }),
    ];
    for (name, tamper) in cases {
        let server = validate_server(tamper);
        let client = client_for(&server.url, |_| {});
        let result = client
            .validate_license(LICENSE_KEY)
            .unwrap_or_else(|err| panic!("{name}: {err:?}"));
        assert_eq!(result.session_token, "session.validate.token", "{name}");
        client
            .login(LICENSE_KEY)
            .unwrap_or_else(|err| panic!("{name}: {err:?}"));
        assert!(client.is_authenticated(), "{name}");
    }
}

#[test]
fn variables_survive_an_online_check_in() {
    let server = SigningServer::start(|request| match request.path.as_str() {
        "/auth/validate" => {
            let mut payload = validate_payload(request);
            payload["appVariables"] = serde_json::json!({ "tier": "pro", "maxSeats": 5 });
            payload["licenseVariables"] = serde_json::json!({ "region": "us-east-1" });
            Reply::Signed(payload)
        }
        _ => Reply::Signed(heartbeat_payload()),
    });
    let client = client_for(&server.url, |config| config.online_heartbeat = true);
    let app_variables: HashMap<String, Value> = HashMap::from([
        ("tier".to_string(), "pro".into()),
        ("maxSeats".to_string(), 5.into()),
    ]);
    let license_variables: HashMap<String, Value> =
        HashMap::from([("region".to_string(), "us-east-1".into())]);

    let result = client.login(LICENSE_KEY).expect("login");
    assert_eq!(result.app_variables.as_ref(), Some(&app_variables));
    assert_eq!(result.license_variables.as_ref(), Some(&license_variables));
    assert_eq!(client.get_app_variables().as_ref(), Some(&app_variables));
    assert_eq!(
        client.get_license_variables().as_ref(),
        Some(&license_variables)
    );

    for check_in in 1..=2 {
        assert!(client.heartbeat_tick(), "check-in {check_in}");
        // The check-in was applied: the session now holds the refreshed token.
        assert_eq!(
            session_token(&client).as_deref(),
            Some("session.heartbeat.token"),
            "check-in {check_in}"
        );
        assert!(client.is_authenticated(), "check-in {check_in}");
        assert_eq!(
            client.get_app_variables().as_ref(),
            Some(&app_variables),
            "check-in {check_in}"
        );
        assert_eq!(
            client.get_license_variables().as_ref(),
            Some(&license_variables),
            "check-in {check_in}"
        );
    }

    let paths: Vec<String> = server
        .take_requests()
        .into_iter()
        .map(|request| request.path)
        .collect();
    assert_eq!(
        paths,
        ["/auth/validate", "/auth/heartbeat", "/auth/heartbeat"]
    );
}

#[test]
fn every_request_identifies_the_sdk() {
    let server = SigningServer::start(|request| match request.path.as_str() {
        "/auth/validate" => Reply::Signed(validate_payload(request)),
        "/auth/heartbeat" => Reply::Signed(heartbeat_payload()),
        "/auth/selfban" => Reply::Raw(200, r#"{"status":"ok"}"#.to_string()),
        _ => Reply::Raw(
            403,
            r#"{"status":"failed","error":"offline_activation_disabled"}"#.to_string(),
        ),
    });
    let client = client_for(&server.url, |config| config.online_heartbeat = true);

    client.validate_license(LICENSE_KEY).expect("validate");
    client.login(LICENSE_KEY).expect("login");
    assert!(client.heartbeat_tick());
    client
        .self_ban(None, None, false, true, false)
        .expect("self-ban with a session");
    client.logout();
    client
        .self_ban(Some(LICENSE_KEY), None, false, true, false)
        .expect("self-ban without a session");
    let err = client
        .activate_offline(LICENSE_KEY, None)
        .expect_err("activation refused");
    assert_eq!(err.code(), "offline_activation_disabled");

    let requests = server.take_requests();
    let paths: Vec<&str> = requests
        .iter()
        .map(|request| request.path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "/auth/validate",
            "/auth/validate",
            "/auth/heartbeat",
            "/auth/selfban",
            "/auth/selfban",
            "/auth/offline/activate"
        ]
    );
    let expected = format!("authforge-rust/{}", env!("CARGO_PKG_VERSION"));
    for request in &requests {
        assert_eq!(
            request.header_values("x-authforge-sdk"),
            vec![expected.as_str()],
            "{}",
            request.path
        );
    }
}

#[test]
fn retried_requests_identify_the_sdk_too() {
    fn no_sleep(_: Duration) {}

    let server = SigningServer::start(|_| {
        Reply::Raw(
            429,
            r#"{"status":"failed","error":"rate_limited"}"#.to_string(),
        )
    });
    let mut client = client_for(&server.url, |_| {});
    Arc::get_mut(&mut client.inner)
        .expect("unique client")
        .sleep = Some(no_sleep);

    let err = client
        .validate_license(LICENSE_KEY)
        .expect_err("rate limited");
    assert_eq!(err.code(), "rate_limited");
    let requests = server.take_requests();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_eq!(request.header_values("x-authforge-sdk").len(), 1);
    }
}

#[test]
fn a_check_in_for_another_device_or_license_ends_the_session() {
    type Tamper = fn(&mut Value);
    let cases: [(&str, Tamper, bool); 5] = [
        (
            "same device and license",
            |payload| {
                payload["hwid"] = HWID.into();
                payload["licenseKey"] = LICENSE_KEY.into();
            },
            true,
        ),
        ("neither field", |_| {}, true),
        (
            "another device",
            |payload| payload["hwid"] = "another-device".into(),
            false,
        ),
        (
            "another license",
            |payload| {
                payload["licenseKey"] = "AF-ANOTHER-KEY".into();
            },
            false,
        ),
        (
            "license key in another case",
            |payload| {
                payload["licenseKey"] = LICENSE_KEY.to_ascii_lowercase().into();
            },
            false,
        ),
    ];
    for (name, tamper, accepted) in cases {
        let server = SigningServer::start(move |request| match request.path.as_str() {
            "/auth/validate" => Reply::Signed(validate_payload(request)),
            _ => {
                let mut payload = heartbeat_payload();
                tamper(&mut payload);
                Reply::Signed(payload)
            }
        });
        let failures = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&failures);
        let client = client_for(&server.url, |config| {
            config.online_heartbeat = true;
            config.on_heartbeat_failure = Some(Box::new(move |err: &AuthForgeError| {
                recorded
                    .lock()
                    .expect("failures")
                    .push(err.code().to_string());
            }));
        });
        client.login(LICENSE_KEY).expect("login");
        assert_eq!(client.heartbeat_tick(), accepted, "{name}");
        assert_eq!(client.is_authenticated(), accepted, "{name}");
        let failures = failures.lock().expect("failures").clone();
        if accepted {
            assert!(failures.is_empty(), "{name}: {failures:?}");
            assert_eq!(
                session_token(&client).as_deref(),
                Some("session.heartbeat.token")
            );
        } else {
            assert_eq!(failures, ["signature_mismatch"], "{name}");
            assert_eq!(session_token(&client), None, "{name}");
        }
    }
}
