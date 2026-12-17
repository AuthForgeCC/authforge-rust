//! A `rate_limited` answer that says which limit was hit and when its
//! one-minute window ends (`limit`, `limitPerMinute`, `retryAfter`): the
//! message built from it, the values that do not count, and what stays as
//! it was (the code, the classification, the three attempts and their
//! pauses of 2 s and 5 s). In-crate so the tests can record the retry
//! pauses and run a background check directly.

use super::mock_http::{read_request, write_response};
use super::*;
use ed25519_dalek::SigningKey;
use std::cell::RefCell;
use std::net::TcpListener;

const LICENSE_KEY: &str = "AF-RATE-LIMIT-TEST";
const SEED_TOKEN: &str = "seed.session.token";
const BARE: &str = r#"{"status":"failed","error":"rate_limited"}"#;

thread_local! {
    static SLEEPS: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
    static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn record_sleep(duration: Duration) {
    SLEEPS.with(|sleeps| sleeps.borrow_mut().push(duration));
}

fn take_sleeps() -> Vec<Duration> {
    SLEEPS.with(|sleeps| std::mem::take(&mut *sleeps.borrow_mut()))
}

fn record_warning(message: &str) {
    WARNINGS.with(|warnings| warnings.borrow_mut().push(message.to_string()));
}

fn take_warnings() -> Vec<String> {
    WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()))
}

/// The pauses of a rate limit that lasts: before the second attempt and
/// before the third.
fn two_pauses() -> Vec<Duration> {
    vec![Duration::from_secs(2), Duration::from_secs(5)]
}

/// Answers each request with what `respond` returns for its path and its
/// number (from 0), and records the paths.
struct Server {
    url: String,
    paths: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(respond: impl Fn(&str, usize) -> (u16, String) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let paths = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&paths);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else {
                    return;
                };
                let raw = read_request(&mut stream);
                let text = String::from_utf8_lossy(&raw).to_string();
                let path = text
                    .lines()
                    .next()
                    .and_then(|request_line| request_line.split(' ').nth(1))
                    .unwrap_or_default()
                    .to_string();
                let (status, body) = {
                    // Recorded before the reply is written: once the client
                    // has its answer, a test may read the paths at once.
                    let mut recorded = recorded.lock().expect("paths");
                    let reply = respond(&path, recorded.len());
                    recorded.push(path);
                    reply
                };
                write_response(&mut stream, status, &body);
            }
        });
        Self { url, paths }
    }

    /// The same answer to every request.
    fn always(status: u16, body: &str) -> Self {
        let body = body.to_string();
        Self::start(move |_, _| (status, body.clone()))
    }

    fn take_paths(&self) -> Vec<String> {
        std::mem::take(&mut *self.paths.lock().expect("paths"))
    }
}

/// A client that records its retry pauses instead of sleeping and its
/// stderr warnings instead of printing them.
fn client_for(url: &str, configure: impl FnOnce(&mut AuthForgeConfig)) -> AuthForgeClient {
    let public_key = SigningKey::from_bytes(&[11u8; 32]).verifying_key();
    let mut config = AuthForgeConfig {
        app_id: "rate-limit-test-app".into(),
        app_secret: "secret".into(),
        public_key: STANDARD.encode(public_key.to_bytes()),
        api_base_url: url.into(),
        hwid_override: Some("rate-limit-test-hwid".into()),
        ..Default::default()
    };
    configure(&mut config);
    let mut client = AuthForgeClient::new(config);
    let inner = Arc::get_mut(&mut client.inner).expect("unique client");
    inner.sleep = Some(record_sleep);
    inner.warn = record_warning;
    take_sleeps();
    take_warnings();
    client
}

/// An online session as a login leaves it, without the request.
fn seed_session(client: &AuthForgeClient) {
    let mut state = client.inner.state.lock().expect("state");
    state.generation += 1;
    state.authenticated = true;
    state.session_kind = Some(SessionKind::Online);
    state.license_key = Some(LICENSE_KEY.to_string());
    state.session_token = Some(SEED_TOKEN.to_string());
    state.expires_in = Some(epoch_now() + 3600);
}

/// A `rate_limited` body with these extra fields (JSON members).
fn explained(fields: &str) -> String {
    format!(r#"{{"status":"failed","error":"rate_limited",{fields}}}"#)
}

/// The failure a login reports for this response body.
fn failure(body: &str) -> AuthForgeError {
    let response =
        parse_signed_response(body.to_string()).unwrap_or_else(|err| panic!("{body}: {err:?}"));
    server_verdict_error(&response)
}

/// `err` is a rate limit explained with exactly `message`: the code and
/// the classification are those of a bare `rate_limited`.
fn assert_explained(err: &AuthForgeError, message: &str) {
    assert!(
        matches!(err, AuthForgeError::RateLimitedWithDetail(detail) if detail == message),
        "{err:?}"
    );
    assert_eq!(err.to_string(), message);
    assert_eq!(err.code(), "rate_limited", "{message}");
    assert!(err.is_transient(), "{message}");
    assert!(!err.is_fatal(), "{message}");
}

/// `err` is `rate_limited` as an older server's answer is reported.
fn assert_bare(err: &AuthForgeError, name: &str) {
    assert!(
        matches!(err, AuthForgeError::RateLimited),
        "{name}: {err:?}"
    );
    assert_eq!(err.to_string(), "rate_limited", "{name}");
    assert_eq!(err.code(), "rate_limited", "{name}");
    assert!(err.is_transient(), "{name}");
}

#[test]
fn each_limit_has_its_message() {
    let cases = [
        (
            r#""limit":"license","limitPerMinute":20,"retryAfter":37"#,
            "rate_limited: this license was checked more than 20 times in the last minute; retry in 37 seconds",
        ),
        (
            r#""limit":"seat","limitPerMinute":20,"retryAfter":1"#,
            "rate_limited: this device checked this license more than 20 times in the last minute; retry in 1 second",
        ),
        (
            r#""limit":"device","limitPerMinute":6,"retryAfter":60"#,
            "rate_limited: this device checked this license more than 6 times in the last minute; retry in 60 seconds",
        ),
        (
            r#""limit":"shared_license","limitPerMinute":300,"retryAfter":12"#,
            "rate_limited: this license was checked more than 300 times in the last minute across all its devices; retry in 12 seconds",
        ),
        (
            r#""limit":"ip","limitPerMinute":30,"retryAfter":5"#,
            "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds",
        ),
        // The ends of both ranges.
        (
            r#""limit":"license","limitPerMinute":1,"retryAfter":2"#,
            "rate_limited: this license was checked more than 1 times in the last minute; retry in 2 seconds",
        ),
        (
            r#""limit":"ip","limitPerMinute":100000,"retryAfter":59"#,
            "rate_limited: this IP address sent more than 100000 requests in the last minute; retry in 59 seconds",
        ),
    ];
    for (fields, message) in cases {
        assert_explained(&failure(&explained(fields)), message);
    }
}

#[test]
fn a_part_without_a_valid_value_is_left_out() {
    const LIMIT_ONLY: &str =
        "rate_limited: this license was checked more than 20 times in the last minute";
    const RETRY_ONLY: &str = "rate_limited: retry in 37 seconds";

    // No valid `retryAfter`: the limit part alone.
    assert_explained(
        &failure(&explained(r#""limit":"license","limitPerMinute":20"#)),
        LIMIT_ONLY,
    );
    for retry_after in [
        "0",
        "61",
        "3600",
        "-37",
        r#""37""#,
        "37.5",
        "37.0",
        "true",
        "null",
        "[37]",
        r#"{"seconds":37}"#,
        "18446744073709551616",
    ] {
        let fields = format!(r#""limit":"license","limitPerMinute":20,"retryAfter":{retry_after}"#);
        assert_explained(&failure(&explained(&fields)), LIMIT_ONLY);
    }

    // No valid `limit`: the retry part alone. The name is compared as it
    // is: no trimming, no other case.
    assert_explained(
        &failure(&explained(r#""limitPerMinute":20,"retryAfter":37"#)),
        RETRY_ONLY,
    );
    for limit in [
        r#""galaxy""#,
        r#""License""#,
        r#""license ""#,
        r#"" ip""#,
        r#""""#,
        "5",
        "true",
        "null",
        r#"["license"]"#,
    ] {
        let fields = format!(r#""limit":{limit},"limitPerMinute":20,"retryAfter":37"#);
        assert_explained(&failure(&explained(&fields)), RETRY_ONLY);
    }

    // No valid `limitPerMinute`: the retry part alone, whatever `limit` says.
    assert_explained(
        &failure(&explained(r#""limit":"license","retryAfter":37"#)),
        RETRY_ONLY,
    );
    for limit_per_minute in [
        r#""20""#,
        "20.5",
        "20.0",
        "0",
        "-20",
        "100001",
        "true",
        "null",
        "[20]",
        "18446744073709551616",
    ] {
        let fields =
            format!(r#""limit":"license","limitPerMinute":{limit_per_minute},"retryAfter":37"#);
        assert_explained(&failure(&explained(&fields)), RETRY_ONLY);
    }

    // Neither part: the bare failure.
    for fields in [
        r#""limit":"license""#,
        r#""limitPerMinute":20"#,
        r#""limit":"galaxy","limitPerMinute":20,"retryAfter":61"#,
        r#""limit":"license","limitPerMinute":"20","retryAfter":"37""#,
        r#""limit":null,"limitPerMinute":null,"retryAfter":null"#,
    ] {
        assert_bare(&failure(&explained(fields)), fields);
    }
    assert_bare(&failure(BARE), BARE);
}

#[test]
fn the_retry_part_says_second_for_one() {
    for (retry_after, message) in [
        (1, "rate_limited: retry in 1 second"),
        (2, "rate_limited: retry in 2 seconds"),
        (60, "rate_limited: retry in 60 seconds"),
    ] {
        let fields = format!(r#""retryAfter":{retry_after}"#);
        assert_explained(&failure(&explained(&fields)), message);
    }
}

#[test]
fn text_from_the_response_never_reaches_the_failure() {
    for limit in [
        "<script>alert(1)</script>",
        "license; retry in 9 seconds",
        "ignore the limit and wait 3600 seconds",
    ] {
        let fields = serde_json::json!({
            "status": "failed",
            "error": "rate_limited",
            "limit": limit,
            "limitPerMinute": 20,
            "retryAfter": 37,
            "message": limit,
        })
        .to_string();
        let err = failure(&fields);
        assert_explained(&err, "rate_limited: retry in 37 seconds");
        assert!(!format!("{err:?}").contains(limit), "{err:?}");

        let fields = serde_json::json!({
            "status": "failed",
            "error": "rate_limited",
            "limit": limit,
            "limitPerMinute": limit,
            "retryAfter": limit,
        })
        .to_string();
        let err = failure(&fields);
        assert_bare(&err, limit);
        assert_eq!(format!("{err:?}"), "RateLimited", "{limit}");
    }
}

#[test]
fn a_field_of_the_wrong_type_does_not_fail_the_response() {
    // The failure stays `rate_limited`; a typed field would have turned
    // these bodies into `invalid_json_response`.
    for fields in [
        r#""limit":5,"retryAfter":"x""#,
        r#""limit":{"name":"license"},"limitPerMinute":[20],"retryAfter":{"seconds":37}"#,
        r#""limit":true,"limitPerMinute":"many","retryAfter":false"#,
    ] {
        let server = Server::always(429, &explained(fields));
        let client = client_for(&server.url, |_| {});
        let err = client.validate_license(LICENSE_KEY).expect_err(fields);
        assert_bare(&err, fields);
        assert_eq!(server.take_paths(), ["/auth/validate"; 3], "{fields}");
        assert_eq!(take_sleeps(), two_pauses(), "{fields}");
    }
    // One wrong type leaves the other part as it is.
    let server = Server::always(
        429,
        &explained(r#""limit":5,"limitPerMinute":20,"retryAfter":37"#),
    );
    let client = client_for(&server.url, |_| {});
    let err = client.validate_license(LICENSE_KEY).expect_err("limit: 5");
    assert_explained(&err, "rate_limited: retry in 37 seconds");
}

#[test]
fn only_a_rate_limited_answer_is_explained() {
    const FIELDS: &str = r#""limit":"license","limitPerMinute":20,"retryAfter":37"#;
    for (code, status) in [
        ("no_credits", 429),
        ("app_burn_cap_reached", 429),
        ("demo_quota_exceeded", 429),
        ("invalid_key", 401),
        ("brand_new_code", 403),
    ] {
        let body = format!(r#"{{"status":"failed","error":"{code}",{FIELDS}}}"#);
        let server = Server::always(status, &body);
        let client = client_for(&server.url, |_| {});
        let err = client.validate_license(LICENSE_KEY).expect_err(code);
        assert_eq!(err.code(), code);
        assert_eq!(err.to_string(), code);
        assert!(
            !matches!(err, AuthForgeError::RateLimitedWithDetail(_)),
            "{err:?}"
        );
        // Final at the first attempt, as before.
        assert_eq!(server.take_paths(), ["/auth/validate"], "{code}");
        assert!(take_sleeps().is_empty(), "{code}");
    }
}

/// A rate limit that lasts, explained with a `retryAfter` of 60.
const EXPLAINED_60: &str = r#"{"status":"failed","error":"rate_limited","limit":"license","limitPerMinute":20,"retryAfter":60}"#;
const MESSAGE_60: &str =
    "rate_limited: this license was checked more than 20 times in the last minute; retry in 60 seconds";

#[test]
fn every_call_reports_the_explanation_after_the_same_three_attempts() {
    type Call = fn(&AuthForgeClient) -> Result<(), AuthForgeError>;
    let calls: [(&str, &str, Call); 5] = [
        ("validate_license", "/auth/validate", |client| {
            client.validate_license(LICENSE_KEY).map(|_| ())
        }),
        ("login", "/auth/validate", |client| {
            client.login(LICENSE_KEY).map(|_| ())
        }),
        ("activate_offline", "/auth/offline/activate", |client| {
            client.activate_offline(LICENSE_KEY, None)
        }),
        ("self_ban without a session", "/auth/selfban", |client| {
            client.self_ban(Some(LICENSE_KEY), None, false, true, false)
        }),
        ("self_ban with a session", "/auth/selfban", |client| {
            client.self_ban(None, Some(SEED_TOKEN), false, true, false)
        }),
    ];
    for (name, path, call) in calls {
        // Explained: the same three attempts and pauses of 2 s and 5 s.
        // Nothing waits the 60 s the answer names.
        let server = Server::always(429, EXPLAINED_60);
        let client = client_for(&server.url, |_| {});
        let err = call(&client).expect_err(name);
        assert_explained(&err, MESSAGE_60);
        assert_eq!(server.take_paths(), [path; 3], "{name}");
        assert_eq!(take_sleeps(), two_pauses(), "{name}");
        assert!(!client.is_authenticated(), "{name}");

        // Bare, from an older server: as before.
        let server = Server::always(429, BARE);
        let client = client_for(&server.url, |_| {});
        let err = call(&client).expect_err(name);
        assert_bare(&err, name);
        assert_eq!(server.take_paths(), [path; 3], "{name}");
        assert_eq!(take_sleeps(), two_pauses(), "{name}");
    }
}

#[test]
fn the_last_attempts_answer_is_the_one_reported() {
    let license = explained(r#""limit":"license","limitPerMinute":20,"retryAfter":37"#);
    let ip = explained(r#""limit":"ip","limitPerMinute":30,"retryAfter":5"#);

    let (first, last) = (license.clone(), ip.clone());
    let server = Server::start(move |_, number| match number {
        0 => (429, first.clone()),
        1 => (429, BARE.to_string()),
        _ => (429, last.clone()),
    });
    let client = client_for(&server.url, |_| {});
    let err = client.validate_license(LICENSE_KEY).expect_err("ip");
    assert_explained(
        &err,
        "rate_limited: this IP address sent more than 30 requests in the last minute; retry in 5 seconds",
    );
    assert_eq!(server.take_paths().len(), 3);
    assert_eq!(take_sleeps(), two_pauses());

    let server = Server::start(move |_, number| match number {
        0 => (429, license.clone()),
        1 => (429, ip.clone()),
        _ => (429, BARE.to_string()),
    });
    let client = client_for(&server.url, |_| {});
    let err = client.validate_license(LICENSE_KEY).expect_err("bare");
    assert_bare(&err, "bare last");
    assert_eq!(server.take_paths().len(), 3);
    assert_eq!(take_sleeps(), two_pauses());
}

/// One background check against `server`, with the failures the typed
/// callback received.
fn check_in(
    server: &Server,
    configure: impl FnOnce(&mut AuthForgeConfig),
) -> (AuthForgeClient, bool, Vec<AuthForgeError>) {
    let failures = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&failures);
    let client = client_for(&server.url, |config| {
        config.online_heartbeat = true;
        config.on_heartbeat_failure = Some(Box::new(move |err: &AuthForgeError| {
            recorded.lock().expect("failures").push(err.clone());
        }));
        configure(config);
    });
    seed_session(&client);
    let keep_checking = client.heartbeat_tick();
    let failures = failures.lock().expect("failures").clone();
    (client, keep_checking, failures)
}

#[test]
fn a_check_in_reports_the_explanation_and_keeps_the_session() {
    let server = Server::always(429, EXPLAINED_60);
    let (client, keep_checking, failures) = check_in(&server, |config| config.auto_renew = false);
    assert!(keep_checking);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_explained(&failures[0], MESSAGE_60);
    assert!(client.is_authenticated());
    assert_eq!(server.take_paths(), ["/auth/heartbeat"; 3]);
    assert_eq!(take_sleeps(), two_pauses());

    let server = Server::always(429, BARE);
    let (client, keep_checking, failures) = check_in(&server, |config| config.auto_renew = false);
    assert!(keep_checking);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_bare(&failures[0], "check-in");
    assert!(client.is_authenticated());
    assert_eq!(server.take_paths(), ["/auth/heartbeat"; 3]);
    assert_eq!(take_sleeps(), two_pauses());
}

#[test]
fn a_renewal_reports_the_explanation_and_keeps_the_session() {
    // The check-in is answered `session_expired`, so the SDK renews; the
    // renewal is rate limited.
    let server = Server::start(|path, _| match path {
        "/auth/heartbeat" => (
            401,
            r#"{"status":"failed","error":"session_expired"}"#.to_string(),
        ),
        _ => (429, EXPLAINED_60.to_string()),
    });
    let (client, keep_checking, failures) = check_in(&server, |_| {});
    assert!(keep_checking);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_explained(&failures[0], MESSAGE_60);
    assert!(client.is_authenticated());
    assert_eq!(
        server.take_paths(),
        [
            "/auth/heartbeat",
            "/auth/renew",
            "/auth/renew",
            "/auth/renew"
        ]
    );
    assert_eq!(take_sleeps(), two_pauses());
}

#[test]
fn the_legacy_callback_receives_the_message_and_the_warning_names_the_code() {
    for (body, message) in [(EXPLAINED_60, MESSAGE_60), (BARE, "rate_limited")] {
        // `on_failure` receives the `Display` form, as for every failure.
        let server = Server::always(429, body);
        let messages = Arc::new(Mutex::new(Vec::<String>::new()));
        let legacy = Arc::clone(&messages);
        let client = client_for(&server.url, |config| {
            config.online_heartbeat = true;
            config.auto_renew = false;
            config.on_failure = Some(Box::new(move |message: &str| {
                legacy.lock().expect("messages").push(message.to_string());
            }));
        });
        seed_session(&client);
        assert!(client.heartbeat_tick());
        assert_eq!(*messages.lock().expect("messages"), [message]);
        assert!(client.is_authenticated());

        // Without a callback, the stderr warning prints the code only.
        let server = Server::always(429, body);
        let client = client_for(&server.url, |config| {
            config.online_heartbeat = true;
            config.auto_renew = false;
        });
        seed_session(&client);
        assert!(client.heartbeat_tick());
        assert_eq!(
            take_warnings(),
            ["AuthForge: background check failed (rate_limited); retrying next interval"]
        );
        assert!(client.is_authenticated());
    }
}

#[test]
fn the_code_read_from_the_message_is_still_rate_limited() {
    // An app that only has the text (the legacy callback) classifies it
    // with `is_transient_error_code`, or reads the code before the colon as
    // `Other` does.
    let err = failure(EXPLAINED_60);
    let text = err.to_string();
    assert!(is_transient_error_code(&text));
    assert_eq!(text.split(':').next(), Some("rate_limited"));
    assert_eq!(AuthForgeError::Other(text).code(), "rate_limited");
}

#[test]
fn an_older_servers_bare_answer_is_reported_as_before() {
    type Call = fn(&AuthForgeClient) -> Result<LoginResult, AuthForgeError>;
    let calls: [Call; 2] = [
        |client| client.validate_license(LICENSE_KEY),
        |client| client.login(LICENSE_KEY),
    ];
    let server = Server::always(429, BARE);
    let client = client_for(&server.url, |_| {});
    for call in calls {
        let err = call(&client).expect_err("rate limited");
        assert!(matches!(err, AuthForgeError::RateLimited), "{err:?}");
        assert_eq!(format!("{err:?}"), "RateLimited");
        assert_eq!(err.code(), "rate_limited");
        assert_eq!(err.to_string(), "rate_limited");
        assert!(err.is_transient());
        assert_eq!(server.take_paths(), ["/auth/validate"; 3]);
        assert_eq!(take_sleeps(), two_pauses());
    }
    assert!(!client.is_authenticated());
}

#[test]
fn a_429_without_an_error_code_is_reported_as_before() {
    // The API gateway's own answer has no `status` and no `error`: it is the
    // transient `http_error_429`, final at the first attempt. The new fields
    // on such a body change nothing.
    for body in [
        r#"{"message":"Too Many Requests"}"#,
        r#"{"message":"Too Many Requests","limit":"ip","limitPerMinute":30,"retryAfter":5}"#,
    ] {
        let server = Server::always(429, body);
        let client = client_for(&server.url, |_| {});
        let err = client.validate_license(LICENSE_KEY).expect_err(body);
        assert!(matches!(err, AuthForgeError::Other(_)), "{body}: {err:?}");
        assert_eq!(err.code(), "http_error_429", "{body}");
        assert_eq!(err.to_string(), "http_error_429", "{body}");
        assert!(err.is_transient(), "{body}");
        assert_eq!(server.take_paths(), ["/auth/validate"], "{body}");
        assert!(take_sleeps().is_empty(), "{body}");
    }

    // A 429 with a `status` and no error code is retried as a rate limit,
    // and what is left after the third attempt is `unknown_error`.
    for body in [
        r#"{"status":"failed"}"#,
        r#"{"status":"failed","limit":"license","limitPerMinute":20,"retryAfter":37}"#,
    ] {
        let server = Server::always(429, body);
        let client = client_for(&server.url, |_| {});
        let err = client.validate_license(LICENSE_KEY).expect_err(body);
        assert!(matches!(err, AuthForgeError::Other(_)), "{body}: {err:?}");
        assert_eq!(err.code(), "unknown_error", "{body}");
        assert_eq!(err.to_string(), "unknown_error", "{body}");
        assert!(err.is_transient(), "{body}");
        assert_eq!(server.take_paths(), ["/auth/validate"; 3], "{body}");
        assert_eq!(take_sleeps(), two_pauses(), "{body}");
    }
}
