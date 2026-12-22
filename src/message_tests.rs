//! The messages of the app's owner and the minimum version: the shared
//! vectors (`app_messages_vectors.json`), and what `with_on_message`,
//! `with_message_state_path` and the getters do.

use super::session_test_server::{iso, test_client, FakeClocks, Issuer, Reply, ScriptedServer};
use super::*;
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;
use std::{env, fs};

const LICENSE_KEY: &str = "AF-MESSAGES-TEST";
const VECTOR_KEY: &str = "TEST-KEY0-0000-0001";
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

/// What `get_app_messages` returns, in the shape of the shared vectors.
fn as_sent(messages: &[AppMessage]) -> Value {
    messages
        .iter()
        .map(|message| {
            let mut sent = json!({
                "id": message.id,
                "title": message.title,
                "body": message.body,
                "severity": message.severity,
            });
            if let Some(link) = &message.link {
                sent["link"] = json!(link);
            }
            if message.show_once {
                sent["showOnce"] = json!(true);
            }
            if let Some(ends_at) = &message.ends_at {
                sent["endsAt"] = json!(ends_at);
            }
            sent
        })
        .collect()
}

fn ids(messages: &[AppMessage]) -> Vec<&str> {
    messages.iter().map(|message| message.id.as_str()).collect()
}

/// A folder of its own for a test's message state file, removed at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("authforge-messages-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp folder");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../app_messages_vectors.json")).expect("vectors")
}

fn vector_case<'a>(vectors: &'a Value, id: &str) -> &'a Value {
    vectors["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|case| case["id"] == id)
        .expect("case")
}

/// A session with the shared vectors' app, answered with recorded answers.
struct VectorSession {
    client: AuthForgeClient,
    server: ScriptedServer,
    clocks: FakeClocks,
    now: i64,
    received: Arc<Mutex<Vec<String>>>,
}

impl VectorSession {
    fn start(vectors: &Value) -> Self {
        TEST_NONCE.with(|nonce| {
            *nonce.borrow_mut() = Some("0123456789abcdeffedcba9876543210".to_string());
        });
        let now = seconds(&vectors["serverNow"]);
        let server = ScriptedServer::start(issuer(), now);
        let clocks = FakeClocks::new(now as f64, 1_000.0);
        let received = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&received);
        let client = test_client(
            AuthForgeConfig {
                app_id: "test-app".into(),
                public_key: vectors["publicKey"].as_str().expect("key").into(),
                api_base_url: server.url.clone(),
                hwid_override: Some("testhwid".into()),
                online_heartbeat: true,
                ..Default::default()
            },
            &clocks,
            record_warning,
        )
        .with_message_state_path("")
        .with_on_message(move |message| {
            recorded.lock().expect("received").push(message.id.clone());
        });
        Self {
            client,
            server,
            clocks,
            now,
            received,
        }
    }

    fn script(&self, case: &Value) {
        self.server.script(vec![Reply::Raw {
            status: 200,
            body: case["response"].to_string(),
        }]);
    }
}

fn seconds(time: &Value) -> i64 {
    parse_iso8601_ms(time.as_str().expect("time")).expect("ISO 8601") / 1000
}

#[test]
fn message_vectors() {
    let vectors = vectors();
    let cases = vectors["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 10);
    let login = vector_case(&vectors, "validate_with_messages_and_versions");
    for case in cases {
        let id = case["id"].as_str().expect("id");
        let session = VectorSession::start(&vectors);
        let client = &session.client;
        let accepted = match case["surface"].as_str() {
            Some("offline-file") => client
                .login_from_file(case["file"].as_str().expect("file"))
                .is_ok(),
            Some("check-in") => {
                session.script(login);
                client.login(VECTOR_KEY).expect("login");
                assert_eq!(client.get_app_messages().len(), 2, "{id}");
                session.script(case);
                client.heartbeat_tick() && client.is_authenticated()
            }
            _ => {
                session.script(case);
                client.login(VECTOR_KEY).is_ok()
            }
        };
        assert_eq!(accepted, case["shouldVerify"] == true, "{id}");
        if !accepted {
            assert!(client.get_app_messages().is_empty(), "{id}");
            assert!(session.received.lock().expect("received").is_empty());
            assert_eq!(client.get_min_app_version(), None, "{id}");
            continue;
        }
        if !case["clientNow"].is_null() {
            let passed = (seconds(&case["clientNow"]) - session.now) as f64;
            session.clocks.advance(passed, passed);
        }
        let expect = &case["expect"];
        let source = if case["surface"] == "check-in" {
            login
        } else {
            case
        };
        assert_eq!(
            *session.received.lock().expect("received"),
            sent_ids(&source["expect"]),
            "{id}"
        );
        let current: Vec<&Value> = expect["appMessages"]
            .as_array()
            .expect("messages")
            .iter()
            .filter(|message| match expect["currentIds"].as_array() {
                Some(ids) => ids.contains(&message["id"]),
                None => true,
            })
            .collect();
        assert_eq!(as_sent(&client.get_app_messages()), json!(current), "{id}");
        assert_eq!(
            json!(client.get_min_app_version()),
            expect["minAppVersion"],
            "{id}"
        );
        assert_eq!(
            json!(client.get_latest_app_version()),
            expect["latestAppVersion"],
            "{id}"
        );
    }
}

/// The ids of a case's messages.
fn sent_ids(expect: &Value) -> Vec<String> {
    let messages = expect["appMessages"].as_array().expect("messages");
    messages
        .iter()
        .map(|message| message["id"].as_str().expect("id").to_string())
        .collect()
}

#[test]
fn messages_of_an_activated_file_are_delivered() {
    let vectors = vectors();
    let case = vector_case(&vectors, "offline_file_with_messages");
    let session = VectorSession::start(&vectors);
    session.server.script(vec![Reply::Raw {
        status: 201,
        body: json!({ "status": "success", "file": case["file"] }).to_string(),
    }]);
    session
        .client
        .activate_offline(VECTOR_KEY, None)
        .expect("activation");
    assert_eq!(
        *session.received.lock().expect("received"),
        sent_ids(&case["expect"])
    );
}

#[test]
fn version_vectors_and_the_update_required_flag() {
    let vectors = vectors();
    let versions = &vectors["versions"];
    let list = |name: &str| versions[name].as_array().expect("list").clone();
    let numbers =
        |version: &Value| super::messages::version_numbers(version.as_str().expect("text"));
    for version in list("valid") {
        assert!(numbers(&version).is_some(), "{version}");
    }
    for version in list("invalid")
        .iter()
        .chain([&json!("2.4\n"), &json!("+2.4")])
    {
        assert_eq!(numbers(version), None, "{version}");
    }
    for row in list("compare") {
        let order = numbers(&row[0])
            .expect("left")
            .cmp(&numbers(&row[1]).expect("right"));
        assert_eq!(json!(order as i8), row[2], "{row}");
    }
    // The case's latest version is 2.4.0.
    let available = json!([true, true, true, false, true, false, null, null]);
    for (index, row) in list("updateRequiredAtMin_2_1_0").iter().enumerate() {
        let session = VectorSession::start(&vectors);
        let client = session
            .client
            .clone()
            .with_app_version(format!(" {} ", row[0].as_str().expect("version")));
        assert_eq!(client.is_update_required(), None);
        assert_eq!(client.is_update_available(), None);
        session.script(vector_case(&vectors, "validate_with_messages_and_versions"));
        client.login(VECTOR_KEY).expect("login");
        assert_eq!(json!(client.is_update_required()), row[1], "{row}");
        assert_eq!(
            json!(client.is_update_available()),
            available[index],
            "{row}"
        );
        // Only reported: the session goes on.
        assert!(client.is_authenticated());
    }
}

fn once(id: &str) -> Value {
    json!({ "id": id, "title": "Once", "body": "b", "severity": "warning", "showOnce": true })
}

fn each() -> Value {
    json!({ "id": "msg_2", "title": "Each start", "body": "", "severity": "info" })
}

fn issuer() -> Issuer {
    Issuer {
        signing_key: SigningKey::from_bytes(&[13u8; 32]),
        key_id: "messages-test-key".to_string(),
        app_id: "messages-test-app".to_string(),
        license_key: LICENSE_KEY.to_string(),
    }
}

/// An app and its server. [`Self::start`] makes a client as a start of the
/// app does; `received` collects the ids every one of them is handed.
struct App {
    server: ScriptedServer,
    clocks: FakeClocks,
    state_path: Option<PathBuf>,
    received: Arc<Mutex<Vec<String>>>,
}

impl App {
    fn new(state_path: Option<PathBuf>) -> Self {
        take_warnings();
        Self {
            server: ScriptedServer::start(issuer(), WALL),
            clocks: FakeClocks::new(WALL as f64, 1_000.0),
            state_path,
            received: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn start(&self) -> AuthForgeClient {
        let client = test_client(
            AuthForgeConfig {
                app_id: "messages-test-app".into(),
                public_key: issuer().public_key(),
                api_base_url: self.server.url.clone(),
                hwid_override: Some("messages-test-hwid".into()),
                online_heartbeat: true,
                on_failure: Some(Box::new(|failure| panic!("on_failure: {failure}"))),
                ..Default::default()
            },
            &self.clocks,
            record_warning,
        );
        let received = Arc::clone(&self.received);
        let client = client.with_on_message(move |message| {
            received.lock().expect("received").push(message.id.clone());
        });
        match &self.state_path {
            Some(path) => client.with_message_state_path(path),
            None => client.with_message_state_path(""),
        }
    }

    /// Scripts one signed answer with these messages and other fields.
    fn answer(&self, messages: &[Value], mut fields: Vec<(&'static str, Value)>) {
        if !messages.is_empty() {
            fields.push(("appMessages", json!(messages)));
        }
        self.server.script(vec![Reply::SuccessWith {
            lifetime: 3600,
            fields,
        }]);
    }

    fn login(&self, messages: &[Value]) -> AuthForgeClient {
        let client = self.start();
        self.answer(messages, Vec::new());
        client.login(LICENSE_KEY).expect("login");
        client
    }

    fn check_in(&self, client: &AuthForgeClient, messages: &[Value]) {
        self.answer(messages, Vec::new());
        assert!(client.heartbeat_tick());
        assert_eq!(self.server.unused_replies(), 0);
    }

    fn take_received(&self) -> Vec<String> {
        std::mem::take(&mut *self.received.lock().expect("received"))
    }
}

#[test]
fn a_show_once_message_is_delivered_once_across_restarts() {
    let dir = TempDir::new();
    let path = dir.0.join("new folder").join("messages.json");
    let app = App::new(Some(path.clone()));
    let messages = [once("msg_1"), each()];
    for _ in 0..3 {
        let client = app.login(&messages);
        app.check_in(&client, &messages);
        app.check_in(&client, &messages);
        // The getter lists what is current, delivered or not.
        assert_eq!(ids(&client.get_app_messages()), ["msg_1", "msg_2"]);
    }
    assert_eq!(app.take_received(), ["msg_1", "msg_2", "msg_2", "msg_2"]);
    assert_eq!(
        fs::read_to_string(&path).expect("state file"),
        "{\"shownMessages\":[\"msg_1\"]}\n"
    );
    let folder = path.parent().expect("folder");
    assert_eq!(fs::read_dir(folder).expect("folder").count(), 1);
    assert!(take_warnings().is_empty());
}

#[test]
fn the_default_state_file_is_in_the_users_data_folder() {
    let dir = TempDir::new();
    let home = &dir.0;
    let state = home.join("state");
    let name = Path::new("messages").join("b58b0cb4ecdea3c65311b4ca8833fe47.json");
    let path_on = |os: &str, vars: &[(&str, &Path)]| {
        super::messages::default_message_state_path("test-app", os, |name| {
            let var = vars.iter().find(|(key, _)| *key == name);
            var.map(|(_, value)| value.as_os_str().to_owned())
        })
    };
    let relative = Path::new("relative");
    for (os, vars, folder) in [
        (
            "windows",
            &[("LOCALAPPDATA", home.as_path()), ("HOME", &state)][..],
            home.join("AuthForge"),
        ),
        (
            "macos",
            &[("HOME", home)],
            home.join("Library/Application Support/AuthForge"),
        ),
        (
            "linux",
            &[("HOME", home)],
            home.join(".local/state/authforge"),
        ),
        (
            "linux",
            &[("HOME", home), ("XDG_STATE_HOME", &state)],
            state.join("authforge"),
        ),
    ] {
        assert_eq!(path_on(os, vars), Some(folder.join(&name)), "{os}");
    }
    for os in ["windows", "macos", "linux"] {
        assert_eq!(path_on(os, &[]), None);
        assert_eq!(path_on(os, &[("HOME", Path::new(""))]), None);
        assert_eq!(
            path_on(os, &[("HOME", relative), ("LOCALAPPDATA", relative)]),
            None
        );
    }

    // A client that names no file uses that one.
    let config = AuthForgeConfig {
        app_id: "test-app".into(),
        ..Default::default()
    };
    let client = AuthForgeClient::new(config);
    let in_use = client
        .inner
        .messages
        .lock()
        .expect("messages")
        .state_path
        .clone();
    let expected =
        super::messages::default_message_state_path("test-app", env::consts::OS, |name| {
            env::var_os(name)
        });
    assert_eq!(in_use, expected);
}

#[test]
fn with_the_file_turned_off_every_start_delivers() {
    let app = App::new(None);
    for _ in 0..2 {
        let client = app.login(&[once("msg_1")]);
        app.check_in(&client, &[once("msg_1")]);
    }
    assert_eq!(app.take_received(), ["msg_1", "msg_1"]);
}

#[test]
fn check_ins_and_a_renewal_deliver_new_messages_and_drop_removed_ones() {
    let app = App::new(None);
    let client = app.login(&[]);
    assert!(client.get_app_messages().is_empty());
    app.answer(
        &[each()],
        vec![
            ("minAppVersion", json!("2.0")),
            ("latestAppVersion", json!("3")),
        ],
    );
    assert!(client.heartbeat_tick());
    assert_eq!(client.get_min_app_version().as_deref(), Some("2.0"));
    assert_eq!(client.get_latest_app_version().as_deref(), Some("3"));
    // Edited: the getter has the new text, and it is not delivered again.
    app.check_in(&client, &[json!({ "id": "msg_2", "title": "Edited" })]);
    assert_eq!(client.get_app_messages()[0].title, "Edited");
    app.check_in(&client, &[]);
    assert!(client.get_app_messages().is_empty());
    assert_eq!(client.get_min_app_version(), None);
    assert_eq!(app.take_received(), ["msg_2"]);

    app.server.take_requests();
    app.server
        .script(vec![Reply::error(401, "session_expired")]);
    app.check_in(&client, &[once("msg_1")]);
    let paths: Vec<String> = app
        .server
        .take_requests()
        .into_iter()
        .map(|r| r.path)
        .collect();
    assert_eq!(paths, ["/auth/heartbeat", "/auth/renew"]);
    assert_eq!(app.take_received(), ["msg_1"]);
}

#[test]
fn the_callback_may_log_out() {
    let app = App::new(None);
    let slot = Arc::new(Mutex::new(None::<AuthForgeClient>));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (own_client, own_seen) = (Arc::clone(&slot), Arc::clone(&seen));
    let client = app.start().with_on_message(move |message| {
        let client = own_client.lock().expect("slot").clone().expect("client");
        own_seen.lock().expect("seen").push((
            message.id.clone(),
            client.is_authenticated(),
            client.get_app_messages().len(),
        ));
        client.logout();
    });
    *slot.lock().expect("slot") = Some(client.clone());
    app.answer(&[once("msg_1"), each()], Vec::new());
    client.login(LICENSE_KEY).expect("login");
    assert_eq!(
        *seen.lock().expect("seen"),
        [
            ("msg_1".to_string(), true, 2),
            ("msg_2".to_string(), false, 0)
        ]
    );
    assert_eq!(client.is_update_required(), None);
    slot.lock().expect("slot").take();
}

#[test]
fn a_callback_that_panics_is_reported_and_its_message_comes_again() {
    let dir = TempDir::new();
    let path = dir.0.join("messages.json");
    let app = App::new(Some(path.clone()));
    let client = app
        .start()
        .with_on_message(|_| panic!("no window yet (expected in this test)"));
    app.answer(&[once("msg_1"), each()], Vec::new());
    client.login(LICENSE_KEY).expect("login");
    assert!(client.is_authenticated());
    assert_eq!(take_warnings(), ["AuthForge: on_message panicked"; 2]);
    assert!(!path.exists());
    app.login(&[once("msg_1"), each()]);
    assert_eq!(app.take_received(), ["msg_1", "msg_2"]);
    assert!(path.exists());
}

#[test]
fn a_file_that_is_not_the_sdks_is_never_overwritten() {
    let dir = TempDir::new();
    let path = dir.0.join("messages.json");
    let app = App::new(Some(path.clone()));
    let messages = [once("msg_1"), once("msg_3")];
    for content in [
        "{\"theme\":\"dark\"}",
        "[1]",
        "null",
        "not json",
        "{\"shownMessages\":\"msg_1\"}",
    ] {
        fs::write(&path, content).expect("write");
        app.login(&messages);
        assert_eq!(app.take_received(), ["msg_1", "msg_3"], "{content}");
        assert_eq!(fs::read_to_string(&path).expect("read"), content);
        let warnings = take_warnings();
        assert_eq!(warnings.len(), 1, "{content}");
        assert!(warnings[0].contains("cannot use the message state file"));
    }

    // What others wrote is kept, up to the limit.
    let old: Vec<String> = (0..500).map(|n| format!("old_{n}")).collect();
    let mut kept = old[2..].to_vec();
    kept.extend(["msg_1".to_string(), "msg_3".to_string()]);
    for (content, want) in [
        (json!({ "shownMessages": old }).to_string(), json!(kept)),
        (String::new(), json!(["msg_1", "msg_3"])),
    ] {
        fs::write(&path, content).expect("write");
        app.login(&messages);
        assert_eq!(
            fs::read_to_string(&path).expect("read"),
            format!("{}\n", json!({ "shownMessages": want }))
        );
    }
    assert!(take_warnings().is_empty());
}

#[test]
fn a_state_file_another_copy_is_writing_is_tried_again() {
    let app = App::new(None);
    for (kind, errors, tries) in [
        (io::ErrorKind::PermissionDenied, 4, 5),
        (io::ErrorKind::PermissionDenied, 9, 5),
        (io::ErrorKind::InvalidData, 9, 1),
    ] {
        let client = app.start();
        let calls = Cell::new(0);
        let result = client.try_message_state(|| {
            calls.set(calls.get() + 1);
            if calls.get() <= errors {
                return Err(io::Error::from(kind));
            }
            Ok("read")
        });
        assert_eq!(calls.get(), tries);
        assert_eq!(result.ok(), (errors < tries).then_some("read"));
    }
}

#[test]
fn a_messages_end_is_judged_by_the_servers_time() {
    let app = App::new(None);
    // A local clock three years ahead does not hide the message.
    app.clocks.advance(3.0 * 365.0 * 86_400.0, 0.0);
    let ends_at = iso(WALL + 600);
    let client = app.login(&[json!({ "id": "msg_2", "title": "t", "endsAt": ends_at })]);
    assert_eq!(app.take_received(), ["msg_2"]);
    app.clocks.advance(0.0, 599.0);
    assert_eq!(client.get_app_messages().len(), 1);
    app.clocks.advance(0.0, 1.0);
    assert!(client.get_app_messages().is_empty());
}

#[test]
fn odd_entries_are_left_out_and_validate_license_delivers_nothing() {
    let app = App::new(None);
    let messages = [
        json!("text"),
        json!(null),
        json!({ "id": "msg_x" }),
        json!({ "id": "", "title": "t" }),
        json!({ "title": "t" }),
        json!({ "id": 5, "title": "t" }),
        json!({ "id": "msg_a", "title": "t", "link": "javascript:alert(1)", "showOnce": "yes", "endsAt": "soon", "body": 7 }),
    ];
    let odd_versions = || {
        vec![
            ("minAppVersion", json!("2.x")),
            ("latestAppVersion", json!(3)),
        ]
    };
    let client = app.start();
    app.answer(&messages, odd_versions());
    client.validate_license(LICENSE_KEY).expect("validate");
    assert!(app.take_received().is_empty());
    assert!(client.get_app_messages().is_empty());

    app.answer(&messages, odd_versions());
    client.login(LICENSE_KEY).expect("login");
    assert_eq!(
        as_sent(&client.get_app_messages()),
        json!([{ "id": "msg_a", "title": "t", "body": "", "severity": "info", "endsAt": "soon" }])
    );
    assert_eq!(client.get_min_app_version(), None);
    assert_eq!(client.get_latest_app_version(), None);
    assert_eq!(client.is_update_required(), Some(false));
}
