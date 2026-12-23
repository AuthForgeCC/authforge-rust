//! The cross-SDK session scenarios of `session_scenario_vectors.json`
//! (shared, unmodified, by all six SDKs), run as its `conventions` say: a
//! new client and a new scripted server per scenario, the SDK's clocks moved
//! through the test seam, `tick` running one background check
//! synchronously, and every step's requests, login result,
//! `is_authenticated`, variables, update window, reported failures and
//! kill switch message checked. A scenario whose config has `withoutAppSecret: true` gets a
//! client with no app secret; a request's `absent` keys are checked against
//! the keys of the JSON body as it was sent, so a key sent empty or `null`
//! fails too.

use super::session_test_server::{test_client, FakeClocks, Issuer, Refusal, Reply, ScriptedServer};
use super::*;
use ed25519_dalek::SigningKey;
use std::collections::HashSet;

fn no_warning(_: &str) {}

fn text(value: &Value) -> &str {
    value.as_str().expect("a string")
}

fn reply(entry: &Value) -> Reply {
    match text(&entry["kind"]) {
        // A success payload has updatesUntil, appVariables and
        // licenseVariables when the entry lists them.
        "success" => Reply::SuccessWith {
            lifetime: entry["lifetimeSeconds"].as_i64().expect("lifetimeSeconds"),
            fields: ["updatesUntil", "appVariables", "licenseVariables"]
                .into_iter()
                .filter_map(|name| match entry.get(name) {
                    None | Some(Value::Null) => None,
                    Some(value) => Some((name, value.clone())),
                })
                .collect(),
        },
        "error" => Reply::error(
            u16::try_from(entry["status"].as_u64().expect("status")).expect("an HTTP status"),
            text(&entry["error"]),
        ),
        // A refusal the server signed, or one of the two forgeries of it.
        "refusal" => {
            let mut refusal = Refusal {
                status: u16::try_from(entry["status"].as_u64().expect("status"))
                    .expect("an HTTP status"),
                unsigned: vec![
                    ("status", "failed".into()),
                    ("error", entry["error"].clone()),
                ],
                message: entry
                    .get("message")
                    .map(|message| text(message).to_string()),
                ..Refusal::signed(text(&entry["signedError"]))
            };
            match entry.get("forge").map(text) {
                None => {}
                Some("message") => {
                    refusal.message_after_signing =
                        Some("Install the update from attacker.example.".to_string());
                }
                Some("nonce") => refusal
                    .edit
                    .push(("nonce", Some("0123456789abcdeffedcba9876543210".into()))),
                Some(forge) => panic!("unknown forge {forge}"),
            }
            Reply::refusal(refusal)
        }
        "drop" => Reply::Drop,
        kind => panic!("unknown response kind {kind}"),
    }
}

/// The SDK's variables as the scenarios write them: `null` for none.
fn variables_value(variables: Option<HashMap<String, Value>>) -> Value {
    match variables.filter(|map| !map.is_empty()) {
        None => Value::Null,
        Some(map) => Value::Object(map.into_iter().collect()),
    }
}

#[test]
fn session_scenarios() {
    let vectors: Value =
        serde_json::from_str(include_str!("../session_scenario_vectors.json")).expect("vectors");
    assert_eq!(vectors["version"], 2);
    assert_eq!(vectors["algorithm"], "ed25519");
    let seed: [u8; 32] = STANDARD
        .decode(text(&vectors["signingSeed"]))
        .expect("signingSeed")
        .try_into()
        .expect("a 32-byte seed");
    assert_eq!(
        STANDARD.encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()),
        text(&vectors["publicKey"])
    );
    let scenarios = vectors["scenarios"].as_array().expect("scenarios");
    assert_eq!(scenarios.len(), 8);
    for name in [
        "no_app_secret",
        "kill_switch_and_sign_out",
        "kill_switch_in_the_default_mode",
    ] {
        assert!(
            scenarios.iter().any(|scenario| scenario["name"] == name),
            "the {name} scenario"
        );
    }
    let mut update_window_steps = 0;
    let mut kill_switch_steps = 0;
    for scenario in scenarios {
        let checked = run_scenario(&vectors, &seed, scenario);
        update_window_steps += checked.update_window;
        kill_switch_steps += checked.kill_switch_message;
    }
    // The four steps of `update_window` and one of `login_responses`.
    assert_eq!(update_window_steps, 5);
    // Eight steps of `kill_switch_and_sign_out` and one of
    // `kill_switch_in_the_default_mode`.
    assert_eq!(kill_switch_steps, 9);
}

/// How many steps of a scenario say what the SDK must report as the end of
/// the update window, and how many as the kill switch message.
struct Checked {
    update_window: usize,
    kill_switch_message: usize,
}

/// Runs one scenario and returns how many of its steps checked what.
fn run_scenario(vectors: &Value, seed: &[u8; 32], scenario: &Value) -> Checked {
    let name = text(&scenario["name"]);
    let app = &vectors["app"];
    let (app_id, app_secret, license_key) = (
        text(&app["appId"]),
        text(&app["appSecret"]),
        text(&app["licenseKey"]),
    );
    let clock_start = &vectors["clockStart"];
    let wall = clock_start["wall"].as_i64().expect("clockStart.wall");
    let monotonic = clock_start["monotonic"]
        .as_f64()
        .expect("clockStart.monotonic");

    let server = ScriptedServer::start(
        Issuer {
            signing_key: SigningKey::from_bytes(seed),
            key_id: text(&vectors["keyId"]).to_string(),
            app_id: app_id.to_string(),
            license_key: license_key.to_string(),
        },
        wall,
    );
    let clocks = FakeClocks::new(wall as f64, monotonic);
    let failures = Arc::new(Mutex::new(Vec::<AuthForgeError>::new()));
    let recorded = Arc::clone(&failures);
    let config = &scenario["config"];
    // `withoutAppSecret: true`: a client with no app secret (the empty
    // string, which is also the default). Absent or false: the app's secret.
    let without_app_secret = match config.get("withoutAppSecret") {
        None => false,
        Some(flag) => flag.as_bool().expect("withoutAppSecret"),
    };
    let client = test_client(
        AuthForgeConfig {
            app_id: app_id.into(),
            app_secret: if without_app_secret {
                String::new()
            } else {
                app_secret.into()
            },
            public_key: text(&vectors["publicKey"]).into(),
            api_base_url: server.url.clone(),
            online_heartbeat: config["onlineHeartbeat"]
                .as_bool()
                .expect("onlineHeartbeat"),
            heartbeat_interval: config["heartbeatInterval"]
                .as_u64()
                .expect("heartbeatInterval"),
            auto_renew: config["autoRenew"].as_bool().expect("autoRenew"),
            on_heartbeat_failure: Some(Box::new(move |err: &AuthForgeError| {
                recorded.lock().expect("failures").push(err.clone());
            })),
            ..Default::default()
        },
        &clocks,
        no_warning,
    );

    let mut first_hwid: Option<String> = None;
    let mut first_hwid_source: Option<String> = None;
    let mut nonces: HashSet<String> = HashSet::new();
    let mut checked = Checked {
        update_window: 0,
        kill_switch_message: 0,
    };
    for (index, step) in scenario["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .enumerate()
    {
        let label = format!("{name}, step {} ({})", index + 1, text(&step["name"]));
        let advance = &step["advance"];
        clocks.advance(
            advance["wall"].as_f64().expect("advance.wall"),
            advance["monotonic"].as_f64().expect("advance.monotonic"),
        );
        server.advance(advance["server"].as_i64().expect("advance.server"));
        server.script(
            step["responses"]
                .as_array()
                .expect("responses")
                .iter()
                .map(reply)
                .collect(),
        );
        failures.lock().expect("failures").clear();

        let login = match text(&step["action"]) {
            "login" => Some(client.login(license_key)),
            "tick" => {
                client.heartbeat_tick();
                None
            }
            "none" => None,
            action => panic!("{label}: unknown action {action}"),
        };

        let expect = &step["expect"];
        let requests = server.take_requests();
        assert_eq!(server.unused_replies(), 0, "{label}: responses left over");
        let expected = expect["requests"].as_array().expect("expect.requests");
        let paths: Vec<&str> = requests.iter().map(|r| r.path.as_str()).collect();
        let expected_paths: Vec<&str> = expected.iter().map(|r| text(&r["path"])).collect();
        assert_eq!(paths, expected_paths, "{label}: requests");
        for (request, wanted) in requests.iter().zip(expected) {
            assert!(
                request.scripted,
                "{label}: no response was left for a request"
            );
            let body = request.body.as_object().expect("a JSON object body");
            let request_hwid = body.get("hwid").and_then(Value::as_str).unwrap_or_default();
            let first_hwid = first_hwid.get_or_insert_with(|| request_hwid.to_string());
            for (key, value) in wanted["fields"].as_object().expect("fields") {
                let got = body
                    .get(key)
                    .unwrap_or_else(|| panic!("{label}: {} has no {key}", request.path));
                match value.as_str() {
                    Some("$appId") => assert_eq!(got, app_id, "{label}: {key}"),
                    Some("$appSecret") => assert_eq!(got, app_secret, "{label}: {key}"),
                    Some("$licenseKey") => assert_eq!(got, license_key, "{label}: {key}"),
                    Some("$hwid") => assert_eq!(got, first_hwid.as_str(), "{label}: {key}"),
                    Some("$hwidSource") => {
                        let source = got.as_str().expect("a string hwidSource");
                        assert!(HWID_SOURCES.contains(&source), "{label}: {key} {source}");
                        let first = first_hwid_source.get_or_insert_with(|| source.to_string());
                        assert_eq!(source, first.as_str(), "{label}: {key}");
                    }
                    Some("$token") => assert_eq!(
                        got.as_str(),
                        request.last_token.as_deref(),
                        "{label}: {key}"
                    ),
                    Some("$nonce") => {
                        let nonce = got.as_str().expect("a string nonce");
                        assert!(
                            (8..=128).contains(&nonce.chars().count()),
                            "{label}: nonce {nonce}"
                        );
                        assert!(
                            !nonces.contains(nonce),
                            "{label}: nonce {nonce} was sent before"
                        );
                    }
                    _ => assert_eq!(got, value, "{label}: {key}"),
                }
            }
            if let Some(nonce) = body.get("nonce").and_then(Value::as_str) {
                nonces.insert(nonce.to_string());
            }
            for key in wanted["absent"].as_array().expect("absent") {
                let key = text(key);
                assert!(
                    !body.contains_key(key),
                    "{label}: {} must not carry {key}",
                    request.path
                );
            }
        }

        if let Some(wanted) = expect.get("login") {
            let result = login.as_ref().expect("a login step");
            match wanted {
                Value::Bool(true) => assert!(result.is_ok(), "{label}: {result:?}"),
                _ => {
                    assert_eq!(
                        result.as_ref().map_err(AuthForgeError::code).err(),
                        Some(text(&wanted["error"])),
                        "{label}: login"
                    );
                    // With `message`: the failure's text contains it, unchanged.
                    if let Some(message) = wanted.get("message") {
                        let reported = result
                            .as_ref()
                            .map_err(ToString::to_string)
                            .err()
                            .unwrap_or_default();
                        assert!(
                            reported.contains(text(message)),
                            "{label}: login message {reported:?}"
                        );
                    }
                }
            }
        }
        if let Some(wanted) = expect.get("authenticated") {
            assert_eq!(
                Some(client.is_authenticated()),
                wanted.as_bool(),
                "{label}: authenticated"
            );
        }
        if let Some(wanted) = expect.get("appVariables") {
            assert_eq!(
                &variables_value(client.get_app_variables()),
                wanted,
                "{label}: appVariables"
            );
        }
        if let Some(wanted) = expect.get("licenseVariables") {
            assert_eq!(
                &variables_value(client.get_license_variables()),
                wanted,
                "{label}: licenseVariables"
            );
        }
        if let Some(wanted) = expect.get("updatesUntil") {
            checked.update_window += 1;
            // The accessor, and the session data it reads.
            assert_eq!(
                client.get_updates_until().as_deref(),
                wanted.as_str(),
                "{label}: updatesUntil"
            );
            let session_data = client.get_session_data();
            assert_eq!(
                session_data
                    .as_ref()
                    .and_then(|data| data.get("updatesUntil")),
                Some(wanted).filter(|wanted| !wanted.is_null()),
                "{label}: updatesUntil of the session data"
            );
        }
        if let Some(wanted) = expect.get("failures") {
            let wanted: Vec<&str> = wanted
                .as_array()
                .expect("failures")
                .iter()
                .map(text)
                .collect();
            let failures = failures.lock().expect("failures");
            let codes: Vec<&str> = failures.iter().map(AuthForgeError::code).collect();
            assert_eq!(codes, wanted, "{label}: failures");
        }
        if let Some(wanted) = expect.get("killSwitchMessage") {
            checked.kill_switch_message += 1;
            // The failure the step reported: the login's, or the last one
            // the failure callback received. This SDK has no last-failure
            // accessor; the error is where the message is.
            let failures = failures.lock().expect("failures");
            let reported = match &login {
                Some(result) => result.as_ref().err(),
                None => failures.last(),
            }
            .unwrap_or_else(|| panic!("{label}: the step reported no failure"));
            assert_eq!(
                reported.kill_switch_message(),
                wanted.as_str(),
                "{label}: killSwitchMessage of {reported:?}"
            );
            // The variant holds it only for the kill switch, and the text of
            // the failure is the code followed by it.
            match wanted.as_str() {
                Some(message) => {
                    assert!(
                        matches!(reported, AuthForgeError::KillSwitch(Some(text)) if text == message),
                        "{label}: {reported:?}"
                    );
                    assert_eq!(
                        reported.to_string(),
                        format!("kill_switch: {message}"),
                        "{label}"
                    );
                }
                None => assert!(
                    !matches!(reported, AuthForgeError::KillSwitch(Some(_))),
                    "{label}: {reported:?}"
                ),
            }
        }
    }
    checked
}
