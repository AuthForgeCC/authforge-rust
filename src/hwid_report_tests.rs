//! When the HWID is decided, and what a request says about it.
//!
//! A client that reads the OS machine id at construction uses it. One that
//! cannot decides nothing then: the first use of the HWID reads the machine
//! id once more, and only when that fails too is the HWID the legacy
//! fingerprint, with one warning. A login, a validate-only call, a renewal
//! and an offline activation report where the HWID came from in fixed words
//! (`hwid_vectors.json`, "report"); a check-in and a self-ban do not.
//!
//! The machine is a pretend one ([`Machine`]): no test here depends on the
//! machine id or the network address of the computer it runs on, except the
//! two that say so.

use super::session_test_server::{test_client_on, FakeClocks, Issuer, Reply, ScriptedServer};
use super::*;
use ed25519_dalek::SigningKey;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::sync::atomic::AtomicUsize;

const APP_ID: &str = "hwid-report-test-app";
const LICENSE_KEY: &str = "AF-HWID-REPORT-TEST";
const MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";
const WALL: i64 = 1_900_000_000;
const MAC: &str = "AA:BB:CC:DD:EE:FF";

thread_local! {
    static WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

fn record_warning(message: &str) {
    WARNINGS.with(|warnings| warnings.borrow_mut().push(message.to_string()));
}

fn take_warnings() -> Vec<String> {
    WARNINGS.with(|warnings| std::mem::take(&mut *warnings.borrow_mut()))
}

fn fallback_warning(reason: &str) -> String {
    format!(
        "AuthForge: could not read the OS machine id ({reason}); using the legacy fingerprint as the HWID"
    )
}

type Read = Result<MachineIdRead, MachineIdFailure>;

fn id(attempt: u8) -> Read {
    Ok(MachineIdRead {
        machine_id: MACHINE_ID.to_string(),
        attempt,
    })
}

fn failed(code: &'static str, reason: &str) -> Read {
    Err(MachineIdFailure::new(code, reason))
}

/// A pretend machine: what each read of the machine id gives, in order, and
/// the network address input of its legacy fingerprint. A read that the
/// test did not provide for panics.
struct Machine {
    reads: Arc<Mutex<VecDeque<Read>>>,
    /// `read` (at construction), `late read` and `legacy`, as they happened.
    calls: Arc<Mutex<Vec<&'static str>>>,
    mac: &'static str,
}

impl Machine {
    fn new(reads: Vec<Read>) -> Self {
        Self::with_mac(reads, MAC)
    }

    fn with_mac(reads: Vec<Read>, mac: &'static str) -> Self {
        Self {
            reads: Arc::new(Mutex::new(reads.into())),
            calls: Arc::new(Mutex::new(Vec::new())),
            mac,
        }
    }

    fn probe(&self) -> HwidProbe {
        let reads = Arc::clone(&self.reads);
        let read_calls = Arc::clone(&self.calls);
        let legacy_calls = Arc::clone(&self.calls);
        let mac = self.mac;
        HwidProbe {
            read: Box::new(move |late| {
                read_calls
                    .lock()
                    .expect("calls")
                    .push(if late { "late read" } else { "read" });
                reads
                    .lock()
                    .expect("reads")
                    .pop_front()
                    .expect("a read of the machine id that must not happen")
            }),
            legacy: Box::new(move || {
                legacy_calls.lock().expect("calls").push("legacy");
                LegacyFingerprint {
                    fingerprint: legacy_fingerprint_of("test-host", "testos", mac),
                    address: legacy_address_word(mac),
                }
            }),
        }
    }

    fn client(&self, hwid_override: Option<&str>) -> AuthForgeClient {
        AuthForgeClient::with_probe(
            AuthForgeConfig {
                app_id: APP_ID.into(),
                hwid_override: hwid_override.map(str::to_string),
                ..Default::default()
            },
            record_warning,
            self.probe(),
        )
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().expect("calls").clone()
    }

    fn reads_left(&self) -> usize {
        self.reads.lock().expect("reads").len()
    }

    /// The HWID of this machine on its legacy fingerprint.
    fn legacy_hwid(&self) -> String {
        hwid_from_machine_id(
            APP_ID,
            &format!(
                "legacy:{}",
                legacy_fingerprint_of("test-host", "testos", self.mac)
            ),
        )
    }
}

fn machine_id_hwid() -> String {
    hwid_from_machine_id(APP_ID, MACHINE_ID)
}

/// The report as the JSON members a request carries.
fn fields(report: HwidReport) -> Value {
    serde_json::to_value(report).expect("serialise")
}

fn report_of(client: &AuthForgeClient) -> Value {
    fields(client.inner.hwid_report())
}

/// A call of an app that needs the HWID, with its name.
type Use = (&'static str, fn(&AuthForgeClient));

/// Every way an app can ask for the HWID without a request.
fn uses() -> Vec<Use> {
    vec![
        ("hwid", |client| {
            client.hwid();
        }),
        ("hwid_source", |client| {
            client.hwid_source();
        }),
        ("create_activation_request", |client| {
            client.create_activation_request(ActivationRequestOptions::default());
        }),
        ("verify_license_file", |client| {
            let _ = client.verify_license_file("-----BEGIN AUTHFORGE LICENSE-----\nnot a file\n");
        }),
        ("login_from_file", |client| {
            let _ = client.login_from_file("-----BEGIN AUTHFORGE LICENSE-----\nnot a file\n");
        }),
        ("the report", |client| {
            client.inner.hwid_report();
        }),
    ]
}

#[test]
fn a_machine_id_read_at_construction_settles_the_hwid_there() {
    for (attempt, read) in [(1, "first"), (2, "retry")] {
        take_warnings();
        let machine = Machine::new(vec![id(attempt)]);
        let client = machine.client(None);
        assert_eq!(machine.calls(), ["read"]);
        assert!(client.inner.hwid.get().is_some(), "settled at construction");
        assert_eq!(client.hwid(), machine_id_hwid());
        assert_eq!(client.hwid_source(), "machine-id");
        assert_eq!(
            report_of(&client),
            serde_json::json!({"hwidSource": "machine-id", "hwidRead": read})
        );
        for (_, apply) in uses() {
            apply(&client);
        }
        // Nothing more is read, and no fingerprint is taken.
        assert_eq!(machine.calls(), ["read"]);
        assert!(take_warnings().is_empty());
    }
}

#[test]
fn a_machine_id_that_could_not_be_read_at_construction_is_read_once_more_at_the_first_use() {
    for (name, apply) in uses() {
        take_warnings();
        let machine = Machine::new(vec![
            failed("timeout", "ioreg did not finish within 5 s"),
            id(1),
        ]);
        let client = machine.client(None);
        // Construction decides nothing: no warning, no fingerprint.
        assert_eq!(machine.calls(), ["read"], "{name}");
        assert!(client.inner.hwid.get().is_none(), "{name}: pending");
        assert!(take_warnings().is_empty(), "{name}");

        apply(&client);
        assert_eq!(machine.calls(), ["read", "late read"], "{name}");
        assert_eq!(client.hwid(), machine_id_hwid(), "{name}");
        assert_eq!(client.hwid_source(), "machine-id", "{name}");
        assert_eq!(
            report_of(&client),
            serde_json::json!({"hwidSource": "machine-id", "hwidRead": "late"}),
            "{name}"
        );
        for (_, again) in uses() {
            again(&client);
        }
        assert_eq!(
            machine.calls(),
            ["read", "late read"],
            "{name}: a settled HWID is never read again"
        );
        assert!(take_warnings().is_empty(), "{name}");
    }
}

#[test]
fn when_the_late_read_fails_too_the_hwid_is_the_legacy_fingerprint_with_one_warning_then() {
    for (name, apply) in uses() {
        take_warnings();
        let machine = Machine::new(vec![
            failed("timeout", "ioreg did not finish within 5 s"),
            failed("failed", "ioreg failed (exit status: 1)"),
        ]);
        let client = machine.client(None);
        assert_eq!(machine.calls(), ["read"], "{name}");
        assert!(
            take_warnings().is_empty(),
            "{name}: nothing at construction"
        );

        apply(&client);
        assert_eq!(machine.calls(), ["read", "late read", "legacy"], "{name}");
        // The warning names the reason of the late read.
        assert_eq!(
            take_warnings(),
            [fallback_warning("ioreg failed (exit status: 1)")],
            "{name}"
        );
        assert_eq!(client.hwid(), machine.legacy_hwid(), "{name}");
        assert_eq!(client.hwid_source(), "legacy", "{name}");
        assert_eq!(
            report_of(&client),
            serde_json::json!({
                "hwidSource": "legacy",
                "hwidFallbackReason": "failed",
                "hwidFallbackAddress": "found",
            }),
            "{name}"
        );
        for (_, again) in uses() {
            again(&client);
        }
        assert_eq!(machine.calls(), ["read", "late read", "legacy"], "{name}");
        assert!(take_warnings().is_empty(), "{name}: one warning only");
    }
}

#[test]
fn a_fallback_without_a_network_address_says_so() {
    for (mac, address) in [
        (LEGACY_UNKNOWN_MAC, "none"),
        ("00:00:00:00:00:00", "none"),
        (MAC, "found"),
        ("00:00:00:00:00:01", "found"),
    ] {
        take_warnings();
        let machine = Machine::with_mac(
            vec![failed("no-file", "no file"), failed("no-file", "no file")],
            mac,
        );
        let client = machine.client(None);
        assert_eq!(
            report_of(&client),
            serde_json::json!({
                "hwidSource": "legacy",
                "hwidFallbackReason": "no-file",
                "hwidFallbackAddress": address,
            }),
            "{mac}"
        );
        assert_eq!(client.hwid(), machine.legacy_hwid(), "{mac}");
        assert_eq!(take_warnings(), [fallback_warning("no file")], "{mac}");
    }
}

#[test]
fn an_override_reads_nothing() {
    take_warnings();
    let machine = Machine::new(vec![]);
    let client = machine.client(Some("  seat-7 \n"));
    for (_, apply) in uses() {
        apply(&client);
    }
    assert_eq!(client.hwid(), "seat-7");
    assert_eq!(client.hwid_source(), "override");
    assert_eq!(
        report_of(&client),
        serde_json::json!({"hwidSource": "override"})
    );
    assert!(machine.calls().is_empty());
    assert!(take_warnings().is_empty());
}

static CONCURRENT_WARNINGS: AtomicUsize = AtomicUsize::new(0);

fn count_concurrent_warning(_: &str) {
    CONCURRENT_WARNINGS.fetch_add(1, Ordering::SeqCst);
}

/// Sixteen threads ask for the HWID of a pending client at once: the late
/// read happens once, the fingerprint is taken once, one warning is written
/// and every thread gets the same HWID.
#[test]
fn threads_that_use_a_pending_hwid_at_once_settle_it_once() {
    let late_reads = Arc::new(AtomicUsize::new(0));
    let legacy_calls = Arc::new(AtomicUsize::new(0));
    let reads = Arc::clone(&late_reads);
    let legacies = Arc::clone(&legacy_calls);
    let probe = HwidProbe {
        read: Box::new(move |late| {
            if late {
                reads.fetch_add(1, Ordering::SeqCst);
                // Long enough for every thread to arrive while it runs.
                thread::sleep(Duration::from_millis(200));
            }
            failed("timeout", "slow")
        }),
        legacy: Box::new(move || {
            legacies.fetch_add(1, Ordering::SeqCst);
            LegacyFingerprint {
                fingerprint: legacy_fingerprint_of("test-host", "testos", MAC),
                address: "found",
            }
        }),
    };
    let client = AuthForgeClient::with_probe(
        AuthForgeConfig {
            app_id: APP_ID.into(),
            ..Default::default()
        },
        count_concurrent_warning,
        probe,
    );
    assert_eq!(late_reads.load(Ordering::SeqCst), 0);
    let start = std::sync::Barrier::new(16);
    let hwids: Vec<String> = thread::scope(|scope| {
        let handles: Vec<_> = (0..16)
            .map(|index| {
                let client = &client;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    if index % 2 == 0 {
                        client.hwid().to_string()
                    } else {
                        client.hwid_source();
                        client.hwid().to_string()
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("thread"))
            .collect()
    });
    assert_eq!(late_reads.load(Ordering::SeqCst), 1, "one late read");
    assert_eq!(legacy_calls.load(Ordering::SeqCst), 1, "one fingerprint");
    assert_eq!(CONCURRENT_WARNINGS.load(Ordering::SeqCst), 1, "one warning");
    assert!(hwids.iter().all(|hwid| hwid == &hwids[0]), "{hwids:?}");
}

/// The fallback is the fingerprint 3.2.0 computed: `host|os|mac`, hashed.
#[test]
fn the_legacy_fingerprint_is_byte_for_byte_the_one_of_3_2_0() {
    // sha256 of the text, computed outside the SDK.
    assert_eq!(
        legacy_fingerprint_of("host-1", "windows", "AA:BB:CC:DD:EE:FF"),
        "e83098da1751a5deffa131978c2c8cd9846cbd7a1157f50b7e7c5187f3c72963"
    );
    assert_eq!(
        legacy_fingerprint_of("unknown-host", "linux", "unknown-mac"),
        "559df216bf48b593401c11f936ca91e60dc6449de34197c7ad9f21158654103b"
    );

    // On this computer: the inputs 3.2.0 took, gathered here the same way,
    // with the operating system's name written out.
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        std::env::consts::OS
    };
    assert_eq!(std::env::consts::OS, os);
    let host = hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .unwrap_or_else(|| "unknown-host".to_string());
    let mac = mac_address::get_mac_address()
        .ok()
        .and_then(|value| value)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown-mac".to_string());
    let material = format!("{host}|{os}|{mac}");
    let mut hasher = Sha256::new();
    hasher.update(material.as_bytes());
    let legacy = legacy_fingerprint();
    assert_eq!(legacy.fingerprint, hex_lower(&hasher.finalize()));
    assert_eq!(
        legacy.address,
        if mac == "unknown-mac" {
            "none"
        } else {
            "found"
        }
    );
}

/// A host name the operating system can return and Rust cannot hold as text.
fn host_name_that_is_not_unicode() -> std::ffi::OsString {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        // `h` and a surrogate without its pair.
        std::ffi::OsString::from_wide(&[0x0068, 0xD800])
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![b'h', 0xFF])
    }
}

/// How 3.2.0 read the inputs of the fingerprint, on any computer: what the
/// operating system answers for the network address and the host name goes
/// in exactly as 3.2.0 took it, and a read that fails gives the fixed words.
/// The answers are given here, so the test does not depend on whether the
/// computer it runs on has a network address. The hashes were computed
/// outside the SDK.
#[test]
fn the_inputs_of_the_legacy_fingerprint_are_read_as_3_2_0_read_them() {
    use mac_address::MacAddress;
    use std::ffi::OsString;

    let address = MacAddress::new([0x0A, 0x00, 0x27, 0xDD, 0xEE, 0x0F]);
    let zeros = MacAddress::new([0; 6]);

    // The network address: upper-case hexadecimal, two digits for every
    // byte, joined by colons.
    assert_eq!(
        legacy_mac_input(Ok::<_, ()>(Some(address))),
        "0A:00:27:DD:EE:0F"
    );
    // An address of zeros is taken as it is.
    assert_eq!(
        legacy_mac_input(Ok::<_, ()>(Some(zeros))),
        "00:00:00:00:00:00"
    );
    // No address, or a lookup that failed: the fixed word.
    assert_eq!(legacy_mac_input(Ok::<_, ()>(None)), "unknown-mac");
    assert_eq!(
        legacy_mac_input(Err::<Option<MacAddress>, _>(())),
        "unknown-mac"
    );

    // The host name: exactly as the operating system gave it.
    for name in ["Desk-TOP 7", " host.example.COM \n", "h\u{00f6}st", ""] {
        assert_eq!(
            legacy_host_input(Ok::<_, ()>(OsString::from(name))),
            name,
            "{name:?}"
        );
    }
    // A name that could not be read, or that is not Unicode: the fixed word.
    assert_eq!(legacy_host_input(Err::<OsString, _>(())), "unknown-host");
    assert_eq!(
        legacy_host_input(Ok::<_, ()>(host_name_that_is_not_unicode())),
        "unknown-host"
    );

    // The whole fingerprint from those answers, with whether it has a
    // network address. sha256 of the text in the comment.
    let host = || Ok::<_, ()>(OsString::from("Desk-TOP 7"));
    // Desk-TOP 7|testos|0A:00:27:DD:EE:0F
    let legacy = legacy_fingerprint_from(host(), "testos", Ok::<_, ()>(Some(address)));
    assert_eq!(
        legacy.fingerprint,
        "72b40edb11f0392cde71d8c6dabca0f833170d3b65ded72078f3a990f156682d"
    );
    assert_eq!(legacy.address, "found");
    // Desk-TOP 7|testos|00:00:00:00:00:00
    let legacy = legacy_fingerprint_from(host(), "testos", Ok::<_, ()>(Some(zeros)));
    assert_eq!(
        legacy.fingerprint,
        "f0c741b04ad5374bf8b61172cfc66720598f4315b62c305eb4f9844b7b12ac1e"
    );
    assert_eq!(legacy.address, "none");
    // unknown-host|testos|unknown-mac
    for (host, address) in [
        (Err(()), Ok(None)),
        (Ok(host_name_that_is_not_unicode()), Err(())),
    ] {
        let legacy = legacy_fingerprint_from(host, "testos", address);
        assert_eq!(
            legacy.fingerprint,
            "36e7a7550bb34371005574c22a7e7c9a97a47a0a06d1f5782c18e3a2521cc033"
        );
        assert_eq!(legacy.address, "none");
    }
    // The operating system's name goes in as it is given: lower case.
    // Desk-TOP 7|windows|..., |linux|..., |macos|...
    for (os, fingerprint) in [
        (
            "windows",
            "7adaacb3b2fa0eb19038710ba058d36e3a9897075a8c70176a6890168ea1d4eb",
        ),
        (
            "linux",
            "af3fdcebd9725dcb13eea0bbdfa3db4cf3d1459a99fe2ef6054b2bbda2495f20",
        ),
        (
            "macos",
            "3329a4fbdab5d027005a9da37e36e7bbd64294e9e829d0467c7d38b09f885af2",
        ),
    ] {
        let legacy = legacy_fingerprint_from(host(), os, Ok::<_, ()>(Some(address)));
        assert_eq!(legacy.fingerprint, fingerprint, "{os}");
    }
}

fn hwid_vectors() -> Value {
    serde_json::from_str(include_str!("../hwid_vectors.json")).expect("hwid vectors")
}

fn words(report: &Value, key: &str) -> Vec<String> {
    report[key]
        .as_array()
        .unwrap_or_else(|| panic!("report.{key}"))
        .iter()
        .map(|word| word.as_str().expect("a word").to_string())
        .collect()
}

#[test]
fn the_report_words_are_the_ones_of_the_shared_vectors() {
    let vectors = hwid_vectors();
    assert_eq!(vectors["version"].as_u64(), Some(3));
    let report = &vectors["report"];
    assert_eq!(words(report, "sources"), HWID_SOURCES);
    assert_eq!(words(report, "reads"), HWID_READS);
    assert_eq!(words(report, "fallbackReasons"), HWID_FALLBACK_REASONS);
    assert_eq!(words(report, "fallbackAddresses"), HWID_FALLBACK_ADDRESSES);
    assert_eq!(
        words(report, "fields"),
        [
            "hwidSource",
            "hwidRead",
            "hwidFallbackReason",
            "hwidFallbackAddress"
        ]
    );
    assert_eq!(
        words(report, "paths"),
        ["/auth/validate", "/auth/renew", "/auth/offline/activate"]
    );
}

/// What a read of a vector case gives the pretend machine.
fn vector_read(read: &Value) -> Read {
    let result = read["result"].as_str().expect("result");
    if result == "id" {
        return id(read["attempt"].as_u64().expect("attempt") as u8);
    }
    let code = report_word(&HWID_FALLBACK_REASONS, result)
        .unwrap_or_else(|| panic!("{result} is not a fallback reason"));
    failed(code, &format!("the read ended with {result}"))
}

/// Every case of `hwid_vectors.json`, "report": the fields for the state it
/// expects, and the same case through a client, from construction to the
/// first use. The reader is replaced, so every reason word can be produced
/// on any operating system and no case is skipped.
#[test]
fn every_report_case_of_the_shared_vectors_holds_for_a_client() {
    let vectors = hwid_vectors();
    let cases = vectors["report"]["cases"].as_array().expect("cases");
    assert!(cases.len() >= 16, "{} cases", cases.len());
    let mut reasons_seen = Vec::new();
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let expect = &case["expect"];
        let word = |list: &'static [&'static str], key: &str| {
            expect[key].as_str().map(|value| {
                report_word(list, value).unwrap_or_else(|| panic!("{name}: {key} {value}"))
            })
        };
        let state = HwidState {
            hwid: String::new(),
            source: word(&HWID_SOURCES, "source").expect("source"),
            read: word(&HWID_READS, "read"),
            reason: word(&HWID_FALLBACK_REASONS, "reason"),
            address: word(&HWID_FALLBACK_ADDRESSES, "address"),
        };
        assert_eq!(fields(hwid_report(&state)), case["fields"], "{name}");

        take_warnings();
        let mut reads = Vec::new();
        for key in ["construction", "late"] {
            if !case[key].is_null() {
                reads.push(vector_read(&case[key]));
            }
        }
        let mac = match case["address"].as_str() {
            Some("none") => LEGACY_UNKNOWN_MAC,
            _ => MAC,
        };
        let machine = Machine::with_mac(reads, mac);
        let is_override = case["override"].as_bool().expect("override");
        let client = machine.client(is_override.then_some("seat-7"));
        assert!(
            take_warnings().is_empty(),
            "{name}: nothing is written at construction"
        );
        // A read the case rules out (null) would panic here.
        assert_eq!(report_of(&client), case["fields"], "{name}");
        assert_eq!(client.hwid_source(), state.source, "{name}");
        assert_eq!(machine.reads_left(), 0, "{name}: every read happened");
        assert_eq!(
            take_warnings().len() as u64,
            expect["warnings"].as_u64().expect("warnings"),
            "{name}"
        );
        if let Some(reason) = state.reason {
            reasons_seen.push(reason);
        }
    }
    for reason in HWID_FALLBACK_REASONS {
        assert!(
            reasons_seen.contains(&reason),
            "no case falls back with {reason}"
        );
    }
}

/// Only the fixed words reach a request: a reason outside the list is sent
/// as `error`, and any other word outside its list is left out.
#[test]
fn the_report_carries_only_words_of_the_fixed_lists() {
    let state = |source, read, reason, address| HwidState {
        hwid: String::new(),
        source,
        read,
        reason,
        address,
    };
    assert_eq!(
        fields(hwid_report(&state("guess", Some("first"), None, None))),
        serde_json::json!({})
    );
    assert_eq!(
        fields(hwid_report(&state(
            "machine-id",
            Some("second"),
            None,
            None
        ))),
        serde_json::json!({"hwidSource": "machine-id"})
    );
    assert_eq!(
        fields(hwid_report(&state(
            "legacy",
            None,
            Some("C:\\Users\\name\\machine-id"),
            Some("aa:bb:cc:dd:ee:ff")
        ))),
        serde_json::json!({"hwidSource": "legacy", "hwidFallbackReason": "error"})
    );
    // A machine-id state never carries the fallback members, nor the reverse.
    assert_eq!(
        fields(hwid_report(&state(
            "machine-id",
            Some("late"),
            Some("timeout"),
            Some("found")
        ))),
        serde_json::json!({"hwidSource": "machine-id", "hwidRead": "late"})
    );
    assert_eq!(
        fields(hwid_report(&state(
            "override",
            Some("late"),
            Some("timeout"),
            Some("found")
        ))),
        serde_json::json!({"hwidSource": "override"})
    );

    // The same through a client whose reader names a reason of its own.
    take_warnings();
    let machine = Machine::new(vec![
        failed("C:\\Users\\name\\machine-id", "first"),
        failed("C:\\Users\\name\\machine-id", "second"),
    ]);
    let client = machine.client(None);
    assert_eq!(
        report_of(&client),
        serde_json::json!({
            "hwidSource": "legacy",
            "hwidFallbackReason": "error",
            "hwidFallbackAddress": "found",
        })
    );
    assert_eq!(take_warnings(), [fallback_warning("second")]);
}

fn ok() -> Reply {
    Reply::Raw {
        status: 200,
        body: r#"{"status":"ok"}"#.to_string(),
    }
}

/// The members of `body` that belong to the report.
fn report_in(body: &Value) -> Value {
    let report: serde_json::Map<String, Value> = body
        .as_object()
        .expect("a JSON object body")
        .iter()
        .filter(|(key, _)| key.starts_with("hwid") && key.as_str() != "hwid")
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    Value::Object(report)
}

/// A login, a validate-only call, a renewal and an offline activation carry
/// the report; a check-in and a self-ban (with a session and without) carry
/// none of it. Every request of one client carries the same HWID.
#[test]
fn the_report_goes_with_a_validation_a_renewal_and_an_activation_and_with_nothing_else() {
    let cases: Vec<(Vec<Read>, &'static str, Value)> = vec![
        (
            vec![id(1)],
            MAC,
            serde_json::json!({"hwidSource": "machine-id", "hwidRead": "first"}),
        ),
        (
            vec![failed("timeout", "slow"), id(1)],
            MAC,
            serde_json::json!({"hwidSource": "machine-id", "hwidRead": "late"}),
        ),
        (
            vec![failed("no-file", "none"), failed("bad-file", "blank")],
            LEGACY_UNKNOWN_MAC,
            serde_json::json!({
                "hwidSource": "legacy",
                "hwidFallbackReason": "bad-file",
                "hwidFallbackAddress": "none",
            }),
        ),
    ];
    for (reads, mac, report) in cases {
        take_warnings();
        let machine = Machine::with_mac(reads, mac);
        let issuer = Issuer {
            signing_key: SigningKey::from_bytes(&[13u8; 32]),
            key_id: "hwid-report-test-key".to_string(),
            app_id: APP_ID.to_string(),
            license_key: LICENSE_KEY.to_string(),
        };
        let public_key = issuer.public_key();
        let server = ScriptedServer::start(issuer, WALL);
        let clocks = FakeClocks::new(WALL as f64, 1_000.0);
        let client = test_client_on(
            AuthForgeConfig {
                app_id: APP_ID.into(),
                app_secret: "hwid-report-test-secret".into(),
                public_key,
                api_base_url: server.url.clone(),
                heartbeat_interval: 60,
                online_heartbeat: true,
                ..Default::default()
            },
            &clocks,
            record_warning,
            machine.probe(),
        )
        .with_app_version("1.2.3");

        server.script(vec![Reply::success(3600)]);
        client.login(LICENSE_KEY).expect("login");
        server.script(vec![Reply::success(3600)]);
        client
            .validate_license(LICENSE_KEY)
            .expect("validate_license");
        // A check-in, then one answered session_expired, which renews.
        clocks.advance(60.0, 60.0);
        server.advance(60);
        server.script(vec![Reply::success(3600)]);
        assert!(client.heartbeat_tick());
        clocks.advance(60.0, 60.0);
        server.advance(60);
        server.script(vec![
            Reply::error(401, "session_expired"),
            Reply::success(3600),
        ]);
        assert!(client.heartbeat_tick());
        assert!(client.is_authenticated());
        server.script(vec![ok()]);
        client
            .self_ban(None, None, false, true, false)
            .expect("self-ban with the session");
        client.logout();
        server.script(vec![ok()]);
        client
            .self_ban(Some(LICENSE_KEY), None, true, true, false)
            .expect("self-ban before a session");
        server.script(vec![Reply::error(403, "offline_activation_disabled")]);
        let err = client
            .activate_offline(LICENSE_KEY, None)
            .expect_err("activation refused");
        assert_eq!(err.code(), "offline_activation_disabled");

        assert_eq!(server.unused_replies(), 0, "replies left over");
        let requests = server.take_requests();
        assert!(requests.iter().all(|request| request.scripted));
        let paths: Vec<&str> = requests.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/auth/validate",
                "/auth/validate",
                "/auth/heartbeat",
                "/auth/heartbeat",
                "/auth/renew",
                "/auth/selfban",
                "/auth/selfban",
                "/auth/offline/activate",
            ]
        );
        let hwid = requests[0].body["hwid"].as_str().expect("hwid").to_string();
        assert_eq!(hwid, client.hwid());
        for request in &requests {
            assert_eq!(request.body["hwid"], hwid.as_str(), "{}", request.path);
            let with_report = matches!(
                request.path.as_str(),
                "/auth/validate" | "/auth/renew" | "/auth/offline/activate"
            );
            let wanted = if with_report {
                report.clone()
            } else {
                serde_json::json!({})
            };
            assert_eq!(report_in(&request.body), wanted, "{}", request.path);
        }
        assert_eq!(machine.reads_left(), 0);
        assert_eq!(
            take_warnings().len(),
            usize::from(report["hwidSource"] == "legacy")
        );
    }
}

// ---------------------------------------------------------------------------
// The readers of each operating system, which every platform compiles for
// its tests: how often a command is run, and which reason word a failure gets
// ---------------------------------------------------------------------------

const IOREG_OUTPUT: &str = "+-o J314sAP  <class IOPlatformExpertDevice>\n    {\n      \"IOPlatformUUID\" = \"0123ABCD-0000-4000-8000-0123456789AB\"\n    }\n";

/// `read_ioreg_machine_id` over the scripted runs: its result and how many
/// runs it used.
fn ioreg_read(late: bool, runs: Vec<Result<String, MachineIdFailure>>) -> (Read, usize) {
    let total = runs.len();
    let runs = RefCell::new(VecDeque::from(runs));
    let result = read_ioreg_machine_id(late, || {
        runs.borrow_mut()
            .pop_front()
            .expect("a run of ioreg that must not happen")
    });
    let used = total - runs.borrow().len();
    (result, used)
}

#[test]
fn ioreg_is_asked_twice_at_construction_and_once_at_the_late_read() {
    let ok = || Ok(IOREG_OUTPUT.to_string());
    let timeout = || {
        Err(MachineIdFailure::new(
            "timeout",
            "ioreg did not finish within 5 s",
        ))
    };
    let not_started = || Err(MachineIdFailure::new("not-started", "could not run ioreg"));
    let machine_id = "0123abcd-0000-4000-8000-0123456789ab";

    let (read, used) = ioreg_read(false, vec![ok()]);
    assert_eq!(
        read.expect("id"),
        MachineIdRead {
            machine_id: machine_id.into(),
            attempt: 1
        }
    );
    assert_eq!(used, 1);

    let (read, used) = ioreg_read(false, vec![timeout(), ok()]);
    assert_eq!(
        read.expect("id"),
        MachineIdRead {
            machine_id: machine_id.into(),
            attempt: 2
        }
    );
    assert_eq!(used, 2);

    // Two failures: the reason is the second one's.
    let (read, used) = ioreg_read(false, vec![timeout(), not_started()]);
    assert_eq!(read.expect_err("no id").code, "not-started");
    assert_eq!(used, 2);

    // The late read is one run.
    let (read, used) = ioreg_read(true, vec![timeout()]);
    assert_eq!(read.expect_err("no id").code, "timeout");
    assert_eq!(used, 1);
    let (read, used) = ioreg_read(true, vec![ok()]);
    assert_eq!(read.expect("id").attempt, 1);
    assert_eq!(used, 1);

    // A run that ended cleanly without a valid id is not repeated.
    for output in [
        "+-o Root\n",
        "\"IOPlatformUUID\" = \"00000000-0000-0000-0000-000000000000\"\n",
    ] {
        let (read, used) = ioreg_read(false, vec![Ok(output.to_string())]);
        assert_eq!(read.expect_err("no id").code, "no-id", "{output}");
        assert_eq!(used, 1, "{output}");
    }
}

#[test]
fn machine_id_files_give_the_first_valid_id_and_say_why_when_there_is_none() {
    let paths = ["/etc/machine-id", "/var/lib/dbus/machine-id"];
    let read_with = |files: &'static [(&'static str, &'static str)]| {
        read_machine_id_files(&paths, |path| {
            files
                .iter()
                .find(|(name, _)| *name == path)
                .map(|(_, text)| text.to_string())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing"))
        })
    };
    let id = |text: &str| MachineIdRead {
        machine_id: text.to_string(),
        attempt: 1,
    };

    assert_eq!(
        read_with(&[("/etc/machine-id", "0123456789ABCDEF0123456789abcdef\n")]),
        Ok(id(MACHINE_ID))
    );
    // The second file when the first is missing or holds no id.
    assert_eq!(
        read_with(&[(
            "/var/lib/dbus/machine-id",
            "0123456789abcdef0123456789abcdef\n"
        )]),
        Ok(id(MACHINE_ID))
    );
    assert_eq!(
        read_with(&[
            ("/etc/machine-id", "uninitialized\n"),
            (
                "/var/lib/dbus/machine-id",
                "0123456789abcdef0123456789abcdef\n"
            ),
        ]),
        Ok(id(MACHINE_ID))
    );
    let reason = "no valid machine id in /etc/machine-id or /var/lib/dbus/machine-id";
    assert_eq!(
        read_with(&[]),
        Err(MachineIdFailure::new("no-file", reason))
    );
    assert_eq!(
        read_with(&[("/etc/machine-id", "\n")]),
        Err(MachineIdFailure::new("bad-file", reason))
    );
    assert_eq!(
        read_with(&[(
            "/var/lib/dbus/machine-id",
            "00000000000000000000000000000000\n"
        )]),
        Err(MachineIdFailure::new("bad-file", reason))
    );
}

/// A real child process for each way a machine id command can end. The
/// commands are local ones that open no connection.
#[test]
fn a_machine_id_command_reports_how_it_ended() {
    use std::process::Command;
    let long = Duration::from_secs(20);

    let mut missing = Command::new("authforge-test-no-such-program");
    missing.arg("x");
    let failure = run_machine_id_command(missing, long).expect_err("cannot start");
    assert_eq!(failure.code, "not-started", "{}", failure.reason);

    let (exit_3, print, sleep) = if cfg!(windows) {
        let mut exit_3 = Command::new("cmd");
        exit_3.args(["/C", "exit 3"]);
        let mut print = Command::new("cmd");
        print.args(["/C", "echo machine-id-output"]);
        // Waits on the loopback address only; six echoes take five seconds.
        let mut sleep = Command::new("ping");
        sleep.args(["-n", "6", "127.0.0.1"]);
        (exit_3, print, sleep)
    } else {
        let mut exit_3 = Command::new("sh");
        exit_3.args(["-c", "exit 3"]);
        let mut print = Command::new("sh");
        print.args(["-c", "echo machine-id-output"]);
        let mut sleep = Command::new("sleep");
        sleep.arg("5");
        (exit_3, print, sleep)
    };

    let failure = run_machine_id_command(exit_3, long).expect_err("exit 3");
    assert_eq!(failure.code, "failed", "{}", failure.reason);

    let output = run_machine_id_command(print, long).expect("output");
    assert_eq!(output.trim(), "machine-id-output");

    let started = Instant::now();
    let failure = run_machine_id_command(sleep, Duration::from_millis(300)).expect_err("too slow");
    assert_eq!(failure.code, "timeout", "{}", failure.reason);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "the child was stopped at the deadline: {:?}",
        started.elapsed()
    );
}
