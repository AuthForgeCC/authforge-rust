//! Reinstall safety (P1-23): a reinstalled app constructs a fresh client,
//! possibly started from another working directory. It must send the same
//! HWID, or the reinstall takes a second seat.
//!
//! This is its own test binary with one test, because it changes the
//! process's working directory, which the other tests must not see.

use authforge::{AuthForgeClient, AuthForgeConfig};

fn client(app_id: &str) -> AuthForgeClient {
    AuthForgeClient::new(AuthForgeConfig {
        app_id: app_id.into(),
        ..AuthForgeConfig::default()
    })
}

#[test]
fn two_fresh_clients_and_another_working_directory_give_the_same_hwid() {
    let first = client("reinstall-app");
    let second = client("reinstall-app");
    assert_eq!(first.hwid(), second.hwid());
    assert_eq!(first.hwid_source(), second.hwid_source());

    let original = std::env::current_dir().expect("current dir");
    let elsewhere = std::env::temp_dir().join(format!(
        "authforge-reinstall-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&elsewhere).expect("create a temp dir");
    std::env::set_current_dir(&elsewhere).expect("change dir");
    let third = client("reinstall-app");
    std::env::set_current_dir(&original).expect("restore dir");
    std::fs::remove_dir_all(&elsewhere).expect("remove the temp dir");

    assert_eq!(first.hwid(), third.hwid());
    assert_eq!(first.hwid_source(), third.hwid_source());
}
