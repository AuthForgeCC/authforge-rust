//! The messages of the app's owner and the minimum version of the app: what
//! the signed payloads carry, how a message is delivered, and the file that
//! remembers which show-once messages were.

use super::{offline, parse_iso8601_ms, signed_at, AuthForgeClient, SessionKind, SessionState};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::OsString;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use std::{env, fs, io, thread};

/// A message the app's owner wrote in the AuthForge dashboard, as the server
/// signed it. `title` and `body` are plain text, whatever they look like:
/// show them as text and never render them as HTML or Markdown.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppMessage {
    pub id: String,
    pub title: String,
    /// May be empty, and may contain line breaks (`\n`).
    pub body: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// An `https://` address, or `None`.
    pub link: Option<String>,
    /// The owner wants it shown once on each machine; see
    /// [`AuthForgeClient::with_message_state_path`].
    pub show_once: bool,
    /// When it stops being current (ISO 8601), or `None`.
    pub ends_at: Option<String>,
}

/// Receives the messages of the app's owner; see
/// [`AuthForgeClient::with_on_message`].
pub type MessageCallback = dyn Fn(&AppMessage) + Send + Sync;

/// The client's message settings, and what it has delivered.
pub(crate) struct Messages {
    on_message: Option<Arc<MessageCallback>>,
    /// Where delivered show-once messages are remembered, or `None`.
    pub(crate) state_path: Option<PathBuf>,
    /// Ids handed to `on_message` by this client.
    delivered: HashSet<String>,
    state_warned: bool,
}

impl Messages {
    pub(crate) fn new(app_id: &str) -> Self {
        Self {
            on_message: None,
            state_path: default_message_state_path(app_id, env::consts::OS, |name| {
                env::var_os(name)
            }),
            delivered: HashSet::new(),
            state_warned: false,
        }
    }
}

/// The message state file of an app that names none: one per app in the user's
/// own data folder, the same for every AuthForge SDK. `None` when there is no
/// such folder (a service without `HOME`).
pub(crate) fn default_message_state_path(
    app_id: &str,
    os: &str,
    env: impl Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    let var = |name| {
        env(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let (base, folder) = match os {
        "windows" => (var("LOCALAPPDATA")?, "AuthForge"),
        "macos" => (
            var("HOME")?.join("Library").join("Application Support"),
            "AuthForge",
        ),
        _ => (
            var("XDG_STATE_HOME").or_else(|| Some(var("HOME")?.join(".local").join("state")))?,
            "authforge",
        ),
    };
    if !base.is_absolute() {
        return None;
    }
    let hash = Sha256::digest(app_id.as_bytes());
    let name: String = hash[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(
        base.join(folder)
            .join("messages")
            .join(format!("{name}.json")),
    )
}

impl AuthForgeClient {
    /// Calls `on_message` with each new message of the app's owner: on
    /// [`Self::login`], [`Self::login_from_file`] and
    /// [`Self::activate_offline`] before they return, and on the background
    /// thread after a check that brought one. Each message once per client,
    /// by its id. A `show_once` message is delivered once across restarts
    /// (see [`Self::with_message_state_path`]).
    ///
    /// ```no_run
    /// # use authforge::{AuthForgeClient, AuthForgeConfig};
    /// # let config = AuthForgeConfig::default();
    /// let client = AuthForgeClient::new(config)
    ///     .with_on_message(|message| println!("{}\n{}", message.title, message.body));
    /// ```
    ///
    /// Call it before `login`; the callback should return soon. It runs with
    /// no SDK lock held, so it may call any method of the client. A panic in
    /// it is caught and written to stderr as one line; nothing else happens,
    /// except that a `show_once` message is then delivered again at the next
    /// start. The texts are plain text: never render them as HTML or
    /// Markdown. Clones of a client share the callback.
    #[must_use]
    pub fn with_on_message(self, on_message: impl Fn(&AppMessage) + Send + Sync + 'static) -> Self {
        self.messages().on_message = Some(Arc::new(on_message));
        self
    }

    /// Sets the file in which the SDK remembers which `show_once` messages
    /// the [`Self::with_on_message`] callback has received. Without this call
    /// it is a file for this app in the user's own data folder:
    /// `%LOCALAPPDATA%\AuthForge\messages` on Windows,
    /// `~/Library/Application Support/AuthForge/messages` on macOS, otherwise
    /// `$XDG_STATE_HOME/authforge/messages` or
    /// `~/.local/state/authforge/messages`. The SDK creates the file and its
    /// folder when the first such message is delivered; it holds the ids of
    /// the messages and nothing else. A file the SDK did not write is never
    /// overwritten. With `""` the SDK writes no file. Call it before `login`.
    #[must_use]
    pub fn with_message_state_path(self, path: impl Into<PathBuf>) -> Self {
        self.messages().state_path = Some(path.into()).filter(|path| !path.as_os_str().is_empty());
        self
    }

    /// The current messages of the app's owner, in the dashboard's order;
    /// empty when there are none or the client holds no session. They come
    /// from the latest signed payload: a login, a renewal, a check-in, or the
    /// offline file, which holds the ones that were current when it was made.
    /// A message is left out once its `ends_at` has passed. All current ones
    /// are listed, also those the [`Self::with_on_message`] callback has
    /// already received.
    pub fn get_app_messages(&self) -> Vec<AppMessage> {
        self.inner
            .state
            .lock()
            .map(|state| self.current_messages(&state))
            .unwrap_or_default()
    }

    /// The oldest version of the app its owner still supports (for example
    /// `2.1.0`), or `None` when none is set or the client holds no session.
    pub fn get_min_app_version(&self) -> Option<String> {
        self.signed_app_version("minAppVersion")
    }

    /// The newest version of the app, as its owner set it, or `None`.
    pub fn get_latest_app_version(&self) -> Option<String> {
        self.signed_app_version("latestAppVersion")
    }

    /// Whether this copy of the app ([`Self::with_app_version`]) is older
    /// than [`Self::get_min_app_version`]. `Some(false)` also when no minimum
    /// is set. `None` when the SDK cannot tell: the client holds no session,
    /// or there is a minimum but the app's version was not given or is not
    /// one to four whole numbers joined by dots (`2.4.1` can be compared,
    /// `2.4.1-beta` cannot). The SDK only reports it: the session goes on,
    /// and what to show or block is up to the app.
    pub fn is_update_required(&self) -> Option<bool> {
        self.is_older_than("minAppVersion")
    }

    /// Whether this copy of the app is older than
    /// [`Self::get_latest_app_version`]. `Some(false)` also when no latest
    /// version is set, and `None` as for [`Self::is_update_required`].
    pub fn is_update_available(&self) -> Option<bool> {
        self.is_older_than("latestAppVersion")
    }

    fn is_older_than(&self, field: &str) -> Option<bool> {
        self.get_session_kind()?;
        let signed = self
            .signed_app_version(field)
            .and_then(|version| version_numbers(&version));
        let Some(signed) = signed else {
            return Some(false);
        };
        let own = version_numbers(&self.inner.app_version()?)?;
        Some(own < signed)
    }

    fn messages(&self) -> MutexGuard<'_, Messages> {
        self.inner
            .messages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn signed_app_version(&self, field: &str) -> Option<String> {
        let state = self.inner.state.lock().ok()?;
        let version = text(state.session_data.as_ref()?, field)?;
        version_numbers(&version).is_some().then_some(version)
    }

    /// The messages of the latest signed payload that have not ended. An
    /// entry without an id or a title is left out, and so is a link that is
    /// not `https://`.
    fn current_messages(&self, state: &SessionState) -> Vec<AppMessage> {
        let entries = state
            .session_data
            .as_ref()
            .and_then(|data| data.get("appMessages"))
            .and_then(Value::as_array);
        let Some(entries) = entries else {
            return Vec::new();
        };
        let now = self.server_now(state);
        entries
            .iter()
            .filter_map(|entry| {
                let message = AppMessage {
                    id: text(entry, "id")?,
                    title: text(entry, "title")?,
                    body: text(entry, "body").unwrap_or_default(),
                    severity: text(entry, "severity").unwrap_or_else(|| "info".to_string()),
                    link: text(entry, "link").filter(|link| link.starts_with("https://")),
                    show_once: entry.get("showOnce") == Some(&Value::Bool(true)),
                    ends_at: text(entry, "endsAt"),
                };
                let ends = message.ends_at.as_deref().and_then(parse_iso8601_ms);
                let ended = ends.is_some_and(|ms| now >= ms as f64 / 1000.0);
                (!ended).then_some(message)
            })
            .collect()
    }

    /// The time to judge a message's end by, in Unix seconds. For an online
    /// session it is the signed time of the latest answer plus the time since
    /// it arrived, so a local clock that is wrong does not matter. An offline
    /// file has only the local clock, as its own expiry has.
    fn server_now(&self, state: &SessionState) -> f64 {
        match (state.session_kind, state.clocks) {
            (Some(SessionKind::Online), Some(clocks)) => {
                let timestamp = state
                    .session_data
                    .as_ref()
                    .and_then(|data| data.get("timestamp"));
                signed_at(timestamp).unwrap_or(clocks.wall) + clocks.lifetime
                    - self.inner.seconds_left(state)
            }
            _ => (self.inner.wall_clock)(),
        }
    }

    /// Hands each message this client has not delivered yet to the callback.
    /// Runs after a login, a renewal, a check-in or an offline file was
    /// accepted, with no lock held. A message is delivered once per client,
    /// by its id, so an edited one is not delivered again. A show-once
    /// message is also skipped when the state file has its id, and its id is
    /// written there once the callback has returned: one whose callback
    /// panicked comes again at the next start.
    pub(crate) fn deliver_messages(&self) {
        let current = self.get_app_messages();
        let (on_message, state_path, pending) = {
            let mut messages = self.messages();
            let Some(on_message) = messages.on_message.clone() else {
                return;
            };
            let pending: Vec<AppMessage> = current
                .into_iter()
                .filter(|message| messages.delivered.insert(message.id.clone()))
                .collect();
            (on_message, messages.state_path.clone(), pending)
        };
        for message in &pending {
            let mut remember = state_path.as_deref().filter(|_| message.show_once);
            if let Some(path) = remember {
                match self.try_message_state(|| read_message_state(path)) {
                    Ok(shown) if shown.contains(&message.id) => continue,
                    Ok(_) => {}
                    Err(err) => {
                        self.warn_message_state(path, &err);
                        remember = None;
                    }
                }
            }
            if catch_unwind(AssertUnwindSafe(|| on_message(message))).is_err() {
                (self.inner.warn)("AuthForge: on_message panicked");
                continue;
            }
            if let Some(path) = remember {
                let recorded = self.try_message_state(|| record_shown_message(path, &message.id));
                if let Err(err) = recorded {
                    self.warn_message_state(path, &err);
                }
            }
        }
    }

    /// Reads or writes the state file. Windows can refuse access to a file
    /// that another copy of the app is replacing, so a failure is tried again
    /// for a tenth of a second; no longer once the file was reported unusable.
    pub(crate) fn try_message_state<T>(&self, action: impl Fn() -> io::Result<T>) -> io::Result<T> {
        let tries = if self.messages().state_warned { 0 } else { 4 };
        for _ in 0..tries {
            match action() {
                Err(err) if err.kind() != io::ErrorKind::InvalidData => {
                    thread::sleep(Duration::from_millis(25));
                }
                result => return result,
            }
        }
        action()
    }

    /// Says once that show-once messages cannot be remembered.
    fn warn_message_state(&self, path: &Path, err: &io::Error) {
        if !std::mem::replace(&mut self.messages().state_warned, true) {
            (self.inner.warn)(&format!(
                "AuthForge: cannot use the message state file {} ({err}); show-once messages are shown again at the next start",
                path.display()
            ));
        }
    }
}

/// A non-empty text field of a JSON object.
fn text(object: &Value, field: &str) -> Option<String> {
    object
        .get(field)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// An app version as four numbers: one to four whole numbers of at most nine
/// digits joined by dots. A missing part counts as 0, so `2.4` equals `2.4.0`.
pub(crate) fn version_numbers(version: &str) -> Option<[u32; 4]> {
    let mut numbers = [0; 4];
    for (index, part) in version.split('.').enumerate() {
        let digits = part.bytes().all(|byte| byte.is_ascii_digit());
        if !digits || part.is_empty() || part.len() > 9 {
            return None;
        }
        *numbers.get_mut(index)? = part.parse().ok()?;
    }
    Some(numbers)
}

/// How many delivered show-once messages the state file remembers.
const MESSAGE_STATE_LIMIT: usize = 500;

/// One writer at a time, for several clients in one process.
static MESSAGE_STATE: Mutex<()> = Mutex::new(());

/// The ids in the message state file; none when there is no file yet. Fails
/// when it cannot be read or is not a file the SDK wrote, so that another
/// file is never overwritten.
fn read_message_state(path: &Path) -> io::Result<Vec<String>> {
    let content = match fs::read(path) {
        Ok(content) => content,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    if content.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }
    let state: Option<Value> = serde_json::from_slice(&content).ok();
    let shown = state
        .as_ref()
        .and_then(|state| state.get("shownMessages"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "not an AuthForge message state file",
            )
        })?;
    Ok(shown
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect())
}

/// Adds an id to the message state file. It is read again before and after,
/// because another client or another copy of the app may be writing to it too.
fn record_shown_message(path: &Path, id: &str) -> io::Result<()> {
    let _one_writer = MESSAGE_STATE.lock().unwrap_or_else(PoisonError::into_inner);
    for _ in 0..3 {
        let mut shown = read_message_state(path)?;
        if shown.iter().any(|entry| entry == id) {
            break;
        }
        shown.push(id.to_string());
        shown.drain(..shown.len().saturating_sub(MESSAGE_STATE_LIMIT));
        let state = serde_json::json!({ "shownMessages": shown });
        offline::write_file_atomic(path, format!("{state}\n").as_bytes())?;
    }
    Ok(())
}
