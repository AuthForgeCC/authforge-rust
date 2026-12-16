# Next major release

Breaking changes deferred to the next major version. The SDKs version in lockstep on major.minor, so these ship in the same release as the other SDKs' deferred changes. When one lands, move it to `CHANGELOG.md` and delete it here.

- **Refuse a plain-http `api_base_url` at construction.** `AuthForgeClient::new` returns `Self`, so the next release refuses such a URL at the first request (`insecure_api_base_url`). A `new` (or `try_new`) that returns `Result` would report it where the mistake is made.
- **`updates_until` as a field of `LoginResult` and `OfflineLicense`, both `#[non_exhaustive]`.** A new public field breaks code that builds either struct with a literal, so 3.x reports the update window through methods: `validate_license_with_updates_until` returns it beside the `LoginResult`, and `OfflineLicense::updates_until()` reads it from the payload. With the field, `validate_license_with_updates_until` is no longer needed, and `#[non_exhaustive]` lets later signed fields arrive in a minor version.
- **`self_ban` options with `blacklist_ip` off by default.** `blacklist_ip` is a required positional `bool` today; the docs recommend `false`. An options struct (`SelfBanOptions { revoke_license, blacklist_hwid, blacklist_ip, .. }` with `Default`) would make the safe value the default, as in the other SDKs.
