# Next major release

Breaking changes deferred to the next major version. The SDKs version in lockstep on major.minor, so these ship in the same release as the other SDKs' deferred changes. When one lands, move it to `CHANGELOG.md` and delete it here.

- **Refuse a plain-http `api_base_url` at construction.** `AuthForgeClient::new` returns `Self`, so the next release refuses such a URL at the first request (`insecure_api_base_url`). A `new` (or `try_new`) that returns `Result` would report it where the mistake is made.
- **`self_ban` options with `blacklist_ip` off by default.** `blacklist_ip` is a required positional `bool` today; the docs recommend `false`. An options struct (`SelfBanOptions { revoke_license, blacklist_hwid, blacklist_ip, .. }` with `Default`) would make the safe value the default, as in the other SDKs.
