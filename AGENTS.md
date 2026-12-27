# AGENTS.md

Guidance for AI coding agents (Claude Code, Copilot, Cursor, etc.) working in the `snx-rs` repository.

## Project overview

`snx-rs` is an unofficial open-source client for Check Point VPN tunnels, written in Rust. It speaks both the IPsec and SSL flavors of Check Point's remote access protocol and supports the full matrix of authentication flows the official Windows client supports (password + MFA, certificate, HSM token, browser-based SSO / identity provider, Mobile Access web portal, hybrid machine-certificate + user).

Repository: https://github.com/ancwrd1/snx-rs  
License: AGPL-3.0 (see `COPYING`)  
Author: Dmitry Pankratov <dmitry@pankratov.net>  

Currently supported platforms: Linux, Windows, macOS. All platform-specific code must be isolated under `platform` submodule.

## Workspace layout

This is a Cargo workspace (`resolver = "2"`, `edition = "2024"`) declared in the root `Cargo.toml`. Members:

| Member       | Path              | Kind    | Purpose                                                                                    |
|--------------|-------------------|---------|--------------------------------------------------------------------------------------------|
| `snxcore`    | `crates/snxcore`  | library | All protocol, platform, tunnel, and controller logic. Everything non-trivial lives here.   |
| `i18n`       | `crates/i18n`     | library | Fluent-based localization. Wraps `fluent-templates` and exposes `tr!`/`translate` helpers. |
| `snx-rs`     | `apps/snx-rs`     | binary  | The service / daemon. Runs in standalone or command mode; needs root for tunnel setup.     |
| `snxctl`     | `apps/snxctl`     | binary  | Thin CLI that talks to `snx-rs` in command mode (connect/disconnect/status/info).          |
| `snx-rs-gui` | `apps/snx-rs-gui` | binary  | Slint-based GUI with tray icon. Linux uses KSNI; macOS/Windows use the `tray-icon` crate. Talks to `snx-rs` over IPC. |

Top-level directories:

* `crates/` — library crates.
* `apps/` — the three binary crates.
* `docs/` — user-facing Markdown docs (`docs/README.md` is the index). Keep in sync when changing user-visible behavior.
* `package/` — packaging assets: systemd unit (`snx-rs.service`), desktop file, Debian and RPM packaging, installer script, LTO build script.
* `.github/workflows/` — `ci.yml` (fmt + clippy + test), `release.yml`, `automerge.yml`, `pages.yml`.
* `i18n.md` — canonical instructions for translation tasks. Re-read before doing any locale work.
* `CHANGELOG.md` — hand-maintained. Add a user-visible entry for any user-visible change.

### `snxcore` internal modules

`crates/snxcore/src/`:

* `lib.rs` — crate root. Historically carried `#![deny(unsafe_code)]`; this was relaxed when Windows and macOS platform support landed (both need FFI). Keep `unsafe` confined to `platform/windows/` and `platform/macos/`; justify any new usage.
* `server.rs` — command-mode server (unix socket on Linux / named pipe on Windows).
* `controller.rs` — connection lifecycle orchestration.
* `browser.rs` — browser-based SAML/IdP flow.
* `otp.rs` — OTP listener (used by browser / MFA flows).
* `profiles.rs` — saved connection profiles.
* `prompt.rs` — tty and secure prompt abstractions.
* `sexpr.rs` + `sexpr.pest` — parser for Check Point's S-expression wire format (`pest` grammar).
* `model.rs` + `model/` — protocol types: `params.rs` (tunnel config / `TunnelParams`), `proto.rs` (wire structs), `wrappers.rs`.
* `platform.rs` + `platform/` — `Platform` trait abstraction seam plus per-OS implementations (see below).
* `tunnel/` — transport implementations:
  * `connector.rs` — `CheckPointConnectorFactory`: picks the tunnel connector (SSL vs. IKEv1 vs. IKEv2) and resolves the IKE version when it is set to autodetect.
  * `gateway.rs` — Check Point command/gateway HTTPS client (CCC protocol).
  * `device.rs` — tun device abstraction.
  * `ipsec/` — IPsec: `ikev1.rs` and `ikev2.rs` connectors, `auth.rs` (identity and CCC auth blob shared by both), `natt.rs`, `keepalive.rs`, SCV policy emulation (`scv.rs`), plus the `imp/` impls selected at runtime (kernel XFRM vs. userspace TUN/TCPT).
  * `ssl/` — SSL tunnel `codec.rs`, `connector.rs`, `keepalive.rs` (legacy fallback transport).
* `util.rs` — misc helpers.
* `tests/` — integration fixtures (`*.txt` captured wire payloads) and integration tests.

Per-OS platform modules under `crates/snxcore/src/platform/`:

* `linux/` — `keychain.rs` (Secret Service), `resolver.rs` (systemd-resolved via D-Bus), `routing.rs` (rtnetlink), `xfrm.rs` (xfrmnetlink / netlink-packet-xfrm), `net.rs`, `stats.rs` (interface stats poller).
* `windows/` — `firewall.rs`, `ipsec_stub.rs` (IPsec is not yet implemented on Windows), `keychain.rs` (Credential Manager), `machine_uuid.rs`, `net.rs`, `nrpt.rs` (Name Resolution Policy Table for split DNS), `resolver.rs`, `routing.rs`, `single_instance.rs`, `stats.rs`. Marked `#![allow(unsafe_code)]` because the Windows APIs require FFI.
* `macos/` — `command_socket.rs` (filesystem-pinned local socket), `ipsec_stub.rs` (IPsec native kernel path not implemented; userspace TUN/ESP used instead), `keychain.rs` (Security.framework), `machine_uuid.rs` (gethostuuid), `net.rs` (utun device, ioctl SIOCAIFADDR/SIOCSIFMTU, interface stats via NET_RT_IFLIST2), `resolver.rs` (SCDynamicStore / SystemConfiguration split DNS), `routing.rs` (PF_ROUTE: split/full-route, utun-scoped gateway host route for keepalive/SCV, IPv6 blackhole, ip.forwarding), `single_instance.rs` (flock guard), `stats.rs`. Marked `#![allow(unsafe_code)]` because the macOS APIs require FFI. IPsec keepalive zeroes the UDP checksum with the undocumented `UDP_NOCKSUM` socket option (the gateway echoes the request's checksum) and binds the socket to utun with `IP_BOUND_IF`.

The external `ipsec-ike` crate (<https://github.com/ancwrd1/ipsec-ike>, from crates.io) provides IKE/ISAKMP primitives used by the IPsec tunnel.

### IKE versions

The IPsec tunnel speaks either IKEv1 or IKEv2, chosen by the `ike-version` option (`auto`, `1`, `2`). `auto` — the default —
picks IKEv2 when `GatewayInformation::prefers_ikev2()` sees the `Prefer_IKEv2_Support_IKEv1` entry in the server's
`supported_data_tunnel_protocols`, otherwise IKEv1. The decision lives in `tunnel/connector.rs`; neither connector inspects it.

Both connectors implement the same `TunnelConnector` trait and produce the same `IPsecSession`, so everything downstream
(the `imp/` ESP data paths, routing, DNS) is version-agnostic. What differs:

* IKEv1 spreads the login over identity protection, office mode and quick mode, and can repeat the last two to rekey.
* IKEv2 does all of it in IKE_SA_INIT + IKE_AUTH, with MFA as EAP, and rekeys the child SA with CREATE_CHILD_SA in both
  directions — the gateway rekeys on its own schedule, since IKEv2 negotiates no child SA lifetime, and an unanswered
  request ends with it deleting the SA. The office mode lease is renewed with a CFG_REQUEST in an INFORMATIONAL,
  at half the `INTERNAL_ADDRESS_EXPIRY` the server grants — 15 minutes on the captured gateway, against an 8-hour IKE SA.
  `ike-persist` resumes a saved IKE SA — the blob carries the Message ID as well as
  the keys, so the peer's window continues rather than replaying — and rekeys the child SA the saved session left on
  the gateway (only its SPIs are persisted, never ESP keys), creating a fresh one if the gateway has dropped it. The
  office mode lease is renewed only after that, as the gateway does not answer a CFG_REQUEST on an IKE SA without a
  child SA. Both versions share `SessionStore` in `tunnel/ipsec.rs` but keep separate tables, as the blob formats
  differ; IKEv1 has one table per IKE transport (`ike_session` for TCPT, `ike_udp_session` for UDP), so that a session
  is resumed over the transport it was negotiated on.

Unless ESP runs over TCPT, both versions speak IKE over UDP, sharing one socket with ESP on the NAT-T port
(`natt.rs::IkeSocket`, RFC 3948): in kernel mode XFRM decapsulates ESP on it (`UDP_ENCAP_ESPINUDP`), and in userspace
mode the `ipsec-ike` transport's reader hands ESP to the tunnel; each IKE message wakes the connector with
`TunnelEvent::IkeMessagePending`, and the gateway's own requests are read with the service's `poll_request`. Under
`transport-type=auto` a login that does not get through over UDP is retried over TCPT: IKEv2 moves ESP there too, while
IKEv1 retries on any phase 1 timeout (the SA proposal and the certificate round exceed the MTU, so a path dropping IP
fragments stops them) and keeps ESP on UDP. With IKE over TCPT, IKEv1's ESP socket is its own: the gateway's IKEv1 requests arrive there behind the Non-ESP
Marker and reach the connector as `TunnelEvent::RemoteControlData`.

* IKEv2: when the gateway rekeys the IKE SA, `ipsec-ike` answers it and we become
  the responder of the new SA (Initiator flag clear, Message IDs from 0); the old SA's keys are kept, selected by the
  header SPIs, until the gateway deletes it. What is still missing is initiating that rekey ourselves: the tunnel is
  torn down when the IKE SA expires without the gateway having rekeyed it. Do not paper over that in `snxcore` — the
  fix belongs in `ipsec-ike`.

Anything both versions build identically (the client `Identity`, the CCC authentication blob, the `msg_obj` challenge
parsing) belongs in `tunnel/ipsec/auth.rs`, not duplicated into the two connectors.

## Build & verify commands

Minimum supported Rust: **1.96**. Workspace edition is 2024.

```bash
# Debug build (whole workspace)
cargo build

# Release build
cargo build --release

# Release build with mobile-access (embedded WebKit for Mobile Access portal flow)
cargo build --release --features mobile-access

# Static musl build (matches release pipeline; requires cross-rs and docker/podman)
cross build --target=x86_64-unknown-linux-musl \
  --features snxcore/vendored-openssl,snxcore/vendored-sqlite \
  -p snx-rs --profile lto

# CI gate — always run these three before declaring work done:
cargo fmt --check
cargo clippy --workspace --features mobile-access -- -D warnings
cargo test  --workspace --features mobile-access
```

CI runs on `ubuntu-latest` / `x86_64-unknown-linux-gnu` / stable for Linux, and on `macos-latest` / `aarch64-apple-darwin` / stable for macOS (whole workspace including the GUI, with `vendored-openssl` and `mobile-access`). Clippy is `-D warnings` — do not land new warnings.

### System dependencies

Required for the default Linux build: C toolchain, OpenSSL, SQLite3, fontconfig. GTK 4.10+ and WebKit 6.0+ are required only when the `mobile-access` feature is enabled.

* Debian/Ubuntu: `build-essential libssl-dev libfontconfig1-dev libsqlite3-dev libgtk-4-dev libwebkitgtk-6.0-dev libsoup-3.0-dev libjavascriptcoregtk-6.0-dev`
* openSUSE: `libopenssl-3-devel sqlite3-devel fontconfig-devel gtk4-devel webkit2gtk4-devel`

On Windows, use `vendored-openssl` and `vendored-sqlite` features to avoid system library dependencies. The `mobile-access` feature on Windows pulls in WebView2 via the `webview2-com` crate (no extra system package needed; WebView2 runtime ships with modern Windows).

On macOS, use `vendored-openssl` (and optionally `vendored-sqlite`); no other system packages are required. The `mobile-access` feature uses `WKWebView` via the system WebKit (part of macOS); no extra install is needed.

### Cargo features

Defined on `snxcore`:
* `vendored-openssl` — build OpenSSL from source (used for static/musl builds).
* `vendored-sqlite` — bundle SQLite via `rusqlite/bundled`.

Defined on `snx-rs-gui`:
* `mobile-access` — enables the embedded browser used for Mobile Access portal login. On Linux pulls in `gtk4` and `webkit6`; on macOS uses `WKWebView` via the system WebKit; on Windows uses WebView2. Off by default in release CI to minimize runtime deps.

### Build profiles

`release` has `panic = "abort"`. There is also an `lto` profile (inherits `release`) that adds `strip = true`, `lto = true`, `codegen-units = 1` — used for packaging.

## Code style and conventions

* `rustfmt.toml` sets `max_width = 120`. Run `cargo fmt` before committing.
* Prefer safe wrapper crates (`nix`, `rtnetlink`, `xfrmnetlink`, `tun`, etc.) over raw FFI. The only places `unsafe` is expected are `crates/snxcore/src/platform/windows/` (Win32 FFI) and `crates/snxcore/src/platform/macos/` (macOS system APIs); both opt in via `#![allow(unsafe_code)]`. Do not introduce `unsafe` outside those modules without discussing with maintainers.
* Errors flow through `anyhow::Result` at app boundaries; library code also uses `anyhow` (there is no custom error type at present). `ipsec-ike` has its own: decide by its `ErrorKind`, through `ipsec::ike_error_kind`, as the I/O error or timeout behind it is not in the `anyhow` chain.
* Async runtime is `tokio` (multi-thread). Prefer `tokio::spawn` + channels over ad-hoc threading.
* Secrets go through `secrecy::SecretString` / `ExposeSecret`. Do not log, format, or embed passwords / tokens into error strings.
* Logging uses `tracing` + `tracing-subscriber`. Respect the `log-level` config option. `trace` level is documented as sensitive — do not downgrade that warning.
* Platform-specific code belongs under `crates/snxcore/src/platform/<os>/` behind `#[cfg(target_os = "linux")]` / `#[cfg(target_os = "windows")]` / `#[cfg(target_os = "macos")]`. The `Platform` trait in `platform.rs` is the abstraction seam; add new functionality there first, then implement for each OS.
* Comments: the maintainer's stated AI policy (`docs/contributing.md`) is explicit — *no redundant per-line or per-function comments*. Only comment the non-obvious *why*. Machine-generated boilerplate comments will be rejected.

## User-facing strings must be localized

All human-readable English strings that reach the user go through the `i18n` crate's `tr!` macro or `i18n::translate`. The canonical source file is `crates/i18n/assets/en-US/main.ftl`; 16 other locales live alongside it.

Rules (from `i18n.md`):

* Keys are prefixed by category: `error-*`, `label-*`, `info-*`, `language-*`, etc.
* When adding a new string: add the `en-US` entry **and** a translated entry in every other locale's `main.ftl`. Preserve file grouping and comments. Leave `{$placeholder}` tokens untranslated.
* Never modify existing entries (reword via a new key instead).
* Prefer small Python scripts for bulk locale work over re-reading every file by hand.
* If you add a new locale, also add a `language-<locale>` entry to **every existing** `main.ftl`.

Read `i18n.md` in full before performing any of its three named tasks — it is the source of truth.

## Documentation

User-facing docs are in `docs/`. If you change a config option, CLI flag, tunnel behavior, or supported auth flow, update the relevant file there:

* `options.md` — all config-file / CLI options table.
* `command-line-usage.md` — modes and invocation.
* `features.md` — the capability bullet list.
* `tunnel-types.md`, `dns-configuration.md`, `certificates.md`, etc. — topic deep-dives.
* `troubleshooting.md` — add new entries when you diagnose a recurring issue.

Also add a short bullet to `CHANGELOG.md` for any user-visible change, under the `## [Unreleased]` section, in the matching `### Added` / `### Changed` / `### Removed` / `### Fixed` / `### Security` subsection. The file follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); on release, `[Unreleased]` is renamed to `[X.Y.Z] - YYYY-MM-DD` (the release workflow extracts notes by that header) and the compare links at the bottom are updated.

## Runtime modes (useful context for changes)

The `snx-rs` binary runs in one of two operating modes selected by `-m`:

* `standalone` — daemon + tunnel in one process. Needs root. Config comes from the CLI or a `-c` config file.
* `command` — service mode. Daemon only; establishes tunnels on demand when `snxctl` (or the GUI) sends commands over a local unix socket. This is the desktop path.

Plus one-shot utility modes: `info` (query server for auth methods), certificate enrollment, etc.

The GUI (`snx-rs-gui`) always runs unprivileged and talks to a `command`-mode `snx-rs` service over IPC (`interprocess` crate). On Linux, D-Bus (`zbus`) is used for desktop integration (KSNI tray, notifications). On macOS and Windows the tray is provided by the `tray-icon` crate; on macOS notifications go through `UNUserNotificationCenter`. The GUI is **not** a replacement for the service; it's a client of it.

## Things agents commonly get wrong here

* **Don't add redundant comments.** The contributing guide says so explicitly; this is the single most common cause of rejected AI patches in this repo.
* **Don't hard-code user-visible English strings.** Route them through `tr!` and update the Fluent files.
* **Don't run external commands to configure networking.** Since v5.3.0 the project deliberately uses OS APIs directly (Linux: `rtnetlink`, `xfrmnetlink`, systemd-resolved over D-Bus, `sysctl` crate; Windows: Win32 IpHelper / NRPT / WinSock via the `windows` crate; macOS: ioctl, PF_ROUTE, SystemConfiguration). Do not regress this by shelling out to `ip`, `resolvectl`, `iptables`, `netsh`, `route`, `networksetup`, etc.
* **Don't introduce `unsafe` outside `platform/windows/` or `platform/macos/`.** Those are the only modules that opt into `unsafe` (Win32 FFI and macOS system APIs respectively). Everywhere else, use safe wrappers.
* **Don't add backwards-compat shims** for config flags that were renamed (e.g. `no-keychain` → `keychain` was flipped deliberately in 5.3.0). If you're changing a flag, change it cleanly and document in `CHANGELOG.md`.
* **Don't bypass `secrecy`.** Passwords, IKE keys, tokens, and cert passwords must stay inside `SecretString` until the exact point of use.
* **Don't forget MSRV.** Edition 2024 features are fine; `rustc 1.96+` features are fine; anything newer is not.
* **Don't duplicate login logic across the IKE versions.** Shared pieces live in `tunnel/ipsec/auth.rs`; a change to the auth blob or the challenge format must serve both connectors.

## Git / PR hygiene

* Branch from `main`. PRs target `main`.
* Before pushing: `cargo fmt --check && cargo clippy --workspace --features mobile-access -- -D warnings && cargo test --workspace --features mobile-access`.
* Keep commits focused. The recent history is small, well-scoped commits (`git log --oneline` to see the style).
* Add a `CHANGELOG.md` entry for anything a user would notice.
* If a change affects translations, update all locales or explicitly note the gap.

## Useful external references

* Upstream repo and issue tracker: https://github.com/ancwrd1/snx-rs
* Sister crate for ISAKMP/IKE: https://github.com/ancwrd1/ipsec-ike
* Slint (GUI framework): https://slint.dev
* Fluent localization: https://projectfluent.org
