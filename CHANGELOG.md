# Changelog

All notable changes to this package are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this package adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-07-22

First release.

### Added

- `verify()` — validate a solved token against `POST /siteverify`. Returns
  `success`, `score`, `risk`, `hostname`, `challengeTs` and the stable
  `reasons` codes that explain the score.
- `classify(text, ip)` / `classifyFields(Map<String, String> fields, ip)` — score
  submitted content for spam and abuse via `POST /classify`. The public API takes
  a `java.util.Map`, so Gson stays an implementation detail and never leaks into
  the published surface.
- `feedback()` — report a verification as `human` or `bot` to correct detection.
- `agent` on the result — a cryptographically verified AI agent (Web Bot Auth),
  when the site's Agent policy allows it through.
- `human` on the result — an attested real human, from a device Private Access
  Token or a WebAuthn passkey.
- Automatic retries on transient failures (network, `429`, `5xx`), each carrying
  a per-verify idempotency key so a retried single-use token replays the first
  outcome instead of failing.
- Configurable API host for self-hosted deployments — either a full verify URL
  ending in `/siteverify` or a plain base URL. `classify` and `feedback` derive
  their URLs from it: a `/siteverify` suffix (a trailing slash is ignored) is
  replaced, otherwise the path is appended to the base.
- `User-Agent: krynox-captcha-java/<version>` on every request (verify, classify,
  feedback), so API traffic is attributable to SDK and version.
- Java 17+, one small runtime dependency (Gson) — used internally only.

### Notes

- The seven SDKs are held to one shared response contract, enforced by a
  byte-identical golden fixture and a contract test in every language.
- `KrynoxCaptcha.VERSION` (the source of the `User-Agent`) is asserted against
  `pom.xml` by a test, so the two cannot drift.

[0.1.0]: https://github.com/krynox-security/sdk-java/releases/tag/v0.1.0
