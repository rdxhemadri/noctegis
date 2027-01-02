# Changelog

All notable changes to Noctegis are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, minor versions may include breaking changes; they are called out below.

## 0.1.0-alpha.2 - 2027-01-02

Security hardening, tamper-evident audit, and contributor-ready documentation. Still a
Phase 1 alpha, not externally audited.

### Security

- Audit appends take an exclusive `flock` on `audit.lock` and write each JSON line with a single `write_all`, so concurrent proxy, decoy-broker, and CLI writers cannot interleave or corrupt `audit.jsonl`.
- New audit events are HMAC-SHA256 hash-chained (`seq`, `prev_hash`, `hash`) with a domain-separated subkey derived from `master.key`; appends fail closed if the log tail is malformed or fails verification. Legacy v1 lines remain readable and are counted as unchained (T-EG-11).
- Tighten a pre-existing Noctegis home directory to `0700` during `init`, and make `doctor` verify ownership and modes of the home, `master.key`, and `audit.jsonl` (T-CL-01).
- Open `policy.json`, `master.key`, and `audit.jsonl` with `O_NOFOLLOW | O_CLOEXEC` and apply file modes through the opened descriptor; symlinks are refused and pre-existing looser audit/key files are corrected on write (T-CL-02, T-CL-05).
- Proxy: require `Content-Length` to be canonical ASCII decimal digits; values such as `+5`, `0x5`, or `5 5` are rejected with `400` and never forwarded (T-EG-05).
- `decoy serve` now probes an existing socket before removing it and refuses to replace a live broker's socket, preventing another process from orphaning a running broker and hijacking the path (T-DC-06).

### Fixed

- Decoy broker handles each client on its own thread (capped at 32 concurrent clients; excess clients receive a `busy` error) so one idle or slow client can no longer block decoy requests from other apps (T-DC-07).
- Proxy answers `Expect: 100-continue` with an interim `100 Continue` after policy and framing checks, then reads and inspects the body; `Expect` is stripped before forwarding, unsupported expectations get `417 Expectation Failed`, and `Expect` on `CONNECT` is rejected.
- Proxy request parsing is stricter (T-EG-05): request line requires single-space separators, header names must be RFC 9110 `tchar` tokens, duplicate `Host` headers are rejected on every request form, origin-form targets and absolute-form paths starting with `//` are rejected, and bytes beyond the declared `Content-Length` are rejected instead of silently dropped. A table-driven regression corpus covers the malformed/ambiguous cases.
- `audit tail` now scans `audit.jsonl` backwards in bounded chunks (max 16 MiB scanned, 64 KiB max line) instead of loading the whole file into memory, and refuses a symlinked audit file.

### Added

- `noctegis doctor` now warns when `proxy.listen` is a non-loopback address (which would require `--allow-non-loopback` on an unauthenticated proxy) and fails when `policy.json` is group- or world-writable.
- Built-in telemetry catalog expanded from 28 to 58 high-confidence entries: analytics (PostHog, Plausible, Matomo Cloud, Heap, Flurry, TikTok Pixel, Bing UET, Firebase Analytics), session replay (LogRocket, Smartlook, Mouseflow, Quantum Metric), crash/error reporting (Rollbar, Raygun, Airbrake, Honeybadger, Instabug, New Relic Browser), ad tech (Adobe Analytics/Audience Manager, Amazon Ads, Oracle Moat, HubSpot analytics), and mobile/market analytics (OneSignal, Braze, StatCounter, Umeng, CNZZ, Baidu Tongji). Explicit `allow`/`deny` rules still take precedence.
- `noctegis audit verify [--from N]` streams the audit log with bounded memory and detects modified, reordered, or missing events, sequence gaps, unknown or partial chain fields, and legacy lines after the chain; `--from N` verifies a rotated/archived segment starting at sequence N.
- Proxy: `proxy.max_connections` policy field (default `256`, range 1–4096) caps concurrent client connections; excess connections receive `503 Service Unavailable` with `Retry-After: 1` (T-EG-10).
- Documentation and graphics for alpha.2: rewritten `README.md`, architecture banner and diagram, and terminal screenshots rendered from real captured CLI sessions (`docs/assets/transcripts/` rendered by `scripts/render-assets.py`).
- Contributor and verification docs: `docs/REPRODUCIBLE_BUILDS.md` (reproducible build + SBOM verification and release asset layout), `SUPPORT.md`, `docs/COMMUNITY.md`, `CITATION.cff`, and GitHub Discussion templates.
- `scripts/demo.sh` now ends with `noctegis audit verify`.

### Changed

- Audit format v2 is additive: new events carry `seq`, `prev_hash`, and `hash`; existing v1 lines stay readable and are reported as unchained. No home or policy migration is required for alpha.1 users.
- Project version is `0.1.0-alpha.2`; CLI flags and `init --force` behavior are unchanged.
- README now leads with the goal, an honest status table, and real CLI output; it links the RFC, threat model, and MVP guide for detail.

### Known limitations

The Phase 1 limits in [docs/threat-model.md](docs/threat-model.md) still apply: the proxy is cooperative (not kernel-wide), HTTPS/CONNECT is host-level only with no TLS interception, decoys are issued but not injected into apps, and the sandbox is a process sandbox rather than a VM. In addition:

- The audit HMAC key lives on the same machine, so same-user malware or root can recompute or replace the log; there is no external head anchor or size-based rotation yet, and legacy v1 lines are not authenticated.
- The loopback proxy still connects to resolved loopback/private/link-local/metadata addresses; a default-deny design is open in [Discussion #87](https://github.com/rdxhemadri/noctegis/discussions/87).
- Releases are not signed, and no third party has independently audited or reproduced them.

## 0.1.0-alpha.1 - 2027-01-01

First public alpha: a narrow Linux endpoint MVP with three working pieces and an audit trail.

### Added

- **Egress firewall (`noctegis firewall`)**
  - Local HTTP/CONNECT proxy (`firewall serve`) bound to `127.0.0.1:8787` by default; refuses non-loopback binds unless `--allow-non-loopback` is passed.
  - Deterministic egress policy: explicit deny > explicit allow > built-in telemetry catalog > default action. Hostnames are normalized and validated; wildcard rules match on label boundaries.
  - Built-in conservative telemetry/analytics/crash-reporting catalog (28 entries), enabled by default.
  - Plain-HTTP inspection: rejects `Transfer-Encoding`, multiple `Content-Length`, oversized bodies, malformed headers and obsolete folding; rewrites absolute-form requests to origin-form with a validated `Host`; strips hop-by-hop headers; forces `Connection: close`; audits every allow/deny without logging payloads.
  - Outbound secret detection (DLP) for plain-HTTP request lines, headers and bodies: private-key blocks, OpenAI/Anthropic-style keys, AWS access key IDs, GitHub tokens, Slack tokens, Google API keys, Stripe live secret keys. Secrets are never logged.
  - `firewall check HOST...` for offline policy evaluation; exits `3` if any host is denied.
- **Per-app machine-ID decoys (`noctegis decoy`)**
  - HMAC-SHA256 decoy derivation from a 256-bit master key (`master.key`, mode `0600`) with a configurable rotation TTL (default 24 hours).
  - Decoy kinds: locally administered unicast MAC, SMBIOS-style UUIDv4, `NTG-` disk serial, `GPU-` serial, and 128-bit canvas seed. Decoys are isolated per app and per kind, deterministic within an epoch, and rotate with the epoch.
  - CLI access (`decoy bundle`, `decoy get`) and a local Unix-socket broker (`decoy serve`, mode `0600`, JSON lines, 8 KiB request cap, read/write timeouts).
  - Issuance is audited with app name and kind only; decoy values are never written to the audit log.
- **Sandboxed local agent runner (`noctegis agent run`)**
  - Rootless sandbox built from a fresh user + network namespace, Landlock filesystem allowlist, cleared environment with private `HOME`/`TMPDIR`/XDG dirs, resource limits (CPU, file size, open files, core dumps), wall-clock timeout, and process-group kill.
  - Fails closed if Landlock or unprivileged user namespaces are unavailable.
  - Workspace is the only read-write subtree. Extra read-only grants (`--allow-read`) are supported, but grants that contain the Noctegis home are rejected; read-only access to `/` is rejected.
  - Timeout exits `124`; child exit codes are propagated.
- **Operations**
  - `noctegis init [--force]`: idempotent creation/validation of `policy.json` and `master.key` in a `0700` home directory; `--force` rotates the key and invalidates existing decoys.
  - `noctegis doctor`: checks home, policy, decoy derivation, and runs a `/bin/true` sandbox self-test.
  - `noctegis audit tail`: reads the last N JSONL audit events, skipping malformed lines.
  - Home resolution: `--home`, `$NOCTEGIS_HOME`, `$XDG_CONFIG_HOME/noctegis`, then `~/.config/noctegis`.
- **CI, supply chain, and repository hardening**
  - Reference CI workflow (fmt, clippy, tests on stable + MSRV 1.85, SBOM, reproducible build check, `cargo audit`, CodeQL).
  - CycloneDX SBOM generator (`scripts/generate-sbom.py`) and reproducible build verifier (`scripts/verify-reproducible-build.sh`).
  - `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, issue forms, pull request template, CODEOWNERS, Dependabot.
  - `DCO sign-off` and `Dependency review` workflows and required checks; advisory OpenSSF Scorecard analysis (SARIF upload); protected `release` environment restricted to `v*` tags with maintainer approval.
- **Documentation:** `README.md`, RFC-0001 (architecture, threat model, phased roadmap), `docs/threat-model.md`, `docs/MVP.md`, `docs/NAMING.md`, `ROADMAP.md`.
- **Tests:** 42 unit and integration tests covering policy parsing, egress rules, DLP, decoy derivation, proxy behavior, sandbox confinement/timeout/network isolation, and CLI flows.

### Changed

- Renamed the project from Soteria to **Noctegis** and renamed the GitHub repository to `rdxhemadri/noctegis` (owner-authorized final name).
  - CLI binary is now `noctegis`; home resolution uses `NOCTEGIS_HOME`, `$XDG_CONFIG_HOME/noctegis`, and `~/.config/noctegis`.
  - Rust crates are now `noctegis-core` and `noctegis-cli`; `NOCTEGIS_BIN` overrides the demo binary.
  - Decoy derivation domain is `noctegis:decoy:v1`, the disk-serial prefix is `NTG-`, and the proxy decision header is `X-Noctegis-Decision`.
  - Migration from an earlier alpha install: point `--home`/`NOCTEGIS_HOME` at the existing home or start fresh with `noctegis init`; issued decoys must be re-requested because the derivation domain changed. No compatibility aliases are provided before 1.0.

### Known limitations

See [docs/threat-model.md](docs/threat-model.md) and [docs/MVP.md](docs/MVP.md). In short:
the proxy is cooperative (not transparent or kernel-wide); HTTPS/CONNECT is host-level only with no TLS interception;
decoy values are not yet injected into applications or kernel interfaces; the sandbox is a process sandbox, not a VM, and does not
limit memory or surviving detached processes; the audit log is unsigned; nothing has been externally audited.
