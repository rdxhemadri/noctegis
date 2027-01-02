# Security Policy

Noctegis is pre-1.0 security software. It has **not** been independently audited, and
the Phase 1 alpha is not intended to be the sole control protecting life, critical
infrastructure, or high-value accounts. The current threat model, known limitations,
and what each Phase 1 component does and does not protect against are documented in
[docs/threat-model.md](docs/threat-model.md).

## Supported versions

There are no stable releases yet. Security fixes are made on `main` and, once
releases exist, on the latest pre-release line only.

| Version | Supported |
| --- | --- |
| `main` (development) | Best effort |
| `0.1.0-alpha.2` (latest pre-release) | Best effort while current |
| Anything older | No |

## Reporting a vulnerability

**Please do not open a public issue, pull request, or Discussion for a suspected
vulnerability.**

Use GitHub's private vulnerability reporting:

**https://github.com/rdxhemadri/noctegis/security/advisories/new**

If that form is unavailable, contact the maintainer [@rdxhemadri](https://github.com/rdxhemadri)
privately on GitHub to arrange a secure channel before sending details.

Please include, as far as you can:

- affected version or commit, and your Linux kernel/architecture for sandbox issues;
- a description of the vulnerability and the security property it breaks;
- reproduction steps or a minimal proof of concept;
- impact assessment, and any suggested fix or mitigation;
- whether you plan to publish, and your preferred credit name.

## What counts as a security issue

Examples of issues we want to hear about:

- bypassing the egress policy, DLP rules, or audit fail-closed behavior of the proxy
  in a way that violates a documented guarantee;
- reading or modifying the Noctegis home (`master.key`, `policy.json`, `audit.jsonl`)
  from inside the agent sandbox, or escaping the sandbox's filesystem/network/timeout
  confinement;
- decoy values leaking into the audit log, cross-app decoy collisions, or predictability
  of decoy output without the master key;
- local privilege escalation, command injection, or denial of service reachable through
  the proxy, decoy broker, policy parser, or CLI;
- supply-chain weaknesses in the build, CI, SBOM, or reproducible-build process.

Documented limitations in [docs/threat-model.md](docs/threat-model.md) are known gaps, not
new vulnerabilities by themselves. Reports that turn a known limitation into a concrete,
unexpected break of a stated guarantee are still welcome. Findings that only affect a
system already compromised by root, a hostile kernel/firmware, or a malicious same-user
process are usually out of scope unless they cross a boundary Noctegis claims to enforce.

## What to expect

Noctegis is maintained by one volunteer, so responses are best effort:

- acknowledgement within about 3 business days;
- an initial assessment and severity triage within about 7 business days;
- coordinated disclosure, normally within 90 days of a fix being available, agreed with
  the reporter.

We will credit reporters in the advisory and changelog unless you prefer otherwise.
There is no bug bounty or payment program at this time.

## Safe harbor

We will not pursue or support legal action against researchers who:

- make a good-faith effort to avoid privacy violations, data loss, service disruption,
  and harm to others;
- only test against systems they own or are explicitly authorized to test;
- test the current `main` branch or a release, not other people's deployments;
- give us a reasonable opportunity to fix the issue before public disclosure.

## Hardening notes for users

- Run Noctegis as an unprivileged user; do not run the proxy or sandbox as root.
- Never use `--allow-non-loopback`: the Phase 1 proxy has no authentication and would
  become an open proxy.
- Keep `master.key` private (`0600`). Anyone who obtains it can derive every decoy for
  every app. `noctegis init --force` rotates it and invalidates existing decoys.
- Grant `--allow-read` paths narrowly. Noctegis refuses grants that contain the Noctegis
  home, but a read-only grant still exposes everything under that path to the sandboxed
  agent.
- Treat the audit log as local, tamper-evident metadata, not as proof against the
  account that owns the home. Events are HMAC-SHA256 hash-chained with a key derived
  from `master.key`, and `noctegis audit verify` detects modification without the key,
  but same-user malware or root can read the key, recompute the chain, truncate the
  newest tail, or replace the file. Record the printed head hash off-host if you need
  to detect truncation; rotation and remote sinks are not implemented yet.
- Pin and review dependencies and build from source (`cargo build --release --locked`).
  Verify the reproducible build check and SBOM artifacts produced by CI.
