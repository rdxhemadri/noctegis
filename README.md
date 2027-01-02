<p align="center">
  <img src="docs/assets/banner.png" alt="Noctegis — Sovereign Zero-Trust & Anti-Surveillance Security Mesh" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
  <a href="ROADMAP.md"><img alt="Status: Phase 1 alpha" src="https://img.shields.io/badge/status-Phase%201%20alpha-orange.svg"></a>
  <a href="https://github.com/rdxhemadri/noctegis/releases/tag/v0.1.0-alpha.2"><img alt="Version: 0.1.0-alpha.2" src="https://img.shields.io/badge/version-0.1.0--alpha.2-orange.svg"></a>
  <a href="https://github.com/rdxhemadri/noctegis/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/rdxhemadri/noctegis/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://www.rust-lang.org"><img alt="Rust 1.85+" src="https://img.shields.io/badge/rust-1.85%2B-blue.svg"></a>
</p>

# Noctegis

**The open-source Sovereign Zero-Trust & Anti-Surveillance Security Mesh** — one shield for the individual and for critical national infrastructure.

Noctegis is an air-gap-ready security fabric built on one rule: **zero implicit trust** in any app, hardware vendor, cloud provider, or AI model. It starts with three things you can run on Linux today — a zero-telemetry egress firewall, per-app machine-ID decoys, and a sandboxed local AI agent runner — tied together by a tamper-evident audit log. The larger mission extends the same core to VM-grade agent containment, formally verified OT/SCADA guardrails, post-quantum identity, and hardware-rooted attestation.

Named from Latin *noctis* ("of night") and Greek *aigis* ("shield") — see [docs/NAMING.md](docs/NAMING.md).

> [!IMPORTANT]
> **Status: Phase 1 alpha `0.1.0-alpha.2` — not audited, not production-ready.** Phase 1 is a narrow Linux endpoint MVP tested on one machine. Do not rely on it as the only control for high-risk activity or critical systems. Everything beyond the endpoint MVP is architecture and roadmap, not shipped code. Read [what Noctegis does and does not defend against](docs/threat-model.md) before deploying.

**For individuals, journalists, and activists** on a single Linux laptop; **for startups and engineering teams** protecting secrets and running local agents; and, as later phases mature, **for banks, defense, energy, and nuclear operators** who need air-gapped, attested controls.

## See it run

<p align="center">
  <a href="docs/assets/terminal-demo.png"><img src="docs/assets/terminal-demo.png" alt="Real Noctegis CLI session: init, doctor, firewall check, decoy identities, sandboxed agent run, and audit verify" width="100%"></a>
</p>

<p align="center"><sub>Real output from the release binary. Captured transcript: <a href="docs/assets/transcripts/terminal.txt"><code>docs/assets/transcripts/terminal.txt</code></a> · rendered by <a href="scripts/render-assets.py"><code>scripts/render-assets.py</code></a>.</sub></p>

## What works today

| Piece | Shipped in Phase 1 | Honest limits |
| --- | --- | --- |
| **Egress firewall** (`noctegis firewall`) | Local HTTP/CONNECT proxy on `127.0.0.1:8787`; 58-entry telemetry catalog; explicit allow/deny and allowlist mode; outbound secret DLP on plain HTTP; strict RFC 9110 parsing; `Expect: 100-continue`; connection cap returning `503`. | Cooperative: apps must use `HTTP_PROXY`/`HTTPS_PROXY` and can bypass it. HTTPS is host-level only — no TLS interception, DNS, or QUIC policy yet. |
| **Decoy identities** (`noctegis decoy`) | Per-app, per-kind HMAC-SHA256 decoys for MAC, SMBIOS UUID, disk/GPU serial, and canvas seed; rotating epochs; `0600` Unix-socket broker with concurrent workers; issuance audited without values. | Decoys are issued, not injected into apps or the kernel yet. Apps must ask the broker or CLI. |
| **Agent sandbox** (`noctegis agent run`) | Rootless user + network namespaces, Landlock filesystem allowlist, cleared environment, rlimits, wall-clock timeout + process-group kill; fails closed when confinement is unavailable. | A process sandbox sharing the host kernel, not a VM. No seccomp, memory limit, or cgroup containment for detached children yet. |
| **Audit & supply chain** (`noctegis audit`) | Metadata-only JSONL log with `flock` single-write appends, HMAC-SHA256 hash chain, fail-closed tail checks, `audit verify [--from N]`, and `doctor` self-test; CI, CycloneDX SBOM, two-build reproducibility check. | Same-user malware or root can read `master.key` and recompute or truncate the log. No rotation, external anchor, or signed releases yet. |

## Architecture

<p align="center">
  <a href="docs/assets/architecture.png"><img src="docs/assets/architecture.png" alt="Noctegis architecture: Phase 1 implemented components and the Phase 2–5 roadmap" width="100%"></a>
</p>

<p align="center"><sub>Shipped Phase 1 components and the roadmap, shown honestly. <a href="docs/assets/architecture.png">Open full size ↗</a></sub></p>

The full design in [RFC-0001](docs/rfc/0001-architecture-and-threat-model.md) is organized into five layers:

- **1 · Endpoint & Hardware Privacy Shield** — zero-telemetry egress firewall, per-app machine-ID decoys, sensor countermeasures, media sanitization. *Today: cooperative proxy, DLP, decoys, audit. Phase 2: kernel/runtime enforcement, DNS/QUIC, real decoy delivery.*
- **2 · Sovereign AI & Agent Containment** — offline local models, cryptographic agent sandboxes, MCP/tool mediation. *Today: rootless process sandbox runner. Phase 3: Firecracker microVM / Wasm backends and capability mediation.*
- **3 · Financial & Critical Infrastructure Shield** — fraud and deepfake defense, formally verified OT/SCADA guardrails, post-quantum cryptography. *Design-stage; needs sector co-maintainers and testbeds.*
- **4 · Self-Evolving Adversarial Engine** — continuous automated red-teaming and zero-knowledge federated threat intelligence. *Research.*
- **5 · Hardware-Rooted Trust & Supply Chain** — TPM 2.0 and confidential-computing attestation, PQC identity, reproducible builds, open SBOMs. *Today: CI, SBOM, reproducible-build guide. Phases 2–3: TPM/PQC attestation.*

## Quick start (Linux)

Requirements: Linux 5.13+ with Landlock and unprivileged user namespaces, Rust 1.85+ (MSRV), no root required.

```bash
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"

# 1. Create policy.json and a 0600 master.key, then self-test
noctegis init && noctegis doctor

# 2. Run the egress firewall (foreground; Ctrl-C to stop)
noctegis firewall serve
# In another shell — offline policy check and proxied traffic:
noctegis firewall check www.google-analytics.com example.com   # DENY / ALLOW, exit 3
HTTP_PROXY=http://127.0.0.1:8787 HTTPS_PROXY=http://127.0.0.1:8787 your-app

# 3. Per-app decoy machine identity and a sandboxed local agent
noctegis decoy bundle --app firefox
noctegis agent run -- /bin/sh -c 'echo hello > out.txt && cat out.txt'

# 4. Inspect the metadata-only audit log and verify its hash chain
noctegis audit tail --limit 20
noctegis audit verify
```

`./scripts/demo.sh` runs a network-free tour of all of this in a throwaway home. The full walkthrough, policy reference, broker protocol, and limits are in [docs/MVP.md](docs/MVP.md).

## Tamper-evident audit, with honest limits

<p align="center">
  <a href="docs/assets/audit-tamper.png"><img src="docs/assets/audit-tamper.png" alt="Real audit verify session: clean log verifies, then modifying one event fails verification at line 2" width="100%"></a>
</p>

<p align="center"><sub>A real run: one field in event 2 was modified, and <code>audit verify</code> fails at line 2. Captured transcript: <a href="docs/assets/transcripts/audit-tamper.txt"><code>docs/assets/transcripts/audit-tamper.txt</code></a>.</sub></p>

Every appended event chains to the previous one with HMAC-SHA256 (`seq`, `prev_hash`, `hash`) and fails closed if the tail is malformed or tampered. `noctegis audit verify` detects modified, reordered, or missing events, sequence gaps, and legacy lines after the chain. **The key (`master.key`) lives on the same machine**, so same-user malware or root can recompute or truncate the log, and there is no external anchor or rotation yet — record the printed head hash off-host if you need truncation detection. Details: [docs/MVP.md §4](docs/MVP.md#4-tamper-evident-audit-log).

## Verify what you run

- **[Reproducible builds and SBOM](docs/REPRODUCIBLE_BUILDS.md)** — how to rebuild the release binary twice, check the CycloneDX SBOM against `Cargo.lock`, and compare a downloaded release (`noctegis-<version>-x86_64-unknown-linux-gnu`, `SHA256SUMS`, `noctegis-<version>.cdx.json`) with your own rebuild.
- **[Threat model](docs/threat-model.md)** — every control, its status, and the abuse cases it does not cover. **[MVP guide](docs/MVP.md)** — operator guide and policy reference.
- **Security reports** — privately via [SECURITY.md](SECURITY.md), never a public issue.

## Roadmap and help wanted

[ROADMAP.md](ROADMAP.md) lists phases, exit criteria, and open work. **Next is Phase 2 — endpoint hardening:** TPM-sealed keys, kernel/cgroup egress enforcement, real decoy delivery, seccomp and memory/PID limits, audit rotation with external anchoring, and signed releases.

Noctegis is maintained by one person and needs co-maintainers, security reviewers, domain experts, and hardware testers:

- **Hardware testers** — TPM 2.0, AMD SEV-SNP, Intel TDX, ARM CCA, mobile, OT/SCADA, banking/HSM, non-x86 Linux: see the pinned [hardware-testing issue](https://github.com/rdxhemadri/noctegis/issues/4).
- **Design feedback** — the default-deny loopback/private/metadata egress policy is open for comment in [Discussion #87](https://github.com/rdxhemadri/noctegis/discussions/87).
- **Contributors** — pick an issue labeled `good first issue` or `help wanted`, or review [CONTRIBUTING.md](CONTRIBUTING.md). DCO sign-off only; no CLA. Security reviewers and co-maintainers: [issue #5](https://github.com/rdxhemadri/noctegis/issues/5).

No contribution is too small — threat-model review, test cases, docs, and independent rebuild checks matter as much as kernel or cryptography work.

## Documentation and community

- **Start here:** [MVP guide](docs/MVP.md) · [Threat model](docs/threat-model.md) · [RFC-0001](docs/rfc/0001-architecture-and-threat-model.md) · [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md)
- **Build & release:** [Reproducible builds + SBOM](docs/REPRODUCIBLE_BUILDS.md) · [Naming notes](docs/NAMING.md) · [Citation metadata](CITATION.cff)
- **Community:** [Contributing](CONTRIBUTING.md) · [Support](SUPPORT.md) · [Community guide](docs/COMMUNITY.md) · [Governance](GOVERNANCE.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Discussions](https://github.com/rdxhemadri/noctegis/discussions)
- **Security:** [Security policy](SECURITY.md) · [Private vulnerability reporting](https://github.com/rdxhemadri/noctegis/security/advisories/new)

## License

Licensed under the [Apache License 2.0](LICENSE). Free to use, modify, and distribute, including for commercial and sovereign deployment.
