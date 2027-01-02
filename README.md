# Noctegis

**The open-source Sovereign Zero-Trust & Anti-Surveillance Security Mesh — built for everyone, from one person's laptop to critical national infrastructure.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Status: Phase 1 alpha](https://img.shields.io/badge/status-Phase%201%20alpha-orange.svg)](ROADMAP.md)
[![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-blue.svg)](https://www.rust-lang.org)

Named **Noctegis** — from Latin *noctis* ("of night") and Greek *aigis* ("shield"), pronounced /nok-TEE-jis/. See [docs/NAMING.md](docs/NAMING.md) for the naming decision and collision checks.

## Goal

Protect critical national infrastructure — banks, defense, nuclear, and energy — while defending every individual against invasive telemetry, fingerprinting, and AI-enabled visual and acoustic surveillance.

Noctegis is a decentralized, air-gap-ready defense platform with one unified core: **zero implicit trust** in any software, hardware vendor, cloud provider, or AI model. It is open source (Apache-2.0) and meant to be used, audited, and shaped by everyone.

> **Status: Phase 1 alpha (`0.1.0-alpha.1`).** A narrow Linux endpoint MVP is implemented and tested on this machine. It is **not independently audited and not production-ready** — do not rely on it as the only control for high-risk threats or critical systems yet. The broader layers below are architecture and roadmap, not shipped code. See [docs/rfc/0001-architecture-and-threat-model.md](docs/rfc/0001-architecture-and-threat-model.md) for the full design and [docs/threat-model.md](docs/threat-model.md) for what Phase 1 does and does not defend against.

## What works today

| Component | Implemented in Phase 1 | Deliberately not yet |
| --- | --- | --- |
| **Zero-telemetry egress firewall** | Local HTTP/CONNECT proxy; blocks a curated telemetry/analytics/crash-reporting catalog by default; explicit allow/deny overrides; allowlist mode; outbound secret DLP for inspectable plain-HTTP requests; body-size limits; fail-closed audit | Not a transparent or kernel-wide firewall: apps must use `HTTP_PROXY`/`HTTPS_PROXY` or target the proxy. HTTPS is tunnelled with host-level policy only (no TLS interception). No DNS/QUIC/non-HTTP interception, no signature matching |
| **Per-app machine-ID decoys** | HMAC-SHA256-derived, rotating decoy MAC, SMBIOS UUID, disk serial, GPU serial, and canvas seed per app; CLI and a `0600` local Unix-socket broker; issuance audit without values | Kernel/runtime hooks that actually feed these decoys to apps and browser fingerprint surfaces. Today an app or integration must request decoys from the broker |
| **Sandboxed local AI agent runner** | Rootless Linux sandbox: fresh user + network namespace, Landlock filesystem allowlist, cleared environment, private `HOME`/`TMPDIR`, resource limits, wall-clock timeout with process-group kill; fails closed if confinement is unavailable | A VM boundary. This is a process sandbox sharing the host kernel. Firecracker microVMs / Wasm, MCP/tool mediation, intent monitoring, and GPU support are Phase 3 |
| **Auditable operations** | Metadata-only JSONL audit trail (`0600`); `noctegis doctor` self-test; fail-closed behavior when logging fails | Tamper-evidence/signing, remote log sink, retention policies |
| **Verifiable supply chain** | CI (fmt, clippy, tests, audit), CycloneDX SBOM generation, reproducible build check | Signed releases, SLSA attestations, TPM/PQC attestation |

Everything else in the architecture — sensor countermeasures, TPM 2.0 and post-quantum attestation, microVM agent containment, OT/SCADA guardrails, formal verification, ZK federated threat intelligence — is **design-stage** in [RFC-0001](docs/rfc/0001-architecture-and-threat-model.md). [ROADMAP.md](ROADMAP.md) lists the phases, exit criteria, and open work.

## Quick start (Linux)

Requirements: Linux 5.13+ with Landlock and unprivileged user namespaces (tested on Linux 7.3), Rust 1.85+ (tested on 1.101). No root is needed for the endpoint tools.

```bash
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"

# 1. Create policy.json and a 0600 master.key, then self-test
noctegis --home ~/.config/noctegis init
noctegis --home ~/.config/noctegis doctor

# 2. Run the egress firewall proxy (foreground; Ctrl-C to stop)
noctegis --home ~/.config/noctegis firewall serve

# 3. In another shell, check policy and route traffic through it
noctegis firewall check www.google-analytics.com   # DENY (exit 3)
HTTP_PROXY=http://127.0.0.1:8787 HTTPS_PROXY=http://127.0.0.1:8787 your-app

# 4. Decoy identities for an app
noctegis decoy bundle --app firefox
noctegis decoy get --app firefox --kind mac

# 5. Run a local AI agent/tool with no network and only a workspace
noctegis agent run -- /bin/sh -c 'echo hello > out.txt && cat out.txt'

# 6. Inspect metadata-only audit events
noctegis audit tail --limit 20
```

The full walkthrough, policy reference, broker protocol, and limitations are in [docs/MVP.md](docs/MVP.md). `./scripts/demo.sh` runs a local, network-free smoke tour of all three MVP pieces.

## Architecture — five layers

| Layer | Scope | Status |
| --- | --- | --- |
| **1. Endpoint & Hardware Privacy Shield** | Zero-telemetry egress firewall, per-app machine-ID decoys, sensor countermeasures, media sanitization | **Phase 1 partial:** proxy, DLP, audit, decoy broker/CLI. Phase 2: kernel/runtime enforcement, DNS/TLS coverage, sensor countermeasures research |
| **2. Sovereign AI & Agent Containment** | Offline local models, cryptographic agent sandboxing, prompt-injection/tool-poisoning defense | **Phase 1 partial:** rootless sandbox runner. Phase 3: microVM/Wasm containment, capability policy, MCP/tool mediation |
| **3. Financial & Critical Infrastructure Shield** | Local fraud/behavioral defense, formally verified OT/SCADA guardrails, post-quantum cryptography everywhere | **Phase 4** (with banking and OT domain experts; no code yet) |
| **4. Self-Evolving Adversarial Engine** | Continuous automated red-teaming, ZK federated threat intelligence | **Phase 5** (research; no code yet) |
| **5. Hardware-Rooted Trust & Supply Chain** | TPM 2.0 / confidential-computing attestation, PQC identity, reproducible builds, open SBOMs | **Phase 1 partial:** CI, SBOM, reproducible build check. Phases 2–3: TPM/PQC attestation |

### Who it is for

| Sector / user | Deployment footprint | Primary protection | Status |
| --- | --- | --- | --- |
| Individuals, journalists, activists | Local Rust daemon + browser/OS privacy integration | Telemetry blocking, machine-ID decoys, agent containment | Alpha CLI (Linux) |
| Startups & tech firms | Single-binary proxy + sandbox runner, later Kubernetes sidecar | Secret-leak prevention, offline agent execution | Alpha CLI (Linux) |
| Banks & financial institutions | Later HA cluster + HSM/PQC integration | AI-led fraud, deepfake authorization bypass, ledger tampering | Design only — needs domain experts |
| Defense, nuclear & government | Later air-gapped appliance + verified OT guardrails + attestation | Deterministic OT/SCADA protection, zero external calls, attested zero trust | Design only — needs domain experts and hardware testers |

## Documentation

- [RFC-0001: Architecture, Threat Model, and Phased Roadmap](docs/rfc/0001-architecture-and-threat-model.md)
- [Threat model](docs/threat-model.md)
- [Phase 1 MVP guide](docs/MVP.md)
- [Reproducible builds and SBOM verification](docs/REPRODUCIBLE_BUILDS.md)
- [Roadmap](ROADMAP.md)
- [Naming and name conflicts](docs/NAMING.md)
- [Support](SUPPORT.md) · [Community guide](docs/COMMUNITY.md) · [Contributing](CONTRIBUTING.md)
- [Governance](GOVERNANCE.md) · [Security policy](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md) · [Citation metadata](CITATION.cff)

## Help wanted

Noctegis is currently maintained by one person and is looking for co-maintainers, security reviewers, domain experts, and hardware testers. You do not need to be a cryptography expert to help — threat-model review, docs, test cases, and reproducible-build checks are just as valuable. See the [call for co-maintainers and security reviewers](https://github.com/rdxhemadri/noctegis/issues/5).

- **Hardware testing:** TPM 2.0, AMD SEV-SNP, Intel TDX, ARM CCA, mobile/Android, OT/SCADA testbeds, banking/HSM testbeds, microVM hosts, and non-x86 Linux. The maintainer only has one Linux laptop, so these need community testers before their phases start. See the pinned [hardware-testing issue](https://github.com/rdxhemadri/noctegis/issues/4).
- **Engineering:** kernel/runtime decoy delivery (eBPF/namespaces), kernel-wide egress enforcement, TLS inspection design, Firecracker/Wasm sandbox backend, PQC, formal verification for OT rules.
- **Everything else:** read [CONTRIBUTING.md](CONTRIBUTING.md), pick an issue labeled `help wanted` or `good first issue`, or open a [Discussion](https://github.com/rdxhemadri/noctegis/discussions) with a proposal.

No CLA is required; contributions are accepted under the Apache-2.0 license with a DCO sign-off. Security reports go through [private vulnerability reporting](SECURITY.md), never public issues.

## License

Licensed under the [Apache License 2.0](LICENSE). Free to use, modify, and distribute, including for commercial and sovereign deployment.
