# RFC-0001: Noctegis Architecture, Threat Model, and Phased Roadmap

| Field | Value |
| --- | --- |
| RFC | 0001 |
| Title | Noctegis Architecture, Threat Model, and Phased Roadmap |
| Status | Draft — living architecture document |
| Date | 2027-01-01 |
| Author | rdxhemadri and Noctegis contributors |
| License | Apache-2.0 (same as the project) |
| Companion documents | [Threat model](../threat-model.md) · [MVP guide](../MVP.md) · [Roadmap](../../ROADMAP.md) · [Security policy](../../SECURITY.md) |

## Abstract

Noctegis is an open-source, decentralized security mesh that aims to protect critical
national infrastructure — banking, defense, energy, nuclear — and every individual
against invasive telemetry, fingerprinting, and AI-enabled visual and acoustic
surveillance. Its premise is **zero implicit trust**: no software, hardware vendor,
cloud provider, network, or AI model is trusted by default.

This RFC describes the target architecture, the trust model that connects its five
layers, the phases in which it can be built credibly, and what is explicitly **not**
claimed. It is deliberately written after a narrow Phase 1 MVP so that the design
stays grounded in code that exists, tests that run, and limitations that are stated.

**Phase 1 status (2027-01-02):** Linux-only alpha `0.1.0-alpha.2` implements a
cooperative HTTP/CONNECT egress proxy, per-app rotating decoy identity *issuance*, a
rootless process sandbox for local agents, metadata-only HMAC hash-chained audit
logging with `audit verify`, reproducible build verification, and a CycloneDX SBOM.
Everything in Layers 3–5 beyond that narrow scope is design-stage. See
[docs/threat-model.md](../threat-model.md) for the authoritative list of current gaps.

## 1. Motivation

Modern computing concentrates risk in a few structural assumptions:

- **Endpoints leak.** Operating systems, browsers, and applications expose stable
  machine identifiers (MAC address, SMBIOS UUID, disk/GPU serials, canvas and audio
  fingerprints) and stream telemetry to third parties by default. Individual
  identifiers are also strong cross-app and cross-site linkers.
- **AI agents have ambient authority.** Local and cloud agents often run with the
  user's full filesystem, network, and credential access. Prompt injection and
  poisoned tools can turn a helpful assistant into an unwitting insider.
- **Infrastructure trusts opaque components.** Financial, energy, and OT/SCADA
  systems depend on proprietary stacks, fragile protocols, and internet-connected
  vendor access. A single compromised dependency or unverified update can have
  physical consequences.
- **Threat intelligence is centralized and privacy-destroying.** Sharing indicators
  usually means sharing victim data with a vendor or hub, which becomes both a
  surveillance target and a single point of failure.
- **Protections are unverifiable.** Users and institutions cannot reproduce binaries,
  inspect dependency provenance, or confirm that a hardware root of trust is actually
  attesting what it claims.

Noctegis is an attempt to address these together, with one binary and one policy model
that scales from an individual's laptop to an air-gapped critical-infrastructure
appliance. It is not a single product: it is a mesh of cooperating, independently
verifiable components built around a small trusted core.

## 2. Goals and non-goals

### Goals

1. **Practical privacy for individuals.** Block telemetry and secret exfiltration
   where Noctegis can see it, make per-app machine identifiers unlinkable and rotating,
   and run local AI agents without ambient network or filesystem access.
2. **Sovereign containment for organizations.** Give operators a small, auditable,
   air-gap-capable component they can build reproducibly and explain to an auditor.
3. **Zero implicit trust.** Every component fails closed when a required control cannot
   be enforced; authority is explicit, scoped, and auditable.
4. **Defense in depth without security theater.** State clearly what is enforced in the
   kernel, what is cooperative in userspace, and what is still research.
5. **Community ownership.** Apache-2.0, public design, no CLA, reproducible builds,
   published SBOMs, and room for domain experts to co-maintain layers they know
   better than the current maintainer does.

### Non-goals for Phase 1 (and honest limits of any phase)

- **Not an antivirus or EDR.** Noctegis does not scan for malware or monitor arbitrary
  process behavior.
- **Not a anonymity network.** It does not replace Tor, a VPN, or operational security
  against a global adversary. Remaining metadata (IP addresses, timing, TLS
  fingerprints) is not hidden by Phase 1.
- **Not a guarantee against a compromised kernel or firmware.** Process sandboxes and
  userspace proxies assume the host kernel enforces Landlock, namespaces, and normal
  Unix permissions. Hardware roots of trust and confidential computing raise the bar
  but are not absolute.
- **Not a single control for life-safety systems.** OT/SCADA and banking layers require
  domain experts, formal models, independent assessment, and certification. Noctegis
  will not ship write-path controls for such systems without those.
- **Not a replacement for user judgment.** Anti-surveillance features reduce specific
  technical leaks; they cannot prevent a user from publishing sensitive information or
  installing a hostile application as the same Unix user.

## 3. Design principles

1. **Zero implicit trust, explicit capability.** Network destinations, filesystem
   paths, tool calls, and decoy identities are denied unless policy grants them.
2. **Fail closed on enforcement failure.** If the proxy cannot audit, it denies. If
   Landlock or user namespaces are unavailable, the agent does not start. Availability
   is sacrificed before an unaudited or unconﬁned action.
3. **Smallest trusted computing base.** A small dependency set, no custom cryptography,
   and a single Rust workspace for the endpoint core. External crates are pinned in
   `Cargo.lock` and tracked in the SBOM.
4. **Local-first and air-gap-ready.** Phase 1 and Phase 2 core functions work without
   any cloud service. Any future mesh component must be optional, self-hostable, and
   designable for offline or one-way transfer environments.
5. **Metadata minimization.** Audit logs record decisions, not payloads, secrets, or
   decoy values. New telemetry must justify its privacy cost.
6. **Crypto agility without crypto invention.** Use vetted libraries and standard
   algorithms; plan hybrid post-quantum migration; never ship a bespoke cipher or
   proof system without independent review.
7. **Verifiable claims.** Every security claim should point to code, a test, an audit,
   or be labeled as a non-claim. Reproducible builds and SBOMs are part of the threat
   model, not marketing.
8. **Reversibility and least surprise.** Decoys rotate, policies are explicit,
   `--force` operations are visible, and no control silently alters traffic without a
   documented path to observe or disable it.

## 4. System overview

```
                             LATER MESH PLANE (optional, Phase 3+)
                 ┌──────────────────────────────────────────────────────────┐
                 │  attestation verifier · signed policy distribution       │
                 │  ZK federated threat-intel aggregator (Phase 5)          │
                 └───────────────▲───────────────────────▲──────────────────┘
                                 │ attested control      │ proofs / signed rules
                                 │ channel               │
┌────────────────────────────────┴───────────────────────┴──────────────────────────┐
│                            NOCTEGIS NODE (local trust domain)                      │
│                                                                                   │
│  Layer 1 · Endpoint Privacy Shield      Layer 2 · Agent Containment               │
│  ┌────────────────────────────────┐     ┌──────────────────────────────────────┐  │
│  │ egress policy + proxy + DLP    │     │ sandbox runner                        │  │
│  │ decoy broker + runtime hooks   │     │ capability policy + tool broker       │  │
│  │ sensor / media sanitization    │     │ Firecracker / Wasm isolation (Phase 3)│  │
│  └──────────────┬─────────────────┘     └──────────────────┬───────────────────┘  │
│                 │                                          │                      │
│  Layer 5 · Hardware Root of Trust & Supply Chain           │                      │
│  ┌──────────────▼──────────────────────────────────────────▼───────────────────┐  │
│  │ TPM 2.0 sealing/attestation · measured boot · PQC identities · SBOM ·       │  │
│  │ reproducible & signed releases · audit chain                                │  │
│  └──────────────┬──────────────────────────────────────────────────────────────┘  │
│                 │                                                               │
│  Layer 3 · Domain Shields (separate packages, Phase 4)                          │
│  ┌──────────────▼────────────────┐   ┌────────────────────────────────────────┐  │
│  │ Banking / financial integrity │   │ OT/SCADA guardrails (passive-first)    │  │
│  └───────────────────────────────┘   └────────────────────────────────────────┘  │
│                                                                                   │
│  Layer 4 · Self-Evolving Adversarial Engine (Phase 5 research)                   │
│  ┌───────────────────────────────────────────────────────────────────────────┐    │
│  │ continuous red-team harness · ZK federated threat intelligence            │    │
│  └───────────────────────────────────────────────────────────────────────────┘    │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 4.1 Endpoint core (`noctegis-core` and `noctegis` CLI)

Phase 1 ships a single workspace with two crates:

- **`noctegis-core`** — library: policy parsing/validation, egress evaluation, DLP,
  decoy derivation, Unix-socket broker, HTTP/CONNECT proxy, audit writer, rootless
  sandbox runner.
- **`noctegis-cli`** — the `noctegis` binary: `init`, `doctor`, `firewall serve|check`,
  `decoy bundle|get|serve`, `agent run`, `audit tail`.

State lives in a Noctegis home (`--home`, `$NOCTEGIS_HOME`, or `$XDG_CONFIG_HOME/noctegis`):

| File | Mode | Role |
| --- | --- | --- |
| `master.key` | `0600` | 256-bit key for HMAC-SHA256 decoy derivation (Phase 1; TPM sealing planned) |
| `policy.json` | `0644` | Strictly parsed configuration (`deny_unknown_fields`) |
| `audit.jsonl` | `0600` | Append-only metadata-only event log |
| `decoy.sock` | `0600` | Local decoy broker socket while running |
| `workspace/` | user-owned | Default sandbox workspace |

The Phase 1 interfaces are intentionally small and documented in [docs/MVP.md](../MVP.md):
a JSON policy, a JSON-lines broker protocol, an HTTP proxy on loopback, and CLI exit
codes. Future layers should extend these rather than silently changing semantics.

### 4.2 What Phase 1 actually enforces

| Piece | Enforcement mechanism | Cooperative or kernel-enforced? |
| --- | --- | --- |
| Egress policy | Userspace HTTP/CONNECT proxy | **Cooperative** — only apps configured to use the proxy |
| Outbound secret DLP | Proxy scans plain-HTTP request line/headers/body | Cooperative; **not applied inside TLS** |
| Decoy issuance | HMAC-SHA256 with random master key; `0600` socket | Values are guaranteed per-app/rotating; **injection into apps is not implemented** |
| Agent filesystem | Landlock allowlist (`ABI::V1`, hard requirement) | **Kernel-enforced** within Landlock's model |
| Agent network | Fresh user + network namespace, loopback down | **Kernel-enforced** |
| Agent lifetime | rlimits + process-group timeout kill | Kernel-enforced for the group; **detached sessions can survive** |
| Audit integrity | `0600` file, fail-closed append, HMAC-SHA256 hash chain, `audit verify` | Local key (`master.key`); same-user malware/root can recompute; tail truncation needs an external head anchor; no TPM/remote sink |

## 5. Trust model and threat summary

The full asset inventory, adversary table, trust boundaries, and threat register live
in [docs/threat-model.md](../threat-model.md). This section records the architecture's
core trust assumptions.

### 5.1 Trust boundaries

- **TB1 — untrusted local processes ↔ Noctegis.** Same-user apps, browser extensions,
  telemetry SDKs, and agents are not trusted. They may call the loopback proxy, the
  decoy socket, or the CLI. In Phase 1, Noctegis itself runs as the same Unix user and
  offers no isolation from other processes of that user.
- **TB2 — Noctegis ↔ network.** The network is untrusted. Upstream TLS is end-to-end
  with the client and is not intercepted. Plain HTTP is inspected in memory; request
  payloads are not persisted by Noctegis.
- **TB3 — local user ↔ Noctegis home.** OS permissions protect against other local
  users. They do not protect against same-user malware or root.
- **TB4 — sandboxed agent ↔ host.** Kernel namespaces, Landlock, rlimits, and
  environment clearing are the boundary. It is a process boundary sharing the host
  kernel, not a virtual machine.
- **TB5 — build/release pipeline ↔ user.** `Cargo.lock`, `--locked`, CI, SBOM, and
  reproducibility checks are the current controls. Signed releases and independent
  build verification are later work.
- **TB6 (future) — mesh peers, attestation verifiers, OT networks.** Not implemented.
  Planned as mutually attested, least-privilege channels with explicit data
  minimization.

### 5.2 Adversaries in scope for the architecture

The model considers adtech/telemetry providers (A1), malicious or compromised apps
(A2), other local users (A3), on-path network attackers (A4), hostile or injected AI
agents (A5), supply-chain attackers (A6), advanced persistent threats against
critical infrastructure (A7), coercive/physical adversaries (A8), and honest-but-curious
cloud/AI providers (A9).

**Honest caveat:** Phase 1 is designed against A1/A3/A4-style adversaries and
cooperative apps, with kernel-enforced containment against A5 within the process
sandbox's limits. It does **not** defend against A2 running as the same Unix user
(which can read `master.key`, edit policy, and bypass the proxy), nor against A7-style
kernel/firmware compromise, nor against physical coercion. Later layers reduce some
of these gaps; none eliminates them all.

### 5.3 Highest-priority architectural gaps

1. **Same-user key and policy isolation.** A broker with peer credential checks and a
   TPM-sealed key (or per-app namespaces) is needed before decoys and audit become
   meaningful against local malware.
2. **Kernel-wide egress enforcement.** Per-app attribution and enforcement for apps
   that ignore proxy settings, plus DNS and QUIC policy.
3. **Decoy delivery.** The broker only issues values; real programs still read real
   identifiers until runtime/kernel/browser integration exists.
4. **HTTPS visibility.** Host-only CONNECT policy cannot inspect secrets or paths. Any
   TLS interception design must be opt-in, strongly key-isolated, and separately
   reviewed; an allowlist-first alternative may be safer.
5. **Stronger agent isolation.** Add seccomp, PID namespaces, cgroup v2 accounting and
   kill, memory limits, and eventually Firecracker/Wasm backends.
6. **Evidence-grade audit and releases.** Hash-chained/signed audit events, retention
   controls, signed releases, and reproducible-build verification by third parties.

## 6. Layer 1 — Endpoint & Hardware Privacy Shield

### 6.1 Scope

Protect the individual endpoint from surveillance and data exfiltration: telemetry,
tracking, fingerprinting, camera/microphone overreach, and leaky metadata in media.

### 6.2 Phase 1 (implemented, narrow)

- Loopback HTTP/CONNECT proxy with deterministic hostname policy and a curated
  28-entry telemetry catalog.
- DLP for high-confidence secret formats in plain-HTTP requests.
- HMAC-derived decoys for MAC, SMBIOS UUID, disk serial, GPU serial, and canvas seed;
  CLI and a local Unix-socket broker.
- Metadata-only audit log and fail-closed behavior when logging fails.

### 6.3 Phase 2 design direction

**Kernel-wide egress**

- Attribute connections to cgroups/processes using eBPF cgroup hooks or nftables
  redirection to the local proxy, with explicit per-app policy.
- Add DNS policy and encrypted-DNS detection; decide how to handle QUIC/HTTP3 (block
  or redirect) rather than silently ignoring it.
- Provide an authenticated Unix-domain proxy mode in addition to loopback, and deny
  private/loopback/metadata address classes by default unless explicitly allowed.
- If a kernel mechanism is unavailable, fail closed for managed profiles and say so in
  `doctor` rather than degrading silently.

**TLS policy**

- Do not ship a local MITM CA by default. Prefer explicit CONNECT host allowlists,
  per-app policy, and browser-level integrations where possible.
- If opt-in inspection is designed, it requires a separate RFC covering key storage
  (TPM/HSM), CA lifecycle, pinning interactions, transparency, and failure modes.
  Certificate validation by the client must never be weakened silently.

**Decoy delivery**

- Research and prototype runtime mechanisms that make apps see per-app decoys without
  modifying the real host identifiers: user/mount namespaces with synthetic
  interfaces and DMI tables where feasible, eBPF LSM/network hooks, desktop/browser
  integration for canvas/audio/font surfaces, and a peer-credential-checked broker.
- Guarantee that decoy values stay isolated per app and per epoch, and remain
  unavailable to an app when the broker denies issuance.
- Be explicit that browser fingerprinting is multi-dimensional; a canvas seed is a
  building block, not an anti-fingerprinting browser.

**Sensor countermeasures and media sanitization**

- Enforce camera/microphone access at the OS permission layer where possible; expose
  hardware kill-switch status; detect unauthorized capture indicators without claiming
  perfect detection.
- Strip sensitive EXIF/XMP/location metadata from user-selected media and document
  what cannot be removed (visual content, reflections, watermarks, timing).
- Treat adversarial perturbations for visual/acoustic privacy as **research**, not a
  shipped guarantee. Evaluate against published reconstruction and detection attacks,
  measure usability trade-offs, respect consent and legal constraints, and never
  market perturbation as making content "safe to share."

### 6.4 Layer 1 exit criteria (Phase 2)

- An app that ignores proxy environment variables can still be constrained under a
  managed profile, and `doctor` reports the coverage.
- Decoys for at least one real browser or desktop app are delivered per-app from the
  broker without exposing `master.key` to that app.
- `master.key` and policy are protected from same-user processes either via TPM
  sealing/measured boot or a least-privilege broker design reviewed by an independent
  security reviewer.
- Audit events are hash-chained and verifiable offline; retention and rotation are
  documented.
- Sensor/media features have a published evaluation and explicit non-claims.

## 7. Layer 2 — Sovereign AI & Agent Containment

### 7.1 Scope

Let people run local AI models and agentic tools **offline** while bounding what an
agent can read, write, reach, and spend, even when the model is manipulated through
prompt injection or poisoned tools.

### 7.2 Phase 1 (implemented, narrow)

`noctegis agent run` starts a child in fresh user + network namespaces, applies a
Landlock read/write allowlist for the workspace, clears the environment, sets
`HOME`/`TMPDIR`/XDG directories inside the workspace, applies rlimits, and kills the
process group on timeout. It fails closed if Landlock or unprivileged user namespaces
are unavailable. GPU devices, `/proc`, `/sys`, and host loopback services are not
available.

### 7.3 Phase 2–3 design direction

**Process hardening (Phase 2)**

- Add a seccomp filter, `RLIMIT_AS`/memory accounting, PID namespace, and cgroup v2
  lifetime enforcement so `setsid()` descendants and resource exhaustion are bounded.
- Add an optional read-only `/proc` subset and explicit GPU passthrough only under
  device-specific policy; default remains no GPU.
- Introduce a typed, deterministic capability policy (filesystem paths, binaries,
  network destinations, tool names) with signed policy bundles.

**MicroVM and Wasm containment (Phase 3)**

- Integrate Firecracker microVMs for untrusted native tools and a Wasm backend for
  portable, non-native tools, behind the same capability and audit interface.
- Provide a mediated broker for the few operations an agent legitimately needs:
  model inference endpoints, approved files, tool calls, and egress allowlists.
  Default is no network namespace; any access is explicit and audited.
- Keep semantic intent monitoring as defense-in-depth, never as the sole control;
  deterministic capability limits come first.

**Tool/MCP mediation**

- Define a tool schema with explicit side effects and capabilities; require user or
  policy approval for high-impact actions (payments, code execution, messaging).
- Treat model output and tool descriptions as untrusted input. Tool descriptions are
  signed/allowlisted; tool results are data, never instructions.
- Record metadata-only tool-call audit events; avoid storing prompts/secrets by default.

### 7.4 Layer 2 exit criteria

- A hostile local agent demonstrably cannot reach the network, read host files outside
  its grants, persist after timeout, or exhaust memory/PIDs beyond configured limits.
- A microVM escape is required to break the strongest containment mode, and the
  threat model states that residual risk accurately.
- Third-party AI tools can be integrated through a documented capability interface
  with tests and an audit trail.

## 8. Layer 3 — Financial & Critical Infrastructure Shield

### 8.1 Scope and status

Phase 4, no code. This layer requires co-maintainers and domain experts from banking,
energy, water, transport, and OT/SCADA before design is finalized. Noctegis will not
ship write-path controls for life-safety or high-value financial systems without
formal models, independent review, and appropriate certification.

### 8.2 Banking and financial integrity

- **Local fraud and behavioral defense:** on-device or institution-local models that
  flag anomalous transactions/authorization without sending raw customer data to a
  third-party cloud; differential privacy/aggregation where sharing is needed.
- **Deepfake-resistant authorization:** explicit liveness/challenge design, hardware
  authenticators, transaction signing, and policy that never treats a single voice or
  video check as sufficient for high-value transfers.
- **Ledger and integration integrity:** append-only evidence, deterministic replay of
  policy decisions, separation of duties, HSM/TPM-backed keys, and post-quantum
  migration plans for signatures and key exchange.
- **Explainability and audit:** model decisions must be reviewable by auditors and
  contestable by customers; model updates follow the same signed release and rollback
  discipline as code.

### 8.3 OT/SCADA guardrails

- **Passive-first by default:** monitor and alert on network/process behavior without
  inline write capability until the system is proven safe in a testbed.
- **Protocol-aware allowlists:** deterministic guardrails for common industrial
  protocols, with explicit normal/abnormal models and rate/range limits, not generic
  machine-learning anomaly detection as the primary control.
- **Formal core:** specify the guardrail state machine and safety invariants in a
  formal method (for example TLA+/Alloy for protocol behavior, or a verification
  toolchain for Rust code) and prove the implementation refines the model before any
  inline deployment.
- **Fail-safe and human override:** deterministic behavior on loss of power, network,
  or attestation; documented manual override with physical/auditable controls; no
  hidden cloud dependency.
- **Testbeds and certification:** validate against hardware-in-the-loop or
  high-fidelity simulators, and align with sector standards and independent assessors.

### 8.4 Layer 3 exit criteria

- Named domain co-maintainers and at least one external testbed partner.
- Formal specification + refinement argument for the safety-critical subset, plus a
  published threat model specific to OT or banking deployments.
- Independent security and safety review, and a documented certification/assurance
  path appropriate to each sector. Until then, remain passive/read-only in such
  environments.

## 9. Layer 4 — Self-Evolving Adversarial Engine

### 9.1 Scope and status

Phase 5 research, no code. The goal is continuous, privacy-preserving improvement
without centralizing victim data or allowing poisoned intelligence to spread.

### 9.2 Continuous automated red-teaming

- Run a local, reproducible harness that continuously probes the node's own policy,
  proxy, decoy, and sandbox configurations for bypasses (for example testing proxy
  bypass, DLP evasion, sandbox escape attempts, and policy inconsistencies) and
  proposes concrete diffs or alerts.
- Publish test corpora and reproducible results so defenders and reviewers can
  compare implementations. Red-team runs are audited and rate-limited; they must not
  become a self-exploitation DoS.
- Any adaptive policy updates require human review for high-impact changes and
  transparent rollback.

### 9.3 Zero-knowledge federated threat intelligence

The design goal is to let independent Noctegis nodes contribute and consume
security rules **without revealing victim identities, raw telemetry, or browsing
history**.

- **Canonical rule format:** small, deterministic, signed rule bundles (domain
  patterns, secret signatures, protocol allowlists) with bounded expressiveness so
  they can be analyzed and proven about.
- **Proofs over gossip:** a node can prove in zero knowledge that a proposed rule is
  well-formed, derives from locally observed evidence, and meets threshold support,
  without disclosing the underlying events. Proof systems must use audited libraries
  and transparent setups where possible; circuit correctness is a first-class review
  target.
- **Anti-poisoning:** Sybil resistance, diversity-weighted thresholds, proof-of-
  provenance, staged/canary rollout, and manual approval for high-impact or
  destructive rules. Proof of validity is not proof of good judgment.
- **Federated evaluation:** nodes can benchmark candidate rules against their own
  local data and share aggregate, differentially private results; raw data never
  leaves the node.
- **Operations:** offline/air-gapped transfer bundles for high-security sites, signed
  rule transparency logs, and a governance process for revoking bad rules.

### 9.4 Layer 4 exit criteria

- A formal rule semantics and soundness argument; at least two independent
  implementations of the proof/circuit or a verified library; public adversarial
  evaluation with a poisoning threat model.
- Demonstrated rule exchange where an observer learns nothing beyond the rule and
  aggregate validity, validated by external cryptographic review.

## 10. Layer 5 — Hardware-Rooted Trust & Supply Chain

### 10.1 Scope

A cross-cutting layer that gives users and institutions evidence that the code they
run is the code that was reviewed, that keys are held by hardware where available, and
that identities and attestations will survive post-quantum migration.

### 10.2 Phase 1 (implemented, partial)

- `Cargo.lock` committed; builds use `--locked`.
- CI runs formatting, clippy with warnings denied, tests, `cargo audit`, SBOM
  generation, and a two-build reproducible-build check.
- `scripts/generate-sbom.py` emits deterministic CycloneDX 1.5 JSON from `cargo
  metadata` and `Cargo.lock`.
- `scripts/verify-reproducible-build.sh` remaps source/target/registry paths and
  compares two release binaries byte-for-byte.

Not yet: signed releases/tags, SLSA provenance, commit signing requirements,
independent reproducibility verification, or action SHA pinning.

### 10.3 Phase 2–3 design direction

**TPM 2.0 and measured boot**

- Seal `master.key` and high-value policy to TPM PCRs (measured boot state) so that
  decoys cannot be derived from a copied file on another machine or after an
  unmeasured boot change. Provide an explicit recovery/rotation workflow.
- Record boot measurements and report TPM availability in `doctor`; fail closed for
  high-assurance profiles when unsealing fails.

**Confidential computing**

- Remote attestation for AMD SEV-SNP, Intel TDX, and ARM CCA on supported hardware,
  with hardware testers from the community. Attestation evidence includes nonce
  binding, measurement policy, and revocation.
- Use confidential VMs for the highest-risk agent workloads and for mesh control
  components where available; document firmware/cloud dependencies honestly.

**Post-quantum cryptography**

- Hybrid classical + PQC key exchange and signatures using NIST-standardized
  algorithms (ML-KEM / FIPS 203, ML-DSA / FIPS 204, SLH-DSA / FIPS 205) through
  audited libraries, with algorithm agility and test vectors.
- PQC identities for mesh nodes, attestation quotes, and signed policy/release
  artifacts; plan migration of any existing TPM/HSM-backed keys without pretending
  hardware is automatically PQC-ready.

**Supply chain**

- Signed releases and tags, commit signing for maintainers, pinned GitHub Actions by
  full commit SHA, least-privilege tokens, `cargo vet`/`cargo deny` where practical,
  and third-party rebuild verification.
- Publish SBOMs and checksums with every release; make the reproducible-build script
  part of release CI and document how an independent party can compare hashes.

### 10.4 Layer 5 exit criteria

- A release that an independent party can reproduce and compare by hash, with signed
  provenance and an SBOM matching the shipped binary.
- TPM sealing and remote attestation demonstrated on multiple vendors' hardware with
  published test results and a clear degradation policy.
- Hybrid PQC handshake/signature path reviewed by external cryptographers.

## 11. Phased roadmap and funding of effort

| Phase | Theme | Core deliverables | Status |
| --- | --- | --- | --- |
| **0** | Foundation | Naming/rename, license, repository hygiene | Done |
| **1** | Linux endpoint MVP | Egress proxy/DLP, decoy broker/CLI, rootless agent sandbox, hash-chained audit + verify, CLI, tests, CI/SBOM/reproducibility, docs, community files | **Shipped as `0.1.0-alpha.2`** (alpha, unaudited) |
| **2** | Endpoint hardening | Kernel-wide egress, decoy delivery, key isolation (TPM sealing/peer-credential broker), audit hash chain, seccomp/cgroup v2, TLS policy RFC, sensor/media research prototype, signed releases | Planned — needs contributors, testers, security review |
| **3** | Agent containment & attestation | MicroVM/Wasm backends, mediated tool/MCP capability broker, TPM 2.0 + remote attestation (SEV-SNP/TDX/CCA), hybrid PQC, signed provenance | Planned — needs hardware testers and cryptographic review |
| **4** | Critical-infrastructure shields | Banking/finance integrity pack; passive-first OT/SCADA guardrails with formal specs and testbeds | Planned — needs domain co-maintainers, testbed partners |
| **5** | Self-evolving defense | Continuous local red-teaming; ZK federated threat intelligence with anti-poisoning governance | Research |

Detailed exit criteria and open work items are maintained in [ROADMAP.md](../../ROADMAP.md).
Phases are not strictly serial: Layer 5 supply-chain work proceeds alongside every
phase, and community testers for Phases 3–4 can start early on hardware inventory and
test plans.

## 12. Interfaces and compatibility

- **Policy (`policy.json`)** is versioned (`version: 1`), rejects unknown fields, and
  is read by the proxy, decoy broker, and sandbox. Backward-compatible additions
  should bump the minor version only if existing configs remain valid; breaking
  changes require migration notes and a changelog entry.
- **Audit events (`audit.jsonl`)** are JSON objects with `ts_unix_ms`, `kind`, `actor`,
  `action`, `target`, `decision`, `reason`. New fields must be additive; values must
  never contain payloads, secrets, or decoy identifiers. Since `0.1.0-alpha.2`,
  chained events add `seq`, `prev_hash`, and `hash` (HMAC-SHA256 keyed by a
  domain-separated subkey derived from `master.key`); v1 lines without those fields
  remain readable and are reported as unchained. `noctegis audit verify [--from N]`
  checks local chain consistency within the limits documented in `docs/MVP.md`;
  external anchoring and rotation remain follow-up work.
- **Decoy broker protocol** is one JSON object per line over a Unix socket. It rejects
  unknown fields and oversized requests. Versioned additions must remain backward
  compatible or negotiate a new socket path.
- **CLI** follows semantic versioning after 1.0. Before 1.0, breaking changes are
  allowed but must be listed in [CHANGELOG.md](../../CHANGELOG.md).
- **Cross-platform:** Phase 1–2 target Linux. macOS, Windows, Android, and iOS support
  require platform-specific enforcement designs and maintainers; no portable
  security claims should be made before those exist.

## 13. Security claims we will not make

- "Anonymous" or "untraceable" while network metadata remains.
- "Blocks all telemetry" or "prevents all tracking" with a cooperative proxy and a
  curated catalog.
- "Protects against spyware" against same-user malware or root in Phase 1.
- "Sandboxed" in the sense of a VM boundary before microVM/Wasm backends exist.
- "Post-quantum secure" before hybrid PQC is implemented, reviewed, and tested in
  every relevant protocol.
- "Formally verified" before a machine-checked specification and refinement proof
  cover the deployed code.
- "Safe for critical infrastructure" before sector-specific validation,
  certification, and independent review.

## 14. Open questions for review

1. What is the most deployable kernel-wide egress mechanism across distributions
   (eBPF LSM/cgroup hooks vs nftables redirect vs both), and how should it fail when
   unavailable?
2. On machines without a TPM, what is the strongest practical isolation for
   `master.key` and policy from same-user apps? Peer-credential broker plus Landlock,
   per-app namespaces, or a small privileged helper?
3. Should Noctegis ever implement opt-in TLS inspection, or rely on CONNECT
   host-allowlists and browser integrations? If implemented, what are the acceptable
   CA/key-storage properties?
4. What minimum isolation should be mandatory for third-party AI agents: Landlock +
   seccomp + cgroup v2, gVisor, or Firecracker? What can community hardware test?
5. What audit retention, redaction, and tamper-evidence requirements fit journalists,
   small businesses, and regulated institutions?
6. How should ZK federated threat intelligence rules be expressed and governed so
   proofs are meaningful and poisoning is bounded?
7. Which domain experts and testbed partners can co-design the OT/SCADA and banking
   layers before any code is written?

## 15. How to contribute

- Review this RFC and [docs/threat-model.md](../threat-model.md) and open an issue or
  Discussion with corrections, missing abuse cases, or objections.
- Pick an item in [ROADMAP.md](../../ROADMAP.md) or an issue labeled `help wanted` /
  `good first issue`. See [CONTRIBUTING.md](../../CONTRIBUTING.md).
- Hardware testers: TPM 2.0, AMD SEV-SNP, Intel TDX, ARM CCA, mobile/Android,
  OT/SCADA testbeds, and non-x86 Linux are all needed. Open the hardware-testing issue
  with your platform details.
- Report vulnerabilities privately via [SECURITY.md](../../SECURITY.md) — never in a
  public issue.

## 16. Revision history

| Version | Date | Changes |
| --- | --- | --- |
| 0001-draft-1 | 2027-01-01 | Initial RFC accompanying Phase 1 alpha; defines five layers, trust model summary, phased exit criteria, and non-claims |
| 0001-draft-2 | 2027-01-02 | Alpha.2 status update: audit hash chain and `audit verify`, proxy/parser hardening, decoy broker concurrency, 58-entry catalog |
