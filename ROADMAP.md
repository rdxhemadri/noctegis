# Noctegis roadmap

This roadmap lists what is shipped, what comes next, and how we will know a phase is
finished. Architecture and threat-model rationale live in
[RFC-0001](docs/rfc/0001-architecture-and-threat-model.md) and
[docs/threat-model.md](docs/threat-model.md). Dates are deliberately absent: Noctegis
is volunteer-maintained, and dates would be guesses.

**Status legend:** Done · In progress · Planned · Research

## Phase 0 — Foundation (Done)

- [x] Naming research, choice of **Noctegis**, and repository rename to
      `rdxhemadri/noctegis`; conflicts recorded in [docs/NAMING.md](docs/NAMING.md).
- [x] Apache-2.0 license, README, community files, issue/PR templates, Dependabot,
      CODEOWNERS.
- [x] Rust workspace with `noctegis-core` and `noctegis-cli` (initial `0.1.0-alpha.1`).

## Phase 1 — Linux endpoint MVP (Shipped, alpha `0.1.0-alpha.2`)

Shipped and tested on one Linux machine; **not externally audited**.

- [x] Policy engine with strict parsing, deterministic precedence, curated 58-entry
      telemetry catalog, wildcard hostname rules.
- [x] Local HTTP/CONNECT egress proxy on loopback with fail-closed DLP and body limits
      for plain HTTP; `Expect: 100-continue`, strict RFC 9110 request/header parsing,
      canonical `Content-Length` enforcement, and a `proxy.max_connections` cap
      (`503` with `Retry-After`).
- [x] Per-app rotating decoys (MAC, SMBIOS UUID, disk serial, GPU serial, canvas seed)
      via HMAC-SHA256, `0600` Unix-socket broker (per-client workers, max 32), CLI, no
      values in audit.
- [x] Rootless agent sandbox: user + network namespaces, Landlock allowlist, cleared
      environment, rlimits, timeout + process-group kill, protected-home checks,
      fail-closed prerequisites.
- [x] Metadata-only audit trail: exclusive `flock` + single-write JSONL appends,
      HMAC-SHA256 hash chain, fail-closed tail verification, bounded `audit tail`, and
      `audit verify [--from N]`.
- [x] `noctegis init`, `doctor` (including home/key mode checks and non-loopback
      warning), `firewall`, `decoy`, `agent`, `audit` commands.
- [x] 72 unit/integration tests, clippy `-D warnings`, rustfmt, MSRV 1.85 check.
- [x] CI workflow: fmt, clippy, tests (stable + MSRV), `cargo audit`, CycloneDX SBOM,
      two-build reproducibility check.
- [x] Hardening docs: [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md),
      [GOVERNANCE.md](GOVERNANCE.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
      [CHANGELOG.md](CHANGELOG.md).

### Known Phase 1 gaps

See [docs/threat-model.md](docs/threat-model.md) for the full register. The items that
drive Phase 2 most:

- The proxy is cooperative; apps can bypass it.
- HTTPS/CONNECT is host-level only; no TLS inspection, DNS, or QUIC coverage.
- Decoys are issued, not injected into apps or the kernel.
- Same-user processes can read `master.key`, edit policy, and recompute or truncate the
  hash-chained audit log (there is no external head anchor yet).
- Sandbox lacks seccomp, memory limits, PID namespace, and cgroup kill for detached
  children.
- No signed releases or third-party reproducibility verification.

## Phase 2 — Endpoint hardening (Planned; next)

Goal: make the endpoint controls enforceable rather than advisory for managed
profiles, and protect the Noctegis home from same-user apps.

### 2.1 Key and policy isolation

- [ ] Design and review a broker/daemon with Unix peer-credential checks and a
      capability-scoped socket; define behavior when a same-user process races the
      socket.
- [ ] TPM 2.0 sealing of `master.key` (and optionally policy) to PCR state, with
      recovery/rotation UX; fallback for machines without TPM documented honestly.
- [x] Tighten existing home permissions on `init` and verify them in `doctor`
      (address T-CL-01); open key/audit files with `O_NOFOLLOW` (T-CL-02).
- [ ] Memory hygiene: zeroize key material where feasible, document residual CLI
      exposure.

### 2.2 Kernel-wide egress and policy

- [ ] Prototype cgroup/eBPF or nftables enforcement that redirects managed apps to the
      local proxy (or denies non-proxied traffic), with explicit fallback.
- [ ] Per-app policy and attribution; authenticated Unix-socket proxy mode; deny
      loopback/private/metadata destinations by default where policy says so.
- [ ] DNS policy and QUIC/HTTP3 handling; decide on DoH detection.
- [ ] Separate RFC for TLS inspection vs CONNECT allowlist-first approach; no MITM CA
      by default.
- [ ] Proxy hardening: fuzzing of the HTTP parser, upstream framing differential tests
      (global connection cap shipped in `0.1.0-alpha.2`).

### 2.3 Decoy delivery

- [ ] Prototype at least one real per-app decoy delivery path (user/mount namespaces,
      eBPF, browser/desktop integration) with tests.
- [ ] Peer-credential-checked broker protocol; consider per-app allowlists for app
      names and kinds.
- [ ] Browser fingerprint surface integration research (canvas seed alone is not
      enough).

### 2.4 Sandbox hardening

- [ ] seccomp syscall filter appropriate to common CLI/model workloads.
- [ ] Memory limit (`RLIMIT_AS` or cgroup memory.max), PID namespace, cgroup v2 kill
      to contain `setsid()` descendants.
- [ ] Workspace quota/retention helper and audit-friendly cleanup.
- [ ] Optional read-only `/proc` subset and explicit GPU passthrough policy (opt-in,
      off by default).

### 2.5 Sensor countermeasures and media sanitization

- [ ] Research prototype: OS camera/mic permission audit and hardware kill-switch
      status reporting.
- [ ] EXIF/XMP/location metadata stripping CLI/library with a clear list of what it
      cannot remove (visual content, reflections, timing).
- [ ] Published evaluation plan for adversarial perturbation research; no shipping
      claims until tested against reconstruction attacks and reviewed for ethics and
      legality.

### 2.6 Audit and releases

- [x] Hash-chained, HMAC-signed audit events with `noctegis audit verify [--from N]`;
      legacy v1 lines stay readable and are reported as unchained.
- [ ] Audit log size-based rotation/retention (`audit.max_bytes`, kept segments) and
      external head anchoring to detect tail truncation and whole-file replacement.
- [ ] Signed commits/tags and releases; SLSA-style provenance; pin GitHub Actions by
      commit SHA; document independent rebuild verification.
- [ ] Implement `cargo deny`/`cargo vet` (or equivalent) policy if maintainers find it
      sustainable.

### Phase 2 exit criteria

- Managed-profile egress is enforced beyond cooperative proxy settings and `doctor`
  reports coverage.
- At least one real app receives per-app decoys from the broker without access to
  `master.key`.
- Key isolation design is reviewed by an independent security reviewer and tested on
  TPM and non-TPM machines.
- Sandbox contains detached descendants and memory/PID exhaustion; fuzz testing shows
  no known parser crashes in proxy/broker.
- Audit log is tamper-evident and a release can be independently reproduced and
  signature-verified.

**Help wanted:** TPM 2.0 testers, eBPF/nftables developers, browser/runtime privacy
engineers, Rust security reviewers, packaging maintainers for major distros.

## Phase 3 — Agent containment and hardware-rooted trust (Planned)

Goal: VM-grade containment for untrusted AI agents and verifiable node identity.

- [ ] Firecracker microVM backend behind `noctegis agent run` (or a subcommand) with
      minimal device model and no ambient network.
- [ ] WebAssembly backend for portable tools.
- [ ] Capability/tool mediation broker (MCP/tool schema, signed tool descriptions,
      explicit approval for high-impact actions).
- [ ] TPM 2.0 measured boot and remote attestation with nonce binding; `doctor`
      evidence output.
- [ ] AMD SEV-SNP, Intel TDX, and ARM CCA attestation support with community testers
      and published reports.
- [ ] Hybrid post-quantum key exchange and signatures (ML-KEM, ML-DSA, SLH-DSA) via
      audited libraries, test vectors, and migration notes.
- [ ] Attestation-gated mesh channels (optional control plane, self-hostable,
      air-gap-friendly).

### Phase 3 exit criteria

- Escaping the strongest agent mode requires a hypervisor/VM escape, not a sandbox
  process weakness.
- Attestation verified independently on at least two hardware vendors; degradation
  policy is documented and fails closed for high-assurance profiles.
- PQC hybrid path reviewed by external cryptographers and interoperable with a second
  implementation.

**Help wanted:** hardware testers (TPM 2.0, SEV-SNP, TDX, CCA, non-x86 Linux), Firecracker
and Wasm engineers, cryptography reviewers, MCP/tool-integration developers, model
runtime maintainers.

## Phase 4 — Financial and critical-infrastructure shields (Planned, design-stage)

Goal: domain-specific protections built with co-maintainers who know these systems.
Noctegis will not ship write-path controls for safety-critical environments without
formal models, independent assessment, and sector certification.

- [ ] Recruit banking and OT/SCADA co-maintainers and at least one testbed partner per
      sector.
- [ ] Banking design RFC: local fraud/behavioral defense, deepfake-resistant
      authorization, ledger integrity, HSM/PQC key handling, explainability.
- [ ] OT/SCADA design RFC: passive-first monitoring, deterministic protocol-aware
      allowlists, rate/range limits, fail-safe behavior, manual override.
- [ ] Formal specification of the OT guardrail state machine and safety invariants;
      refinement proof against the implementation before any inline deployment.
- [ ] Hardware-in-the-loop testbed; publish threat model, test results, and residual
      risk.
- [ ] Sector-specific deployment guides and compliance mapping (with experts).

### Phase 4 exit criteria

- Co-maintainers and testbed partners named for each active sector.
- Machine-checked specification + refinement argument for the safety-critical subset.
- Independent security/safety review and documented certification path. Until then,
  remain read-only/passive in live critical environments.

**Help wanted:** banking security architects, fraud/deepfake experts, OT/SCADA
engineers, protocol specialists (Modbus, DNP3, OPC UA), formal-methods researchers,
testbed partners. Open a Discussion before writing code.

## Phase 5 — Self-evolving adversarial engine and ZK threat intelligence (Research)

Goal: continuously improve defenses without centralizing victim data or enabling
poisoned intelligence. No implementation is committed until the cryptography and
governance are reviewed.

- [ ] Research: local continuous red-team harness with reproducible bypass tests and
      policy-fix suggestions.
- [ ] Formal rule semantics for threat-intel bundles with bounded expressiveness.
- [ ] ZK federated aggregation design: prove rule well-formedness/provenance and
      threshold support without revealing raw telemetry; anti-Sybil and anti-poisoning
      incentives.
- [ ] Prototype with audited proving libraries and transparent setup where possible;
      publish circuits and independent review.
- [ ] Governance for rule signing, staged rollout, canary evaluation, and revocation;
      offline transfer bundles for air-gapped sites.
- [ ] Federated local evaluation with differential privacy for shared aggregates.

### Phase 5 exit criteria

- Formal soundness argument and external cryptographic review of proof circuits.
- Demonstrated poisoning resistance under a public adversarial evaluation.
- Documented governance and rollback, with no single operator able to push a
  high-impact rule silently.

**Help wanted:** applied cryptographers, ZK circuit engineers, formal-methods
researchers, threat-intel and red-team practitioners, privacy lawyers.

## Cross-cutting: community and sustainability

- [ ] Add at least two co-maintainers and a security reviewer (see
      [GOVERNANCE.md](GOVERNANCE.md)).
- [ ] Enable branch protection / required CI checks and signed releases; add a
      funded security audit once resources allow.
- [ ] Publish a monthly-or-so development update in GitHub Discussions and keep the
      changelog current.
- [x] Add reproducible-build verification instructions for downstream packagers
      ([docs/REPRODUCIBLE_BUILDS.md](docs/REPRODUCIBLE_BUILDS.md)).
- [ ] Expand testing: fuzzing (proxy, policy, broker), Miri/loom where relevant,
      static analysis, and real-desktop integration tests.

## How to help

- Read [CONTRIBUTING.md](CONTRIBUTING.md) and pick an issue labeled `help wanted` or
  `good first issue`.
- Test on hardware the maintainer does not have (TPM 2.0, SEV-SNP, TDX, ARM CCA,
  mobile, OT/SCADA, non-x86 Linux) and post results in the hardware-testing issue.
- Review [docs/threat-model.md](docs/threat-model.md) and challenge any claim that
  overstates what the code does.
- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
