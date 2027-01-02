# Noctegis threat model

**Version:** 1.1 (Phase 1 alpha, `0.1.0-alpha.2`) · **Date:** 2027-01-02
**Companion documents:** [RFC-0001](rfc/0001-architecture-and-threat-model.md) ·
[MVP guide](MVP.md) · [Security policy](../SECURITY.md)

This document describes what Noctegis is trying to protect, who it is protecting it
from, where trust boundaries lie, and — most importantly — **what the current code
does not protect against**. It is a living document. Threat-model review, missing
abuse cases, and corrections are welcome as issues or Discussions; suspected
vulnerabilities should follow [SECURITY.md](../SECURITY.md).

Statuses used in the register:

- **Mitigated** — a control addresses the threat within the stated Phase 1 scope, with
  tests or code evidence.
- **Partial** — some protection exists, but a meaningful gap remains.
- **Not yet** — a known gap assigned to a later phase.
- **Out of scope** — explicitly not defended by Phase 1 (and, where noted, by any phase
  yet designed).

## 1. Scope, method, and assumptions

Phase 1 is a Linux endpoint MVP with four deliverables: an egress proxy, a decoy
identity broker, a local agent sandbox, and the home/audit/CLI plumbing around them.
Later-layer threats (sensor countermeasures, TPM/PQC attestation, microVMs, OT/SCADA,
banking, ZK threat intelligence) are listed separately as **deferred design threats**
so reviewers can see they are not forgotten and are not falsely claimed as handled.

The analysis combines asset-centric review (what would hurt if lost or corrupted) with
adversary-centric review (who could attempt it and with what access).

**Assumptions Phase 1 relies on:**

1. The host kernel, firmware, and hardware are not compromised. Landlock and
   unprivileged user namespaces work as documented by the kernel.
2. The operating system enforces normal Unix permissions and process isolation. The
   user's login account is not already compromised by malware, and the user is not
   running Noctegis as root.
3. The Noctegis binary was built from this source or obtained from a trusted build
   matching the published SBOM/reproducibility check.
4. For HTTPS, the *client application* correctly validates the upstream server's TLS
   certificate. Noctegis's Phase 1 CONNECT tunnel does not add or weaken TLS endpoint
   authentication; it relays bytes.
5. The user reviews policy, read-only grants, and workspace contents. Noctegis does not
   know which files are sensitive beyond the Noctegis home.

**Validation status:** the Phase 1 code passes 42 unit/integration tests, clippy with
warnings denied, and a local reproducible-build check. It has **not** been externally
audited, fuzzed, or formally verified.

## 2. Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| AS-1 | `master.key` (256-bit decoy master key) | Whoever holds it can derive every decoy identity for every app and epoch, linking what Noctegis tries to unlink |
| AS-2 | Integrity of issued decoys (per-app isolation, rotation, unpredictability) | Decoys are only useful if apps cannot correlate them across apps/epochs or predict them without the key |
| AS-3 | Policy and configuration (`policy.json`) | Controls what traffic is allowed and how sandboxed runs behave |
| AS-4 | User payloads and secrets traversing the proxy | Credentials and personal data must not leak to telemetry endpoints or into logs |
| AS-5 | Audit trail (`audit.jsonl`) | Operators need to reconstruct allow/deny decisions; leakage of metadata or secrets is itself a privacy harm |
| AS-6 | Host filesystem, processes, and network namespace vs. a sandboxed agent | A jailbroken or malicious agent must not read host files, reach the network, or persist beyond its run |
| AS-7 | Agent workspace and explicitly granted read-only files (models, tools) | Correct outputs depend on workspace integrity; granted files may be sensitive |
| AS-8 | Build and release artifacts (binary, SBOM, checksums) | Users and institutions must be able to reproduce and verify what they run |
| AS-9 | User identity and browsing/traffic metadata on the local machine | Home permissions, socket permissions, and audit content can leak habits or identifiers |
| AS-10 | Later-phase assets: TPM/PQC keys, attestation evidence, OT command streams, banking models, federated threat rules | Out of Phase 1 scope; recorded in RFC-0001 |

## 3. Trust boundaries and data flows

```
                 untrusted apps, telemetry SDKs, browser extensions, AI agents
                                         │
        TB1: local process / loopback sockets / env proxy settings / CLI args
                                         ▼
   ┌─────────────────────────────── Noctegis (same Unix user) ───────────────────────────────┐
   │  CLI  ──►  policy engine  ──►  HTTP/CONNECT proxy  ──►  DLP scan  ──►  audit append     │
   │   │               │                    │                               │               │
   │   │               └── policy.json      │                               ▼               │
   │   ├──►  decoy broker (decoy.sock 0600) ──► HMAC(master.key)      audit.jsonl (0600)   │
   │   └──►  sandbox runner ──► child process                                               │
   └───────────────────────────────────────┬────────────────────────────────────────────────┘
                                           │
           TB2: network (proxy → DNS/Internet, plaintext HTTP, opaque CONNECT)
                                           ▼
                         upstream servers, local services, network attackers

   TB3: OS permissions between Noctegis home (0700/0600) and other local users
   TB4: kernel boundary of the sandbox (user+net namespaces, Landlock, rlimits)
   TB5: build/release pipeline → user's binary (dependencies, CI, GitHub, crates.io)
   TB6 (later): Noctegis node ↔ remote attestation verifier / mesh peers / OT network
```

### Boundary descriptions

| Boundary | What crosses it | Controls in Phase 1 |
| --- | --- | --- |
| **TB1 — app ↔ Noctegis** | HTTP requests to the loopback proxy; JSON decoy requests on a Unix socket; CLI arguments; sandbox command and its stdio | Loopback-only bind by default; proxy has no authentication; broker socket mode `0600` inside a `0700` home; app names and JSON validated; strict request parsing |
| **TB2 — Noctegis ↔ network/upstreams** | Hostnames/ports, plain HTTP request lines/headers/bodies (inspected), TLS ciphertext via CONNECT (not inspected) | Egress policy by hostname; DLP and size limits on plain HTTP only; timeouts; upstream TLS is end-to-end with the client, not intercepted |
| **TB3 — user ↔ Noctegis home** | `policy.json`, `master.key`, `audit.jsonl`, `decoy.sock` | Home created or tightened to `0700` by `init`; key, audit and socket `0600` (file modes enforced on open); home files opened with `O_NOFOLLOW | O_CLOEXEC`; `doctor` verifies modes and ownership; unknown policy fields rejected. **Same-user processes and root can read them.** |
| **TB4 — sandboxed agent ↔ host** | Syscalls, filesystem, environment, network, signals, process lifetime | New user + network namespace; Landlock allowlist (hard requirement); cleared environment; private `HOME`/`TMPDIR`; rlimits; timeout + process-group kill; protected-home checks; fail closed |
| **TB5 — build/release ↔ user** | Source, dependencies, CI actions, binary, SBOM, reproducible hash | `Cargo.lock` + `--locked`; minimal dependencies; CI fmt/clippy/tests/audit; CycloneDX SBOM; reproducible build script. **No signed releases yet.** |
| **TB6 — later mesh/attestation/OT boundaries** | Attestation quotes, PQC keys, threat-intel proofs, OT protocol commands, banking data | Not implemented; design requirements in RFC-0001 §8–10 |

### Data inventory

| Data | Where it exists | Retention | Protection / notes |
| --- | --- | --- | --- |
| Plain-HTTP request line, headers, body | In proxy memory during inspection; forwarded to upstream | Transient (not persisted by Noctegis) | Scanned for secrets; never written to audit; upstream and network observers can see it |
| HTTPS payload | Opaque relay through proxy | Transient | Not inspected; proxy sees target host:port only |
| Egress audit event | `audit.jsonl` | Until user deletes or rotates the file; no built-in rotation | Host:port, method/CONNECT, allow/deny, reason code (rule name or DLP rule names), timestamp; file `0600` |
| Decoy request metadata | `audit.jsonl` | Same as above | App name and kind/bundle reason; **not** decoy values |
| Decoy values | Returned on stdout (CLI) or Unix socket (broker); derived on demand from key | Not stored by Noctegis | Caller is responsible for not logging them; `audit.jsonl` never contains them |
| `master.key` | `<home>/master.key` (`0600`); loaded into process memory | Until `init --force` rotates it | No TPM sealing, no memory zeroization, no HSM; same-user apps can read the file |
| `policy.json` | `<home>/policy.json` | Until user edits | Parsed with `deny_unknown_fields`; validated |
| Agent command, arguments, stdio, workspace | Child process and `<home>/workspace` (or `--workdir`) | Workspace persists; audit stores program basename + outcome only | Arguments may contain secrets visible to the child; workspace is caller-owned plain files |
| Agent read-only grants | Passed to Landlock rules | Per run | Exposes everything under each grant; grants containing the Noctegis home are refused |
| Build metadata / SBOM | `dist/noctegis.cdx.json`, CI artifacts | Release artifact | Lists dependencies, licenses, hashes; no secrets |

## 4. Adversaries

| ID | Adversary | Capabilities assumed | Not assumed |
| --- | --- | --- | --- |
| **A1** | Adtech/analytics/telemetry SDK or service | Ships code in apps, operates collection endpoints, uses evolving domains/CNAMEs/IP literals | Controls the OS, kernel, or Noctegis's policy |
| **A2** | Malicious or compromised app / browser extension | Runs as the user, ignores proxy settings, can open raw sockets, read any file the user can read (including Noctegis home unless isolated), ask the broker for decoys under any app name | Root, kernel compromise |
| **A3** | Other local user / unprivileged local attacker | Can connect to loopback ports, list processes, read world-readable files; cannot read `0700` dirs or `0600` files | Root, same user account |
| **A4** | Network attacker / ISP / on-path observer | Observe, block, or modify plaintext HTTP; observe DNS/SNI; cannot break correctly validated TLS | Breaking TLS cryptography, compromising upstream server |
| **A5** | Malicious or hijacked AI agent / prompt injection / poisoned tool or model | Controls the command and arguments executed inside the sandbox, files it can write in the workspace, and data it can read from granted paths; may try to escape, persist, or exhaust resources | Escaping Landlock or the empty network namespace without a kernel vulnerability |
| **A6** | Supply-chain attacker | Compromised dependency, maintainer account, CI action, or release artifact | Breaking SHA-256, compromising the local Rust toolchain silently (not detected yet) |
| **A7** | Nation-state / insider targeting critical infrastructure | Advanced persistent access, hardware/firmware implants, legal compulsion, long time horizons | Out of scope for Phase 1; addressed only in later-phase designs and requires independent audits |
| **A8** | Coercive or physical adversary | Demands data or keys, seizes the device | Out of scope; no duress, secure erase, or hardware anti-tamper claims |
| **A9** | Honest-but-curious cloud or AI provider | Operates APIs and telemetry, wants prompts/data/identifiers | Not applicable to sandboxed offline runs; Phase 1 has no cloud components |

**Important A2 caveat:** because Noctegis runs as the same Unix user as the apps it
protects, a malicious app (A2) can read `master.key`, edit `policy.json`, delete
`audit.jsonl`, or bind a fake broker when the real one is not running. Phase 1's decoy
and audit guarantees hold against **A1/A3/A4-style adversaries and cooperative apps**,
not against same-user malware. Isolating Noctegis's key and policy from same-user apps
(TPM sealing, broker with peer credentials, namespaced per-app views) is a Phase 2
priority called out in RFC-0001 §5.3, §6.3, and §10.3.

## 5. Threat register — Phase 1

### 5.1 Egress firewall and DLP

| ID | Threat | Adversary | Asset / boundary | Status | Mitigation / remaining gap |
| --- | --- | --- | --- | --- | --- |
| T-EG-01 | Telemetry beacon to a catalog host through the proxy | A1 | AS-4, TB1/TB2 | **Mitigated** (in scope) | Proxy evaluates every HTTP host and CONNECT host; catalog blocks by default; explicit deny wins; decision and host audited; tests cover HTTP and CONNECT denials |
| T-EG-02 | App bypasses the proxy entirely (ignores env vars, raw sockets, QUIC/HTTP3, DoH, direct DNS) | A1/A2 | AS-4, TB1 | **Not yet** | Phase 1 is a cooperative proxy. Kernel-wide enforcement (cgroup/eBPF connect hooks, nftables redirect, DNS policy) is Phase 2. Documented prominently in README and MVP guide |
| T-EG-03 | Secrets or forbidden paths carried inside HTTPS CONNECT tunnels | A1/A2 | AS-4 | **Not yet / by design** | No TLS interception in Phase 1; CONNECT is host-policy only. DLP and body limits do not apply inside TLS. A TLS interception design with a local CA is deferred to a future RFC because of its own security/UX risks |
| T-EG-04 | Catalog evasion via new domains, CNAME cloaking, IP literals, or unlisted telemetry | A1/A6 | AS-4 | **Partial** | Users can add `egress.deny` rules or switch to `default_action: "deny"` allowlist mode; catalog is curated and reviewable; no dynamic intelligence or CNAME/IP resolution checks yet |
| T-EG-05 | Request smuggling or framing ambiguity between client, proxy, and upstream (CL.TE, duplicate headers, obsolete folding, absolute-form/Host mismatch) | A1/A2/A4 | AS-4, TB1/TB2 | **Mitigated** (documented cases) | Reject `Transfer-Encoding`, multiple `Content-Length`, and any `Content-Length` that is not canonical ASCII decimal digits (so `+5`, `0x5`, `5,5` are rejected); reject obs-fold, duplicate `Host` headers, header names outside the RFC 9110 `tchar` set, invalid header values, oversized headers/targets, `//`-prefixed origin-form/absolute paths, and bytes beyond the declared body or sent without `Content-Length` (table-driven corpus in `tests/proxy.rs`); handle `Expect: 100-continue` with an interim response only after policy/framing checks and never forward `Expect` (other expectations get `417`); strip hop-by-hop headers including `Upgrade`; rewrite `Host` from the evaluated authority; force `Connection: close`. Not fuzzed yet; upstream framing differentials remain a residual risk |
| T-EG-06 | Proxy abused as an open relay by non-loopback clients | A3/A4 | AS-3/AS-4, TB1 | **Mitigated** (binding) | Refuses non-loopback bind unless `--allow-non-loopback` is passed; docs warn the proxy is unauthenticated |
| T-EG-07 | Another local user uses the loopback proxy or reaches local services through it (no authentication; DNS rebinding/private-IP targets allowed) | A3 | AS-4, TB1 | **Partial** | Loopback-only bind limits exposure to the local host, but any local user can connect to `127.0.0.1:8787` while it runs, and the proxy will connect to whatever a hostname resolves to (including loopback/private addresses). No auth, no per-user restriction, no private-range deny rule. Planned: authenticated Unix-socket mode and destination address-class policy in Phase 2 |
| T-EG-08 | Secret leak into audit log or error response | A2/A4 | AS-4/AS-5 | **Mitigated** | Only DLP rule names are written (`dlp_block:<rule>`); response body says which rule matched and never echoes the secret; tests assert the token is absent from response and audit log |
| T-EG-09 | False negative or false positive in DLP rules | A1 (defense evasion) | AS-4 | **Partial** | Rules target high-confidence formats only (private keys, common API token prefixes); custom/encoded/split secrets are missed; benign text can rarely match and be blocked. DLP is a safety net, not a guarantee |
| T-EG-10 | Local denial of service (connection flood, many threads, large body up to 64 MiB, slow client) | A2/A3 | Availability | **Partial** | Per-socket read/write timeouts; bounded header/target sizes; body limit from policy (default 1 MiB, max 64 MiB); global concurrent-connection cap `proxy.max_connections` (default 256, 1–4096); excess connections get `503` with `Retry-After: 1` without spawning a thread. Still one thread per admitted connection, no rate limit, and each admitted request may reserve up to the configured body limit; local clients only |
| T-EG-11 | Policy tampering, or audit log deletion/modification by same-user malware | A2 | AS-3/AS-5 | **Partial** | Events appended since audit format v2 form an HMAC-SHA256 hash chain (`seq`, `prev_hash`, `hash`) keyed by a domain-separated subkey derived from `master.key`; appends take an exclusive `flock` on `audit.lock`, verify the tail, and fail closed if the tail is malformed or tampered; `noctegis audit verify [--from N]` detects modified/reordered/removed events, sequence gaps, unknown/partial fields, and legacy lines after the chain; legacy v1 lines stay readable and are reported as unchained. Residual: same-user malware or root can read `master.key` and recompute or rewrite the file; truncating the newest tail or replacing the whole file is undetectable without an externally recorded head hash; no TPM sealing, remote log sink, or rotation yet |
| T-EG-12 | Audit log grows without bound / fills disk | — | Availability | **Partial** | No built-in rotation or size cap yet; operators must manage it. `audit tail` reads backwards in bounded chunks and scans at most the last 16 MiB, so inspecting a huge log does not exhaust memory. Unwritable audit causes fail-closed denials rather than silent allow |
| T-EG-13 | Audit metadata leaks user destinations/apps to anyone reading the file | A2/A3 | AS-5/AS-9 | **Partial** | File is `0600` (enforced on append and checked by `doctor`) inside a `0700` home (tightened by `init` and checked by `doctor`); metadata includes hostnames, app names, program names and outcomes; no encryption, redaction, or retention policy |
| T-EG-14 | Proxy's own upstream TLS validation / MITM | A4 | AS-4 | **Not applicable / relies on client** | Proxy does not terminate TLS; client validates the server. CONNECT hostnames are evaluated as sent and are not pinned to a resolved IP; a malicious DNS answer can steer an allowed hostname anywhere |

### 5.2 Per-app decoy identities

| ID | Threat | Adversary | Asset / boundary | Status | Mitigation / remaining gap |
| --- | --- | --- | --- | --- | --- |
| T-DC-01 | App reads the real hardware IDs instead of a decoy | A1/A2 | AS-2, TB1 | **Not yet** | Phase 1 has no kernel/runtime hooks. Only apps/integrations that call the broker or CLI receive decoys. Marketing or threat-model claims must not imply otherwise |
| T-DC-02 | Same decoy value reused across apps, enabling cross-app tracking | A1 | AS-2 | **Mitigated** | Derivation binds app name, kind, epoch, and domain string into HMAC-SHA256; tests cover per-app and per-kind separation; MAC/UUID shape bits preserved |
| T-DC-03 | Stable decoy beyond the intended rotation period | A1 | AS-2 | **Mitigated** (design) | Epoch = `unix_secs / decoy.ttl_secs`; default 24 h; rotates at epoch boundary; TTL must be > 0. Within an epoch stability is intentional. Rotation may break apps that expect static IDs; TTL is configurable |
| T-DC-04 | Theft or offline guessing of `master.key` | A2/A8 | AS-1 | **Partial** | Random 256-bit key from `/dev/urandom`; key file `0600` (enforced on write), home `0700` (created or tightened by `init`, checked with key modes by `doctor`); sandbox refuses read grants containing the home. Same-user malware, root, or anyone who copies the file can derive all decoys; no TPM sealing/attestation yet; `init --force` rotates but there is no graceful rekey |
| T-DC-05 | Decoy values leak into audit log or responses | — | AS-5 | **Mitigated** | Audit records app + kind/reason only; tests scan the audit log for every bundle field; broker error messages do not include values |
| T-DC-06 | Another local user or process impersonates the broker / connects to the socket | A3 | AS-1/AS-2, TB1 | **Partial** | Socket is `0600` inside the home; starting a second broker refuses to replace a live socket (it probes the socket and fails closed if a broker answers or liveness is unclear), while a stale socket after SIGKILL is replaced; non-sockets are never removed; JSON schema validated, 8 KiB request cap, 2 s timeouts. No peer-credential check; a same-user process can still race the socket before the broker restarts or bind its own socket while the broker is stopped (A2 caveat) |
| T-DC-07 | App name injection / oversized input / malformed JSON targets the broker or audit log | A2/A3 | AS-5, availability | **Mitigated** (local scope) | App names restricted to 1–128 bytes of `[A-Za-z0-9._@-]`; unknown fields rejected; invalid input audited with fixed labels; each client is handled on its own thread (max 32 concurrent; excess clients receive a fast `busy` error) so an idle or slow client cannot block other requests; audit appends are serialized with `flock` and written as a single line. An admitted client can still hold a worker for up to the 2 s read timeout, and a same-user attacker can open 32 sockets to trigger `busy` responses (same-user DoS only) |
| T-DC-08 | Decoys correlate through channels Noctegis does not control (IP address, TLS fingerprints, timing, browser fingerprint surfaces beyond the seed) | A1/A4 | AS-2 | **Out of scope (Phase 1)** | Decoy derivation only controls the values it issues. Full anti-fingerprinting requires Phase 2 browser/runtime integration and network-level protections; canvas seed is a building block, not a spoofed canvas |
| T-DC-09 | Weak key randomness or fork-safety | — | AS-1 | **Mitigated** (design) | `/dev/urandom` via `read_exact`; no userspace PRNG; no per-process state that forks could reuse; epoched HMAC is stateless |
| T-DC-10 | Decoy keystream reuse across kinds (same bytes used for MAC and UUID, etc.) | A1 | AS-2 | **Mitigated** | Each kind is a separate HMAC input; unit test asserts MAC and UUID derivations differ for the same app/epoch |

### 5.3 Agent sandbox

| ID | Threat | Adversary | Asset / boundary | Status | Mitigation / remaining gap |
| --- | --- | --- | --- | --- | --- |
| T-SB-01 | Sandboxed agent reads host files outside its workspace (SSH keys, documents, `/etc/shadow`, Noctegis home) | A5 | AS-6, TB4 | **Mitigated** (kernel-enforced within Landlock's model) | Landlock allowlist with `HardRequirement`: read-only runtime paths + explicit grants; write only workspace; canonicalization before rules; tests confirm `/etc/hostname`, outside files, and `master.key` are denied. Runtime paths (`/usr`, selected `/etc` files such as `passwd`/`group`, CA certs) remain readable by design. A kernel vulnerability could bypass Landlock (see T-SB-05) |
| T-SB-02 | Sandboxed agent reaches the network (exfiltration, C2, localhost services) | A5 | AS-6, TB4 | **Mitigated** (kernel-enforced) | Command starts in a new user + network namespace with no interfaces up (loopback down); no DNS, no route; test executes a TCP connect attempt and confirms failure; fails closed if namespaces cannot be created. Kernel bugs excepted |
| T-SB-03 | Sandboxed agent writes or modifies files outside workspace | A5 | AS-6 | **Mitigated** | Landlock read-write access only on the workspace subtree (plus `/dev/null`); `TMPDIR`/XDG dirs are inside workspace (tests confirm they are created there); `RLIMIT_FSIZE` caps each file at 256 MiB |
| T-SB-04 | Environment secrets (API keys, tokens, SSH agent sockets) inherited by the agent | A5 | AS-6 | **Mitigated** | `env_clear()` then fixed `HOME`, `TMPDIR`, XDG dirs, `PATH`, `LANG`; no parent env passed; no `SSH_AUTH_SOCK`; arguments are caller-supplied by design |
| T-SB-05 | Sandbox escape via kernel vulnerability or side channel (shared kernel; no VM boundary) | A5/A7 | AS-6 | **Not yet / known limitation** | This is a process sandbox, not a virtual machine. No seccomp filter, no microVM; host kernel must be patched. Firecracker microVM and Wasm backends are Phase 3; do not run untrusted hostile code in Phase 1 and call it contained against a nation-state |
| T-SB-06 | Timeout bypass: child detaches from its process group (`setsid`) and keeps running after Noctegis reports timeout | A5 | AS-6, availability | **Partial** | Timeout sends `SIGKILL` to the process group (`kill(-pid)`); a child that creates a new session/process group can survive. It still has no network and is still under Landlock, but it can consume CPU/memory/disk until the caller removes it. Planned: cgroup v2 kill and PID namespace in Phase 2/3 |
| T-SB-07 | Resource exhaustion: memory bomb, fork bomb, disk fill, file-descriptor exhaustion | A5 | Availability | **Partial** | Limits: `RLIMIT_CPU` (timeout+5 s), `RLIMIT_CORE=0`, `RLIMIT_NOFILE=256`, `RLIMIT_FSIZE=256 MiB`, wall-clock timeout. No memory (`RLIMIT_AS`), process count (`RLIMIT_NPROC`), cgroup accounting, or workspace total quota; fork bombs can affect the user's session before timeout |
| T-SB-08 | Misconfiguration exposes the Noctegis home or `/` through workspace or read-only grants | User error / A5 | AS-1/AS-3/AS-6 | **Mitigated** (checked cases) | Workdir `/` rejected; workdir containing the protected home rejected; read-only grant `/` rejected; read-only grant containing the protected home rejected (tests cover ancestor, home itself, and workdir containing home). Symlinks resolved via `canonicalize` before these checks. A grant of another sensitive directory is still honored — the user explicitly chose it |
| T-SB-09 | Sensitive data leaks through stdio, arguments, or allowed files | A5 | AS-4/AS-7 | **Partial** | Stdio is inherited by design so the agent can do useful work; whatever the agent can read from its workspace/grants (or receives in argv) can appear in its output, which the caller may log or forward. Noctegis does not redact agent output or arguments. Audit logs only program basename and outcome |
| T-SB-10 | Sandbox silently degrades (old kernel, Landlock best-effort, disabled user namespaces) and runs unconfined | A4/A6 | AS-6 | **Mitigated** | `CompatLevel::HardRequirement`, Landlock ABI v1, and explicit `FullyEnforced + no_new_privs` check after `restrict_self`; setup errors abort `exec`; `doctor` self-test surfaces missing prerequisites |
| T-SB-11 | Agent appears as root inside the userns and exploits setuid/capability assumptions | A5 | AS-6 | **Mitigated** (design) | UID/GID mapping maps caller to namespace root only; no capabilities in the initial namespace; `no_new_privs` is set by Landlock; setuid binaries remain confined by Landlock and the mount view. Some tools behave differently when `euid == 0` (cosmetic/functional caveat, not host privilege) |
| T-SB-12 | Noctegis home is exposed through a read-only path that is a parent created by a race or bind mount | A5 | AS-1 | **Partial / assumption** | Rules are built before `exec` and Landlock binds to opened inodes; no mount namespace is created and the caller must not pass the home. Host mounts under granted paths are visible read-only, as Unix semantics imply; root-owned mounts are outside the threat model |

### 5.4 Home, policy, CLI, and audit

| ID | Threat | Adversary | Asset / boundary | Status | Mitigation / remaining gap |
| --- | --- | --- | --- | --- | --- |
| T-CL-01 | Pre-existing home directory has loose permissions (e.g., `0755`), exposing names or allowing others to create files; group/world-writable `policy.json` or a non-loopback listen address weakens policy enforcement | A3 | AS-1/AS-5 | **Mitigated** (checked) | `init` creates the home `0700` and tightens a pre-existing directory to `0700`; `doctor` fails if the home is group/world accessible or not owned by the caller, if `master.key` / `audit.jsonl` are not `0600`, or if `policy.json` is group/world-writable, and warns when `proxy.listen` is non-loopback. Residual: root or the same user can change modes after setup; `doctor` is a point-in-time check |
| T-CL-02 | Symlink attack on `policy.json`/`master.key`/`audit.jsonl` inside home | A3 | AS-1/AS-3 | **Mitigated** (checked) | `policy.json`, `master.key` and `audit.jsonl` are opened with `O_NOFOLLOW \| O_CLOEXEC` for reads and writes; modes are applied to the opened descriptor, not by path; a symlink is refused with a clear error and the target is untouched. Residual: hard links, and a symlinked `--home` directory itself, are followed — use a trusted home path |
| T-CL-03 | `master.key` or decoy values remain in process memory / core dumps / shell history | A2/A8 | AS-1 | **Partial** | Key not printed by CLI; decoy values printed to stdout by design and may land in terminal scrollback or shell history if redirected; no memory locking/zeroization, no core-dump suppression for the CLI itself |
| T-CL-04 | Malicious or fuzzed policy input causes code execution or silently disables controls | A3/A6 | AS-3 | **Mitigated** (documented) | Serde with `deny_unknown_fields`; explicit validation of version, addresses, TTLs, body bounds, patterns, and absolute read-only paths; no dynamic code evaluation. Not fuzzed yet |
| T-CL-05 | Audit metadata is sensitive and readable by same-user processes | A2 | AS-5/AS-9 | **Partial** | `0600`, enforced on every append (including a pre-existing looser file) and checked by `doctor`; no encryption at rest; no configurable redaction; metadata includes destinations/app names/program names. Same-user malware can read it |
| T-CL-06 | Audit log unavailable → silent allow | — | AS-5 | **Mitigated** | Proxy and decoy broker fail closed when audit append fails (`503` / `"audit log unavailable"`); agent runs return an error if audit logging fails after completion |

### 5.5 Build, release, and supply chain

| ID | Threat | Adversary | Asset / boundary | Status | Mitigation / remaining gap |
| --- | --- | --- | --- | --- | --- |
| T-SC-01 | Malicious or vulnerable dependency enters the build | A6 | AS-8, TB5 | **Partial** | Small dependency set; `Cargo.lock` committed; `--locked` builds; Dependabot alerts/updates; `cargo audit` in CI. Gaps: no manual review SLA, no vendoring, no sandboxed build, advisories can lag, CI actions are pinned by tag not commit SHA |
| T-SC-02 | Compromised maintainer account, force-push, or malicious release | A6/A7 | AS-8, TB5 | **Partial** | Only one maintainer; no signed commits/tags or release attestations yet; repository hardening (branch protection, MFA, co-maintainers, signed releases) is tracked in the roadmap. Private vulnerability reporting enabled |
| T-SC-03 | Binary differs from source / build not reproducible | A6 | AS-8 | **Partial** | Two-build reproducible check with remapped paths passes locally and in CI; SBOM generated with pinned dependency hashes; no published signed release or third-party verification yet |
| T-SC-04 | CI workflow injection or secret exfiltration via untrusted PRs | A6 | AS-8, TB5 | **Partial** | Workflow uses `pull_request` with read-only default token, no repository secrets in build/test jobs, no `pull_request_target`; actions referenced by major tags (mutable). Pin actions to full commit SHAs before 1.0 |
| T-SC-05 | Local toolchain / crate cache tampering | A6 | AS-8 | **Not yet** | No verification of rustup toolchain or vendored dependency hashes beyond `Cargo.lock` checksums; assume a trusted developer machine |

## 6. Deferred design threats (later phases)

These are not implemented and not claimed as mitigated. They are recorded so the
architecture plan accounts for them before code is written; see RFC-0001 §6–10.

| ID | Threat | Why it is hard | Planned phase / requirement |
| --- | --- | --- | --- |
| T-FU-01 | Adversarial noise or sensor sanitization is bypassed or gives false confidence (e.g., reconstruction models robust to perturbations; sanitization misses reflections/metadata) | The adversary can adapt; perturbation strength trades off with usability and legality | Phase 2 research, measurable evaluation against public reconstruction attacks, fail-closed hardware kill switches, never marketed as a guarantee |
| T-FU-02 | TLS interception CA or kernel hook is itself compromised/abused | A local MITM CA or eBPF program has high privilege and can break all TLS or leak data | Phase 2: explicit opt-in model, key isolation, signed policy, independent review, alternative non-MITM designs preferred where possible |
| T-FU-03 | TPM/PQC attestation key extraction, rollback, or verifier impersonation | Hardware/firmware trust, supply chain, protocol design, crypto agility | Phase 2/3: measured boot, TPM sealing of master key, remote attestation with nonces; PQC hybrid signatures via audited libraries; no custom cryptography |
| T-FU-04 | MicroVM/hypervisor escape or side channel | Firecracker/hypervisor attack surface, shared CPU caches | Phase 3: minimal device model, no network except mediated broker, update discipline, bug bounty, external audit |
| T-FU-05 | Agent tool-call/MCP poisoning not caught by semantic monitoring | Prompt injection is an open problem; monitors add attack surface | Phase 3: capability allowlists at tool boundary first (deterministic), semantic checks as defense-in-depth, never as sole control |
| T-FU-06 | Malicious or poisoned federated threat-intel rules | Sybil/poisoning attacks, proof soundness, rule expressiveness, privacy linkage | Phase 5: formal rule semantics, proofs of well-formedness not just membership, rate limits, human review for high-impact rules |
| T-FU-07 | ZK proof circuit bugs or trusted setup misuse | Complex cryptography, new libraries | Phase 5: audited proving systems, transparent setups preferred, multiple independent implementations for high-assurance rules |
| T-FU-08 | OT/SCADA allowlist bypass or unsafe fail-safe behavior | Physical consequences; protocols have unsafe edge cases; formal spec must match implementation | Phase 4 with OT domain experts: passive-first, formal models, hardware fail-safe, independent verification and certification before any write path |
| T-FU-09 | Banking/fraud model drift, poisoning, bias, or data leakage | Regulated data, adversarial adaptation, explainability | Phase 4 with financial domain experts and regulators; local training/inference boundaries defined first |
| T-FU-10 | Post-quantum migration breaks interoperability or uses unvetted parameters | Early standards, library maturity | Incremental hybrid deployment, algorithm agility, test vectors, external cryptographic review |

## 7. Consolidated residual risks (Phase 1)

1. **Same-user malware and root win.** A malicious process running as your user can
   read `master.key`, change `policy.json`, delete the audit log, or bypass the proxy
   entirely. Noctegis Phase 1 does not isolate itself from other processes of the same
   user (no TPM sealing, no per-app namespaces for Noctegis itself).
2. **The firewall is cooperative.** Only apps that honor the proxy are filtered. No
   kernel-wide enforcement, DNS filtering, QUIC handling, or TLS interception exists.
3. **HTTPS is opaque.** Secret exfiltration over CONNECT is not detected.
4. **Decoys are only issued, not injected.** Until Phase 2 hooks exist, an app that
   doesn't ask Noctegis still sees the real machine identifiers.
5. **The sandbox is a process boundary, not a VM.** Shared kernel, no seccomp, no
   memory limit, no cgroup kill; a detached daemon can outlive the timeout.
6. **The audit log is tamper-evident only against parties without the key.** It is
   metadata-only, HMAC-chained with a key stored on the same host, local, unrotated,
   and readable by same-user processes. Same-user malware or root can read
   `master.key`, recompute the chain, truncate the newest tail, or replace the file;
   there is no external anchor yet.
7. **Single maintainer, no audit, no signed releases.** The code has tests and CI, but
   no independent review. Treat `0.1.0-alpha.2` as an early prototype for technical
   users and reviewers.
8. **Local-user proxy exposure.** The unauthenticated loopback proxy can be used by
   other local users while it runs, and it will connect to resolved private/loopback
   addresses.

## 8. How to attack or validate this model

- Read [docs/MVP.md](MVP.md), run `./scripts/demo.sh` and `cargo test --workspace --locked`.
- Try the bypasses listed as "Not yet"/"Partial" and tell us which gap matters most to
  you (open a Discussion) or report a concrete violation of a documented guarantee
  privately ([SECURITY.md](../SECURITY.md)).
- High-value review areas: proxy HTTP parsing edge cases, Landlock/namespace pre-exec
  ordering, audit fail-closed paths, sandbox protected-home checks, CI workflow
  permissions, and whether this document overclaims anything.
- Hardware testers are needed for later phases: TPM 2.0, AMD SEV-SNP, Intel TDX, ARM
  CCA, mobile/Android, OT/SCADA testbeds, and non-x86 Linux.

## 9. Open questions for reviewers

1. Should the default egress action become `deny` (allowlist-only), or stay `allow`
   with the telemetry catalog enabled for usability?
2. How should Phase 2 protect `master.key` and policy from same-user apps on machines
   without a TPM? (Per-user broker with peer credential checks, per-app namespaces,
   Landlock around Noctegis itself, or a helper daemon?)
3. Is an opt-in local TLS inspection mode acceptable, or should Noctegis rely on
   browser-level policies and an explicit deny-by-default CONNECT host allowlist?
4. Which kernel enforcement mechanism is most deployable across distributions:
   eBPF LSM/cgroup hooks, nftables redirects, or both? How should it fail if eBPF is
   unavailable?
5. What is the minimum acceptable isolation for third-party AI agents: Landlock +
   seccomp + cgroups v2, gVisor, or Firecracker? What hardware does the community have
   to test?
6. What retention, redaction, and tamper-evidence requirements should the audit log
   meet for a journalist, a small business, and a regulated institution?

## 10. Revision history

| Version | Date | Changes |
| --- | --- | --- |
| 1.0 | 2027-01-01 | Initial Phase 1 threat model accompanying `0.1.0-alpha.1`, RFC-0001, and repository hardening |
| 1.1 | 2027-01-02 | Alpha.2 review: audit hash chain and fail-closed append (T-EG-11), tighter home/key handling, proxy parser/Expect/cap hardening (T-EG-05, T-EG-10), decoy broker concurrency and socket checks (T-DC-06, T-DC-07), 58-entry catalog, doctor mode checks; clarified audit residual risk |
