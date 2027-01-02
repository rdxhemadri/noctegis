# Phase 1 MVP guide

This guide describes exactly what the Phase 1 alpha (`noctegis` `0.1.0-alpha.2`) does,
how to use it, and where its limits are. Read [docs/threat-model.md](threat-model.md)
first if you are evaluating it for a real threat model. For the full architecture see
[RFC-0001](rfc/0001-architecture-and-threat-model.md).

> **Alpha, not audited.** The code is tested on one Linux machine. Do not treat it as
> your only protection for high-risk activity or critical systems.

## What Phase 1 is

Three narrow pieces, one binary, one Linux-only core library:

1. **Zero-telemetry egress firewall** — a local HTTP/CONNECT proxy and a policy engine.
2. **Per-app machine-ID decoys** — an HMAC-derived decoy identity generator plus a
   local Unix-socket broker and CLI.
3. **Sandboxed local agent runner** — a rootless process sandbox that runs commands
   with no network, a Landlock-confined filesystem, a clean environment, and a timeout.

Plus the operations needed to trust them: a locked-down home directory, a
metadata-only JSONL audit log, and `noctegis doctor`.

## Requirements

- **Linux 5.13 or newer** with Landlock enabled (`landlock` in
  `/sys/kernel/security/lsm`) and unprivileged user namespaces
  (`kernel.unprivileged_userns_clone=1` or no restriction). Tested on Linux 7.3.
  The sandbox fails closed if either is unavailable.
- **Rust 1.85 or newer** (edition 2024). Tested with Rust 1.101.
- No root privileges are needed. Do not run Noctegis as root.
- The firewall proxy speaks HTTP/1.1. Clients must be told to use it via
  `HTTP_PROXY`/`HTTPS_PROXY` (or equivalent); it is not a transparent middlebox.

```bash
cargo build --release --locked
./target/release/noctegis --version
```

For a no-network tour of the main features, run `./scripts/demo.sh`.

## Home directory

`--home <DIR>` (or `$NOCTEGIS_HOME`, `$XDG_CONFIG_HOME/noctegis`, `~/.config/noctegis`, in
that order) selects the Noctegis home. `noctegis init` creates:

| Path | Purpose | Mode |
| --- | --- | --- |
| `<home>/` | Noctegis home | `0700` (created or tightened by `init`) |
| `policy.json` | All configuration | `0644` inside the home |
| `master.key` | 256-bit hex master key for decoy derivation | `0600` |
| `audit.jsonl` | Append-only JSONL audit metadata (created on first event) | `0600` (enforced on append) |
| `audit.lock` | Empty lock file serializing audit appends across processes | `0600` |
| `decoy.sock` | Decoy broker socket (created by `decoy serve`) | `0600` |
| `workspace/` | Default sandbox workspace | created on demand |

`noctegis init` is idempotent: existing valid files are kept, and an existing home
directory is tightened to `0700`. Symlinks at `policy.json`, `master.key` or
`audit.jsonl` are refused. `noctegis init --force` replaces `policy.json` and rotates
`master.key`, which invalidates every previously issued decoy and stops the existing
audit hash chain from verifying or accepting new events (archive `audit.jsonl` before
rotating). `noctegis doctor`
verifies the home permissions (home `0700`, `master.key` and `audit.jsonl` `0600`,
owned by the current user, and `policy.json` not group/world-writable), policy, key,
decoy derivation, and runs a `/bin/true` sandbox self-test; it exits non-zero with a
`chmod` hint when modes are too loose. When `proxy.listen` is not a loopback address,
`doctor` prints a warning that `firewall serve` requires `--allow-non-loopback` and
that the Phase 1 proxy has no authentication.

```bash
noctegis --home ~/.config/noctegis init
noctegis --home ~/.config/noctegis doctor
```

Example `doctor` output:

```
Noctegis doctor
  home: /home/you/.config/noctegis
  policy: OK (proxy listen 127.0.0.1:8787, egress default allow, telemetry block on, DLP on)
  decoy broker: OK (256-bit master key, rotation every 86400s)
  sandbox self-test: OK (Landlock filesystem allowlist + user/network namespaces)
  result: all checks passed
```

## 1. Zero-telemetry egress firewall

### Policy engine

Policy lives in `policy.json`. Unknown fields and invalid values are rejected — a typo
cannot silently disable a control. Host evaluation precedence is:

1. **Explicit deny** (`egress.deny`) — always wins.
2. **Explicit allow** (`egress.allow`) — overrides the telemetry catalog.
3. **Built-in telemetry catalog** — blocked when `egress.block_telemetry` is `true`.
4. **`egress.default_action`** — `allow` (default) or `deny` (allowlist-only mode).

Hosts are normalized before matching: trimmed, a trailing root dot removed, IPv6
brackets stripped, and lowercased. IP literals are accepted. Hostnames must be valid
ASCII labels (`[a-z0-9-]`, 1–63 characters per label, at most 253 total).

Patterns:

- `example.com` matches only `example.com`.
- `*.example.com` matches `example.com` **and** any subdomain; it does not match
  `notexample.com` or `example.com.evil.test`.
- Wildcards are only allowed as a leading `*.`; IP addresses cannot be wildcarded.
- URLs, ports, paths, and whitespace are rejected in patterns.

The built-in catalog is a deliberately small, reviewable list of high-confidence
analytics, ads, crash-reporting, and session-replay endpoints (58 entries such as
`*.google-analytics.com`, `*.sentry.io`, `*.mixpanel.com`, `*.hotjar.com`,
`*.doubleclick.net`, `*.posthog.com`, `*.logrocket.com`, `*.rollbar.com`, `*.omtrdc.net`).
It is a starting point, not a complete blocklist. Add explicit
`deny` rules for more, or set `default_action: "deny"` and list the hosts you need.
The array order is not significant: explicit `allow` overrides the catalog, and
explicit `deny` overrides both.

```bash
# Offline policy evaluation; no traffic is sent.
noctegis firewall check www.google-analytics.com example.com
# DENY  www.google-analytics.com (telemetry_block: *.google-analytics.com)
# ALLOW example.com (default_allow)
# exit code 3 because at least one host was denied (0 = all allowed, 1 = error)

noctegis firewall check api.github.com   # exit 0
```

### The local proxy

```bash
noctegis firewall serve                 # 127.0.0.1:8787 by default
noctegis firewall serve --listen 127.0.0.1:9000
HTTP_PROXY=http://127.0.0.1:8787 HTTPS_PROXY=http://127.0.0.1:8787 your-app
```

The proxy binds loopback only. `--allow-non-loopback` is required to bind any other
address and is dangerous: Phase 1 has no proxy authentication, so it would be an open
proxy. At most `proxy.max_connections` (default 256) clients are served at once;
additional connections receive `503 Service Unavailable` with `Retry-After: 1` rather
than spawning more threads.

**Plain HTTP** (`GET http://host/path HTTP/1.1` or origin-form with a `Host` header):

- The request target authority (or `Host`) is evaluated by the policy engine. A denied
  host gets `403 Forbidden` with the reason and `X-Noctegis-Decision: deny`.
- The request line is rewritten to origin-form, `Host` is replaced with the evaluated
  authority, hop-by-hop headers (`Connection`, `Proxy-Connection`, `Proxy-Authorization`,
  `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`) are stripped, and
  `Connection: close` is forced upstream. Responses are relayed until EOF.
- Requests are fail-closed on ambiguous parsing and framing: the request line requires
  single-space separators, methods are uppercase tokens, header names must be RFC 9110
  tokens (`tchar`), obsolete line folding and duplicate `Host` headers are rejected,
  origin-form targets and absolute-form paths beginning with `//` are rejected,
  `Transfer-Encoding` is rejected (`501`), multiple `Content-Length` headers and
  invalid or non-canonical lengths are rejected (`400`), bodies larger than
  `dlp.max_inspect_body_bytes` are rejected (`413`), headers over 64 KiB or more than
  128 headers are rejected (`431`/`400`), and bytes beyond the declared
  `Content-Length` or sent without a `Content-Length` are rejected (`400`). The
  regression corpus lives in `crates/noctegis-core/tests/proxy.rs`.
- `Expect: 100-continue` is answered with `HTTP/1.1 100 Continue` after policy,
  framing, and body-size checks pass, then the body is read and inspected as usual
  (HTTP/1.0 clients get no interim response). The `Expect` header is never forwarded
  upstream. Any other `Expect` value is rejected with `417 Expectation Failed` and
  audited as `unsupported_expectation`; `Expect` on `CONNECT` is rejected the same way.
- **Outbound secret DLP** is applied to the request line, headers (excluding
  `Proxy-Authorization` and `Proxy-Connection`), and body when `dlp.block_secrets` is
  `true`. Matches get `403 Forbidden`; the rule name is audited, the secret itself is
  never written to the response or audit log. Rules are intentionally high-precision:
  private-key blocks (`-----BEGIN … PRIVATE KEY-----`), OpenAI/Anthropic-style
  `sk-…` keys, AWS `AKIA…`/`ASIA…` key IDs, GitHub `ghp_/gho_/ghu_/ghs_/ghr_/github_pat_`
  tokens, Slack `xox[baprs]-…` tokens, Google `AIza…` API keys, and Stripe `sk_live_…`
  keys. This is not a general content classifier; it will miss custom formats.

**HTTPS** (`CONNECT host:port HTTP/1.1`):

- The hostname is evaluated by the same policy engine; denied hosts get `403`.
- Allowed tunnels are relayed as raw bytes after `200 Connection Established`.
- **There is no TLS interception in Phase 1.** The proxy sees the hostname and port
  only; it cannot inspect paths, headers, or bodies inside TLS, and DLP/body limits do
  not apply. QUIC/HTTP3, DNS, and non-HTTP protocols are not handled by the proxy at
  all.

Every connection is handled on its own thread with read/write timeouts (15 s client
read, 10 s upstream connect, 60 s upstream I/O, 300 s tunnel idle). If the audit log
cannot be written, the request is denied (`503`) rather than allowed unaudited.

Example audit events (`audit.jsonl`):

```json
{"ts_unix_ms":1798788550887,"kind":"decoy","actor":"cli","action":"issue","target":"firefox","decision":"allow","reason":"mac","seq":1,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","hash":"ea36dad839332693fb7663cad389fbba09fbaea619c9b5ee2460bc885231b19b"}
{"ts_unix_ms":1798788550901,"kind":"decoy","actor":"cli","action":"issue","target":"firefox","decision":"allow","reason":"gpu-serial","seq":2,"prev_hash":"ea36dad839332693fb7663cad389fbba09fbaea619c9b5ee2460bc885231b19b","hash":"c4fd62351d992cb21aabe6211c43b15869af0fbcda481c0153a6f2413b2c1358"}
```

Audit events contain metadata only: never request bodies, paths, queries, prompts,
tokens, or decoy values. `target` is `host:port` for egress events and the app or
program label for decoy/agent events; `action` is the HTTP method, `CONNECT`, or the
command action. Events written since audit format v2 also carry `seq`, `prev_hash`,
and `hash` (see [Tamper-evident audit log](#4-tamper-evident-audit-log)).

### Limits you must know

- **Cooperative, not kernel-wide.** Only traffic explicitly sent to the proxy is
  filtered. Apps that ignore proxy settings, use raw sockets, DoH, QUIC, or connect
  directly bypass it completely. Kernel-wide enforcement (eBPF/nftables/DNS) is a
  Phase 2 problem.
- **No TLS inspection.** HTTPS is host-level allow/deny only. Secret exfiltration over
  HTTPS is not detected. A TLS interception design is intentionally deferred to a
  future RFC because it introduces a local CA with serious security and UX trade-offs.
- **No per-app attribution.** The proxy does not know which process opened a
  connection.
- **Curated catalog.** Newly registered domains, CNAME cloaking, IP-literal endpoints
  of analytics providers, and non-listed telemetry are not blocked unless you add
  rules or switch to `default_action: "deny"`.
- **No authentication and no rate limiting.** Keep it on loopback.
- HTTP/2, HTTP/3, WebSocket upgrades, and CONNECT-UDP are not supported.

## 2. Per-app machine-ID decoys

### What is derived

`master.key` is 256 bits from `/dev/urandom` (hex-encoded, mode `0600`). For each
`(app, kind, epoch)` Noctegis computes
`HMAC-SHA256(key, "noctegis:decoy:v1:{app}:{kind}:{epoch}")`, where
`epoch = floor(unix_seconds / decoy.ttl_secs)`. The default TTL is 86,400 seconds
(24 hours); `decoy.ttl_secs` must be greater than zero. Decoys are:

| Kind | CLI name | Format |
| --- | --- | --- |
| MAC address | `mac` | `xx:xx:xx:xx:xx:xx`, locally administered (bit 1 set) and unicast (bit 0 clear) |
| SMBIOS UUID | `smbios-uuid` | lowercase UUIDv4 (`8-4-4-4-12`, version/variant bits set) |
| Disk serial | `disk-serial` | `NTG-` + 16 uppercase hex characters |
| GPU serial | `gpu-serial` | `GPU-` + 16 uppercase hex characters |
| Canvas seed | `canvas-seed` | 32 lowercase hex characters (128-bit seed for a browser fingerprint surface) |

Properties:

- Deterministic within an epoch for the same app and kind; different apps get
  different decoys; different kinds get different derivation input.
- Rotates automatically when the epoch changes; `expires_at_unix` is the epoch
  boundary.
- Without `master.key`, decoy outputs are not predictable from public inputs (assuming
  HMAC-SHA256 and a uniformly random 256-bit key).
- App names are 1–128 bytes of ASCII letters, digits, `.`, `_`, `-`, and `@` only.

```bash
noctegis decoy bundle --app firefox      # JSON bundle for all five kinds
noctegis decoy get --app firefox --kind mac
noctegis decoy get --app signal --kind smbios-uuid
```

### Local broker

```bash
noctegis decoy serve                     # listens on <home>/decoy.sock (mode 0600)
noctegis decoy serve --socket /run/user/1000/noctegis-decoy.sock
```

The broker speaks one JSON request per line (max 8 KiB) over a Unix stream socket, with
2-second read/write timeouts. Each client is handled on its own thread so an idle or
slow client cannot delay other applications; up to 32 clients are served concurrently
and further connections receive `{"ok":false,"error":"decoy broker is busy; retry shortly"}`:

```json
{"app":"firefox"}
{"app":"firefox","kind":"mac"}
```

Responses:

```json
{"ok":true,"bundle":{"app":"firefox","epoch":20819,"ttl_secs":86400,"expires_at_unix":1798848000,"mac":"2e:02:6a:a0:47:24","smbios_uuid":"…","disk_serial":"NTG-…","gpu_serial":"GPU-…","canvas_seed":"…"}}
{"ok":true,"value":"2e:02:6a:a0:47:24"}
{"ok":false,"error":"invalid decoy request: unknown decoy kind …"}
```

Unknown JSON fields are rejected. Invalid requests are audited as
`decoy / broker / issue / unknown / deny / invalid_request`. Successful issuance is
audited with the app and the requested kind (or `bundle`) but **not** the decoy values.

On startup the broker replaces a stale socket, but refuses to delete an existing path
that is not a socket. The socket is created with mode `0600`; the home directory is
`0700` when created by `noctegis init`.

### What this does *not* do yet

The broker and CLI only **provide** decoy values. They do not intercept system calls,
change the kernel's real MAC/SMBIOS/disk/GPU identifiers, or alter browser canvas or
fingerprinting APIs. An application is only protected if it (or an integration) asks
Noctegis for a decoy instead of reading the real value. Delivering decoys into real
programs via eBPF, namespaces, runtime hooks, or browser extensions is Phase 2 work;
see RFC-0001 §6.3 and the roadmap. Phase 1's guarantee is narrow: per-app, rotating,
unlinkable decoys with an audited issuance path and no secret leakage into logs.

## 3. Sandboxed local AI agent runner

```bash
noctegis agent run -- /bin/sh -c 'echo hello > out.txt && cat out.txt'
noctegis agent run --timeout 300 --workdir /srv/agent-run \
    --allow-read /opt/models -- /usr/local/bin/llama-cli -m /opt/models/model.gguf -p "…"
```

`agent run` executes the command inside a rootless sandbox. Before `exec` it applies,
in order:

1. **New user and network namespaces** (`CLONE_NEWUSER | CLONE_NEWNET`). The caller's
   UID/GID is mapped to root inside the namespace; there is no network interface up
   (loopback is down), no route, no DNS, and no access to host loopback services.
2. **Landlock allowlist** (`ABI::V1`, hard requirement; fails closed if not fully
   enforced):
   - read-only: `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`; selected runtime
     config files (`/etc/ld.so.cache`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d`,
     `/etc/alternatives`, `/etc/ssl`, `/etc/ca-certificates`, `/etc/localtime`,
     `/etc/timezone`, `/etc/passwd`, `/etc/group`); `/dev/urandom`, `/dev/random`,
     `/dev/zero`; `/dev/null` read-write; plus `agent.read_only_paths` and
     `--allow-read` paths;
   - read-write: the workspace subtree only (`<home>/workspace` by default, or
     `--workdir`).
3. **Protected home checks.** The workspace may not be `/`, may not contain the
   Noctegis home, and no read-only grant may be `/` or contain the Noctegis home (so you
   cannot accidentally grant `~` and expose `master.key`). Paths are canonicalized
   before checking.
4. **Cleared environment.** Only `HOME` (= workspace), `TMPDIR`, `XDG_*`, `PATH`
   (`/usr/local/bin:/usr/bin:/bin`), and `LANG=C.UTF-8` are set. Secrets from the
   parent environment are not inherited.
5. **Resource limits and timeout.** `RLIMIT_CPU` = timeout + 5 s, `RLIMIT_CORE` = 0,
   `RLIMIT_NOFILE` = 256, `RLIMIT_FSIZE` = 256 MiB. The process runs in its own process
   group. When the wall-clock timeout elapses (default `agent.timeout_secs`, 60 s, or
   `--timeout`), the whole process group is sent `SIGKILL` and Noctegis exits `124`.

The command's exit code is propagated (signals become `128 + signal`, as in a shell).
The audit log records `agent` events with the program's basename as target and a
reason such as `exit_code=0`, `timeout`, `signal=9`, or `sandbox_error`; arguments and
output are never logged.

### Running a local AI agent offline

The sandbox is designed so a local tool or model runtime physically cannot reach the
network:

```bash
# Model and binary are pre-downloaded; nothing is fetched at run time.
noctegis agent run --timeout 300 --allow-read /opt/models --allow-read /opt/llama \
    -- /opt/llama/llama-cli -m /opt/models/model.gguf -p "Summarize this note" -no-cnv
```

- A binary under `/usr/local/bin`, `/usr/bin`, or `/bin` needs no extra grant. A binary
  elsewhere needs `--allow-read` on its directory and must be invoked by absolute
  path.
- Model files need `--allow-read` on their directory (or a parent not containing the
  Noctegis home).
- **No GPU passthrough:** `/dev/dri`, `/dev/nvidia*`, `/proc`, and `/sys` are not
  granted, so runtimes that require GPU devices will fail. CPU-only inference works
  within the timeout and resource limits.
- Because the network namespace is empty, runtimes that talk to a local daemon
  (for example an Ollama server on localhost) will not work inside the sandbox. Run
  the model binary directly, or wait for the Phase 3 design that defines controlled
  broker access.

### Limits you must know

This is a **process sandbox, not a virtual machine**. It shares the host kernel and
does not protect against kernel vulnerabilities or speculative-execution side channels.
Specifically:

- No seccomp syscall filter, no memory (`RLIMIT_AS`) limit, and no per-sandbox PID
  limit yet.
- The timeout kills the process group; a child that calls `setsid()` can escape the
  group and keep running. It still cannot escape Landlock or the now-empty network
  namespace, but it can consume host resources.
- Read-only runtime paths (`/usr`, `/etc/ssl`, `/etc/passwd`, etc.) remain visible, as
  does everything under any `--allow-read` grant.
- The workspace persists between runs and is readable/writable by the caller.
- On systems without Landlock or unprivileged user namespaces, commands are refused
  rather than run unsandboxed.

Firecracker microVM and WebAssembly backends, cgroup resource accounting, seccomp, and
tool-call mediation are Phase 3.

## 4. Tamper-evident audit log

`audit.jsonl` is written by the proxy, decoy broker, and CLI under an exclusive
`flock` on `audit.lock`, and each event is appended as a single JSON line. If an
append fails (unwritable log, malformed tail, or failed tail verification), the proxy
denies the request (`503`) instead of allowing it unaudited.

### Format v2 (additive)

Since audit format v2, every appended event adds three fields after the metadata:

| Field | Meaning |
| --- | --- |
| `seq` | 1-based position in the hash chain |
| `prev_hash` | `hash` of the previous chained event; 64 zeros for `seq: 1` |
| `hash` | Hex HMAC-SHA256 over the event fields, `seq`, and `prev_hash` |

The HMAC key is derived from `master.key` with a domain-separation label, so audit
and decoy derivations never reuse the same key bytes directly. Fields are
length-prefixed in the MAC input to avoid ambiguity. Legacy v1 lines (the seven
metadata fields only) remain readable and are reported as unchained. When a v1 log
has no chain yet, the next append starts a chain at `seq: 1` after the legacy lines.

### Commands

```bash
noctegis audit tail --limit 20      # print the newest events as JSON lines (bounded scan)
noctegis audit verify               # verify the whole chain from sequence 1
noctegis audit verify --from 500     # verify a segment starting at sequence 500
```

`audit verify` streams the file with a bounded line buffer and checks:

- every line is valid UTF-8 JSON with exactly the expected fields (unknown or
  duplicate keys, blank lines, and unterminated lines fail);
- legacy v1 lines appear only before the chain starts;
- the first chained event is `seq: 1` with `prev_hash` equal to the genesis hash
  (or `seq == --from` when verifying a later segment);
- `seq` increments by one with no gaps, duplicates, or reordering;
- `prev_hash` equals the previous event's `hash`;
- each `hash` is a valid 64-character lowercase hex HMAC for that event and key.

On success it prints the verified count, sequence range, and head hash; on failure it
prints the line number and reason and exits non-zero. `--from N` exists for rotated or
archived segments: it checks consistency from `N` onward but cannot verify the link to
earlier events.

```text
$ noctegis audit verify
audit verify: OK
  events: 2 chained, 0 legacy (unchained)
  sequence: 1..2
  head: c4fd62351d992cb21aabe6211c43b15869af0fbcda481c0153a6f2413b2c1358
  scope: local consistency only; record the head hash externally to detect tail truncation or whole-file replacement
```

### Honest limits

- **The key lives on the same machine.** Same-user malware or root can read
  `master.key`, recompute the entire chain, or replace the file wholesale. The chain
  detects modification by anyone without the key and detects accidental corruption,
  but it is not tamper-proof against the account that owns the home.
- **No external anchor.** Deleting or truncating the newest tail events leaves a
  shorter chain that still verifies. Record the printed head hash somewhere off the
  machine (ticket, git commit, append-only sink) if you need to detect that.
- **Legacy lines are not protected.** Unchained v1 events before the chain are
  counted and reported, not authenticated.
- **Key rotation resets continuity.** `noctegis init --force` rotates `master.key`;
  existing events fail verification with that key and appends fail closed until the
  old `audit.jsonl` is archived and moved aside. A verifier needs the key that wrote
  the log.
- **No size-based rotation yet.** `audit.jsonl` grows until you archive it; rotation
  and retention are tracked as follow-up work.

## Policy reference

`policy.json` (`version: 1`; unknown fields rejected):

```json
{
  "version": 1,
  "proxy": { "listen": "127.0.0.1:8787", "max_connections": 256 },
  "egress": {
    "default_action": "allow",
    "block_telemetry": true,
    "allow": [],
    "deny": []
  },
  "dlp": {
    "block_secrets": true,
    "max_inspect_body_bytes": 1048576
  },
  "decoy": { "ttl_secs": 86400 },
  "agent": { "timeout_secs": 60, "read_only_paths": [] }
}
```

| Field | Default | Validation / notes |
| --- | --- | --- |
| `version` | `1` | Must equal `1` |
| `proxy.listen` | `127.0.0.1:8787` | Valid `IP:port`; non-loopback still requires `--allow-non-loopback` at serve time |
| `proxy.max_connections` | `256` | 1 – 4096 concurrent client connections; excess connections get `503` with `Retry-After: 1` |
| `egress.default_action` | `allow` | `allow` or `deny` |
| `egress.block_telemetry` | `true` | Block the built-in telemetry catalog |
| `egress.allow` | `[]` | Domain patterns; override the telemetry catalog |
| `egress.deny` | `[]` | Domain patterns; override everything |
| `dlp.block_secrets` | `true` | Inspect plain-HTTP requests for secret patterns |
| `dlp.max_inspect_body_bytes` | `1048576` | 1,024 – 67,108,864 bytes |
| `decoy.ttl_secs` | `86400` | Greater than 0 |
| `agent.timeout_secs` | `60` | Greater than 0; default for `agent run` |
| `agent.read_only_paths` | `[]` | Absolute paths; containing the Noctegis home is rejected at run time |

Example allowlist-only profile:

```json
{
  "version": 1,
  "egress": {
    "default_action": "deny",
    "block_telemetry": true,
    "allow": ["api.github.com", "*.githubusercontent.com", "crates.io", "static.crates.io", "index.crates.io"],
    "deny": []
  }
}
```

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success / allowed |
| `1` | CLI or configuration error (including not initialized, invalid policy, sandbox failure) |
| `2` | Command-line usage error (clap) |
| `3` | `firewall check`: at least one host denied |
| `124` | `agent run`: sandboxed command timed out and was killed |
| other | `agent run`: child's exit code, or `128 + signal` |

## Troubleshooting

- **`noctegis doctor` says policy FAILED / not initialized:** run `noctegis init`; if the
  existing policy is invalid, fix it or use `noctegis init --force` (rotates the key).
- **Sandbox self-test failed:** check `uname -r` (Linux 5.13+), that `landlock` appears
  in `/sys/kernel/security/lsm`, and that unprivileged user namespaces are enabled.
  The sandbox fails closed by design; Noctegis will not run commands unsandboxed.
- **Apps ignore the proxy:** set both `HTTP_PROXY` and `HTTPS_PROXY` for the app (many
  CLIs/GUIs honor them; some do not). Remember that bypassing the proxy is possible and
  is a known Phase 1 limitation, not a bug in `HTTP_PROXY` handling.
- **`curl` to `https://…` works even for a path you expected blocked:** only the
  hostname is evaluated for HTTPS, and only hosts matching the catalog/rules are
  blocked.
- **`decoy serve` cannot bind:** another broker is running or the socket path exists
  and is not a socket; remove the stale socket manually if the old process is gone.
- **Agent command not found:** the sandbox `PATH` is fixed to
  `/usr/local/bin:/usr/bin:/bin`; invoke absolute paths elsewhere with `--allow-read`.

## Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked          # 72 tests at 0.1.0-alpha.2
python3 scripts/generate-sbom.py --output dist/noctegis.cdx.json
./scripts/verify-reproducible-build.sh
./scripts/demo.sh
```

Sandbox tests require working Landlock and unprivileged user namespaces. On Ubuntu
24.04+ runners, AppArmor's user-namespace restriction can be relaxed for CI with
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (the CI workflow does
this).
