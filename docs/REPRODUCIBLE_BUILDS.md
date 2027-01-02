# Reproducible builds and SBOM verification

This guide is for downstream packagers, auditors, and users who want to check that a
Noctegis release binary can be rebuilt from source and that the dependency metadata
matches `Cargo.lock`.

At a glance:

- `scripts/verify-reproducible-build.sh` builds the release `noctegis` binary twice
  from locked dependencies with local path prefixes remapped, and fails unless the two
  outputs are byte-identical.
- `scripts/generate-sbom.py` writes a deterministic CycloneDX 1.5 SBOM from
  `cargo metadata --locked` and `Cargo.lock`; every registry crate in it carries the
  same SHA-256 checksum as `Cargo.lock`.

What these checks do **not** establish is listed in
[Not yet covered](#not-yet-covered). Noctegis is alpha software and has not been
independently audited.

## Prerequisites

- **Linux x86_64** — the only target exercised and tested. The script uses
  `sha256sum` and `stat -c` (with a `stat -f` fallback for BSD/macOS, untested), and
  the sandbox itself is Linux-specific.
- **Rust 1.85 or newer** (MSRV 1.85). To compare hashes with a release binary you need
  the same Rust toolchain, linker, libc, and target triple that built the release, not
  merely a compatible one.
- **Bash**, **git** (to derive `SOURCE_DATE_EPOCH` automatically), and **Python 3.11+**
  with the standard library only (`tomllib`) for the SBOM generator.
- **Cargo dependencies**: network access to crates.io or a warm cargo cache, plus a
  few hundred MB of temporary space for two release target directories.
- Optional: **Docker or Podman** for a clean-container rebuild, and **`diffoscope`**
  (used automatically by the script to explain a mismatch when installed).

No root privileges are needed. Do not run Noctegis as root.

```bash
git clone https://github.com/rdxhemadri/noctegis.git
cd noctegis
git checkout <tag-or-commit>
export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
rustc -vV
cargo -V
./scripts/verify-reproducible-build.sh
```

## Verify the binary

### What `verify-reproducible-build.sh` does

1. Creates a temporary work directory under `$TMPDIR` (or `/tmp`) and removes it on
   exit.
2. Exports `SOURCE_DATE_EPOCH` from the environment, or falls back to the last commit's
   committer timestamp (`git log -1 --pretty=%ct`), or `0` outside a git checkout.
   It also sets `CARGO_INCREMENTAL=0`, unsets `RUSTFLAGS`, and passes remapping flags
   through `CARGO_ENCODED_RUSTFLAGS`. `CARGO_ENCODED_RUSTFLAGS` uses the `\x1f` unit
   separator rather than spaces, so checkout paths containing spaces work.
3. Runs the locked release build twice into separate target directories:

   ```bash
   cargo build --locked --release -p noctegis-cli --bin noctegis --target-dir <tmp>/a/target
   cargo build --locked --release -p noctegis-cli --bin noctegis --target-dir <tmp>/b/target
   ```

4. Prints the SHA-256 and size of each build, compares them with `cmp -s`, and exits
   non-zero on a mismatch. If `diffoscope` is installed, it is run on the two binaries
   to show what differs.

Only these path prefixes are remapped:

| Real path | Remapped to | Why |
| --- | --- | --- |
| Workspace root (`$ROOT`) | `/noctegis` | Removes checkout path, username, and directory names |
| Temporary target A | `/noctegis/target` | Gives debug/source paths in build A a fixed prefix |
| Temporary target B | `/noctegis/target` | Gives build B the same canonical prefix as build A |
| `CARGO_HOME` (default `~/.cargo`) | `/cargo` | Hides the local Cargo registry and cache path |

Everything else (environment variables other than those above, toolchain, linker,
system libraries) is inherited from the environment; see
[Not yet covered](#not-yet-covered).

### Observed output

Captured on commit `affd0f63ae3d819c47e6476bdf259d0ed980d30b` on a Linux host (the
checkout path itself contains a space):

- Linux `7.4.0-1-omarchy` x86_64, glibc 2.44
- `rustc 1.101.0 (4fe83d837 2026-12-22)`, `cargo 1.101.0 (6b5fa4792 2026-12-16)`
- `SOURCE_DATE_EPOCH=1798822244` (`2027-01-01T16:50:44Z`)

```text
$ ./scripts/verify-reproducible-build.sh
Building twice with locked dependencies (source remapped to /noctegis)...
build A: sha256 dc3f58140fbf6d7720036ea878ee49afae6bf5b297c2420ebdd23578960fc075
build B: sha256 dc3f58140fbf6d7720036ea878ee49afae6bf5b297c2420ebdd23578960fc075
binary size: 1477080 bytes
source_date_epoch: 1798822244
OK: reproducible — both builds are byte-identical.
```

Running the same script from a copy of that commit at a different path produced the
same `dc3f5814…` hash, showing that the checkout path is not embedded.

### Clean-container run

A `git archive` export of the same commit mounted read-only at `/src` and built with
Rust 1.85.0 in the official `rust:1.85-slim-bookworm` image (pulled digest
`sha256:9f841bbe9e7d8e37ceb96ed907265a3a0df7f44e3737d0b100e7907a679acb36`) also
succeeded:

```bash
docker run --rm \
  -v "$PWD:/src:ro" \
  -e SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)" \
  -w /src \
  rust:1.85-slim-bookworm \
  bash scripts/verify-reproducible-build.sh
```

```text
build A: sha256 42ddf27bee19e1b263d3efcdddf44478683be4fde3c61da34127fb3b133623ab
build B: sha256 42ddf27bee19e1b263d3efcdddf44478683be4fde3c61da34127fb3b133623ab
binary size: 1599488 bytes
source_date_epoch: 1798822244
OK: reproducible — both builds are byte-identical.
```

The container hash differs from the host hash because the toolchain and C library
differ (Rust 1.85 on Debian bookworm vs. Rust 1.101 on the host's glibc 2.44). Each
environment is deterministic within itself. **Byte-for-byte comparison with a
published release therefore requires matching the release toolchain.** Record and
compare at least:

```bash
rustc -vV
cargo -V
ld --version | head -1     # linker
ldd --version | head -1    # C library
```

### Keeping a build for inspection

The verification script deletes its temporary target directories and prints only the
hash. To keep or inspect a binary, run one build with the same remapping. This
command produced the same `dc3f5814…` hash as the script above:

```bash
ROOT="$PWD"
WORK="$(mktemp -d /tmp/noctegis-build.XXXXXX)"
SEP=$'\x1f'
export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
export CARGO_INCREMENTAL=0
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${ROOT}=/noctegis${SEP}--remap-path-prefix=${WORK}/target=/noctegis/target${SEP}--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
unset RUSTFLAGS
cargo build --locked --release -p noctegis-cli --bin noctegis --target-dir "$WORK/target"
sha256sum "$WORK/target/release/noctegis"
```

You can check the binary for leaked local paths:

```bash
strings "$WORK/target/release/noctegis" | grep -E '/home/|/Users/|Default Project'
# no output on the build above
```

## Verify the SBOM

### Generate the SBOM

```bash
export SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)"
python3 scripts/generate-sbom.py --output dist/noctegis.cdx.json
```

At commit `affd0f6` with `SOURCE_DATE_EPOCH=1798822244` this prints:

```text
wrote /path/to/noctegis/dist/noctegis.cdx.json (48 components, serial urn:uuid:d3223be6-98c7-5df3-8451-718922d8d477)
```

Running the generator twice with the same `SOURCE_DATE_EPOCH` produced byte-identical
files with SHA-256
`ad5555562f3e78e7b92514b5363281dad868b040cabec9fe52d927e099ed3924`.

The document is CycloneDX 1.5 and contains:

- **`metadata.component`** — the root application `pkg:cargo/noctegis-cli@<version>`
  (`noctegis`), Apache-2.0, with VCS and website external references.
- **`metadata.properties`** — `noctegis:lockfile-graph-sha256` (a digest over the
  sorted `purl:checksum` pairs) and `noctegis:minimum-rust-version` (currently `1.85`).
  The graph digest seeds the UUIDv5 `serialNumber`, so both are stable across machines
  for the same locked dependency graph.
- **`metadata.timestamp`** — derived from `SOURCE_DATE_EPOCH` in UTC. If
  `SOURCE_DATE_EPOCH` is unset, wall-clock time is used and this is the only field that
  differs between runs.
- **`components`** — every resolved package except the root application: 47 crates.io
  dependencies plus the local workspace crate `noctegis-core` (48 at `affd0f6`). Each
  registry crate has a `purl`, description, license, and a SHA-256 `hashes` entry equal
  to its `Cargo.lock` `checksum`. `noctegis-core` is a path dependency, so it has no
  registry checksum and no `hashes` entry.
- **`dependencies`** — one entry for the root and each component, with `dependsOn`
  edges taken from `cargo metadata --locked`.

### Match dependency hashes to `Cargo.lock`

This standard-library check asserts that every registry checksum in `Cargo.lock` is
present in the SBOM with the identical value and that there are no extra or missing
hashed components:

```bash
python3 - <<'PY'
import json, tomllib
from pathlib import Path

sbom = json.loads(Path("dist/noctegis.cdx.json").read_text())
lock = tomllib.loads(Path("Cargo.lock").read_text())

checksums = {
    (p["name"], p["version"]): p["checksum"]
    for p in lock["package"]
    if p.get("checksum")
}
hashes = {
    (c["name"], c["version"]): c["hashes"][0]["content"]
    for c in sbom["components"]
    if c.get("hashes")
}
assert hashes == checksums, (hashes.keys() ^ checksums.keys())
print(f"{len(sbom['components'])} components, {len(hashes)} registry checksums match Cargo.lock")
print(f"serial: {sbom['serialNumber']}")
print(f"timestamp: {sbom['metadata']['timestamp']}")
print("root:", sbom["metadata"]["component"]["bom-ref"])
PY
```

Output at `affd0f6`:

```text
48 components, 47 registry checksums match Cargo.lock
serial: urn:uuid:d3223be6-98c7-5df3-8451-718922d8d477
timestamp: 2027-01-01T16:50:44Z
root: pkg:cargo/noctegis-cli@0.1.0-alpha.1
```

`jq` is convenient for ad-hoc inspection:

```bash
jq -r '.metadata | .timestamp, (.properties[] | "\(.name)=\(.value)")' dist/noctegis.cdx.json
jq -r '.components[] | "\(.name) \(.version) \(.hashes[0].content // "workspace")"' dist/noctegis.cdx.json
```

### Comparing with a published release

When a release includes prebuilt assets (check the release notes), the expected layout
is:

- `noctegis-<version>-x86_64-unknown-linux-gnu` — the release binary
- `SHA256SUMS` — checksums for the downloadable assets
- `noctegis-<version>.cdx.json` — the CycloneDX SBOM generated at the tagged commit

The `v0.1.0-alpha.2` release notes record the toolchain, container image digest,
`SOURCE_DATE_EPOCH`, and SHA-256 hashes used for that release.

To compare:

1. Download the binary, `SHA256SUMS`, SBOM, and release notes from GitHub Releases
   into an empty directory. Verify the download first:
   `sha256sum -c SHA256SUMS` (or `sha256sum noctegis-<version>-x86_64-unknown-linux-gnu`
   and compare with the entry by eye).
2. Check out the release tag in a clean source tree. Use the toolchain, container
   image/digest, and `SOURCE_DATE_EPOCH` recorded in the release notes; if no container
   is recorded, match `rustc -vV`, `cargo -V`, linker, libc, and target triple.
3. Run `./scripts/verify-reproducible-build.sh` and compare the printed hash with the
   release binary's `SHA256SUMS` entry (or with
   `sha256sum noctegis-<version>-x86_64-unknown-linux-gnu`). If they match, the
   downloaded binary is byte-identical to a rebuild of that commit in that environment.
4. Regenerate the SBOM at the same commit with the same `SOURCE_DATE_EPOCH` and compare:
   `cmp dist/noctegis.cdx.json noctegis-<version>.cdx.json`. If timestamps were not
   pinned, compare `serialNumber` and `noctegis:lockfile-graph-sha256` instead; these
   are deterministic for the locked dependency graph.

If hashes differ, check for an environment mismatch before suspecting tampering:
compare the commit (`git rev-parse HEAD`), toolchain versions, target triple, linker,
libc, `SOURCE_DATE_EPOCH`, and any set `RUSTFLAGS`, `CARGO_HOME`, `RUSTC`, or
`RUSTC_WRAPPER`. If everything matches and the outputs still differ, please open an
issue with both hashes, `rustc -vV`, `cargo -V`, OS/kernel, linker/libc versions, and
whether `diffoscope` is available. Do not post secrets or private keys.

## Not yet covered

Noctegis is an alpha project. Be explicit about the gaps:

- **Signed tags and release signatures.** Tags and GitHub Releases are not GPG- or
  SSH-signed, and no Sigstore/cosign signature, SLSA provenance, or GitHub artifact
  attestation is produced yet.
- **No independent rebuilds.** The script has been exercised by the maintainer on one
  Linux x86_64 host and in a clean `rust:1.85-slim-bookworm` container; no third-party
  packager or reproducible-builds service has independently reproduced a release.
- **Same-toolchain determinism only.** Different Rust versions, linkers, or C libraries
  produce different binaries (even though each is internally reproducible). Cross-
  distro byte-for-byte agreement, alternative targets (aarch64, riscv64, etc.), and
  cross-compilation are not verified.
- **Only the `noctegis` binary.** The script rebuilds `-p noctegis-cli --bin noctegis`
  in the release profile. It does not cover archive/tarball creation, installers,
  Debian/RPM/Homebrew/Nix/Arch packages, debug symbols, or documentation artifacts.
- **SBOM is unsigned metadata.** It records names, versions, licenses, dependency
  edges, and Cargo.lock checksums for registry crates; it is not an attestation of the
  built binary, contains no vulnerability status, and gives no checksum for the
  workspace crate `noctegis-core`. Vulnerability scanning is a separate `cargo audit`
  step (run in CI).
- **No enforced offline or vendored fetch.** `--locked` pins resolution to
  `Cargo.lock`, and Cargo verifies downloaded crate contents against the lockfile
  checksums, but the script does not require `--offline`, vendored sources, or network
  isolation.
- **The script prints hashes, not the binary.** It deletes its temporary target
  directories and does not itself compare against a downloaded release asset; use the
  single-build snippet above to keep a binary, then compare with `sha256sum`.
- **`SOURCE_DATE_EPOCH` is mostly about the SBOM.** The generator falls back to
  wall-clock time when it is unset, and the script falls back to `0` outside git; always
  set it explicitly when comparing outputs. The binary itself does not currently embed
  a build timestamp, but pin the variable anyway.
- **Release toolchain recording is manual.** Release notes must record the exact
  toolchain, linker/libc, container or runner, and `SOURCE_DATE_EPOCH` used for any
  published binary; this is not yet automated in the release workflow.

Help closing these gaps is welcome — see [CONTRIBUTING.md](../CONTRIBUTING.md) and the
release/CI items in [ROADMAP.md](../ROADMAP.md).
