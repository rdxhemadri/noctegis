# Contributing to Noctegis

Thank you for considering a contribution. Noctegis is an ambitious security project
maintained by volunteers, and it needs far more than code: threat-model review,
hardware testing, documentation, test cases, packaging, and domain expertise in
banking, OT/SCADA, cryptography, and privacy are all valuable.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). For
security vulnerabilities, follow [SECURITY.md](SECURITY.md) instead of opening a public
issue.

## Where to start

- Read [README.md](README.md), [ROADMAP.md](ROADMAP.md), and
  [docs/threat-model.md](docs/threat-model.md) to understand what is shipped and what
  is not.
- Browse issues labeled `good first issue` and `help wanted`. If you want to work on
  something larger, open a Discussion or an issue first so we can agree on scope.
  See [docs/COMMUNITY.md](docs/COMMUNITY.md) for the label map, moderation rules, and
  how to get a `good first issue` reviewed quickly.
- Hardware testers: see the hardware-testing issue; test results for TPM 2.0,
  SEV-SNP, TDX, ARM CCA, mobile/Android, OT/SCADA, and non-x86 Linux are wanted.
- Reviewing claims and docs is a real contribution. If something overstates what the
  code does, open an issue or PR.
- Where to ask questions or report issues: [SUPPORT.md](SUPPORT.md) is the quick map.

## Development setup

Requirements:

- Linux 5.13+ with Landlock and unprivileged user namespaces for the sandbox tests
  (tested on Linux 7.3; CI runs on Ubuntu 24.04).
- Rust 1.85 or newer (MSRV 1.85, edition 2024; CI tests both 1.85.0 and stable).
- `python3` 3.11+ (for the SBOM script) and `bash` for helper scripts.

```bash
git clone https://github.com/rdxhemadri/noctegis.git
cd noctegis
cargo build --locked
cargo test --workspace --locked
```

No root is needed. Do not run Noctegis as root.

### Checks before opening a PR

Run the same checks as CI:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit                               # optional locally; CI runs it
python3 scripts/generate-sbom.py --output dist/noctegis.cdx.json
./scripts/verify-reproducible-build.sh    # slow first time; builds release twice
./scripts/demo.sh                         # optional smoke tour
```

Read [docs/REPRODUCIBLE_BUILDS.md](docs/REPRODUCIBLE_BUILDS.md) for what the
reproducible-build and SBOM checks guarantee, captured reference outputs, and how
downstream packagers and auditors verify a release binary.

If sandbox tests fail with "Network is unreachable" errors that is expected inside the
sandbox, but the tests themselves should report `ok`. On Ubuntu 24.04+ with AppArmor
user-namespace restrictions, CI relaxes the restriction at runtime; locally you may
need to enable unprivileged user namespaces in consultation with your admin.

### Useful environment notes

- Rust tools live in `~/.cargo/bin` for many installations; add that to `PATH` if
  `cargo` is not found.
- `cargo test --offline --workspace` works once dependencies are fetched.
- `./scripts/demo.sh` uses a throwaway Noctegis home and cleans it up.

## Ways to contribute

### Code

- Small, focused pull requests are easier to review. Keep unrelated refactors separate.
- Follow the surrounding Rust style and module structure. New dependencies need a
  justification in the PR description (attack surface, license, maintenance).
- Security-sensitive code must fail closed and include tests for denial paths, not
  only happy paths.
- No custom cryptography. Use vetted libraries and standard algorithms; document any
  new primitive or protocol in an RFC before implementation if it affects security
  claims.
- Never log secrets, request payloads, prompts, or decoy values. Audit logs are
  metadata-only by design.
- Publicly documented claims in README/docs must match the code and tests. Update
  [docs/threat-model.md](docs/threat-model.md) when you add or remove a control.

### Adding a telemetry pattern

The built-in catalog in `crates/noctegis-core/src/egress.rs` is intentionally
conservative. A new entry needs to be a high-confidence analytics, advertising,
crash-reporting, or session-replay endpoint (not a general tracker list) and should
come with a test only if it changes matching behavior. Prefer proposing user-level
`egress.deny` rules in docs/issues when a pattern is debatable.

### Documentation

- Keep README concise; details belong in `docs/`.
- Examples must be runnable on the current `main`.
- Link to `LICENSE` (Apache-2.0) and keep security claims honest. If you find
  overclaiming, that is a bug — report it.

### Testing and hardware reports

- Reproduce bugs with exact commit, kernel (`uname -r`), architecture, and command.
- For hardware testing (TPM, confidential computing, mobile, OT/SCADA, non-x86):
  include device/firmware/OS versions, what you tested, expected vs. actual, and
  whether you can share logs publicly. Do not share secrets or private keys.
- Adding regression tests for bugs is one of the highest-value contributions.

### Domain expertise and community

- Banking/fraud/deepfake, OT/SCADA, formal methods, cryptography, privacy law, and
  localization help are welcome. Open a Discussion describing your background and what
  you'd like to help with.
- We are looking for co-maintainers and security reviewers; see
  [GOVERNANCE.md](GOVERNANCE.md).

## Commit and PR conventions

- **DCO sign-off required.** Add `Signed-off-by: Your Name <you@example.com>` to every
  commit (`git commit -s`). This certifies you have the right to submit the work under
  the project's license. No CLA is required. The `DCO sign-off` workflow enforces this
  on pull requests (Dependabot commits are exempt, and merge commits are not checked).
- **Dependency review required.** Pull requests that add or change dependencies run
  the `Dependency review` check and are blocked on known vulnerabilities of moderate
  severity or higher; license compatibility is reviewed by maintainers.
- **License:** all contributions are licensed under Apache-2.0. By contributing you
  agree to license your work under the same terms.
- **Commit messages:** short imperative subject, optional body explaining why and
  security impact. Conventional prefixes (`feat:`, `fix:`, `docs:`, `ci:`, `test:`,
  `chore:`) are appreciated but not mandatory.
- **Branches:** create a topic branch from `main`; direct pushes to `main` are blocked
  by ruleset for everyone, including the maintainer. Do not force-push shared branches.
- **PR description:** fill in the template: what changed, why, how tested, security
  impact, related issue, and confirmation of DCO and docs updates. Use `Closes #123`
  where appropriate.
- **Reviews:** while there is one maintainer, the maintainer merges their own PRs after
  required checks pass (`0` required approvals). Once co-maintainers join, one maintainer
  approval becomes required (and CODEOWNERS review for security-sensitive paths).
  Address review comments or explain disagreement; maintainers may squash-merge. Be
  patient — this is volunteer-run.
- **AI-assisted contributions:** allowed, but you are responsible for understanding,
  testing, and signing off on the result. Disclose substantial AI generation in the PR
  description and do not paste unreviewed code or claims.
- **Security issues:** do not open a PR or public issue for a suspected vulnerability;
  use [private vulnerability reporting](SECURITY.md).

## Adding dependencies

Dependencies are attack surface. Before adding one:

1. Check whether the standard library or an existing dependency can do the job.
2. Consider maintenance status, license compatibility (Apache-2.0), MSRV, and
   transitive dependency count.
3. Update `Cargo.lock` with `cargo update -p <crate>` or `cargo add`, run tests, clippy,
   `cargo audit`, and regenerate the SBOM.
4. Mention alternatives considered in the PR.

Dependabot opens routine update PRs; maintainers review security-relevant updates with
the same care as code changes.

## Documentation accuracy and responsible disclosure

- If you discover that a documented security guarantee is false or overclaimed, treat it
  as a security report if it could mislead users into unsafe deployment; otherwise open
  an issue.
- Do not include real secrets, personal data, internal hostnames, or decoy values from
  a real deployment in issues, PRs, test fixtures, or logs.

## Getting help

Read [SUPPORT.md](SUPPORT.md) for the quick map: GitHub Discussions for questions and
proposals (see [docs/COMMUNITY.md](docs/COMMUNITY.md) for categories, labels, cadence,
and moderation rules), issues for concrete bugs and tasks, and
[SECURITY.md](SECURITY.md) for private vulnerability reports. For conduct concerns,
follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Thank you for helping make Noctegis real.
