# Noctegis governance

Noctegis is currently a small volunteer project. This document describes how decisions
are made **today** and how governance will grow as maintainers join. It is intentionally
honest about the current single-maintainer bottleneck.

## Current model (2027-01-01)

- **Maintainer / BDFL:** [@rdxhemadri](https://github.com/rdxhemadri) is the sole
  maintainer and has final responsibility for releases, security advisories, and
  repository administration.
- **Reviewers and contributors:** anyone may contribute via pull requests, issues,
  Discussions, threat-model review, testing, or documentation. Sustained contributors
  may be invited to review pull requests.
- **License:** Apache-2.0. No CLA; contributions require a Developer Certificate of
  Origin (DCO) sign-off.
- **Security reports:** handled through GitHub private vulnerability reporting; the
  maintainer is the initial responder. See [SECURITY.md](SECURITY.md).

The single-maintainer model is a **known risk** (bus factor, review bandwidth, trust
concentration). The maintainer is actively looking for co-maintainers and an
independent security reviewer. See "Becoming a maintainer" below.

## Repository controls (as of 2027-01-01)

- **`main` is ruleset-protected with no bypass actors.** Every change, including from
  the maintainer, goes through a pull request. Force pushes and deletion are blocked,
  required CI checks must pass, review conversations must be resolved, and stale
  approvals are dismissed on new pushes.
- **Solo-maintainer review setting:** required approvals are currently `0` so the sole
  maintainer can merge their own PRs after required checks pass. As soon as a second
  maintainer joins, raise required approvals to `1` and enable CODEOWNERS review for
  security-sensitive paths.
- **Release protection:** release tags matching `v*` are protected against updates
  and deletion. The `release` environment only allows deployments from `v*` tags and
  requires approval from [@rdxhemadri](https://github.com/rdxhemadri); self-review is
  allowed while the project has a solo maintainer, and should be disabled once a
  second maintainer joins.
- **Actions supply chain:** workflow actions are pinned to full commit SHAs, GitHub
  Actions SHA pinning is enforced, the default `GITHUB_TOKEN` is read-only, workflows
  cannot approve pull requests, fork PR workflows require approval before running, and
  only GitHub-owned, verified, or explicitly allowlisted actions may run.
- **Pull-request gates:** `DCO sign-off` and `Dependency review` are required status
  checks alongside the CI jobs. OpenSSF Scorecard runs on pushes to `main`, branch
  protection changes, and a weekly schedule, and uploads SARIF results as an advisory
  check.
- **Security and quality:** secret scanning with push protection, Dependabot alerts and
  security updates, CodeQL default setup (Actions, Python, and Rust), and private
  vulnerability reporting are enabled.

## Decision process

### Routine changes (code, docs, tests, CI)

- Discuss in an issue or Discussion for anything non-trivial.
- Pull requests need approval from a maintainer and green required checks.
- **Lazy consensus:** a maintainer may merge after review if no substantive objection is
  raised. For security-sensitive changes (crypto, sandboxing, policy enforcement, key
  handling, audit, CI trust), a second review from another maintainer or a named
  security reviewer is required once such a person exists.
- Maintainers may revert a change that breaks `main`, violates the threat model, or
  introduces an unaddressed security risk.

### Architecture, security claims, and breaking changes

- **RFCs** are required for changes to the architecture, trust boundaries, on-disk or
  wire formats, cryptographic design, security guarantees, or phase scope. RFCs live
  in `docs/rfc/` and are open for public comment before acceptance. RFC-0001 is the
  foundational document; it is a living draft.
- Security claims require evidence: code, tests, audit, or explicit labeling as a
  non-claim. Removing or weakening a documented guarantee is a breaking change.
- Pre-1.0 breaking changes to CLI, policy, broker protocol, or audit format must be
  called out in [CHANGELOG.md](CHANGELOG.md) with migration notes where practical.
- Name, license, trademark, or governance changes require public notice and a comment
  period (at least 14 days) before adoption, except when legally required sooner.

### Security advisories

- The maintainer (or a designated security response team once formed) triages reports
  privately, agrees a disclosure timeline with the reporter, prepares fixes and an
  advisory, and credits reporters unless they prefer otherwise.
- High-severity findings may require coordinated releases across forks; we aim to give
  downstream packagers advance notice where practical.
- Known, documented limitations in [docs/threat-model.md](docs/threat-model.md) are not
  treated as new vulnerabilities unless a report demonstrates a concrete break of a
  stated guarantee.

## Roles

### Contributor

Anyone who participates in good faith: code, docs, testing, triage, design review,
translation, community support. Contributors must follow the
[Code of Conduct](CODE_OF_CONDUCT.md) and sign off commits (DCO).

### Reviewer

Trusted contributors who regularly review pull requests in their area and can approve
changes. Reviewers are listed in `.github/CODEOWNERS` or named in release notes. They
do not need merge rights, though maintainers may grant them triage access. Reviewers
should recuse themselves from reviewing their own changes.

### Maintainer

Maintainers have merge rights and share responsibility for the project's direction,
releases, security response, and community health. They are expected to:

- review and merge contributions in a reasonable time, or explicitly hand off;
- uphold the threat model and refuse overclaiming;
- protect the repository, CI, release signing, and advisory channels;
- follow the decision process above and document significant decisions.

### Security reviewer (designated, target for Phase 2)

A maintainer or trusted external reviewer with security expertise who independently
reviews high-risk changes (crypto, sandboxing, key handling, audit, build provenance)
and can veto a release on security grounds until concerns are resolved. This role does
not exist yet; creating it is a Phase 2 priority.

## Becoming a maintainer

There is no fixed tenure requirement, but the path is expected to look like:

1. Contribute consistently over a few months in a relevant area (code, docs, hardware
   testing, domain expertise, or review).
2. Demonstrate good judgment on security claims, constructive review, and respectful
   collaboration.
3. Be nominated by an existing maintainer (or self-nominate with a track record) and
   be accepted by consensus of current maintainers; while there is one maintainer, the
   maintainer decides and records the rationale publicly.
4. Start with triage/review permissions, then merge access; release and advisory access
   may follow after trust is established.

We especially want co-maintainers with expertise in:

- **Linux kernel/runtime security** (eBPF, Landlock, namespaces, seccomp, cgroups) for
  Phase 2;
- **Cryptography and hardware roots of trust** (TPM 2.0, confidential computing, PQC)
  for Phase 3;
- **OT/SCADA or banking security** for Phase 4;
- **Applied cryptography/ZK and formal methods** for Phase 4–5;
- **Community operations, docs, and release engineering** across all phases.

You do not need to be a cryptography expert to help. A co-maintainer who can triage
issues, verify claims against code, and keep docs accurate is just as valuable.

## Removing maintainers and handling conflict

- A maintainer who is inactive for a prolonged period (for example 6 months with no
  response) may be moved to emeritus status after good-faith contact attempts, to keep
  the active set meaningful. Emeritus maintainers are credited and can return.
- A maintainer may step down at any time.
- Serious Code of Conduct violations or abuse of repository access are handled under
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), with removal of access as a last resort
  where necessary to protect contributors.
- Technical disagreements should first be discussed in the relevant issue/PR/Discussion.
  If unresolved, a maintainer decision is recorded with reasoning; governance changes
  can be proposed as an RFC. With multiple maintainers, a rough-consensus process is
  used, and a fallback vote (simple majority of active maintainers, quorum of two
  thirds) may be called for deadlocks. While there is one maintainer, the maintainer
  decides with public reasoning and a comment period for major changes.

## Amendments

Changes to this document follow the architecture/breaking-change process: open a pull
request or RFC, allow public comment, and obtain maintainer approval. As co-maintainers
join, this document should be revised to reflect the real decision-making group rather
than a single-maintainer model.
