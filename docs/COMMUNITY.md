# Noctegis community guide

This page is the map of the community spaces, labels, cadence, and moderation rules.
It matches the repository's actual GitHub settings; if something drifts, open an
issue labeled `area-docs` or `governance`.

## Discussions

[Discussions](https://github.com/rdxhemadri/noctegis/discussions) is the default
place for questions, proposals, polls, and show-and-tell. Categories:

| Category | Slug | Use it for | Template |
| --- | --- | --- | --- |
| **Announcements** | `announcements` | Releases, security notices, roadmap updates from the maintainer (read-only for most posts) | Maintainer posts only |
| **General** | `general` | Project chat, threat-model and architecture discussion, "is this a bug?" questions | `.github/DISCUSSION_TEMPLATE/general.yml` |
| **Ideas** | `ideas` | Feature proposals and RFC-style design feedback before an issue exists | `.github/DISCUSSION_TEMPLATE/ideas.yml` |
| **Q&A** | `q-a` | Usage and troubleshooting questions; mark the reply that solved it | `.github/DISCUSSION_TEMPLATE/q-a.yml` |
| **Show and tell** | `show-and-tell` | Demos, integrations, test rigs, hardware reports, blog posts, videos | `.github/DISCUSSION_TEMPLATE/show-and-tell.yml` |
| **Polls** | `polls` | Priority and scope votes opened by the maintainer | `.github/DISCUSSION_TEMPLATE/polls.yml` |

Notes:

- Discussion forms are starting prompts, not gatekeeping — answer briefly if the
  long form does not fit.
- Ideas with concrete scope usually graduate to an issue. Reference the Discussion
  URL from the issue so context is preserved.
- **Do not put vulnerability details in a Discussion or issue.** Follow
  [SECURITY.md](../SECURITY.md).
- Hardware test reports can be Discussions in Show and tell or issues using the
  hardware test report form; see the pinned
  [hardware-testing issue #4](https://github.com/rdxhemadri/noctegis/issues/4).

## Labels

Issues and pull requests use labels to mark kind, phase, area, and contribution
status. Most labels are applied by the maintainer during triage; you do not need to
guess them when opening an issue.

### Kind

| Label | Meaning |
| --- | --- |
| `bug` | Something is broken or contradicts documented behavior |
| `enhancement` | New capability or improvement |
| `documentation` | README, guides, RFC, threat model, comments |
| `question` | Needs clarification; often moved to Q&A |
| `research` | Design research; no implementation committed yet |
| `security` | Security hardening or review; never for undisclosed vulnerabilities |
| `governance` | Co-maintainers, policy, and community process |
| `testing` | Tests, fuzzing, and test infrastructure |
| `hardware-testing` | TPM, confidential computing, mobile, OT/SCADA, non-x86 reports |
| `ci` | Build, CI, SBOM, and release tooling |
| `release` | Release, packaging, and distribution |
| `dependencies`, `rust`, `github_actions` | Automated dependency/tooling updates |
| `duplicate`, `invalid`, `wontfix` | Closed-state reasons |

### Phase

`phase-2` endpoint hardening · `phase-3` agent containment, attestation, PQC ·
`phase-4` banking and OT/SCADA shields · `phase-5` adversarial engine and ZK threat
intelligence. Phase 1 is tracked by the closed milestone and the shipped code.

### Area

`area-proxy` · `area-decoy` · `area-sandbox` · `area-audit` · `area-cli` ·
`area-ci` · `area-docs`

### Contribution

| Label | Meaning |
| --- | --- |
| `good first issue` | Scoped, documented, and safe for a first contribution |
| `help wanted` | Maintainer wants help and will review a PR |
| `needs triage` | Not yet reviewed |
| `external-contribution` | A PR or issue opened in another project on Noctegis' behalf |

## Cadence and response expectations

Noctegis is maintained by one volunteer under the
[single-maintainer model](../GOVERNANCE.md). There is no SLA.

- **Triage:** best-effort, usually within a week. Releases and security reports take
  priority.
- **Pull requests:** the maintainer aims to give a first review within 7 days. Draft
  PRs and "RFC" Discussions are welcome early if you want direction.
- **Releases:** cut when a milestone's issues close and CI is green; alpha releases
  are announced in Announcements and the changelog.
- **Security reports:** acknowledged as described in [SECURITY.md](../SECURITY.md).
- **Slow weeks:** if a PR has had no response after ~10 days, a polite ping on the
  PR or in General is appropriate. Do not ping maintainers on unrelated channels.

## Moderation rules

The [Code of Conduct](../CODE_OF_CONDUCT.md) applies everywhere: issues, PRs,
Discussions, and any project space. In addition:

1. **Stay on topic.** Spam, undisclosed AI-generated bulk comments, referral links,
   and unrelated self-promotion will be removed.
2. **Critique claims, not people.** Noctegis welcomes sharp review of its threat
   model and limitations; personal attacks, harassment, and doxxing are not
   tolerated.
3. **No illegal content or requests.** Do not post malware, exploit payloads against
   third-party systems, or instructions for attacking systems you do not own.
4. **Respect coordinated disclosure.** Keep vulnerability details in private
   vulnerability reports or encrypted contact with the maintainer until a fix and
   disclosure plan exist.
5. **No private information.** Redact keys, tokens, paths containing usernames where
   unnecessary, and personal data from logs.
6. **Good-faith security research is welcome.** Testing Noctegis on your own
   machines is encouraged; share sanitized reproduction steps.

Enforcement is handled by the maintainer: an off-topic comment or spam account may
be hidden/removed, a thread may be locked or converted to a Discussion, and
repeated or serious violations follow the enforcement guidelines in the Code of
Conduct (warning, temporary ban, permanent ban). Reports about conduct can be sent
privately to the maintainer via the contact in `CODE_OF_CONDUCT.md`; do not litigate
conduct reports in public threads.

## How to get a `good first issue` reviewed quickly

1. **Read the issue and linked docs first** — CONTRIBUTING.md, `docs/threat-model.md`,
   and anything the issue names. Ask in the issue or Q&A if something is ambiguous.
2. **Claim it briefly** — comment "I'd like to work on this" and wait for a
   maintainer to assign it (first come, first served for `good first issue`). If you
   are stuck after a few days, say so; that is fine and helps the next person.
3. **Keep the diff focused** — one concern per PR, matching the issue scope. If you
   find something else, open an issue instead of expanding the PR.
4. **Include tests and docs** — tests for success *and* denial/failure paths where
   applicable; update `docs/MVP.md`, `docs/threat-model.md`, and `CHANGELOG.md` when
   behavior changes. Use the PR template.
5. **Sign off your commits** — `git commit -s` (Developer Certificate of Origin);
   the `DCO sign-off` check must pass.
6. **Run the checks locally** — `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets --locked -- -D warnings`,
   `cargo test --workspace --locked`; note kernel version for sandbox changes.
7. **Open a draft PR if you want early feedback** — mark it ready when CI is green.
8. **Review follow-up** — the maintainer may request changes or push small fixups if
   you agree. A PR that runs out of steam can be closed and the issue returned to the
   pool with a note; that is not a strike against you.

Small documentation fixes can skip the issue-first step. For larger changes, open
an Ideas Discussion or issue first so scope is agreed before you invest time.

## Recognition and growth

Contributors are credited in release notes and the changelog when a PR ships.
Sustained contributors who want to review, triage, or maintain are encouraged to read
[GOVERNANCE.md](../GOVERNANCE.md#becoming-a-maintainer) and contact the maintainer.
