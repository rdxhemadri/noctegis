# Getting help with Noctegis

Noctegis is a volunteer-run, single-maintainer alpha project. Support is
**best-effort** and there is no SLA, paid support, or guaranteed response time.
Clear, reproducible reports get answered fastest.

## I have a question or want to discuss a design

Use [GitHub Discussions](https://github.com/rdxhemadri/noctegis/discussions):

- **Q&A** — "How do I…?", troubleshooting, and usage questions. Mark the answer
  that helped so others can find it.
- **Ideas** — feature proposals, threat-model additions, and design feedback before
  opening an issue.
- **General** — anything else, including architecture and roadmap conversation.
- **Show and tell** — integrations, demos, test rigs, write-ups, and hardware
  results.
- **Polls** — priority votes opened by the maintainer.
- **Announcements** — releases, security notices, and project news (maintainer
  posts; read-only).

See [docs/COMMUNITY.md](docs/COMMUNITY.md) for the full map of categories, labels,
response expectations, and moderation rules.

## I found a bug or want a feature tracked

Open an issue with the matching form:

- [Bug report](https://github.com/rdxhemadri/noctegis/issues/new?template=bug_report.yml)
- [Feature request](https://github.com/rdxhemadri/noctegis/issues/new?template=feature_request.yml)
- [Hardware test report](https://github.com/rdxhemadri/noctegis/issues/new?template=hardware_testing.yml)

Before filing, search [open issues](https://github.com/rdxhemadri/noctegis/issues)
and Discussions. Include your OS/kernel version (`uname -r`), Rust version
(`rustc --version`), the exact command, expected vs. actual behavior, and relevant
`noctegis audit tail` lines. Never paste secrets, tokens, or `master.key` contents.

## I found a security vulnerability

**Do not open a public issue or Discussion.** Follow [SECURITY.md](SECURITY.md):
use GitHub's private vulnerability reporting (Security → Report a vulnerability) or
contact the maintainer privately as described there. Include reproduction steps,
affected version/commit, and impact. Please allow time for a fix before disclosure.

## Hardware and platform testing

The project needs test reports for TPM 2.0, AMD SEV-SNP, Intel TDX, ARM CCA,
Android/mobile, OT/SCADA testbeds, microVM hosts, and non-x86 Linux (aarch64,
riscv64, ppc64le, s390x). Check the pinned
[hardware-testing issue #4](https://github.com/rdxhemadri/noctegis/issues/4) and use
the hardware test report form or label `hardware-testing`. Test results are welcome
even when they are "does not work here" — failed runs with logs are valuable.

## I want to contribute

Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the issues labeled
[`good first issue`](https://github.com/rdxhemadri/noctegis/labels/good%20first%20issue)
or [`help wanted`](https://github.com/rdxhemadri/noctegis/labels/help%20wanted).
Docs reviews, threat-model challenges, translations, packaging, and reproducible
build checks are as valuable as Rust changes.

## Status and support limits

- Phase 1 is **alpha and not independently audited**; see the limitations in
  [README.md](README.md), [docs/MVP.md](docs/MVP.md), and
  [docs/threat-model.md](docs/threat-model.md).
- The maintainer is a volunteer and may take several days to reply.
- If a project or organization depends on Noctegis, consider
  [sponsoring or co-maintaining](GOVERNANCE.md#becoming-a-maintainer); commercial
  support is not offered today.

## Where to read more

- [README.md](README.md) — overview, quickstart, and honest limits
- [docs/MVP.md](docs/MVP.md) — what the Phase 1 code actually does
- [docs/threat-model.md](docs/threat-model.md) — threats, statuses, and gaps
- [ROADMAP.md](ROADMAP.md) — phases and open work
- [GOVERNANCE.md](GOVERNANCE.md) — decision-making and how to become a maintainer
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community expectations
