# Naming

**Chosen name: Soteria.**

Soteria (Greek: *σωτηρία*, "safety, deliverance, preservation from harm") is a Greek
goddess and abstract personification of safety and deliverance from danger. The name
is one word, directly describes the project's purpose — a shield for people and for
critical infrastructure — and was less crowded in the security/privacy domain than the
other shortlisted name, Heimdall.

The GitHub repository `rdxhemadri/aegis` was renamed to `rdxhemadri/soteria` on
2027-01-01. (The local working directory was left in place and is not meaningful.)

## Why Soteria over Heimdall

A quick collision check was run on 2027-01-01 (GitHub repository search and package
registries). These are rough counts, not legal advice, and they will drift.

| Check | Heimdall | Soteria |
| --- | --- | --- |
| GitHub repos with the name | 2,911 | 697 |
| GitHub repos with name + `security` in name/description | 71 | 41 |
| GitHub repos with name + `privacy` in name/description | 10 | 4 |
| crates.io crate named exactly this | exists | exists |

Heimdall is used by several projects in or near this domain:

- `dadrus/heimdall` — a zero-trust identity-aware proxy
- MITRE SAF's Heimdall — security posture data visualization
- Heimdall by getheimdall.co — telecom security
- Heimdall AI — secret protection
- Heimdallr — an anti-fingerprinting browser extension

Soteria is not unique either. Known namesakes as of 2027-01-01 include:

- Soteria Innovation (soteriainno.com) — an AI security platform
- soteria.io — a managed security services provider
- Soteria Security — a local-first AI firewall product
- Eclipse Soteria
- `imvaskel/soteria` — a polkit authentication agent on GitHub
- the `soteria` crate on crates.io — a Cargo subcommand for a Rust static-analysis tool
- "Soteria houses" — peer respite/support homes in mental health, an older use of the word

## What this means in practice

- **No trademark or legal clearance has been performed.** The name was chosen for
  clarity and fit, not because it is globally unique. If you own or know of a
  conflicting mark, or have evidence this name would block adoption in a target sector,
  please open an issue or a Discussion — renaming is cheap now and expensive later.
- **GitHub repository:** `rdxhemadri/soteria`.
- **Rust packages:** `soteria-core` (library) and `soteria-cli` (binary `soteria`).
  Before publishing to crates.io, the `soteria`/`soteria-cli` names must be checked and
  reserved or renamed; today the project is built from source and has no crates.io
  release.
- **Trademark, domain names, and social handles** have not been registered. Decisions
  about the project name are recorded here so that any future change is transparent.

If you think another name is materially better — unique in the security/privacy domain,
pronounceable across languages, and not colliding with an existing product — propose it
in a Discussion. A rename is easiest before the first stable release.
