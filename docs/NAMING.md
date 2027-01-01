# Naming

**Chosen name: Noctegis.**

Noctegis combines Latin *noctis* ("of night") and Greek *aigis* ("shield"). It is
pronounced /nok-TEE-jis/ and means, loosely, "shield in the dark" — a compact name for
a project meant to protect people and critical infrastructure without relying on
implicit trust. It is a coined word, not a name of an existing deity or product.

The repository was renamed through `rdxhemadri/aegis` → `rdxhemadri/soteria` →
**`rdxhemadri/noctegis`** on 2027-01-01. The local working directory was left in
place and is not meaningful. Soteria was an interim name; it was replaced before the
first stable release because of the collisions recorded below.

## Why Noctegis over Soteria and Heimdall

Earlier naming passes considered Heimdall and Soteria. A rough collision check on
2027-01-01 found both were already used in or near the security/privacy domain (counts
are approximate and drift over time):

| Check | Heimdall | Soteria | Noctegis |
| --- | --- | --- | --- |
| GitHub repos with the name | 2,911 | 697 | 0 (before this rename) |
| GitHub repos with name + `security` in name/description | 71 | 41 | 0 |
| GitHub repos with name + `privacy` in name/description | 10 | 4 | 0 |
| crates.io crate named exactly this | exists | exists | free |
| GitHub user/handle available | no | no | yes (`noctegis` returns 404) |

Known namesakes that made the earlier candidates crowded:

- **Heimdall:** `dadrus/heimdall` (zero-trust identity-aware proxy), MITRE SAF's
  Heimdall (security posture visualization), Heimdall by getheimdall.co (telecom
  security), Heimdall AI (secret protection), Heimdallr (anti-fingerprinting browser
  extension).
- **Soteria:** Soteria Innovation (AI security platform), soteria.io (managed security
  services), Soteria Security (local-first AI firewall), Eclipse Soteria,
  `imvaskel/soteria` (polkit authentication agent), the `soteria` crate on crates.io
  (Rust static-analysis subcommand), and "Soteria houses" (mental-health peer respite
  homes).

## Noctegis collision verification (snapshot: 2027-01-01)

This was a practical name-availability check, not legal advice. Re-check before
investing in branding or domains.

- **GitHub repository search:** exact name `noctegis` — 0 other repositories
  (checked before this repository was renamed).
- **GitHub handle:** `noctegis` — 404 (not taken at snapshot time).
- **crates.io:** `noctegis`, `noctegis-core`, and `noctegis-cli` — all 404/free at
  snapshot time; no reservations were made.
- **Web search:** no exact match for Noctegis; nearest results were unrelated
  Noctis/NoctisAPI products.
- **Domains:** `.com`, `.dev`, `.io`, and `.org` were unregistered in WHOIS/RDAP checks
  at snapshot time. **No domain was purchased or registered**, and domain registration
  is deferred to a future owner pass.

## What this means in practice

- **No trademark or legal clearance has been performed.** The name was chosen for
  clarity and fit, not because it is globally unique. If you own or know of a
  conflicting mark, or have evidence this name would block adoption in a target sector,
  please open an issue or a Discussion — renaming is cheapest before a stable release.
- **GitHub repository:** `rdxhemadri/noctegis`.
- **Rust packages:** `noctegis-core` (library) and `noctegis-cli` (binary `noctegis`).
  The crates.io names are not reserved or published; today the project is built from
  source.
- **Trademark, domain names, and social handles** have not been registered. Decisions
  about the project name are recorded here so that any future change is transparent.
- **Compatibility:** pre-1.0 renames are breaking changes. The CLI, environment
  variables, default home, Rust crate names, decoy derivation domain, disk-serial
  prefix, and proxy decision header changed; migration notes are in
  [CHANGELOG.md](../CHANGELOG.md).

If you think another name is materially better — unique in the security/privacy domain,
pronounceable across languages, and not colliding with an existing product — propose it
in a Discussion. A rename is easiest before the first stable release.
