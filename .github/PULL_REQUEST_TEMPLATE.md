## Summary

<!-- What does this change and why? Link related issues. -->

Closes #

## Type of change

- [ ] Bug fix
- [ ] New feature / hardening
- [ ] Documentation / threat model / RFC
- [ ] CI, build, SBOM, or release tooling
- [ ] Hardware test report or test-only change

## Security impact

<!--
Required. What security property changes? New attack surface, dependencies, trust
assumptions, or claims? Which threats in docs/threat-model.md are affected? If this
changes behavior, does any doc claim need updating? Write "None" with a brief reason
if not security-relevant.
-->

## How was this tested?

<!-- Paste commands/results. Note kernel version for sandbox changes. -->

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Other checks (SBOM, reproducible build, demo, manual tests):

## Checklist

- [ ] I read [CONTRIBUTING.md](https://github.com/rdxhemadri/noctegis/blob/main/CONTRIBUTING.md) and [docs/threat-model.md](https://github.com/rdxhemadri/noctegis/blob/main/docs/threat-model.md).
- [ ] Tests cover denial/failure paths as well as success paths where applicable.
- [ ] Docs, README, CHANGELOG, and threat model are updated for behavior or claim changes.
- [ ] No secrets, tokens, request payloads, prompts, or real decoy values are logged or added to fixtures.
- [ ] New dependencies (if any) are justified in this description, license-compatible, and reflected in `Cargo.lock` / SBOM.
- [ ] I have signed off my commits with the DCO (`git commit -s`).
- [ ] This PR does not contain a suspected security vulnerability (those go through private reporting in SECURITY.md).
- [ ] If substantial AI assistance was used, I disclosed and reviewed it here.

## Notes for reviewers

<!-- Anything specific to look at, open questions, or follow-up work. -->
