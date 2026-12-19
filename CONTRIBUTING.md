# Contributing to client-cli-rs

Thank you for helping.

## Where to go

- **A question**: [DeepWiki](https://deepwiki.com/oxidestack/client-cli-rs), then a
  [discussion](https://github.com/oxidestack/client-cli-rs/discussions).
- **A bug**: open an issue with the command line, the Keycloak server version, and what the original `kcadm` or
  `kcreg` 26.5.3 does instead.
- **A vulnerability**: never in a public issue; [SECURITY.md](SECURITY.md) says how to report it privately.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Building and testing

Clone with submodules (`upstream/` is Keycloak 26.5.3, which the tests read), then `cargo test`. The Rust version is
the one the CI image pins (`rust:1.98.0-bookworm`).

The rule of the port: the tools behave exactly as Keycloak 26.5.3's. When the original, its documentation and this
code disagree, the original wins. Upstream material copied into the repository stays verbatim.

## CI

CI runs on GitHub Actions (`.github/workflows/`). The build and test workflow for this repository is still to be added.

## Commits: sign off

Every commit carries a `Signed-off-by:` line, the [Developer Certificate of Origin](https://developercertificate.org/):
`git commit -s`. Write commit messages in English.
