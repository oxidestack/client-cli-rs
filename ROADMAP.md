# Roadmap

client-cli-rs ports Keycloak 26.5.3's `kcadm` and `kcreg` to Rust, behaviour for behaviour. Suggest something in a
[discussion](https://github.com/oxidestack/client-cli-rs/discussions); [GOVERNANCE.md](GOVERNANCE.md) says how a larger
change is decided.

## Done

- The repository: skeleton, upstream submodule, CI on both forges (2026-11).

## Next, in order

1. `kcadm`: configuration file, credentials and login, then the create/get/update/delete/set-password commands.
2. `kcreg`: client registration commands, sharing the HTTP and configuration code.
3. Upstream's tests for the tools run against the port in CI, with tallies.
4. Releases of the binaries, signed, with an SBOM.
