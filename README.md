# client-cli-rs

<!-- languages:begin -->
**English** · [Русский](README.ru.md) · [中文](README.zh-CN.md) · [Español](README.es.md)
<!-- languages:end -->

A Rust port of the command line clients of [Keycloak](https://www.keycloak.org) 26.5.3, `kcadm` (the admin CLI) and
`kcreg` (the client registration CLI), ported from upstream's
[`integration/client-cli`](https://github.com/keycloak/keycloak/tree/26.5.3/integration/client-cli). They run without a
JVM and behave as the originals do: the same commands, options, output, exit codes and `kcadm.config` file.

It is part of [keycloak-rs](https://github.com/oxidestack/keycloak-rs), the Rust reimplementation of Keycloak, which
ships these tools in its image in place of the Java ones.

**Status: kcadm and kcreg ported.** The library holds the part both tools share: the config file
(read and written byte for byte as the Java tools write it), `--fields` and CSV/JSON output, and the `-s`/`-d`
attribute operations, with upstream's unit tests for them ported; the HTTP client (truststore, `--insecure`, upstream's
error texts) and authentication (password, client secret and signed JWT logins, token refresh), checked against the
oracle kcadm's config files and messages. `kcadm` parses its whole command line as the original does (every option,
`--help` text, error message and exit code) and runs every command: `help`, `config credentials` / `config truststore`,
and the resource commands (`create`, `get`, `update`, `delete`, `get-roles`, `add-roles`, `remove-roles`,
`set-password`, `new-object`), whose output, exit codes and requests are checked against the oracle kcadm's on the
same server. `kcreg` parses its whole command line the same way and runs `help`, the `config` commands
(`credentials`, `truststore`, `initial-token`, `registration-token`), `attrs` and the operations (`create`, `get`,
`update`, `delete`, `update-token`), whose output, exit codes and requests are checked against the oracle kcreg's on
the same server.

## Layout

- `upstream/`: Keycloak at tag 26.5.3, a read-only submodule (`git submodule update --init --depth 1`).
- `src/bin/kcadm.rs`, `src/bin/kcreg.rs`: the two binaries; `src/lib.rs`: the shared library.
- `tests/`: the tests. Upstream's own tests for these tools run against the port in CI as they are ported, with
  their pass and fail tallies printed in the job log.

## Build and test

```sh
git clone --recursive https://github.com/oxidestack/client-cli-rs.git
cargo test
```

## Contributing, security, governance

[CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [GOVERNANCE.md](GOVERNANCE.md),
[MAINTAINERS.md](MAINTAINERS.md), [ROADMAP.md](ROADMAP.md), [ADOPTERS.md](ADOPTERS.md). Everyone taking part follows
the [code of conduct](CODE_OF_CONDUCT.md).

## Getting help

Ask [DeepWiki](https://deepwiki.com/oxidestack/client-cli-rs) (answers from the code; the documentation wins where
they disagree) or start a [GitHub Discussion](https://github.com/oxidestack/client-cli-rs/discussions).

## Licence

Code: [Apache-2.0](LICENSE). Documentation: [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). Material taken
from Keycloak keeps its Apache-2.0 licence ([NOTICE](NOTICE)).
