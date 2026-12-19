# Changelog

## Unreleased

- kcreg operations: `create`, `get` (default, OIDC, adapter config and SAML endpoints),
  `update` (replace, merge, `-s`/`-d`), `delete` and `update-token`, with `CmdStdinContext` (document type detection,
  `mergeAttributes`) and the registration and initial access tokens kept in the config. kcreg's representations
  (`ClientRepresentation`, `OIDCClientRepresentation`, `AdapterConfig` and every class they reach, including
  `ResourceServerRepresentation` and `JSONWebKeySet`) are generated from a dump of the oracle's admin-cli jar, and a
  typed Jackson binding reads and writes them as `JsonSerialization` does (`tests/kcreg_model.rs`); `attrs` describes
  all of them. 70 process scenario steps recorded from the oracle's kcreg (`tests/kcreg_ops.rs`) run on the runner
  kcadm's steps now share (`tests/common/ops.rs`; the oracle script variable is now `KCADM_OPS_SCRIPT` /
  `KCREG_OPS_SCRIPT`). A refused connection reports Apache HttpClient's `Connect to <host>:<port> [<addresses>]
  failed: Connection refused`, and Jackson's "Unexpected character" parse messages are reproduced.
- kcreg command framework: kcreg's picocli command tree (with `EndpointTypeConverter`'s
  conversion errors) checked against the oracle's (`tests/kcreg_spec.rs`), every `--help` text, help / nothing to do /
  unsupported options, `help`, `config credentials`, `config truststore`, `config initial-token`,
  `config registration-token` and `attrs` (`ClientRepresentation` and `OIDCClientRepresentation` described for the
  reflection port); 136 recorded oracle invocations replayed against the binary (`tests/kcreg_process.rs`). `create`,
  `get`, `update`, `delete` and `update-token` parse and still report "not ported yet". The command bases both tools
  share moved to `src/command.rs`.
- kcadm operations: `create`, `get`, `update`, `delete` (`AbstractRequestCmd`: `-s`/`-d`,
  `--file`/`--body`, merge, `--fields`, `--format csv`, `--noquotes`, `--query`, `--header`, `-H`, `-i`/`-o`, `-c`,
  offset/limit, transient logins with credentials on the command line), `get-roles`, `add-roles`, `remove-roles`,
  `set-password` (upstream's `operations` lookups) and `new-object`. 111 process scenario steps recorded from the
  oracle's kcadm against a live oracle through a recording proxy (`tests/kcadm_ops.rs`): CI replays the oracle's
  answers and checks the port's output, exit codes, config files and every request it sends; `KCADM_OPS_LIVE` runs the
  same steps against a live oracle. `DELETE` with a body is sent as upstream's `HttpDelete` sends it.
- kcadm command framework: a picocli 4.7.7-equivalent parser (`src/cli`) configured as
  upstream's `Globals.createCommandLine`; kcadm's command tree with every option and `--help` text; help / nothing to
  do / unsupported options, `ShortErrorMessageHandler` texts, suggestions, ANSI colour and exit codes; `help`,
  `config credentials` (with `--status` and console password prompts) and `config truststore`. Upstream's `KcAdmCliTest`
  ported; 126 recorded oracle invocations replayed against the binary (`tests/kcadm_process.rs`), the command model
  checked against the oracle's (`tests/kcadm_spec.rs`). Resource commands parse and still report "not ported yet".
- HTTP client and authentication: `HttpUtil` over hyper and rustls with upstream's
  `TrustSelfSignedStrategy` trust (`--truststore` JKS or PKCS12, `--insecure`), `HttpResponseException` and the token
  endpoint's error texts; `AuthUtil` (password and client-credentials grants, client secret or RS256 signed JWT from a
  JKS/PKCS12 keystore, `ensureToken` refresh); `ConfigUtil`; `config credentials` as a library call. The config files
  and the 401/403/404 texts are checked against the oracle's kcadm (`tests/login.rs`, `tests/http_errors.rs`; against a
  running oracle `tests/login_live.rs`).
- Shared core: the config file (`kcadm.config`, `kcreg.config`) read and written as the
  Java tools write it, with its lock; Jackson-identical JSON output; `--fields` (`ReturnFields`); CSV output;
  `-s`/`-d` attribute keys and operations on untyped JSON (kcadm) and typed representations (kcreg). Upstream's
  `MergeAttributesTest`, `OuputUtilTest`, `ReturnFieldsTest` and both `ReflectionUtilTest`s ported.
- Skeleton: crate with `kcadm` and `kcreg` binaries (not ported yet), upstream Keycloak 26.5.3 as a submodule, CI.
