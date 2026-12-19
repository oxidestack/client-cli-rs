//! Upstream's `KcAdmCliTest` (`integration/client-cli/admin-cli/src/test/java/org/keycloak/client/admin/cli/commands/
//! KcAdmCliTest.java`), test for test: the command line is built as `Globals.createCommandLine` builds it, executed,
//! and the parsed `config credentials` command's password read back.

use client_cli::kcadm;

/// `testAtFileDisabled`: `@@password` is a password, not an `@`-file to expand.
#[test]
fn test_at_file_disabled() {
    let args: Vec<String> =
        ["config", "credentials", "--user", "user", "--password", "@@password", "--server", "server"]
            .map(String::from)
            .to_vec();
    // `new PrintWriter(new ByteArrayOutputStream())`: output is discarded.
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let env = |_: &str| None;
    let mut prompt = |kind: &str| -> client_cli::error::Result<String> { panic!("no prompt expected for {kind}") };
    let mut ctx = kcadm::Context {
        out: &mut out,
        err: &mut err,
        stdin: &mut std::io::empty(),
        env: &env,
        prompt: &mut prompt,
        default_config_file: "/nonexistent/.keycloak/kcadm.config".to_owned(),
        console: false,
    };
    let execution = kcadm::execute(&args, &mut ctx);
    let parse = execution.parse.expect("the command line parses");
    let config = parse.root.subcommand.as_deref().expect("config");
    assert_eq!(config.name, "config");
    let credentials = config.subcommand.as_deref().expect("credentials");
    assert_eq!(credentials.name, "credentials");
    assert_eq!(credentials.str("--password"), Some("@@password"));
}
