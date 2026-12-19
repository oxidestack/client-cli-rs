//! kcadm's picocli model: `Globals.createCommandLine(new KcAdmCmd(), "kcadm.sh", …)`. Options are listed in the order
//! picocli registers them (superclass members first); `tests/fixtures/kcadm-cli/spec.out` is the oracle's own model,
//! dumped by `SpecDump.java`, and `tests/kcadm_spec.rs` checks this one against it.

use crate::cli::{CommandSpec, DefaultValue, Kind, OptionSpec, Positional};

const fn opt(names: &'static [&'static str], kind: Kind, label: &'static str) -> OptionSpec {
    OptionSpec { names, kind, label, group: false, default: None }
}

/// `BaseGlobalOptionsCmd`: `--help`, `-x`.
fn global() -> Vec<OptionSpec> {
    vec![opt(&["--help"], Kind::Bool, "<help>"), opt(&["-x"], Kind::Bool, "<dumpTrace>")]
}

/// `BaseAuthOptionsCmd` (after the global options).
fn base_auth() -> Vec<OptionSpec> {
    let mut options = global();
    options.extend([
        opt(&["--config"], Kind::Str, "<config>"),
        opt(&["--no-config"], Kind::Bool, "<noconfig>"),
        opt(&["--server"], Kind::Str, "<server>"),
        opt(&["--realm"], Kind::Str, "<realm>"),
        opt(&["--client"], Kind::Str, "<clientId>"),
        opt(&["--user"], Kind::Str, "<user>"),
        opt(&["--password"], Kind::Str, "<password>"),
        opt(&["--secret"], Kind::Str, "<secret>"),
        opt(&["--keystore"], Kind::Str, "<keystore>"),
        opt(&["--storepass"], Kind::Str, "<storePass>"),
        opt(&["--keypass"], Kind::Str, "<keyPass>"),
        opt(&["--alias"], Kind::Str, "<alias>"),
        opt(&["--truststore"], Kind::Str, "<trustStore>"),
        opt(&["--trustpass"], Kind::Str, "<trustPass>"),
        opt(&["--insecure"], Kind::Bool, "<insecure>"),
    ]);
    options
}

/// `AbstractAuthOptionsCmd`.
fn abstract_auth() -> Vec<OptionSpec> {
    let mut options = base_auth();
    options.extend([
        opt(&["-a", "--admin-root"], Kind::Str, "<adminRestRoot>"),
        opt(&["-r", "--target-realm"], Kind::Str, "<targetRealm>"),
        opt(&["--token"], Kind::Str, "<token>"),
    ]);
    options
}

/// `AbstractRequestCmd`: headers, the `[-s=<set> | -d=<delete>]...` group, query parameters.
fn request() -> Vec<OptionSpec> {
    let mut options = abstract_auth();
    options.extend([
        opt(&["-h", "--header"], Kind::List, "<rawHeaders>"),
        OptionSpec { group: true, ..opt(&["-s", "--set"], Kind::Str, "<set>") },
        OptionSpec { group: true, ..opt(&["-d", "--delete"], Kind::Str, "<delete>") },
        opt(&["-q", "--query"], Kind::List, "<rawFilters>"),
    ]);
    options
}

fn command(name: &'static str, options: Vec<OptionSpec>, positional: Positional) -> CommandSpec {
    CommandSpec { name, options, positional, subcommands: Vec::new() }
}

const URI: Positional = Positional::Single { label: "<uri>" };

/// `CreateCmd` (also `DeleteCmd`, which adds nothing).
fn create_options() -> Vec<OptionSpec> {
    let mut options = request();
    options.extend([
        opt(&["-F", "--fields"], Kind::Str, "<fields>"),
        opt(&["-f", "--file"], Kind::Str, "<file>"),
        opt(&["-b", "--body"], Kind::Str, "<body>"),
        opt(&["-H", "--print-headers"], Kind::Bool, "<printHeaders>"),
        opt(&["-i", "--id"], Kind::Bool, "<returnId>"),
        opt(&["-o", "--output"], Kind::Bool, "<outputResult>"),
        opt(&["-c", "--compressed"], Kind::Bool, "<compressed>"),
    ]);
    options
}

/// `GetCmd` (also the start of `GetRolesCmd`).
fn get_options() -> Vec<OptionSpec> {
    let mut options = request();
    options.extend([
        opt(&["-o", "--offset"], Kind::Int, "<offset>"),
        opt(&["-F", "--fields"], Kind::Str, "<fields>"),
        OptionSpec { default: Some(DefaultValue::Literal("json")), ..opt(&["--format"], Kind::Str, "<format>") },
        opt(&["-H", "--print-headers"], Kind::Bool, "<printHeaders>"),
        opt(&["-c", "--compressed"], Kind::Bool, "<compressed>"),
        opt(&["--noquotes"], Kind::Bool, "<unquoted>"),
        opt(&["-l", "--limit"], Kind::Int, "<limit>"),
    ]);
    options
}

/// `AddRolesCmd` / `RemoveRolesCmd`.
fn role_change_options() -> Vec<OptionSpec> {
    let mut options = abstract_auth();
    options.extend([
        opt(&["--uusername"], Kind::Str, "<uusername>"),
        opt(&["--uid"], Kind::Str, "<uid>"),
        opt(&["--gname"], Kind::Str, "<gname>"),
        opt(&["--gpath"], Kind::Str, "<gpath>"),
        opt(&["--gid"], Kind::Str, "<gid>"),
        opt(&["--rname"], Kind::Str, "<rname>"),
        opt(&["--rid"], Kind::Str, "<rid>"),
        opt(&["--cclientid"], Kind::Str, "<cclientid>"),
        opt(&["--cid"], Kind::Str, "<cid>"),
        opt(&["--rolename"], Kind::List, "<roleNames>"),
        opt(&["--roleid"], Kind::List, "<roleIds>"),
    ]);
    options
}

/// The whole `kcadm.sh` command tree.
pub fn command_spec() -> CommandSpec {
    let mut config = command("config", abstract_auth(), Positional::None);
    let mut credentials = base_auth();
    credentials.push(opt(&["--status"], Kind::Bool, "<status>"));
    let mut truststore = base_auth();
    truststore.push(opt(&["-d", "--delete"], Kind::Bool, "<delete>"));
    config.subcommands = vec![
        command("credentials", credentials, Positional::None),
        command("truststore", truststore, Positional::Single { label: "<store>" }),
    ];

    let mut new_object = global();
    new_object.extend([
        opt(&["-f", "--file"], Kind::Str, "<file>"),
        opt(&["-c", "--compressed"], Kind::Bool, "<compressed>"),
        opt(&["-s", "--set"], Kind::List, "<values>"),
    ]);

    let mut update = request();
    update.extend([
        opt(&["-F", "--fields"], Kind::Str, "<fields>"),
        opt(&["-f", "--file"], Kind::Str, "<file>"),
        opt(&["-b", "--body"], Kind::Str, "<body>"),
        opt(&["-H", "--print-headers"], Kind::Bool, "<printHeaders>"),
        opt(&["-o", "--output"], Kind::Bool, "<outputResult>"),
        opt(&["-m", "--merge"], Kind::Bool, "<mergeMode>"),
        opt(&["-n", "--no-merge"], Kind::Bool, "<noMerge>"),
        opt(&["-c", "--compressed"], Kind::Bool, "<compressed>"),
    ]);

    let mut get_roles = get_options();
    get_roles.extend([
        opt(&["--uusername"], Kind::Str, "<uusername>"),
        opt(&["--uid"], Kind::Str, "<uid>"),
        opt(&["--cclientid"], Kind::Str, "<cclientid>"),
        opt(&["--cid"], Kind::Str, "<cid>"),
        opt(&["--rname"], Kind::Str, "<rname>"),
        opt(&["--rid"], Kind::Str, "<rid>"),
        opt(&["--gname"], Kind::Str, "<gname>"),
        opt(&["--gpath"], Kind::Str, "<gpath>"),
        opt(&["--gid"], Kind::Str, "<gid>"),
        opt(&["--rolename"], Kind::Str, "<rolename>"),
        opt(&["--roleid"], Kind::Str, "<roleid>"),
        opt(&["--available"], Kind::Bool, "<available>"),
        opt(&["--effective"], Kind::Bool, "<effective>"),
        opt(&["--all"], Kind::Bool, "<all>"),
    ]);

    let mut set_password = abstract_auth();
    set_password.extend([
        opt(&["--username"], Kind::Str, "<username>"),
        opt(&["--userid"], Kind::Str, "<userid>"),
        OptionSpec {
            default: Some(DefaultValue::Env("KC_CLI_PASSWORD")),
            ..opt(&["-p", "--new-password"], Kind::Str, "<pass>")
        },
        opt(&["-t", "--temporary"], Kind::Bool, "<temporary>"),
    ]);

    CommandSpec {
        name: super::CMD,
        options: global(),
        positional: Positional::None,
        subcommands: vec![
            command("help", Vec::new(), Positional::List { label: "<args>" }),
            config,
            command("new-object", new_object, Positional::None),
            command("create", create_options(), URI),
            command("get", get_options(), URI),
            command("update", update, URI),
            command("delete", create_options(), URI),
            command("add-roles", role_change_options(), Positional::None),
            command("remove-roles", role_change_options(), Positional::None),
            command("get-roles", get_roles, URI),
            command("set-password", set_password, Positional::None),
        ],
    }
}
