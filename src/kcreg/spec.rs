//! kcreg's picocli model: `Globals.createCommandLine(new KcRegCmd(), "kcreg.sh", …)`. Options are listed in the order
//! picocli registers them (superclass members first); `tests/fixtures/kcreg-cli/spec.out` is the oracle's own model,
//! dumped by `SpecDump.java`, and `tests/kcreg_spec.rs` checks this one against it.

use crate::cli::{CommandSpec, Kind, OptionSpec, Positional};

use super::endpoint::CONVERTER;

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

/// kcreg's `AbstractAuthOptionsCmd`: `-t`/`--token`.
fn abstract_auth() -> Vec<OptionSpec> {
    let mut options = base_auth();
    options.push(opt(&["-t", "--token"], Kind::Str, "<token>"));
    options
}

fn command(name: &'static str, options: Vec<OptionSpec>, positional: Positional) -> CommandSpec {
    CommandSpec { name, options, positional, subcommands: Vec::new() }
}

fn with(mut options: Vec<OptionSpec>, more: impl IntoIterator<Item = OptionSpec>) -> Vec<OptionSpec> {
    options.extend(more);
    options
}

const CLIENT_ID: Positional = Positional::Single { label: "<clientId>" };
const TOKEN: Positional = Positional::Single { label: "<token>" };

/// The whole `kcreg.sh` command tree.
pub fn command_spec() -> CommandSpec {
    let delete = opt(&["-d", "--delete"], Kind::Bool, "<delete>");
    let mut config = command("config", abstract_auth(), Positional::None);
    config.subcommands = vec![
        command("credentials", base_auth(), Positional::None),
        command(
            "initial-token",
            with(abstract_auth(), [delete.clone(), opt(&["-k", "--keep-domain"], Kind::Bool, "<keepDomain>")]),
            TOKEN,
        ),
        command("registration-token", with(abstract_auth(), [delete.clone()]), TOKEN),
        command("truststore", with(base_auth(), [delete]), Positional::Single { label: "<store>" }),
    ];

    let create = with(
        abstract_auth(),
        [
            opt(&["-i", "--clientId"], Kind::Bool, "<returnClientId>"),
            opt(&["-e", "--endpoint"], Kind::Converted(CONVERTER), "<regType>"),
            opt(&["-f", "--file"], Kind::Str, "<file>"),
            opt(&["-o", "--output"], Kind::Bool, "<outputClient>"),
            opt(&["-c", "--compressed"], Kind::Bool, "<compressed>"),
            opt(&["-s", "--set"], Kind::List, "<rawSets>"),
        ],
    );
    let get = with(
        abstract_auth(),
        [opt(&["-c", "--compressed"], Kind::Bool, "<compressed>"), opt(&["-e", "--endpoint"], Kind::Str, "<endpoint>")],
    );
    let update = with(
        abstract_auth(),
        [
            opt(&["-e", "--endpoint"], Kind::Converted(CONVERTER), "<regType>"),
            opt(&["-f", "--file"], Kind::Str, "<file>"),
            opt(&["-m", "--merge"], Kind::Bool, "<mergeMode>"),
            opt(&["-o", "--output"], Kind::Bool, "<outputClient>"),
            opt(&["-c", "--compressed"], Kind::Bool, "<compressed>"),
            OptionSpec { group: true, ..opt(&["-s", "--set"], Kind::Str, "<set>") },
            OptionSpec { group: true, ..opt(&["-d", "--delete"], Kind::Str, "<delete>") },
        ],
    );
    let attrs = with(global(), [opt(&["-e", "--endpoint"], Kind::Str, "<endpoint>")]);

    CommandSpec {
        name: super::CMD,
        options: global(),
        positional: Positional::None,
        subcommands: vec![
            command("help", Vec::new(), Positional::List { label: "<args>" }),
            config,
            command("create", create, Positional::None),
            command("get", get, CLIENT_ID),
            command("update", update, CLIENT_ID),
            command("delete", abstract_auth(), CLIENT_ID),
            command("attrs", attrs, Positional::Single { label: "<attr>" }),
            command("update-token", abstract_auth(), CLIENT_ID),
        ],
    }
}
