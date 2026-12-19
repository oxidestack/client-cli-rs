//! kcadm's command model against the oracle's: `tests/fixtures/kcadm-cli/spec.out` is what `SpecDump.java` printed
//! for upstream's picocli `CommandSpec` in the oracle image; the port's model is printed the same way.

use client_cli::cli::{CommandSpec, DefaultValue, Kind, Positional};
use client_cli::kcadm;

fn dump(spec: &CommandSpec, qualified: &str, out: &mut String) {
    let class = match qualified {
        "kcadm.sh" => "KcAdmCmd",
        "kcadm.sh help" => "HelpCmd",
        "kcadm.sh config" => "ConfigCmd",
        "kcadm.sh config credentials" => "ConfigCredentialsCmd",
        "kcadm.sh config truststore" => "ConfigTruststoreCmd",
        "kcadm.sh new-object" => "NewObjectCmd",
        "kcadm.sh create" => "CreateCmd",
        "kcadm.sh get" => "GetCmd",
        "kcadm.sh update" => "UpdateCmd",
        "kcadm.sh delete" => "DeleteCmd",
        "kcadm.sh add-roles" => "AddRolesCmd",
        "kcadm.sh remove-roles" => "RemoveRolesCmd",
        "kcadm.sh get-roles" => "GetRolesCmd",
        "kcadm.sh set-password" => "SetPasswordCmd",
        other => panic!("unexpected command {other}"),
    };
    out.push_str(&format!("command {qualified} ({class})\n"));
    for o in &spec.options {
        let (ty, aux) = match o.kind {
            Kind::Bool => ("boolean", "boolean"),
            Kind::Str => ("String", "String"),
            Kind::Int => ("Integer", "Integer"),
            Kind::List => ("List", "String"),
            Kind::Converted(c) => (c.type_name, c.type_name),
        };
        let arity = if o.kind == Kind::Bool { "0" } else { "1" };
        // The oracle dumped with KC_CLI_PASSWORD unset: an `${env:…}` default shows as null.
        let default = match o.default {
            Some(DefaultValue::Literal(v)) => v,
            _ => "null",
        };
        out.push_str(&format!(
            "  option {} arity={arity} type={ty} aux={aux} label={} required={} group={} default={default} longest={}\n",
            o.names.join(","),
            o.label,
            o.group,
            o.group,
            o.longest_name()
        ));
    }
    match spec.positional {
        Positional::None => {}
        Positional::Single { label } => {
            out.push_str(&format!("  positional index=0 arity=0..1 type=String label={label}\n"))
        }
        Positional::List { label } => {
            out.push_str(&format!("  positional index=0..* arity=0..1 type=List label={label}\n"))
        }
    }
    if spec.options.iter().any(|o| o.group) {
        out.push_str("  group exclusive=true multiplicity=0..* synopsis=[-s=<set> | -d=<delete>]...\n");
    }
    let names: Vec<&str> = spec.options.iter().flat_map(|o| o.names.iter().copied()).collect();
    out.push_str(&format!("  optionsMap {}\n", names.join(" ")));
    let subs: Vec<&str> = spec.subcommands.iter().map(|s| s.name).collect();
    out.push_str(&format!("  subcommands {}\n", subs.join(" ")));
    for sub in &spec.subcommands {
        dump(sub, &format!("{qualified} {}", sub.name), out);
    }
}

#[test]
fn command_model_matches_the_oracle() {
    let mut actual = String::new();
    dump(&kcadm::command_spec(), "kcadm.sh", &mut actual);
    let expected = include_str!("fixtures/kcadm-cli/spec.out");
    if actual != expected {
        for (i, (a, e)) in actual.lines().zip(expected.lines()).enumerate() {
            assert_eq!(a, e, "line {}", i + 1);
        }
        assert_eq!(actual.lines().count(), expected.lines().count());
    }
}
