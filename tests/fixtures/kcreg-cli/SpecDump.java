// Dumps the picocli model of the oracle's kcreg (keycloak-admin-cli 26.5.3, picocli 4.7.7) in declaration order:
// the order picocli registers options decides its "Possible solutions" lists. Run in the oracle image:
//   java -cp /opt/keycloak/bin/client/keycloak-admin-cli-26.5.3.jar SpecDump.java
import java.io.PrintWriter;
import java.io.StringWriter;
import org.keycloak.client.registration.cli.commands.KcRegCmd;
import org.keycloak.client.cli.common.Globals;
import picocli.CommandLine;
import picocli.CommandLine.Model.*;

public class SpecDump {
    public static void main(String[] a) {
        CommandLine cli = Globals.createCommandLine(new KcRegCmd(), "kcreg.sh", new PrintWriter(new StringWriter()));
        dump(cli.getCommandSpec());
    }

    static void dump(CommandSpec spec) {
        System.out.println("command " + spec.qualifiedName() + " (" + spec.userObject().getClass().getSimpleName() + ")");
        for (OptionSpec o : spec.options()) {
            System.out.println("  option " + String.join(",", o.names()) + " arity=" + o.arity() + " type="
                + o.type().getSimpleName() + " aux=" + o.auxiliaryTypes()[0].getSimpleName() + " label=" + o.paramLabel()
                + " required=" + o.required() + " group=" + (o.group() != null) + " default=" + o.defaultValue()
                + " longest=" + o.longestName());
        }
        for (PositionalParamSpec p : spec.positionalParameters()) {
            System.out.println("  positional index=" + p.index() + " arity=" + p.arity() + " type="
                + p.type().getSimpleName() + " label=" + p.paramLabel());
        }
        for (ArgGroupSpec g : spec.argGroups()) {
            System.out.println("  group exclusive=" + g.exclusive() + " multiplicity=" + g.multiplicity() + " synopsis=" + g.synopsis());
        }
        System.out.println("  optionsMap " + String.join(" ", spec.optionsMap().keySet()));
        System.out.println("  subcommands " + String.join(" ", spec.subcommands().keySet()));
        for (CommandLine sub : spec.subcommands().values()) {
            dump(sub.getCommandSpec());
        }
    }
}
