// What JsonSerialization makes of kcreg's representations: each line of jackson-cases.tsv is `<class> TAB <JSON>`;
// prints `readValue` then `writeValueAsString`, or the exception's class. Run against the 26.5.3 admin-cli jar:
//   java -cp keycloak-admin-cli-26.5.3.jar JacksonProbe.java < jackson-cases.tsv > jackson.out
import java.io.*;
import org.keycloak.util.JsonSerialization;

public class JacksonProbe {
    public static void main(String[] a) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));
        String line;
        while ((line = in.readLine()) != null) {
            if (line.isEmpty()) continue;
            String[] p = line.split("\t", 2);
            Class<?> c = Class.forName(p[0]);
            try {
                System.out.println(JsonSerialization.writeValueAsString(JsonSerialization.readValue(p[1], c)));
            } catch (Exception e) {
                System.out.println("ERR " + e.getClass().getName());
            }
        }
    }
}
