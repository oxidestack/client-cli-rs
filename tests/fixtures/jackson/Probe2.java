import java.lang.reflect.Method;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.keycloak.client.admin.cli.ReflectionUtil;
import static org.keycloak.client.cli.util.OutputUtil.MAPPER;

public class Probe2 {
    public static void main(String[] a) throws Exception {
        Method m = ReflectionUtil.class.getDeclaredMethod("valueToJsonNode", String.class);
        m.setAccessible(true);
        String[] vals = {"", " ", "1.0", "-0", "1e5", "nul", "[1,", "'x", "\"x", "x'", "'x\"", " 12 ", "true", "null", "{\"a\":1}", "\"\"", "'", "\"", "0123", "1 2", "12345678901234567890", "-", "NaN"};
        for (String v : vals) {
            String out;
            try {
                JsonNode n = (JsonNode) m.invoke(null, v);
                ObjectNode o = MAPPER.createObjectNode();
                o.set("v", n);
                out = (n == null ? "JAVA-NULL" : n.getClass().getSimpleName()) + " " + MAPPER.writer().withoutFeatures(com.fasterxml.jackson.databind.SerializationFeature.INDENT_OUTPUT).writeValueAsString(o);
            } catch (java.lang.reflect.InvocationTargetException e) {
                out = "EXC " + e.getCause().getClass().getSimpleName() + ": " + e.getCause().getMessage();
            }
            System.out.println("[" + v + "] -> " + out);
        }
    }
}
