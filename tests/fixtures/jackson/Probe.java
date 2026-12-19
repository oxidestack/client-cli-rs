import java.nio.charset.StandardCharsets;
import java.util.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.keycloak.client.admin.cli.CmdStdinContext;
import org.keycloak.client.admin.cli.ReflectionUtil;
import org.keycloak.client.cli.common.AttributeOperation;
import org.keycloak.client.cli.util.*;
import static org.keycloak.client.cli.common.AttributeOperation.Type.*;
import static org.keycloak.client.cli.util.OutputUtil.MAPPER;

public class Probe {
    public static void main(String[] a) throws Exception {
        List<AttributeOperation> attrs = new LinkedList<>();
        attrs.add(new AttributeOperation(SET, "realm", "nurealm"));
        attrs.add(new AttributeOperation(SET, "enabled", "true"));
        attrs.add(new AttributeOperation(SET, "revokeRefreshToken", "true"));
        attrs.add(new AttributeOperation(SET, "accessTokenLifespan", "900"));
        attrs.add(new AttributeOperation(SET, "smtpServer.host", "localhost"));
        attrs.add(new AttributeOperation(SET, "extra.key1", "somevalue"));
        attrs.add(new AttributeOperation(SET, "extra.key2", "[\"somevalue\"]"));
        attrs.add(new AttributeOperation(SET, "extra.key3[1]", "second item"));
        attrs.add(new AttributeOperation(SET, "extra.key4", "\"true\""));
        attrs.add(new AttributeOperation(SET, "extra.key5", "\"1000\""));
        attrs.add(new AttributeOperation(DELETE, "id"));
        attrs.add(new AttributeOperation(DELETE, "attributes.\"_browser_header.xFrameOptions\""));
        String localJSON = "{\n  \"id\" : \"24e5d572-756a-435b-8b2b-edbd0a7aa93d\",\n  \"realm\" : \"demorealm\",\n  \"notBefore\" : 0,\n  \"revokeRefreshToken\" : false,\n  \"accessTokenLifespan\" : 300,\n  \"defaultRoles\" : [ \"offline_access\", \"uma_authorization\" ],\n  \"smtpServer\" : { },\n  \"attributes\" : {\n    \"_browser_header.xFrameOptions\" : \"SAMEORIGIN\",\n    \"_browser_header.contentSecurityPolicy\" : \"frame-src 'self'\"\n  }\n}";
        ObjectNode localNode = MAPPER.readValue(localJSON.getBytes(StandardCharsets.UTF_8), ObjectNode.class);
        CmdStdinContext<JsonNode> ctx = new CmdStdinContext<>();
        ctx.setResult(localNode);
        ctx = CmdStdinContext.mergeAttributes(ctx, MAPPER.createObjectNode(), attrs);
        System.out.println("@@ merged-content");
        System.out.println(ctx.getContent());
        String remoteJSON = "{\n  \"id\" : \"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\",\n  \"realm\" : \"demorealm\",\n  \"notBefore\" : 0,\n  \"revokeRefreshToken\" : false,\n  \"accessTokenLifespan\" : 300,\n  \"defaultRoles\" : [ \"uma_authorization\" ],\n  \"remote\" : \"value\",\n  \"attributes\" : {\n    \"_browser_header.xFrameOptions\" : \"SAMEORIGIN\",\n    \"_browser_header.x\" : \"ORIGIN\",\n    \"_browser_header.contentSecurityPolicy\" : \"frame-src 'self'\"\n  }\n}";
        ObjectNode remoteNode = MAPPER.readValue(remoteJSON.getBytes(StandardCharsets.UTF_8), ObjectNode.class);
        ReflectionUtil.merge(ctx.getResult(), remoteNode);
        System.out.println("@@ merged-local");
        System.out.println(MAPPER.writeValueAsString(ctx.getResult()));
        System.out.println("@@ merged-remote");
        System.out.println(MAPPER.writeValueAsString(remoteNode));
        System.out.println("@@ pretty");
        System.out.println(MAPPER.writeValueAsString(MAPPER.readTree("{\"a\":[],\"b\":{},\"c\":[[],[1,{}]],\"d\":1.5,\"e\":1e20,\"f\":-0.0,\"g\":\"\\u0001\\u001f\\t\\u00e9\\u2028/</\",\"h\":12345678901234567890123,\"i\":null,\"j\":true,\"k\":[{\"x\":1}]}")));
        System.out.println("@@ csv");
        List<String> out = new ArrayList<>();
        OutputUtil.printAsCsv(MAPPER.readTree("[{\"x\":\"a\\\"b\",\"y\":{\"z\":[1,2]},\"w\":true},{\"y\":null}]"), new ReturnFields("x,y(z),w"), false, out::add);
        OutputUtil.printAsCsv(MAPPER.readTree("[{\"x\":\"a\\\"b\",\"y\":{\"z\":[1,2]},\"w\":true},{\"y\":null}]"), new ReturnFields("x,y(z),w"), true, out::add);
        OutputUtil.printAsCsv(MAPPER.readTree("{\"x\":\"a\",\"y\":[\"p\",\"q\"]}"), null, false, out::add);
        for (String s : out) System.out.println(s);
        System.out.println("@@ end");
    }
}
