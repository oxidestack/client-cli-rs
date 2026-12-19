// Dumps what kcreg (keycloak-admin-cli 26.5.3) knows about the classes it reads and writes, for the port's tables:
// per class, the declared fields as kcreg's ReflectionUtil sees them (attrs, -s/-d) and the Jackson bean as
// JsonSerialization's mappers see it (serialization order, deserializable names, defaults of `new X()`).
//   java -cp keycloak-admin-cli-26.5.3.jar ModelDump.java
import java.lang.reflect.*;
import java.util.*;
import com.fasterxml.jackson.databind.*;
import com.fasterxml.jackson.databind.deser.*;
import com.fasterxml.jackson.databind.ser.*;
import com.fasterxml.jackson.databind.ser.std.BeanSerializerBase;
import org.keycloak.util.JsonSerialization;
import org.keycloak.client.registration.cli.ReflectionUtil;

public class ModelDump {
    static Set<Class<?>> seen = new LinkedHashSet<>();
    static Deque<Class<?>> todo = new ArrayDeque<>();

    public static void main(String[] a) throws Exception {
        for (String n : new String[] {"org.keycloak.representations.idm.ClientRepresentation",
                "org.keycloak.representations.oidc.OIDCClientRepresentation",
                "org.keycloak.representations.adapters.config.AdapterConfig"}) add(Class.forName(n));
        while (!todo.isEmpty()) dump(todo.removeFirst());
    }

    static void add(Class<?> c) {
        if (c == null || c == Object.class || c.isPrimitive() || c.isArray() || c.getName().startsWith("java.")) return;
        if (seen.add(c)) todo.addLast(c);
    }

    static void addType(Type t) {
        if (t instanceof Class<?> c) { if (c.isArray()) addType(c.getComponentType()); else add(c); }
        else if (t instanceof ParameterizedType p) { addType(p.getRawType()); for (Type x : p.getActualTypeArguments()) addType(x); }
        else if (t instanceof GenericArrayType g) addType(g.getGenericComponentType());
    }

    static void dump(Class<?> c) throws Exception {
        System.out.println("class " + c.getName() + (c.isEnum() ? " enum" : "") + (!c.isEnum() && c.getSuperclass() != null && c.getSuperclass() != Object.class ? " extends " + c.getSuperclass().getName() : ""));
        if (!c.isEnum()) add(c.getSuperclass());
        for (Field f : c.getDeclaredFields()) {
            String mods = Modifier.isStatic(f.getModifiers()) ? "static " : "";
            String ts;
            try { ts = ReflectionUtil.getTypeString(f.getType(), f); } catch (Exception e) { ts = "!" + e; }
            System.out.println("  field " + f.getName() + " " + mods + "[" + ts + "] " + f.getGenericType().getTypeName());
            if (!Modifier.isStatic(f.getModifiers())) addType(f.getGenericType());
        }
        if (c.isEnum()) return;
        if (Modifier.isAbstract(c.getModifiers()) || c.isInterface()) { System.out.println("  abstract"); return; }
        BeanDescription sd = JsonSerialization.mapper.getSerializationConfig().introspect(JsonSerialization.mapper.constructType(c));
        Map<String, String> internal = new HashMap<>();
        for (var p : sd.findProperties()) internal.put(p.getName(), p.getField() != null ? p.getField().getName() : "-");
        ObjectMapper m = JsonSerialization.mapper;
        JsonSerializer<Object> ser = m.getSerializerProviderInstance().findValueSerializer(c);
        if (ser instanceof BeanSerializerBase bs) {
            Iterator<PropertyWriter> it = bs.properties();
            while (it.hasNext()) {
                PropertyWriter w = it.next();
                System.out.println("  ser " + w.getName() + " " + internal.getOrDefault(w.getName(), "?") + " " + w.getType().toCanonical());
                addTypeJ(w.getType());
            }
        } else System.out.println("  serializer " + ser.getClass().getName());
        DeserializationConfig cfg = m.getDeserializationConfig();
        var ctx = ((com.fasterxml.jackson.databind.deser.DefaultDeserializationContext) m.getDeserializationContext()).createDummyInstance(cfg);
        JsonDeserializer<Object> de = ctx.findRootValueDeserializer(m.constructType(c));
        if (de instanceof BeanDeserializerBase bd) {
            List<String> known = new ArrayList<>();
            Iterator<SettableBeanProperty> it = bd.properties();
            while (it.hasNext()) { SettableBeanProperty p = it.next(); known.add(p.getName() + ":" + p.getType().toCanonical()); addTypeJ(p.getType()); }
            Collections.sort(known); System.out.println("  deser " + String.join(" ", known));
            List<String> kn = new ArrayList<>(); bd.getKnownPropertyNames().forEach(x -> kn.add(String.valueOf(x))); Collections.sort(kn); System.out.println("  known " + String.join(",", kn));
            Field f = BeanDeserializerBase.class.getDeclaredField("_ignoreAllUnknown"); f.setAccessible(true);
            Field g = BeanDeserializerBase.class.getDeclaredField("_anySetter"); g.setAccessible(true);
            System.out.println("  ignoreAllUnknown " + f.get(bd) + " anySetter " + (g.get(bd) != null));
        } else System.out.println("  deserializer " + de.getClass().getName());
        try {
            Object inst = c.getDeclaredConstructor().newInstance();
            System.out.println("  default " + m.writeValueAsString(inst));
        } catch (Exception e) { System.out.println("  default !" + e); }
    }

    static void addTypeJ(JavaType t) {
        if (t.isContainerType()) { if (t.getContentType() != null) addTypeJ(t.getContentType()); if (t.getKeyType() != null) addTypeJ(t.getKeyType()); }
        else add(t.getRawClass());
    }
}
