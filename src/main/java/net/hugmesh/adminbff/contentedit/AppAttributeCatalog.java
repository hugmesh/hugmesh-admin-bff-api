package net.hugmesh.adminbff.contentedit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The declared, editable settings of each app (generator issue #1319), read from the vendored
 * contract file {@code app-attributes/schemas.json} (a copy of hugmesh-generator's
 * {@code specs/app-attributes/schemas.json}; the Studio's {@code core/app_attributes.py} is its
 * source). Only declared keys are editable; a {@code secretref} setting holds the NAME of a
 * secret, never the secret.
 */
public final class AppAttributeCatalog {

    private static final Pattern SECRET_REF = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$");

    private final JsonNode apps;

    private AppAttributeCatalog(JsonNode apps) {
        this.apps = apps;
    }

    public static AppAttributeCatalog load(ObjectMapper mapper) {
        try (InputStream in = AppAttributeCatalog.class.getResourceAsStream("/app-attributes/schemas.json")) {
            if (in == null) {
                throw new IllegalStateException("app-attributes/schemas.json is missing");
            }
            return new AppAttributeCatalog(mapper.readTree(in).path("apps"));
        } catch (IOException e) {
            throw new IllegalStateException("app-attributes/schemas.json is unreadable", e);
        }
    }

    public boolean knows(String app) {
        return apps.has(app);
    }

    public JsonNode schema(String app) {
        return apps.path(app);
    }

    public List<String> appNames() {
        List<String> out = new ArrayList<>();
        apps.fieldNames().forEachRemaining(out::add);
        return out;
    }

    /** Every declared setting of {@code app} with the stored value or its default. */
    public Map<String, Object> effective(String app, Map<String, Object> stored) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (JsonNode row : schema(app).path("attributes")) {
            String key = row.path("key").asText();
            out.put(key, stored != null && stored.containsKey(key) ? stored.get(key) : plain(row.path("default")));
        }
        return out;
    }

    /** Why {@code values} cannot be stored for {@code app}; empty when fine. */
    public List<String> problems(String app, Map<String, Object> values) {
        if (!knows(app)) {
            return List.of("'" + app + "' has no declared settings");
        }
        Map<String, JsonNode> rows = new LinkedHashMap<>();
        for (JsonNode row : schema(app).path("attributes")) {
            rows.put(row.path("key").asText(), row);
        }
        List<String> out = new ArrayList<>();
        for (Map.Entry<String, Object> e : (values == null ? Map.<String, Object>of() : values).entrySet()) {
            JsonNode row = rows.get(e.getKey());
            if (row == null) {
                out.add(app + " has no setting '" + e.getKey() + "'");
            } else {
                valueProblem(row, e.getValue()).ifPresent(out::add);
            }
        }
        return out;
    }

    /**
     * As {@link #problems(String, Map)}, and a setting marked {@code own_site} also has to stay on
     * {@code domain}: a path, or an address on the domain or a name below it. The sign-in part's
     * address is code that runs in signed-in pages.
     */
    public List<String> problems(String app, Map<String, Object> values, String domain) {
        List<String> out = new ArrayList<>(problems(app, values));
        if (!out.isEmpty() || values == null) {
            return out;
        }
        for (JsonNode row : schema(app).path("attributes")) {
            String key = row.path("key").asText();
            if (row.path("own_site").asBoolean() && values.get(key) instanceof String s && offSite(s, domain)) {
                out.add(key + " must be on " + domain + " or a name below it");
            }
        }
        return out;
    }

    /** Whether an https {@code value} (already in the expected form) names a host outside {@code domain}. */
    private static boolean offSite(String value, String domain) {
        if (!value.startsWith("https://")) {
            return false;
        }
        String host = URI.create(value).getHost();
        String own = domain.toLowerCase(Locale.ROOT);
        return host == null || !(host.equals(own) || host.endsWith("." + own));
    }

    /** Only known, valid values that differ from the default (omit-when-default). */
    public Map<String, Object> clean(String app, Map<String, Object> values) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (!knows(app) || values == null) {
            return out;
        }
        for (JsonNode row : schema(app).path("attributes")) {
            String key = row.path("key").asText();
            if (values.containsKey(key) && valueProblem(row, values.get(key)).isEmpty()
                    && !values.get(key).equals(plain(row.path("default")))) {
                out.put(key, values.get(key));
            }
        }
        return out;
    }

    private static java.util.Optional<String> valueProblem(JsonNode row, Object v) {
        String key = row.path("key").asText();
        switch (row.path("type").asText()) {
            case "bool":
                return v instanceof Boolean ? java.util.Optional.empty() : java.util.Optional.of(key + " must be on or off");
            case "int": {
                if (!(v instanceof Integer || v instanceof Long)) {
                    return java.util.Optional.of(key + " must be a whole number");
                }
                long n = ((Number) v).longValue();
                if ((row.has("min") && n < row.get("min").asLong()) || (row.has("max") && n > row.get("max").asLong())) {
                    return java.util.Optional.of(key + " must be between " + row.path("min").asText("-") + " and " + row.path("max").asText("-"));
                }
                return java.util.Optional.empty();
            }
            default:
                break;
        }
        if (!(v instanceof String s)) {
            return java.util.Optional.of(key + " must be text");
        }
        if (s.indexOf('\0') >= 0 || s.indexOf('\n') >= 0 || s.indexOf('\r') >= 0) {
            return java.util.Optional.of(key + " must be one line");
        }
        String type = row.path("type").asText();
        if ("enum".equals(type)) {
            for (Iterator<JsonNode> it = row.path("choices").elements(); it.hasNext(); ) {
                if (it.next().asText().equals(s)) {
                    return java.util.Optional.empty();
                }
            }
            return java.util.Optional.of(key + " is not one of the allowed choices");
        }
        if ("secretref".equals(type)) {
            return SECRET_REF.matcher(s).matches() ? java.util.Optional.empty()
                    : java.util.Optional.of(key + " is the NAME of a secret (letters, digits, . _ / -), never the secret itself");
        }
        int max = row.path("max").asInt(200);
        if (s.length() > max) {
            return java.util.Optional.of(key + " is longer than " + max + " characters");
        }
        String pat = row.path("pattern").asText("");
        if (!pat.isEmpty() && !Pattern.compile(pat).matcher(s).matches()) {
            return java.util.Optional.of(key + " is not in the expected form");
        }
        return java.util.Optional.empty();
    }

    private static Object plain(JsonNode n) {
        if (n.isBoolean()) {
            return n.asBoolean();
        }
        if (n.isIntegralNumber()) {
            return n.asLong();
        }
        return n.asText("");
    }
}
