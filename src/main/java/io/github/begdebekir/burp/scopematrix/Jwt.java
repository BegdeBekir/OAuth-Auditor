package io.github.begdebekir.burp.scopematrix;

import io.github.begdebekir.burp.common.MiniJson;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal JWT claim reader: finds a compact JWS in a header value and base64url-decodes its claims. There is no
 * signature verification and none is needed: ScopeMatrix only wants to know what the token CLAIMS (scope, audience,
 * client, issuer, expiry) so it can judge whether the API should have accepted it.
 */
public final class Jwt {
    private Jwt() {}

    private static final Pattern COMPACT = Pattern.compile("eyJ[A-Za-z0-9_-]*\\.eyJ[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*");

    /** The first compact JWT inside {@code text} (an Authorization value, a cookie header…), or null. */
    public static String find(String text) {
        if (text == null) return null;
        Matcher m = COMPACT.matcher(text);
        return m.find() ? m.group() : null;
    }

    /** The claims object of a compact JWT, or null when it is not a JWT with a JSON object payload. */
    public static Map<String, Object> claims(String jwt) {
        if (jwt == null) return null;
        String[] parts = jwt.trim().split("\\.", -1);
        if (parts.length < 2) return null;
        String json = b64url(parts[1]);
        return json == null ? null : MiniJson.asObject(MiniJson.tryParse(json));
    }

    /** base64url decode to UTF-8 (padding optional); null when the input is not valid base64url. */
    static String b64url(String s) {
        if (s == null) return null;
        String t = s.trim().replace('+', '-').replace('/', '_');
        int pad = t.indexOf('=');
        if (pad >= 0) t = t.substring(0, pad);
        if (t.length() % 4 == 1) return null;
        try {
            return new String(Base64.getUrlDecoder().decode(t), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** A claim as a list of strings: arrays as-is, a space-separated string split (OAuth {@code scope}), null → empty. */
    static List<String> strings(Object v, boolean splitSpaces) {
        List<String> out = new ArrayList<>();
        if (v == null) return out;
        if (v instanceof List<?> l) {
            for (Object o : l) if (o != null && !String.valueOf(o).isBlank()) out.add(String.valueOf(o).trim());
        } else {
            String s = String.valueOf(v).trim();
            if (s.isEmpty()) return out;
            if (splitSpaces) {
                for (String p : s.split("[\\s,]+")) if (!p.isBlank()) out.add(p);
            } else {
                out.add(s);
            }
        }
        return out;
    }

    /** A numeric claim (exp, iat, nbf) in seconds, or null. */
    static Long seconds(Object v) {
        if (v instanceof Number n) return n.longValue();
        if (v instanceof String s) {
            try { return (long) Double.parseDouble(s.trim()); } catch (NumberFormatException e) { return null; }
        }
        return null;
    }

    /** First non-empty string claim among {@code names}, or null. */
    static String first(Map<String, Object> c, String... names) {
        if (c == null) return null;
        for (String n : names) {
            Object v = c.get(n);
            if (v instanceof List<?> l && !l.isEmpty() && l.get(0) != null) return String.valueOf(l.get(0));
            if (v != null && !(v instanceof Map) && !(v instanceof List) && !String.valueOf(v).isBlank()) return String.valueOf(v);
        }
        return null;
    }
}
