package io.github.begdebekir.burp.scopematrix;

import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.begdebekir.burp.common.Net;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * One access token under test, parsed from a {@code [name]} block of the Tokens box:
 * <pre>
 * [full]
 * &#64;owner
 * Authorization: Bearer eyJ...
 * [readonly]
 * Authorization: Bearer eyJ...
 * [opaque-partner]
 * X-Api-Key: 9f3c...
 * &#64;aud partner-api
 * &#64;scope read
 * </pre>
 * {@code Header: value} lines carry the token; {@code @directive} lines add or override claims (useful for opaque
 * tokens): {@code @owner}, {@code @scope}, {@code @aud}, {@code @client}, {@code @iss}, {@code @tenant},
 * {@code @exp <epoch>}, {@code @expired}, {@code @expect reject}. When a header holds a JWT its claims are read
 * (no signature verification) and explicit directives win over them.
 */
public final class Token {
    public final String name;
    public final List<String[]> headers = new ArrayList<>();   // {name, value}
    public boolean owner;
    public boolean expectReject;
    public boolean jwt;
    public List<String> scopes = new ArrayList<>();
    public List<String> aud = new ArrayList<>();
    public String client;
    public String iss;
    public String tenant;
    public Long exp;
    /** Directive-supplied values, so they can override JWT claims after the block is complete. */
    private final List<String[]> directives = new ArrayList<>();

    Token(String name) {
        this.name = name;
    }

    // ------------------------------------------------------------------ parsing

    /** Parse every {@code [name]} block; the token marked {@code @owner} (or the first one) is the owner token. */
    public static List<Token> parse(String text) {
        List<Token> out = new ArrayList<>();
        Token cur = null;
        if (text == null) return out;
        for (String raw : text.split("\r?\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("[") && line.endsWith("]")) {
                String n = line.substring(1, line.length() - 1).trim();
                cur = new Token(n.isEmpty() ? "token" + (out.size() + 1) : n);
                out.add(cur);
                continue;
            }
            if (cur == null) { cur = new Token("token1"); out.add(cur); }
            if (line.startsWith("@")) {
                String d = line.substring(1).trim();
                int sp = indexOfSep(d);
                String key = (sp < 0 ? d : d.substring(0, sp)).trim().toLowerCase(Locale.ROOT);
                String val = sp < 0 ? "" : d.substring(sp + 1).trim();
                cur.directives.add(new String[]{key, val});
                continue;
            }
            int colon = line.indexOf(':');
            if (colon > 0) cur.headers.add(new String[]{line.substring(0, colon).trim(), line.substring(colon + 1).trim()});
        }
        for (Token t : out) t.resolve();
        boolean anyOwner = out.stream().anyMatch(t -> t.owner);
        if (!anyOwner && !out.isEmpty()) out.get(0).owner = true;
        // only one owner: the first marked one
        boolean seen = false;
        for (Token t : out) { if (t.owner && seen) t.owner = false; if (t.owner) seen = true; }
        return out;
    }

    private static int indexOfSep(String d) {
        for (int i = 0; i < d.length(); i++) {
            char c = d.charAt(i);
            if (Character.isWhitespace(c) || c == '=' || c == ':') return i;
        }
        return -1;
    }

    private void resolve() {
        for (String[] h : headers) {
            String j = Jwt.find(h[1]);
            Map<String, Object> c = Jwt.claims(j);
            if (c == null) continue;
            jwt = true;
            List<String> s = Jwt.strings(c.get("scope"), true);
            if (s.isEmpty()) s = Jwt.strings(c.get("scp"), true);
            if (s.isEmpty()) s = Jwt.strings(c.get("scopes"), true);
            if (s.isEmpty()) s = Jwt.strings(c.get("roles"), true);
            scopes = s;
            aud = Jwt.strings(c.get("aud"), false);
            client = Jwt.first(c, "azp", "client_id", "cid", "appid");
            iss = Jwt.first(c, "iss");
            tenant = Jwt.first(c, "tid", "tenant", "tenant_id", "org_id");
            exp = Jwt.seconds(c.get("exp"));
            break;
        }
        for (String[] d : directives) {
            String v = d[1];
            switch (d[0]) {
                case "owner", "full" -> owner = true;
                case "scope", "scp", "scopes" -> scopes = Jwt.strings(v, true);
                case "aud", "audience" -> aud = Jwt.strings(v, true);
                case "client", "azp", "client_id" -> client = blankToNull(v);
                case "iss", "issuer" -> iss = blankToNull(v);
                case "tenant", "tid" -> tenant = blankToNull(v);
                case "exp" -> exp = Jwt.seconds(v);
                case "expired" -> exp = 1L;
                case "expect" -> expectReject = v.toLowerCase(Locale.ROOT).startsWith("rej")
                        || v.toLowerCase(Locale.ROOT).startsWith("deny");
                case "deny", "reject" -> expectReject = true;
                default -> { /* unknown directive: ignored, kept as a note */ }
            }
        }
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    // ------------------------------------------------------------------ applying

    /** Header names used by any token: all of them are removed before a token's own headers are added. */
    public static Set<String> headerNames(Collection<Token> tokens) {
        Set<String> out = new LinkedHashSet<>();
        for (Token t : tokens) for (String[] h : t.headers) out.add(h[0]);
        return out;
    }

    /** Strip every token-carrying header (plus {@code extra}), so the request carries no credentials. */
    public static HttpRequest strip(HttpRequest req, Collection<String> names) {
        HttpRequest r = req;
        for (String n : names) if (n != null && !n.isBlank()) r = Net.removeHeaderAll(r, n.trim());
        return r;
    }

    /** The request carrying exactly this token. */
    public HttpRequest apply(HttpRequest req, Collection<String> allNames) {
        HttpRequest r = strip(req, allNames);
        for (String[] h : headers) r = r.withAddedHeader(h[0], h[1]);
        return r;
    }

    // ------------------------------------------------------------------ describing

    public boolean isExpired(long nowSec, long skewSec) {
        return exp != null && exp + skewSec < nowSec;
    }

    /** One-line claim summary for the table. */
    public String summary(long nowSec) {
        List<String> p = new ArrayList<>();
        if (!scopes.isEmpty()) p.add("scope=" + String.join(" ", scopes));
        if (!aud.isEmpty()) p.add("aud=" + String.join(",", aud));
        if (client != null) p.add("client=" + client);
        if (tenant != null) p.add("tenant=" + tenant);
        if (exp != null) p.add(exp < nowSec ? "EXPIRED" : "exp ok");
        if (expectReject) p.add("expect reject");
        if (p.isEmpty()) p.add(jwt ? "JWT (no scope/aud claims)" : "opaque");
        return String.join("; ", p);
    }

    /** Multi-line description for the token panel (plain text, shown in a JTextArea). */
    public String describe(long nowSec) {
        StringBuilder sb = new StringBuilder();
        sb.append('[').append(name).append(']').append(owner ? "  (owner / full token)" : "").append('\n');
        sb.append("  type:   ").append(jwt ? "JWT (claims decoded, signature not checked)" : "opaque").append('\n');
        sb.append("  sent as: ");
        List<String> hn = new ArrayList<>();
        for (String[] h : headers) hn.add(h[0]);
        sb.append(hn.isEmpty() ? "(no header - this token sends nothing)" : String.join(", ", hn)).append('\n');
        sb.append("  scope:  ").append(scopes.isEmpty() ? "-" : String.join(" ", scopes)).append('\n');
        sb.append("  aud:    ").append(aud.isEmpty() ? "-" : String.join(", ", aud)).append('\n');
        sb.append("  client: ").append(client == null ? "-" : client).append('\n');
        if (iss != null) sb.append("  iss:    ").append(iss).append('\n');
        if (tenant != null) sb.append("  tenant: ").append(tenant).append('\n');
        if (exp != null) {
            sb.append("  exp:    ").append(Instant.ofEpochSecond(exp)).append(exp < nowSec ? "  (EXPIRED)" : "  (valid for "
                    + ((exp - nowSec) / 60) + " min)").append('\n');
        }
        if (expectReject) sb.append("  expect: rejected everywhere\n");
        return sb.toString();
    }
}
