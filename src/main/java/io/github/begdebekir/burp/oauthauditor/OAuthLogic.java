package io.github.begdebekir.burp.oauthauditor;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Pure OAuth 2.0 / OIDC analysis logic. */
public final class OAuthLogic {
    public static final String ATTACKER = "oauth-auditor-attacker.example";
    static final Pattern ERRORISH = Pattern.compile(
            "(?i)(invalid[_ ]redirect|redirect[_ ]uri[^<]{0,60}(mismatch|invalid|not (allowed|registered|valid|match))|"
                    + "unauthori[sz]ed[_ ]client|invalid[_ ]request|not a valid redirect|does not match|whitelist|allowlist)");
    static final Pattern TOKEN_PARAM = Pattern.compile("(?i)[?&](access_token|id_token|refresh_token)=");
    static final Pattern CODE_PARAM = Pattern.compile("(?i)[?&#](code|access_token|id_token)=[^&#\\s]{6,}");

    private OAuthLogic() {}

    public enum Sev { HIGH, MEDIUM, LOW, INFO }

    public record Finding(String name, Sev severity, String detail, String remediation) {}

    public record Variant(String label, String value, boolean changesHost) {}

    public static boolean isAuthorizationRequest(Map<String, String> p) {
        return p.containsKey("response_type") && p.containsKey("client_id");
    }

    /** Findings that only need the authorization request's parameters. */
    public static List<Finding> analyzeAuthorizationRequest(Map<String, String> p) {
        List<Finding> out = new ArrayList<>();
        String rt = p.getOrDefault("response_type", "").toLowerCase();
        String state = p.get("state");
        if (state == null || state.isBlank()) {
            out.add(new Finding("OAuth authorization request without state", Sev.MEDIUM,
                    "The authorization request has no <code>state</code> parameter, so the client cannot bind the response to the user's session. "
                            + "An attacker can log the victim into the attacker's account (login CSRF) or inject an authorization code.",
                    "Send an unguessable, session-bound state value and verify it on the callback."));
        } else if (state.length() < 8 || state.matches("\\d{1,6}")) {
            out.add(new Finding("OAuth state looks predictable", Sev.LOW,
                    "The state value <code>" + esc(state) + "</code> is short or numeric and may be guessable.",
                    "Use at least 128 bits of randomness for state."));
        }
        boolean codeFlow = rt.contains("code");
        if (codeFlow && !p.containsKey("code_challenge")) {
            out.add(new Finding("OAuth code flow without PKCE", Sev.LOW,
                    "The authorization code flow is used without <code>code_challenge</code> (PKCE). Intercepted codes can be redeemed by an attacker; "
                            + "PKCE is required for public clients and recommended for all clients (OAuth 2.1).",
                    "Use PKCE with code_challenge_method=S256."));
        }
        if ("plain".equalsIgnoreCase(p.get("code_challenge_method"))) {
            out.add(new Finding("PKCE uses the plain method", Sev.LOW,
                    "<code>code_challenge_method=plain</code> sends the verifier in clear, which gives no protection if the request is observed.",
                    "Use code_challenge_method=S256."));
        }
        if (rt.contains("token")) {
            out.add(new Finding("OAuth implicit / hybrid flow returns tokens in the front channel", Sev.MEDIUM,
                    "<code>response_type=" + esc(rt) + "</code> returns tokens through the browser, where they can leak via history, Referer headers, logs or XSS. "
                            + "The implicit flow is deprecated by the OAuth 2.0 Security BCP.",
                    "Use the authorization code flow with PKCE."));
        }
        if ("query".equalsIgnoreCase(p.get("response_mode")) && rt.contains("token")) {
            out.add(new Finding("Tokens requested in the query string", Sev.MEDIUM,
                    "<code>response_mode=query</code> with a token response type places tokens in the URL query.",
                    "Never return tokens in the query; use the code flow."));
        }
        String ru = p.get("redirect_uri");
        if (ru != null && ru.toLowerCase().startsWith("http://") && !ru.toLowerCase().matches("http://(localhost|127\\.0\\.0\\.1)([:/].*)?")) {
            out.add(new Finding("OAuth redirect_uri over plain HTTP", Sev.MEDIUM,
                    "The redirect_uri <code>" + esc(ru) + "</code> uses HTTP, so codes/tokens travel unencrypted.",
                    "Register and use HTTPS redirect URIs only."));
        }
        if (p.containsKey("nonce") || rt.contains("id_token")) {
            if (rt.contains("id_token") && (p.get("nonce") == null || p.get("nonce").isBlank())) {
                out.add(new Finding("OpenID Connect request without nonce", Sev.LOW,
                        "An id_token is requested without a <code>nonce</code>, which enables token replay.",
                        "Send a random nonce and validate it in the id_token."));
            }
        }
        return out;
    }

    /** Tokens or codes that ended up somewhere they should not be. */
    public static List<Finding> analyzeLocation(String location) {
        List<Finding> out = new ArrayList<>();
        if (location == null) return out;
        int hash = location.indexOf('#');
        String beforeFragment = hash >= 0 ? location.substring(0, hash) : location;
        if (TOKEN_PARAM.matcher(beforeFragment).find()) {
            out.add(new Finding("OAuth token returned in redirect query string", Sev.MEDIUM,
                    "The authorization server redirects with a token in the URL query: it will be stored in server logs and sent in Referer headers.",
                    "Use the code flow; never put tokens in query strings."));
        }
        if (location.toLowerCase().startsWith("http://") && CODE_PARAM.matcher(location).find()
                && !location.toLowerCase().matches("http://(localhost|127\\.0\\.0\\.1)([:/].*)?")) {
            out.add(new Finding("OAuth code/token sent to an HTTP redirect_uri", Sev.MEDIUM,
                    "A code or token is delivered to a plain-HTTP URL.", "Use HTTPS redirect URIs."));
        }
        return out;
    }

    /** A Referer that carries a code or token to a different host is a leak. */
    public static boolean refererLeak(String referer, String requestHost) {
        if (referer == null || requestHost == null) return false;
        if (!CODE_PARAM.matcher(referer).find()) return false;
        try {
            String h = URI.create(referer.trim()).getHost();
            return h != null && !h.equalsIgnoreCase(requestHost);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** redirect_uri manipulations for the active check. */
    public static List<Variant> redirectVariants(String redirectUri) {
        List<Variant> out = new ArrayList<>();
        URI u;
        try {
            u = URI.create(redirectUri);
        } catch (IllegalArgumentException e) {
            return out;
        }
        if (u.getHost() == null) return out;
        String scheme = u.getScheme() == null ? "https" : u.getScheme();
        String host = u.getHost();
        String hostPort = u.getRawAuthority();
        String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
        String a = ATTACKER;
        out.add(new Variant("Arbitrary host", scheme + "://" + a + path, true));
        out.add(new Variant("Allowed host as prefix", scheme + "://" + host + "." + a + path, true));
        out.add(new Variant("Userinfo confusion (@)", scheme + "://" + hostPort + "@" + a + path, true));
        out.add(new Variant("Backslash confusion", scheme + "://" + a + "\\@" + hostPort + path, true));
        out.add(new Variant("Allowed host as suffix", scheme + "://" + a.replace(".example", "") + host + path, true));
        out.add(new Variant("Subdomain of allowed host", scheme + "://" + "oauth-auditor." + host + path, false));
        out.add(new Variant("Path traversal", scheme + "://" + hostPort + path + (path.endsWith("/") ? "" : "/") + "../../oauth-auditor", false));
        out.add(new Variant("Extra path segment", scheme + "://" + hostPort + path + (path.endsWith("/") ? "" : "/") + "oauth-auditor", false));
        if (scheme.equalsIgnoreCase("https")) out.add(new Variant("Scheme downgrade to http", "http://" + hostPort + path, false));
        out.add(new Variant("localhost", scheme + "://localhost" + path, false));
        return out;
    }

    /** Was the manipulated redirect_uri accepted? Compares against the untouched baseline. */
    public static boolean accepted(int baseStatus, String baseBody, int status, String body, double similarity) {
        if (status < 0) return false;
        if (status >= 400 && baseStatus < 400) return false;
        if (ERRORISH.matcher(body).find() && !ERRORISH.matcher(baseBody).find()) return false;
        return status == baseStatus && similarity >= 0.85;
    }

    /** True if the Location header sends the browser to the manipulated origin of the variant. */
    public static boolean redirectsTo(String location, Variant v) {
        if (location == null || !v.changesHost()) return false;
        String val = v.value();
        int s = val.indexOf("://");
        int slash = val.indexOf('/', s + 3);
        String origin = (slash < 0 ? val : val.substring(0, slash)).toLowerCase();
        String loc = location.trim().toLowerCase();
        return loc.startsWith(origin) || loc.startsWith(origin.replace("\\", "%5c"));
    }

    static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    // ------------------------------------------------ flow tampering

    /** One manipulation of the authorization request: parameters to set / remove and what proves it worked. */
    public record Tamper(String label, Map<String, String> set, List<String> remove, String proof, Sev severity, String detail, String fix) {}

    public static List<Tamper> flowTampering(Map<String, String> p) {
        List<Tamper> out = new ArrayList<>();
        String rt = p.getOrDefault("response_type", "");
        if (!rt.contains("token")) {
            out.add(new Tamper("response_type=token (implicit flow)", Map.of("response_type", "token"), List.of(), "access_token", Sev.MEDIUM,
                    "Changing response_type from '" + rt + "' to 'token' made the server return an access token directly in the redirect. "
                            + "The implicit flow is enabled for this client: tokens travel in URLs, leak through history, Referer and redirects, "
                            + "and combined with any redirect_uri weakness they are stolen without a code exchange.",
                    "Disable the implicit and hybrid flows for this client; allow only response_type=code with PKCE."));
            out.add(new Tamper("response_type=code token (hybrid flow)", Map.of("response_type", "code token"), List.of(), "access_token", Sev.MEDIUM,
                    "The hybrid response type 'code token' is accepted, so an access token is issued in the front channel.",
                    "Allow only response_type=code for this client."));
        }
        if (p.containsKey("code_challenge")) {
            out.add(new Tamper("PKCE removed (no code_challenge)", Map.of(), List.of("code_challenge", "code_challenge_method"), "code", Sev.MEDIUM,
                    "The legitimate client uses PKCE, but the server also issued an authorization code without any code_challenge. "
                            + "PKCE is optional, so an attacker who intercepts or injects a code can redeem it without a verifier (PKCE downgrade).",
                    "Require PKCE (S256) for every authorization request of public clients and reject requests without code_challenge."));
            if (!"plain".equalsIgnoreCase(p.get("code_challenge_method"))) {
                out.add(new Tamper("PKCE downgraded to plain", Map.of("code_challenge_method", "plain"), List.of(), "code", Sev.LOW,
                        "The server accepted code_challenge_method=plain, where the challenge equals the verifier: anyone who sees the authorization "
                                + "request learns the verifier.",
                        "Accept only code_challenge_method=S256."));
            }
        }
        return out;
    }

    /** Rewrites a raw query string: replaces / adds the given parameters (values URL-encoded) and drops the removed ones. */
    public static String rewriteQuery(String rawQuery, Map<String, String> set, List<String> remove) {
        List<String> parts = new ArrayList<>();
        java.util.Set<String> done = new java.util.HashSet<>();
        if (rawQuery != null && !rawQuery.isEmpty()) {
            for (String kv : rawQuery.split("&")) {
                if (kv.isEmpty()) continue;
                String k = kv.contains("=") ? kv.substring(0, kv.indexOf('=')) : kv;
                if (remove.contains(k)) continue;
                if (set.containsKey(k)) {
                    if (done.add(k)) parts.add(k + "=" + java.net.URLEncoder.encode(set.get(k), java.nio.charset.StandardCharsets.UTF_8).replace("+", "%20"));
                    continue;
                }
                parts.add(kv);
            }
        }
        for (Map.Entry<String, String> e : set.entrySet()) {
            if (done.add(e.getKey())) parts.add(e.getKey() + "=" + java.net.URLEncoder.encode(e.getValue(), java.nio.charset.StandardCharsets.UTF_8).replace("+", "%20"));
        }
        return String.join("&", parts);
    }

    /** Did the tampered request get what it asked for (a token / a code) instead of an error? */
    public static boolean tamperWorked(Tamper t, String location) {
        if (location == null || location.isEmpty()) return false;
        String l = location.toLowerCase(java.util.Locale.ROOT);
        if (l.matches("(?s).*[?&#]error=.*")) return false;
        return l.matches("(?s).*[?&#]" + t.proof() + "=[^&#]{4,}.*");
    }

    /** Well-known metadata documents of an authorization server, most specific first. */
    public static final List<String> DISCOVERY_PATHS = List.of("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server");

    /** True when a JSON document looks like OIDC / OAuth authorization server metadata. */
    public static boolean isProviderMetadata(Map<String, Object> m) {
        return m != null && (m.containsKey("authorization_endpoint") || m.containsKey("token_endpoint")) && (m.containsKey("issuer") || m.containsKey("jwks_uri"));
    }

    /** Weaknesses advertised by provider metadata (RFC 8414 / OpenID Connect Discovery). No traffic needed. */
    public static List<Finding> auditProviderMetadata(Map<String, Object> m) {
        List<Finding> out = new ArrayList<>();
        if (!isProviderMetadata(m)) return out;
        List<String> idAlgs = strings(m.get("id_token_signing_alg_values_supported"));
        if (idAlgs.stream().anyMatch(a -> a.equalsIgnoreCase("none"))) {
            out.add(new Finding("OIDC provider allows unsigned ID tokens (alg none)", Sev.HIGH,
                    "<code>id_token_signing_alg_values_supported</code> contains <code>none</code>. A client that accepts what the provider advertises "
                            + "will accept unsigned ID tokens, so anyone can log in as any user.",
                    "Remove <code>none</code> from the supported ID token algorithms; sign ID tokens with RS256 or ES256."));
        }
        List<String> pkce = strings(m.get("code_challenge_methods_supported"));
        if (m.containsKey("code_challenge_methods_supported") && !pkce.isEmpty() && pkce.stream().noneMatch(a -> a.equalsIgnoreCase("S256"))) {
            out.add(new Finding("OAuth provider only supports PKCE plain", Sev.MEDIUM,
                    "<code>code_challenge_methods_supported</code> is <code>" + esc(String.join(", ", pkce)) + "</code>: the S256 method is missing, "
                            + "so the code verifier travels in clear and PKCE gives no protection against intercepted requests.",
                    "Support code_challenge_method=S256 and require it."));
        } else if (pkce.stream().anyMatch(a -> a.equalsIgnoreCase("plain"))) {
            out.add(new Finding("OAuth provider accepts PKCE plain", Sev.LOW,
                    "The provider advertises <code>plain</code> next to S256, so a client or attacker can downgrade PKCE.",
                    "Accept only code_challenge_method=S256."));
        } else if (!m.containsKey("code_challenge_methods_supported")) {
            out.add(new Finding("OAuth provider does not advertise PKCE", Sev.INFO,
                    "The metadata has no <code>code_challenge_methods_supported</code>. Either PKCE is not supported or it is not published; "
                            + "test the authorization endpoint with OAuth Auditor's flow tampering.",
                    "Support PKCE with S256 for every client and publish it in the metadata."));
        }
        List<String> rts = strings(m.get("response_types_supported"));
        List<String> implicit = new ArrayList<>();
        for (String rt : rts) if ((" " + rt.toLowerCase() + " ").contains(" token ")) implicit.add(rt);
        List<String> grants = strings(m.get("grant_types_supported"));
        if (!implicit.isEmpty() || grants.stream().anyMatch(g -> g.equalsIgnoreCase("implicit"))) {
            out.add(new Finding("OAuth provider enables the implicit flow", Sev.LOW,
                    "Response types that return access tokens in the front channel are enabled: <code>" + esc(implicit.isEmpty() ? "implicit grant" : String.join(", ", implicit))
                            + "</code>. Tokens leak through browser history, Referer headers and logs; the OAuth 2.0 Security BCP deprecates this flow.",
                    "Disable token response types and the implicit grant; use the code flow with PKCE."));
        }
        if (grants.stream().anyMatch(g -> g.equalsIgnoreCase("password"))) {
            out.add(new Finding("OAuth provider enables the password grant", Sev.LOW,
                    "<code>grant_types_supported</code> contains <code>password</code> (resource owner password credentials). Clients see the user's password, "
                            + "MFA is bypassed and the grant is a target for credential stuffing; OAuth 2.1 removes it.",
                    "Disable the password grant."));
        }
        Object reg = m.get("registration_endpoint");
        if (reg instanceof String r && !r.isBlank()) {
            out.add(new Finding("OAuth dynamic client registration endpoint exposed", Sev.INFO,
                    "The provider publishes a registration endpoint <code>" + esc(r) + "</code>. If it accepts registrations without an initial access token, "
                            + "anyone can create clients with arbitrary redirect URIs and logo / policy URLs (phishing, SSRF through <code>logo_uri</code>, <code>jwks_uri</code> or <code>sector_identifier_uri</code>).",
                    "Require an initial access token for registration, or disable dynamic registration."));
        }
        boolean requestUri = !Boolean.FALSE.equals(m.get("request_uri_parameter_supported")) && m.containsKey("authorization_endpoint")
                && m.containsKey("request_uri_parameter_supported");
        if (requestUri && !Boolean.TRUE.equals(m.get("require_request_uri_registration"))) {
            out.add(new Finding("OIDC request_uri accepted without pre-registration", Sev.LOW,
                    "<code>request_uri_parameter_supported</code> is true and <code>require_request_uri_registration</code> is not, so the provider "
                            + "fetches request objects from URLs chosen by the client: a server-side request forgery surface. Test it with SSRF Hunter or a Collaborator URL.",
                    "Require request_uri values to be pre-registered, or disable request_uri support."));
        }
        List<String> plain = new ArrayList<>();
        for (String k : List.of("issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "registration_endpoint", "end_session_endpoint")) {
            Object v = m.get(k);
            if (v instanceof String u && u.toLowerCase().startsWith("http://") && !u.toLowerCase().matches("http://(localhost|127\\.0\\.0\\.1)([:/].*)?"))
                plain.add(k + " = " + u);
        }
        if (!plain.isEmpty()) {
            out.add(new Finding("OAuth provider endpoints over plain HTTP", Sev.MEDIUM,
                    "These endpoints use HTTP, so codes, tokens or keys travel unencrypted: <code>" + esc(String.join(", ", plain)) + "</code>.",
                    "Serve every authorization server endpoint over HTTPS only."));
        }
        List<String> authMethods = strings(m.get("token_endpoint_auth_signing_alg_values_supported"));
        if (authMethods.stream().anyMatch(a -> a.equalsIgnoreCase("none"))) {
            out.add(new Finding("OAuth token endpoint accepts unsigned client assertions", Sev.HIGH,
                    "<code>token_endpoint_auth_signing_alg_values_supported</code> contains <code>none</code>: client authentication JWTs need no signature.",
                    "Remove none from the supported client assertion algorithms."));
        }
        return out;
    }

    static List<String> strings(Object o) {
        List<String> out = new ArrayList<>();
        if (o instanceof List<?> l) {
            for (Object x : l) if (x != null) out.add(String.valueOf(x));
        } else if (o instanceof String s) {
            out.add(s);
        }
        return out;
    }
}
