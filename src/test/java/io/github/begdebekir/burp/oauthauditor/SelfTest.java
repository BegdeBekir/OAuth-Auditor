package io.github.begdebekir.burp.oauthauditor;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Map;

public class SelfTest {
    public static void main(String[] args) {
        Map<String, String> good = Map.of("response_type", "code", "client_id", "app", "redirect_uri", "https://app.com/cb",
                "state", "f3a9c2e1b7d84c0a", "code_challenge", "abc", "code_challenge_method", "S256");
        T.check("detects authorization request", OAuthLogic.isAuthorizationRequest(good));
        T.eq("secure flow has no findings", 0, OAuthLogic.analyzeAuthorizationRequest(good).size());

        Map<String, String> bad = Map.of("response_type", "token", "client_id", "app", "redirect_uri", "http://app.com/cb");
        List<String> names = OAuthLogic.analyzeAuthorizationRequest(bad).stream().map(OAuthLogic.Finding::name).toList();
        T.check("missing state", names.contains("OAuth authorization request without state"));
        T.check("implicit flow", names.stream().anyMatch(n -> n.contains("implicit")));
        T.check("http redirect_uri", names.contains("OAuth redirect_uri over plain HTTP"));
        Map<String, String> nopkce = Map.of("response_type", "code", "client_id", "a", "state", "abcdefghijk");
        T.check("code without PKCE", OAuthLogic.analyzeAuthorizationRequest(nopkce).stream().anyMatch(f -> f.name().contains("PKCE")));

        T.eq("token in query", 1, OAuthLogic.analyzeLocation("https://app.com/cb?access_token=abc123456").size());
        T.eq("token in fragment is fine", 0, OAuthLogic.analyzeLocation("https://app.com/cb#access_token=abc123456").size());

        T.check("referer leak to other host", OAuthLogic.refererLeak("https://app.com/cb?code=SplxlOBeZQQYbYS6WxSbIA", "cdn.analytics.com"));
        T.check("same host is not a leak", !OAuthLogic.refererLeak("https://app.com/cb?code=SplxlOBeZQQYbYS6WxSbIA", "app.com"));

        List<OAuthLogic.Variant> v = OAuthLogic.redirectVariants("https://app.com/cb");
        T.check("variants generated", v.size() >= 9);
        OAuthLogic.Variant prefix = v.stream().filter(x -> x.label().equals("Allowed host as prefix")).findFirst().get();
        T.eq("prefix variant", "https://app.com." + OAuthLogic.ATTACKER + "/cb", prefix.value());
        T.check("redirect to variant origin detected", OAuthLogic.redirectsTo("https://app.com." + OAuthLogic.ATTACKER + "/cb?code=x", prefix));
        T.check("redirect to legit host not flagged", !OAuthLogic.redirectsTo("https://app.com/cb?code=x", prefix));

        T.check("same page accepted", OAuthLogic.accepted(200, "<form>login</form>", 200, "<form>login</form>", 1.0));
        T.check("error page rejected", !OAuthLogic.accepted(200, "<form>login</form>", 200, "Error: redirect_uri mismatch", 0.9));
        T.check("400 rejected", !OAuthLogic.accepted(200, "x", 400, "x", 1.0));
        java.util.Map<String, String> fp = java.util.Map.of("response_type", "code", "client_id", "app", "code_challenge", "abc", "code_challenge_method", "S256");
        java.util.List<OAuthLogic.Tamper> tm = OAuthLogic.flowTampering(fp);
        T.eq("flow tampering: implicit, hybrid, PKCE removed, PKCE plain", 4, tm.size());
        T.eq("rewrite: set + remove", "response_type=token&client_id=app", OAuthLogic.rewriteQuery("response_type=code&client_id=app&code_challenge=abc", java.util.Map.of("response_type", "token"), java.util.List.of("code_challenge")));
        T.check("implicit worked when token in fragment", OAuthLogic.tamperWorked(tm.get(0), "https://c.example/cb#access_token=eyJabc123&token_type=bearer"));
        T.check("error redirect is not success", !OAuthLogic.tamperWorked(tm.get(0), "https://c.example/cb#error=unsupported_response_type&access_token=xxxxx"));
        T.check("PKCE removed worked when code issued", OAuthLogic.tamperWorked(tm.get(2), "https://c.example/cb?code=c0de12345&state=x"));
        T.done();
    }
}
