package io.github.begdebekir.burp.oauthauditor;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.PassiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Similarity;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** OAuth Auditor — passive and active checks for OAuth 2.0 / OpenID Connect flows. */
public class OAuthAuditorExtension implements BurpExtension {
    static final String NAME = "OAuth Auditor";
    static final String BG = "OAuth 2.0 and OpenID Connect delegate login to an authorization server. Small mistakes in redirect_uri validation, "
            + "state handling or token delivery let attackers steal authorization codes or tokens and take over accounts.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable flows;
    private ResultsTable redirectTests;
    private ResultsTable metadata;
    private final Set<String> metadataDone = ConcurrentHashMap.newKeySet();
    private final AtomicInteger md = new AtomicInteger();
    private final Set<String> seenFlows = ConcurrentHashMap.newKeySet();
    private final AtomicInteger n = new AtomicInteger();
    private final AtomicInteger m = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "oauth", 3);
        api.scanner().registerPassiveScanCheck(new Passive(), ScanCheckType.PER_REQUEST);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.http().registerHttpHandler(new Recorder());
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            flows = new ResultsTable(api, new String[]{"#", "Client", "response_type", "redirect_uri", "Findings", "URL"},
                    new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class});
            flows.persistIn("flows");
            flows.setColumnWidths(40, 140, 110, 280, 380, 300);
            redirectTests = new ResultsTable(api, new String[]{"#", "Variant", "redirect_uri sent", "Status", "Result"},
                    new Class<?>[]{Integer.class, String.class, String.class, Integer.class, String.class});
            redirectTests.persistIn("redirectTests");
            redirectTests.setColumnWidths(40, 180, 420, 60, 260);
            metadata = new ResultsTable(api, new String[]{"#", "Metadata URL", "Issuer", "Findings"},
                    new Class<?>[]{Integer.class, String.class, String.class, String.class});
            metadata.persistIn("metadata");
            metadata.setColumnWidths(40, 380, 260, 520);
            JTabbedPane tabs = new JTabbedPane();
            tabs.addTab("Observed flows", flows);
            tabs.addTab("redirect_uri tests", redirectTests);
            tabs.addTab("Provider metadata", metadata);
            JPanel root = new JPanel(new BorderLayout());
            root.add(Ui.header("OAuth Auditor",
                    "Records every OAuth/OIDC authorization request seen in the Proxy with its weaknesses. Right-click an authorization request → "
                            + "<b>Test redirect_uri validation</b> to fuzz it (also runs automatically during active scans)."), BorderLayout.NORTH);
            root.add(tabs, BorderLayout.CENTER);
            Ui.themed(api, root);
            api.userInterface().registerSuiteTab(NAME, root);
        });
        api.logging().logToOutput(NAME + " loaded.");
    }

    static Map<String, String> params(HttpRequest req) {
        Map<String, String> p = new LinkedHashMap<>();
        for (ParsedHttpParameter x : req.parameters()) {
            if (x.type() == HttpParameterType.URL || x.type() == HttpParameterType.BODY) {
                p.putIfAbsent(x.name(), urlDecode(x.value()));
            }
        }
        return p;
    }

    static String urlDecode(String s) {
        try {
            return java.net.URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    static AuditIssueSeverity sev(OAuthLogic.Sev s) {
        return switch (s) {
            case HIGH -> AuditIssueSeverity.HIGH;
            case MEDIUM -> AuditIssueSeverity.MEDIUM;
            case LOW -> AuditIssueSeverity.LOW;
            default -> AuditIssueSeverity.INFORMATION;
        };
    }

    // -------------------------------------------------------------- passive

    private final class Passive implements PassiveScanCheck {
        @Override public String checkName() { return "OAuth Auditor passive"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse rr) {
            List<AuditIssue> issues = new ArrayList<>();
            HttpRequest req = rr.request();
            Map<String, String> p = params(req);
            if (OAuthLogic.isAuthorizationRequest(p)) {
                for (OAuthLogic.Finding f : OAuthLogic.analyzeAuthorizationRequest(p)) {
                    issues.add(Issues.issue(f.name(), f.detail(), f.remediation(), BG, rr, sev(f.severity()), AuditIssueConfidence.FIRM, rr));
                }
            }
            if (rr.response() != null) {
                String loc = rr.response().headerValue("Location");
                for (OAuthLogic.Finding f : OAuthLogic.analyzeLocation(loc)) {
                    issues.add(Issues.issue(f.name(), f.detail(), f.remediation(), BG, rr, sev(f.severity()), AuditIssueConfidence.FIRM,
                            Issues.markResponse(rr, loc)));
                }
            }
            if (rr.response() != null && rr.response().statusCode() == 200 && looksJson(rr)) {
                Map<String, Object> doc = io.github.begdebekir.burp.common.MiniJson.asObject(io.github.begdebekir.burp.common.MiniJson.tryParse(rr.response().bodyToString()));
                for (OAuthLogic.Finding f : OAuthLogic.auditProviderMetadata(doc))
                    issues.add(Issues.issue(f.name(), f.detail(), f.remediation(), BG, rr, sev(f.severity()), AuditIssueConfidence.FIRM, rr));
            }
            String ref = req.headerValue("Referer");
            if (OAuthLogic.refererLeak(ref, req.httpService().host())) {
                issues.add(Issues.issue("OAuth code or token leaked via Referer",
                        "A request to <b>" + Issues.code(req.httpService().host()) + "</b> carries a Referer header containing an OAuth code or token: "
                                + Issues.code(ref) + "<br>The third party now holds a credential that can be replayed.",
                        "Remove codes/tokens from the URL right after the callback (redirect to a clean URL) and set <code>Referrer-Policy: no-referrer</code> on callback pages.",
                        BG, rr, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, Issues.markRequest(rr, ref)));
            }
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    // --------------------------------------------------------------- active

    private final class Active implements ActiveScanCheck {
        @Override public String checkName() { return "OAuth Auditor redirect_uri"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            List<AuditIssue> all = new ArrayList<>(testRedirects(base, http, false));
            all.addAll(testFlow(base, http, false));
            if (metadataDone.add(Net.origin(base.request()))) all.addAll(auditMetadata(base, http, true));
            return AuditResult.auditResult(all);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    List<AuditIssue> testRedirects(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        Map<String, String> p = params(req);
        if (!OAuthLogic.isAuthorizationRequest(p) || !p.containsKey("redirect_uri")) return issues;
        ParsedHttpParameter ru = null;
        for (ParsedHttpParameter x : req.parameters()) {
            if (x.name().equals("redirect_uri") && (x.type() == HttpParameterType.URL || x.type() == HttpParameterType.BODY)) ru = x;
        }
        if (ru == null) return issues;
        HttpRequestResponse baseline = Net.send(http, req);
        if (baseline == null) return issues;
        int bs = Net.status(baseline);
        String bb = Net.body(baseline);

        for (OAuthLogic.Variant v : OAuthLogic.redirectVariants(p.get("redirect_uri"))) {
            String enc = URLEncoder.encode(v.value(), StandardCharsets.UTF_8);
            HttpRequest attack = req.withUpdatedParameters(HttpParameter.parameter("redirect_uri", enc, ru.type()));
            HttpRequestResponse rr = Net.send(http, attack);
            if (rr == null) continue;
            String loc = rr.response().headerValue("Location");
            boolean redirected = OAuthLogic.redirectsTo(loc, v);
            boolean accepted = redirected || OAuthLogic.accepted(bs, bb, Net.status(rr), Net.body(rr), Similarity.score(bb, Net.body(rr)));
            boolean reflected = v.changesHost() && Net.body(rr).contains(OAuthLogic.ATTACKER) && accepted;
            String result = redirected ? "REDIRECTS TO ATTACKER" : reflected ? "Accepted + attacker URL in page" : accepted ? "Accepted (no error)" : "Rejected";
            if (toTable && redirectTests != null) {
                redirectTests.add(new Object[]{m.incrementAndGet(), v.label(), v.value(), Net.status(rr), result},
                        redirected || reflected ? ResultsTable.RED : accepted ? ResultsTable.ORANGE : null,
                        new LinkedHashMap<>(Map.of("Test", rr)));
            }
            if (!accepted) continue;
            AuditIssueSeverity s;
            AuditIssueConfidence c;
            if (redirected) { s = AuditIssueSeverity.HIGH; c = AuditIssueConfidence.FIRM; }
            else if (v.changesHost()) { s = reflected ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM; c = AuditIssueConfidence.TENTATIVE; }
            else { s = AuditIssueSeverity.LOW; c = AuditIssueConfidence.TENTATIVE; }
            issues.add(Issues.issue("OAuth redirect_uri validation bypass: " + v.label(),
                    "The authorization endpoint accepted the manipulated redirect_uri " + Issues.code(v.value())
                            + (redirected ? " and redirected the browser to it: <b>authorization codes/tokens will be delivered to the attacker</b>."
                            : " without an error (the response matches the legitimate request). Complete the flow in a browser to confirm where the code is sent.")
                            + (v.changesHost() ? "" : "<br>This variant stays on the legitimate host; it becomes exploitable when chained with an open redirect or XSS on that host."),
                    "Compare redirect_uri against the registered values with an exact string match (no prefix, wildcard or regex matching).",
                    BG, base, s, c, baseline, Issues.mark(rr, OAuthLogic.ATTACKER, OAuthLogic.ATTACKER)));
        }
        return issues;
    }

    /** Flow tampering: implicit / hybrid response types and PKCE downgrade, judged by what the redirect actually carries. */
    List<AuditIssue> testFlow(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        Map<String, String> p = params(req);
        if (!OAuthLogic.isAuthorizationRequest(p) || !req.method().equalsIgnoreCase("GET")) return issues;
        for (OAuthLogic.Tamper t : OAuthLogic.flowTampering(p)) {
            HttpRequest attack = req.withPath(req.pathWithoutQuery() + "?" + OAuthLogic.rewriteQuery(req.query(), t.set(), t.remove()));
            HttpRequestResponse rr = Net.send(http, attack);
            if (rr == null) continue;
            String loc = rr.response().headerValue("Location");
            boolean worked = OAuthLogic.tamperWorked(t, loc);
            if (toTable && redirectTests != null) {
                redirectTests.add(new Object[]{m.incrementAndGet(), "Flow: " + t.label(), loc == null ? "-" : Text.truncate(loc, 120), Net.status(rr),
                                worked ? "ACCEPTED — " + t.proof() + " issued" : "Rejected"},
                        worked ? (t.severity() == OAuthLogic.Sev.LOW ? ResultsTable.YELLOW : ResultsTable.ORANGE) : null,
                        new LinkedHashMap<>(Map.of("Test", rr)));
            }
            if (!worked) continue;
            issues.add(Issues.issue("OAuth flow weakness: " + t.label(),
                    Text.html(t.detail()) + "<br><br>Redirect: " + Issues.code(Text.truncate(loc, 300)),
                    Text.html(t.fix()), BG, base,
                    t.severity() == OAuthLogic.Sev.MEDIUM ? AuditIssueSeverity.MEDIUM : AuditIssueSeverity.LOW, AuditIssueConfidence.FIRM,
                    Issues.mark(rr, t.proof() + "=", t.proof() + "=")));
        }
        return issues;
    }

    static boolean looksJson(HttpRequestResponse rr) {
        String ct = rr.response().headerValue("Content-Type");
        String b = rr.response().bodyToString().stripLeading();
        return (ct != null && ct.toLowerCase().contains("json")) || b.startsWith("{");
    }

    /** Fetches the host's OIDC / OAuth metadata documents and audits what they advertise. */
    List<AuditIssue> auditMetadata(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        for (String path : OAuthLogic.DISCOVERY_PATHS) {
            HttpRequest r = base.request().withMethod("GET").withPath(path).withBody("")
                    .withRemovedHeader("Content-Type").withRemovedHeader("Content-Length");
            HttpRequestResponse rr = Net.send(http, r);
            if (rr == null || Net.status(rr) != 200) continue;
            Map<String, Object> doc = io.github.begdebekir.burp.common.MiniJson.asObject(io.github.begdebekir.burp.common.MiniJson.tryParse(Net.body(rr)));
            if (!OAuthLogic.isProviderMetadata(doc)) continue;
            List<OAuthLogic.Finding> fs = OAuthLogic.auditProviderMetadata(doc);
            List<String> names = new ArrayList<>();
            boolean bad = false;
            for (OAuthLogic.Finding f : fs) {
                names.add(f.severity() + ": " + f.name().replaceFirst("^(OAuth|OIDC) provider ", ""));
                bad |= f.severity() == OAuthLogic.Sev.HIGH || f.severity() == OAuthLogic.Sev.MEDIUM;
                issues.add(Issues.issue(f.name(), f.detail() + "<br><br>Source: " + Issues.code(rr.request().url()), f.remediation(), BG, rr,
                        sev(f.severity()), AuditIssueConfidence.FIRM, rr));
            }
            if (toTable && metadata != null) {
                metadata.add(new Object[]{md.incrementAndGet(), rr.request().url(), String.valueOf(doc.get("issuer")),
                        names.isEmpty() ? "none" : String.join("; ", names)}, bad ? ResultsTable.ORANGE : names.isEmpty() ? null : ResultsTable.YELLOW,
                        "Metadata", rr);
            }
            break; // one document per host is enough
        }
        return issues;
    }

    // ----------------------------------------------------- proxy recorder

    private final class Recorder implements HttpHandler {
        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent r) {
            return RequestToBeSentAction.continueWith(r);
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived resp) {
            if (flows != null && resp.toolSource().isFromTool(ToolType.PROXY)) {
                HttpRequest req = resp.initiatingRequest();
                Map<String, String> p = params(req);
                if (OAuthLogic.isAuthorizationRequest(p)) {
                    String key = req.httpService().host() + p.get("client_id") + p.get("response_type") + p.get("redirect_uri") + p.containsKey("state") + p.containsKey("code_challenge");
                    if (seenFlows.add(key)) {
                        List<String> names = new ArrayList<>();
                        for (OAuthLogic.Finding f : OAuthLogic.analyzeAuthorizationRequest(p)) names.add(f.severity() + ": " + f.name().replace("OAuth ", ""));
                        flows.add(new Object[]{n.incrementAndGet(), p.get("client_id"), p.get("response_type"), p.getOrDefault("redirect_uri", "-"),
                                        names.isEmpty() ? "none" : String.join("; ", names), req.url()},
                                names.stream().anyMatch(s -> s.startsWith("MEDIUM") || s.startsWith("HIGH")) ? ResultsTable.ORANGE : null,
                                "Authorization request", HttpRequestResponse.httpRequestResponse(req, resp));
                    }
                }
            }
            return ResponseReceivedAction.continueWith(resp);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(x -> sel.add(x.requestResponse()));
            List<HttpRequestResponse> auth = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (OAuthLogic.isAuthorizationRequest(params(rr.request()))) auth.add(rr);
            JMenuItem meta = new JMenuItem("OAuth Auditor: audit provider metadata (.well-known)");
            meta.addActionListener(e -> {
                Set<String> origins = new java.util.HashSet<>();
                for (HttpRequestResponse rr : sel) {
                    if (!origins.add(Net.origin(rr.request()))) continue;
                    Workers.run(api, pool, () -> {
                        for (AuditIssue i : auditMetadata(rr, api.http(), true)) {
                            try {
                                api.siteMap().add(i);
                            } catch (Exception ignored) {
                                // Community edition
                            }
                        }
                    });
                }
            });
            if (sel.isEmpty()) return List.of();
            if (auth.isEmpty()) return List.of(meta);
            JMenuItem item = new JMenuItem("OAuth Auditor: test redirect_uri validation");
            item.addActionListener(e -> {
                for (HttpRequestResponse rr : auth) {
                    Workers.run(api, pool, () -> {
                        for (AuditIssue i : testRedirects(rr, api.http(), true)) {
                            try {
                                api.siteMap().add(i);
                            } catch (Exception ignored) {
                                // Community edition
                            }
                        }
                    });
                }
            });
            JMenuItem flow = new JMenuItem("OAuth Auditor: test flow tampering (implicit / hybrid / PKCE downgrade)");
            flow.addActionListener(e -> {
                for (HttpRequestResponse rr : auth) {
                    Workers.run(api, pool, () -> {
                        for (AuditIssue i : testFlow(rr, api.http(), true)) {
                            try {
                                api.siteMap().add(i);
                            } catch (Exception ignored) {
                                // Community edition
                            }
                        }
                    });
                }
            });
            return List.of(item, flow, meta);
        }
    }
}
