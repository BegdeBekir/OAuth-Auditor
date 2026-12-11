package io.github.begdebekir.burp.scopematrix;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ScopeMatrix — does the API actually enforce the scope, audience, client, issuer and expiry of an OAuth 2.0
 * access token?
 *
 * <p>The tester defines several tokens (the owner's full token, a read-only token, a token for another audience or
 * client, an expired token, a token from another tenant…). For each chosen API request ScopeMatrix first proves the
 * endpoint is usable (the owner token succeeds, no token fails), then replays it with every token and classifies each
 * cell ACCEPTED / REJECTED / UNKNOWN against those two baselines. The result is a token × endpoint matrix; an ACCEPTED
 * cell is flagged automatically when the token's own claims say it must not be accepted there.</p>
 */
public class ScopeMatrixExtension implements BurpExtension {
    static final String NAME = "ScopeMatrix";
    static final String TOKENS_KEY = "sm.tokens";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private final Matrix matrix = new Matrix();
    private DefaultTableModel matrixModel;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();
    private final AtomicInteger endpointsDone = new AtomicInteger();
    private final AtomicBoolean stop = new AtomicBoolean();

    private JTextArea tokens;
    private JTextArea tokenInfo;
    private JTextField apiAudience;
    private JTextField allowedClients;
    private JTextField extraStrip;
    private JTextField readBackPath;
    private JSpinner threshold;
    private JSpinner delayMs;
    private JSpinner clockSkew;
    private JSpinner maxEndpoints;
    private JCheckBox confirmWrites;
    private JCheckBox includeDeletes;
    private JCheckBox historyWrites;
    private JCheckBox inScopeOnly;
    private JCheckBox reportIssues;
    private JLabel stats;

    /** An immutable copy of the settings, taken on the EDT when the user starts a run. */
    record Settings(List<Token> tokens, List<String> apiAud, List<String> clients, List<String> extraStrip,
                    String readBack, double threshold, int delay, long skew, int max, boolean confirmWrites,
                    boolean includeDeletes, boolean historyWrites, boolean inScopeOnly, boolean reportIssues) {
        Token owner() {
            for (Token t : tokens) if (t.owner) return t;
            return null;
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "scopematrix", 2);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            stop.set(true);
            try {
                saveTokens();
                if (table != null) table.saveNow();
            } catch (Throwable t) {
                api.logging().logToError("ScopeMatrix: could not save on unload: " + t, t);
            }
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded - define tokens in the ScopeMatrix tab, then right-click an API request "
                + "and choose \"ScopeMatrix: build token matrix\".");
    }

    // ------------------------------------------------------------------ UI

    private static final String TEMPLATE =
            "# One [name] block per token. Header lines carry the token; @ lines add or override claims.\n"
                    + "# The block marked @owner (or the first block) is the owner's full token used as the baseline.\n"
                    + "# JWT claims (scope/scp, aud, azp/client_id, iss, tid, exp) are decoded automatically.\n"
                    + "# [full]\n# @owner\n# Authorization: Bearer eyJ...\n"
                    + "# [readonly]\n# Authorization: Bearer eyJ...\n"
                    + "# [partner-key]\n# X-Api-Key: 9f3c...\n# @aud partner-api\n# @scope read\n# @expect reject\n";

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        tokens = Ui.area(9, loadTokens(), mono);
        tokenInfo = Ui.area(9, "", mono);
        tokenInfo.setEditable(false);
        apiAudience = new JTextField(Ui.pref(api, "sm.aud", ""), 30);
        apiAudience.setToolTipText("The audience (aud) this API should require. Blank = the owner token's aud.");
        allowedClients = new JTextField(Ui.pref(api, "sm.clients", ""), 30);
        allowedClients.setToolTipText("Optional comma-separated client ids allowed to call this API. Blank = client ids are not judged "
                + "(several front-ends may legitimately share an API).");
        extraStrip = new JTextField(Ui.pref(api, "sm.strip", "Authorization"), 30);
        extraStrip.setToolTipText("Headers removed for the no-token baseline and before each token is applied, in addition to "
                + "the headers your tokens use.");
        readBackPath = new JTextField(Ui.pref(api, "sm.readback", ""), 30);
        readBackPath.setToolTipText("Optional path the write confirmation reads (as the owner). Blank = GET the same path.");
        threshold = new JSpinner(new SpinnerNumberModel(parseDouble(Ui.pref(api, "sm.threshold", "0.85"), 0.85), 0.5, 1.0, 0.05));
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "sm.delay", "0"), 0), 0, 10000, 50));
        clockSkew = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "sm.skew", "60"), 60), 0, 86400, 30));
        maxEndpoints = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "sm.max", "50"), 50), 1, 1000, 10));
        confirmWrites = new JCheckBox("Confirm accepted writes with an owner read-back", Ui.prefBool(api, "sm.confirm", false));
        includeDeletes = new JCheckBox("Allow replaying DELETE requests", Ui.prefBool(api, "sm.del", false));
        historyWrites = new JCheckBox("Include POST/PUT/PATCH from Proxy history", Ui.prefBool(api, "sm.histwrites", false));
        inScopeOnly = new JCheckBox("Only in-scope requests", Ui.prefBool(api, "sm.scope", true));
        reportIssues = new JCheckBox("Report flagged cells as Burp issues", Ui.prefBool(api, "sm.issues", true));
        stats = new JLabel("Endpoints: 0 | Cells: 0 | Flagged: 0");

        JButton parse = Ui.button("Parse tokens", e -> tokenInfo.setText(describeTokens()));
        JButton save = Ui.button("Save settings", e -> { saveSettings(); tokenInfo.setText(describeTokens()); });
        JButton history = Ui.button("Run on Proxy history", e -> runHistory(snapshot()));
        history.setToolTipText("Build the matrix for the in-scope API requests in Proxy history that carry one of the owner token's "
                + "headers (reads only, unless writes are allowed; DELETE never). Capped by 'Max endpoints'.");
        JButton stopBtn = Ui.button("Stop", e -> { stop.set(true); log("stop requested"); });

        JPanel tokPanel = new JPanel(new GridLayout(1, 2, 6, 0));
        tokPanel.add(Ui.titled("Tokens ([name] blocks; @owner marks the full token)", Ui.scroll(tokens)));
        tokPanel.add(Ui.titled("Decoded claims", Ui.scroll(tokenInfo)));

        JPanel right = Ui.stack(
                Ui.field("API audience (blank = owner's aud): ", apiAudience),
                Ui.field("Allowed client ids (optional): ", allowedClients),
                Ui.field("Extra headers to strip: ", extraStrip),
                Ui.field("Write read-back path (optional): ", readBackPath),
                Ui.row(new JLabel("Match threshold:"), threshold, new JLabel("Delay (ms):"), delayMs),
                Ui.row(new JLabel("Clock skew (s):"), clockSkew, new JLabel("Max endpoints:"), maxEndpoints),
                Ui.row(confirmWrites, includeDeletes),
                Ui.row(historyWrites, inScopeOnly),
                Ui.row(reportIssues),
                Ui.row(parse, save, history, stopBtn),
                Ui.row(stats));
        JPanel config = new JPanel(new BorderLayout(8, 0));
        config.add(tokPanel, BorderLayout.CENTER);
        config.add(right, BorderLayout.EAST);

        table = new ResultsTable(api,
                new String[]{"#", "Method", "URL", "Token", "Token claims", "Status", "Match", "Cell", "Flag / reason"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class,
                        String.class, String.class});
        table.persistIn("cells");
        table.setReportTitle("ScopeMatrix - OAuth token enforcement");
        table.setColumnWidths(40, 60, 330, 100, 220, 60, 55, 170, 330);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Cells (evidence)", table);
        tabs.addTab("Matrix", buildMatrixPanel());

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("ScopeMatrix - is the OAuth token's scope / audience / client / expiry enforced?",
                "Replays API requests with each token and builds a token &times; endpoint matrix. "
                        + "<b>ACCEPTED [flag]</b> = accepted although the token's own claims say it must not be "
                        + "(expired, another audience/client/issuer, read-only scope on a write)."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, tabs);
        split.setResizeWeight(0.3);
        JPanel root = new JPanel(new BorderLayout());
        root.add(split, BorderLayout.CENTER);
        tokenInfo.setText(describeTokens());
        // rows restored from the project are added through invokeLater; rebuild the matrix after them
        SwingUtilities.invokeLater(this::rebuildMatrixFromRows);
        return root;
    }

    private JComponent buildMatrixPanel() {
        matrixModel = new DefaultTableModel() {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable mt = new JTable(matrixModel);
        mt.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        DefaultTableCellRenderer r = new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object v, boolean sel, boolean focus, int row, int col) {
                putClientProperty("html.disable", Boolean.TRUE);   // cell text includes URLs from traffic
                Component c = super.getTableCellRendererComponent(t, v, sel, focus, row, col);
                if (!sel) {
                    String s = v == null ? "" : v.toString();
                    String cls = col == 0 ? "" : Matrix.cssClass(s);
                    c.setBackground(switch (cls) {
                        case "a" -> blend(t.getBackground(), ResultsTable.RED);
                        case "r" -> blend(t.getBackground(), ResultsTable.GREEN);
                        case "u" -> blend(t.getBackground(), ResultsTable.YELLOW);
                        default -> t.getBackground();
                    });
                }
                return c;
            }
        };
        mt.setDefaultRenderer(Object.class, r);
        JButton export = Ui.button("Export matrix...", e -> chooseMatrixExport(mt));
        export.setToolTipText("CSV, Markdown (.md) or HTML (.html), chosen by the file name.");
        JButton clear = Ui.button("Clear matrix", e -> { matrix.clear(); refreshMatrix(); });
        JPanel p = new JPanel(new BorderLayout());
        p.add(Ui.row(export, clear, new JLabel("Rows = endpoints, columns = tokens. Evidence is in the Cells tab.")), BorderLayout.NORTH);
        p.add(new JScrollPane(mt), BorderLayout.CENTER);
        return p;
    }

    private static Color blend(Color base, Color overlay) {
        float a = overlay.getAlpha() / 255f;
        return new Color(
                Math.round(base.getRed() * (1 - a) + overlay.getRed() * a),
                Math.round(base.getGreen() * (1 - a) + overlay.getGreen() * a),
                Math.round(base.getBlue() * (1 - a) + overlay.getBlue() * a));
    }

    private void refreshMatrix() {
        Ui.later(() -> {
            if (matrixModel == null) return;
            List<String[]> g = matrix.grid();
            Object[][] data = new Object[g.size() - 1][];
            for (int i = 1; i < g.size(); i++) data[i - 1] = g.get(i);
            matrixModel.setDataVector(data, g.get(0));
        });
    }

    /** Rebuild the matrix from the cell rows (after a project reload). */
    void rebuildMatrixFromRows() {
        if (table == null) return;
        for (ResultsTable.Row r : table.rows()) {
            Object m = r.value(1), u = r.value(2), t = r.value(3), c = r.value(7);
            if (m == null || u == null || t == null || c == null) continue;
            matrix.put(Judge.endpointKey(m.toString(), u.toString()), t.toString(), c.toString());
        }
        refreshMatrix();
    }

    private void chooseMatrixExport(Component from) {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("scopematrix.html"));
        if (fc.showSaveDialog(Ui.parent(api, from)) != JFileChooser.APPROVE_OPTION) return;
        try {
            exportMatrix(fc.getSelectedFile());
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(Ui.parent(api, from), "Export failed: " + ex.getMessage());
        }
    }

    /** Write the matrix as CSV, Markdown or HTML depending on the file extension. */
    void exportMatrix(File f) throws java.io.IOException {
        String n = f.getName().toLowerCase(Locale.ROOT);
        String title = "ScopeMatrix - OAuth token enforcement matrix";
        String out = n.endsWith(".csv") ? matrix.toCsv() : n.endsWith(".md") ? matrix.toMarkdown(title) : matrix.toHtml(title);
        Files.writeString(f.toPath(), out, StandardCharsets.UTF_8);
    }

    String matrixCsv() {
        return matrix.toCsv();
    }

    String describeTokens() {
        List<Token> ts = Token.parse(tokens.getText());
        if (ts.isEmpty()) return "No tokens defined yet.";
        long now = System.currentTimeMillis() / 1000;
        StringBuilder sb = new StringBuilder();
        for (Token t : ts) sb.append(t.describe(now)).append('\n');
        if (ts.size() < 2) sb.append("Define at least one more token to compare with the owner token.\n");
        return sb.toString();
    }

    // ------------------------------------------------------------------ settings

    /** Tokens are project data (they are secrets of this engagement): kept in the project file, not in global preferences. */
    private String loadTokens() {
        try {
            var d = api.persistence().extensionData();
            String v = d == null ? null : d.getString(TOKENS_KEY);
            return v == null || v.isBlank() ? TEMPLATE : v;
        } catch (Throwable t) {
            return TEMPLATE;
        }
    }

    private void saveTokens() {
        if (tokens == null) return;
        String text = tokens.getText();
        try {
            var d = api.persistence().extensionData();
            if (d != null) d.setString(TOKENS_KEY, text);
        } catch (Throwable t) {
            // temporary project without extension data: nothing to save into
        }
    }

    private void saveSettings() {
        saveTokens();
        Ui.savePref(api, "sm.aud", apiAudience.getText());
        Ui.savePref(api, "sm.clients", allowedClients.getText());
        Ui.savePref(api, "sm.strip", extraStrip.getText());
        Ui.savePref(api, "sm.readback", readBackPath.getText());
        Ui.savePref(api, "sm.threshold", String.valueOf(threshold.getValue()));
        Ui.savePref(api, "sm.delay", String.valueOf(delayMs.getValue()));
        Ui.savePref(api, "sm.skew", String.valueOf(clockSkew.getValue()));
        Ui.savePref(api, "sm.max", String.valueOf(maxEndpoints.getValue()));
        Ui.savePrefBool(api, "sm.confirm", confirmWrites.isSelected());
        Ui.savePrefBool(api, "sm.del", includeDeletes.isSelected());
        Ui.savePrefBool(api, "sm.histwrites", historyWrites.isSelected());
        Ui.savePrefBool(api, "sm.scope", inScopeOnly.isSelected());
        Ui.savePrefBool(api, "sm.issues", reportIssues.isSelected());
    }

    /** Must be called on the EDT. */
    Settings snapshot() {
        return new Settings(Token.parse(tokens.getText()), list(apiAudience.getText()), list(allowedClients.getText()),
                list(extraStrip.getText()), readBackPath.getText().trim(), ((Number) threshold.getValue()).doubleValue(),
                ((Number) delayMs.getValue()).intValue(), ((Number) clockSkew.getValue()).longValue(),
                ((Number) maxEndpoints.getValue()).intValue(), confirmWrites.isSelected(), includeDeletes.isSelected(),
                historyWrites.isSelected(), inScopeOnly.isSelected(), reportIssues.isSelected());
    }

    static List<String> list(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        for (String p : s.split("[,\\s]+")) if (!p.isBlank()) out.add(p.trim());
        return out;
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    private static double parseDouble(String s, double def) {
        try { return Double.parseDouble(s.trim()); } catch (RuntimeException e) { return def; }
    }

    // ------------------------------------------------------------------ engine

    private boolean ready(Settings s) {
        if (s.tokens().size() < 2 || s.owner() == null) {
            log("define at least two tokens (the owner's full token and one to test) in the ScopeMatrix tab.");
            return false;
        }
        for (Token t : s.tokens()) if (t.headers.isEmpty()) log("token [" + t.name + "] has no header line - it will be sent without credentials.");
        return true;
    }

    private void pause(Settings s) {
        if (s.delay() > 0) Workers.sleep(s.delay());
    }

    private HttpRequestResponse send(Settings s, HttpRequest r) {
        HttpRequestResponse rr = Net.send(api, r);
        pause(s);
        return rr;
    }

    static Judge.Resp resp(HttpRequestResponse rr) {
        if (!Net.ok(rr)) return new Judge.Resp(-1, "", null, null);
        var r = rr.response();
        return new Judge.Resp(r.statusCode(), r.bodyToString(), r.headerValue("WWW-Authenticate"), r.headerValue("Location"));
    }

    /** Build the matrix row for one API request. Runs on the worker pool. */
    void test(Settings s, HttpRequest req) {
        try {
            if (stop.get()) return;
            String method = req.method().toUpperCase(Locale.ROOT);
            String endpoint = Judge.endpointKey(method, req.url());
            Token owner = s.owner();
            if (s.inScopeOnly() && !inScope(req.url())) {
                skipped(req, owner, "SKIPPED", "out of Burp scope (untick 'Only in-scope requests' to override)");
                return;
            }
            if (method.equals("DELETE") && !s.includeDeletes()) {
                skipped(req, owner, "SKIPPED", "DELETE is not replayed unless 'Allow replaying DELETE requests' is ticked");
                return;
            }
            Set<String> names = new LinkedHashSet<>(Token.headerNames(s.tokens()));
            names.addAll(s.extraStrip());
            long now = System.currentTimeMillis() / 1000;

            HttpRequestResponse ownerRr = send(s, owner.apply(req, names));
            HttpRequestResponse noneRr = send(s, Token.strip(req, names));
            Judge.Resp o = resp(ownerRr), n = resp(noneRr);
            String unusable = Judge.baseline(o, n, s.threshold());
            endpointsDone.incrementAndGet();
            if (unusable != null) {
                LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
                m.put("Owner token: " + owner.name, ownerRr);
                m.put("No token", noneRr);
                addRow(req, owner.name, owner.summary(now), ownerRr, "-", "UNUSABLE", unusable, ResultsTable.YELLOW, m);
                matrix.put(endpoint, owner.name, "UNUSABLE");
                refreshMatrix();
                log("endpoint not usable: " + endpoint + " - " + unusable);
                return;
            }
            LinkedHashMap<String, HttpRequestResponse> base = new LinkedHashMap<>();
            base.put("Owner token: " + owner.name, ownerRr);
            base.put("No token", noneRr);
            addRow(req, owner.name, owner.summary(now), ownerRr, "100%", "ACCEPTED (baseline)", "owner / full token", null, base);
            matrix.put(endpoint, owner.name, "ACCEPTED (baseline)");
            Judge.Decision nd = Judge.classify(o, n, n, s.threshold());
            addRow(req, Matrix.NO_TOKEN, "-", noneRr, pct(nd.score()), nd.cell() + " (baseline)", nd.reason(), null, base);
            matrix.put(endpoint, Matrix.NO_TOKEN, nd.cell() + " (baseline)");
            refreshMatrix();

            List<String> resourceAud = s.apiAud().isEmpty() ? owner.aud : s.apiAud();
            boolean write = Judge.isWrite(method);
            for (Token t : s.tokens()) {
                if (t.owner) continue;
                if (stop.get()) { log("stopped"); return; }
                HttpRequestResponse before = null, after = null;
                HttpRequest readBack = write && s.confirmWrites() ? readBack(req, s.readBack(), owner, names) : null;
                if (readBack != null) before = send(s, readBack);
                HttpRequestResponse rr = send(s, t.apply(req, names));
                Judge.Decision d = Judge.classify(o, n, resp(rr), s.threshold());
                List<Judge.Flag> flags = d.cell() == Judge.Cell.ACCEPTED
                        ? Judge.flags(t, owner, resourceAud, s.clients(), method, now, s.skew()) : List.of();
                String confirm = "";
                if (readBack != null && d.cell() == Judge.Cell.ACCEPTED) {
                    after = send(s, readBack);
                    boolean changed = Net.ok(before) && Net.ok(after) && Judge.success(Net.status(after))
                            && !Net.body(before).equals(Net.body(after));
                    confirm = changed ? " - write confirmed by read-back" : " - read-back unchanged";
                }
                String cell = d.cell().name();
                if (!flags.isEmpty()) {
                    List<String> fs = new ArrayList<>();
                    for (Judge.Flag f : flags) fs.add(f.shortName());
                    cell += " [" + String.join(", ", fs) + "]";
                }
                String reason;
                if (flags.isEmpty()) reason = d.reason() + confirm;
                else {
                    List<String> ls = new ArrayList<>();
                    for (Judge.Flag f : flags) ls.add(f.label);
                    reason = String.join("; ", ls) + " - " + d.reason() + confirm;
                }
                LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>(base);
                m.put("Token: " + t.name, rr);
                if (before != null) m.put("Owner read-back before", before);
                if (after != null) m.put("Owner read-back after", after);
                Color color = !flags.isEmpty() ? ResultsTable.RED : d.cell() == Judge.Cell.UNKNOWN ? ResultsTable.YELLOW : null;
                addRow(req, t.name, t.summary(now), rr, pct(d.score()), cell, reason, color, m);
                matrix.put(endpoint, t.name, cell);
                refreshMatrix();
                if (!flags.isEmpty()) {
                    findings.incrementAndGet();
                    if (s.reportIssues()) for (Judge.Flag f : flags) report(req, t, owner, f, d, confirm.contains("confirmed"), ownerRr, noneRr, rr, after, now);
                }
            }
        } catch (Throwable t) {
            log("error testing " + req.url() + ": " + t);
            api.logging().logToError(sw(t));
        } finally {
            updateStats();
        }
    }

    private boolean inScope(String url) {
        try {
            return api.scope().isInScope(url);
        } catch (Throwable t) {
            return true;
        }
    }

    /** The owner's GET used to confirm that an accepted write changed something. */
    static HttpRequest readBack(HttpRequest write, String override, Token owner, Set<String> names) {
        String path = override == null || override.isBlank() ? write.path() : override.trim();
        if (path.startsWith("http://") || path.startsWith("https://")) {
            int slash = path.indexOf('/', path.indexOf("://") + 3);
            path = slash < 0 ? "/" : path.substring(slash);
        }
        HttpRequest r = write.withMethod("GET").withPath(path).withBody("");
        r = Net.removeHeaderAll(r, "Content-Type");
        r = Net.removeHeaderAll(r, "Content-Length");
        return owner.apply(r, names);
    }

    private void skipped(HttpRequest req, Token owner, String cell, String reason) {
        addRow(req, owner == null ? "-" : owner.name, "-", null, "-", cell, reason, null, new LinkedHashMap<>());
        log(cell.toLowerCase(Locale.ROOT) + " " + req.method() + " " + req.url() + " - " + reason);
    }

    private static String pct(double score) {
        return Math.round(score * 100) + "%";
    }

    private void addRow(HttpRequest req, String token, String claims, HttpRequestResponse rr, String match, String cell,
                        String reason, Color color, LinkedHashMap<String, HttpRequestResponse> msgs) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        for (var e : msgs.entrySet()) if (e.getValue() != null) m.put(e.getKey(), e.getValue());
        table.add(new Object[]{counter.incrementAndGet(), req.method(), req.url(), token, claims,
                rr == null ? "-" : String.valueOf(Net.status(rr)), match, cell, reason}, color, m);
    }

    private void updateStats() {
        Ui.later(() -> stats.setText("Endpoints: " + endpointsDone.get() + " | Cells: " + counter.get() + " | Flagged: " + findings.get()));
    }

    private void report(HttpRequest req, Token t, Token owner, Judge.Flag f, Judge.Decision d, boolean confirmed,
                        HttpRequestResponse ownerRr, HttpRequestResponse noneRr, HttpRequestResponse rr,
                        HttpRequestResponse after, long now) {
        String why = switch (f) {
            case EXPIRED -> "The token's <b>exp</b> claim is in the past (" + Text.html(String.valueOf(java.time.Instant.ofEpochSecond(t.exp == null ? 0 : t.exp)))
                    + "), yet the API served the request.";
            case OTHER_AUDIENCE -> "The token's audience <b>" + Text.html(String.join(", ", t.aud)) + "</b> does not include this API's audience"
                    + ", yet the API served the request. A token issued for another resource server can be replayed here.";
            case OTHER_CLIENT -> "The token was issued to client <b>" + Text.html(t.client) + "</b>, which is not in the allowed client list, "
                    + "yet the API served the request.";
            case OTHER_ISSUER -> "The token comes from another issuer / tenant (<b>" + Text.html(t.iss == null ? "" : t.iss)
                    + (t.tenant == null ? "" : " / " + Text.html(t.tenant)) + "</b>) than the owner token, yet the API served the request.";
            case READONLY_WRITE -> "The token's scope is read-only (<b>" + Text.html(String.join(" ", t.scopes)) + "</b>), yet the API "
                    + "accepted the state-changing <b>" + Text.html(req.method()) + "</b> request"
                    + (confirmed ? " and an owner read-back confirmed the change." : ".");
            case EXPECTED_REJECT -> "The tester marked this token <b>@expect reject</b>, yet the API served the request.";
        };
        String detail = "ScopeMatrix replayed <b>" + Text.html(req.method() + " " + req.url()) + "</b> with several OAuth access tokens. "
                + "Baselines: the owner token <b>" + Text.html(owner.name) + "</b> got status " + Net.status(ownerRr)
                + ", the request without a token got status " + Net.status(noneRr) + ".<br><br>"
                + "The token <b>" + Text.html(t.name) + "</b> (" + Text.html(t.summary(now)) + ") got status " + Net.status(rr)
                + " and a response " + pct(d.score()) + " similar to the owner's: <b>ACCEPTED</b> (" + Text.html(d.reason()) + ").<br><br>"
                + why + "<br><br>Evidence: owner-token request, no-token request, and the request with this token"
                + (after != null ? ", plus the owner read-back after the write" : "") + ".";
        try {
            api.siteMap().add(Issues.issue(
                    f.issueName + " (ScopeMatrix)",
                    detail,
                    "Validate every access token on the resource server for every request: signature, issuer, <b>exp</b>/<b>nbf</b>, "
                            + "that <b>aud</b> names this API, that the client is allowed, and that the token's <b>scope</b> grants "
                            + "the specific operation (e.g. a write scope for POST/PUT/PATCH/DELETE). Deny by default.",
                    "OAuth 2.0 access tokens carry their limits as claims. If the API only checks that a token is present or "
                            + "well-formed, a narrowly scoped, expired, or foreign token works like a full one: a read-only "
                            + "integration can modify data, a token stolen from another service can be replayed here, and "
                            + "revocation by expiry has no effect.",
                    rr == null ? ownerRr : rr,
                    f.high ? AuditIssueSeverity.HIGH : AuditIssueSeverity.MEDIUM,
                    confirmed ? AuditIssueConfidence.CERTAIN : AuditIssueConfidence.FIRM,
                    ownerRr, noneRr, rr, after));
        } catch (Exception e) {
            // Community edition: issues are unavailable; the table still shows the result.
        }
    }

    // ------------------------------------------------------------------ Proxy history batch

    /** Build the matrix for in-scope, token-carrying API requests from Proxy history (explicit button only). */
    void runHistory(Settings s) {
        if (!ready(s)) return;
        stop.set(false);
        Workers.run(api, pool, () -> {
            try {
                Token owner = s.owner();
                Set<String> ownerHeaders = new LinkedHashSet<>();
                for (String[] h : owner.headers) ownerHeaders.add(h[0]);
                if (ownerHeaders.isEmpty()) ownerHeaders.addAll(s.extraStrip());
                Set<String> keys = new LinkedHashSet<>();
                List<ProxyHttpRequestResponse> picked = api.proxy().history(p -> {
                    if (keys.size() >= s.max()) return false;
                    HttpRequest r = p.finalRequest();
                    if (r == null || !p.hasResponse() || p.response() == null) return false;
                    boolean carries = false;
                    for (String h : ownerHeaders) if (r.hasHeader(h)) { carries = true; break; }
                    if (!Judge.historyCandidate(r.method(), r.pathWithoutQuery(), p.response().statusCode(), carries, s.historyWrites())) return false;
                    if (s.inScopeOnly() && !inScope(r.url())) return false;
                    return keys.add(Judge.endpointKey(r.method(), r.url()));
                });
                List<HttpRequest> reqs = new ArrayList<>();
                for (ProxyHttpRequestResponse p : picked) reqs.add(p.finalRequest());
                picked = null;  // do not hold history entries longer than needed
                log("Proxy history: " + reqs.size() + " endpoint(s) selected (cap " + s.max() + ")");
                for (HttpRequest r : reqs) {
                    if (stop.get()) break;
                    test(s, r);
                }
            } catch (Throwable t) {
                api.logging().logToError("ScopeMatrix: history run failed: " + sw(t));
            }
        });
    }

    // ------------------------------------------------------------------ helpers

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String sw(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            sel.removeIf(rr -> rr == null || rr.request() == null);
            if (sel.isEmpty()) return List.of();
            JMenuItem run = new JMenuItem("ScopeMatrix: build token matrix (" + sel.size() + ")");
            run.addActionListener(e -> {
                Settings s = snapshot();
                saveSettings();
                if (!ready(s)) return;
                stop.set(false);
                tokenInfo.setText(describeTokens());
                for (HttpRequestResponse rr : sel) {
                    HttpRequest r = rr.request();
                    Workers.run(api, pool, () -> test(s, r));
                }
            });
            JMenuItem imp = new JMenuItem("ScopeMatrix: import token from this request");
            HttpRequest first = sel.get(0).request();
            String header = null;
            for (String h : list("Authorization " + extraStrip.getText())) if (first.hasHeader(h)) { header = h; break; }
            imp.setEnabled(sel.size() == 1 && header != null);
            String hdr = header;
            imp.addActionListener(e -> {
                int n = Token.parse(tokens.getText()).size() + 1;
                String add = "\n[token" + n + "]\n" + hdr + ": " + first.headerValue(hdr) + "\n";
                tokens.append(add);
                saveTokens();
                tokenInfo.setText(describeTokens());
                log("imported the " + hdr + " header as [token" + n + "] - rename it and mark the owner token with @owner.");
            });
            return List.of(run, imp);
        }
    }
}
