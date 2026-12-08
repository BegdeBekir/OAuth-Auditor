<div align="center">

# OAuth-Auditor

**OAuth 2.0 / OpenID Connect flow auditor — passive flow analysis and active redirect_uri bypass testing.**

[![build](https://github.com/BegdeBekir/OAuth-Auditor/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/OAuth-Auditor/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/OAuth-Auditor?label=release&color=orange)](https://github.com/BegdeBekir/OAuth-Auditor/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

OAuth Auditor recognises OAuth 2.0 and OpenID Connect authorization flows in your traffic, records them in a
dedicated table and flags the classic mistakes: missing `state`, missing PKCE, implicit flow, tokens in query strings,
codes leaking through `Referer` — and then actively tests the authorization server's **redirect_uri** validation with ten bypass techniques.
It also audits the provider's published **OpenID / OAuth metadata** for weak settings.

## Features

- **Flow recorder**: every authorization request (`response_type=` + `client_id=`) seen in Proxy is listed with client, response type, PKCE and state.
- **Passive findings**: missing `state` (login CSRF), missing PKCE, PKCE `plain` method, **implicit flow** (`token` / `id_token`), `response_mode=query` for tokens, non-HTTPS `redirect_uri`, missing `nonce` for OIDC.
- **Leak detection**: codes / tokens in `Location` fragments sent to third parties, and **codes or tokens leaked via Referer** to other hosts.
- **redirect_uri bypass tester** (context menu + active scan) with 10 techniques:
  arbitrary host, allowed host as prefix / suffix, userinfo `@` confusion, backslash confusion, subdomain, path traversal, extra path segment, scheme downgrade, localhost.
- A bypass is only reported when the server **redirects to the manipulated URI** (checked by origin), not just when it returns 200.
- **Provider metadata audit** (new in 1.4): fetches `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` (once per host in the active scan, from the context menu, or passively when the document passes through Proxy) and flags `none` as an ID-token algorithm, unsigned client assertions, PKCE limited to `plain` / not advertised, implicit and password grants, open dynamic client registration, `request_uri` without pre-registration and endpoints over plain HTTP. Results go to a *Provider metadata* tab.
- **Flow tampering** (new in 1.2): switches `response_type` to `token` (implicit) and `code token` (hybrid), **removes PKCE** and **downgrades PKCE to `plain`**, and reports every weakened flow the server accepts (`OAuth flow weakness: …`). Runs from the context menu and the active scanner.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

OAUTH Scan runs automatic OAuth 2.0 / OpenID checks. OAuth Auditor adds a manual-testing view and active flow tampering:

- **Flow recorder** listing every authorization request with its weaknesses (state, PKCE, implicit / hybrid flows, nonce).
- **redirect_uri bypass tester** with 10 parser-confusion techniques, judged against a control request.
- **Flow tampering**: response_type switching, PKCE removal and downgrade; leak detection for codes and tokens in Referer and redirects.
- **Provider metadata audit** of the `.well-known` OpenID / OAuth configuration.

## How it works

For the redirect test the original authorization request is replayed with each manipulated `redirect_uri`. The
`Location` header (and meta-refresh / JS redirects in the body) is parsed and compared with the attacker-controlled origin
`oauth-auditor-attacker.example`. Only real redirects to that origin (or the manipulated path) count as accepted.

## Installation

### Prebuilt JAR (recommended)

1. Download **`OAuth-Auditor.jar`** from the [latest release](https://github.com/BegdeBekir/OAuth-Auditor/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **OAuth Auditor** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Proxy a login through the OAuth provider ("Sign in with …").
2. Open the **OAuth Auditor** tab: the flow is recorded and passive issues are shown.
3. Right-click the authorization request (`/authorize?…`) → **OAuth Auditor: test redirect_uri validation**.
4. Accepted variants appear in red in the *redirect_uri tests* table with the request/response pair.
5. Right-click any request to the provider → **OAuth Auditor: audit provider metadata (.well-known)** to review its published configuration.

## Settings

No settings — passive analysis is automatic, active tests run from the context menu or the active scanner.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| OAuth redirect_uri validation bypass: *technique* | High |
| OAuth code or token leaked via Referer | High |
| OAuth code/token sent to an HTTP redirect_uri | High |
| OAuth implicit / hybrid flow returns tokens in the front channel | Medium |
| OAuth token returned in redirect query string / Tokens requested in the query string | Medium |
| OAuth authorization request without state / OAuth state looks predictable | Medium |
| OAuth code flow without PKCE / PKCE uses the plain method | Low |
| OAuth redirect_uri over plain HTTP / OpenID Connect request without nonce | Low |
| OAuth flow weakness: implicit / hybrid flow accepted, PKCE removed or downgraded | Medium–High |
| OAuth provider metadata: `none` ID-token algorithm / unsigned client assertions | High |
| OAuth provider metadata: PKCE only `plain` / endpoints over HTTP | Medium |
| OAuth provider metadata: implicit or password grant, `plain` PKCE allowed, `request_uri` without registration | Low |
| OAuth provider metadata: PKCE not advertised / dynamic client registration enabled | Information |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| OAuth Auditor tab and context-menu actions | ✅ | ✅ |
| Automatic analysis of Proxy traffic (records flows and flags weaknesses) | ✅ | ✅ |
| Passive scan check (flow weaknesses, leaks, provider metadata) | ✅ | — |
| Active scan check (redirect_uri bypasses, flow tampering, provider metadata) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/OAuth-Auditor.jar`.

```bash
git clone https://github.com/BegdeBekir/OAuth-Auditor.git
cd OAuth-Auditor
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/OAuth-Auditor.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.oauthauditor` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/OAuth-Auditor/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/oauthauditor/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| **OAuth-Auditor** (this one) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
