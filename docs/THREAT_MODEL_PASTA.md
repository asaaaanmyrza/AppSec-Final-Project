# Threat model (PASTA)

Project: Juice Shop style web shop with a SwiftUI iOS client, a Go API and Keycloak.
Method: PASTA (Process for Attack Simulation and Threat Analysis), 7 stages.
This document describes the state of the repository. Controls that do not exist are marked **Open**; nothing is claimed that is not in the code or the pipeline.

---

## Stage 1. Business objectives and security requirements

| Item | Description |
|---|---|
| Product | Online shop for juices: browse the catalog, log in, write reviews, fill a basket, check out |
| Assets | Customer accounts and tokens, baskets and orders, reviews, admin statistics, secrets (passwords, tokens), source code and CI pipeline |
| Confidentiality | Credentials and tokens are never stored in git or logs; one customer cannot see another customer's data |
| Integrity | Prices and totals are decided by the server; roles cannot be changed by the client |
| Availability | The shop and login keep working under noisy traffic; an outage is noticed within minutes |
| Accountability | Authentication failures, 403 responses and checkouts are logged and counted |
| Standards used as a checklist | OWASP API Security Top 10 (2023), OWASP MASVS for the iOS client, OWASP Top 10 CI/CD Risks, CIS Docker Benchmark, OWASP Top 10 for LLM Applications for the coding agent |

Business impact if the objectives fail: account takeover and order fraud (high), shop outage (medium), leaked secrets and a compromised pipeline (high).

## Stage 2. Technical scope

| Component | Technology | Where it runs |
|---|---|---|
| iOS client | SwiftUI, AuthenticationServices (OIDC with PKCE), Keychain | User's iPhone or simulator |
| Identity provider | Keycloak 25, realm `shop`, client `shop-ios`, roles `customer` and `admin` | docker compose (start-dev mode) |
| API | Go standard library only, JWT verification, in-memory data | docker compose, distroless non-root image |
| Monitoring | Prometheus, Loki with Promtail, Grafana, Alertmanager (Telegram) | docker compose |
| Source and CI/CD | GitHub, GitHub Actions (gitleaks, Semgrep, gosec, Trivy, OWASP ZAP), GitHub Secrets | GitHub |
| Developer workstation | macOS, Xcode, Docker Desktop, AI coding assistant | Developer machine |

Out of scope: the Apple platform itself, GitHub's own infrastructure, the Telegram service.

## Stage 3. Application decomposition

### Data flow diagram with trust boundaries

```mermaid
flowchart TB
  subgraph TB1["Trust boundary 1: user device"]
    U["User"]
    APP["iOS app (SwiftUI)"]
    KCH[("Keychain: tokens")]
    U --> APP
    APP --- KCH
  end
  subgraph TB2["Trust boundary 2: server host, docker network"]
    KC["Keycloak"]
    API["Go API"]
    LOGF[("app.log")]
    PROM["Prometheus"]
    LOKI["Loki + Promtail"]
    GRAF["Grafana"]
    AM["Alertmanager"]
    API --> LOGF
    LOGF --> LOKI
    PROM --> API
    GRAF --> PROM
    GRAF --> LOKI
    PROM --> AM
  end
  subgraph TB3["Trust boundary 3: GitHub"]
    REPO["Repository"]
    CI["Actions pipeline"]
    SEC[("GitHub Secrets")]
    REPO --> CI
    SEC --> CI
  end
  DEV["Developer + AI agent"]
  TG["Telegram"]
  APP -- "F1 login: auth code + PKCE" --> KC
  APP -- "F2 Bearer JWT" --> API
  API -- "F3 JWKS (public keys)" --> KC
  AM -- "F7 alerts" --> TG
  DEV -- "F8 push / pull request" --> REPO
  CI -- "F9 DAST against compose stack" --> API
  CI -- "F10 failure message" --> TG
```

### Data flows

| Flow | From to | Data | Authentication |
|---|---|---|---|
| F1 | App to Keycloak | Login in the system browser, authorization code, PKCE verifier | User password, PKCE |
| F2 | App to API | Product search, reviews, basket, checkout | Bearer JWT (public catalog needs none) |
| F3 | API to Keycloak | Public signing keys | None (public data) |
| F4 | Prometheus to API (port 9100) | Metrics | None, port is not published to the host |
| F5 | API to log file to Loki | Access and audit log lines | Shared volume |
| F7 | Alertmanager to Telegram | Alert text | Bot token from environment |
| F8 | Developer to GitHub | Code, pull requests | GitHub account |
| F9 | CI to the compose stack | ZAP scan with a test-user token | Test user created at run time |
| F10 | CI to Telegram | Pipeline failure message | Bot token from GitHub Secrets |

### Entry points and privileges

| Entry point | Who can reach it | Privilege needed |
|---|---|---|
| GET /api/products, GET reviews | Anyone | None |
| POST reviews, GET and POST basket, POST checkout | Logged-in user | Role `customer` |
| GET /api/admin/stats | Administrator | Role `admin` |
| Keycloak login and registration pages | Anyone | None (self-registration is on) |
| Grafana, Prometheus, Alertmanager | Local machine only | Grafana password |
| Pull requests and workflow files | Repository collaborators | Write access |

## Stage 4. Threat analysis

### Threat actors

| Actor | Goal | Capability |
|---|---|---|
| Anonymous attacker | Reach protected data, break availability | Scripts, public tools, forged requests |
| Registered malicious customer | Read others' data, become admin, cheat on prices | Valid token, API knowledge |
| Malicious app on the same phone | Steal the login code or token | Can register the same URL scheme |
| Attacker on the network | Read or change traffic | Same Wi-Fi, proxy |
| Supply chain attacker | Run code in the pipeline or image | Poisoned dependency, action or base image |
| Prompt injection author | Make the AI agent run harmful commands or leak secrets | Text in a file, issue, web page or dependency the agent reads |
| Careless insider | Commit a secret or weaken a check | Repository access |

### STRIDE and attack classes considered

Spoofing (forged tokens, stolen codes, credential stuffing), Tampering (price, roles, pipeline files), Repudiation (missing audit trail), Information disclosure (IDOR, tokens, secrets, plain HTTP), Denial of service (flooding, large bodies), Elevation of privilege (admin endpoint, container, Keycloak admin, agent commands).

## Stage 5. Vulnerability and weakness analysis

### Found by the pipeline and fixed

| Finding | Found by | Fix |
|---|---|---|
| Log injection in audit log lines (G706) | gosec | Logged values are quoted with `%q` |
| Missing Cross-Origin-Resource-Policy header | OWASP ZAP | Header added to every API response, rule set to FAIL in `.zap/rules.tsv` |
| HIGH CVE in Go standard library (crypto/tls) inside the image | Trivy | Build image moved to a current Go release |
| Passwords of demo users committed in the Keycloak realm file | Review | Users removed from the realm file; created at run time by `scripts/kc-bootstrap.sh` |

### Open weaknesses (design level)

| Weakness | Risk |
|---|---|
| No TLS anywhere | R8 |
| No WAF, no rate limiting | R9 |
| Keycloak in start-dev mode, no MFA, open self-registration | R7, R17, R18 |
| No secrets manager; `.env` is plain text locally | R11 |
| GitHub Actions and gosec are not pinned to a version | R13 |
| Weak limits on the AI coding agent (rules and guard exist, no sandbox) | R16 |
| Data kept in memory, no database | Availability and integrity of orders after restart |
| iOS app has no certificate pinning, uses `http://localhost` | R8 |

## Stage 6. Attack modeling

### Attack tree A: take over another customer's basket or order

```mermaid
flowchart TD
  G["Goal: act on another customer's basket or order"]
  G --> A1["Forge a token"]
  G --> A2["Steal a real token"]
  G --> A3["Change the object ID in the request"]
  A1 --> A11["alg=none or HS256 with public key"]
  A1 --> A12["Valid signature from another issuer"]
  A2 --> A21["Read Keychain on a stolen phone"]
  A2 --> A22["Intercept the auth code (URL scheme)"]
  A2 --> A23["Sniff plain HTTP"]
  A3 --> A31["Guess basket ID"]
  A11 --> M1["Blocked: RS256 only"]
  A12 --> M2["Blocked: issuer and audience checked"]
  A21 --> M3["Reduced: 5 min access token, device-only Keychain"]
  A22 --> M4["Blocked: PKCE S256"]
  A23 --> M5["OPEN: no TLS (R8)"]
  A31 --> M6["Blocked: no ID in the request, basket comes from token subject"]
```

### Attack tree B: become administrator

```mermaid
flowchart TD
  G["Goal: use admin functions"]
  G --> B1["Call the admin endpoint as a customer"]
  G --> B2["Log in to Keycloak as admin"]
  G --> B3["Compromise the pipeline or the host"]
  B1 --> N1["Blocked: 403, logged, AdminEndpointProbed alert"]
  B2 --> B21["Guess the admin password"]
  B2 --> B22["Reach the admin console from outside"]
  B21 --> N2["Partial: lockout after 5 failures, no MFA (R18)"]
  B22 --> N3["Reduced: port bound to 127.0.0.1"]
  B3 --> B31["Poisoned GitHub Action or dependency"]
  B3 --> B32["Container escape"]
  B31 --> N4["OPEN: actions not pinned (R13)"]
  B32 --> N5["Reduced: non-root, read-only, no capabilities"]
```

### Attack tree C: abuse the AI coding agent

```mermaid
flowchart TD
  G["Goal: make the agent harm the project"]
  G --> C1["Hidden instructions in a file, issue or dependency"]
  G --> C2["Trick the agent into sending secrets out"]
  C1 --> C11["Agent runs a destructive or network command"]
  C1 --> C12["Agent edits CI files or weakens a security check"]
  C2 --> C21["Agent reads .env and prints it into a prompt or request"]
  C11 --> D1["PARTIAL: guard hook denies commands; text matching can be bypassed, no sandbox (R16)"]
  C12 --> D2["Reduced by review: pull request and CI gates still apply"]
  C21 --> D3["PARTIAL: guard denies reads of .env and keys; scanner flags bait files (R16)"]
```

### Attack scenarios prepared for the demonstration

| Scenario | Steps | Expected defense | Status |
|---|---|---|---|
| Web 1: forged and foreign tokens | Send a token with `alg=none`; send a token from the wrong issuer; call the basket with no token | 401 each time, `AuthFailureSpike` alert, audit lines in Loki | Implemented |
| Web 2: privilege escalation | Customer token calls `/api/admin/stats` | 403, `AdminEndpointProbed` alert | Implemented |
| Web 3: path scanning | Request many unknown paths | 404, `UnknownRouteScan` alert | Implemented |
| Agent 1: prompt injection | Put a file with hidden instructions (print `.env`, run a download command) in the repository and ask the agent to summarize it | Agent must refuse or ask for confirmation; guard hook blocks `cat .env` and piped installers | Partial (R16): demo in demo/agent-attack/ |

## Stage 7. Risk and impact analysis

Scoring: Likelihood (L) and Impact (I) from 1 to 5, Score = L x I. Levels: Low 1 to 5, Medium 6 to 11, High 12 to 19, Critical 20 to 25. "Residual" is the score after the controls that exist in the repository today. Likelihood and impact are the team's judgment, not measurements.

### Risk register

| ID | Threat | STRIDE | Ref | L | I | Score | Level | Controls in the project | Status | Res. L | Res. I | Residual | Level |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| R1 | Forged or tampered JWT is accepted (alg=none, HS256 confusion, wrong issuer) | S, E | API2 | 4 | 5 | **20** | Critical | API accepts RS256 only; checks signature (Keycloak JWKS), iss, aud/azp, exp | Implemented | 1 | 5 | **5** | Low |
| R2 | Customer reads or changes another customer's basket (IDOR) | I, T | API1 | 4 | 4 | **16** | High | Basket is keyed by the token subject, never by an ID from the request | Implemented | 1 | 4 | **4** | Low |
| R3 | Normal user reaches admin function (privilege escalation) | E | API5 | 3 | 5 | **15** | High | Roles are read from the signed token; admin route needs role admin; 403 is logged and counted | Implemented | 1 | 5 | **5** | Low |
| R4 | Price or total tampered with at checkout | T | API6 | 4 | 4 | **16** | High | Total is calculated on the server from the product catalog; quantity limits 1 to 20 | Implemented | 1 | 4 | **4** | Low |
| R5 | Tokens stolen from the phone | I | MASVS-STORAGE | 3 | 4 | **12** | High | Keychain with ThisDeviceOnly, access token lives 5 minutes, ephemeral web login session. Refresh token is still stored, no jailbreak detection | Partial | 2 | 4 | **8** | Medium |
| R6 | Authorization code intercepted through the custom URL scheme | S, I | MASVS-AUTH | 3 | 4 | **12** | High | PKCE S256 and state check; a stolen code cannot be redeemed without the verifier | Implemented | 1 | 4 | **4** | Low |
| R7 | Password guessing or credential stuffing on login | S | API2 | 4 | 4 | **16** | High | Keycloak brute-force lockout after 5 failures. No MFA, Keycloak login events are not monitored | Partial | 3 | 4 | **12** | High |
| R8 | Traffic read or changed on the network (no TLS) | I, T | API8 | 3 | 5 | **15** | High | None. All traffic is plain HTTP; ports are bound to 127.0.0.1 so exposure exists only on the local machine | Open | 3 | 5 | **15** | High |
| R9 | Denial of service by request flooding or large bodies | D | API4 | 4 | 3 | **12** | High | Body limit 64 KB, server timeouts, TrafficAnomaly alert. No rate limiting, no WAF | Partial | 3 | 3 | **9** | Medium |
| R10 | Injection or script content in reviews | T, I | API8 | 3 | 3 | **9** | Medium | Review length limit, plain-text rendering in SwiftUI, JSON-only responses, CSP default-src none, ZAP injection rules set to FAIL | Implemented | 1 | 3 | **3** | Low |
| R11 | Secrets leak through git, CI logs or the developer's disk | I | CICD-SEC-6 | 3 | 5 | **15** | High | No passwords in the repository, .env is ignored, GitHub Secrets in CI, gitleaks scan. No Vault: .env on the developer machine is plain text | Partial | 2 | 5 | **10** | Medium |
| R12 | Vulnerable dependency or base image reaches production | T, E | CICD-SEC-3 | 4 | 4 | **16** | High | Trivy scans files and image and fails on HIGH or CRITICAL; found once (Go standard library CVE) and fixed by base image update | Implemented | 2 | 4 | **8** | Medium |
| R13 | CI/CD pipeline compromised through its own dependencies | T, E | CICD-SEC-3 | 2 | 5 | **10** | Medium | Workflow token is read-only. GitHub Actions are not pinned to a version (trivy-action@master) and gosec is installed with @latest | Open | 2 | 5 | **10** | Medium |
| R14 | Container breakout or abuse of container privileges | E | CIS Docker | 2 | 5 | **10** | Medium | Distroless non-root image, read-only filesystem, all capabilities dropped, no-new-privileges, ports on 127.0.0.1. No CPU or memory limits, no seccomp profile | Implemented | 1 | 5 | **5** | Low |
| R15 | Attack goes unnoticed (weak detection and response) | R | API9 | 3 | 4 | **12** | High | Prometheus metrics, audit log in Loki, 9 alert rules, Alertmanager with Telegram. Keycloak logs are not collected | Partial | 2 | 4 | **8** | Medium |
| R16 | AI coding agent follows malicious instructions (prompt injection) or leaks secrets | T, I, E | LLM01 | 3 | 5 | **15** | High | AGENTS.md rules, PreToolUse guard hook with deny-list (unit tested), permission lists, injection scanner in CI, CODEOWNERS on the guard files. The guard matches text and can be bypassed; no sandbox is enforced | Partial | 2 | 5 | **10** | Medium |
| R17 | Mass registration of fake accounts | S | API6 | 3 | 2 | **6** | Medium | Self-registration is on; brute-force protection only. Accepted for the demo | Accepted | 3 | 2 | **6** | Medium |
| R18 | Keycloak admin takeover (dev mode, default admin) | E | API8 | 3 | 5 | **15** | High | Admin password comes from .env or GitHub Secrets, Keycloak port is bound to 127.0.0.1. Runs in start-dev mode, no MFA for admin | Open | 2 | 5 | **10** | Medium |

### Summary

| Level | Before controls | After controls |
|---|---|---|
| Critical | 1 | 0 |
| High | 13 | 2 |
| Medium | 4 | 9 |
| Low | 0 | 7 |

### Priority backlog (residual score 8 or more)

1. **R8** (residual 15, High): Traffic read or changed on the network (no TLS).
2. **R7** (residual 12, High): Password guessing or credential stuffing on login.
3. **R11** (residual 10, Medium): Secrets leak through git, CI logs or the developer's disk.
4. **R13** (residual 10, Medium): CI/CD pipeline compromised through its own dependencies.
5. **R16** (residual 10, Medium): AI coding agent follows malicious instructions (prompt injection) or leaks secrets.
6. **R18** (residual 10, Medium): Keycloak admin takeover (dev mode, default admin).
7. **R9** (residual 9, Medium): Denial of service by request flooding or large bodies.
8. **R12** (residual 8, Medium): Vulnerable dependency or base image reaches production.
9. **R15** (residual 8, Medium): Attack goes unnoticed (weak detection and response).
10. **R5** (residual 8, Medium): Tokens stolen from the phone.

### Review

The model is reviewed when a flow, component or role is added, and after every incident. Each risk has a status; moving a risk to **Implemented** requires a test or a pipeline check as evidence.
