# Secure Juice Shop (SwiftUI + Go + Keycloak)

Online juice shop used as a vehicle for a secure development lifecycle: threat model, secrets handling, CI/CD security gates, dynamic testing, runtime monitoring and alerting.

| Path | Content |
|---|---|
| `ios/ShopApp/` | SwiftUI client: catalog, reviews, basket, login through Keycloak (OIDC + PKCE), tokens in Keychain. Build notes: `ios/README-xcode.md` |
| `backend/` | Go API (standard library only), JWT verification, roles, metrics on port 9100, distroless non-root image |
| `keycloak/realm-export.json` | Realm `shop`: roles, public client `shop-ios` with PKCE, brute-force protection. No users, no passwords |
| `docker-compose.yml` | Keycloak, API, Prometheus, Alertmanager, Loki, Promtail, Grafana. Ports bound to 127.0.0.1 |
| `monitoring/` | Prometheus config and alert rules, Alertmanager, Promtail, Grafana provisioning and dashboard |
| `.github/workflows/security.yml` | Pipeline: gitleaks, tests, Semgrep, gosec, Trivy, authenticated ZAP scan, quality gate, failure notice |
| `.zap/rules.tsv` | Which ZAP findings block a merge |
| `openapi.yaml` | API description used by the DAST scan |
| `scripts/` | `kc-bootstrap.sh` (users in Keycloak), `simulate-attack.sh` (demo traffic for alerts) |
| `docs/` | Threat model, secrets, DAST, alerting |

## Run locally

```
cp .env.example .env                 # set your own values
docker compose up --build
```

| Service | Address |
|---|---|
| API | http://localhost:8000 |
| Keycloak | http://localhost:8080 |
| Grafana | http://localhost:3000 (user `admin`, password `GRAFANA_ADMIN_PASSWORD` from `.env`) |
| Prometheus, Alertmanager | http://localhost:9090, http://localhost:9093 |

Create a login user: see `docs/SECRETS.md`.

## Documents

- `docs/THREAT_MODEL_PASTA.md`: threat model with risk scores
- `docs/SECRETS.md`: GitHub Secrets and local secrets
- `docs/DAST.md`: dynamic analysis in the pipeline
- `docs/ALERTING.md`: alert rules and Telegram notifications
- `docs/AI_AGENT_SECURITY.md`: protection of the AI coding agent, demo in `demo/agent-attack/`

## Not implemented yet

TLS, WAF and rate limiting, a secrets manager (Vault), a database (data is kept in memory), Keycloak in production mode with MFA, branch protection and review rules in the repository (a GitHub setting), a sandbox for the AI coding agent (a devcontainer is provided but not enforced), an incident management document. See the open risks in the threat model.
