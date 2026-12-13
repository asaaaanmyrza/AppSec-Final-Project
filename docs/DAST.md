# Dynamic analysis (DAST)

Job `dast` in `.github/workflows/security.yml` attacks the running API with OWASP ZAP on every push to `main`, every pull request and on manual start.

## What the job does

| Step | What happens | Fails when |
|---|---|---|
| Create .env from GitHub Secrets | Writes the runner's `.env` | A secret is missing |
| Start stack | `docker compose up -d --build backend keycloak`, waits for `/health` | Backend not healthy after 2 minutes |
| Create test user | Waits for Keycloak, creates `dast-user` with role `customer` | Keycloak not ready or admin login wrong |
| Get a token | Logs in as `dast-user`, then calls `/api/basket` with the token | The API does not answer 200: the authenticated scan would be meaningless |
| ZAP API scan | `zap-api-scan.py` with `openapi.yaml`, token sent in the `Authorization` header, rules from `.zap/rules.tsv` | Exit code other than 0 (clean) or 2 (warnings only) |
| Check coverage | Reads the backend log, requires at least one `GET /api/basket` answered 200 | ZAP never got through the login |
| Upload | Artifact `zap-report`: `zap-report.html`, `zap-report.json`, `backend.log` | Never (runs always) |

## Why the scan was changed

| Problem before | Fix |
|---|---|
| The scan had no token, so every protected endpoint answered 401 and nothing behind the login was tested | The job creates a test user at run time and ZAP sends its token on every request |
| ZAP treats every finding as a warning by default, so the gate could never fail | `.zap/rules.tsv` sets injection rules, CORS, and the security-header rules to FAIL |
| ZAP exit code 3 (scan error) was treated as success | Only 0 and 2 are accepted |
| Job depended on `.env.example` and a file that did not exist | `.env` is created from GitHub Secrets; `openapi.yaml` is in the repository |
| Could silently scan nothing | Token check before the scan and coverage check after it |
| It ran as a separate, unconnected workflow or was skipped when an earlier job failed | One workflow; job `quality-gate` waits for all four security jobs and fails the run if any failed |

## Rules that block a merge (FAIL)

SQL injection, reflected, persistent and DOM XSS, path traversal, remote file inclusion, OS command injection, server-side code and template injection, server-side include, XPath injection, CRLF injection, cloud metadata exposure, CORS misconfiguration, and the headers Cross-Origin-Resource-Policy, X-Frame-Options (anti-clickjacking), X-Content-Type-Options and Content-Security-Policy.

Everything else is a warning and appears in the report. HSTS is a warning because the project has no TLS yet.

## Running it locally

```
cp .env.example .env
docker compose up -d --build backend keycloak
export KC_ADMIN_USER=admin KC_ADMIN_PASSWORD=<from .env>
./scripts/kc-bootstrap.sh wait
./scripts/kc-bootstrap.sh create-user dast-user 'a-test-password'
```

The `ci-token` command refuses to run unless `CI=true`: it switches on password login for the iOS client, which must never be done on a real Keycloak. Run the full scan through GitHub Actions.

## Known limits

- The scan covers the API only. Keycloak and the iOS app are not scanned.
- ZAP does not understand business logic: it will not find, for example, a discount abuse.
- The scan uses one test user. It cannot test access between two different customers; that is covered by the API design (basket is bound to the token subject) and should get a unit test.
- The run was designed from the ZAP documentation and checked with a workflow linter and a mock Keycloak; the first real run in GitHub may need small adjustments.
