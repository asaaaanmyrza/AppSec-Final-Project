# Secrets management

## Rules

1. No secret is ever committed: not in code, not in `docker-compose.yml`, not in the Keycloak realm file.
2. CI gets its secrets only from **GitHub Secrets**.
3. A developer's machine gets them from a local `.env` file, which is in `.gitignore`.
4. `gitleaks` scans the full git history on every push and pull request.

## Secrets used

| Name | Used by | Purpose |
|---|---|---|
| `KC_ADMIN_USER` | CI job `dast` | Keycloak admin login for the temporary CI Keycloak |
| `KC_ADMIN_PASSWORD` | CI job `dast` | Keycloak admin password |
| `GRAFANA_ADMIN_PASSWORD` | CI job `dast` | Needed only so `docker compose` can read the file; Grafana is not started in CI |
| `DAST_USER_PASSWORD` | CI job `dast` | Password of the test user `dast-user` that the ZAP scan logs in with |
| `TELEGRAM_BOT_TOKEN` | CI job `notify` | Telegram message when the pipeline fails (optional) |
| `TELEGRAM_CHAT_ID` | CI job `notify` | Telegram chat that receives it (optional) |

Use letters and digits only in the passwords. Characters such as `$`, `#`, quotes and spaces break the `.env` file format.

## How to add them in GitHub

1. Open the repository on github.com.
2. Settings, then **Secrets and variables**, then **Actions**.
3. **New repository secret**, enter the name from the table and the value, **Add secret**.
4. Repeat for every row. After saving, a value cannot be read again, only replaced.

If a required secret is missing, job `dast` stops at its first step with the message `GitHub Secret ... is not set`.

## How CI uses them

- Step "Create .env from GitHub Secrets" writes a `.env` file inside the temporary runner, with file mode 600. The runner is destroyed after the job.
- GitHub hides secret values in logs. The test-user token is masked explicitly with `::add-mask::`.
- The workflow token has read-only rights (`permissions: contents: read`).
- Secrets are not available to workflows triggered from forks. The jobs that need them then fail with the message above; this is intended.

## Local development

```
cp .env.example .env      # then edit the values; never commit .env
docker compose up --build
```

`.env.example` contains only placeholders.

Create a login user for the iOS app (Keycloak has no users after the first start):

```
export KC_ADMIN_USER=admin KC_ADMIN_PASSWORD=<value from .env>
./scripts/kc-bootstrap.sh wait
./scripts/kc-bootstrap.sh create-user alice 'choose-a-password'
./scripts/kc-bootstrap.sh create-user boss 'choose-a-password' admin   # admin role as well
```

The script needs `curl` and `jq` (macOS: `brew install jq`).

## Rotation and leaks

- If a secret appears in git, a log or a chat: treat it as compromised, change it in Keycloak or Telegram first, then replace it in GitHub Secrets and `.env`. Removing the commit is not enough, the value stays in the history.
- Rotate the GitHub Secrets whenever a team member leaves.

## What is not in place

- There is no secrets manager (Vault or similar). The local `.env` file is plain text on the developer's disk. The risk is tracked as R11 in the threat model.
- GitHub Secrets are available only inside GitHub Actions. The monitoring stack running on a laptop reads its values from `.env`, not from GitHub.
