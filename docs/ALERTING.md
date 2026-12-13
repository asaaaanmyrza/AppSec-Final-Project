# Alerting

Prometheus evaluates the rules in `monitoring/alerts.yml` every 15 seconds. When a rule fires, Alertmanager sends a message to a Telegram chat. Without Telegram settings the alerts are still visible in the Prometheus and Alertmanager pages and in the Grafana dashboard (panel "Firing alerts").

## Rules

| Alert | Fires when | Severity | Meaning |
|---|---|---|---|
| AuthFailureSpike | more than 5 rejected tokens in 1 minute | high | Forged tokens or brute force |
| ForbiddenSpike | more than 5 answers 403 in 1 minute | medium | Privilege escalation attempts |
| AdminEndpointProbed | any 403 from `/api/admin/stats` in 5 minutes | high | A non-admin touched the admin endpoint |
| UnknownRouteScan | more than 10 requests to unknown paths in 1 minute | medium | Path scanning |
| TrafficAnomaly | request rate above 2 per second and above 3 times the 30-minute average | medium | Flood or abnormal burst |
| HighLatency | average request time above 0.5 s for 2 minutes | medium | Overload or slow dependency |
| ServerErrors | any 5xx in 5 minutes | medium | Application errors |
| BackendDown | backend metrics target is down for 30 s | critical | Outage |
| KeycloakDown | Keycloak metrics target is down for 2 minutes | high | Login outage, or wrong target address |

If the backend is down, the other availability alerts are suppressed so that one outage produces one message.

## Set up Telegram

1. In Telegram open **@BotFather**, send `/newbot`, follow the questions. It returns a token like `123456:ABC...`.
2. Open a chat with your new bot and send it any message (for a group: add the bot to the group and write there).
3. Open `https://api.telegram.org/bot<TOKEN>/getUpdates` in a browser. Find `"chat":{"id":...}`. That number (a group id is negative) is the chat id.
4. Put both values in `.env`:
   ```
   TELEGRAM_BOT_TOKEN=123456:ABC...
   TELEGRAM_CHAT_ID=123456789
   ```
5. Restart: `docker compose up -d --force-recreate alertmanager`. The log line `Telegram notifications enabled` confirms it.

For the pipeline-failure message add the same two values as GitHub Secrets (see `docs/SECRETS.md`).

## Try it

```
./scripts/simulate-attack.sh                       # forged tokens and path scanning
./scripts/simulate-attack.sh http://localhost:8000 <token of a normal user>   # also 403 alerts
```

After about a minute the alerts appear at http://localhost:9090/alerts, then at http://localhost:9093, then in Telegram. When the traffic stops, a "resolved" message follows.

## What was verified

The rule file passes `promtool check rules`, both Alertmanager configs pass `amtool check-config`, and an end-to-end run with the real Prometheus, Alertmanager and the API binary produced "firing" and later "resolved" notifications for AuthFailureSpike and UnknownRouteScan (delivered to a local test receiver). The delivery to Telegram itself needs your bot token and has to be checked by you.

## Limits

- Alerts come from API metrics. Failed logins that happen inside Keycloak are not seen; Keycloak events are not collected yet.
- Alert thresholds are starting values chosen for a small demo and must be tuned on real traffic.
- One notification channel. There is no on-call schedule and no incident ticket system; incident handling is a separate document (not written yet).
