#!/usr/bin/env bash
# Demo helper: generates suspicious traffic against the LOCAL stack so that dashboards move and alerts fire.
# Use only against your own local docker compose stack.
#
# Usage: ./scripts/simulate-attack.sh [API_URL] [USER_TOKEN]
#   API_URL     default http://localhost:8000
#   USER_TOKEN  optional valid token of a normal (non-admin) user: also triggers AdminEndpointProbed
set -u
API="${1:-http://localhost:8000}"
TOKEN="${2:-}"

echo "1/3 forged tokens (AuthFailureSpike) ..."
for _ in $(seq 1 12); do
  curl -s -o /dev/null -H 'Authorization: Bearer forged.token.value' "$API/api/basket"
done

echo "2/3 path scanning (UnknownRouteScan) ..."
for p in wp-admin wp-login.php .env .git/config admin phpmyadmin backup.zip server-status actuator/env console; do
  for _ in 1 2 3; do curl -s -o /dev/null "$API/$p"; done
done

if [ -n "$TOKEN" ]; then
  echo "3/3 customer calls the admin endpoint (AdminEndpointProbed, ForbiddenSpike) ..."
  for _ in $(seq 1 8); do
    curl -s -o /dev/null -H "Authorization: Bearer $TOKEN" "$API/api/admin/stats"
  done
else
  echo "3/3 skipped (pass a valid user token as the second argument to also trigger the 403 alerts)"
fi

echo "Done. Alerts appear in Prometheus (http://localhost:9090/alerts) after about 1 minute,"
echo "then in Alertmanager (http://localhost:9093) and in Telegram if it is configured."
