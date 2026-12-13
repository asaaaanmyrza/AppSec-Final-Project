#!/bin/sh
# Renders the Alertmanager config from environment variables, then starts Alertmanager.
set -eu
CFG=/tmp/alertmanager.yml

if [ -n "${TELEGRAM_BOT_TOKEN:-}" ] && [ -n "${TELEGRAM_CHAT_ID:-}" ]; then
  sed -e "s|__TELEGRAM_BOT_TOKEN__|${TELEGRAM_BOT_TOKEN}|" \
      -e "s|__TELEGRAM_CHAT_ID__|${TELEGRAM_CHAT_ID}|" \
      /etc/alertmanager/alertmanager.tmpl.yml > "$CFG"
  echo "alertmanager: Telegram notifications enabled" >&2
else
  cp /etc/alertmanager/alertmanager.noop.yml "$CFG"
  echo "alertmanager: TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set, alerts are shown in the UI only" >&2
fi

exec /bin/alertmanager --config.file="$CFG" --storage.path=/alertmanager --cluster.listen-address=
