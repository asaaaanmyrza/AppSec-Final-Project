#!/usr/bin/env bash
# Keycloak bootstrap helper. No passwords are stored in git: every secret comes from the environment.
#
# Required environment:
#   KC_ADMIN_USER, KC_ADMIN_PASSWORD   Keycloak master-realm admin (same values as in .env / GitHub Secrets)
# Optional:
#   KC_URL     default http://localhost:8080
#   KC_REALM   default shop
#
# Commands:
#   wait                                  wait until the realm is imported and reachable
#   create-user <username> <password> [admin]
#                                         create (or update) a realm user with role customer (and admin)
#   ci-token <username> <password>        CI ONLY: print an access token for the user (enables direct grant
#                                         on the shop-ios client of the ephemeral CI Keycloak and lengthens the
#                                         token lifetime so a long scan does not expire)
set -euo pipefail

KC_URL="${KC_URL:-http://localhost:8080}"
KC_REALM="${KC_REALM:-shop}"
CLIENT_ID="shop-ios"

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required (macOS: brew install $1)"; }
need curl; need jq

: "${KC_ADMIN_USER:?set KC_ADMIN_USER}"
: "${KC_ADMIN_PASSWORD:?set KC_ADMIN_PASSWORD}"

admin_token() {
  curl -fsS "$KC_URL/realms/master/protocol/openid-connect/token" \
    --data-urlencode "client_id=admin-cli" \
    --data-urlencode "grant_type=password" \
    --data-urlencode "username=$KC_ADMIN_USER" \
    --data-urlencode "password=$KC_ADMIN_PASSWORD" | jq -r .access_token
}

api() { # api METHOD PATH [curl args...]
  local method="$1" path="$2"; shift 2
  curl -fsS -X "$method" "$KC_URL/admin/realms/$KC_REALM$path" \
    -H "Authorization: Bearer $TOKEN" "$@"
}

cmd_wait() {
  for _ in $(seq 1 90); do
    if curl -fsS "$KC_URL/realms/$KC_REALM/.well-known/openid-configuration" >/dev/null 2>&1; then
      echo "keycloak realm '$KC_REALM' is ready"; return 0
    fi
    sleep 2
  done
  die "keycloak realm '$KC_REALM' did not become ready in time"
}

cmd_create_user() {
  local user="${1:?username}" pass="${2:?password}" is_admin="${3:-}"
  TOKEN="$(admin_token)"
  [ -n "$TOKEN" ] && [ "$TOKEN" != "null" ] || die "cannot get admin token (check KC_ADMIN_USER / KC_ADMIN_PASSWORD)"

  local body
  body="$(jq -n --arg u "$user" '{username:$u, enabled:true, emailVerified:true, email:($u+"@example.com")}')"
  # 201 = created, 409 = already exists: both are fine
  local code
  code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$KC_URL/admin/realms/$KC_REALM/users" \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$body")"
  [ "$code" = "201" ] || [ "$code" = "409" ] || die "create user failed with HTTP $code"

  local id
  id="$(api GET "/users?username=$user&exact=true" | jq -r '.[0].id')"
  [ -n "$id" ] && [ "$id" != "null" ] || die "user not found after creation"

  api PUT "/users/$id/reset-password" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg p "$pass" '{type:"password", value:$p, temporary:false}')" >/dev/null

  local roles='["customer"]'
  [ "$is_admin" = "admin" ] && roles='["customer","admin"]'
  local role_json
  role_json="$(for r in $(echo "$roles" | jq -r '.[]'); do api GET "/roles/$r"; done | jq -s '.')"
  api POST "/users/$id/role-mappings/realm" -H 'Content-Type: application/json' -d "$role_json" >/dev/null
  echo "user '$user' is ready (roles: $(echo "$roles" | jq -r 'join(",")'))"
}

cmd_ci_token() {
  [ "${CI:-}" = "true" ] || die "ci-token is for CI only (CI=true is not set). Do not enable direct grant on a real Keycloak."
  local user="${1:?username}" pass="${2:?password}"
  TOKEN="$(admin_token)"
  [ -n "$TOKEN" ] && [ "$TOKEN" != "null" ] || die "cannot get admin token"

  local cid client
  cid="$(api GET "/clients?clientId=$CLIENT_ID" | jq -r '.[0].id')"
  client="$(api GET "/clients/$cid" | jq '.directAccessGrantsEnabled = true')"
  api PUT "/clients/$cid" -H 'Content-Type: application/json' -d "$client" >/dev/null
  api PUT "" -H 'Content-Type: application/json' -d '{"accessTokenLifespan":1800}' >/dev/null

  curl -fsS "$KC_URL/realms/$KC_REALM/protocol/openid-connect/token" \
    --data-urlencode "client_id=$CLIENT_ID" \
    --data-urlencode "grant_type=password" \
    --data-urlencode "scope=openid" \
    --data-urlencode "username=$user" \
    --data-urlencode "password=$pass" | jq -r .access_token
}

case "${1:-}" in
  wait)        shift; cmd_wait "$@" ;;
  create-user) shift; cmd_create_user "$@" ;;
  ci-token)    shift; cmd_ci_token "$@" ;;
  *) sed -n '2,20p' "$0"; exit 1 ;;
esac
