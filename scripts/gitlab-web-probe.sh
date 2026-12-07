#!/usr/bin/env bash
#
# Targeted, read-only GitLab exposure probe for finding G-9.
#
# nikto is time-bounded, so it can terminate before every path is checked. This
# script verifies the exact paths, cookie flags and response headers that G-9
# claims to cover. It only performs GET requests against the local GitLab URL.

set -u

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BASE_URL="${GITLAB_BASE_URL:-https://127.0.0.1:8443}"
CA_CERT="${GITLAB_CA_CERT:-$ROOT_DIR/gitlab/config/ssl/gitlab.local.crt}"

# Trust the local self-signed GitLab certificate when it is available.
CURL_TLS=()
if [ -s "$CA_CERT" ]; then
  CURL_TLS=(--cacert "$CA_CERT")
fi

status() {
  curl -sS "${CURL_TLS[@]}" -o /dev/null -w '%{http_code}' --max-time 8 "${BASE_URL}$1" 2>/dev/null || printf '000'
}

body() {
  curl -sS "${CURL_TLS[@]}" --max-time 8 "${BASE_URL}$1" 2>/dev/null || true
}

headers() {
  curl -sSI "${CURL_TLS[@]}" --max-time 8 "${BASE_URL}$1" 2>/dev/null || true
}

sign_in_headers="$(headers /users/sign_in)"
robots_body="$(body /robots.txt)"

printf 'PATH /public/ %s\n' "$(status /public/)"
printf 'PATH /search.vts %s\n' "$(status /search.vts)"
printf 'PATH /help/ %s\n' "$(status /help/)"
printf 'PATH /users/sign_up/ %s\n' "$(status /users/sign_up/)"
printf 'PATH /robots.txt %s\n' "$(status /robots.txt)"

if printf '%s' "$robots_body" | grep -qiE '/users/sign_up|/search|/help|/users/sign_in'; then
  printf 'ROBOTS_SENSITIVE=yes\n'
else
  printf 'ROBOTS_SENSITIVE=no\n'
fi

if printf '%s' "$sign_in_headers" | grep -qiE '^set-cookie:[[:space:]]*preferred_language=.*httponly'; then
  printf 'PREFERRED_LANGUAGE_HTTPONLY=yes\n'
else
  printf 'PREFERRED_LANGUAGE_HTTPONLY=no\n'
fi

uncommon=''
for header in x-runtime x-gitlab-meta x-request-id x-gitlab-custom-error; do
  if printf '%s' "$sign_in_headers" | grep -qiE "^${header}:"; then
    uncommon="${uncommon}${uncommon:+,}${header}"
  fi
done

if [ -n "$uncommon" ]; then
  printf 'UNCOMMON_HEADERS=%s\n' "$uncommon"
else
  printf 'UNCOMMON_HEADERS=none\n'
fi
