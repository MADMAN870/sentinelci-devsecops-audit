#!/usr/bin/env bash
#
# Create the local self-signed certificate used by GitLab and its registry.
# The certificate is written under gitlab/config/ssl, which is gitignored.
#
# Usage:
#   ./scripts/generate-gitlab-tls.sh
#   ./scripts/generate-gitlab-tls.sh --force   # replace an existing certificate
#
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SSL_DIR="$ROOT_DIR/gitlab/config/ssl"
CERT="$SSL_DIR/gitlab.local.crt"
KEY="$SSL_DIR/gitlab.local.key"
FORCE="${1:-}"

if [ -s "$CERT" ] && [ -s "$KEY" ] && [ "$FORCE" != "--force" ]; then
  echo "TLS certificate already exists: $CERT"
  exit 0
fi

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing required command: $1" >&2
    exit 1
  }
}

need openssl
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gitlab-tls.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

umask 077
openssl req \
  -x509 \
  -nodes \
  -newkey rsa:4096 \
  -sha256 \
  -days 397 \
  -keyout "$TMP_DIR/gitlab.local.key" \
  -out "$TMP_DIR/gitlab.local.crt" \
  -subj "/CN=gitlab.local" \
  -addext "subjectAltName=DNS:localhost,DNS:gitlab.local,DNS:gitlab,DNS:registry.local,IP:127.0.0.1" \
  >/dev/null 2>&1

chmod 600 "$TMP_DIR/gitlab.local.key"
chmod 644 "$TMP_DIR/gitlab.local.crt"

# gitlab/config is normally root-owned because GitLab writes into it. Use the
# running Docker daemon to install the files when the host user cannot write
# there directly.
if mkdir -p "$SSL_DIR" 2>/dev/null && [ -w "$SSL_DIR" ]; then
  install -m 644 "$TMP_DIR/gitlab.local.crt" "$CERT"
  install -m 600 "$TMP_DIR/gitlab.local.key" "$KEY"
else
  need docker
  docker run --rm \
    -v "$ROOT_DIR/gitlab/config:/etc/gitlab" \
    -v "$TMP_DIR:/src:ro" \
    alpine:latest \
    sh -c 'mkdir -p /etc/gitlab/ssl && cp /src/gitlab.local.crt /src/gitlab.local.key /etc/gitlab/ssl/ && chmod 644 /etc/gitlab/ssl/gitlab.local.crt && chmod 600 /etc/gitlab/ssl/gitlab.local.key'
fi

echo "Created:"
echo "  certificate: $CERT"
echo "  private key: $KEY"
