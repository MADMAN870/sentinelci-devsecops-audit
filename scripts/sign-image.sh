#!/usr/bin/env bash
#
# Build the target image, export it as a reproducible build artifact, and sign
# that artifact with the project cosign key. The dashboard's cosign check
# verifies the resulting bundle with infra/cosign/cosign.pub.
#
# Usage:
#   ./scripts/sign-image.sh             # build, export, sign, verify
#   ./scripts/sign-image.sh --no-build  # reuse the current local image
#
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-pfe-vulnerable-app:1.0}"
ARTIFACT="${ARTIFACT:-$ROOT_DIR/reports/verified/pfe-vulnerable-app-1.0.tar}"
BUNDLE="$ARTIFACT.sigstore.json"
KEY="${COSIGN_KEY:-$ROOT_DIR/infra/cosign/cosign.key}"
PUB="${COSIGN_PUBLIC_KEY_FILE:-$ROOT_DIR/infra/cosign/cosign.pub}"
BUILD=1

if [ "${1:-}" = "--no-build" ]; then
  BUILD=0
fi

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing required command: $1" >&2
    exit 1
  }
}

need docker
need cosign

mkdir -p "$(dirname "$ARTIFACT")"

# Use a CI-provided key when present; otherwise use (or create) the local key.
if [ -n "${COSIGN_PRIVATE_KEY:-}" ]; then
  KEY_REF="env://COSIGN_PRIVATE_KEY"
  VERIFY_PUB="${COSIGN_PUBLIC_KEY_REF:-$PUB}"
else
  if [ ! -s "$KEY" ]; then
    COSIGN_PASSWORD="${COSIGN_PASSWORD:-}" cosign generate-key-pair \
      --output-key-prefix "${KEY%.key}"
  fi
  KEY_REF="$KEY"
  VERIFY_PUB="$PUB"
fi

if [ "$BUILD" -eq 1 ]; then
  docker build -t "$IMAGE" "$ROOT_DIR/target-app"
fi

docker save "$IMAGE" -o "$ARTIFACT"

COSIGN_PASSWORD="${COSIGN_PASSWORD:-}" cosign sign-blob \
  --yes --key "$KEY_REF" \
  --bundle "$BUNDLE" "$ARTIFACT"

cosign verify-blob --key "$VERIFY_PUB" --bundle "$BUNDLE" "$ARTIFACT"

echo "Signed artifact: $ARTIFACT"
echo "Bundle:          $BUNDLE"
