#!/usr/bin/env bash
#
# Pre-commit secret gate.
#
# Scans only the staged changes so the hook stays fast, and fails the commit if
# a credential is detected. gitleaks v8.19+ renamed the old `protect` command to
# `git --pre-commit`, so prefer that and fall back for older binaries.
set -Eeuo pipefail

cd "$(git rev-parse --show-toplevel)"

if ! command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks is not installed; install it before committing." >&2
  exit 1
fi

if gitleaks git --help >/dev/null 2>&1; then
  gitleaks git --pre-commit --staged --redact --no-banner --verbose
else
  gitleaks protect --staged --redact --no-banner --verbose
fi
