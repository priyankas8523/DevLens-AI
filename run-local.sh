#!/usr/bin/env bash
# Starts DevLens AI locally with credentials loaded, in the right order.
#
#   bash run-local.sh
#
# The order matters and is easy to get wrong by hand:
#   1. .env      credentials, gitignored, bash executes $(...) in it
#   2. env.sh    JDK 21 + vendored Maven on PATH
#   3. mvn
set -eu

cd "$(dirname "$0")"

if [ ! -f .env ]; then
  echo "No .env. Copy .env.example to .env and fill it in." >&2
  exit 1
fi

set -a; . ./.env; set +a
. ./env.sh

# Fail before Spring starts rather than on the first webhook, where the message is
# further from the cause.
missing=""
[ -z "${GITHUB_WEBHOOK_SECRET:-}" ] && missing="$missing GITHUB_WEBHOOK_SECRET"
[ -z "${GITHUB_APP_ID:-}" ]         && missing="$missing GITHUB_APP_ID"
[ -z "${GITHUB_PRIVATE_KEY:-}" ]    && missing="$missing GITHUB_PRIVATE_KEY"
if [ -n "$missing" ]; then
  echo "Not set in .env:$missing" >&2
  exit 1
fi

case "$GITHUB_PRIVATE_KEY" in
  *"PRIVATE KEY"*) ;;
  *) echo "GITHUB_PRIVATE_KEY does not look like a PEM. Is the path in .env right?" >&2; exit 1 ;;
esac

echo "starting on port ${PORT:-8080}, app id $GITHUB_APP_ID"
exec mvn spring-boot:run
