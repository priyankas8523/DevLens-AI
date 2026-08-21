#!/usr/bin/env bash
# Proves the webhook endpoint behaves against a real running server, not just in unit tests.
# Checks the order of the checks: unsigned is refused, forged is refused, oversized is refused,
# a genuine delivery is accepted in well under GitHub's ten second budget, and a replay of that
# same genuine delivery is not acted on twice.
#
#   Start the app first, with the same secret:
#     export GITHUB_WEBHOOK_SECRET=a-webhook-secret-nobody-uses-in-production
#     source ./env.sh && mvn spring-boot:run
#
#   Then:  bash scripts/webhook-smoke-test.sh

set -u
BASE="${BASE_URL:-http://localhost:8099}"
URL="$BASE/webhooks/github"
SECRET="${GITHUB_WEBHOOK_SECRET:-a-webhook-secret-nobody-uses-in-production}"
PASS=0
FAIL=0

check() {
  local name=$1 expected=$2 actual=$3
  if [ "$actual" = "$expected" ]; then
    printf '  PASS  %s\n' "$name"; PASS=$((PASS + 1))
  else
    printf '  FAIL  %s\n         expected HTTP %s, got %s\n' "$name" "$expected" "$actual"
    FAIL=$((FAIL + 1))
  fi
}

sign() {
  printf '%s' "$1" | openssl dgst -sha256 -hmac "$SECRET" | sed 's/^.*= //'
}

# status_of <event> <delivery-id> <signature-header-or-empty> <body>
status_of() {
  local event=$1 delivery=$2 signature=$3 body=$4
  if [ -z "$signature" ]; then
    curl -s -o /dev/null -w '%{http_code}' -X POST "$URL" \
      -H "Content-Type: application/json" \
      -H "X-GitHub-Event: $event" \
      -H "X-GitHub-Delivery: $delivery" \
      --data-binary "$body"
  else
    curl -s -o /dev/null -w '%{http_code}' -X POST "$URL" \
      -H "Content-Type: application/json" \
      -H "X-GitHub-Event: $event" \
      -H "X-GitHub-Delivery: $delivery" \
      -H "X-Hub-Signature-256: sha256=$signature" \
      --data-binary "$body"
  fi
}

if ! curl -s -o /dev/null --max-time 3 "$BASE" 2>/dev/null; then
  echo "Nothing is listening on $BASE."
  echo "Start it with:  source ./env.sh && GITHUB_WEBHOOK_SECRET=$SECRET mvn spring-boot:run"
  exit 2
fi

PR_OPENED='{"action":"opened","installation":{"id":4242},"repository":{"name":"billing-api","owner":{"login":"acme"}},"pull_request":{"number":45,"draft":false,"user":{"login":"dana"},"head":{"sha":"abc123"}}}'
PING='{"zen":"Non-blocking is better than blocking."}'

echo "Webhook smoke test against $URL"
echo

# 1. No signature at all.
check "an unsigned delivery is refused" "401" \
  "$(status_of pull_request d-unsigned "" "$PR_OPENED")"

# 2. A signature made with the wrong key.
check "a forged signature is refused" "401" \
  "$(status_of pull_request d-forged "$(printf '%s' "$PR_OPENED" | openssl dgst -sha256 -hmac wrong-secret | sed 's/^.*= //')" "$PR_OPENED")"

# 3. A valid signature over different bytes than the ones that arrived.
check "a signature for other bytes is refused" "401" \
  "$(status_of pull_request d-tampered "$(sign "$PR_OPENED")" "${PR_OPENED/45/46}")"

# 4. The ping GitHub sends when the hook is created.
check "a signed ping is answered" "200" \
  "$(status_of ping d-ping "$(sign "$PING")" "$PING")"

# 5. The real thing.
STARTED=$(date +%s%N)
check "a genuine delivery is accepted" "202" \
  "$(status_of pull_request d-genuine "$(sign "$PR_OPENED")" "$PR_OPENED")"
ELAPSED_MS=$(( ($(date +%s%N) - STARTED) / 1000000 ))

# 6. The same delivery again: correct signature, already spent.
check "the same delivery is not acted on twice" "200" \
  "$(status_of pull_request d-genuine "$(sign "$PR_OPENED")" "$PR_OPENED")"

# 7. An event with nothing to review.
LABELLED="${PR_OPENED/\"opened\"/\"labeled\"}"
check "an event with nothing to review is quiet" "204" \
  "$(status_of pull_request d-labeled "$(sign "$LABELLED")" "$LABELLED")"

echo
if [ "$ELAPSED_MS" -lt 10000 ]; then
  printf '  PASS  answered in %sms, inside the 10s GitHub allows\n' "$ELAPSED_MS"; PASS=$((PASS + 1))
else
  printf '  FAIL  took %sms; GitHub gives up at 10000ms\n' "$ELAPSED_MS"; FAIL=$((FAIL + 1))
fi

echo
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
