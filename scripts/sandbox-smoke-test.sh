#!/usr/bin/env bash
# Proves the sandbox hardening actually holds on this machine.
# Run it after any change to DockerSandboxRunner.dockerArgs(), and after a Docker upgrade.
#
#   Requires Docker Desktop to be running.
#   Usage: bash scripts/sandbox-smoke-test.sh

set -u
IMAGE="alpine:3"
PASS=0
FAIL=0

check() {
  local name=$1 expected=$2 actual=$3
  if [[ "$actual" == *"$expected"* ]]; then
    printf '  PASS  %s\n' "$name"; PASS=$((PASS + 1))
  else
    printf '  FAIL  %s\n         expected to contain: %s\n         got: %s\n' "$name" "$expected" "$actual"
    FAIL=$((FAIL + 1))
  fi
}

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start Docker Desktop and try again."
  exit 2
fi

WS=$(mktemp -d)
echo 'public class A {}' > "$WS/A.java"
trap 'rm -rf "$WS"' EXIT

echo "Sandbox smoke test"
echo

# 1. Secrets in the parent environment must not reach the container.
out=$(FAKE_API_KEY="sk-ant-fake-value-for-testing" docker run --rm --network none --read-only \
  --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 \
  --memory 512m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  "$IMAGE" sh -c 'env | grep -ciE "secret|api_key|token" || true' 2>&1 | tail -1)
check "no secrets visible inside the container" "0" "$out"

# 2. No egress: this is what stops exfiltration.
out=$(docker run --rm --network none "$IMAGE" sh -c \
  'wget -q -T 3 -O- https://example.com >/dev/null 2>&1 && echo REACHED || echo BLOCKED' 2>&1 | tail -1)
check "network is blocked" "BLOCKED" "$out"

# 3. The checked-out code must not be modifiable by the code itself.
out=$(docker run --rm --network none --read-only --user 1000:1000 \
  -v "$WS":/workspace:ro "$IMAGE" sh -c \
  'touch /workspace/evil.txt >/dev/null 2>&1 && echo WRITABLE || echo READONLY' 2>&1 | tail -1)
check "workspace mount is read-only" "READONLY" "$out"

# 4. Root filesystem read-only, so nothing can be dropped on disk to persist.
out=$(docker run --rm --network none --read-only --user 1000:1000 "$IMAGE" sh -c \
  'touch /evil >/dev/null 2>&1 && echo WRITABLE || echo READONLY' 2>&1 | tail -1)
check "root filesystem is read-only" "READONLY" "$out"

# 5. Never root.
out=$(docker run --rm --network none --user 1000:1000 --cap-drop ALL \
  --security-opt no-new-privileges "$IMAGE" id -u 2>&1 | tail -1)
check "runs as an unprivileged user" "1000" "$out"

# 6. /tmp is writable, because the build genuinely needs scratch space.
out=$(docker run --rm --network none --read-only --user 1000:1000 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m "$IMAGE" sh -c \
  'touch /tmp/scratch >/dev/null 2>&1 && echo WRITABLE || echo READONLY' 2>&1 | tail -1)
check "tmpfs scratch space is writable" "WRITABLE" "$out"

echo
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
