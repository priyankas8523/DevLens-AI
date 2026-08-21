#!/usr/bin/env bash
# Runs the real analysers over the deliberately broken fixture, inside the real sandbox, and
# checks that findings come back — and that the container stays as locked down as it should.
#
# The unit tests assert all of this against a fake sandbox so they need no Docker. This asserts
# it against Docker, which is where the exit codes, the rule paths and the read-only filesystem
# actually bite.
#
#   Requires Docker Desktop to be running.
#   Usage: bash scripts/analyser-smoke-test.sh

set -u
# Git Bash rewrites /workspace into a Windows path before docker ever sees it.
export MSYS_NO_PATHCONV=1

HERE="$(cd "$(dirname "$0")/.." && pwd)"
FIXTURE="$HERE/scripts/fixtures/nasty-pr"
PMD_IMAGE="${PMD_IMAGE:-ghcr.io/pmd/pmd:7.26.0}"
SEMGREP_IMAGE="${SEMGREP_IMAGE:-devlens/semgrep-offline:1}"
PASS=0
FAIL=0

pass() { printf '  PASS  %s\n' "$1"; PASS=$((PASS + 1)); }
fail() { printf '  FAIL  %s\n         %s\n' "$1" "${2:-}"; FAIL=$((FAIL + 1)); }

check_contains() {
  local name=$1 needle=$2 haystack=$3
  case "$haystack" in
    *"$needle"*) pass "$name" ;;
    *) fail "$name" "expected to contain: $needle" ;;
  esac
}

# The exact flags DockerSandboxRunner builds. Keep this list in step with dockerArgs().
sandboxed() {
  local image=$1; shift
  _run "$image" "" "$@"
}

# The same box, but with a shell instead of the image's own entrypoint, so the isolation itself
# can be poked at. ghcr.io/pmd/pmd has ENTRYPOINT [pmd], which would otherwise swallow the probe.
sandboxed_shell() {
  local image=$1; shift
  _run "$image" "sh" "$@"
}

_run() {
  local image=$1 entrypoint=$2; shift 2
  local entry=()
  [ -n "$entrypoint" ] && entry=(--entrypoint "$entrypoint")
  docker run --rm "${entry[@]}" \
    --network none \
    --read-only \
    --user 1000:1000 \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --pids-limit 512 \
    --memory 2g \
    --cpus 2 \
    --tmpfs /tmp:rw,noexec,nosuid,size=512m \
    --workdir /workspace \
    -v "$FIXTURE":/workspace:ro \
    "$image" "$@"
}

if ! docker info >/dev/null 2>&1; then
  echo "Docker is not running. Start Docker Desktop and try again."
  exit 2
fi

echo "Analyser smoke test"
echo "  fixture: $FIXTURE"
echo

# ---------------------------------------------------------------------------- PMD

echo "PMD"
PMD_OUT=$(sandboxed "$PMD_IMAGE" check -d /workspace -f sarif --no-progress \
  -R category/java/errorprone.xml,category/java/security.xml,category/java/bestpractices.xml 2>/dev/null)
PMD_EXIT=$?

if [ "$PMD_EXIT" -eq 4 ]; then
  pass "exits 4 when it finds violations (not an error)"
else
  fail "exits 4 when it finds violations" "got exit $PMD_EXIT"
fi
check_contains "writes SARIF to stdout" '"version": "2.1.0"' "$PMD_OUT"
check_contains "names itself in the report" '"name": "PMD"' "$PMD_OUT"
check_contains "finds the unclosed connection" 'CloseResource' "$PMD_OUT"
check_contains "reports a path under the mount" '/workspace/src/main/java' "$PMD_OUT"
echo

# ------------------------------------------------------------------------ Semgrep

echo "Semgrep"
if ! docker image inspect "$SEMGREP_IMAGE" >/dev/null 2>&1; then
  echo "  $SEMGREP_IMAGE is missing. Build it once (this step needs network):"
  echo "      docker build -t $SEMGREP_IMAGE docker/semgrep-offline"
  FAIL=$((FAIL + 1))
else
  SEMGREP_OUT=$(sandboxed "$SEMGREP_IMAGE" semgrep scan --sarif --config /devlens-rules \
    --metrics off --quiet /workspace 2>/dev/null)
  SEMGREP_EXIT=$?

  if [ "$SEMGREP_EXIT" -eq 0 ]; then
    pass "completes with no network at all"
  else
    fail "completes with no network at all" "got exit $SEMGREP_EXIT — are the rules baked into the image?"
  fi
  check_contains "writes SARIF to stdout" "2.1.0" "$SEMGREP_OUT"
  check_contains "finds the SQL injection" 'formatted-sql-string' "$SEMGREP_OUT"
  check_contains "finds the MD5 password hash" 'use-of-md5' "$SEMGREP_OUT"
fi
echo

# ------------------------------------------------------------ the box is still a box

echo "Isolation, with the analyser images themselves"
OUT=$(sandboxed_shell "$PMD_IMAGE" -c \
  'wget -q -T 3 -O- https://semgrep.dev >/dev/null 2>&1 && echo REACHED || echo BLOCKED' 2>&1 | tail -1)
check_contains "an analyser image cannot reach the network" "BLOCKED" "$OUT"

OUT=$(sandboxed_shell "$PMD_IMAGE" -c \
  'touch /workspace/planted.java >/dev/null 2>&1 && echo WRITABLE || echo READONLY' 2>&1 | tail -1)
check_contains "the checkout cannot be modified by what runs on it" "READONLY" "$OUT"

OUT=$(SNEAKY_TOKEN="ghp_notarealtokenatall000000" sandboxed_shell "$PMD_IMAGE" -c \
  'env | grep -ci "token\|secret\|key" || true' 2>&1 | tail -1)
check_contains "no secret from this shell reaches the container" "0" "$OUT"

if [ -f "$FIXTURE/planted.java" ]; then
  fail "nothing was planted in the fixture" "planted.java exists"
  rm -f "$FIXTURE/planted.java"
else
  pass "nothing was planted in the fixture"
fi

echo
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
