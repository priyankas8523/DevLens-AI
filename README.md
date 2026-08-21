# DevLens AI

A Java-only pull request review agent you drive from Google Chat.

Type `#45` in a chat room, get back a short card in about forty seconds: what is wrong,
how serious it is, and exactly where.

The full plan, with diagrams, is in `docs/plan.html` (open it in a browser).

---

## Where this is right now

The first three weeks of the build order are done: **the trust boundary, the way in, and real
findings**. There is still no AI in the code, on purpose — the security model cannot be
retrofitted, so it went first, and the analysers catch real bugs without it.

| Built | What it does |
|---|---|
| `domain/` | `Finding`, `ReviewResult`, `Severity`, `Category`, `FindingSource` |
| `security/WebhookVerifier` | HMAC-SHA256 signature check, constant-time, with a replay guard |
| `security/SecretRedactor` | Last gate before anything leaves the trusted zone |
| `security/UntrustedText` | Cleans PR titles and descriptions before a model or a comment sees them |
| `sarif/SarifParser` | Turns SpotBugs / Semgrep / PMD output into findings |
| `sandbox/DockerSandboxRunner` | Runs untrusted code in a box with nothing worth stealing |
| `config/LiveSecrets` | Keeps the redactor current as installation tokens are minted |
| `github/GitHubWriteGuard` | Default-deny allowlist: read and comment, nothing else |
| `github/GitHubClient` | The whole GitHub surface — no method that approves, merges or edits |
| `webhook/GitHubWebhookController` | Verify, deduplicate, enqueue, 202 |
| `review/ReviewQueue` | Bounded queue and virtual-thread workers: accept then work |
| `review/ReviewAuthorizer` | Asks GitHub what someone may do, never guesses from their name |
| `workspace/SafeZip` | Unpacks an archive written by someone hostile |
| `workspace/ArchiveDownloader` | Fetches the source holding no credential at all |
| `analysis/` | Runs PMD and Semgrep in the box and reads their SARIF |
| `diff/ChangedLines` | Which lines the pull request actually touched |
| `review/FindingBudget` | Keeps the comment short enough that people still read it |

291 tests, all passing, with no network and no Docker. The security properties are asserted
on every build rather than checked by hand.

### Not built yet

The project brain (JavaParser index), the Claude call, the verify pass, the Google Chat bot,
persistence, and SpotBugs. See "Next" below.

---

## Running it

Requires **JDK 21** and, for the sandbox only, **Docker Desktop**. Maven is vendored in
`.tools/`, so there is nothing to install.

```bash
source ./env.sh          # puts the vendored Maven and JDK 21 on PATH
mvn test                 # 291 tests, no Docker needed
mvn spring-boot:run      # starts on :8080
```

Build the Semgrep image once. This is the only step that needs the internet, and it is
deliberately the only one: it bakes the rules into the image so the scan itself never
reaches for a network it does not have.

```bash
docker build -t devlens/semgrep-offline:1 docker/semgrep-offline
```

Then prove the three things that matter, on your machine:

```bash
bash scripts/sandbox-smoke-test.sh    # the box is a box
bash scripts/analyser-smoke-test.sh   # the analysers find the planted bugs, still boxed
bash scripts/webhook-smoke-test.sh    # the front door refuses what it should (app must be running)
```

---

## What a review does

```
GitHub ──webhook──▶ verify ──▶ queue ──▶ 202
                                 │
                                 ▼
        authorise ──▶ read the PR ──▶ download the source (no token)
                                 │
                                 ▼
        ┌──────────── locked box, no network, no secrets ────────────┐
        │   PMD          Semgrep          (SpotBugs, later)          │
        └───────────────────────┬───────────────────────────────────-┘
                                ▼  only SARIF crosses back
        keep what lands on a changed line ──▶ comment on the pull request
```

Two details in there are the whole design. The source is downloaded by a component that holds
no credential — the API call that needs a token only asks *where* the archive is, and the
component that actually fetches it sends no `Authorization` header to the file host. And
nothing that comes back out of the box is acted on: it is parsed as SARIF and nothing else.

### Why it will not tell you a pull request is clean when it never looked

An analyser pointed at an empty directory exits successfully and reports no problems. That
output is indistinguishable from a genuinely clean pull request, so it cannot be what decides.
Before believing any of it, DevLens checks that the checkout actually contains the files GitHub
says the pull request changed. Zero overlap means "review unavailable", never "nothing to flag".

Silence from a reviewer reads as approval. It has to be earned.

---

## Configuration

Every secret comes from the environment. There are no committed defaults, deliberately —
an accidental default is how a test key reaches production.

| Variable | Needed for |
|---|---|
| `GITHUB_WEBHOOK_SECRET` | Verifying that a webhook really came from GitHub |
| `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY` | Minting short-lived installation tokens |
| `GITHUB_TRIGGER_PHRASE` | What a human types to ask for a review (default `/devlens`) |
| `ANALYSERS_ENABLED` | Which analysers run (default `pmd,semgrep`) |
| `ANTHROPIC_API_KEY` | The review call, once there is one |
| `GCHAT_PROJECT_NUMBER` | Verifying Google Chat requests |
| `DAILY_SPEND_CAP_USD` | Stopping a runaway bill (default 10) |

The app starts with none of them set. It has to: an agent that will not boot without a private
key cannot be developed against, and that pressure is exactly how a placeholder secret ends up
committed "just for local". Each piece refuses loudly at the moment it is asked to do something
it has no credential for.

---

## The one rule that matters

**Whatever runs the pull request's code holds no secret, and whatever holds the secrets never
runs the pull request's code.**

`SandboxSpec` has no field for environment variables and never will. `DockerSandboxRunner`
clears its own environment before starting the Docker CLI. In June 2026 an agent that was
merely *told* not to read secrets was asked to read its own process environment instead, and
complied. An empty environment cannot be talked around; an instruction can.

That rule survived step 2 intact, and it cost something to keep. Semgrep needs a writable home
directory, which normally means passing `HOME` in as an environment variable. Instead the value
is baked into the image at build time, where it is a constant rather than a channel. The
sandbox did not have to change at all.

The second rule follows from the first: **the reviewer can only comment.** `GitHubWriteGuard`
is a default-deny allowlist that every outbound call passes through. Approving, merging,
pushing, closing and editing are not blocked so much as absent, and the one endpoint that could
approve is allowed only with `event: COMMENT`. A prompt injection that succeeds completely
still only produces a comment.

---

## Next

1. ~~GitHub App client and the webhook endpoint~~ — done
2. ~~Run real analysers in the sandbox and post the findings~~ — done, PMD and Semgrep
3. The project brain: JavaParser index of classes, endpoints, entities and callers
4. The Claude call with structured output, plus the business-rules document
5. The adversarial verify pass and the noise budget
6. Measure against 10 to 20 old pull requests

SpotBugs is deferred rather than forgotten. It reads bytecode, so it needs the project compiled,
which needs its dependencies, which needs a networked step that runs the pull request's own
build file. That is a security design in its own right, not a third analyser.
