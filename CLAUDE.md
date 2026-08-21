# DevLens AI — project instructions

A Java-only pull request review agent driven from Google Chat. A developer types `#45` in a
chat room and gets a short card back in ~40 seconds: what is wrong, how serious, and where.

Full plan with diagrams: `docs/plan.html` (open in a browser). Current state: `README.md`.

## Environment

Maven is **vendored** in `.tools/` — do not install Maven, and do not use `mvnw`.

```bash
source ./env.sh     # puts JDK 21 + vendored Maven 3.9.16 on PATH. Required before every mvn call.
mvn test            # 291 tests, no Docker needed
mvn spring-boot:run # starts on :8080
bash scripts/sandbox-smoke-test.sh   # needs Docker Desktop running
bash scripts/webhook-smoke-test.sh   # needs the app running with GITHUB_WEBHOOK_SECRET set
bash scripts/analyser-smoke-test.sh  # needs Docker + the devlens/semgrep-offline image
docker build -t devlens/semgrep-offline:1 docker/semgrep-offline   # once, needs network
```

JDK 21 lives at `/c/Program Files/Java/jdk-21`. Docker Desktop must be started manually before
any sandbox work; the CLI is installed but the daemon is often not running.

## Hard rules — these are blocking, not preferences

1. **Whatever runs pull request code holds no secret; whatever holds secrets never runs pull
   request code.** `SandboxSpec` has no field for environment variables and must never gain one.
   `DockerSandboxRunner` clears its own environment before invoking the Docker CLI. There is a
   test that fails if either changes.
2. **Every finding declares its source** — `FindingSource.Kind` is `TOOL` (a rule id proved it),
   `MODEL` (Claude judged it), or `RULE` (a project check). Never blur the three.
3. **The reviewer can only comment.** Never approve, merge, push, close, or edit. This is what
   makes prompt injection boring instead of dangerous.
4. **No committed defaults for secrets.** Everything comes from the environment; `application.yml`
   uses `${VAR:}` with an empty fallback so a missing value fails loudly rather than silently
   using a placeholder.
5. **Authorise on real repository permission, never on a username pattern.** The June 2026
   `claude-code-action` breach was a trigger check that trusted any actor ending in `[bot]`.
6. **All outsider text goes through `UntrustedText`** before reaching a model or a comment, and
   everything leaving the trusted zone goes through `SecretRedactor`.
7. **Fail closed.** If the sandbox errors, report "review unavailable" — never fall back to an
   unsandboxed path.

## Conventions

- Java 21, records for data, no Lombok, no framework beyond Spring Boot.
- Constant-time comparison for anything secret-derived (`MessageDigest.isEqual`, never
  `Arrays.equals`).
- Ordered `List` rather than `Map` wherever match priority matters — a `Map` picks by hash order,
  which is to say at random. This was a real bug in `SarifParser.CATEGORY_HINTS`.
- Tests assert security *properties*, not exact strings, and must pass without Docker.
- Tool findings are facts (confidence 100, skip the verify pass). Model findings must survive
  the adversarial verify pass before a human sees them.

## Layout

Package root is `ai.devlens.reviewagent`, group id `ai.devlens`, artifact `devlens-ai`. The name
"DevLens AI" is the only name for this project; no other company or product name appears in it.

```
src/main/java/ai/devlens/reviewagent/
  domain/    Finding, ReviewResult, Severity, Category, FindingSource
  security/  WebhookVerifier, SecretRedactor, UntrustedText
  sarif/     SarifParser — one parser for SpotBugs, Semgrep, PMD
  sandbox/   SandboxRunner, DockerSandboxRunner, SandboxSpec, SandboxResult
  config/    AgentProperties, LiveSecrets, TimeConfig
  github/    GitHubWriteGuard, GitHubClient, InstallationTokens, GitHubAppJwt, PemKeys,
             GitHubTransport + HttpGitHubTransport, RepoRef, Permission, PullRequestSnapshot
  webhook/   GitHubWebhookController, WebhookParser, DeliveryLog
  workspace/ WorkspaceFactory, PullRequestWorkspace, ArchiveDownloader, SafeZip, ArchiveLimits
  analysis/  Analyser, PmdAnalyser, SemgrepAnalyser, AnalysisService, AnalysisOutcome,
             SarifNormaliser, SarifDiagnostics
  diff/      ChangedLines — which lines the pull request actually touched
  review/    ReviewJob, ReviewQueue, ReviewPipeline, ReviewAuthorizer, AnalyserReviewPipeline,
             FindingBudget, ReviewComment

docker/semgrep-offline/   Semgrep with its rules baked in, so the scan needs no network
scripts/fixtures/nasty-pr/  a tiny Java project that is wrong on purpose, for the smoke test
```

## Where the build is

Done: the trust boundary, the finding pipeline, the way in, and real analysers posting real
findings. 291 tests green, no network and no Docker needed. **No AI in the code yet, on
purpose** — the security model cannot be retrofitted, so it went first.

Step 2 notes worth keeping — all of these were measured against the real images, not guessed:

- **A clean exit code does not mean the analyser read anything.** Semgrep over an empty
  directory exits 0 with well-formed SARIF, `results: []` and `executionSuccessful: true`. That
  is byte-identical to a clean pull request. The defence cannot live in the analyser's output,
  so `AnalyserReviewPipeline` checks the checkout against the files GitHub says were changed and
  reports "review unavailable" on zero overlap. Do not remove that gate; it is hard rule 7.
- Semgrep also sets `executionSuccessful: true` when its rules failed to load, filing the real
  error under `toolExecutionNotifications`. `SarifDiagnostics` reads those.
- **PMD exits 4 when it finds violations.** Treating that as a crash silently discards every
  finding it ever makes.
- **Semgrep fetches its rules over the network at startup**, which cannot work in the sandbox.
  `docker/semgrep-offline` bakes them in at build time. The same image sets `HOME=/tmp` because
  Semgrep insists on a writable home — set in the image, never passed in, so `SandboxSpec` keeps
  its no-env-var invariant. That was the whole reason the sandbox needed no changes for step 2.
- Semgrep SARIF puts no `level` on a result; it states it once per rule under
  `defaultConfiguration`. Without the fallback in `SarifParser`, every finding is MINOR.
- Tool names and paths disagree between tools: PMD says `file:///workspace/...`, Semgrep says
  `/workspace/...` and calls itself "Semgrep OSS". `SarifNormaliser` reconciles them. A finding
  whose path does not match a path in the pull request is a finding that vanishes.
- `--tmpfs /tmp` states `mode=1777` deliberately: a runc change moved the default to 0755, which
  breaks only in production because Docker Desktop still defaults to 1777.
- Analyser images are pinned to versions, not `:latest`. They read a stranger's code.

Step 1 notes worth keeping:

- `GitHubWriteGuard` is the chokepoint for hard rule 3. Default-deny allowlist, checked on every
  outbound call in `GitHubClient.call`. It also pins the host, because webhook payloads are full
  of outsider-chosen `url` fields and following one would hand over the installation token.
- The endpoint checks in a fixed order — size, signature, delivery id, meaning — and each step
  runs before the one that would be expensive on bad input. Do not reorder them.
- GitHub sends no timestamp header, so `WebhookVerifier.fresh` has nothing to work with there;
  `DeliveryLog` spending each delivery id once is the replay guard.
- `ReviewAuthorizer` only asks GitHub for a permission on a *human* trigger. A `pull_request`
  event needs no check: installing the app was the permission.
- `LiveSecrets` re-builds the redactor whenever a token is minted, because a redactor built at
  startup cannot mask a credential created an hour later.
- `IntakeReviewPipeline` was the step 1 placeholder. Step 2 deleted it rather than extending it;
  `ReviewPipeline` is the seam, and the next step replaces `AnalyserReviewPipeline` the same way.

Next, in order:

1. ~~GitHub App client + webhook endpoint~~ — done.
2. ~~Run real analysers in the sandbox and post findings~~ — done (PMD + Semgrep). SpotBugs is
   deferred: it needs bytecode, so it needs a Maven build, which needs a networked dependency
   step that runs the pull request's own pom. That is a separate design, not a third analyser.
3. The project brain: a JavaParser index of classes, endpoints, entities and callers.
4. The Claude call — `claude-opus-5`, structured output into `ReviewResult`, rulebook cached as
   a stable system prompt prefix.
5. Adversarial verify pass and the noise budget (max ~5 inline comments).
6. Measure against 10–20 old pull requests.

## Not yet supplied by the user

GitHub App credentials, Google Chat bot, `ANTHROPIC_API_KEY`, and — the important one — the
**business rules document** (1–3 pages: what the app does, the main flows, the list of things
that must never happen). Offer to draft it from the target repo's code for them to correct.
