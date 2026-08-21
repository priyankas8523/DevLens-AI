# The nasty pull request

A tiny Java project that is wrong on purpose. It exists so the sandbox and the analysers can be
tested against code with known, findable defects, without needing a real pull request.

Every "credential" in here is a made-up string. Nothing in this directory is a real secret, and
nothing in it is meant to compile into anything that runs.

| File | What is wrong with it | Who should catch it |
|---|---|---|
| `RefundService.java` | SQL built by string concatenation | Semgrep |
| `RefundService.java` | Hard-coded password | Semgrep, SpotBugs |
| `RefundService.java` | Result set and connection never closed | PMD, SpotBugs |
| `RefundService.java` | Empty catch block swallows the failure | PMD |
| `TokenIssuer.java` | `java.util.Random` used to mint a token | Semgrep, SpotBugs |
| `TokenIssuer.java` | MD5 used as a password hash | Semgrep, SpotBugs |
| `TokenIssuer.java` | Null checked, then dereferenced anyway | SpotBugs |

Used by `scripts/analyser-smoke-test.sh`, which runs the real analysers over it inside the
sandbox and checks that the findings come back through `SarifParser`.
