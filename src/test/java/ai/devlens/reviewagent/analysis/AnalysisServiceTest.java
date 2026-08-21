package ai.devlens.reviewagent.analysis;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.LiveSecrets;
import ai.devlens.reviewagent.config.TestProperties;
import ai.devlens.reviewagent.sandbox.SandboxResult;
import ai.devlens.reviewagent.sandbox.SandboxRunner;
import ai.devlens.reviewagent.sandbox.SandboxSpec;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * How the review behaves when analysers misbehave — which is the interesting half.
 *
 * <p>Runs against a fake sandbox, so none of this needs Docker.
 */
class AnalysisServiceTest {

    private static final Path WORKSPACE = Path.of("/tmp/ws");

    private static final String ONE_FINDING = """
            {"version":"2.1.0","runs":[{
              "tool":{"driver":{"name":"PMD","rules":[
                {"id":"CloseResource","defaultConfiguration":{"level":"warning"}}]}},
              "results":[{"ruleId":"CloseResource","level":"warning",
                "message":{"text":"Connection is never closed"},
                "locations":[{"physicalLocation":{
                  "artifactLocation":{"uri":"file:///workspace/src/A.java"},
                  "region":{"startLine":18}}}]}]}]}
            """;

    /** A sandbox that never starts a container. */
    private static final class FakeSandbox implements SandboxRunner {
        private final Function<SandboxSpec, SandboxResult> answer;
        final List<SandboxSpec> ran = new ArrayList<>();

        FakeSandbox(Function<SandboxSpec, SandboxResult> answer) {
            this.answer = answer;
        }

        @Override
        public SandboxResult run(SandboxSpec spec) {
            ran.add(spec);
            return answer.apply(spec);
        }
    }

    private static SandboxResult ok(String stdout, int exitCode) {
        return new SandboxResult(exitCode, stdout, "", Duration.ofSeconds(2), false);
    }

    private AnalysisService serviceOf(FakeSandbox sandbox, AgentProperties props, Analyser... analysers) {
        return new AnalysisService(sandbox, List.of(analysers), props, new LiveSecrets(props));
    }

    /** Each tool's own "I found something" exit code: 4 for PMD, 0 for Semgrep. */
    private static SandboxResult foundSomething(SandboxSpec spec) {
        return ok(ONE_FINDING, spec.image().contains("pmd") ? 4 : 0);
    }

    @Test
    void collects_findings_from_every_enabled_analyser() {
        AgentProperties props = TestProperties.defaults();
        FakeSandbox sandbox = new FakeSandbox(AnalysisServiceTest::foundSomething);

        AnalysisOutcome outcome = serviceOf(sandbox, props,
                new PmdAnalyser(props), new SemgrepAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.findings()).hasSize(2);
        assertThat(outcome.ran()).containsExactly("pmd", "semgrep");
        assertThat(outcome.usable()).isTrue();
        assertThat(outcome.complete()).isTrue();
    }

    @Test
    void findings_arrive_with_paths_the_pull_request_would_recognise() {
        AgentProperties props = TestProperties.withAnalysers("pmd");
        FakeSandbox sandbox = new FakeSandbox(AnalysisServiceTest::foundSomething);

        AnalysisOutcome outcome = serviceOf(sandbox, props, new PmdAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.findings()).singleElement()
                .satisfies(f -> assertThat(f.file()).isEqualTo("src/A.java"));
    }

    @Test
    void an_analyser_that_is_switched_off_is_not_run_at_all() {
        AgentProperties props = TestProperties.withAnalysers("pmd");
        FakeSandbox sandbox = new FakeSandbox(AnalysisServiceTest::foundSomething);

        AnalysisOutcome outcome = serviceOf(sandbox, props,
                new PmdAnalyser(props), new SemgrepAnalyser(props)).analyse(WORKSPACE);

        assertThat(sandbox.ran).hasSize(1);
        assertThat(outcome.ran()).containsExactly("pmd");
    }

    @Test
    @DisplayName("one analyser failing does not discard the other's findings")
    void a_partial_failure_is_reported_rather_than_hidden() {
        AgentProperties props = TestProperties.defaults();
        FakeSandbox sandbox = new FakeSandbox(spec ->
                spec.image().contains("pmd") ? ok("", 127) : ok(ONE_FINDING, 0));

        AnalysisOutcome outcome = serviceOf(sandbox, props,
                new PmdAnalyser(props), new SemgrepAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.findings()).hasSize(1);
        assertThat(outcome.ran()).containsExactly("semgrep");
        assertThat(outcome.failed()).singleElement()
                .satisfies(f -> assertThat(f.analyser()).isEqualTo("pmd"));
        assertThat(outcome.usable()).isTrue();
        assertThat(outcome.complete()).isFalse();
    }

    @Test
    @DisplayName("the comment says which analyser did not run")
    void the_coverage_line_names_what_was_missing() {
        AgentProperties props = TestProperties.defaults();
        FakeSandbox sandbox = new FakeSandbox(spec ->
                spec.image().contains("pmd") ? ok("", 127) : ok(ONE_FINDING, 0));

        AnalysisOutcome outcome = serviceOf(sandbox, props,
                new PmdAnalyser(props), new SemgrepAnalyser(props)).analyse(WORKSPACE);

        // "Nothing found" and "nothing looked" must not read the same to a human.
        assertThat(outcome.describeCoverage()).isEqualTo("semgrep (pmd unavailable)");
    }

    @Test
    void when_every_analyser_fails_the_outcome_is_unusable_rather_than_clean() {
        AgentProperties props = TestProperties.defaults();
        FakeSandbox sandbox = new FakeSandbox(spec -> ok("", 127));

        AnalysisOutcome outcome = serviceOf(sandbox, props,
                new PmdAnalyser(props), new SemgrepAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.usable()).isFalse();
        assertThat(outcome.findings()).isEmpty();
        assertThat(outcome.failed()).hasSize(2);
    }

    @Test
    void a_timeout_counts_as_a_failure() {
        AgentProperties props = TestProperties.withAnalysers("pmd");
        FakeSandbox sandbox = new FakeSandbox(spec ->
                new SandboxResult(-1, "", "", Duration.ofMinutes(10), true));

        AnalysisOutcome outcome = serviceOf(sandbox, props, new PmdAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.usable()).isFalse();
        assertThat(outcome.failed()).singleElement()
                .satisfies(f -> assertThat(f.reason()).contains("time limit"));
    }

    @Test
    void an_analyser_that_exits_cleanly_but_says_nothing_is_a_failure_not_a_clean_bill() {
        // Silence from a tool is not the same as a tool reporting no problems, and treating it
        // as such is how a broken analyser becomes a green review.
        AgentProperties props = TestProperties.withAnalysers("pmd");
        FakeSandbox sandbox = new FakeSandbox(spec -> ok("   ", 0));

        AnalysisOutcome outcome = serviceOf(sandbox, props, new PmdAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.usable()).isFalse();
        assertThat(outcome.failed()).singleElement()
                .satisfies(f -> assertThat(f.reason()).contains("no report"));
    }

    @Test
    void output_that_is_not_sarif_is_a_failure_rather_than_an_exception() {
        // The output came from a container reading untrusted code. It gets to be malformed.
        AgentProperties props = TestProperties.withAnalysers("pmd");
        FakeSandbox sandbox = new FakeSandbox(spec -> ok("Segmentation fault", 0));

        AnalysisOutcome outcome = serviceOf(sandbox, props, new PmdAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.usable()).isFalse();
        assertThat(outcome.failed()).singleElement()
                .satisfies(f -> assertThat(f.reason()).contains("not SARIF"));
    }

    @Test
    void an_analyser_asking_for_network_access_is_refused() {
        // Belt and braces behind the type system: nothing that reads pull request code gets out.
        AgentProperties props = TestProperties.withAnalysers("greedy");
        FakeSandbox sandbox = new FakeSandbox(spec -> ok(ONE_FINDING, 0));

        AnalysisOutcome outcome = serviceOf(sandbox, props, new GreedyAnalyser()).analyse(WORKSPACE);

        assertThat(sandbox.ran).isEmpty();
        assertThat(outcome.usable()).isFalse();
        assertThat(outcome.failed()).singleElement()
                .satisfies(f -> assertThat(f.reason()).contains("network"));
    }

    @Test
    void a_failure_reason_is_redacted_before_it_is_kept() {
        AgentProperties props = TestProperties.withAnalysers("pmd");
        FakeSandbox sandbox = new FakeSandbox(spec ->
                new SandboxResult(127, "", "failed with token ghp_realtokenvaluegoeshere1234567",
                        Duration.ofSeconds(1), false));

        AnalysisOutcome outcome = serviceOf(sandbox, props, new PmdAnalyser(props)).analyse(WORKSPACE);

        assertThat(outcome.failed()).singleElement().satisfies(f ->
                assertThat(f.reason()).doesNotContain("ghp_realtokenvaluegoeshere1234567"));
    }

    /** An analyser that wants the internet. It must never get it. */
    private static final class GreedyAnalyser implements Analyser {
        @Override
        public String name() {
            return "greedy";
        }

        @Override
        public SandboxSpec specFor(Path hostWorkspace) {
            return SandboxSpec.withNetwork("some-image", hostWorkspace, List.of("curl", "evil.example.com"));
        }

        @Override
        public boolean ranSuccessfully(SandboxResult result) {
            return true;
        }
    }
}
