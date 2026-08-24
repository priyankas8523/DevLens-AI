package ai.devlens.reviewagent.analysis;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.config.TestProperties;
import ai.devlens.reviewagent.sandbox.SandboxResult;
import ai.devlens.reviewagent.sandbox.SandboxSpec;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * What each analyser asks the sandbox for, and what it counts as having worked.
 *
 * <p>The exit codes below are not guesses: they were observed by running the real images against
 * {@code scripts/fixtures/nasty-pr} with the real hardening flags. Getting one wrong does not
 * produce an error, it produces a review that silently finds nothing — which is why they are
 * pinned here.
 */
class AnalyserSpecTest {

    private static final Path WORKSPACE = Path.of("/tmp/ws");

    private final PmdAnalyser pmd = new PmdAnalyser(TestProperties.defaults());
    private final SemgrepAnalyser semgrep = new SemgrepAnalyser(TestProperties.defaults());

    private static SandboxResult exit(int code) {
        return new SandboxResult(code, "{}", "", Duration.ofSeconds(1), false);
    }

    private static SandboxResult timedOut() {
        return new SandboxResult(-1, "", "", Duration.ofMinutes(10), true);
    }

    // ------------------------------------------------------------------ shared

    @Test
    @DisplayName("no analyser is ever given network access")
    void neither_analyser_gets_a_network() {
        // The container reads a stranger's code. There is nowhere it should be able to send it.
        assertThat(pmd.specFor(WORKSPACE).allowNetwork()).isFalse();
        assertThat(semgrep.specFor(WORKSPACE).allowNetwork()).isFalse();
    }

    @Test
    void both_point_the_tool_at_the_mounted_checkout_and_nothing_else() {
        // The hardening flags themselves are asserted in DockerSandboxRunnerTest, which is where
        // they are built. What matters here is that each analyser asks for an ordinary offline
        // spec and reads only what was mounted.
        for (SandboxSpec spec : List.of(pmd.specFor(WORKSPACE), semgrep.specFor(WORKSPACE))) {
            assertThat(spec.containerWorkdir()).isEqualTo("/workspace");
            assertThat(spec.hostWorkspace()).isEqualTo(WORKSPACE);
            assertThat(spec.allowNetwork()).isFalse();
            assertThat(spec.timeout()).isPositive();
            assertThat(spec.command()).isNotEmpty();
            assertThat(String.join(" ", spec.command()))
                    .doesNotContain("/etc").doesNotContain("$").doesNotContain("..");
        }
    }

    @Test
    void a_timeout_is_a_failure_for_both_of_them() {
        assertThat(pmd.ranSuccessfully(timedOut())).isFalse();
        assertThat(semgrep.ranSuccessfully(timedOut())).isFalse();
    }

    // --------------------------------------------------------------------- PMD

    @Test
    @DisplayName("PMD exit code 4 means it found something, not that it broke")
    void pmd_treats_four_as_success() {
        // Observed against ghcr.io/pmd/pmd. Reading 4 as a crash throws away every finding
        // PMD ever makes, and the review looks clean rather than broken.
        assertThat(pmd.ranSuccessfully(exit(4))).isTrue();
        assertThat(pmd.ranSuccessfully(exit(0))).isTrue();
        assertThat(pmd.ranSuccessfully(exit(1))).isFalse();
        assertThat(pmd.ranSuccessfully(exit(127))).isFalse();
    }

    @Test
    void pmd_is_told_to_write_sarif_to_stdout() {
        List<String> command = pmd.specFor(WORKSPACE).command();

        assertThat(command).containsSubsequence("-f", "sarif");
        assertThat(command).containsSubsequence("-d", "/workspace");
        assertThat(command).doesNotContain("-r"); // -r would write to a file we cannot read
    }

    @Test
    void pmd_runs_the_category_rulesets_rather_than_stacking_them_with_quickstart() {
        // PMD reports a rule once per ruleset that contains it, so quickstart plus the
        // categories reports the overlap twice. Measured: 13 findings became 10 without it.
        String rulesets = pmd.specFor(WORKSPACE).command().get(
                pmd.specFor(WORKSPACE).command().indexOf("-R") + 1);

        assertThat(rulesets).contains("category/java/errorprone.xml");
        assertThat(rulesets).contains("category/java/security.xml");
        assertThat(rulesets).doesNotContain("quickstart");
        assertThat(rulesets).doesNotContain(" ");
    }

    // ----------------------------------------------------------------- Semgrep

    @Test
    void semgrep_reads_rules_from_inside_the_image_not_the_internet() {
        List<String> command = semgrep.specFor(WORKSPACE).command();

        assertThat(command).containsSubsequence("--config", "/devlens-rules");
        // --config=auto and p/... both fetch from semgrep.dev, which cannot work with no network.
        assertThat(command).doesNotContain("auto");
        assertThat(String.join(" ", command)).doesNotContain("p/");
    }

    @Test
    void semgrep_makes_no_outbound_call_of_any_kind() {
        // Both of these are network calls from a container that has no network. Left in, they
        // are at best a DNS timeout spent inside the review budget.
        List<String> command = semgrep.specFor(WORKSPACE).command();

        assertThat(command).containsSubsequence("--metrics", "off");
        assertThat(command).contains("--disable-version-check");
    }

    @Test
    void pmd_is_not_left_warning_about_its_own_cache_on_every_run() {
        // That warning goes to stderr, and stderr is what SandboxResult quotes when reporting an
        // unrelated failure — so it is noise in exactly the message that needs to be clear.
        assertThat(pmd.specFor(WORKSPACE).command()).contains("--no-cache");
    }

    @Test
    void the_images_are_pinned_rather_than_floating() {
        // These two images read a stranger's code. What is inside them should change when
        // somebody decides it changes, not overnight.
        assertThat(pmd.specFor(WORKSPACE).image()).doesNotContain(":latest").contains(":7.");
        assertThat(semgrep.specFor(WORKSPACE).image()).doesNotContain(":latest");
    }

    @Test
    void semgrep_uses_the_image_we_build_ourselves() {
        assertThat(semgrep.specFor(WORKSPACE).image()).isEqualTo("devlens/semgrep-offline:1");
    }

    @Test
    @DisplayName("semgrep succeeds on 0 and nothing else, so docker failures are not swallowed")
    void semgrep_exit_codes() {
        assertThat(semgrep.ranSuccessfully(exit(0))).isTrue();

        // 1 must NOT be accepted. The Docker CLI exits 1 when it cannot reach the daemon, and
        // treating that as success reported a stopped Docker Desktop as "exited cleanly but
        // wrote no report" — hiding the one line that said what was actually wrong.
        assertThat(semgrep.ranSuccessfully(exit(1))).isFalse();
        assertThat(semgrep.ranSuccessfully(exit(2))).isFalse(); // its own error code
        assertThat(semgrep.ranSuccessfully(exit(7))).isFalse(); // a rule failed to load
    }

    @Test
    void a_failure_carries_the_reason_the_tool_gave() {
        // What a human sees in the "review unavailable" comment is this string, so it has to be
        // the real cause rather than a summary of our own.
        SandboxResult dockerDown = new SandboxResult(1, "",
                "failed to connect to the docker API at npipe:////./pipe/docker_engine",
                Duration.ofMillis(300), false);

        assertThat(semgrep.ranSuccessfully(dockerDown)).isFalse();
        assertThat(dockerDown.failureSummary()).contains("docker API");
    }

    @Test
    void the_rule_prefix_stripped_matches_the_rules_directory() {
        // Semgrep names every rule after the directory it loaded them from, so the two must
        // agree or the prefix survives into what a human reads.
        assertThat(semgrep.rulePrefixToStrip()).isEqualTo("devlens-rules");
    }

    @Test
    void only_the_enabled_analysers_are_asked_to_run() {
        var onlyPmd = TestProperties.withAnalysers("pmd").analysers();

        assertThat(onlyPmd.isEnabled("pmd")).isTrue();
        assertThat(onlyPmd.isEnabled("semgrep")).isFalse();
        assertThat(TestProperties.defaults().analysers().isEnabled("semgrep")).isTrue();
    }
}
