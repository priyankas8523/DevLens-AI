package ai.devlens.reviewagent.analysis;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.domain.Category;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import ai.devlens.reviewagent.domain.Severity;
import ai.devlens.reviewagent.sarif.SarifParser;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Parses the SARIF that PMD and Semgrep actually produced, captured from real runs of the real
 * images against {@code scripts/fixtures/nasty-pr} under the real sandbox flags.
 *
 * <p>Hand-written SARIF in a test proves the parser handles the SARIF the test author imagined.
 * These two files are what the tools genuinely emit, and they disagree with each other in three
 * ways that each broke something: PMD writes {@code file:///workspace/...} while Semgrep writes
 * {@code /workspace/...}; Semgrep calls itself "Semgrep OSS"; and Semgrep puts no {@code level}
 * on a result at all, stating it once per rule instead. None of that is guessable.
 *
 * <p>Refresh them by re-running {@code scripts/analyser-smoke-test.sh}.
 */
class RealAnalyserOutputTest {

    private final SarifParser parser = new SarifParser();

    private String fixture(String name) throws IOException {
        try (InputStream in = getClass().getResourceAsStream("/sarif/" + name)) {
            assertThat(in).as("fixture /sarif/" + name).isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private List<Finding> pmd() throws IOException {
        return SarifNormaliser.normalise(parser.parse(fixture("pmd-real.json")), "/workspace", "");
    }

    private List<Finding> semgrep() throws IOException {
        return SarifNormaliser.normalise(
                parser.parse(fixture("semgrep-real.json")), "/workspace", "devlens-rules");
    }

    // ------------------------------------------------------------------- PMD

    @Test
    void reads_what_pmd_really_said() throws IOException {
        List<Finding> findings = pmd();

        assertThat(findings).isNotEmpty();
        assertThat(findings).allSatisfy(f -> {
            assertThat(f.source().kind()).isEqualTo(FindingSource.Kind.TOOL);
            assertThat(f.confidence()).isEqualTo(100);
            assertThat(f.title()).isNotBlank();
        });
        assertThat(findings).anySatisfy(f ->
                assertThat(f.source().ruleId()).isEqualTo("CloseResource"));
    }

    @Test
    @DisplayName("the absolute file:// URI PMD emits becomes a path GitHub recognises")
    void turns_pmd_paths_into_repository_paths() throws IOException {
        // Left alone, every PMD finding is filed under file:///workspace/... which matches no
        // file in any pull request, so every one of them would be silently dropped.
        assertThat(pmd()).allSatisfy(f -> {
            assertThat(f.file()).doesNotContain("file:");
            assertThat(f.file()).doesNotStartWith("/");
            assertThat(f.file()).doesNotContain("workspace");
        });
        assertThat(pmd()).anySatisfy(f ->
                assertThat(f.file()).isEqualTo("src/main/java/com/example/billing/RefundService.java"));
    }

    @Test
    void pmd_findings_carry_a_line_number() throws IOException {
        assertThat(pmd()).allSatisfy(f -> assertThat(f.startLine()).isPositive());
    }

    // --------------------------------------------------------------- Semgrep

    @Test
    void reads_what_semgrep_really_said() throws IOException {
        List<Finding> findings = semgrep();

        assertThat(findings).hasSize(2);
        assertThat(findings).anySatisfy(f -> assertThat(f.title()).contains("SQL"));
        assertThat(findings).anySatisfy(f -> assertThat(f.title()).contains("MD5"));
    }

    @Test
    @DisplayName("a semgrep result with no level of its own still gets the rule's severity")
    void takes_the_severity_from_the_rule_when_the_result_omits_it() throws IOException {
        // Semgrep never puts "level" on a result; it states it once per rule. Read naively,
        // every finding falls back to SARIF's "warning" default and a SQL injection is filed as
        // minor — which is worse than not reporting it, because it is reporting it wrongly.
        //
        // These two rules genuinely differ, which is what makes them worth asserting on: the
        // formatted-SQL rule declares "error", the MD5 rule declares "warning". If the rule
        // level were being ignored, both would come out MINOR.
        Finding sqlInjection = semgrep().stream()
                .filter(f -> f.title().contains("SQL")).findFirst().orElseThrow();
        Finding md5 = semgrep().stream()
                .filter(f -> f.title().contains("MD5")).findFirst().orElseThrow();

        assertThat(sqlInjection.severity()).isEqualTo(Severity.MAJOR);
        assertThat(md5.severity()).isEqualTo(Severity.MINOR);
    }

    @Test
    void both_semgrep_findings_are_classified_as_security() throws IOException {
        assertThat(semgrep()).allSatisfy(f -> assertThat(f.category()).isEqualTo(Category.SECURITY));
    }

    @Test
    @DisplayName("\"Semgrep OSS\" is recorded as semgrep")
    void shortens_the_tool_name() throws IOException {
        assertThat(semgrep()).allSatisfy(f -> assertThat(f.source().tool()).isEqualTo("semgrep"));
    }

    @Test
    void drops_the_rule_prefix_that_names_our_own_rules_directory() throws IOException {
        assertThat(semgrep()).allSatisfy(f -> {
            assertThat(f.source().ruleId()).doesNotStartWith("devlens-rules.");
            assertThat(f.source().label()).startsWith("semgrep:java.");
        });
    }

    @Test
    void semgrep_paths_are_relative_too() throws IOException {
        assertThat(semgrep()).allSatisfy(f -> assertThat(f.file()).startsWith("src/main/java/"));
    }

    // ----------------------------------------------------------------- both

    @Test
    void the_two_tools_agree_on_how_a_file_is_named() throws IOException {
        // They must, or a finding from one and a finding from the other land on different files
        // as far as the diff filter is concerned.
        String fromSemgrep = semgrep().stream()
                .map(Finding::file)
                .filter(p -> p.endsWith("RefundService.java"))
                .findFirst().orElseThrow();
        String fromPmd = pmd().stream()
                .map(Finding::file)
                .filter(p -> p.endsWith("RefundService.java"))
                .findFirst().orElseThrow();

        assertThat(fromSemgrep).isEqualTo(fromPmd);
    }

    @Test
    void nothing_from_a_tool_is_ever_presented_as_a_guess() throws IOException {
        assertThat(pmd()).allSatisfy(f -> assertThat(f.source().isMachineVerified()).isTrue());
        assertThat(semgrep()).allSatisfy(f -> assertThat(f.source().isMachineVerified()).isTrue());
    }

    @Test
    void no_tool_finding_blocks_a_merge_by_default() throws IOException {
        // Deciding what blocks a merge is a policy question for the project, applied later.
        assertThat(pmd()).noneSatisfy(f -> assertThat(f.severity()).isEqualTo(Severity.BLOCKER));
        assertThat(semgrep()).noneSatisfy(f -> assertThat(f.severity()).isEqualTo(Severity.BLOCKER));
    }
}
