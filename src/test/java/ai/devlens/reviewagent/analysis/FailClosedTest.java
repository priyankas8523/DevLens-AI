package ai.devlens.reviewagent.analysis;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.sarif.SarifParser;
import ai.devlens.reviewagent.workspace.PullRequestWorkspace;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Hard rule seven, against the two reports that are hardest to fail closed on.
 *
 * <p>Both fixtures are real output from the real image, captured under the real sandbox flags:
 *
 * <ul>
 *   <li><b>semgrep-zero-targets.json</b> — a scan of an <em>empty directory</em>. Exit code 0,
 *       well-formed SARIF, {@code results: []}, {@code executionSuccessful: true} and no
 *       notifications at all. There is nothing anywhere in this report to distinguish it from a
 *       genuinely clean pull request, which is exactly why the report cannot be the thing that
 *       decides.
 *   <li><b>semgrep-bad-config.json</b> — a scan whose rules failed to load. Exit code 7, and
 *       {@code executionSuccessful} still says <em>true</em>; the actual complaint is filed
 *       under {@code toolExecutionNotifications} with {@code level: "error"}.
 * </ul>
 *
 * <p>The conclusion drawn from the first is the important one: the defence against "the analyser
 * read nothing" cannot live in the analyser's own output. It lives in checking the checkout
 * against the files GitHub says the pull request changed.
 */
class FailClosedTest {

    @TempDir
    Path tmp;

    private final SarifParser parser = new SarifParser();

    private String fixture(String name) throws IOException {
        try (InputStream in = getClass().getResourceAsStream("/sarif/" + name)) {
            assertThat(in).as("fixture /sarif/" + name).isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // ------------------------------------------------- the report cannot tell you

    @Test
    @DisplayName("a scan of an empty directory is indistinguishable from a clean pull request")
    void a_zero_target_scan_looks_exactly_like_a_clean_review() throws IOException {
        String sarif = fixture("semgrep-zero-targets.json");

        assertThat(parser.parse(sarif)).isEmpty();
        assertThat(SarifDiagnostics.toolError(sarif)).isEmpty();
        assertThat(sarif.replace(" ", "")).contains("\"executionSuccessful\":true");
    }

    @Test
    @DisplayName("so the checkout is what gets checked, not the report")
    void an_empty_checkout_covers_none_of_the_changed_files() throws IOException {
        Path empty = Files.createDirectories(tmp.resolve("empty"));

        try (PullRequestWorkspace workspace = PullRequestWorkspace.over(empty, "acme/api#45", 0)) {
            assertThat(workspace.countPresent(List.of("src/main/java/A.java"))).isZero();
        }
    }

    @Test
    void a_correct_checkout_covers_the_files_the_pull_request_changed() throws IOException {
        Path root = Files.createDirectories(tmp.resolve("src/main/java"));
        Files.writeString(root.resolve("A.java"), "class A {}");

        try (PullRequestWorkspace workspace = PullRequestWorkspace.over(tmp, "acme/api#45", 1)) {
            assertThat(workspace.countPresent(List.of("src/main/java/A.java"))).isEqualTo(1);
            assertThat(workspace.countPresent(List.of("src/main/java/Missing.java"))).isZero();
        }
    }

    @Test
    @DisplayName("a checkout one directory off covers nothing, and is caught")
    void a_wrongly_shaped_checkout_is_caught_by_the_same_check() throws IOException {
        // The failure mode where the archive wrapper was not the shape we expected, so every
        // file sits one level deeper than the pull request says.
        Path nested = Files.createDirectories(tmp.resolve("acme-api-abc1234/src/main/java"));
        Files.writeString(nested.resolve("A.java"), "class A {}");

        try (PullRequestWorkspace workspace = PullRequestWorkspace.over(tmp, "acme/api#45", 1)) {
            assertThat(workspace.countPresent(List.of("src/main/java/A.java"))).isZero();
        }
    }

    @Test
    void a_changed_path_cannot_be_used_to_look_outside_the_checkout() throws IOException {
        // The changed-file list comes from a pull request, so it is outsider input like the rest.
        Path root = Files.createDirectories(tmp.resolve("ws"));
        Files.writeString(tmp.resolve("outside.txt"), "not part of the checkout");

        try (PullRequestWorkspace workspace = PullRequestWorkspace.over(root, "acme/api#45", 0)) {
            assertThat(workspace.countPresent(List.of("../outside.txt"))).isZero();
        }
    }

    @Test
    void nothing_asked_about_is_nothing_found() throws IOException {
        Path root = Files.createDirectories(tmp.resolve("ws"));

        try (PullRequestWorkspace workspace = PullRequestWorkspace.over(root, "acme/api#45", 0)) {
            assertThat(workspace.countPresent(List.of())).isZero();
            assertThat(workspace.countPresent(null)).isZero();
        }
    }

    // ------------------------------------------ when the report does say something

    @Test
    @DisplayName("executionSuccessful says true on a run whose rules failed to load")
    void a_failed_run_that_calls_itself_successful_is_still_caught() throws IOException {
        String sarif = fixture("semgrep-bad-config.json");

        assertThat(sarif).contains("\"executionSuccessful\":true");

        Optional<String> error = SarifDiagnostics.toolError(sarif);

        assertThat(error).isPresent();
        assertThat(error.get()).isNotBlank();
    }

    @Test
    void a_healthy_report_reports_no_error() throws IOException {
        assertThat(SarifDiagnostics.toolError(fixture("semgrep-real.json"))).isEmpty();
        assertThat(SarifDiagnostics.toolError(fixture("pmd-real.json"))).isEmpty();
    }

    @Test
    void an_explicit_executionSuccessful_false_is_believed() {
        String sarif = """
                {"version":"2.1.0","runs":[{"invocations":[{"executionSuccessful":false}],
                 "tool":{"driver":{"name":"PMD"}},"results":[]}]}
                """;

        assertThat(SarifDiagnostics.toolError(sarif)).isPresent();
    }

    @Test
    void output_that_is_not_a_report_at_all_is_left_for_the_parser_to_complain_about() {
        // One fault, one message. AnalysisService turns an unparseable report into
        // "wrote something that is not SARIF", which is the more useful sentence.
        assertThat(SarifDiagnostics.toolError("Segmentation fault")).isEmpty();
        assertThat(SarifDiagnostics.toolError("")).isEmpty();
        assertThat(SarifDiagnostics.toolError(null)).isEmpty();
    }
}
