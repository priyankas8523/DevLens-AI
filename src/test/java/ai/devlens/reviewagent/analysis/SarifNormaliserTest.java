package ai.devlens.reviewagent.analysis;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.domain.Category;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import ai.devlens.reviewagent.domain.Severity;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SarifNormaliserTest {

    private static Finding at(String file) {
        return new Finding(file, 10, 10, Severity.MAJOR, Category.SECURITY, "something",
                "", "", 100, FindingSource.tool("Semgrep OSS", "devlens-rules.java.lang.x"));
    }

    // ------------------------------------------------------------------- paths

    @Test
    @DisplayName("PMD's absolute file:// URI becomes a repository path")
    void strips_the_file_scheme_and_the_mount_point() {
        assertThat(SarifNormaliser.repositoryPath(
                "file:///workspace/src/main/java/A.java", "/workspace"))
                .isEqualTo("src/main/java/A.java");
    }

    @Test
    @DisplayName("Semgrep's bare absolute path becomes the same repository path")
    void strips_a_plain_mount_point_too() {
        assertThat(SarifNormaliser.repositoryPath("/workspace/src/main/java/A.java", "/workspace"))
                .isEqualTo("src/main/java/A.java");
    }

    @Test
    void a_path_that_is_already_relative_is_left_alone() {
        assertThat(SarifNormaliser.repositoryPath("src/main/java/A.java", "/workspace"))
                .isEqualTo("src/main/java/A.java");
        assertThat(SarifNormaliser.repositoryPath("./src/A.java", "/workspace"))
                .isEqualTo("src/A.java");
    }

    @Test
    void a_space_in_a_filename_survives_the_round_trip() {
        // SARIF percent-encodes it; GitHub does not.
        assertThat(SarifNormaliser.repositoryPath("file:///workspace/src/my%20file.java", "/workspace"))
                .isEqualTo("src/my file.java");
    }

    @Test
    void a_literal_plus_in_a_filename_is_not_turned_into_a_space() {
        // URLDecoder treats + as a space, which is right for a query string and wrong for a path.
        assertThat(SarifNormaliser.repositoryPath("/workspace/src/A+B.java", "/workspace"))
                .isEqualTo("src/A+B.java");
    }

    @Test
    void a_stray_percent_that_is_not_an_escape_does_not_lose_the_path() {
        assertThat(SarifNormaliser.repositoryPath("/workspace/src/100%done.java", "/workspace"))
                .isEqualTo("src/100%done.java");
    }

    @Test
    void a_mount_point_with_a_trailing_slash_works_the_same() {
        assertThat(SarifNormaliser.repositoryPath("/workspace/src/A.java", "/workspace/"))
                .isEqualTo("src/A.java");
    }

    @Test
    void a_path_outside_the_mount_is_not_silently_rewritten_into_it() {
        // If an analyser reports something outside the checkout, that is worth seeing as-is
        // rather than disguising as a repository file that would match nothing.
        assertThat(SarifNormaliser.repositoryPath("/etc/passwd", "/workspace"))
                .isEqualTo("etc/passwd");
    }

    @Test
    void nothing_in_nothing_out() {
        assertThat(SarifNormaliser.repositoryPath(null, "/workspace")).isEmpty();
        assertThat(SarifNormaliser.repositoryPath("  ", "/workspace")).isEmpty();
        assertThat(SarifNormaliser.normalise(List.of(), "/workspace", "")).isEmpty();
        assertThat(SarifNormaliser.normalise(null, "/workspace", "")).isEmpty();
    }

    // -------------------------------------------------------------- attribution

    @Test
    void the_tool_name_is_reduced_to_one_word() {
        assertThat(SarifNormaliser.shortToolName("Semgrep OSS")).isEqualTo("semgrep");
        assertThat(SarifNormaliser.shortToolName("PMD")).isEqualTo("pmd");
        assertThat(SarifNormaliser.shortToolName("  SpotBugs  ")).isEqualTo("spotbugs");
        assertThat(SarifNormaliser.shortToolName("")).isEqualTo("unknown-tool");
    }

    @Test
    void the_rule_prefix_naming_our_own_directory_is_dropped() {
        assertThat(SarifNormaliser.stripPrefix("devlens-rules.java.lang.x", "devlens-rules"))
                .isEqualTo("java.lang.x");
        assertThat(SarifNormaliser.stripPrefix("devlens-rules.java.lang.x", "devlens-rules."))
                .isEqualTo("java.lang.x");
    }

    @Test
    void a_rule_that_does_not_carry_the_prefix_is_untouched() {
        assertThat(SarifNormaliser.stripPrefix("CloseResource", "devlens-rules"))
                .isEqualTo("CloseResource");
        assertThat(SarifNormaliser.stripPrefix("CloseResource", "")).isEqualTo("CloseResource");
    }

    @Test
    void normalising_never_turns_a_fact_into_an_opinion() {
        // Tidying the label must not touch what kind of finding this is.
        List<Finding> normalised = SarifNormaliser.normalise(
                List.of(at("file:///workspace/src/A.java")), "/workspace", "devlens-rules");

        assertThat(normalised).singleElement().satisfies(f -> {
            assertThat(f.source().kind()).isEqualTo(FindingSource.Kind.TOOL);
            assertThat(f.source().isMachineVerified()).isTrue();
            assertThat(f.confidence()).isEqualTo(100);
            assertThat(f.severity()).isEqualTo(Severity.MAJOR);
            assertThat(f.source().label()).isEqualTo("semgrep:java.lang.x");
            assertThat(f.file()).isEqualTo("src/A.java");
        });
    }

    @Test
    void a_model_finding_would_not_be_re_attributed() {
        Finding judged = new Finding("src/A.java", 1, 1, Severity.MINOR, Category.SECURITY,
                "a judgement", "", "", 60, FindingSource.model());

        List<Finding> normalised = SarifNormaliser.normalise(List.of(judged), "/workspace", "x");

        assertThat(normalised).singleElement().satisfies(f ->
                assertThat(f.source().kind()).isEqualTo(FindingSource.Kind.MODEL));
    }
}
