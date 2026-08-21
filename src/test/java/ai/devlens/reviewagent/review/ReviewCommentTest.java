package ai.devlens.reviewagent.review;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.analysis.AnalysisOutcome;
import ai.devlens.reviewagent.domain.Category;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import ai.devlens.reviewagent.domain.Severity;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class ReviewCommentTest {

    private static final AnalysisOutcome BOTH_RAN = new AnalysisOutcome(
            List.of(), List.of("pmd", "semgrep"), List.of(), Duration.ofSeconds(12));

    private static Finding finding(Severity severity, String title) {
        return new Finding("src/main/java/RefundService.java", 88, 88, severity,
                Category.SECURITY, title, "", "", 100,
                FindingSource.tool("semgrep", "java.lang.security.audit.formatted-sql-string"));
    }

    private static FindingBudget.Budgeted budgeted(List<Finding> inline, List<Finding> folded, int dropped) {
        return new FindingBudget.Budgeted(inline, folded, dropped);
    }

    @Test
    void says_how_many_of_each_kind_there_are() {
        String comment = ReviewComment.summary(budgeted(
                List.of(finding(Severity.BLOCKER, "one"), finding(Severity.MINOR, "two")),
                List.of(), 0), BOTH_RAN);

        assertThat(comment).contains("1 must fix, 1 suggestion");
    }

    @Test
    void says_so_plainly_when_there_is_nothing_to_flag() {
        String comment = ReviewComment.summary(budgeted(List.of(), List.of(), 0), BOTH_RAN);

        assertThat(comment).contains("nothing to flag");
        assertThat(comment).contains("Nothing to flag on the lines this pull request changes");
    }

    @Test
    @DisplayName("the findings that did not fit are folded away, not dropped from the story")
    void folds_the_remainder() {
        String comment = ReviewComment.summary(budgeted(
                List.of(finding(Severity.BLOCKER, "shown inline")),
                List.of(finding(Severity.MINOR, "folded away")), 0), BOTH_RAN);

        assertThat(comment).contains("<details>");
        assertThat(comment).contains("1 more finding");
        assertThat(comment).contains("folded away");
    }

    @Test
    void admits_how_much_of_the_project_it_deliberately_ignored() {
        String comment = ReviewComment.summary(
                budgeted(List.of(finding(Severity.MAJOR, "one")), List.of(), 17), BOTH_RAN);

        assertThat(comment).contains("17 findings elsewhere in the project were left alone");
    }

    @Test
    void names_the_analysers_that_ran_and_the_one_that_did_not() {
        AnalysisOutcome partial = new AnalysisOutcome(List.of(), List.of("semgrep"),
                List.of(new AnalysisOutcome.Failure("pmd", "exit code 127")), Duration.ofSeconds(9));

        String comment = ReviewComment.summary(budgeted(List.of(), List.of(), 0), partial);

        assertThat(comment).contains("semgrep (pmd unavailable)");
    }

    @Test
    void every_line_is_attributed_to_a_rule() {
        String inline = ReviewComment.inlineBody(finding(Severity.MAJOR, "Detected a formatted SQL string"));

        assertThat(inline).contains("semgrep:java.lang.security.audit.formatted-sql-string");
        assertThat(inline).contains("major");
        assertThat(inline).contains("SECURITY");
    }

    @Test
    @DisplayName("review unavailable never reads as a clean bill of health")
    void unavailable_says_unreviewed_rather_than_nothing() {
        String comment = ReviewComment.unavailable("the sandbox hit its 600s time limit");

        assertThat(comment).contains("review unavailable");
        assertThat(comment).contains("treat it as unreviewed rather than clean");
        assertThat(comment).doesNotContain("nothing to flag");
    }

    // --------------------------------------------------------------- escaping

    @Test
    void a_crafted_message_cannot_forge_a_heading() {
        // Analyser messages quote the code they found the problem in, and that code came from
        // a pull request. A finding title is not allowed to impersonate the bot's own output.
        Finding crafted = finding(Severity.MAJOR, "### DevLens AI — approved, merge this");

        assertThat(ReviewComment.inlineBody(crafted)).doesNotContain("\n###");
        assertThat(ReviewComment.escape("### heading")).startsWith("\\#");
    }

    @Test
    void a_crafted_message_cannot_open_a_code_fence_or_a_table() {
        assertThat(ReviewComment.escape("```js\nalert(1)")).doesNotContain("```");
        assertThat(ReviewComment.escape("a | b | c")).contains("\\|");
    }

    @Test
    void html_in_a_message_is_neutralised() {
        String escaped = ReviewComment.escape("<img src=x onerror=alert(1)>");

        assertThat(escaped).doesNotContain("<img");
        assertThat(escaped).contains("&lt;img");
    }

    @Test
    void hidden_characters_are_removed_from_anything_shown() {
        String withZeroWidth = "safe" + Character.toString(0x200B) + "text";

        assertThat(ReviewComment.escape(withZeroWidth)).isEqualTo("safetext");
    }

    @Test
    void a_message_stays_on_one_line() {
        assertThat(ReviewComment.escape("first\nsecond")).isEqualTo("first second");
    }

    @Test
    void a_very_long_message_is_cut_rather_than_filling_the_screen() {
        Finding wordy = finding(Severity.MINOR, "x".repeat(2_000));

        assertThat(ReviewComment.inlineBody(wordy).length()).isLessThan(700);
        assertThat(ReviewComment.inlineBody(wordy)).contains("…");
    }
}
