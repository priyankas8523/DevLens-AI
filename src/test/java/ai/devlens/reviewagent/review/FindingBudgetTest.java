package ai.devlens.reviewagent.review;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.diff.ChangedLines;
import ai.devlens.reviewagent.domain.Category;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import ai.devlens.reviewagent.domain.Severity;
import ai.devlens.reviewagent.github.ChangedFile;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * What a human ends up seeing, out of everything the analysers said.
 *
 * <p>The rule being tested is the one that decides whether this bot gets read or muted: say
 * something about the lines in front of the author, and nothing about the rest of the project.
 */
class FindingBudgetTest {

    /** Lines 10, 11 and 12 of A.java were added; B.java was not touched. */
    private static final ChangedLines CHANGED = ChangedLines.from(List.of(
            new ChangedFile("src/A.java", "", "modified", 3, 0, """
                    @@ -9,1 +9,4 @@
                     context
                    +added ten
                    +added eleven
                    +added twelve""")));

    private static Finding finding(String file, int line, Severity severity, String title) {
        return new Finding(file, line, line, severity, Category.CORRECTNESS, title,
                "", "", 100, FindingSource.tool("pmd", "Rule" + title.hashCode()));
    }

    @Test
    void keeps_what_lands_on_a_changed_line() {
        var budgeted = FindingBudget.apply(
                List.of(finding("src/A.java", 11, Severity.MAJOR, "on a changed line")), CHANGED, 6);

        assertThat(budgeted.inline()).hasSize(1);
        assertThat(budgeted.outsideTheDiff()).isZero();
    }

    @Test
    @DisplayName("a true finding about untouched code is still not this author's business")
    void drops_findings_on_lines_nobody_touched() {
        var budgeted = FindingBudget.apply(List.of(
                finding("src/A.java", 11, Severity.MAJOR, "on a changed line"),
                finding("src/A.java", 400, Severity.BLOCKER, "elsewhere in the same file"),
                finding("src/B.java", 11, Severity.BLOCKER, "in an untouched file")), CHANGED, 6);

        assertThat(budgeted.inline()).hasSize(1);
        assertThat(budgeted.outsideTheDiff()).isEqualTo(2);
    }

    @Test
    void the_number_dropped_is_counted_so_it_can_be_admitted_to() {
        var budgeted = FindingBudget.apply(
                List.of(finding("src/B.java", 1, Severity.MINOR, "elsewhere")), CHANGED, 6);

        assertThat(budgeted.nothingToSay()).isTrue();
        assertThat(budgeted.outsideTheDiff()).isEqualTo(1);
    }

    @Test
    void a_finding_a_line_or_two_off_is_moved_onto_the_diff() {
        // Analysers and diffs disagree by a line or two often enough that dropping those
        // findings loses real ones.
        var budgeted = FindingBudget.apply(
                List.of(finding("src/A.java", 13, Severity.MAJOR, "just past the last added line")),
                CHANGED, 6);

        assertThat(budgeted.inline()).singleElement()
                .satisfies(f -> assertThat(f.startLine()).isEqualTo(12));
    }

    @Test
    void worst_first() {
        var budgeted = FindingBudget.apply(List.of(
                finding("src/A.java", 10, Severity.MINOR, "minor"),
                finding("src/A.java", 11, Severity.BLOCKER, "blocker"),
                finding("src/A.java", 12, Severity.MAJOR, "major")), CHANGED, 6);

        assertThat(budgeted.inline()).extracting(Finding::title)
                .containsExactly("blocker", "major", "minor");
    }

    @Test
    void only_the_first_few_go_inline_and_the_rest_are_folded_rather_than_lost() {
        var budgeted = FindingBudget.apply(List.of(
                finding("src/A.java", 10, Severity.BLOCKER, "one"),
                finding("src/A.java", 11, Severity.MAJOR, "two"),
                finding("src/A.java", 12, Severity.MINOR, "three")), CHANGED, 2);

        assertThat(budgeted.inline()).hasSize(2);
        assertThat(budgeted.folded()).hasSize(1);
        assertThat(budgeted.shown()).isEqualTo(3);
        // The quietest finding is the one that gets folded, never the most serious.
        assertThat(budgeted.folded()).singleElement()
                .satisfies(f -> assertThat(f.severity()).isEqualTo(Severity.MINOR));
    }

    @Test
    @DisplayName("two analysers finding the same thing is one finding")
    void deduplicates() {
        Finding fromPmd = new Finding("src/A.java", 11, 11, Severity.MAJOR, Category.RESOURCE_LEAK,
                "Connection is never closed", "", "", 100, FindingSource.tool("pmd", "CloseResource"));
        Finding fromSpotbugs = new Finding("src/A.java", 11, 11, Severity.MAJOR, Category.RESOURCE_LEAK,
                "Connection is never closed", "", "", 100, FindingSource.tool("pmd", "CloseResource"));

        var budgeted = FindingBudget.apply(List.of(fromPmd, fromSpotbugs), CHANGED, 6);

        assertThat(budgeted.shown()).isEqualTo(1);
    }

    @Test
    void the_same_rule_firing_on_two_lines_is_two_findings() {
        var budgeted = FindingBudget.apply(List.of(
                finding("src/A.java", 10, Severity.MAJOR, "same title"),
                finding("src/A.java", 12, Severity.MAJOR, "same title")), CHANGED, 6);

        assertThat(budgeted.shown()).isEqualTo(2);
    }

    @Test
    void nothing_in_nothing_out() {
        var budgeted = FindingBudget.apply(List.of(), CHANGED, 6);

        assertThat(budgeted.nothingToSay()).isTrue();
        assertThat(FindingBudget.apply(null, CHANGED, 6).nothingToSay()).isTrue();
    }

    @Test
    void a_cap_of_zero_still_shows_something_rather_than_going_silent() {
        // A misconfigured limit should not turn the reviewer off without saying so.
        var budgeted = FindingBudget.apply(
                List.of(finding("src/A.java", 11, Severity.BLOCKER, "serious")), CHANGED, 0);

        assertThat(budgeted.inline()).hasSize(1);
    }
}
