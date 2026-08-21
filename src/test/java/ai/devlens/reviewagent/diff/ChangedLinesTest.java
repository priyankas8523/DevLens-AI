package ai.devlens.reviewagent.diff;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.github.ChangedFile;
import java.util.List;
import org.junit.jupiter.api.Test;

class ChangedLinesTest {

    private static ChangedFile file(String path, String patch) {
        return new ChangedFile(path, "", "modified", 0, 0, patch);
    }

    @Test
    void collects_the_new_line_numbers_of_added_lines() {
        // Hunk starts at new line 10. Two context lines, then two additions.
        String patch = """
                @@ -10,3 +10,5 @@ public class Refund {
                 public class Refund {
                     private final String id;
                +    private final long amount;
                +    private final boolean settled;
                     public Refund(String id) {""";

        var changed = ChangedLines.from(List.of(file("Refund.java", patch)));

        assertThat(changed.covers("Refund.java", 12)).isTrue();
        assertThat(changed.covers("Refund.java", 13)).isTrue();
        assertThat(changed.covers("Refund.java", 10)).isFalse(); // context, not added
        assertThat(changed.covers("Refund.java", 14)).isFalse(); // context after
    }

    @Test
    void a_removed_line_does_not_advance_the_new_side() {
        // This is the whole difficulty of diff walking. Get it wrong and every finding after
        // the first deletion lands one line off.
        String patch = """
                @@ -1,4 +1,3 @@
                 one
                -two
                 three
                +four""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        // new side: 1 = "one", 2 = "three", 3 = "four"
        assertThat(changed.covers("A.java", 3)).isTrue();
        assertThat(changed.covers("A.java", 2)).isFalse();
        assertThat(changed.covers("A.java", 4)).isFalse();
    }

    @Test
    void handles_several_hunks_in_one_file() {
        String patch = """
                @@ -1,2 +1,3 @@
                 package a;
                +import java.util.List;
                 public class A {
                @@ -40,2 +41,3 @@
                     void go() {
                +        System.out.println("x");
                     }""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        assertThat(changed.covers("A.java", 2)).isTrue();
        assertThat(changed.covers("A.java", 42)).isTrue();
        assertThat(changed.lineCount()).isEqualTo(2);
    }

    @Test
    void a_hunk_header_without_counts_is_still_understood() {
        // git omits ",1" when a hunk is a single line.
        String patch = """
                @@ -5 +5 @@
                -old
                +new""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        assertThat(changed.covers("A.java", 5)).isTrue();
    }

    @Test
    void the_no_newline_marker_is_not_a_line() {
        String patch = """
                @@ -1,2 +1,2 @@
                 first
                -second
                \\ No newline at end of file
                +second changed
                \\ No newline at end of file""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        assertThat(changed.covers("A.java", 2)).isTrue();
        assertThat(changed.lineCount()).isEqualTo(1);
    }

    @Test
    void an_empty_context_line_still_advances() {
        // git writes a bare empty line rather than a line containing one space.
        String patch = """
                @@ -1,3 +1,4 @@
                 package a;

                 public class A {
                +    int x;""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        assertThat(changed.covers("A.java", 4)).isTrue();
    }

    @Test
    void a_new_file_has_every_line_changed() {
        String patch = """
                @@ -0,0 +1,3 @@
                +package a;
                +
                +public class A {}""";

        var changed = ChangedLines.from(List.of(new ChangedFile("A.java", "", "added", 3, 0, patch)));

        assertThat(changed.covers("A.java", 1)).isTrue();
        assertThat(changed.covers("A.java", 2)).isTrue();
        assertThat(changed.covers("A.java", 3)).isTrue();
    }

    @Test
    void a_deleted_file_contributes_nothing_to_comment_on() {
        String patch = """
                @@ -1,2 +0,0 @@
                -package a;
                -public class A {}""";

        var changed = ChangedLines.from(List.of(new ChangedFile("A.java", "", "removed", 0, 2, patch)));

        assertThat(changed.touches("A.java")).isFalse();
        assertThat(changed.isEmpty()).isTrue();
    }

    @Test
    void a_file_with_no_patch_is_skipped_rather_than_guessed_at() {
        // GitHub omits the patch for binary files and for very large ones.
        var changed = ChangedLines.from(List.of(new ChangedFile("logo.png", "", "modified", 0, 0, "")));

        assertThat(changed.isEmpty()).isTrue();
    }

    @Test
    void a_renamed_file_is_recorded_under_its_new_path() {
        String patch = """
                @@ -1,2 +1,3 @@
                 package a;
                +import java.util.List;
                 public class B {}""";
        var renamed = new ChangedFile("B.java", "A.java", "renamed", 1, 0, patch);

        var changed = ChangedLines.from(List.of(renamed));

        assertThat(changed.touches("B.java")).isTrue();
        assertThat(changed.touches("A.java")).isFalse();
    }

    @Test
    void paths_are_compared_after_the_obvious_noise_is_stripped() {
        String patch = """
                @@ -1 +1,2 @@
                 package a;
                +int x;""";

        var changed = ChangedLines.from(List.of(file("src/main/java/A.java", patch)));

        assertThat(changed.covers("./src/main/java/A.java", 2)).isTrue();
        assertThat(changed.covers("/src/main/java/A.java", 2)).isTrue();
        assertThat(changed.covers("b/src/main/java/A.java", 2)).isTrue();
        assertThat(changed.covers("src\\main\\java\\A.java", 2)).isTrue();
    }

    @Test
    void a_finding_a_line_or_two_off_is_nudged_onto_the_diff_rather_than_dropped() {
        String patch = """
                @@ -10,1 +10,3 @@
                 context
                +added one
                +added two""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        assertThat(changed.nearestChangedLine("A.java", 11, 2)).isEqualTo(11); // exact
        assertThat(changed.nearestChangedLine("A.java", 13, 2)).isEqualTo(12); // just below
        assertThat(changed.nearestChangedLine("A.java", 10, 2)).isEqualTo(11); // just above
    }

    @Test
    void past_the_tolerance_it_is_no_longer_the_same_code() {
        String patch = """
                @@ -10,1 +10,2 @@
                 context
                +added""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        assertThat(changed.nearestChangedLine("A.java", 40, 3)).isZero();
        assertThat(changed.nearestChangedLine("A.java", 11, 3)).isEqualTo(11);
        assertThat(changed.nearestChangedLine("Other.java", 11, 3)).isZero();
    }

    @Test
    void junk_before_the_first_hunk_is_ignored() {
        String patch = """
                diff --git a/A.java b/A.java
                index 1234567..89abcde 100644
                --- a/A.java
                +++ b/A.java
                @@ -1,1 +1,2 @@
                 package a;
                +int x;""";

        var changed = ChangedLines.from(List.of(file("A.java", patch)));

        assertThat(changed.lineCount()).isEqualTo(1);
        assertThat(changed.covers("A.java", 2)).isTrue();
    }

    @Test
    void nothing_at_all_is_handled_without_a_special_case() {
        assertThat(ChangedLines.from(null).isEmpty()).isTrue();
        assertThat(ChangedLines.from(List.of()).isEmpty()).isTrue();
        assertThat(ChangedLines.none().covers("A.java", 1)).isFalse();
        assertThat(ChangedLines.addedLinesIn(null)).isEmpty();
        assertThat(ChangedLines.addedLinesIn("   ")).isEmpty();
    }
}
