package ai.devlens.reviewagent.domain;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class FindingTest {

    private static Finding at(int line, String title) {
        return new Finding("src/main/java/com/acme/RefundService.java", line, line,
                Severity.BLOCKER, Category.SECURITY, title,
                "a retry refunds the customer twice", "check externalReference first",
                90, FindingSource.model());
    }

    @Test
    @DisplayName("the fingerprint survives the code moving up or down the file")
    void fingerprintIgnoresLineNumbers() {
        // Otherwise any unrelated edit above would resurrect a dismissed finding.
        assertEquals(at(88, "refund is not idempotent").fingerprint(),
                at(140, "refund is not idempotent").fingerprint());
    }

    @Test
    @DisplayName("the fingerprint survives trivial rewording and renumbering")
    void fingerprintIgnoresCosmeticChanges() {
        assertEquals(at(88, "Refund   is not idempotent").fingerprint(),
                at(88, "refund is not idempotent").fingerprint());
        assertEquals(at(88, "3 queries per order").fingerprint(),
                at(88, "500 queries per order").fingerprint());
    }

    @Test
    @DisplayName("a genuinely different problem gets a different fingerprint")
    void fingerprintDistinguishesRealDifferences() {
        assertNotEquals(at(88, "refund is not idempotent").fingerprint(),
                at(88, "missing permission check").fingerprint());
    }

    @Test
    @DisplayName("a finding must say something")
    void requiresATitle() {
        assertThrows(IllegalArgumentException.class,
                () -> new Finding("A.java", 1, 1, Severity.INFO, Category.TESTS,
                        "  ", "", "", 50, FindingSource.model()));
    }

    @Test
    @DisplayName("confidence outside 0..100 is a bug in the caller, not something to clamp silently")
    void validatesConfidence() {
        assertThrows(IllegalArgumentException.class,
                () -> new Finding("A.java", 1, 1, Severity.INFO, Category.TESTS,
                        "x", "", "", 101, FindingSource.model()));
    }

    @Test
    @DisplayName("the display location is short enough for a chat card")
    void formatsLocation() {
        assertEquals("RefundService.java : 88", at(88, "x").location());
    }

    @Test
    @DisplayName("the verdict line reads like a human wrote it")
    void buildsVerdict() {
        Finding blocker = at(88, "refund is not idempotent");
        Finding minor = new Finding("A.java", 4, 4, Severity.MINOR, Category.PERFORMANCE,
                "one query per order", "", "", 70, FindingSource.model());

        assertEquals("looks good", new ReviewResult("PR #47", "", List.of(), Duration.ZERO).verdict());
        assertEquals("1 suggestion", new ReviewResult("PR #47", "", List.of(minor), Duration.ZERO).verdict());
        assertEquals("1 must fix", new ReviewResult("PR #45", "", List.of(blocker), Duration.ZERO).verdict());
        assertEquals("1 must fix, 1 suggestion",
                new ReviewResult("PR #45", "", List.of(blocker, minor), Duration.ZERO).verdict());
    }

    @Test
    @DisplayName("findings come out worst first so the chat card leads with what matters")
    void sortsWorstFirst() {
        Finding minor = new Finding("A.java", 4, 4, Severity.MINOR, Category.PERFORMANCE,
                "one query per order", "", "", 70, FindingSource.model());
        Finding blocker = at(88, "refund is not idempotent");

        ReviewResult result = new ReviewResult("PR #45", "", List.of(minor, blocker), Duration.ZERO);
        assertEquals(Severity.BLOCKER, result.findings().get(0).severity());
        assertEquals(1, result.blocking().size());
        assertTrue(!result.clean());
    }
}
