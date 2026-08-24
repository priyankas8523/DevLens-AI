package ai.devlens.reviewagent.analysis;

import ai.devlens.reviewagent.domain.Finding;
import java.time.Duration;
import java.util.List;

/**
 * What the analysers between them produced, and — just as important — what they did not.
 *
 * <p>A review that quietly ran one of its two analysers looks exactly like a clean review. So
 * the failures are carried alongside the findings and said out loud in the comment, rather than
 * being logged somewhere nobody reads. "Nothing found" and "nothing looked" are different
 * sentences and a reader is entitled to know which one they are being told.
 */
public record AnalysisOutcome(
        List<Finding> findings,
        List<String> ran,
        List<Failure> failed,
        Duration took
) {

    /** Why one analyser produced nothing. The reason is already redacted and already truncated. */
    public record Failure(String analyser, String reason) {
    }

    public AnalysisOutcome {
        findings = findings == null ? List.of() : List.copyOf(findings);
        ran = ran == null ? List.of() : List.copyOf(ran);
        failed = failed == null ? List.of() : List.copyOf(failed);
        took = took == null ? Duration.ZERO : took;
    }

    public static AnalysisOutcome nothingRan(List<Failure> failures, Duration took) {
        return new AnalysisOutcome(List.of(), List.of(), failures, took);
    }
    
    //test comment

    /**
     * True when at least one analyser completed. If none did, the honest answer to the pull
     * request is "review unavailable" — never an empty list dressed up as a clean bill of health.
     */
    public boolean usable() {
        return !ran.isEmpty();
    }

    public boolean complete() {
        return failed.isEmpty() && usable();
    }

    /** For the footer of the comment: {@code pmd, semgrep} or {@code semgrep (pmd unavailable)}. */
    public String describeCoverage() {
        String ranList = ran.isEmpty() ? "nothing" : String.join(", ", ran);
        if (failed.isEmpty()) {
            return ranList;
        }
        String failedList = failed.stream().map(Failure::analyser).reduce((a, b) -> a + ", " + b).orElse("");
        return ranList + " (" + failedList + " unavailable)";
    }
}
