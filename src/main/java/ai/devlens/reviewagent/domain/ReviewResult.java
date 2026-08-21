package ai.devlens.reviewagent.domain;

import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/** Everything one review produced: what the chat card and the PR comments are built from. */
public record ReviewResult(
        String subject,
        String summary,
        List<Finding> findings,
        Duration took
) {

    private static final Comparator<Finding> WORST_FIRST =
            Comparator.comparingInt((Finding f) -> f.severity().rank())
                    .thenComparing(Comparator.comparingInt(Finding::confidence).reversed())
                    .thenComparing(Finding::file)
                    .thenComparingInt(Finding::startLine);

    public ReviewResult {
        Objects.requireNonNull(findings, "findings");
        findings = findings.stream().sorted(WORST_FIRST).toList();
        subject = subject == null ? "" : subject;
        summary = summary == null ? "" : summary;
        took = took == null ? Duration.ZERO : took;
    }

    public List<Finding> blocking() {
        return findings.stream().filter(f -> f.severity().blocksMerge()).toList();
    }

    public boolean clean() {
        return blocking().isEmpty();
    }

    /** The one line that goes to Google Chat, for example {@code 2 must fix, 1 suggestion}. */
    public String verdict() {
        int blockers = blocking().size();
        int others = findings.size() - blockers;
        if (blockers == 0 && others == 0) {
            return "looks good";
        }
        if (blockers == 0) {
            return others + (others == 1 ? " suggestion" : " suggestions");
        }
        String head = blockers + " must fix";
        return others == 0 ? head : head + ", " + others + (others == 1 ? " suggestion" : " suggestions");
    }
}
