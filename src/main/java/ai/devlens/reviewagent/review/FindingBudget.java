package ai.devlens.reviewagent.review;

import ai.devlens.reviewagent.diff.ChangedLines;
import ai.devlens.reviewagent.domain.Finding;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Decides which findings a human actually sees.
 *
 * <p>A bot that gets ignored has failed, however clever it is, and the way review bots get
 * ignored is volume. An analyser over a whole checkout returns findings about code nobody in
 * this pull request touched — all of them true, none of them this author's business today.
 *
 * <p>So: keep what lands on a changed line, deduplicate, sort worst first, and show only the
 * first few inline. The remainder are not thrown away, they are folded into the summary, which
 * is the difference between being concise and being misleading.
 *
 * <p>Filtering to the diff is also what keeps GitHub from rejecting the whole review. An inline
 * comment on a line outside the diff is a 422 for the entire request, so one stray finding
 * would lose every other comment with it.
 */
public final class FindingBudget {

    /**
     * How far a finding may be nudged onto a changed line.
     *
     * <p>Analysers and diffs disagree by a line or two more often than you would like — a rule
     * reported on a method's signature when the pull request changed its body, say. Two lines
     * rescues those; more than that and it is no longer the same piece of code.
     */
    private static final int LINE_TOLERANCE = 2;

    private FindingBudget() {
    }

    /**
     * @param inline           what to attach to lines of the diff, worst first, already capped
     * @param folded           real findings that did not fit the cap; they go in the summary
     * @param outsideTheDiff   how many were dropped for being about untouched code
     */
    public record Budgeted(List<Finding> inline, List<Finding> folded, int outsideTheDiff) {

        public Budgeted {
            inline = List.copyOf(inline);
            folded = List.copyOf(folded);
        }

        public int shown() {
            return inline.size() + folded.size();
        }

        public boolean nothingToSay() {
            return inline.isEmpty() && folded.isEmpty();
        }
    }

    private static final Comparator<Finding> WORST_FIRST =
            Comparator.comparingInt((Finding f) -> f.severity().rank())
                    .thenComparing(Comparator.comparingInt(Finding::confidence).reversed())
                    .thenComparing(Finding::file)
                    .thenComparingInt(Finding::startLine);

    public static Budgeted apply(List<Finding> findings, ChangedLines changed, int maxInline) {
        if (findings == null || findings.isEmpty()) {
            return new Budgeted(List.of(), List.of(), 0);
        }
        int cap = Math.max(1, maxInline);
        List<Finding> onChangedLines = new ArrayList<>();
        int dropped = 0;

        for (Finding finding : findings) {
            int line = changed.nearestChangedLine(finding.file(), finding.startLine(), LINE_TOLERANCE);
            if (line == 0) {
                dropped++;
                continue;
            }
            onChangedLines.add(line == finding.startLine() ? finding : finding.withLine(line));
        }

        List<Finding> unique = deduplicate(onChangedLines);
        unique.sort(WORST_FIRST);

        List<Finding> inline = unique.subList(0, Math.min(cap, unique.size()));
        List<Finding> folded = unique.subList(Math.min(cap, unique.size()), unique.size());
        return new Budgeted(inline, folded, dropped);
    }

    /**
     * Two analysers finding the same thing is one thing.
     *
     * <p>Keyed on the finding's own fingerprint plus the line, so the same rule firing twice in
     * one file is still two findings, while PMD and SpotBugs both noticing one unclosed
     * connection is one. The first to arrive wins, and since nothing is sorted yet that is
     * simply the analyser that ran first — which is fine, because they are saying the same
     * thing about the same line.
     */
    private static List<Finding> deduplicate(List<Finding> findings) {
        Set<String> seen = new LinkedHashSet<>();
        List<Finding> unique = new ArrayList<>();
        for (Finding f : findings) {
            if (seen.add(f.fingerprint() + "@" + f.startLine())) {
                unique.add(f);
            }
        }
        return unique;
    }
}
