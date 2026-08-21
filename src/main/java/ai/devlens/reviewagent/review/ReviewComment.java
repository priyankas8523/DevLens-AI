package ai.devlens.reviewagent.review;

import ai.devlens.reviewagent.analysis.AnalysisOutcome;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.Severity;
import ai.devlens.reviewagent.security.UntrustedText;
import java.time.Duration;
import java.util.List;

/**
 * Turns findings into the two things a human reads: one comment on the conversation, and a few
 * comments on lines.
 *
 * <p>Every finding here came out of a container that read a stranger's code, and analyser
 * messages quote that code — PMD names the variable, Semgrep prints the offending line. So the
 * text is treated as outsider text on the way out: invisible characters removed, and the few
 * characters that could forge structure in a Markdown comment neutralised. A crafted identifier
 * does not get to impersonate the bot's own headings.
 *
 * <p>The tone is deliberately flat. Every line in this comment is traceable to a rule id, and
 * saying so plainly is what earns the next review a reader.
 */
public final class ReviewComment {

    private static final String SIGNATURE = "DevLens AI";
    private static final int MAX_MESSAGE_CHARS = 400;

    private ReviewComment() {
    }

    /**
     * The single comment on the pull request conversation.
     *
     * <p>It does not repeat the pull request title. The comment is already attached to the pull
     * request, and a bot that restates what is on the screen above it is a bot people scroll past.
     */
    public static String summary(FindingBudget.Budgeted budgeted, AnalysisOutcome outcome) {
        StringBuilder out = new StringBuilder();
        out.append("### ").append(SIGNATURE).append(" — ").append(verdict(budgeted)).append("\n\n");

        if (budgeted.nothingToSay()) {
            out.append("Nothing to flag on the lines this pull request changes.\n");
        } else if (!budgeted.inline().isEmpty()) {
            out.append("The ").append(budgeted.inline().size() == 1 ? "note" : "notes")
                    .append(" below ")
                    .append(budgeted.inline().size() == 1 ? "is" : "are")
                    .append(" attached to the relevant ")
                    .append(budgeted.inline().size() == 1 ? "line" : "lines").append(".\n");
        }

        if (!budgeted.folded().isEmpty()) {
            out.append("\n<details><summary>")
                    .append(budgeted.folded().size())
                    .append(budgeted.folded().size() == 1 ? " more finding" : " more findings")
                    .append(", not shown inline</summary>\n\n");
            for (Finding f : budgeted.folded()) {
                out.append("- **").append(label(f.severity())).append("** · `")
                        .append(escape(f.location())).append("` — ")
                        .append(escape(shorten(f.title())))
                        .append("  <sub>").append(escape(f.source().label())).append("</sub>\n");
            }
            out.append("\n</details>\n");
        }

        out.append('\n').append(footer(budgeted, outcome));
        return out.toString();
    }

    /** The body of one comment attached to a line. */
    public static String inlineBody(Finding finding) {
        return "**" + label(finding.severity()) + " · " + finding.category().name().replace('_', ' ') + "** — "
                + escape(shorten(finding.title()))
                + "\n\n<sub>" + escape(finding.source().label()) + " · " + SIGNATURE + "</sub>";
    }

    /**
     * What to say when the sandbox could not produce a review.
     *
     * <p>Hard rule seven made visible. Silence would read as approval, and an unsandboxed
     * fallback is not on the table, so the honest answer is that nothing was checked.
     */
    public static String unavailable(String reason) {
        return "### " + SIGNATURE + " — review unavailable\n\n"
                + "Nothing was checked on this pull request, so treat it as unreviewed rather than clean.\n\n"
                + "<sub>" + escape(shorten(reason)) + "</sub>";
    }

    private static String verdict(FindingBudget.Budgeted budgeted) {
        long blockers = budgeted.inline().stream().filter(f -> f.severity().blocksMerge()).count()
                + budgeted.folded().stream().filter(f -> f.severity().blocksMerge()).count();
        int others = budgeted.shown() - (int) blockers;

        if (blockers == 0 && others == 0) {
            return "nothing to flag";
        }
        if (blockers == 0) {
            return others + (others == 1 ? " suggestion" : " suggestions");
        }
        String head = blockers + " must fix";
        return others == 0 ? head : head + ", " + others + (others == 1 ? " suggestion" : " suggestions");
    }

    private static String footer(FindingBudget.Budgeted budgeted, AnalysisOutcome outcome) {
        StringBuilder footer = new StringBuilder("<sub>");
        footer.append(outcome.describeCoverage());
        footer.append(" · ").append(seconds(outcome.took()));

        if (budgeted.outsideTheDiff() > 0) {
            footer.append(" · ").append(budgeted.outsideTheDiff())
                    .append(budgeted.outsideTheDiff() == 1
                            ? " finding elsewhere in the project was left alone"
                            : " findings elsewhere in the project were left alone");
        }
        footer.append(" · every line above has a rule id behind it, none of it is a guess</sub>");
        return footer.toString();
    }

    private static String seconds(Duration took) {
        long millis = took == null ? 0 : took.toMillis();
        return millis < 1000 ? millis + "ms" : (millis / 1000) + "s";
    }

    private static String label(Severity severity) {
        return switch (severity) {
            case BLOCKER -> "must fix";
            case MAJOR -> "major";
            case MINOR -> "minor";
            case INFO -> "note";
        };
    }

    private static String shorten(String text) {
        String value = text == null ? "" : text.strip();
        if (value.length() <= MAX_MESSAGE_CHARS) {
            return value;
        }
        return value.substring(0, MAX_MESSAGE_CHARS).strip() + "…";
    }

    /**
     * Removes hidden characters and defuses the handful that could forge structure.
     *
     * <p>Not {@code UntrustedText.forMarkdown}, which escapes far more aggressively and is right
     * for a pull request title written entirely by an outsider. This is analyser output that
     * happens to quote code, so the goal is for it to stay readable while being unable to open a
     * heading, a table row, or a code fence.
     */
    public static String escape(String text) {
        String cleaned = UntrustedText.strip(text);
        StringBuilder out = new StringBuilder(cleaned.length() + 8);
        boolean startOfLine = true;
        for (int i = 0; i < cleaned.length(); i++) {
            char c = cleaned.charAt(i);
            switch (c) {
                case '`' -> out.append('\''); // a backtick could open a code fence
                case '|' -> out.append("\\|"); // a pipe could open a table cell
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;"); // also stops a blockquote marker
                case '\n' -> out.append(' ');
                case '#' -> {
                    if (startOfLine) {
                        out.append("\\#");
                    } else {
                        out.append('#');
                    }
                }
                default -> out.append(c);
            }
            startOfLine = c == '\n';
        }
        return out.toString();
    }

}
