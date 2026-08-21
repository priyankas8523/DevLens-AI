package ai.devlens.reviewagent.analysis;

import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/**
 * Makes the SARIF that comes out of a container agree with the repository it came from.
 *
 * <p>Three mismatches, all of which look trivial and all of which silently break the review if
 * left alone:
 *
 * <ul>
 *   <li><b>Paths.</b> An analyser reports where the file was <em>mounted</em>. PMD says
 *       {@code file:///workspace/src/main/java/A.java}, Semgrep says {@code /workspace/src/...},
 *       and GitHub has never heard of {@code /workspace}. A finding whose path does not match a
 *       path in the pull request is a finding that gets silently dropped.
 *   <li><b>Tool names.</b> Semgrep calls itself "Semgrep OSS" in SARIF, so an unedited label
 *       reads {@code semgrep oss:java.lang...}. It is one word in every other context.
 *   <li><b>Rule ids.</b> Semgrep prefixes every rule with the directory the rules were loaded
 *       from, which for us means every finding is labelled {@code devlens-rules.something} —
 *       an implementation detail of our own image, leaking into a human's screen.
 * </ul>
 *
 * <p>None of this changes what was found or who found it. {@link FindingSource.Kind} stays
 * {@code TOOL} and the confidence stays 100: these are still facts with a rule id behind them.
 */
public final class SarifNormaliser {

    private static final String FILE_SCHEME = "file://";

    private SarifNormaliser() {
    }

    /**
     * @param containerRoot where the workspace was mounted, normally {@code /workspace}
     * @param rulePrefix    a leading rule-id fragment to drop, or empty to keep rule ids as they are
     */
    public static List<Finding> normalise(List<Finding> findings, String containerRoot, String rulePrefix) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }
        return findings.stream()
                .map(f -> f.withFile(repositoryPath(f.file(), containerRoot)))
                .map(f -> f.withSource(tidySource(f.source(), rulePrefix)))
                .toList();
    }

    /**
     * Turns whatever the analyser said into a path relative to the repository root.
     *
     * <p>Deliberately forgiving about the shape of the input, because the two analysers we run
     * already disagree with each other and the third will disagree with both.
     */
    static String repositoryPath(String reported, String containerRoot) {
        if (reported == null || reported.isBlank()) {
            return "";
        }
        String path = reported.trim().replace('\\', '/');

        if (path.toLowerCase(Locale.ROOT).startsWith(FILE_SCHEME)) {
            path = path.substring(FILE_SCHEME.length());
            // file:///workspace/... leaves a leading slash, which is what we want to keep for now
        }
        path = decodePercentEscapes(path);

        String root = (containerRoot == null || containerRoot.isBlank()) ? "/workspace" : containerRoot;
        root = root.replace('\\', '/');
        if (root.endsWith("/")) {
            root = root.substring(0, root.length() - 1);
        }
        if (path.startsWith(root + "/")) {
            path = path.substring(root.length() + 1);
        } else if (path.equals(root)) {
            return "";
        }
        while (path.startsWith("./")) {
            path = path.substring(2);
        }
        while (path.startsWith("/")) {
            path = path.substring(1);
        }
        return path;
    }

    /** A path with a space in it arrives as {@code %20}; a path with a percent in it does not. */
    private static String decodePercentEscapes(String path) {
        if (path.indexOf('%') < 0) {
            return path;
        }
        try {
            // URLDecoder also turns "+" into a space, which is wrong for a path, so it is put back.
            return URLDecoder.decode(path.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException notEscaped) {
            return path; // a stray % that is not an escape: leave the path exactly as it came
        }
    }

    private static FindingSource tidySource(FindingSource source, String rulePrefix) {
        if (source.kind() != FindingSource.Kind.TOOL) {
            return source;
        }
        return FindingSource.tool(shortToolName(source.tool()), stripPrefix(source.ruleId(), rulePrefix));
    }

    /** "Semgrep OSS" is semgrep; "PMD" is pmd. The first word is the name in every case so far. */
    static String shortToolName(String tool) {
        if (tool == null || tool.isBlank()) {
            return "unknown-tool";
        }
        String first = tool.trim().split("\\s+")[0];
        return first.toLowerCase(Locale.ROOT);
    }

    static String stripPrefix(String ruleId, String prefix) {
        if (ruleId == null || prefix == null || prefix.isBlank()) {
            return ruleId == null ? "" : ruleId;
        }
        String withDot = prefix.endsWith(".") ? prefix : prefix + ".";
        return ruleId.startsWith(withDot) ? ruleId.substring(withDot.length()) : ruleId;
    }
}
