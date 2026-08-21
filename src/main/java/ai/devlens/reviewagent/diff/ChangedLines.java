package ai.devlens.reviewagent.diff;

import ai.devlens.reviewagent.github.ChangedFile;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Which lines this pull request actually added or changed, by file.
 *
 * <p>An analyser run over a checkout reports on the whole project, most of which nobody touched.
 * Posting those findings is the single fastest way to get a review bot muted, so they are
 * filtered against this before anything is published. It is also what keeps GitHub from
 * refusing the request: an inline comment on a line outside the diff is a 422.
 *
 * <p>Built from the per-file {@code patch} that GitHub returns with the file list, rather than
 * from the whole-pull-request diff. The per-file patches are already fetched, they need no
 * {@code diff --git} header parsing, and GitHub has already decided where one file ends and the
 * next begins — which is the part of diff parsing that goes wrong.
 *
 * <p>Only the new side is recorded. A finding is about code that exists, and code that exists
 * is on the right-hand side of the diff.
 */
public final class ChangedLines {

    /** {@code @@ -oldStart,oldCount +newStart,newCount @@ optional heading}. Counts are optional. */
    private static final Pattern HUNK_HEADER =
            Pattern.compile("^@@ -(\\d+)(?:,(\\d+))? \\+(\\d+)(?:,(\\d+))? @@.*$");

    private final Map<String, NavigableSet<Integer>> byPath;

    private ChangedLines(Map<String, NavigableSet<Integer>> byPath) {
        this.byPath = byPath;
    }

    public static ChangedLines none() {
        return new ChangedLines(Map.of());
    }

    public static ChangedLines from(List<ChangedFile> files) {
        Map<String, NavigableSet<Integer>> byPath = new TreeMap<>();
        if (files == null) {
            return new ChangedLines(byPath);
        }
        for (ChangedFile file : files) {
            if (file == null || file.isDeleted() || !file.hasPatch() || file.path().isEmpty()) {
                continue; // nothing on the new side to comment on
            }
            NavigableSet<Integer> lines = addedLinesIn(file.patch());
            if (!lines.isEmpty()) {
                byPath.put(normalise(file.path()), lines);
            }
        }
        return new ChangedLines(byPath);
    }

    /**
     * Walks one file's hunks and collects the new-file line numbers that were added.
     *
     * <p>The rule is simply which characters advance the new-side counter: a context line and an
     * added line both do, a removed line does not, and {@code \ No newline at end of file} is a
     * note about the previous line rather than a line of its own.
     */
    static NavigableSet<Integer> addedLinesIn(String patch) {
        NavigableSet<Integer> added = new TreeSet<>();
        if (patch == null || patch.isBlank()) {
            return added;
        }
        int newLine = 0;
        boolean inHunk = false;

        String[] lines = patch.split("\n", -1);
        // A patch that ends in a newline splits to a trailing empty string. Counting that as a
        // context line advances the new-side counter one past the end of the file.
        int end = lines.length;
        if (end > 0 && lines[end - 1].isEmpty()) {
            end--;
        }

        for (int i = 0; i < end; i++) {
            String line = lines[i];
            if (line.startsWith("@@")) {
                Matcher header = HUNK_HEADER.matcher(stripCarriageReturn(line));
                if (header.matches()) {
                    newLine = Integer.parseInt(header.group(3));
                    inHunk = true;
                } else {
                    inHunk = false; // an @@ we do not understand: skip until the next real hunk
                }
                continue;
            }
            if (!inHunk) {
                continue; // "diff --git", "index", "--- a/x", "+++ b/x", "Binary files differ"
            }
            if (line.isEmpty()) {
                // git writes a single space for an empty context line, so a truly empty line
                // here means the text lost its trailing space somewhere on the way in. It is
                // still a context line, and the new side still advances past it.
                newLine++;
                continue;
            }
            switch (line.charAt(0)) {
                case '+' -> added.add(newLine++);
                case '-' -> { /* removed: the new side does not advance */ }
                case '\\' -> { /* "\ No newline at end of file" */ }
                default -> newLine++; // context
            }
        }
        return added;
    }

    /** True when this exact line of this file is part of the diff, so a comment will stick. */
    public boolean covers(String path, int line) {
        NavigableSet<Integer> lines = byPath.get(normalise(path));
        return lines != null && lines.contains(line);
    }

    /** True when the file was touched at all, even if the line in question was not. */
    public boolean touches(String path) {
        return byPath.containsKey(normalise(path));
    }

    /**
     * The nearest changed line within {@code tolerance} lines, or 0 if there is none.
     *
     * <p>Analysers and diffs disagree by a line or two more often than you would like — a
     * finding reported on the closing brace of a method the pull request added, for instance.
     * Nudging it onto the nearest changed line keeps a real finding visible instead of dropping
     * it. The tolerance is small on purpose: past a few lines it stops being the same code.
     */
    public int nearestChangedLine(String path, int line, int tolerance) {
        NavigableSet<Integer> lines = byPath.get(normalise(path));
        if (lines == null || lines.isEmpty() || line <= 0 || tolerance < 0) {
            return 0;
        }
        if (lines.contains(line)) {
            return line;
        }
        Integer below = lines.floor(line);
        Integer above = lines.ceiling(line);
        int best = 0;
        int bestDistance = Integer.MAX_VALUE;
        if (below != null && line - below <= tolerance) {
            best = below;
            bestDistance = line - below;
        }
        if (above != null && above - line <= tolerance && above - line < bestDistance) {
            best = above;
        }
        return best;
    }

    public Set<String> paths() {
        return byPath.keySet();
    }

    public int lineCount() {
        return byPath.values().stream().mapToInt(Set::size).sum();
    }

    public boolean isEmpty() {
        return byPath.isEmpty();
    }

    /**
     * Analysers report paths relative to wherever they were pointed, and GitHub reports them
     * relative to the repository root. Leading {@code ./}, {@code /} and the {@code a/} and
     * {@code b/} diff prefixes are all noise; backslashes are a Windows accident.
     */
    static String normalise(String path) {
        if (path == null) {
            return "";
        }
        String cleaned = path.trim().replace('\\', '/');
        while (cleaned.startsWith("./")) {
            cleaned = cleaned.substring(2);
        }
        if (cleaned.startsWith("a/") || cleaned.startsWith("b/")) {
            cleaned = cleaned.substring(2);
        }
        while (cleaned.startsWith("/")) {
            cleaned = cleaned.substring(1);
        }
        return cleaned;
    }

    private static String stripCarriageReturn(String line) {
        return line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
    }

    @Override
    public String toString() {
        return "ChangedLines[" + byPath.size() + " files, " + lineCount() + " lines]";
    }

    /** Kept package-visible for tests that want to inspect the map directly. */
    Map<String, NavigableSet<Integer>> asMap() {
        return new HashMap<>(byPath);
    }
}
