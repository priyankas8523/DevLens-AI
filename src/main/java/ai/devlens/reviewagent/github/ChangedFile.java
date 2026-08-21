package ai.devlens.reviewagent.github;

import java.util.Locale;

/** One file in a pull request, with the unified diff hunk GitHub returns for it. */
public record ChangedFile(
        String path,
        String previousPath,
        String status,
        int additions,
        int deletions,
        String patch
) {

    public ChangedFile {
        path = path == null ? "" : path;
        previousPath = previousPath == null ? "" : previousPath;
        status = status == null ? "" : status;
        patch = patch == null ? "" : patch;
    }

    public boolean isJava() {
        return path.toLowerCase(Locale.ROOT).endsWith(".java");
    }

    public boolean isDeleted() {
        return "removed".equals(status);
    }

    /** GitHub omits the patch for very large or binary files; there is nothing to review then. */
    public boolean hasPatch() {
        return !patch.isBlank();
    }
}
