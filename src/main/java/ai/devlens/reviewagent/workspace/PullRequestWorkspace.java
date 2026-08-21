package ai.devlens.reviewagent.workspace;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.Comparator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A checkout of one pull request on disk, and the promise that it will be gone afterwards.
 *
 * <p>{@link AutoCloseable} so that "deleted after every run" is enforced by the language rather
 * than by remembering. The directory holds a stranger's code; leaving it behind on a host that
 * also holds the GitHub token is precisely the arrangement this project exists to avoid.
 */
public final class PullRequestWorkspace implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(PullRequestWorkspace.class);

    private final Path root;
    private final String describes;
    private final int fileCount;

    PullRequestWorkspace(Path root, String describes, int fileCount) {
        this.root = root;
        this.describes = describes;
        this.fileCount = fileCount;
    }

    /**
     * Wraps a directory that already exists.
     *
     * <p>For tests, and for any future source of a checkout that is not a downloaded archive.
     * Note that closing it still deletes the directory — that is the promise of the type, and a
     * caller handing over a directory it wants to keep is the one making the mistake.
     */
    public static PullRequestWorkspace over(Path root, String describes, int fileCount) {
        return new PullRequestWorkspace(root, describes, fileCount);
    }

    /** The directory to mount into the sandbox, read-only. */
    public Path root() {
        return root;
    }

    public int fileCount() {
        return fileCount;
    }

    public String describes() {
        return describes;
    }

    /**
     * How many of these repository-relative paths are actually present in the checkout.
     *
     * <p>This is the answer to the most dangerous failure this pipeline has. An analyser that
     * scans an empty or wrongly-shaped directory exits 0 and emits well-formed SARIF with no
     * results — byte-identical to a genuinely clean pull request. Silence would then be reported
     * as "nothing to flag" on code nobody ever opened.
     *
     * <p>So rather than trusting the analyser to admit it read nothing, the checkout is checked
     * against the files GitHub says the pull request changes. Zero overlap means the checkout is
     * wrong — an empty archive, a wrapper directory that was not the shape we expected, a ref
     * that resolved to something else — and the honest answer is that the review is unavailable.
     */
    public int countPresent(Collection<String> repositoryPaths) {
        if (repositoryPaths == null || repositoryPaths.isEmpty()) {
            return 0;
        }
        Path base = root.toAbsolutePath().normalize();
        int present = 0;
        for (String path : repositoryPaths) {
            if (path == null || path.isBlank()) {
                continue;
            }
            Path candidate;
            try {
                candidate = base.resolve(path).normalize();
            } catch (RuntimeException notAPath) {
                continue;
            }
            // These paths came from a pull request too, so the containment check applies here
            // exactly as it does during extraction.
            if (candidate.startsWith(base) && Files.isRegularFile(candidate)) {
                present++;
            }
        }
        return present;
    }

    @Override
    public void close() {
        deleteRecursively(root);
    }

    static void deleteRecursively(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (var walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException stubborn) {
                    log.warn("could not delete {}: {}", path, stubborn.getMessage());
                }
            });
        } catch (IOException e) {
            log.warn("could not clean up the workspace at {}: {}", root, e.getMessage());
        }
    }
}
