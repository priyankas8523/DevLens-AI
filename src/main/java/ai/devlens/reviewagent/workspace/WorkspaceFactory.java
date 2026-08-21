package ai.devlens.reviewagent.workspace;

import ai.devlens.reviewagent.github.GitHubClient;
import ai.devlens.reviewagent.github.RepoRef;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Puts a pull request's source on disk, safely, and hands back something that cleans up after
 * itself.
 *
 * <p>Two steps, and keeping them apart is the design. {@link GitHubClient} asks the API — with a
 * token — for the address of the archive. {@link ArchiveDownloader} then fetches it with no
 * token at all, from a host on a short list. So the credential is used only to obtain a signed
 * URL, and never travels to the machine that serves several hundred megabytes of somebody
 * else's code.
 *
 * <p>Downloading is not running. Nothing in this class executes, interprets or evaluates
 * anything it fetched; the archive is bytes until an analyser reads it inside the sandbox.
 */
@Component
public class WorkspaceFactory {

    private static final Logger log = LoggerFactory.getLogger(WorkspaceFactory.class);
    private static final String WORKSPACE_PREFIX = "devlens-";

    private final GitHubClient github;
    private final ArchiveDownloader downloader;
    private final ArchiveLimits limits;

    // Two constructors, so Spring is told which one is the real one.
    @Autowired
    public WorkspaceFactory(GitHubClient github, ArchiveDownloader downloader) {
        this(github, downloader, ArchiveLimits.defaults());
    }

    WorkspaceFactory(GitHubClient github, ArchiveDownloader downloader, ArchiveLimits limits) {
        this.github = github;
        this.downloader = downloader;
        this.limits = limits;
    }

    /**
     * @param ref the head commit sha of the pull request — a sha rather than a branch name, so
     *            that what is reviewed is what was seen, even if someone pushes mid-review
     */
    public PullRequestWorkspace checkout(long installationId, RepoRef repo, int number, String ref) {
        Path base;
        try {
            base = Files.createTempDirectory(WORKSPACE_PREFIX + repo.name() + "-" + number + "-");
        } catch (IOException e) {
            throw new SafeZip.HostileArchive("could not create a workspace directory");
        }
        Path archive = base.resolve("source.zip");
        Path source = base.resolve("source");

        try {
            Files.createDirectories(source);

            String url = github.archiveLocation(installationId, repo, ref);
            long bytes = downloader.download(url, archive, limits.maxDownloadBytes());
            int files = SafeZip.extract(archive, source, limits);

            // The archive itself is not needed once unpacked, and it is not mounted anywhere.
            Files.deleteIfExists(archive);

            log.info("checked out {}#{} at {}: {} files from {} bytes",
                    repo.fullName(), number, shortSha(ref), files, bytes);
            return new PullRequestWorkspace(source, repo.fullName() + "#" + number, files);

        } catch (RuntimeException | IOException e) {
            // Nothing half-extracted is left behind for the next run to trip over.
            PullRequestWorkspace.deleteRecursively(base);
            if (e instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new SafeZip.HostileArchive("could not prepare the workspace");
        }
    }

    private static String shortSha(String ref) {
        String value = ref == null ? "" : ref;
        return value.length() > 7 ? value.substring(0, 7) : value;
    }
}
