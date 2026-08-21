package ai.devlens.reviewagent.workspace;

/**
 * How much of a stranger's repository this machine is willing to hold.
 *
 * <p>Every number here is a refusal to trust a claim made by the archive. The defaults are sized
 * for a Java service: comfortably above any real repository, comfortably below anything that
 * would fill a disk.
 *
 * @param maxDownloadBytes the compressed archive, capped as it arrives
 * @param maxTotalBytes    everything it expands to
 * @param maxFileBytes     any one file, so a single bomb cannot use the whole budget
 * @param maxEntries       how many files and directories, against inode exhaustion
 */
public record ArchiveLimits(
        long maxDownloadBytes,
        long maxTotalBytes,
        long maxFileBytes,
        int maxEntries
) {

    private static final long MB = 1024L * 1024L;

    public ArchiveLimits {
        maxDownloadBytes = maxDownloadBytes <= 0 ? 200 * MB : maxDownloadBytes;
        maxTotalBytes = maxTotalBytes <= 0 ? 1024 * MB : maxTotalBytes;
        maxFileBytes = maxFileBytes <= 0 ? 64 * MB : maxFileBytes;
        maxEntries = maxEntries <= 0 ? 50_000 : maxEntries;
    }

    public static ArchiveLimits defaults() {
        return new ArchiveLimits(0, 0, 0, 0);
    }
}
