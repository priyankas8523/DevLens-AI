package ai.devlens.reviewagent.workspace;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Unpacks an archive written by someone who would like to own this machine.
 *
 * <p>Extraction is one of those operations that is four lines long and wrong in six ways. Every
 * check below closes a documented attack:
 *
 * <ul>
 *   <li><b>Path traversal.</b> An entry named {@code ../../../../etc/cron.d/x} writes outside the
 *       destination. The defence is to resolve the entry against the destination, normalise, and
 *       then verify the result is still underneath it — in that order. Checking the entry name
 *       for {@code ..} before resolving is the version that gets bypassed, because
 *       {@code a/../../b} contains no leading {@code ..} and still escapes.
 *   <li><b>Absolute paths.</b> {@code /etc/passwd} resolves to itself and ignores the
 *       destination entirely, so absolute and drive-letter entries are refused outright.
 *   <li><b>Decompression bombs.</b> A few kilobytes can expand to terabytes, so the total is
 *       counted as it is written and the extraction is abandoned mid-entry when it goes over.
 *       The entry's declared size is not trusted; the bytes actually written are counted.
 *   <li><b>Inode exhaustion.</b> Millions of empty files fill a disk without any single one
 *       being large, so the number of entries is capped as well as their size.
 *   <li><b>Windows names.</b> {@code CON}, {@code NUL}, {@code AUX} and friends are devices, not
 *       files, and a backslash inside an entry name is a directory separator on Windows and a
 *       legal filename character elsewhere. Both are refused rather than reinterpreted.
 * </ul>
 *
 * <p>Zip rather than tar is a security decision as much as a dependency one. Java reads zip out
 * of the box, and — more usefully — a zip entry cannot be a symlink, so the entire class of
 * "extract a symlink to /etc, then write through it" attacks does not arise.
 */
public final class SafeZip {

    private static final Logger log = LoggerFactory.getLogger(SafeZip.class);
    private static final int BUFFER = 64 * 1024;

    /** Reserved device names on Windows, which are not files however they are spelled. */
    private static final Set<String> WINDOWS_DEVICES = Set.of(
            "con", "prn", "aux", "nul",
            "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
            "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9");

    private SafeZip() {
    }

    /**
     * Extracts {@code archive} into {@code destination}, dropping the single wrapper directory
     * GitHub puts around the repository.
     *
     * @return how many files were written
     */
    public static int extract(Path archive, Path destination, ArchiveLimits limits) {
        Path root = destination.toAbsolutePath().normalize();
        long totalBytes = 0;
        int files = 0;
        int skipped = 0;

        try (InputStream in = Files.newInputStream(archive);
             ZipInputStream zip = new ZipInputStream(in)) {

            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                if (files + skipped >= limits.maxEntries()) {
                    throw new HostileArchive(
                            "the archive holds more than " + limits.maxEntries() + " entries");
                }
                // The raw name is judged before the wrapper directory is stripped. Stripping
                // first would turn "/etc/cron.d/evil" into "etc/cron.d/evil" — a relative path
                // that then passes every later check, because the leading slash was eaten as
                // though it were the wrapper.
                if (rejectedOutright(entry.getName())) {
                    skipped++;
                    continue;
                }
                String relative = stripLeadingDirectory(entry.getName());
                if (relative.isEmpty()) {
                    continue; // the wrapper directory itself
                }
                Path target = safeTarget(root, relative);
                if (target == null) {
                    skipped++;
                    continue;
                }
                if (entry.isDirectory()) {
                    Files.createDirectories(target);
                    continue;
                }
                Files.createDirectories(target.getParent());
                long written = copyCapped(zip, target, limits.maxFileBytes(),
                        limits.maxTotalBytes() - totalBytes);
                totalBytes += written;
                files++;
            }
        } catch (HostileArchive e) {
            throw e;
        } catch (IOException e) {
            throw new HostileArchive("the archive could not be read (" + e.getClass().getSimpleName() + ")");
        }

        if (files == 0) {
            throw new HostileArchive("the archive contained no files");
        }
        if (skipped > 0) {
            log.warn("skipped {} archive entries that were not safe to write", skipped);
        }
        log.info("extracted {} files, {} bytes", files, totalBytes);
        return files;
    }

    /**
     * Entry names that are wrong before anything is interpreted: absolute, drive-qualified, or
     * containing a backslash whose meaning depends on which machine unpacks the archive.
     */
    static boolean rejectedOutright(String rawName) {
        if (rawName == null || rawName.isBlank()) {
            return true;
        }
        return rawName.startsWith("/")
                || rawName.startsWith("\\")
                || rawName.indexOf('\\') >= 0
                || rawName.matches("^[A-Za-z]:.*");
    }

    /**
     * Resolves an entry name inside the destination, or null if it does not belong there.
     *
     * <p>The order is the whole trick: resolve first, normalise second, compare third. Testing
     * the raw name for {@code ..} is the check people write and attackers walk around.
     */
    static Path safeTarget(Path root, String entryName) {
        if (entryName.isBlank()) {
            return null;
        }
        // A backslash means a separator on one platform and a filename character on another.
        // Rather than guess which the archive meant, refuse it.
        if (entryName.indexOf('\\') >= 0) {
            return null;
        }
        if (entryName.startsWith("/") || entryName.matches("^[A-Za-z]:.*")) {
            return null; // absolute, or drive-qualified
        }
        for (String segment : entryName.split("/")) {
            if (segment.isEmpty() || segment.equals(".") || segment.equals("..")) {
                continue; // normalise() deals with these; the containment check is the real gate
            }
            if (isWindowsDevice(segment)) {
                return null;
            }
        }
        Path candidate;
        try {
            candidate = root.resolve(entryName).normalize();
        } catch (RuntimeException invalidPath) {
            return null; // characters this filesystem will not accept at all
        }
        // Path.startsWith compares whole name elements, which is exactly why it is used here:
        // String.startsWith would let /tmp/wsevil pass a check against /tmp/ws.
        if (!candidate.startsWith(root) || candidate.equals(root)) {
            return null;
        }
        return candidate;
    }

    private static boolean isWindowsDevice(String segment) {
        String bare = segment.toLowerCase(Locale.ROOT);
        int dot = bare.indexOf('.');
        if (dot > 0) {
            bare = bare.substring(0, dot); // "NUL.txt" is still the NUL device on Windows
        }
        return WINDOWS_DEVICES.contains(bare);
    }

    /**
     * GitHub wraps a repository in one directory named {@code owner-repo-shortsha}. Everything
     * downstream expects repository-root-relative paths, so that wrapper is removed here rather
     * than being guessed at by every caller.
     */
    static String stripLeadingDirectory(String entryName) {
        String name = entryName == null ? "" : entryName.replace('\\', '/');
        int slash = name.indexOf('/');
        if (slash < 0) {
            return ""; // a top-level file: part of the wrapper, or the wrapper itself
        }
        return name.substring(slash + 1);
    }

    private static long copyCapped(InputStream in, Path target, long maxFileBytes, long remainingTotal)
            throws IOException {
        if (remainingTotal <= 0) {
            throw new HostileArchive("the archive expands past the total size limit");
        }
        long written = 0;
        byte[] buffer = new byte[BUFFER];
        try (OutputStream out = Files.newOutputStream(target)) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                written += read;
                if (written > maxFileBytes) {
                    throw new HostileArchive("a single file in the archive expands past "
                            + maxFileBytes + " bytes");
                }
                if (written > remainingTotal) {
                    throw new HostileArchive("the archive expands past the total size limit");
                }
                out.write(buffer, 0, read);
            }
        }
        return written;
    }

    /** The archive is not something we are willing to unpack. Always fatal to the review. */
    public static class HostileArchive extends RuntimeException {
        public HostileArchive(String message) {
            super(message);
        }
    }
}
