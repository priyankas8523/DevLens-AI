package ai.devlens.reviewagent.workspace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The archive comes from a pull request, so these tests write the archives an attacker would.
 *
 * <p>Each one is a documented escape. They assert that nothing lands outside the destination
 * directory, which is the property that matters — not that any particular check fired.
 */
class SafeZipTest {

    @TempDir
    Path tmp;

    /**
     * Builds a zip. Entry names go in verbatim, including the ones {@link ZipOutputStream}
     * would rather not write, because that is the point.
     */
    private Path zipOf(Map<String, String> entries) throws IOException {
        Path archive = tmp.resolve("archive-" + entries.hashCode() + ".zip");
        try (OutputStream out = Files.newOutputStream(archive);
             ZipOutputStream zip = new ZipOutputStream(out)) {
            for (Map.Entry<String, String> entry : entries.entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey()));
                zip.write(entry.getValue().getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
        return archive;
    }

    /** GitHub wraps everything in one directory, so every fixture here does too. */
    private static Map<String, String> wrapped(String... nameThenContent) {
        Map<String, String> entries = new LinkedHashMap<>();
        for (int i = 0; i < nameThenContent.length; i += 2) {
            entries.put("acme-billing-api-abc1234/" + nameThenContent[i], nameThenContent[i + 1]);
        }
        return entries;
    }

    private Path destination() throws IOException {
        return Files.createDirectories(tmp.resolve("out"));
    }

    // ------------------------------------------------------------- ordinary use

    @Test
    void unpacks_an_ordinary_repository() throws IOException {
        Path archive = zipOf(wrapped(
                "pom.xml", "<project/>",
                "src/main/java/A.java", "class A {}"));
        Path out = destination();

        int files = SafeZip.extract(archive, out, ArchiveLimits.defaults());

        assertThat(files).isEqualTo(2);
        assertThat(out.resolve("pom.xml")).exists();
        assertThat(out.resolve("src/main/java/A.java")).exists();
    }

    @Test
    @DisplayName("the wrapper directory GitHub adds is removed")
    void strips_the_wrapper_directory() throws IOException {
        Path archive = zipOf(wrapped("README.md", "hello"));
        Path out = destination();

        SafeZip.extract(archive, out, ArchiveLimits.defaults());

        // Not out/acme-billing-api-abc1234/README.md — analysers and GitHub both expect
        // repository-root-relative paths.
        assertThat(out.resolve("README.md")).exists();
        assertThat(out.resolve("acme-billing-api-abc1234")).doesNotExist();
    }

    @Test
    void keeps_a_file_whose_name_contains_a_space() throws IOException {
        Path archive = zipOf(wrapped("src/my notes.txt", "fine"));
        Path out = destination();

        SafeZip.extract(archive, out, ArchiveLimits.defaults());

        assertThat(out.resolve("src/my notes.txt")).exists();
    }

    // ----------------------------------------------------------------- escapes

    @Test
    void refuses_to_write_above_the_destination() throws IOException {
        Path archive = zipOf(wrapped("../../../../escaped.txt", "owned"));
        Path out = destination();

        assertThatThrownBy(() -> SafeZip.extract(archive, out, ArchiveLimits.defaults()))
                .isInstanceOf(SafeZip.HostileArchive.class); // nothing safe was left to write

        assertThat(tmp.resolve("escaped.txt")).doesNotExist();
        assertThat(out.getParent().resolve("escaped.txt")).doesNotExist();
    }

    @Test
    @DisplayName("traversal hidden in the middle of a path is caught, not just a leading ..")
    void refuses_traversal_that_does_not_start_with_dotdot() throws IOException {
        // The naive check is entryName.contains("..") or startsWith(".."). This name defeats
        // the second and is why the containment test happens after normalising, not before.
        Path archive = zipOf(wrapped("src/main/../../../../evil.txt", "owned"));
        Path out = destination();

        assertThatThrownBy(() -> SafeZip.extract(archive, out, ArchiveLimits.defaults()))
                .isInstanceOf(SafeZip.HostileArchive.class);

        assertThat(tmp.resolve("evil.txt")).doesNotExist();
    }

    @Test
    void an_absolute_entry_name_is_refused() throws IOException {
        Map<String, String> entries = new LinkedHashMap<>();
        entries.put("acme-repo-abc1234/ok.txt", "fine");
        entries.put("/etc/cron.d/evil", "owned");
        Path out = destination();

        SafeZip.extract(zipOf(entries), out, ArchiveLimits.defaults());

        assertThat(out.resolve("ok.txt")).exists();
        assertThat(Files.walk(out).filter(Files::isRegularFile).count()).isEqualTo(1);
    }

    @Test
    void a_backslash_in_an_entry_name_is_refused_rather_than_reinterpreted() throws IOException {
        // A backslash is a separator on Windows and a legal filename character elsewhere.
        // Guessing which the archive meant is how a traversal gets through on one platform only.
        Map<String, String> entries = new LinkedHashMap<>();
        entries.put("acme-repo-abc1234/ok.txt", "fine");
        entries.put("acme-repo-abc1234/..\\..\\..\\evil.txt", "owned");
        Path out = destination();

        SafeZip.extract(zipOf(entries), out, ArchiveLimits.defaults());

        assertThat(Files.walk(out).filter(Files::isRegularFile).count()).isEqualTo(1);
        assertThat(tmp.resolve("evil.txt")).doesNotExist();
    }

    @Test
    void windows_device_names_are_refused() throws IOException {
        Map<String, String> entries = new LinkedHashMap<>();
        entries.put("acme-repo-abc1234/ok.txt", "fine");
        entries.put("acme-repo-abc1234/NUL", "device");
        entries.put("acme-repo-abc1234/con.txt", "device");
        entries.put("acme-repo-abc1234/sub/AUX.java", "device");
        Path out = destination();

        SafeZip.extract(zipOf(entries), out, ArchiveLimits.defaults());

        assertThat(Files.walk(out).filter(Files::isRegularFile).count()).isEqualTo(1);
    }

    // ------------------------------------------------------------------ bombs

    @Test
    void a_file_that_expands_past_its_own_limit_stops_the_extraction() throws IOException {
        Path archive = zipOf(wrapped("big.bin", "x".repeat(20_000)));
        Path out = destination();
        ArchiveLimits tiny = new ArchiveLimits(1_000_000, 1_000_000, 5_000, 100);

        assertThatThrownBy(() -> SafeZip.extract(archive, out, tiny))
                .isInstanceOf(SafeZip.HostileArchive.class)
                .hasMessageContaining("single file");
    }

    @Test
    void the_total_size_is_capped_as_well_as_each_file() throws IOException {
        Path archive = zipOf(wrapped(
                "a.bin", "x".repeat(4_000),
                "b.bin", "x".repeat(4_000),
                "c.bin", "x".repeat(4_000)));
        Path out = destination();
        ArchiveLimits tiny = new ArchiveLimits(1_000_000, 9_000, 5_000, 100);

        assertThatThrownBy(() -> SafeZip.extract(archive, out, tiny))
                .isInstanceOf(SafeZip.HostileArchive.class)
                .hasMessageContaining("total size");
    }

    @Test
    void the_number_of_entries_is_capped_against_inode_exhaustion() throws IOException {
        Map<String, String> many = new LinkedHashMap<>();
        for (int i = 0; i < 50; i++) {
            many.put("acme-repo-abc1234/f" + i + ".txt", "x");
        }
        Path out = destination();
        ArchiveLimits few = new ArchiveLimits(1_000_000, 1_000_000, 1_000, 10);

        assertThatThrownBy(() -> SafeZip.extract(zipOf(many), out, few))
                .isInstanceOf(SafeZip.HostileArchive.class)
                .hasMessageContaining("entries");
    }

    @Test
    void an_archive_with_nothing_in_it_is_an_error_rather_than_an_empty_review() throws IOException {
        // An empty checkout would produce no findings, which would be reported as "nothing to
        // flag" — a clean bill of health for code nobody looked at.
        Path archive = zipOf(new LinkedHashMap<>());
        Path out = destination();

        assertThatThrownBy(() -> SafeZip.extract(archive, out, ArchiveLimits.defaults()))
                .isInstanceOf(SafeZip.HostileArchive.class)
                .hasMessageContaining("no files");
    }

    // -------------------------------------------------------- the check itself

    @Test
    void safe_target_rejects_everything_that_leaves_the_root() {
        Path root = tmp.resolve("root").toAbsolutePath().normalize();

        assertThat(SafeZip.safeTarget(root, "src/A.java")).isNotNull();
        assertThat(SafeZip.safeTarget(root, "../evil")).isNull();
        assertThat(SafeZip.safeTarget(root, "a/../../evil")).isNull();
        assertThat(SafeZip.safeTarget(root, "/absolute")).isNull();
        assertThat(SafeZip.safeTarget(root, "C:/windows/system32/evil")).isNull();
        assertThat(SafeZip.safeTarget(root, "a\\b")).isNull();
        assertThat(SafeZip.safeTarget(root, "")).isNull();
        assertThat(SafeZip.safeTarget(root, "   ")).isNull();
        assertThat(SafeZip.safeTarget(root, ".")).isNull();
    }

    @Test
    @DisplayName("a sibling directory with the root as a prefix does not count as inside it")
    void a_prefix_match_is_not_a_containment_match() {
        // The reason Path.startsWith is used rather than String.startsWith.
        Path root = tmp.resolve("ws").toAbsolutePath().normalize();

        assertThat(SafeZip.safeTarget(root, "../wsevil/x.txt")).isNull();
    }

    @Test
    void stripping_the_wrapper_handles_the_odd_shapes() {
        assertThat(SafeZip.stripLeadingDirectory("wrapper/src/A.java")).isEqualTo("src/A.java");
        assertThat(SafeZip.stripLeadingDirectory("wrapper/")).isEmpty();
        assertThat(SafeZip.stripLeadingDirectory("toplevelfile")).isEmpty();
        assertThat(SafeZip.stripLeadingDirectory(null)).isEmpty();
    }
}
