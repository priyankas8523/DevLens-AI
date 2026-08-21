package ai.devlens.reviewagent.workspace;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Fetches the source archive, holding nothing worth stealing.
 *
 * <p>Deliberately a separate class from {@code GitHubClient} rather than another method on it,
 * because the difference between the two is the whole security story. {@code GitHubClient}
 * holds an installation token and talks only to {@code api.github.com}. This class holds no
 * token, sends no {@code Authorization} header, and talks only to GitHub's archive hosts. The
 * signed URL it is given already carries its own authorisation, embedded and short-lived, so
 * adding a credential would give away far more than the request needs.
 *
 * <p>Three limits, all of them because the other end of this download is a stranger's
 * repository: the host is checked against a list, the size is capped as the bytes arrive rather
 * than afterwards, and the whole thing has a deadline.
 */
@Component
public class ArchiveDownloader {

    private static final Logger log = LoggerFactory.getLogger(ArchiveDownloader.class);

    /**
     * Where GitHub actually serves archives from. An allowlist rather than "any https URL",
     * because the URL we follow came out of a response header and a header is not a promise.
     */
    private static final List<String> ALLOWED_HOSTS = List.of(
            "codeload.github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com"
    );

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(15);
    private static final Duration READ_TIMEOUT = Duration.ofMinutes(5);
    private static final int BUFFER = 64 * 1024;

    private final HttpClient http;

    public ArchiveDownloader() {
        this(HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                // Not because a further redirect would be wrong, but because each one should be
                // a decision this class makes rather than one the library makes quietly.
                .followRedirects(HttpClient.Redirect.NEVER)
                .build());
    }

    ArchiveDownloader(HttpClient http) {
        this.http = http;
    }

    /**
     * @param url      the signed archive URL from {@code GitHubClient.archiveLocation}
     * @param target   the file to write
     * @param maxBytes refuse to write more than this, checked while downloading
     * @return how many bytes were written
     */
    public long download(String url, Path target, long maxBytes) {
        requireAllowedHost(url);

        HttpRequest request = requestFor(url);

        try {
            HttpResponse<InputStream> response =
                    http.send(request, HttpResponse.BodyHandlers.ofInputStream());

            if (response.statusCode() != 200) {
                throw new ArchiveTooLargeOrUnavailable(
                        "the archive host answered HTTP " + response.statusCode());
            }
            // Content-Length is a claim, not a fact, so it is used only as an early refusal.
            response.headers().firstValueAsLong("content-length").ifPresent(declared -> {
                if (declared > maxBytes) {
                    throw new ArchiveTooLargeOrUnavailable(
                            "the archive says it is " + declared + " bytes, over the " + maxBytes + " limit");
                }
            });

            long written = copyCapped(response.body(), target, maxBytes);
            log.info("downloaded {} bytes of source", written);
            return written;

        } catch (ArchiveTooLargeOrUnavailable e) {
            deleteQuietly(target);
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            deleteQuietly(target);
            throw new ArchiveTooLargeOrUnavailable("interrupted while downloading the source");
        } catch (Exception e) {
            deleteQuietly(target);
            // The URL is signed: it is a credential of sorts, so it never reaches the message.
            throw new ArchiveTooLargeOrUnavailable(
                    "could not download the source (" + e.getClass().getSimpleName() + ")");
        }
    }

    /**
     * Copies with the cap enforced as bytes arrive.
     *
     * <p>Checking the size afterwards would mean already having written it, which is the whole
     * problem. The stream is abandoned the moment it goes over.
     */
    private static long copyCapped(InputStream in, Path target, long maxBytes) throws IOException {
        long total = 0;
        byte[] buffer = new byte[BUFFER];
        try (InputStream source = in; OutputStream out = Files.newOutputStream(target)) {
            int read;
            while ((read = source.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new ArchiveTooLargeOrUnavailable(
                            "the archive is larger than the " + maxBytes + " byte limit");
                }
                out.write(buffer, 0, read);
            }
        }
        return total;
    }

    /**
     * The request, built separately so a test can assert what is <em>not</em> on it.
     *
     * <p>There is no {@code Authorization} header and that is the whole point of this class
     * existing apart from {@code GitHubClient}. The URL is already signed and short-lived;
     * adding an installation token would send a repository-wide credential to a bulk file host
     * that does not need it.
     */
    static HttpRequest requestFor(String url) {
        return HttpRequest.newBuilder(URI.create(url))
                .timeout(READ_TIMEOUT)
                .header("User-Agent", "DevLens-AI")
                .header("Accept", "application/zip")
                .GET()
                .build();
    }

    static void requireAllowedHost(String url) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException malformed) {
            throw new ArchiveTooLargeOrUnavailable("the archive location is not a URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);

        if (!"https".equals(scheme)) {
            throw new ArchiveTooLargeOrUnavailable("refusing to fetch the source over " + scheme);
        }
        if (!ALLOWED_HOSTS.contains(host)) {
            throw new ArchiveTooLargeOrUnavailable("refusing to fetch the source from " + host);
        }
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Best effort: the workspace directory is deleted wholesale afterwards anyway.
        }
    }

    /** The source could not be obtained within the limits. Fail closed on this. */
    public static class ArchiveTooLargeOrUnavailable extends RuntimeException {
        public ArchiveTooLargeOrUnavailable(String message) {
            super(message);
        }
    }
}
