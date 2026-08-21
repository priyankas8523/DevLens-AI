package ai.devlens.reviewagent.workspace;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.devlens.reviewagent.workspace.ArchiveDownloader.ArchiveTooLargeOrUnavailable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The half of the fetch that holds no credential.
 *
 * <p>Two properties are asserted here and both are load-bearing: the request carries no
 * {@code Authorization} header, and the URL it is willing to visit is on a list. The URL being
 * followed came out of a response header, and a response header is not a promise.
 */
class ArchiveDownloaderTest {

    private static final String REAL = "https://codeload.github.com/acme/api/legacy.zip/abc123";

    @Test
    @DisplayName("the archive request carries no credential at all")
    void sends_no_authorization_header() {
        var request = ArchiveDownloader.requestFor(REAL);

        assertThat(request.headers().firstValue("Authorization")).isEmpty();
        assertThat(request.headers().map().keySet())
                .noneSatisfy(name -> assertThat(name.toLowerCase()).contains("auth"));
    }

    @Test
    void still_identifies_itself() {
        assertThat(ArchiveDownloader.requestFor(REAL).headers().firstValue("User-Agent"))
                .contains("DevLens-AI");
    }

    @Test
    void accepts_the_hosts_github_actually_serves_archives_from() {
        assertThatCode(() -> ArchiveDownloader.requireAllowedHost(REAL)).doesNotThrowAnyException();
        assertThatCode(() -> ArchiveDownloader.requireAllowedHost(
                "https://objects.githubusercontent.com/x")).doesNotThrowAnyException();
    }

    @Test
    void refuses_a_redirect_to_anywhere_else() {
        assertThatThrownBy(() -> ArchiveDownloader.requireAllowedHost("https://evil.example.com/x.zip"))
                .isInstanceOf(ArchiveTooLargeOrUnavailable.class)
                .hasMessageContaining("evil.example.com");
    }

    @Test
    void a_lookalike_host_is_not_the_host() {
        assertThatThrownBy(() -> ArchiveDownloader.requireAllowedHost(
                "https://codeload.github.com.evil.example.com/x.zip"))
                .isInstanceOf(ArchiveTooLargeOrUnavailable.class);
        assertThatThrownBy(() -> ArchiveDownloader.requireAllowedHost(
                "https://evil.example.com/codeload.github.com/x.zip"))
                .isInstanceOf(ArchiveTooLargeOrUnavailable.class);
    }

    @Test
    void refuses_plain_http_and_other_schemes() {
        assertThatThrownBy(() -> ArchiveDownloader.requireAllowedHost(
                "http://codeload.github.com/x.zip"))
                .isInstanceOf(ArchiveTooLargeOrUnavailable.class)
                .hasMessageContaining("http");
        assertThatThrownBy(() -> ArchiveDownloader.requireAllowedHost(
                "file:///etc/passwd"))
                .isInstanceOf(ArchiveTooLargeOrUnavailable.class);
    }

    @Test
    void refuses_something_that_is_not_a_url() {
        assertThatThrownBy(() -> ArchiveDownloader.requireAllowedHost("not a url at all"))
                .isInstanceOf(ArchiveTooLargeOrUnavailable.class);
    }
}
