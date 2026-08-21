package ai.devlens.reviewagent.github;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/**
 * These tests are the written form of hard rule three: the reviewer can only comment.
 *
 * <p>They assert a property rather than an implementation. If someone later adds a merge call,
 * or lets a review through with {@code event=APPROVE}, or follows a URL out of a webhook
 * payload, one of these fails — which is the only kind of guarantee worth having.
 */
class GitHubWriteGuardTest {

    private static final String BASE = "https://api.github.com";
    private final GitHubWriteGuard guard = new GitHubWriteGuard(BASE);

    @Nested
    @DisplayName("what a reviewer is allowed to do")
    class Allowed {

        @Test
        void reading_anything_is_fine() {
            assertThatCode(() -> guard.check("GET", BASE + "/repos/acme/api/pulls/45", null))
                    .doesNotThrowAnyException();
            assertThatCode(() -> guard.check("GET", BASE + "/repos/acme/api/pulls/45/files?per_page=100&page=2", null))
                    .doesNotThrowAnyException();
            assertThatCode(() -> guard.check("GET", BASE + "/repos/acme/api/collaborators/dana/permission", null))
                    .doesNotThrowAnyException();
        }

        @Test
        void the_summary_comment_is_allowed() {
            assertThatCode(() -> guard.check("POST", BASE + "/repos/acme/api/issues/45/comments",
                    "{\"body\":\"two things to look at\"}"))
                    .doesNotThrowAnyException();
        }

        @Test
        void an_inline_comment_is_allowed() {
            assertThatCode(() -> guard.check("POST", BASE + "/repos/acme/api/pulls/45/comments",
                    "{\"body\":\"this can be null\"}"))
                    .doesNotThrowAnyException();
        }

        @Test
        void a_review_is_allowed_only_as_a_comment() {
            assertThatCode(() -> guard.check("POST", BASE + "/repos/acme/api/pulls/45/reviews",
                    "{\"event\":\"COMMENT\",\"body\":\"notes below\"}"))
                    .doesNotThrowAnyException();
        }

        @Test
        void minting_an_installation_token_is_allowed() {
            assertThatCode(() -> guard.check("POST", BASE + "/app/installations/12345/access_tokens", "{}"))
                    .doesNotThrowAnyException();
        }
    }

    @Nested
    @DisplayName("what no prompt injection can talk it into")
    class Refused {

        @Test
        void approving_is_refused() {
            assertThatThrownBy(() -> guard.check("POST", BASE + "/repos/acme/api/pulls/45/reviews",
                    "{\"event\":\"APPROVE\"}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class)
                    .hasMessageContaining("COMMENT");
        }

        @Test
        void requesting_changes_is_refused_too() {
            // Not because it is dangerous, but because deciding what an event means is not a
            // power this agent has. Only COMMENT is on the list.
            assertThatThrownBy(() -> guard.check("POST", BASE + "/repos/acme/api/pulls/45/reviews",
                    "{\"event\":\"REQUEST_CHANGES\"}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }

        @Test
        void a_review_with_no_event_is_refused() {
            assertThatThrownBy(() -> guard.check("POST", BASE + "/repos/acme/api/pulls/45/reviews", "{}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
            assertThatThrownBy(() -> guard.check("POST", BASE + "/repos/acme/api/pulls/45/reviews", null))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }

        @Test
        void merging_is_refused() {
            assertThatThrownBy(() -> guard.check("PUT", BASE + "/repos/acme/api/pulls/45/merge",
                    "{\"merge_method\":\"squash\"}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }

        @Test
        void closing_or_editing_the_pull_request_is_refused() {
            assertThatThrownBy(() -> guard.check("PATCH", BASE + "/repos/acme/api/pulls/45",
                    "{\"state\":\"closed\"}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }

        @Test
        void deleting_anything_is_refused() {
            assertThatThrownBy(() -> guard.check("DELETE", BASE + "/repos/acme/api/git/refs/heads/main", null))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }

        @Test
        void pushing_is_refused() {
            assertThatThrownBy(() -> guard.check("POST", BASE + "/repos/acme/api/git/refs",
                    "{\"ref\":\"refs/heads/x\"}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class)
                    .hasMessageContaining("allowlist");
        }

        @Test
        void an_unlisted_post_is_refused_rather_than_allowed() {
            // The default is denial. A method added later without reading this file fails here.
            assertThatThrownBy(() -> guard.check("POST", BASE + "/repos/acme/api/issues/45/labels",
                    "{\"labels\":[\"approved\"]}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }
    }

    @Nested
    @DisplayName("where the credentials may be sent")
    class HostPinning {

        @Test
        void a_url_from_a_payload_cannot_redirect_the_token_elsewhere() {
            // GitHub payloads are full of url fields an outsider can influence. Sending the
            // installation token to one of them would be handing it over.
            assertThatThrownBy(() -> guard.check("POST", "https://evil.example.com/repos/acme/api/issues/1/comments",
                    "{\"body\":\"hi\"}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class)
                    .hasMessageContaining("host");
        }

        @Test
        void even_a_harmless_looking_read_elsewhere_is_refused() {
            assertThatThrownBy(() -> guard.check("GET", "https://api.github.com.evil.example.com/repos/a/b", null))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }

        @Test
        void path_traversal_out_of_the_repository_is_refused() {
            assertThatThrownBy(() -> guard.check("POST", BASE + "/repos/acme/../../app/installations/1/access_tokens",
                    "{}"))
                    .isInstanceOf(ForbiddenGitHubOperation.class)
                    .hasMessageContaining("traversal");
        }

        @Test
        void a_null_url_is_refused_rather_than_dereferenced() {
            assertThatThrownBy(() -> guard.check("GET", null, null))
                    .isInstanceOf(ForbiddenGitHubOperation.class);
        }
    }

    @Test
    void the_guard_will_not_start_without_a_host_to_pin_to() {
        assertThatThrownBy(() -> new GitHubWriteGuard("  "))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
