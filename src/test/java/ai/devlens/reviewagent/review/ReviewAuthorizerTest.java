package ai.devlens.reviewagent.review;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.config.LiveSecrets;
import ai.devlens.reviewagent.config.TestProperties;
import ai.devlens.reviewagent.github.FakeTransport;
import ai.devlens.reviewagent.github.GitHubApiException;
import ai.devlens.reviewagent.github.GitHubClient;
import ai.devlens.reviewagent.github.GitHubResponse;
import ai.devlens.reviewagent.github.InstallationTokens;
import ai.devlens.reviewagent.github.Permission;
import ai.devlens.reviewagent.github.RepoRef;
import java.time.Clock;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * Hard rule five, in test form: authorisation is a fact GitHub owns, never a shape a login has.
 */
class ReviewAuthorizerTest {

    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");
    private static final RepoRef REPO = new RepoRef("acme", "billing-api");

    private ReviewJob humanRequestFrom(String login) {
        return new ReviewJob("d-1", 4242, REPO, 45, "", login, ReviewJob.Trigger.HUMAN_REQUEST, NOW);
    }

    private ReviewAuthorizer authorizerSaying(String permission) {
        FakeTransport transport = new FakeTransport()
                .answering(request -> GitHubResponse.of(200, "{\"permission\":\"" + permission + "\"}"));
        return new ReviewAuthorizer(clientWith(transport));
    }

    private GitHubClient clientWith(FakeTransport transport) {
        var props = TestProperties.defaults();
        return new GitHubClient(props, transport, new StubTokens(), new LiveSecrets(props));
    }

    @Test
    void an_event_from_github_needs_no_permission_check() {
        // Nobody asked for it in the moment: the admin who installed the app asked for it once.
        ReviewJob fromGitHub = new ReviewJob("d-1", 4242, REPO, 45, "abc", "dana",
                ReviewJob.Trigger.PULL_REQUEST_EVENT, NOW);
        FakeTransport transport = new FakeTransport();

        assertThat(new ReviewAuthorizer(clientWith(transport)).mayReview(fromGitHub)).isTrue();
        assertThat(transport.callCount()).isZero();
    }

    @Test
    void someone_who_could_merge_the_change_may_ask_for_a_review_of_it() {
        assertThat(authorizerSaying("write").mayReview(humanRequestFrom("dana"))).isTrue();
        assertThat(authorizerSaying("admin").mayReview(humanRequestFrom("dana"))).isTrue();
        assertThat(authorizerSaying("maintain").mayReview(humanRequestFrom("dana"))).isTrue();
    }

    @Test
    void a_passer_by_may_not() {
        assertThat(authorizerSaying("read").mayReview(humanRequestFrom("stranger"))).isFalse();
        assertThat(authorizerSaying("none").mayReview(humanRequestFrom("stranger"))).isFalse();
    }

    @Test
    void a_login_that_looks_official_earns_nothing() {
        // The June 2026 compromise was a trigger check that trusted any actor ending in [bot].
        // Here the name is irrelevant; only what GitHub says about it counts.
        assertThat(authorizerSaying("none").mayReview(humanRequestFrom("dependabot[bot]"))).isFalse();
        assertThat(authorizerSaying("none").mayReview(humanRequestFrom("github-actions[bot]"))).isFalse();
        assertThat(authorizerSaying("none").mayReview(humanRequestFrom("admin"))).isFalse();

        // ...and the same suspicious-looking name is fine once GitHub vouches for it.
        assertThat(authorizerSaying("write").mayReview(humanRequestFrom("dependabot[bot]"))).isTrue();
    }

    @Test
    void a_request_from_nobody_is_refused() {
        assertThat(authorizerSaying("admin").mayReview(humanRequestFrom(""))).isFalse();
    }

    @Test
    void an_unanswered_permission_question_is_a_no() {
        // Fail closed: if GitHub is unreachable, the answer is not "probably fine".
        FakeTransport broken = new FakeTransport()
                .answering(request -> {
                    throw new GitHubApiException("GitHub is down", 500);
                });

        assertThat(new ReviewAuthorizer(clientWith(broken)).mayReview(humanRequestFrom("dana"))).isFalse();
    }

    @Test
    void an_unknown_permission_string_is_not_treated_as_access() {
        assertThat(Permission.parse("something-new-github-invented")).isEqualTo(Permission.NONE);
        assertThat(authorizerSaying("triage").mayReview(humanRequestFrom("dana"))).isFalse();
    }

    /** The token minter is not what is under test here. */
    private static final class StubTokens extends InstallationTokens {

        StubTokens() {
            super(TestProperties.defaults(), new FakeTransport(),
                    new LiveSecrets(TestProperties.defaults()), Clock.systemUTC());
        }

        @Override
        public String tokenFor(long installationId) {
            return "ghs_stub_token_value";
        }
    }
}
