package ai.devlens.reviewagent.webhook;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.config.TestProperties;
import ai.devlens.reviewagent.review.ReviewJob;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class WebhookParserTest {

    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");

    private final WebhookParser parser = new WebhookParser(TestProperties.defaults());

    // ------------------------------------------------------------ pull requests

    @Test
    void an_opened_pull_request_becomes_a_job() {
        Optional<ReviewJob> job = parse("pull_request", pullRequest("opened", false));

        assertThat(job).isPresent();
        assertThat(job.get().repo().fullName()).isEqualTo("acme/billing-api");
        assertThat(job.get().number()).isEqualTo(45);
        assertThat(job.get().headSha()).isEqualTo("abc123");
        assertThat(job.get().installationId()).isEqualTo(4242);
        assertThat(job.get().trigger()).isEqualTo(ReviewJob.Trigger.PULL_REQUEST_EVENT);
    }

    @Test
    void a_new_push_to_the_branch_becomes_a_job() {
        assertThat(parse("pull_request", pullRequest("synchronize", false))).isPresent();
    }

    @Test
    void renaming_or_labelling_does_not() {
        assertThat(parse("pull_request", pullRequest("labeled", false))).isEmpty();
        assertThat(parse("pull_request", pullRequest("edited", false))).isEmpty();
        assertThat(parse("pull_request", pullRequest("closed", false))).isEmpty();
    }

    @Test
    void a_draft_is_left_alone_until_it_is_ready() {
        assertThat(parse("pull_request", pullRequest("opened", true))).isEmpty();
        assertThat(parse("pull_request", pullRequest("ready_for_review", true))).isPresent();
    }

    // ---------------------------------------------------------------- comments

    @Test
    void a_human_asking_in_a_comment_becomes_a_job() {
        Optional<ReviewJob> job = parse("issue_comment", comment("/devlens please look at this", true));

        assertThat(job).isPresent();
        assertThat(job.get().trigger()).isEqualTo(ReviewJob.Trigger.HUMAN_REQUEST);
        assertThat(job.get().requestedBy()).isEqualTo("dana");
    }

    @Test
    void an_ordinary_comment_is_left_alone() {
        assertThat(parse("issue_comment", comment("looks good to me", true))).isEmpty();
    }

    @Test
    void a_comment_on_a_plain_issue_has_no_diff_to_read() {
        assertThat(parse("issue_comment", comment("/devlens", false))).isEmpty();
    }

    @Test
    void hidden_characters_cannot_disguise_the_trigger() {
        // Zero-width characters are removed before the match, so the same request cannot be
        // made to look like two different things to the parser and to a human reader.
        // Built from a code point rather than pasted, so the test does not depend on an
        // invisible character surviving an editor.
        String zeroWidthSpace = Character.toString(0x200B);

        assertThat(parse("issue_comment", comment("/dev" + zeroWidthSpace + "lens", true))).isPresent();
    }

    @Test
    void the_requester_is_recorded_but_never_trusted_here() {
        // Whether this person may spend a review is GitHub's answer, asked later. All the
        // parser does is write the name down.
        Optional<ReviewJob> job = parse("issue_comment", comment("/devlens", true));

        assertThat(job).isPresent();
        assertThat(job.get().requestedBy()).isEqualTo("dana");
    }

    // ------------------------------------------------------------- rejections

    @Test
    void a_payload_naming_no_installation_cannot_be_acted_on() {
        String noInstallation = pullRequest("opened", false).replace("\"id\": 4242", "\"id\": 0");

        assertThat(parse("pull_request", noInstallation)).isEmpty();
    }

    @Test
    void an_owner_outside_githubs_own_charset_is_refused() {
        // This is the field that would build the URL, so it is the field to be strict about.
        String traversal = pullRequest("opened", false).replace("\"login\": \"acme\"", "\"login\": \"../..\"");

        assertThat(parse("pull_request", traversal)).isEmpty();
    }

    @Test
    void events_this_agent_has_no_opinion_on_are_ignored() {
        assertThat(parse("push", pullRequest("opened", false))).isEmpty();
        assertThat(parse("star", pullRequest("opened", false))).isEmpty();
        assertThat(parse(null, pullRequest("opened", false))).isEmpty();
    }

    @Test
    void a_body_that_is_not_json_is_ignored_rather_than_thrown() {
        assertThat(parse("pull_request", "not json at all")).isEmpty();
    }

    // ------------------------------------------------------------------ helpers

    private Optional<ReviewJob> parse(String event, String body) {
        return parser.toJob(event, body.getBytes(StandardCharsets.UTF_8), "delivery-1", NOW);
    }

    private static String pullRequest(String action, boolean draft) {
        return """
                {
                  "action": "%s",
                  "installation": {"id": 4242},
                  "repository": {"name": "billing-api", "owner": {"login": "acme"}},
                  "pull_request": {
                    "number": 45,
                    "draft": %s,
                    "user": {"login": "dana"},
                    "head": {"sha": "abc123"}
                  }
                }
                """.formatted(action, draft);
    }

    private static String comment(String body, boolean onPullRequest) {
        String pullRequestLink = onPullRequest
                ? "\"pull_request\": {\"url\": \"https://api.github.com/repos/acme/billing-api/pulls/45\"},"
                : "";
        return """
                {
                  "action": "created",
                  "installation": {"id": 4242},
                  "repository": {"name": "billing-api", "owner": {"login": "acme"}},
                  "issue": {"number": 45, %s "title": "Refund flow"},
                  "comment": {"body": "%s", "user": {"login": "dana"}}
                }
                """.formatted(pullRequestLink, body);
    }
}
