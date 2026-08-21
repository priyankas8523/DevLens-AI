package ai.devlens.reviewagent.webhook;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.TestProperties;
import ai.devlens.reviewagent.review.ReviewJob;
import ai.devlens.reviewagent.review.ReviewQueue;
import ai.devlens.reviewagent.security.WebhookVerifier;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

/**
 * The front door, tested by calling it directly rather than through a Spring context — these
 * assertions are about the order of the checks, and they should run in milliseconds on every
 * build without a container, a network or a broker.
 */
class GitHubWebhookControllerTest {

    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");
    private static final String SECRET = TestProperties.WEBHOOK_SECRET;

    private static final String PULL_REQUEST_OPENED = """
            {
              "action": "opened",
              "installation": {"id": 4242},
              "repository": {"name": "billing-api", "owner": {"login": "acme"}},
              "pull_request": {"number": 45, "draft": false,
                "user": {"login": "dana"}, "head": {"sha": "abc123"}}
            }
            """;

    private RecordingQueue queue;
    private GitHubWebhookController controller;

    @BeforeEach
    void setUp() {
        controller = controllerFor(TestProperties.defaults());
    }

    private GitHubWebhookController controllerFor(AgentProperties props) {
        queue = new RecordingQueue(props);
        return new GitHubWebhookController(
                props,
                new DeliveryLog(props),
                new WebhookParser(props),
                queue,
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    // -------------------------------------------------------------- acceptance

    @Test
    void a_signed_pull_request_event_is_accepted_and_queued() {
        ResponseEntity<String> response = post("pull_request", "d-1", PULL_REQUEST_OPENED, true);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        assertThat(queue.submitted).hasSize(1);
        assertThat(queue.submitted.get(0).describe()).isEqualTo("acme/billing-api#45");
    }

    @Test
    void it_answers_without_doing_the_review() {
        // GitHub gives up after ten seconds and a review takes forty. The only way this ever
        // works is accept-then-work, so nothing slow may happen on this thread.
        long before = System.nanoTime();
        post("pull_request", "d-1", PULL_REQUEST_OPENED, true);
        long millis = (System.nanoTime() - before) / 1_000_000;

        assertThat(millis).isLessThan(1_000);
    }

    @Test
    void a_ping_is_answered_so_github_marks_the_hook_healthy() {
        ResponseEntity<String> response = post("ping", "d-1", "{\"zen\":\"Non-blocking is better\"}", true);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(queue.submitted).isEmpty();
    }

    @Test
    void an_event_with_nothing_to_review_is_accepted_quietly() {
        String labelled = PULL_REQUEST_OPENED.replace("opened", "labeled");

        assertThat(post("pull_request", "d-1", labelled, true).getStatusCode())
                .isEqualTo(HttpStatus.NO_CONTENT);
        assertThat(queue.submitted).isEmpty();
    }

    // ------------------------------------------------------------- refusals

    @Test
    void an_unsigned_request_is_refused() {
        ResponseEntity<String> response = post("pull_request", "d-1", PULL_REQUEST_OPENED, false);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(queue.submitted).isEmpty();
    }

    @Test
    void a_forged_signature_is_refused() {
        byte[] body = PULL_REQUEST_OPENED.getBytes(StandardCharsets.UTF_8);
        String wrong = WebhookVerifier.githubSignatureFor(body, "not-the-real-webhook-secret");

        ResponseEntity<String> response =
                controller.receive(wrong, "pull_request", "d-1", body);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(queue.submitted).isEmpty();
    }

    @Test
    void a_signature_for_a_different_body_is_refused() {
        // The signature must cover the raw bytes that arrived, not something like them.
        byte[] original = PULL_REQUEST_OPENED.getBytes(StandardCharsets.UTF_8);
        String signature = WebhookVerifier.githubSignatureFor(original, SECRET);
        byte[] tampered = PULL_REQUEST_OPENED.replace("45", "46").getBytes(StandardCharsets.UTF_8);

        assertThat(controller.receive(signature, "pull_request", "d-1", tampered).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void the_refusal_says_nothing_about_which_part_was_wrong() {
        ResponseEntity<String> response = post("pull_request", "d-1", PULL_REQUEST_OPENED, false);

        assertThat(response.getBody()).isEqualTo("unauthorised");
    }

    @Test
    void an_enormous_body_is_dropped_before_it_is_hashed() {
        // Hashing is work, and work an outsider can demand for free is a lever.
        byte[] huge = new byte[3 * 1024 * 1024];
        String signature = WebhookVerifier.githubSignatureFor(huge, SECRET);

        ResponseEntity<String> response = controller.receive(signature, "pull_request", "d-1", huge);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.PAYLOAD_TOO_LARGE);
    }

    @Test
    void an_empty_body_is_refused() {
        assertThat(controller.receive(null, "pull_request", "d-1", new byte[0]).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(controller.receive(null, "pull_request", "d-1", null).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void nothing_is_served_at_all_without_a_webhook_secret() {
        // Fail closed. A missing secret means signatures cannot be checked, and unverified
        // input is not input.
        GitHubWebhookController unconfigured =
                controllerFor(TestProperties.withGitHub(TestProperties.unconfiguredGitHub()));

        ResponseEntity<String> response = unconfigured.receive(
                null, "pull_request", "d-1", PULL_REQUEST_OPENED.getBytes(StandardCharsets.UTF_8));

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
        assertThat(queue.submitted).isEmpty();
    }

    // ---------------------------------------------------------------- replays

    @Test
    void a_valid_delivery_cannot_be_replayed() {
        // A correct HMAC stays correct forever, so a captured delivery would otherwise be a
        // free review generator for whoever captured it.
        assertThat(post("pull_request", "d-1", PULL_REQUEST_OPENED, true).getStatusCode())
                .isEqualTo(HttpStatus.ACCEPTED);

        ResponseEntity<String> replay = post("pull_request", "d-1", PULL_REQUEST_OPENED, true);

        assertThat(replay.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(queue.submitted).hasSize(1);
    }

    @Test
    void a_delivery_with_no_id_is_not_acted_on() {
        ResponseEntity<String> response = post("pull_request", null, PULL_REQUEST_OPENED, true);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(queue.submitted).isEmpty();
    }

    // ----------------------------------------------------------------- load

    @Test
    void a_full_queue_is_reported_rather_than_hidden() {
        queue.acceptEverything = false;

        assertThat(post("pull_request", "d-1", PULL_REQUEST_OPENED, true).getStatusCode())
                .isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
    }

    // -------------------------------------------------------------- helpers

    private ResponseEntity<String> post(String event, String deliveryId, String payload, boolean sign) {
        byte[] body = payload.getBytes(StandardCharsets.UTF_8);
        String signature = sign ? WebhookVerifier.githubSignatureFor(body, SECRET) : null;
        return controller.receive(signature, event, deliveryId, body);
    }

    /** A queue that records instead of reviewing: no threads are started. */
    private static final class RecordingQueue extends ReviewQueue {

        private final List<ReviewJob> submitted = new ArrayList<>();
        private boolean acceptEverything = true;

        RecordingQueue(AgentProperties props) {
            super(props, job -> {
                throw new AssertionError("the endpoint must never review inline");
            });
        }

        @Override
        public boolean submit(ReviewJob job) {
            if (!acceptEverything) {
                return false;
            }
            submitted.add(job);
            return true;
        }
    }
}
