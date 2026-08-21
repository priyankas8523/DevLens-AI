package ai.devlens.reviewagent.webhook;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.review.ReviewJob;
import ai.devlens.reviewagent.review.ReviewQueue;
import ai.devlens.reviewagent.security.WebhookVerifier;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/**
 * The front door. Everything an outsider can reach starts here.
 *
 * <p>The order of the checks is the design. Nothing is parsed before the signature is verified,
 * because parsing attacker-controlled JSON is itself an attack surface; the body is measured
 * before it is hashed, so an enormous payload cannot spend CPU on HMAC; and the delivery id is
 * consumed before any work is queued, so a replayed capture cannot cost a second review.
 *
 * <p>It answers in milliseconds and reviews nothing. GitHub gives a webhook ten seconds before
 * it gives up and marks the delivery failed; a real review takes about forty. Accept, verify,
 * enqueue, 202 — the work happens on a thread nobody is waiting on.
 *
 * <p>Failures are deliberately uninformative. "unauthorised" tells an attacker nothing about
 * which part of their forgery was wrong, and the detail goes to the log instead, where the
 * person who needs it can see it.
 */
@RestController
public class GitHubWebhookController {

    private static final Logger log = LoggerFactory.getLogger(GitHubWebhookController.class);

    private final AgentProperties.GitHub config;
    private final DeliveryLog deliveries;
    private final WebhookParser parser;
    private final ReviewQueue queue;
    private final Clock clock;

    public GitHubWebhookController(AgentProperties props, DeliveryLog deliveries,
                                   WebhookParser parser, ReviewQueue queue, Clock clock) {
        this.config = props.github();
        this.deliveries = deliveries;
        this.parser = parser;
        this.queue = queue;
        this.clock = clock;
    }

    @PostMapping(path = "/webhooks/github", consumes = MediaType.ALL_VALUE,
            produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> receive(
            @RequestHeader(value = "X-Hub-Signature-256", required = false) String signature,
            @RequestHeader(value = "X-GitHub-Event", required = false) String event,
            @RequestHeader(value = "X-GitHub-Delivery", required = false) String deliveryId,
            @RequestBody(required = false) byte[] body) {

        // 1. No secret, no verification, no service. Never accept what cannot be checked.
        if (!config.canVerifyWebhooks()) {
            log.error("a webhook arrived but GITHUB_WEBHOOK_SECRET is not set; refusing it");
            return status(HttpStatus.SERVICE_UNAVAILABLE, "not configured");
        }
        if (body == null || body.length == 0) {
            return status(HttpStatus.BAD_REQUEST, "empty body");
        }
        // 2. Size before signature: hashing is work, and work an outsider can demand is a lever.
        if (body.length > config.maxWebhookBodyBytes()) {
            log.warn("rejected a {} byte webhook body, over the {} byte limit",
                    body.length, config.maxWebhookBodyBytes());
            return status(HttpStatus.PAYLOAD_TOO_LARGE, "too large");
        }
        // 3. Constant-time HMAC over the raw bytes, before a single field is read.
        if (!WebhookVerifier.githubSignatureValid(body, signature, config.webhookSecret())) {
            log.warn("rejected delivery {} for event {}: signature did not verify",
                    safe(deliveryId), safe(event));
            return status(HttpStatus.UNAUTHORIZED, "unauthorised");
        }
        // 4. A valid signature is valid forever, so each delivery is spent exactly once.
        Instant now = clock.instant();
        if (!deliveries.firstSight(deliveryId, now)) {
            log.info("ignoring repeat delivery {}", safe(deliveryId));
            return status(HttpStatus.OK, "already handled");
        }
        if ("ping".equals(event)) {
            log.info("ping from GitHub accepted");
            return status(HttpStatus.OK, "pong");
        }

        Optional<ReviewJob> job = parser.toJob(event, body, deliveryId, now);
        if (job.isEmpty()) {
            return status(HttpStatus.NO_CONTENT, "");
        }
        if (!queue.submit(job.get())) {
            return status(HttpStatus.TOO_MANY_REQUESTS, "busy");
        }
        log.info("queued {} from delivery {} ({})",
                job.get().describe(), safe(deliveryId), job.get().trigger());
        return status(HttpStatus.ACCEPTED, "queued");
    }

    private static ResponseEntity<String> status(HttpStatus code, String message) {
        return ResponseEntity.status(code).body(message);
    }

    /** Header values are outsider input; they reach the log, so they are kept to a safe shape. */
    private static String safe(String headerValue) {
        if (headerValue == null || headerValue.isBlank()) {
            return "none";
        }
        String cleaned = headerValue.replaceAll("[^A-Za-z0-9._:-]", "");
        return cleaned.length() > 64 ? cleaned.substring(0, 64) : cleaned;
    }
}
