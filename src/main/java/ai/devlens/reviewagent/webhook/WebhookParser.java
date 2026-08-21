package ai.devlens.reviewagent.webhook;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.github.RepoRef;
import ai.devlens.reviewagent.review.ReviewJob;
import ai.devlens.reviewagent.security.UntrustedText;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Turns a verified webhook body into a job, or into nothing.
 *
 * <p>This is the narrowest point in the system and it is meant to be. A GitHub payload is a
 * large document full of outsider-controlled strings and URLs; what leaves here is a
 * {@link ReviewJob} of validated scalars. Nothing downstream ever sees the document, so
 * nothing downstream can be steered by a field somebody chose.
 *
 * <p>Anything unrecognised produces an empty result rather than a guess. Most of what GitHub
 * sends is not a request to review something.
 */
@Component
public class WebhookParser {

    private static final Logger log = LoggerFactory.getLogger(WebhookParser.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Pull request actions worth a review. Edits to the title or labels are not. */
    private static final Set<String> REVIEWABLE_ACTIONS =
            Set.of("opened", "reopened", "synchronize", "ready_for_review");

    private static final int MAX_COMMENT_CHARS = 4_000;

    private final String triggerPhrase;

    public WebhookParser(AgentProperties props) {
        this.triggerPhrase = props.github().triggerPhrase().toLowerCase(Locale.ROOT);
    }

    public Optional<ReviewJob> toJob(String event, byte[] body, String deliveryId, Instant now) {
        JsonNode payload;
        try {
            payload = MAPPER.readTree(body);
        } catch (Exception notJson) {
            log.warn("delivery {} carried a verified signature but unreadable JSON", deliveryId);
            return Optional.empty();
        }
        return switch (event == null ? "" : event) {
            case "pull_request" -> fromPullRequest(payload, deliveryId, now);
            case "issue_comment" -> fromComment(payload, deliveryId, now);
            default -> Optional.empty();
        };
    }

    private Optional<ReviewJob> fromPullRequest(JsonNode payload, String deliveryId, Instant now) {
        String action = payload.path("action").asText("");
        if (!REVIEWABLE_ACTIONS.contains(action)) {
            return Optional.empty();
        }
        JsonNode pr = payload.path("pull_request");
        if (pr.isMissingNode()) {
            return Optional.empty();
        }
        // A draft is a work in progress; reviewing it is noise. "ready_for_review" is the
        // event that says it stopped being one, so that action is honoured even so.
        if (pr.path("draft").asBoolean(false) && !"ready_for_review".equals(action)) {
            return Optional.empty();
        }
        return build(
                payload,
                pr.path("number").asInt(0),
                pr.path("head").path("sha").asText(""),
                pr.path("user").path("login").asText(""),
                ReviewJob.Trigger.PULL_REQUEST_EVENT,
                deliveryId,
                now);
    }

    private Optional<ReviewJob> fromComment(JsonNode payload, String deliveryId, Instant now) {
        if (!"created".equals(payload.path("action").asText(""))) {
            return Optional.empty();
        }
        JsonNode issue = payload.path("issue");
        if (issue.path("pull_request").isMissingNode()) {
            return Optional.empty(); // a comment on a plain issue: there is no diff to read
        }
        // Hidden characters are removed before matching, so a trigger cannot be smuggled past
        // this check inside a zero-width sequence. Whether the person may actually spend a
        // review is a separate question, answered later by ReviewAuthorizer against GitHub.
        String comment = UntrustedText.strip(payload.path("comment").path("body").asText(""));
        if (comment.length() > MAX_COMMENT_CHARS) {
            comment = comment.substring(0, MAX_COMMENT_CHARS);
        }
        if (!comment.toLowerCase(Locale.ROOT).contains(triggerPhrase)) {
            return Optional.empty();
        }
        return build(
                payload,
                issue.path("number").asInt(0),
                "",
                payload.path("comment").path("user").path("login").asText(""),
                ReviewJob.Trigger.HUMAN_REQUEST,
                deliveryId,
                now);
    }

    private Optional<ReviewJob> build(JsonNode payload, int number, String headSha, String actor,
                                      ReviewJob.Trigger trigger, String deliveryId, Instant now) {
        long installationId = payload.path("installation").path("id").asLong(0);
        if (installationId <= 0) {
            log.warn("delivery {} names no installation, so no token could be minted for it", deliveryId);
            return Optional.empty();
        }
        JsonNode repository = payload.path("repository");
        String owner = repository.path("owner").path("login").asText("");
        String name = repository.path("name").asText("");
        if (number <= 0 || owner.isEmpty() || name.isEmpty()) {
            return Optional.empty();
        }
        try {
            RepoRef repo = new RepoRef(owner, name);
            return Optional.of(new ReviewJob(
                    deliveryId, installationId, repo, number, headSha, actor, trigger, now));
        } catch (IllegalArgumentException rejected) {
            // An owner or name outside GitHub's own charset is not a repository, it is an attempt.
            log.warn("delivery {} named an unusable repository: {}", deliveryId, rejected.getMessage());
            return Optional.empty();
        }
    }
}
