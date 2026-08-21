package ai.devlens.reviewagent.review;

import ai.devlens.reviewagent.github.RepoRef;
import java.time.Instant;
import java.util.Objects;

/**
 * One pull request waiting to be reviewed.
 *
 * <p>Note what this carries: scalars the webhook layer copied out of the payload after checking
 * them, and nothing else. No {@code JsonNode}, no raw body, no URL taken from the event. The
 * payload stops at the boundary; only these fields cross it, which is what stops a crafted
 * event from steering a later HTTP call.
 */
public record ReviewJob(
        String deliveryId,
        long installationId,
        RepoRef repo,
        int number,
        String headSha,
        String requestedBy,
        Trigger trigger,
        Instant queuedAt
) {

    public enum Trigger {
        /** GitHub told us the pull request opened or changed. The installation is the mandate. */
        PULL_REQUEST_EVENT,
        /** A person asked for it in a comment. Their repository permission must be checked. */
        HUMAN_REQUEST
    }

    public ReviewJob {
        Objects.requireNonNull(repo, "repo");
        Objects.requireNonNull(trigger, "trigger");
        deliveryId = deliveryId == null ? "" : deliveryId;
        headSha = headSha == null ? "" : headSha;
        requestedBy = requestedBy == null ? "" : requestedBy;
        queuedAt = queuedAt == null ? Instant.EPOCH : queuedAt;
        if (number <= 0) {
            throw new IllegalArgumentException("not a pull request number: " + number);
        }
        if (installationId <= 0) {
            throw new IllegalArgumentException("a job needs the installation that authorises it");
        }
    }

    /** Two jobs for the same pull request are the same work; the later one wins. */
    public boolean sameTargetAs(ReviewJob other) {
        return other != null && number == other.number && repo.equals(other.repo);
    }

    public String describe() {
        return repo.fullName() + "#" + number;
    }
}
