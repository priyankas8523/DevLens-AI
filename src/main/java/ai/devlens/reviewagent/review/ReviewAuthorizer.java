package ai.devlens.reviewagent.review;

import ai.devlens.reviewagent.github.GitHubClient;
import ai.devlens.reviewagent.github.Permission;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Decides whether a job is allowed to consume a review.
 *
 * <p>The rule is one sentence long and it is the whole of it: ask GitHub what this person may
 * do in this repository. Never infer it from the login. The June 2026 compromise of a widely
 * used review action came down to a trigger condition that trusted any actor whose name ended
 * in {@code [bot]}, which is a suffix anybody can register in ninety seconds.
 *
 * <p>The check runs here, on the worker, rather than in the webhook endpoint — it costs a round
 * trip to GitHub and the endpoint has a ten second budget it must not spend.
 *
 * <p>An event straight from GitHub needs no such check. Nobody asked for it: the repository
 * admin who installed the app asked for it, once, by installing the app. A comment is different,
 * because anyone in the world can leave one on a public repository.
 */
@Component
public class ReviewAuthorizer {

    private static final Logger log = LoggerFactory.getLogger(ReviewAuthorizer.class);

    private final GitHubClient github;

    public ReviewAuthorizer(GitHubClient github) {
        this.github = github;
    }

    public boolean mayReview(ReviewJob job) {
        if (job.trigger() == ReviewJob.Trigger.PULL_REQUEST_EVENT) {
            return true;
        }
        if (job.requestedBy().isBlank()) {
            log.warn("refusing {}: a human request with no requester", job.describe());
            return false;
        }
        try {
            Permission permission = github.permissionOf(job.installationId(), job.repo(), job.requestedBy());
            boolean allowed = permission.mayRequestReview();
            if (!allowed) {
                log.info("refusing {}: {} has {} permission on the repository",
                        job.describe(), job.requestedBy(), permission);
            }
            return allowed;
        } catch (Exception e) {
            // Fail closed. An unanswered permission question is a no, not a maybe.
            log.warn("refusing {}: could not establish permission for {} ({})",
                    job.describe(), job.requestedBy(), e.toString());
            return false;
        }
    }
}
