package ai.devlens.reviewagent.github;

/**
 * Thrown when something asks GitHub to do more than comment.
 *
 * <p>A {@link SecurityException} rather than an {@link IllegalArgumentException} on purpose:
 * reaching this is never a typo, it is either a bug in the pipeline or an instruction that
 * came out of a pull request and was believed.
 */
public class ForbiddenGitHubOperation extends SecurityException {

    public ForbiddenGitHubOperation(String message) {
        super(message);
    }
}
