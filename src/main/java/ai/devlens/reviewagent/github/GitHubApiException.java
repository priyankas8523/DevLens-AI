package ai.devlens.reviewagent.github;

/** GitHub was unreachable, or answered with something the pipeline cannot use. */
public class GitHubApiException extends RuntimeException {

    private final int status;

    public GitHubApiException(String message, int status) {
        super(message);
        this.status = status;
    }

    public GitHubApiException(String message, Throwable cause) {
        super(message, cause);
        this.status = 0;
    }

    public int status() {
        return status;
    }
}
