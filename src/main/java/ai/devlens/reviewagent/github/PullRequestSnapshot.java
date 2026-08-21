package ai.devlens.reviewagent.github;

/**
 * The pull request as it was when the review started.
 *
 * <p>{@code title} and {@code body} have already had invisible and control characters removed
 * on the way in — that cleaning belongs at the boundary, so nothing downstream can forget.
 * They have <em>not</em> been escaped, because escaping depends on where the text is going:
 * {@code UntrustedText.forModel} before a prompt, {@code forMarkdown} before a comment.
 */
public record PullRequestSnapshot(
        RepoRef repo,
        int number,
        String title,
        String body,
        String author,
        String headSha,
        String baseRef,
        String state,
        boolean draft,
        boolean fromFork,
        int changedFiles,
        int additions,
        int deletions
) {

    public boolean open() {
        return "open".equalsIgnoreCase(state);
    }

    /** How much there is to read, used for the diff-size budget. */
    public int churn() {
        return additions + deletions;
    }

    public String describe() {
        return repo.fullName() + "#" + number;
    }
}
