package ai.devlens.reviewagent.github;

/** One comment anchored to a line of the diff. */
public record InlineComment(String path, int line, String body) {

    public InlineComment {
        if (path == null || path.isBlank()) {
            throw new IllegalArgumentException("an inline comment needs a file path");
        }
        if (line <= 0) {
            throw new IllegalArgumentException("an inline comment needs a line within the diff");
        }
        body = body == null ? "" : body;
    }
}
