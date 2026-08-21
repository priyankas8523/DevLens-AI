package ai.devlens.reviewagent.github;

import java.util.Objects;

/** One call to GitHub, described as data so it can be inspected before it is sent. */
public record GitHubRequest(String method, String url, String token, String accept, String body) {

    public GitHubRequest {
        Objects.requireNonNull(method, "method");
        Objects.requireNonNull(url, "url");
        token = token == null ? "" : token;
        accept = (accept == null || accept.isBlank()) ? "application/vnd.github+json" : accept;
    }

    public static GitHubRequest get(String url, String token) {
        return new GitHubRequest("GET", url, token, null, null);
    }

    public static GitHubRequest get(String url, String token, String accept) {
        return new GitHubRequest("GET", url, token, accept, null);
    }

    public static GitHubRequest post(String url, String token, String body) {
        return new GitHubRequest("POST", url, token, null, body);
    }

    /** For logs. The token is never part of it. */
    @Override
    public String toString() {
        return method + " " + url;
    }
}
