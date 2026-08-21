package ai.devlens.reviewagent.github;

import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/** What came back. Headers are kept for pagination and rate-limit reporting. */
public record GitHubResponse(int status, String body, Map<String, String> headers) {

    public GitHubResponse {
        body = body == null ? "" : body;
        headers = headers == null ? Map.of() : Map.copyOf(headers);
    }

    public static GitHubResponse of(int status, String body) {
        return new GitHubResponse(status, body, Map.of());
    }

    public boolean ok() {
        return status >= 200 && status < 300;
    }

    public Optional<String> header(String name) {
        return Optional.ofNullable(headers.get(name.toLowerCase(Locale.ROOT)));
    }

    /** True when GitHub says the caller has no access — which is an answer, not a failure. */
    public boolean notFoundOrForbidden() {
        return status == 404 || status == 403;
    }
}
