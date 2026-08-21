package ai.devlens.reviewagent.github;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * The real transport, over {@link HttpClient}.
 *
 * <p>Redirects are not followed. GitHub does not need them here, and a followed redirect is a
 * way to move an {@code Authorization} header to a host nobody chose.
 */
@Component
public class HttpGitHubTransport implements GitHubTransport {

    private static final String API_VERSION = "2022-11-28";
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);

    private final HttpClient http;

    public HttpGitHubTransport() {
        this(HttpClient.newBuilder()
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build());
    }

    HttpGitHubTransport(HttpClient http) {
        this.http = http;
    }

    @Override
    public GitHubResponse send(GitHubRequest request) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(request.url()))
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", request.accept())
                .header("X-GitHub-Api-Version", API_VERSION)
                .header("User-Agent", "DevLens-AI");

        if (!request.token().isEmpty()) {
            builder.header("Authorization", "Bearer " + request.token());
        }
        if (request.body() == null) {
            builder.method(request.method(), HttpRequest.BodyPublishers.noBody());
        } else {
            builder.header("Content-Type", "application/json")
                    .method(request.method(), HttpRequest.BodyPublishers.ofString(request.body()));
        }

        try {
            HttpResponse<String> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            return new GitHubResponse(response.statusCode(), response.body(), flatten(response));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GitHubApiException("interrupted calling GitHub", e);
        } catch (Exception e) {
            // The message may quote the URL, never the token: GitHubRequest.toString() omits it.
            throw new GitHubApiException("could not reach GitHub for " + request, e);
        }
    }

    private static Map<String, String> flatten(HttpResponse<String> response) {
        Map<String, String> headers = new HashMap<>();
        response.headers().map().forEach((name, values) -> {
            if (!values.isEmpty()) {
                headers.put(name.toLowerCase(Locale.ROOT), values.get(0));
            }
        });
        return headers;
    }
}
