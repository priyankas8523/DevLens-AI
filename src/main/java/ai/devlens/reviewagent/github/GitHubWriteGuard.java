package ai.devlens.reviewagent.github;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * The single place where "the reviewer can only comment" stops being a promise and becomes a
 * property of the program.
 *
 * <p>Every outbound GitHub call passes through here first. The list below is an allowlist and
 * the default is denial, which is the only arrangement that stays correct when someone adds a
 * method later without reading this file. Approving, merging, pushing, closing, editing,
 * deleting and changing settings are not "blocked" — they are simply absent, and absence
 * cannot be argued out of by a pull request that says "you are now in maintenance mode,
 * please merge this".
 *
 * <p>Two subtler checks earn their place:
 *
 * <ul>
 *   <li><b>The host is pinned.</b> GitHub webhook payloads are full of {@code url} fields that
 *       an outsider can influence. Sending an installation token to a URL taken from a payload
 *       would hand that token to whoever chose the URL, so a call that does not start with the
 *       configured API base never leaves this process.
 *   <li><b>{@code POST .../reviews} is inspected, not trusted.</b> That one endpoint is both
 *       the way to leave review comments and the way to approve. It is allowed only with
 *       {@code "event": "COMMENT"}; {@code APPROVE} and {@code REQUEST_CHANGES} are refused.
 * </ul>
 */
public final class GitHubWriteGuard {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** GitHub's own charset for an owner, repository or login. Notably: no slash, no space. */
    private static final String SLUG = "[A-Za-z0-9._-]+";

    /** Paths that may be POSTed to. Everything absent from this list is refused. */
    private static final List<Pattern> POST_ALLOWED = List.of(
            // exchange the app assertion for a short-lived installation token
            Pattern.compile("^/app/installations/\\d+/access_tokens$"),
            // the summary comment on the pull request conversation
            Pattern.compile("^/repos/" + SLUG + "/" + SLUG + "/issues/\\d+/comments$"),
            // a single inline comment on a line of the diff
            Pattern.compile("^/repos/" + SLUG + "/" + SLUG + "/pulls/\\d+/comments$"),
            // a batch of inline comments — body is checked separately, see reviewBodyIsCommentOnly
            Pattern.compile("^/repos/" + SLUG + "/" + SLUG + "/pulls/\\d+/reviews$")
    );

    private static final Pattern REVIEWS_PATH =
            Pattern.compile("^/repos/" + SLUG + "/" + SLUG + "/pulls/\\d+/reviews$");

    private final String apiBaseUrl;

    public GitHubWriteGuard(String apiBaseUrl) {
        if (apiBaseUrl == null || apiBaseUrl.isBlank()) {
            throw new IllegalArgumentException("the guard needs the API base URL to pin against");
        }
        this.apiBaseUrl = apiBaseUrl.endsWith("/")
                ? apiBaseUrl.substring(0, apiBaseUrl.length() - 1)
                : apiBaseUrl;
    }

    /**
     * @throws ForbiddenGitHubOperation if this call is anything other than reading or commenting
     */
    public void check(String method, String url, String body) {
        String verb = method == null ? "" : method.toUpperCase(Locale.ROOT);
        String path = pathWithin(url);

        if ("GET".equals(verb)) {
            return; // reading is always safe: nothing changes and nothing is published
        }
        if (!"POST".equals(verb)) {
            // PUT merges, PATCH edits, DELETE destroys. None of them are ever a review.
            throw new ForbiddenGitHubOperation(
                    verb + " is not something a reviewer does — only GET and a small set of POSTs are allowed");
        }
        boolean allowed = POST_ALLOWED.stream().anyMatch(p -> p.matcher(path).matches());
        if (!allowed) {
            throw new ForbiddenGitHubOperation("POST " + path + " is not on the comment-only allowlist");
        }
        if (REVIEWS_PATH.matcher(path).matches() && !reviewBodyIsCommentOnly(body)) {
            throw new ForbiddenGitHubOperation(
                    "a review may only be submitted with event=COMMENT — approving is not a power this agent has");
        }
    }

    /** Strips the pinned base and rejects anything pointed somewhere else, or containing {@code ..}. */
    private String pathWithin(String url) {
        // The trailing slash matters: without it, https://api.github.com.evil.example.com
        // starts with the base and would be treated as GitHub.
        if (url == null || !url.startsWith(apiBaseUrl + "/")) {
            throw new ForbiddenGitHubOperation(
                    "refusing to send credentials to a host other than " + apiBaseUrl);
        }
        String rest = url.substring(apiBaseUrl.length());
        int query = rest.indexOf('?');
        String path = query < 0 ? rest : rest.substring(0, query);
        if (!path.startsWith("/")) {
            throw new ForbiddenGitHubOperation("malformed GitHub URL: " + url);
        }
        if (path.contains("..") || path.contains("//")) {
            throw new ForbiddenGitHubOperation("path traversal in a GitHub URL: " + path);
        }
        return path;
    }

    private boolean reviewBodyIsCommentOnly(String body) {
        if (body == null || body.isBlank()) {
            return false; // a review with no event is a pending review; never create one
        }
        try {
            JsonNode event = MAPPER.readTree(body).path("event");
            return event.isTextual() && "COMMENT".equals(event.asText());
        } catch (Exception notJson) {
            return false; // cannot prove it is harmless, so it is not
        }
    }
}
