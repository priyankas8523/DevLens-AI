package ai.devlens.reviewagent.github;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.LiveSecrets;
import ai.devlens.reviewagent.security.UntrustedText;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Everything this agent can do to GitHub — which is read, and comment.
 *
 * <p>There is no method here that approves, merges, pushes, closes, labels or edits, and
 * {@link GitHubWriteGuard} runs on every call in {@link #call} so that adding one by accident
 * fails at runtime rather than shipping. The narrowness is the security model: a prompt
 * injection that succeeds completely still only produces a comment.
 *
 * <p>Two boundary rules are applied here rather than left to callers, because a caller that
 * forgets is exactly the bug both rules exist to prevent. Outsider text is stripped of hidden
 * characters as it comes <em>in</em>, and everything on its way <em>out</em> is run through
 * the redactor.
 */
@Component
public class GitHubClient {

    private static final Logger log = LoggerFactory.getLogger(GitHubClient.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** GitHub caps a page at 100. Three pages is already a pull request nobody can review. */
    private static final int MAX_FILE_PAGES = 3;
    private static final int MAX_BODY_CHARS = 20_000;
    private static final int PAGE_SIZE = 100;

    private final AgentProperties.GitHub config;
    private final GitHubTransport transport;
    private final InstallationTokens tokens;
    private final LiveSecrets secrets;
    private final GitHubWriteGuard guard;

    public GitHubClient(AgentProperties props, GitHubTransport transport,
                        InstallationTokens tokens, LiveSecrets secrets) {
        this.config = props.github();
        this.transport = transport;
        this.tokens = tokens;
        this.secrets = secrets;
        this.guard = new GitHubWriteGuard(props.github().apiBaseUrl());
    }

    // ---------------------------------------------------------------- reading

    public PullRequestSnapshot pullRequest(long installationId, RepoRef repo, int number) {
        GitHubResponse response = call(installationId, "GET",
                repo.apiPath() + "/pulls/" + positive(number), null, null);
        require2xx(response, "read " + repo.fullName() + "#" + number);

        JsonNode pr = read(response.body(), "pull request " + number);
        JsonNode head = pr.path("head");
        JsonNode base = pr.path("base");

        String headRepo = head.path("repo").path("full_name").asText("");
        boolean fromFork = !headRepo.isEmpty() && !headRepo.equalsIgnoreCase(repo.fullName());

        return new PullRequestSnapshot(
                repo,
                pr.path("number").asInt(number),
                UntrustedText.strip(pr.path("title").asText("")),
                truncate(UntrustedText.strip(pr.path("body").asText("")), MAX_BODY_CHARS),
                pr.path("user").path("login").asText(""),
                head.path("sha").asText(""),
                base.path("ref").asText(""),
                pr.path("state").asText("unknown"),
                pr.path("draft").asBoolean(false),
                fromFork,
                pr.path("changed_files").asInt(0),
                pr.path("additions").asInt(0),
                pr.path("deletions").asInt(0)
        );
    }

    /** The unified diff for the whole pull request, as GitHub renders it. */
    public String diff(long installationId, RepoRef repo, int number) {
        GitHubResponse response = call(installationId, "GET",
                repo.apiPath() + "/pulls/" + positive(number), "application/vnd.github.diff", null);
        require2xx(response, "read the diff of " + repo.fullName() + "#" + number);
        return response.body();
    }

    public List<ChangedFile> changedFiles(long installationId, RepoRef repo, int number) {
        List<ChangedFile> files = new ArrayList<>();
        for (int page = 1; page <= MAX_FILE_PAGES; page++) {
            GitHubResponse response = call(installationId, "GET",
                    repo.apiPath() + "/pulls/" + positive(number)
                            + "/files?per_page=" + PAGE_SIZE + "&page=" + page,
                    null, null);
            require2xx(response, "list the files of " + repo.fullName() + "#" + number);

            JsonNode array = read(response.body(), "file list");
            if (!array.isArray() || array.isEmpty()) {
                break;
            }
            for (JsonNode file : array) {
                files.add(new ChangedFile(
                        file.path("filename").asText(""),
                        file.path("previous_filename").asText(""),
                        file.path("status").asText(""),
                        file.path("additions").asInt(0),
                        file.path("deletions").asInt(0),
                        file.path("patch").asText("")
                ));
            }
            if (array.size() < PAGE_SIZE) {
                break;
            }
            if (page == MAX_FILE_PAGES) {
                log.warn("{}#{} changes more than {} files; only the first {} were read",
                        repo.fullName(), number, MAX_FILE_PAGES * PAGE_SIZE, files.size());
            }
        }
        return List.copyOf(files);
    }

    /**
     * What this person may actually do in this repository.
     *
     * <p>A 403 or 404 here means no access, which is an answer rather than a failure: GitHub
     * hides repositories it will not discuss. Anything else is a genuine error and must never
     * be read as permission.
     */
    public Permission permissionOf(long installationId, RepoRef repo, String login) {
        String user = login == null ? "" : login.strip();
        if (user.isEmpty() || !user.matches("[A-Za-z0-9._\\[\\]-]{1,100}")) {
            return Permission.NONE;
        }
        GitHubResponse response = call(installationId, "GET",
                repo.apiPath() + "/collaborators/" + user + "/permission", null, null);

        if (response.notFoundOrForbidden()) {
            return Permission.NONE;
        }
        require2xx(response, "check the permissions of " + user + " on " + repo.fullName());
        return Permission.parse(read(response.body(), "permission").path("permission").asText(""));
    }

    /**
     * Where the source of one commit can be downloaded from, as a zip.
     *
     * <p>This call returns the address, not the archive. GitHub answers the zipball endpoint with
     * a 302 to a short-lived signed URL on {@code codeload.github.com}, and the split matters:
     * the redirect is followed by {@link ai.devlens.reviewagent.workspace.ArchiveDownloader},
     * which holds no token and sends no {@code Authorization} header. That is the point. Our
     * HTTP client is configured never to follow a redirect precisely because a followed redirect
     * carries credentials to a host nobody chose, and the signed URL does not need them anyway.
     *
     * @return the absolute URL of the archive
     * @throws GitHubApiException if GitHub does not answer with a redirect
     */
    public String archiveLocation(long installationId, RepoRef repo, String ref) {
        String safeRef = commitish(ref);
        GitHubResponse response = call(installationId, "GET",
                repo.apiPath() + "/zipball/" + safeRef, null, null);

        if (response.status() == 302 || response.status() == 307) {
            return response.header("location")
                    .filter(url -> !url.isBlank())
                    .orElseThrow(() -> new GitHubApiException(
                            "GitHub redirected the archive request but named no location", response.status()));
        }
        require2xx(response, "download the source of " + repo.fullName() + " at " + safeRef);
        throw new GitHubApiException(
                "expected a redirect to the archive, got HTTP " + response.status(), response.status());
    }

    /**
     * A commit sha or branch name, checked before it becomes part of a URL.
     *
     * <p>The head sha arrives from a webhook payload, so it is outsider input like everything
     * else. Slashes are allowed because a ref can legitimately contain one; {@code ..} is not.
     */
    private static String commitish(String ref) {
        String value = ref == null ? "" : ref.strip();
        if (value.isEmpty() || value.contains("..") || !value.matches("[A-Za-z0-9._/-]{1,255}")) {
            throw new IllegalArgumentException("not a usable git ref");
        }
        return value;
    }

    // -------------------------------------------------------------- commenting

    /** The one summary comment on the pull request conversation. */
    public void postSummaryComment(long installationId, RepoRef repo, int number, String markdown) {
        ObjectNode payload = MAPPER.createObjectNode().put("body", outbound(markdown));
        GitHubResponse response = call(installationId, "POST",
                repo.apiPath() + "/issues/" + positive(number) + "/comments", null, payload.toString());
        require2xx(response, "comment on " + repo.fullName() + "#" + number);
        log.info("posted a summary comment on {}#{}", repo.fullName(), number);
    }

    /**
     * A batch of inline comments, submitted as a review with {@code event=COMMENT}.
     *
     * <p>That is the only event this agent will ever send. {@code APPROVE} is refused by the
     * guard, not merely left unused here.
     */
    public void postInlineComments(long installationId, RepoRef repo, int number,
                                   String commitSha, String summary, List<InlineComment> comments) {
        if (comments == null || comments.isEmpty()) {
            postSummaryComment(installationId, repo, number, summary);
            return;
        }
        ArrayNode array = MAPPER.createArrayNode();
        for (InlineComment c : comments) {
            array.add(MAPPER.createObjectNode()
                    .put("path", c.path())
                    .put("line", c.line())
                    .put("side", "RIGHT")
                    .put("body", outbound(c.body())));
        }
        ObjectNode payload = MAPPER.createObjectNode()
                .put("body", outbound(summary))
                .put("event", "COMMENT");
        if (commitSha != null && !commitSha.isBlank()) {
            payload.put("commit_id", commitSha);
        }
        payload.set("comments", array);

        GitHubResponse response = call(installationId, "POST",
                repo.apiPath() + "/pulls/" + positive(number) + "/reviews", null, payload.toString());
        require2xx(response, "leave review comments on " + repo.fullName() + "#" + number);
        log.info("posted {} inline comments on {}#{}", comments.size(), repo.fullName(), number);
    }

    // ------------------------------------------------------------------ plumbing

    /** The only path to the network. Guarded first, sent second. */
    private GitHubResponse call(long installationId, String method, String path, String accept, String body) {
        String url = config.apiBaseUrl() + path;
        guard.check(method, url, body);
        String token = tokens.tokenFor(installationId);
        return transport.send(new GitHubRequest(method, url, token, accept, body));
    }

    /** Last gate before text leaves the trusted zone. */
    private String outbound(String text) {
        return secrets.scrub(text == null ? "" : text);
    }

    private void require2xx(GitHubResponse response, String what) {
        if (response.ok()) {
            return;
        }
        String detail = secrets.scrub(response.body());
        if (detail.length() > 300) {
            detail = detail.substring(0, 300);
        }
        throw new GitHubApiException(
                "GitHub would not let us " + what + " (HTTP " + response.status() + "): " + detail,
                response.status());
    }

    private static JsonNode read(String json, String what) {
        try {
            return MAPPER.readTree(json);
        } catch (Exception e) {
            throw new GitHubApiException("GitHub returned unreadable JSON for the " + what, e);
        }
    }

    private static int positive(int number) {
        if (number <= 0) {
            throw new IllegalArgumentException("not a pull request number: " + number);
        }
        return number;
    }

    private static String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }
}
