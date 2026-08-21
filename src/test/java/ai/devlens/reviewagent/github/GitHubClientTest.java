package ai.devlens.reviewagent.github;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.LiveSecrets;
import ai.devlens.reviewagent.config.TestProperties;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.lang.reflect.Method;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class GitHubClientTest {

    private static final String BASE = "https://api.github.com";
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final long INSTALLATION = 987;

    private final RepoRef repo = new RepoRef("acme", "billing-api");

    private FakeTransport transport;
    private LiveSecrets secrets;
    private GitHubClient client;

    @BeforeEach
    void setUp() {
        transport = new FakeTransport();
        AgentProperties props = TestProperties.defaults();
        secrets = new LiveSecrets(props);
        client = new GitHubClient(props, transport, new StubTokens(), secrets);
    }

    // ------------------------------------------------------------------ reading

    @Test
    void reads_a_pull_request() {
        transport.reply(200, """
                {
                  "number": 45,
                  "title": "Refund flow",
                  "body": "fixes the double refund",
                  "state": "open",
                  "draft": false,
                  "changed_files": 3,
                  "additions": 120,
                  "deletions": 8,
                  "user": {"login": "dana"},
                  "head": {"sha": "abc123", "repo": {"full_name": "acme/billing-api"}},
                  "base": {"ref": "main"}
                }
                """);

        PullRequestSnapshot pr = client.pullRequest(INSTALLATION, repo, 45);

        assertThat(pr.number()).isEqualTo(45);
        assertThat(pr.title()).isEqualTo("Refund flow");
        assertThat(pr.author()).isEqualTo("dana");
        assertThat(pr.headSha()).isEqualTo("abc123");
        assertThat(pr.open()).isTrue();
        assertThat(pr.fromFork()).isFalse();
        assertThat(pr.churn()).isEqualTo(128);
    }

    @Test
    void strips_hidden_characters_from_the_title_as_it_arrives() {
        // A title is outsider text. Cleaning it at the boundary means nothing downstream can
        // forget to, which is the only version of this that stays true.
        transport.reply(200, """
                {"number":45,"title":"Fix\\u200bthe\\u202ebug","state":"open",
                 "user":{"login":"dana"},"head":{"sha":"a"},"base":{"ref":"main"}}
                """);

        PullRequestSnapshot pr = client.pullRequest(INSTALLATION, repo, 45);

        // The zero-width space and the right-to-left override are gone, not escaped.
        assertThat(pr.title()).isEqualTo("Fixthebug");
    }

    @Test
    void notices_when_the_branch_comes_from_a_fork() {
        transport.reply(200, """
                {"number":45,"title":"drive-by","state":"open","user":{"login":"stranger"},
                 "head":{"sha":"a","repo":{"full_name":"stranger/billing-api"}},"base":{"ref":"main"}}
                """);

        assertThat(client.pullRequest(INSTALLATION, repo, 45).fromFork()).isTrue();
    }

    @Test
    void lists_the_changed_files() {
        transport.reply(200, """
                [
                  {"filename":"src/main/java/Refund.java","status":"modified","additions":10,
                   "deletions":2,"patch":"@@ -1 +1 @@"},
                  {"filename":"README.md","status":"modified","additions":1,"deletions":0,"patch":"@@"}
                ]
                """);

        List<ChangedFile> files = client.changedFiles(INSTALLATION, repo, 45);

        assertThat(files).hasSize(2);
        assertThat(files.get(0).isJava()).isTrue();
        assertThat(files.get(1).isJava()).isFalse();
        assertThat(transport.lastRequest().url()).contains("/pulls/45/files?per_page=100&page=1");
    }

    @Test
    void asks_for_the_diff_in_diff_format() {
        transport.reply(200, "diff --git a/A.java b/A.java");

        assertThat(client.diff(INSTALLATION, repo, 45)).startsWith("diff --git");
        assertThat(transport.lastRequest().accept()).isEqualTo("application/vnd.github.diff");
    }

    // ----------------------------------------------------------- authorisation

    @Test
    void reports_the_permission_github_gives() {
        transport.reply(200, "{\"permission\":\"write\"}");

        assertThat(client.permissionOf(INSTALLATION, repo, "dana")).isEqualTo(Permission.WRITE);
    }

    @Test
    void treats_a_hidden_repository_as_no_permission_rather_than_an_error() {
        transport.reply(404, "{\"message\":\"Not Found\"}");

        assertThat(client.permissionOf(INSTALLATION, repo, "stranger")).isEqualTo(Permission.NONE);
    }

    @Test
    void never_asks_github_about_a_login_that_could_reshape_the_url() {
        assertThat(client.permissionOf(INSTALLATION, repo, "../../admin")).isEqualTo(Permission.NONE);
        assertThat(client.permissionOf(INSTALLATION, repo, "")).isEqualTo(Permission.NONE);
        assertThat(transport.callCount()).isZero();
    }

    // ------------------------------------------------------------- commenting

    @Test
    void posts_the_summary_to_the_conversation() throws Exception {
        transport.reply(201, "{}");

        client.postSummaryComment(INSTALLATION, repo, 45, "two things to look at");

        GitHubRequest sent = transport.lastRequest();
        assertThat(sent.method()).isEqualTo("POST");
        assertThat(sent.url()).isEqualTo(BASE + "/repos/acme/billing-api/issues/45/comments");
        assertThat(body(sent).path("body").asText()).isEqualTo("two things to look at");
    }

    @Test
    void redacts_secrets_on_the_way_out() throws Exception {
        // Last gate before the trusted zone ends. In the April 2026 incidents this is exactly
        // the step that was missing: agents were talked into printing live keys into comments.
        transport.reply(201, "{}");

        client.postSummaryComment(INSTALLATION, repo, 45,
                "the fix is to stop using sk-ant-api03-REALKEYMATERIAL0000 in the config");

        assertThat(body(transport.lastRequest()).path("body").asText())
                .doesNotContain("sk-ant-api03-REALKEYMATERIAL0000")
                .contains("[REDACTED]");
    }

    @Test
    void submits_inline_comments_only_as_a_comment_event() throws Exception {
        transport.reply(200, "{}");

        client.postInlineComments(INSTALLATION, repo, 45, "abc123", "notes below",
                List.of(new InlineComment("src/main/java/Refund.java", 88, "this can be null")));

        JsonNode payload = body(transport.lastRequest());
        assertThat(payload.path("event").asText()).isEqualTo("COMMENT");
        assertThat(payload.path("comments").size()).isEqualTo(1);
        assertThat(payload.path("comments").get(0).path("line").asInt()).isEqualTo(88);
    }

    @Test
    void falls_back_to_the_summary_when_there_is_nothing_to_anchor() {
        transport.reply(201, "{}");

        client.postInlineComments(INSTALLATION, repo, 45, "abc123", "looks good", List.of());

        assertThat(transport.lastRequest().url()).endsWith("/issues/45/comments");
    }

    // ----------------------------------------------------------------- limits

    @Test
    void there_is_no_method_here_that_does_anything_but_read_or_comment() {
        // The guard stops a forbidden call at runtime. This stops the method existing at all,
        // which is the version that survives someone refactoring the guard away.
        List<String> forbidden = Stream.of(GitHubClient.class.getMethods())
                .filter(m -> m.getDeclaringClass() == GitHubClient.class)
                .map(Method::getName)
                .map(name -> name.toLowerCase(Locale.ROOT))
                .filter(name -> name.contains("approve") || name.contains("merge")
                        || name.contains("push") || name.contains("close")
                        || name.contains("delete") || name.contains("update")
                        || name.contains("edit") || name.contains("label"))
                .toList();

        assertThat(forbidden).isEmpty();
    }

    @Test
    void an_error_from_github_is_reported_with_its_status() {
        transport.reply(422, "{\"message\":\"Validation failed\"}");

        assertThatThrownBy(() -> client.postSummaryComment(INSTALLATION, repo, 45, "hello"))
                .isInstanceOf(GitHubApiException.class)
                .hasMessageContaining("422");
    }

    @Test
    void refuses_a_pull_request_number_that_is_not_one() {
        assertThatThrownBy(() -> client.pullRequest(INSTALLATION, repo, 0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(transport.callCount()).isZero();
    }

    private static JsonNode body(GitHubRequest request) throws Exception {
        return MAPPER.readTree(request.body());
    }

    /** Stands in for the token minter: the client under test is not what talks to /app. */
    private static final class StubTokens extends InstallationTokens {

        StubTokens() {
            super(TestProperties.defaults(), new FakeTransport(),
                    new LiveSecrets(TestProperties.defaults()), java.time.Clock.systemUTC());
        }

        @Override
        public String tokenFor(long installationId) {
            return "ghs_stub_token_value";
        }
    }
}
