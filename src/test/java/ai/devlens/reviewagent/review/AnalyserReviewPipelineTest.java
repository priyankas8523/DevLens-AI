package ai.devlens.reviewagent.review;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.analysis.AnalysisOutcome;
import ai.devlens.reviewagent.analysis.AnalysisService;
import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.LiveSecrets;
import ai.devlens.reviewagent.config.TestProperties;
import ai.devlens.reviewagent.domain.Category;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import ai.devlens.reviewagent.domain.Severity;
import ai.devlens.reviewagent.github.FakeTransport;
import ai.devlens.reviewagent.github.GitHubClient;
import ai.devlens.reviewagent.github.GitHubRequest;
import ai.devlens.reviewagent.github.GitHubResponse;
import ai.devlens.reviewagent.github.InstallationTokens;
import ai.devlens.reviewagent.github.RepoRef;
import ai.devlens.reviewagent.workspace.ArchiveDownloader;
import ai.devlens.reviewagent.workspace.PullRequestWorkspace;
import ai.devlens.reviewagent.workspace.WorkspaceFactory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The whole of step two, driven end to end with no network, no Docker and no GitHub.
 *
 * <p>The failure paths matter more than the happy one here. A review bot that goes quiet when
 * something breaks is worse than one that is never installed, because silence from a reviewer
 * is read as approval.
 */
class AnalyserReviewPipelineTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");
    private static final RepoRef REPO = new RepoRef("acme", "billing-api");
    private static final long INSTALLATION = 4242;

    private static final String PULL_REQUEST = """
            {"number":45,"title":"Add refunds","body":"","state":"open","draft":false,
             "changed_files":1,"additions":4,"deletions":0,
             "user":{"login":"dana"},
             "head":{"sha":"abc123","repo":{"full_name":"acme/billing-api"}},
             "base":{"ref":"main"}}
            """;

    private static final String FILES = """
            [{"filename":"src/main/java/RefundService.java","status":"modified",
              "additions":3,"deletions":0,
              "patch":"@@ -9,1 +9,4 @@\\n context\\n+added ten\\n+added eleven\\n+added twelve"}]
            """;

    private FakeTransport transport;
    private GitHubClient github;
    private AgentProperties props;
    private RecordingWorkspaces workspaces;

    @BeforeEach
    void setUp() {
        props = TestProperties.defaults();
        transport = new FakeTransport().answering(AnalyserReviewPipelineTest::answer);
        github = new GitHubClient(props, transport, new StubTokens(), new LiveSecrets(props));
        workspaces = new RecordingWorkspaces(github);
    }

    private static GitHubResponse answer(GitHubRequest request) {
        String url = request.url();
        if (request.method().equals("GET") && url.endsWith("/pulls/45")) {
            return GitHubResponse.of(200, PULL_REQUEST);
        }
        if (request.method().equals("GET") && url.contains("/pulls/45/files")) {
            return GitHubResponse.of(200, FILES);
        }
        if (request.method().equals("GET") && url.contains("/collaborators/")) {
            return GitHubResponse.of(200, "{\"permission\":\"write\"}");
        }
        return GitHubResponse.of(201, "{}");
    }

    private static Finding finding(String file, int line, Severity severity, String title) {
        return new Finding(file, line, line, severity, Category.SECURITY, title, "", "", 100,
                FindingSource.tool("semgrep", "java.lang.security.audit.formatted-sql-string"));
    }

    private ReviewJob job() {
        return new ReviewJob("d-1", INSTALLATION, REPO, 45, "abc123", "dana",
                ReviewJob.Trigger.PULL_REQUEST_EVENT, NOW);
    }

    private AnalyserReviewPipeline pipelineFinding(List<Finding> findings) {
        return pipelineWith(new AnalysisOutcome(findings, List.of("semgrep"), List.of(),
                Duration.ofSeconds(11)));
    }

    private AnalyserReviewPipeline pipelineWith(AnalysisOutcome outcome) {
        return new AnalyserReviewPipeline(github, new ReviewAuthorizer(github), workspaces,
                new FixedAnalysis(props, outcome), props);
    }

    private Optional<GitHubRequest> posted(String pathFragment) {
        return transport.sent.stream()
                .filter(r -> r.method().equals("POST") && r.url().contains(pathFragment))
                .findFirst();
    }

    private static JsonNode body(GitHubRequest request) {
        try {
            return MAPPER.readTree(request.body());
        } catch (Exception e) {
            throw new AssertionError("unreadable request body", e);
        }
    }

    // ------------------------------------------------------------- happy path

    @Test
    void posts_a_finding_that_lands_on_a_changed_line() {
        pipelineFinding(List.of(
                finding("src/main/java/RefundService.java", 11, Severity.MAJOR, "SQL injection")))
                .review(job());

        GitHubRequest review = posted("/pulls/45/reviews").orElseThrow();
        JsonNode payload = body(review);

        assertThat(payload.path("comments").size()).isEqualTo(1);
        assertThat(payload.path("comments").get(0).path("path").asText())
                .isEqualTo("src/main/java/RefundService.java");
        assertThat(payload.path("comments").get(0).path("line").asInt()).isEqualTo(11);
        assertThat(payload.path("body").asText()).contains("1 suggestion");
    }

    @Test
    @DisplayName("even a review full of findings is only ever a comment")
    void never_submits_anything_but_a_comment() {
        pipelineFinding(List.of(
                finding("src/main/java/RefundService.java", 11, Severity.BLOCKER, "SQL injection")))
                .review(job());

        assertThat(body(posted("/pulls/45/reviews").orElseThrow()).path("event").asText())
                .isEqualTo("COMMENT");
        assertThat(transport.sent).noneSatisfy(r -> assertThat(r.method()).isIn("PUT", "PATCH", "DELETE"));
    }

    @Test
    void a_finding_about_untouched_code_is_not_posted() {
        pipelineFinding(List.of(
                finding("src/main/java/Other.java", 11, Severity.BLOCKER, "elsewhere entirely")))
                .review(job());

        // With nothing to anchor, the summary goes on the conversation rather than as a review.
        JsonNode payload = body(posted("/issues/45/comments").orElseThrow());
        assertThat(payload.toString()).doesNotContain("elsewhere entirely");
        assertThat(payload.path("body").asText()).contains("nothing to flag");
        assertThat(payload.path("body").asText()).contains("left alone");
    }

    @Test
    void the_checkout_is_deleted_afterwards() {
        pipelineFinding(List.of(
                finding("src/main/java/RefundService.java", 11, Severity.MAJOR, "SQL injection")))
                .review(job());

        assertThat(workspaces.lastRoot).isNotNull();
        assertThat(Files.exists(workspaces.lastRoot)).isFalse();
    }

    // ----------------------------------------------------------- failure paths

    @Test
    @DisplayName("when nothing could be analysed the pull request is told so")
    void says_review_unavailable_rather_than_going_quiet() {
        pipelineWith(AnalysisOutcome.nothingRan(
                List.of(new AnalysisOutcome.Failure("semgrep", "exit code 127")), Duration.ofSeconds(3)))
                .review(job());

        String comment = body(posted("/issues/45/comments").orElseThrow()).path("body").asText();

        assertThat(comment).contains("review unavailable");
        assertThat(comment).contains("unreviewed rather than clean");
    }

    @Test
    @DisplayName("a checkout that does not hold the changed files is not reported as clean")
    void an_empty_or_wrong_checkout_is_review_unavailable() {
        // An analyser pointed at an empty directory exits 0 with well-formed, empty SARIF, which
        // reads exactly like a clean pull request. The checkout is therefore checked against the
        // files GitHub says were changed, before anything the analyser says is believed.
        AnalyserReviewPipeline pipeline = new AnalyserReviewPipeline(
                github, new ReviewAuthorizer(github), new EmptyWorkspaces(github),
                new FixedAnalysis(props, new AnalysisOutcome(List.of(), List.of("semgrep"),
                        List.of(), Duration.ofSeconds(4))), props);

        pipeline.review(job());

        String comment = body(posted("/issues/45/comments").orElseThrow()).path("body").asText();
        assertThat(comment).contains("review unavailable");
        assertThat(comment).doesNotContain("nothing to flag");
        assertThat(posted("/pulls/45/reviews")).isEmpty();
    }

    @Test
    void a_checkout_that_fails_still_leaves_a_comment_and_deletes_nothing_behind() {
        AnalyserReviewPipeline pipeline = new AnalyserReviewPipeline(
                github, new ReviewAuthorizer(github), new BrokenWorkspaces(github),
                new FixedAnalysis(props, AnalysisOutcome.nothingRan(List.of(), Duration.ZERO)), props);

        pipeline.review(job());

        assertThat(body(posted("/issues/45/comments").orElseThrow()).path("body").asText())
                .contains("review unavailable");
    }

    @Test
    void when_github_refuses_the_inline_comments_the_findings_are_still_said() {
        // One line that has drifted out of the diff makes GitHub reject the whole review, which
        // would otherwise take every other comment down with it.
        transport = new FakeTransport().answering(request ->
                request.url().contains("/reviews")
                        ? GitHubResponse.of(422, "{\"message\":\"line must be part of the diff\"}")
                        : answer(request));
        github = new GitHubClient(props, transport, new StubTokens(), new LiveSecrets(props));
        workspaces = new RecordingWorkspaces(github);

        pipelineFinding(List.of(
                finding("src/main/java/RefundService.java", 11, Severity.MAJOR, "SQL injection")))
                .review(job());

        String fallback = body(posted("/issues/45/comments").orElseThrow()).path("body").asText();
        assertThat(fallback).contains("SQL injection");
    }

    // ---------------------------------------------------------------- refusals

    @Test
    void a_draft_is_left_alone() {
        transport = new FakeTransport().answering(request ->
                request.url().endsWith("/pulls/45")
                        ? GitHubResponse.of(200, PULL_REQUEST.replace("\"draft\":false", "\"draft\":true"))
                        : answer(request));
        github = new GitHubClient(props, transport, new StubTokens(), new LiveSecrets(props));
        workspaces = new RecordingWorkspaces(github);

        pipelineFinding(List.of()).review(job());

        assertThat(posted("/pulls/45/reviews")).isEmpty();
        assertThat(posted("/issues/45/comments")).isEmpty();
        assertThat(workspaces.lastRoot).isNull();
    }

    @Test
    void a_closed_pull_request_is_left_alone() {
        transport = new FakeTransport().answering(request ->
                request.url().endsWith("/pulls/45")
                        ? GitHubResponse.of(200, PULL_REQUEST.replace("\"state\":\"open\"", "\"state\":\"closed\""))
                        : answer(request));
        github = new GitHubClient(props, transport, new StubTokens(), new LiveSecrets(props));
        workspaces = new RecordingWorkspaces(github);

        pipelineFinding(List.of()).review(job());

        assertThat(workspaces.lastRoot).isNull();
    }

    @Test
    void someone_without_write_access_gets_no_review_at_all() {
        transport = new FakeTransport().answering(request ->
                request.url().contains("/collaborators/")
                        ? GitHubResponse.of(200, "{\"permission\":\"read\"}")
                        : answer(request));
        github = new GitHubClient(props, transport, new StubTokens(), new LiveSecrets(props));
        workspaces = new RecordingWorkspaces(github);

        ReviewJob asked = new ReviewJob("d-2", INSTALLATION, REPO, 45, "abc123", "stranger",
                ReviewJob.Trigger.HUMAN_REQUEST, NOW);
        pipelineFinding(List.of()).review(asked);

        assertThat(workspaces.lastRoot).isNull();
        assertThat(transport.sent).noneSatisfy(r -> assertThat(r.method()).isEqualTo("POST"));
    }

    // ------------------------------------------------------------------ doubles

    /** Hands back a real temporary directory, and remembers it so its deletion can be checked. */
    private static class RecordingWorkspaces extends WorkspaceFactory {
        Path lastRoot;

        RecordingWorkspaces(GitHubClient github) {
            super(github, new ArchiveDownloader());
        }

        @Override
        public PullRequestWorkspace checkout(long installationId, RepoRef repo, int number, String ref) {
            try {
                lastRoot = Files.createTempDirectory("devlens-test-");
                // The checkout must actually hold the file the pull request changed, or the
                // pipeline's coverage gate refuses it — correctly. See
                // an_empty_or_wrong_checkout_is_review_unavailable.
                Path file = lastRoot.resolve("src/main/java/RefundService.java");
                Files.createDirectories(file.getParent());
                Files.writeString(file, "class RefundService {}");
                return PullRequestWorkspace.over(lastRoot, "test", 1);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /** Hands back a checkout that holds none of the files the pull request changed. */
    private static class EmptyWorkspaces extends WorkspaceFactory {
        EmptyWorkspaces(GitHubClient github) {
            super(github, new ArchiveDownloader());
        }

        @Override
        public PullRequestWorkspace checkout(long installationId, RepoRef repo, int number, String ref) {
            try {
                return PullRequestWorkspace.over(Files.createTempDirectory("devlens-empty-"), "test", 0);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    private static class BrokenWorkspaces extends WorkspaceFactory {
        BrokenWorkspaces(GitHubClient github) {
            super(github, new ArchiveDownloader());
        }

        @Override
        public PullRequestWorkspace checkout(long installationId, RepoRef repo, int number, String ref) {
            throw new IllegalStateException("the archive is larger than the limit");
        }
    }

    /** Returns a fixed outcome without starting a container. */
    private static final class FixedAnalysis extends AnalysisService {
        private final AnalysisOutcome outcome;

        FixedAnalysis(AgentProperties props, AnalysisOutcome outcome) {
            super(spec -> {
                throw new AssertionError("no container should start in this test");
            }, List.of(), props, new LiveSecrets(props));
            this.outcome = outcome;
        }

        @Override
        public AnalysisOutcome analyse(Path hostWorkspace) {
            return outcome;
        }
    }

    private static final class StubTokens extends InstallationTokens {
        StubTokens() {
            super(TestProperties.defaults(), new FakeTransport(),
                    new LiveSecrets(TestProperties.defaults()), Clock.systemUTC());
        }

        @Override
        public String tokenFor(long installationId) {
            return "ghs_stub_token_value";
        }
    }
}
