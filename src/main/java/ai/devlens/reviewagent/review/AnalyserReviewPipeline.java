package ai.devlens.reviewagent.review;

import ai.devlens.reviewagent.analysis.AnalysisOutcome;
import ai.devlens.reviewagent.analysis.AnalysisService;
import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.diff.ChangedLines;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.github.ChangedFile;
import ai.devlens.reviewagent.github.GitHubApiException;
import ai.devlens.reviewagent.github.GitHubClient;
import ai.devlens.reviewagent.github.InlineComment;
import ai.devlens.reviewagent.github.PullRequestSnapshot;
import ai.devlens.reviewagent.workspace.PullRequestWorkspace;
import ai.devlens.reviewagent.workspace.WorkspaceFactory;
import java.util.ArrayList;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Step two: real findings, still no AI.
 *
 * <p>Authorise, read the pull request, put its source on disk, run the analysers in a container
 * with no secrets and no network, keep only what lands on a changed line, and post. Everything
 * it says has a rule id behind it, so it cannot invent anything — which is the point of doing
 * this before the model rather than after.
 *
 * <p>The order below is also the failure story. The workspace is opened in a
 * try-with-resources, so a stranger's code is deleted whether the review succeeds, fails or
 * throws. If no analyser produces a usable report the pull request is told the review is
 * unavailable, never that it is clean: silence from a review bot reads as approval, and hard
 * rule seven is that we fail closed.
 */
@Component
public class AnalyserReviewPipeline implements ReviewPipeline {

    private static final Logger log = LoggerFactory.getLogger(AnalyserReviewPipeline.class);

    private final GitHubClient github;
    private final ReviewAuthorizer authorizer;
    private final WorkspaceFactory workspaces;
    private final AnalysisService analysis;
    private final AgentProperties.Limits limits;

    public AnalyserReviewPipeline(GitHubClient github, ReviewAuthorizer authorizer,
                                  WorkspaceFactory workspaces, AnalysisService analysis,
                                  AgentProperties props) {
        this.github = github;
        this.authorizer = authorizer;
        this.workspaces = workspaces;
        this.analysis = analysis;
        this.limits = props.limits();
    }

    @Override
    public void review(ReviewJob job) {
        if (!authorizer.mayReview(job)) {
            return; // already logged, with the reason
        }
        PullRequestSnapshot pr = github.pullRequest(job.installationId(), job.repo(), job.number());
        if (!worthReviewing(pr)) {
            return;
        }
        List<ChangedFile> files = github.changedFiles(job.installationId(), job.repo(), job.number());
        ChangedLines changed = ChangedLines.from(files);
        if (changed.isEmpty()) {
            log.info("skipping {}: nothing in the diff can carry a comment", pr.describe());
            return;
        }

        String headSha = pr.headSha().isBlank() ? job.headSha() : pr.headSha();
        AnalysisOutcome outcome;
        try (PullRequestWorkspace workspace =
                     workspaces.checkout(job.installationId(), job.repo(), job.number(), headSha)) {

            // Before trusting anything an analyser says about this checkout, check that the
            // checkout is the right one. An analyser pointed at an empty or wrongly-shaped
            // directory exits cleanly with no findings, which is indistinguishable from a clean
            // pull request — and reporting that as "nothing to flag" is the exact failure hard
            // rule seven exists to prevent.
            int present = workspace.countPresent(changed.paths());
            if (present == 0) {
                log.error("the checkout of {} contains none of the {} files it changes",
                        pr.describe(), changed.paths().size());
                postUnavailable(job, pr,
                        "the checkout did not contain the files this pull request changes");
                return;
            }
            log.info("checkout of {} holds {} of the {} changed files",
                    pr.describe(), present, changed.paths().size());

            outcome = analysis.analyse(workspace.root());

        } catch (RuntimeException e) {
            // Could not even get as far as running something. Say so rather than saying nothing.
            log.error("could not review {}: {}", pr.describe(), e.toString());
            postUnavailable(job, pr, e.getMessage());
            return;
        }

        if (!outcome.usable()) {
            String reason = outcome.failed().isEmpty()
                    ? "no analyser was enabled"
                    : outcome.failed().get(0).reason();
            log.error("no analyser produced a report for {}", pr.describe());
            postUnavailable(job, pr, reason);
            return;
        }

        FindingBudget.Budgeted budgeted =
                FindingBudget.apply(outcome.findings(), changed, limits.maxInlineComments());

        publish(job, pr, headSha, budgeted, outcome);
    }

    private boolean worthReviewing(PullRequestSnapshot pr) {
        if (!pr.open()) {
            log.info("skipping {}: it is {}", pr.describe(), pr.state());
            return false;
        }
        if (pr.draft()) {
            log.info("skipping {}: still a draft", pr.describe());
            return false;
        }
        if (pr.churn() > limits.maxDiffLines()) {
            // Not a refusal to work, an admission that the result would be noise.
            log.info("skipping {}: {} changed lines is past the {} line limit",
                    pr.describe(), pr.churn(), limits.maxDiffLines());
            return false;
        }
        return true;
    }

    private void publish(ReviewJob job, PullRequestSnapshot pr, String headSha,
                         FindingBudget.Budgeted budgeted, AnalysisOutcome outcome) {
        String summary = ReviewComment.summary(budgeted, outcome);
        List<InlineComment> comments = new ArrayList<>();
        for (Finding finding : budgeted.inline()) {
            comments.add(new InlineComment(
                    finding.file(), finding.startLine(), ReviewComment.inlineBody(finding)));
        }

        try {
            github.postInlineComments(job.installationId(), job.repo(), job.number(),
                    headSha, summary, comments);
        } catch (GitHubApiException e) {
            // A single line that has drifted out of the diff makes GitHub reject the whole
            // review, taking every other comment with it. Rather than lose the lot, say it all
            // in one place. The findings are the same findings; only their position is lost.
            log.warn("inline comments were refused on {} ({}), falling back to a summary comment",
                    pr.describe(), e.getMessage());
            github.postSummaryComment(job.installationId(), job.repo(), job.number(),
                    summary + "\n\n" + everythingInline(budgeted));
        }

        log.info("reviewed {}: {} inline, {} folded, {} outside the diff, from {}",
                pr.describe(), budgeted.inline().size(), budgeted.folded().size(),
                budgeted.outsideTheDiff(), outcome.describeCoverage());
    }

    /** The inline findings written out as a list, for when GitHub will not anchor them. */
    private static String everythingInline(FindingBudget.Budgeted budgeted) {
        StringBuilder out = new StringBuilder();
        for (Finding f : budgeted.inline()) {
            // The location is a filename from a pull request, so it goes out escaped like
            // everything else — a backtick in it would otherwise close the code span.
            out.append("- `").append(ReviewComment.escape(f.location())).append("` — ")
                    .append(ReviewComment.inlineBody(f).replace("\n\n", " ")).append('\n');
        }
        return out.toString();
    }

    private void postUnavailable(ReviewJob job, PullRequestSnapshot pr, String reason) {
        try {
            github.postSummaryComment(job.installationId(), job.repo(), job.number(),
                    ReviewComment.unavailable(reason));
        } catch (RuntimeException e) {
            log.error("could not even report that the review of {} was unavailable: {}",
                    pr.describe(), e.toString());
        }
    }
}
