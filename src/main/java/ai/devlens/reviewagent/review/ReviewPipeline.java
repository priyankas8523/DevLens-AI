package ai.devlens.reviewagent.review;

/**
 * What actually happens to a queued pull request.
 *
 * <p>An interface because it is replaced in stages: analysers in the sandbox first, then the
 * project index, then the model. The webhook endpoint and the queue never change again.
 */
public interface ReviewPipeline {

    void review(ReviewJob job);
}
