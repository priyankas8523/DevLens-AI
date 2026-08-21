package ai.devlens.reviewagent.review;

import ai.devlens.reviewagent.config.AgentProperties;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * The reason the webhook endpoint can answer in milliseconds while a review takes forty seconds.
 *
 * <p>GitHub abandons a webhook delivery after ten seconds and marks it failed. Reviewing inline
 * would therefore fail every time on exactly the pull requests worth reviewing, the large ones.
 * So the endpoint verifies, drops a job here and returns 202; the work happens on a thread
 * nobody is waiting on.
 *
 * <p>The queue is deliberately bounded. An unbounded queue does not remove a limit, it just
 * moves it to the heap and turns "we are behind" into an out-of-memory kill at three in the
 * morning. When this one is full, {@link #submit} returns false and the endpoint says 429,
 * which is a true statement GitHub knows how to retry.
 *
 * <p>Jobs for a pull request that is already waiting are dropped rather than queued twice:
 * pushing five commits in a minute is one review, not five.
 */
@Component
public class ReviewQueue implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(ReviewQueue.class);
    private static final long SHUTDOWN_GRACE_SECONDS = 20;

    private final BlockingQueue<ReviewJob> pending;
    private final ReviewPipeline pipeline;
    private final int workerCount;
    private final List<Thread> workers = new ArrayList<>();

    private volatile boolean running = true;

    public ReviewQueue(AgentProperties props, ReviewPipeline pipeline) {
        this.pending = new ArrayBlockingQueue<>(props.limits().reviewQueueCapacity());
        this.pipeline = pipeline;
        this.workerCount = props.limits().concurrentReviews();
    }

    @PostConstruct
    public void start() {
        for (int i = 0; i < workerCount; i++) {
            Thread worker = Thread.ofVirtual().name("devlens-review-" + i).start(this::workLoop);
            workers.add(worker);
        }
        log.info("review queue open: {} workers, capacity {}", workerCount, pending.remainingCapacity());
    }

    /**
     * @return false when the queue is full, which the caller must report rather than swallow
     */
    public boolean submit(ReviewJob job) {
        if (!running) {
            return false;
        }
        if (pending.stream().anyMatch(job::sameTargetAs)) {
            log.info("{} is already queued; not queueing it twice", job.describe());
            return true;
        }
        boolean accepted = pending.offer(job);
        if (!accepted) {
            log.warn("review queue is full, rejecting {}", job.describe());
        }
        return accepted;
    }

    public int depth() {
        return pending.size();
    }

    private void workLoop() {
        while (running) {
            ReviewJob job;
            try {
                job = pending.poll(1, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            if (job == null) {
                continue;
            }
            try {
                pipeline.review(job);
            } catch (Exception e) {
                // A failed review must never take the worker down with it, or one bad pull
                // request quietly ends all reviewing until someone notices days later.
                log.error("review of {} failed: {}", job.describe(), e.toString());
            }
        }
    }

    @PreDestroy
    @Override
    public void close() {
        running = false;
        for (Thread worker : workers) {
            try {
                worker.join(TimeUnit.SECONDS.toMillis(SHUTDOWN_GRACE_SECONDS) / Math.max(1, workers.size()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        log.info("review queue closed with {} jobs undone", pending.size());
    }
}
