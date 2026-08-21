package ai.devlens.reviewagent.review;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.github.RepoRef;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class ReviewQueueTest {

    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");

    private static AgentProperties props(int capacity, int workers) {
        return new AgentProperties(
                new AgentProperties.GitHub(null, null, null, null, null, 0, 0),
                new AgentProperties.Anthropic(null, null),
                new AgentProperties.Chat(null),
                new AgentProperties.Sandbox(null, 0, null, 0),
                new AgentProperties.Analysers(null, null, null, null, null),
                new AgentProperties.Limits(0, 0, 0, capacity, workers));
    }

    private static ReviewJob job(int number) {
        return new ReviewJob("d-" + number, 4242, new RepoRef("acme", "billing-api"), number,
                "abc123", "dana", ReviewJob.Trigger.PULL_REQUEST_EVENT, NOW);
    }

    @Test
    void a_queued_job_is_reviewed() throws Exception {
        CountDownLatch reviewed = new CountDownLatch(1);
        List<ReviewJob> seen = new CopyOnWriteArrayList<>();

        ReviewQueue queue = new ReviewQueue(props(8, 1), j -> {
            seen.add(j);
            reviewed.countDown();
        });
        queue.start();
        try {
            assertThat(queue.submit(job(45))).isTrue();
            assertThat(reviewed.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(seen).hasSize(1);
        } finally {
            queue.close();
        }
    }

    @Test
    void five_pushes_in_a_minute_are_one_review_not_five() {
        ReviewQueue queue = new ReviewQueue(props(8, 1), j -> {
        });
        // Not started, so nothing drains and the coalescing is visible.

        assertThat(queue.submit(job(45))).isTrue();
        assertThat(queue.submit(job(45))).isTrue();
        assertThat(queue.submit(job(45))).isTrue();

        assertThat(queue.depth()).isEqualTo(1);
    }

    @Test
    void different_pull_requests_all_get_their_turn() {
        ReviewQueue queue = new ReviewQueue(props(8, 1), j -> {
        });

        queue.submit(job(45));
        queue.submit(job(46));

        assertThat(queue.depth()).isEqualTo(2);
    }

    @Test
    void a_full_queue_refuses_rather_than_growing_until_the_heap_runs_out() {
        ReviewQueue queue = new ReviewQueue(props(2, 1), j -> {
        });

        assertThat(queue.submit(job(1))).isTrue();
        assertThat(queue.submit(job(2))).isTrue();

        assertThat(queue.submit(job(3))).isFalse();
    }

    @Test
    void one_failing_review_does_not_end_all_reviewing() throws Exception {
        // Without this, a single pull request that trips a bug quietly stops the agent, and
        // nobody notices for days because it still returns 202 to everything.
        CountDownLatch second = new CountDownLatch(1);

        ReviewQueue queue = new ReviewQueue(props(8, 1), j -> {
            if (j.number() == 1) {
                throw new IllegalStateException("this pull request breaks the pipeline");
            }
            second.countDown();
        });
        queue.start();
        try {
            queue.submit(job(1));
            queue.submit(job(2));

            assertThat(second.await(5, TimeUnit.SECONDS)).isTrue();
        } finally {
            queue.close();
        }
    }

    @Test
    void a_closed_queue_accepts_nothing_more() {
        ReviewQueue queue = new ReviewQueue(props(8, 1), j -> {
        });
        queue.start();
        queue.close();

        assertThat(queue.submit(job(45))).isFalse();
    }
}
