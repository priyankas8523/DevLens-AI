package ai.devlens.reviewagent.webhook;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

class DeliveryLogTest {

    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");

    private final DeliveryLog log = new DeliveryLog(Duration.ofMinutes(30));

    @Test
    void a_delivery_is_new_the_first_time_and_never_again() {
        assertThat(log.firstSight("d-1", NOW)).isTrue();
        assertThat(log.firstSight("d-1", NOW)).isFalse();
        assertThat(log.firstSight("d-1", NOW.plusSeconds(5))).isFalse();
    }

    @Test
    void different_deliveries_do_not_collide() {
        assertThat(log.firstSight("d-1", NOW)).isTrue();
        assertThat(log.firstSight("d-2", NOW)).isTrue();
    }

    @Test
    void a_delivery_with_no_id_is_treated_as_a_repeat() {
        // No id means no replay protection is possible. Every real GitHub delivery has one,
        // so this is either a broken sender or someone stripping the header on purpose.
        assertThat(log.firstSight(null, NOW)).isFalse();
        assertThat(log.firstSight("", NOW)).isFalse();
        assertThat(log.firstSight("   ", NOW)).isFalse();
    }

    @Test
    void a_captured_delivery_cannot_be_replayed_within_the_memory_window() {
        log.firstSight("captured", NOW);

        assertThat(log.firstSight("captured", NOW.plus(Duration.ofMinutes(29)))).isFalse();
    }

    @Test
    void the_memory_is_released_once_a_replay_could_no_longer_matter() {
        log.firstSight("old", NOW);
        log.firstSight("newer", NOW.plus(Duration.ofMinutes(29)));

        // Well past the window: the old entry is dropped rather than kept forever.
        log.firstSight("trigger-eviction", NOW.plus(Duration.ofMinutes(31)));

        assertThat(log.size()).isEqualTo(2);
    }

    @Test
    void stays_bounded_under_a_flood() {
        for (int i = 0; i < 20_000; i++) {
            log.firstSight("delivery-" + i, NOW);
        }

        assertThat(log.size()).isLessThanOrEqualTo(10_000);
    }
}
