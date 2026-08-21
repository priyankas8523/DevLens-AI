package ai.devlens.reviewagent.webhook;

import ai.devlens.reviewagent.config.AgentProperties;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Remembers which deliveries have already been handled.
 *
 * <p>A correct HMAC signature stays correct forever. Anyone who captures one valid delivery —
 * from a proxy log, a screenshot, a misconfigured mirror — can otherwise replay it as often as
 * they like, and every replay is a real review at real cost. GitHub does not timestamp its
 * webhooks, so the freshness check that {@code WebhookVerifier.fresh} performs elsewhere has
 * nothing to work with here; the delivery id is what there is, and it is enough.
 *
 * <p>Bounded twice over, by age and by count, because a memory that only grows is a slower way
 * of falling over.
 */
@Component
public class DeliveryLog {

    private static final int MAX_ENTRIES = 10_000;

    private final Duration memory;
    private final LinkedHashMap<String, Instant> seen = new LinkedHashMap<>();

    // Two constructors, so Spring is told which one is the real one.
    @Autowired
    public DeliveryLog(AgentProperties props) {
        this(props.github().deliveryMemory());
    }

    DeliveryLog(Duration memory) {
        this.memory = memory;
    }

    /**
     * @return true if this delivery has not been seen before, and records it.
     *         False means it is a repeat and must not be acted on again.
     */
    public synchronized boolean firstSight(String deliveryId, Instant now) {
        if (deliveryId == null || deliveryId.isBlank()) {
            // No id means no replay protection is possible, so this is treated as a repeat.
            // Every genuine GitHub delivery carries one.
            return false;
        }
        evictExpired(now);
        if (seen.containsKey(deliveryId)) {
            return false;
        }
        seen.put(deliveryId, now);
        while (seen.size() > MAX_ENTRIES) {
            Iterator<Map.Entry<String, Instant>> oldest = seen.entrySet().iterator();
            oldest.next();
            oldest.remove();
        }
        return true;
    }

    public synchronized int size() {
        return seen.size();
    }

    /** Insertion-ordered, so the oldest are at the head and the scan stops at the first live one. */
    private void evictExpired(Instant now) {
        Instant cutoff = now.minus(memory);
        Iterator<Map.Entry<String, Instant>> entries = seen.entrySet().iterator();
        while (entries.hasNext()) {
            if (entries.next().getValue().isBefore(cutoff)) {
                entries.remove();
            } else {
                return;
            }
        }
    }
}
