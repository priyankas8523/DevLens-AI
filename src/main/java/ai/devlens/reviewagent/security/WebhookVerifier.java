package ai.devlens.reviewagent.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Threat 01 from the plan: without this, anyone who finds the endpoint can make the bot
 * review anything, post comments, and burn the API budget.
 *
 * <p>Two rules that are easy to get wrong and are both enforced here: the comparison must be
 * constant-time, and the payload must be rejected if it is old enough to be a replay.
 */
public final class WebhookVerifier {

    private static final String ALGORITHM = "HmacSHA256";
    private static final String PREFIX = "sha256=";

    private WebhookVerifier() {
    }

    /**
     * Verifies a GitHub {@code X-Hub-Signature-256} header against the raw request body.
     *
     * <p>The <em>raw</em> bytes matter. Re-serialising the parsed JSON changes the bytes and
     * the signature will never match.
     *
     * @return true only when the signature is present, well formed and correct
     */
    public static boolean githubSignatureValid(byte[] rawBody, String signatureHeader, String secret) {
        if (rawBody == null || signatureHeader == null || secret == null || secret.isBlank()) {
            return false;
        }
        if (!signatureHeader.startsWith(PREFIX)) {
            return false;
        }
        String provided = signatureHeader.substring(PREFIX.length()).trim();
        byte[] providedBytes;
        try {
            providedBytes = HexFormat.of().parseHex(provided.toLowerCase(java.util.Locale.ROOT));
        } catch (IllegalArgumentException malformedHex) {
            return false;
        }
        byte[] expected = hmacSha256(rawBody, secret);
        // MessageDigest.isEqual is the constant-time comparison. Arrays.equals is not,
        // and leaks how many leading bytes were correct.
        return MessageDigest.isEqual(expected, providedBytes);
    }

    /**
     * Replay guard. A valid signature stays valid forever, so an intercepted request could be
     * resent indefinitely unless the timestamp is also checked.
     *
     * @param sentAt  the delivery timestamp supplied by the sender
     * @param now     current time
     * @param maxAge  how old a delivery may be, typically five minutes
     */
    public static boolean fresh(Instant sentAt, Instant now, Duration maxAge) {
        if (sentAt == null || now == null || maxAge == null) {
            return false;
        }
        if (sentAt.isAfter(now.plus(Duration.ofMinutes(1)))) {
            return false; // clock skew allowance; anything further ahead is not plausible
        }
        return !sentAt.isBefore(now.minus(maxAge));
    }

    static byte[] hmacSha256(byte[] payload, String secret) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), ALGORITHM));
            return mac.doFinal(payload);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 must be available on any JVM", e);
        }
    }

    /** Helper for tests and for signing outbound calls. */
    public static String githubSignatureFor(byte[] rawBody, String secret) {
        return PREFIX + HexFormat.of().formatHex(hmacSha256(rawBody, secret));
    }
}
