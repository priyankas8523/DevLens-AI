package ai.devlens.reviewagent.security;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class WebhookVerifierTest {

    private static final String SECRET = "a-webhook-secret-value";
    private static final byte[] BODY =
            "{\"action\":\"opened\",\"number\":45}".getBytes(StandardCharsets.UTF_8);

    @Test
    @DisplayName("a correctly signed body is accepted")
    void acceptsGenuineSignature() {
        String signature = WebhookVerifier.githubSignatureFor(BODY, SECRET);
        assertTrue(WebhookVerifier.githubSignatureValid(BODY, signature, SECRET));
    }

    @Test
    @DisplayName("changing one byte of the body invalidates the signature")
    void rejectsTamperedBody() {
        String signature = WebhookVerifier.githubSignatureFor(BODY, SECRET);
        byte[] tampered = "{\"action\":\"opened\",\"number\":46}".getBytes(StandardCharsets.UTF_8);
        assertFalse(WebhookVerifier.githubSignatureValid(tampered, signature, SECRET));
    }

    @Test
    @DisplayName("a signature made with a different secret is rejected")
    void rejectsForeignSecret() {
        String forged = WebhookVerifier.githubSignatureFor(BODY, "attacker-guessed-secret");
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, forged, SECRET));
    }

    @Test
    @DisplayName("malformed, missing and empty headers are rejected without throwing")
    void rejectsMalformedInput() {
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, null, SECRET));
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, "", SECRET));
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, "sha256=nothex", SECRET));
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, "sha1=abcdef", SECRET));
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, "deadbeef", SECRET));
        assertFalse(WebhookVerifier.githubSignatureValid(null, "sha256=aa", SECRET));
    }

    @Test
    @DisplayName("an unset secret can never authorise anything")
    void rejectsBlankSecret() {
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, "sha256=aa", ""));
        assertFalse(WebhookVerifier.githubSignatureValid(BODY, "sha256=aa", null));
    }

    @Test
    @DisplayName("signature case does not matter, GitHub sends lowercase but be liberal")
    void acceptsUppercaseHex() {
        String signature = WebhookVerifier.githubSignatureFor(BODY, SECRET).toUpperCase(java.util.Locale.ROOT)
                .replace("SHA256=", "sha256=");
        assertTrue(WebhookVerifier.githubSignatureValid(BODY, signature, SECRET));
    }

    @Test
    @DisplayName("old deliveries are refused so a captured request cannot be replayed")
    void rejectsStaleDelivery() {
        Instant now = Instant.parse("2026-08-21T12:00:00Z");
        Duration maxAge = Duration.ofMinutes(5);

        assertTrue(WebhookVerifier.fresh(now.minusSeconds(30), now, maxAge));
        assertTrue(WebhookVerifier.fresh(now, now, maxAge));
        assertFalse(WebhookVerifier.fresh(now.minusSeconds(600), now, maxAge));
        assertFalse(WebhookVerifier.fresh(now.plusSeconds(3600), now, maxAge), "far-future is implausible");
        assertFalse(WebhookVerifier.fresh(null, now, maxAge));
    }
}
