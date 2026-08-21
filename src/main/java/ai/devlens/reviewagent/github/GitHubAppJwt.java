package ai.devlens.reviewagent.github;

import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

/**
 * Mints the short-lived RS256 assertion that proves "I am this GitHub App".
 *
 * <p>This token is only ever exchanged for an installation token; it is never used to touch a
 * repository. Two details GitHub rejects if you get them wrong: {@code iat} must be backdated
 * to survive clock drift between here and GitHub, and the lifetime must not exceed ten minutes.
 * Nine is used, so a slow request cannot land on the wrong side of the limit.
 */
final class GitHubAppJwt {

    private static final Duration CLOCK_DRIFT_ALLOWANCE = Duration.ofSeconds(60);
    static final Duration LIFETIME = Duration.ofMinutes(9);

    private static final Base64.Encoder URL64 = Base64.getUrlEncoder().withoutPadding();

    private GitHubAppJwt() {
    }

    static String mint(String appId, RSAPrivateKey key, Instant now) {
        if (appId == null || appId.isBlank()) {
            throw new IllegalArgumentException("no GitHub App id configured");
        }
        Instant issuedAt = now.minus(CLOCK_DRIFT_ALLOWANCE);
        Instant expiresAt = issuedAt.plus(LIFETIME);

        String header = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        String payload = "{\"iat\":" + issuedAt.getEpochSecond()
                + ",\"exp\":" + expiresAt.getEpochSecond()
                + ",\"iss\":\"" + escape(appId.strip()) + "\"}";

        String signingInput = encode(header) + "." + encode(payload);
        return signingInput + "." + URL64.encodeToString(sign(signingInput, key));
    }

    /** When a token minted at {@code now} stops being usable, minus a safety margin. */
    static Instant expiryOf(Instant now) {
        return now.minus(CLOCK_DRIFT_ALLOWANCE).plus(LIFETIME).minus(Duration.ofMinutes(1));
    }

    private static byte[] sign(String signingInput, RSAPrivateKey key) {
        try {
            Signature rsa = Signature.getInstance("SHA256withRSA");
            rsa.initSign(key);
            rsa.update(signingInput.getBytes(StandardCharsets.UTF_8));
            return rsa.sign();
        } catch (Exception e) {
            throw new IllegalStateException("could not sign the GitHub App assertion", e);
        }
    }

    private static String encode(String json) {
        return URL64.encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    /** The app id is configuration, not user input, but a stray quote would forge a claim. */
    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
