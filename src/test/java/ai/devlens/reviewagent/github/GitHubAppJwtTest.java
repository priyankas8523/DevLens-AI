package ai.devlens.reviewagent.github;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.time.Instant;
import java.util.Base64;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class GitHubAppJwtTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");

    private static KeyPair pair;

    @BeforeAll
    static void generateOnce() {
        pair = TestKeys.generate();
    }

    @Test
    void produces_a_token_github_can_actually_verify() throws Exception {
        String jwt = GitHubAppJwt.mint("123456", (RSAPrivateKey) pair.getPrivate(), NOW);
        String[] parts = jwt.split("\\.");
        assertThat(parts).hasSize(3);

        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(pair.getPublic());
        verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));

        assertThat(verifier.verify(Base64.getUrlDecoder().decode(parts[2]))).isTrue();
    }

    @Test
    void declares_rs256_which_is_the_only_algorithm_github_accepts() {
        String jwt = GitHubAppJwt.mint("123456", (RSAPrivateKey) pair.getPrivate(), NOW);

        assertThat(decode(jwt, 0).path("alg").asText()).isEqualTo("RS256");
    }

    @Test
    void issues_the_token_in_the_past_to_survive_clock_drift() {
        // GitHub rejects a token whose iat is in the future by even a second, and the two
        // clocks are never the same clock.
        JsonNode claims = decode(GitHubAppJwt.mint("123456", (RSAPrivateKey) pair.getPrivate(), NOW), 1);

        assertThat(claims.path("iat").asLong()).isLessThan(NOW.getEpochSecond());
    }

    @Test
    void never_asks_for_more_than_the_ten_minutes_github_allows() {
        JsonNode claims = decode(GitHubAppJwt.mint("123456", (RSAPrivateKey) pair.getPrivate(), NOW), 1);
        long lifetime = claims.path("exp").asLong() - claims.path("iat").asLong();

        assertThat(lifetime).isLessThanOrEqualTo(600);
    }

    @Test
    void names_the_app_as_the_issuer() {
        JsonNode claims = decode(GitHubAppJwt.mint("Iv23xyz", (RSAPrivateKey) pair.getPrivate(), NOW), 1);

        assertThat(claims.path("iss").asText()).isEqualTo("Iv23xyz");
    }

    @Test
    void a_quote_in_the_app_id_cannot_forge_a_second_claim() {
        String jwt = GitHubAppJwt.mint("12\",\"admin\":true", (RSAPrivateKey) pair.getPrivate(), NOW);

        assertThat(decode(jwt, 1).has("admin")).isFalse();
    }

    @Test
    void refuses_to_mint_without_an_app_id() {
        assertThatThrownBy(() -> GitHubAppJwt.mint("", (RSAPrivateKey) pair.getPrivate(), NOW))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void the_cached_expiry_is_earlier_than_the_real_one() {
        // A token that expires while it is in flight is a token that fails in production only.
        JsonNode claims = decode(GitHubAppJwt.mint("123456", (RSAPrivateKey) pair.getPrivate(), NOW), 1);

        assertThat(GitHubAppJwt.expiryOf(NOW).getEpochSecond())
                .isLessThan(claims.path("exp").asLong());
    }

    private static JsonNode decode(String jwt, int part) {
        try {
            byte[] json = Base64.getUrlDecoder().decode(jwt.split("\\.")[part]);
            return MAPPER.readTree(json);
        } catch (Exception e) {
            throw new AssertionError("could not decode part " + part + " of the token", e);
        }
    }
}
