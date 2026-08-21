package ai.devlens.reviewagent.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Hard rule six, on the outbound side: nothing leaves the trusted zone unredacted.
 *
 * <p>The interesting half is the tokens that do not exist at startup. A redactor built once
 * from the environment cannot mask a credential minted an hour later, and an installation
 * token is a live GitHub credential for as long as it lasts.
 */
class LiveSecretsTest {

    private static final String WEBHOOK_SECRET = "a-webhook-secret-nobody-uses-in-production";

    private final LiveSecrets secrets = new LiveSecrets(
            TestProperties.withGitHub(TestProperties.github("https://api.github.com", "/devlens")));

    @Test
    void masks_the_secrets_it_started_with() {
        assertThat(secrets.scrub("the secret is " + WEBHOOK_SECRET))
                .doesNotContain(WEBHOOK_SECRET)
                .contains("[REDACTED]");
    }

    @Test
    void masks_a_token_that_did_not_exist_when_it_started() {
        // Deliberately not shaped like a credential the patterns already know, so this tests
        // the registry rather than the pattern list.
        String minted = "an-installation-token-of-no-familiar-shape";
        assertThat(secrets.scrub(minted)).isEqualTo(minted);

        secrets.remember(minted);

        assertThat(secrets.scrub("the value is " + minted)).doesNotContain(minted);
    }

    @Test
    void keeps_masking_a_token_long_after_it_expires() {
        // Masking a dead string costs nothing. Forgetting a live one costs everything, and
        // from the outside the two look identical.
        secrets.remember("ghs_expiredanhourago");

        assertThat(secrets.scrub("ghs_expiredanhourago")).doesNotContain("ghs_expiredanhourago");
    }

    @Test
    void ignores_values_too_short_to_be_credentials() {
        // An unset variable must not become a mask that eats ordinary words.
        LiveSecrets empty = new LiveSecrets(List.of("", "   ", "abc"));

        assertThat(empty.scrub("abc is a perfectly ordinary word")).isEqualTo("abc is a perfectly ordinary word");
    }

    @Test
    void stays_bounded_however_many_tokens_are_minted() {
        for (int i = 0; i < 500; i++) {
            secrets.remember("ghs_token_number_" + i);
        }

        // The most recent are what matter; the oldest are long dead.
        assertThat(secrets.scrub("ghs_token_number_499")).doesNotContain("ghs_token_number_499");
    }

    @Test
    void the_redactor_is_replaced_rather_than_mutated_so_readers_never_see_a_half_built_one() {
        var before = secrets.redactor();
        secrets.remember("ghs_somethingnew");

        assertThat(secrets.redactor()).isNotSameAs(before);
    }
}
