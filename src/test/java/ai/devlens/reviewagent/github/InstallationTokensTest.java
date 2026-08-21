package ai.devlens.reviewagent.github;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.LiveSecrets;
import ai.devlens.reviewagent.config.TestProperties;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class InstallationTokensTest {

    private static final String BASE = "https://api.github.com";
    private static final Instant NOW = Instant.parse("2026-08-21T10:00:00Z");
    private static final long INSTALLATION = 987;

    private static KeyPair pair;

    private MutableClock clock;
    private FakeTransport transport;
    private LiveSecrets secrets;
    private InstallationTokens tokens;

    @BeforeAll
    static void generateOnce() {
        pair = TestKeys.generate();
    }

    @BeforeEach
    void setUp() {
        clock = new MutableClock(NOW);
        transport = new FakeTransport();
        AgentProperties props = TestProperties.withGitHub(
                TestProperties.githubWithKey(BASE, TestKeys.pkcs1Pem(pair)));
        secrets = new LiveSecrets(props);
        tokens = new InstallationTokens(props, transport, secrets, clock);
    }

    private String tokenResponse(String token, Instant expiresAt) {
        return "{\"token\":\"" + token + "\",\"expires_at\":\"" + expiresAt + "\"}";
    }

    @Test
    void exchanges_the_app_assertion_for_an_installation_token() {
        transport.reply(201, tokenResponse("ghs_first", NOW.plus(Duration.ofHours(1))));

        assertThat(tokens.tokenFor(INSTALLATION)).isEqualTo("ghs_first");
        assertThat(transport.lastRequest().url())
                .isEqualTo(BASE + "/app/installations/987/access_tokens");
        assertThat(transport.lastRequest().method()).isEqualTo("POST");
    }

    @Test
    void the_minted_token_becomes_a_secret_the_redactor_knows_about() {
        // Until this happens there is a window where a live credential could be echoed into a
        // public comment and still work for whoever read it.
        transport.reply(201, tokenResponse("ghs_averyrealtokenvalue", NOW.plus(Duration.ofHours(1))));
        tokens.tokenFor(INSTALLATION);

        assertThat(secrets.scrub("the token is ghs_averyrealtokenvalue"))
                .doesNotContain("ghs_averyrealtokenvalue")
                .contains("[REDACTED]");
    }

    @Test
    void does_not_mint_a_second_token_while_the_first_is_valid() {
        transport.reply(201, tokenResponse("ghs_first", NOW.plus(Duration.ofHours(1))));

        tokens.tokenFor(INSTALLATION);
        tokens.tokenFor(INSTALLATION);
        tokens.tokenFor(INSTALLATION);

        assertThat(transport.callCount()).isEqualTo(1);
    }

    @Test
    void mints_a_fresh_token_once_the_old_one_is_close_to_expiring() {
        transport.reply(201, tokenResponse("ghs_first", NOW.plus(Duration.ofMinutes(5))));
        transport.reply(201, tokenResponse("ghs_second", NOW.plus(Duration.ofHours(1))));

        assertThat(tokens.tokenFor(INSTALLATION)).isEqualTo("ghs_first");
        clock.advance(Duration.ofMinutes(4).plusSeconds(30)); // inside the refresh margin

        assertThat(tokens.tokenFor(INSTALLATION)).isEqualTo("ghs_second");
        assertThat(transport.callCount()).isEqualTo(2);
    }

    @Test
    void keeps_installations_apart() {
        transport.reply(201, tokenResponse("ghs_one", NOW.plus(Duration.ofHours(1))));
        transport.reply(201, tokenResponse("ghs_two", NOW.plus(Duration.ofHours(1))));

        assertThat(tokens.tokenFor(1)).isEqualTo("ghs_one");
        assertThat(tokens.tokenFor(2)).isEqualTo("ghs_two");
    }

    @Test
    void invalidating_forces_the_next_call_to_mint_again() {
        transport.reply(201, tokenResponse("ghs_first", NOW.plus(Duration.ofHours(1))));
        transport.reply(201, tokenResponse("ghs_second", NOW.plus(Duration.ofHours(1))));

        tokens.tokenFor(INSTALLATION);
        tokens.invalidate(INSTALLATION);

        assertThat(tokens.tokenFor(INSTALLATION)).isEqualTo("ghs_second");
    }

    @Test
    void a_rejected_mint_never_puts_the_response_body_in_the_message() {
        // The body of this call is a credential on the happy path and close enough to one on
        // the unhappy path. Only the status travels.
        transport.reply(403, "{\"token\":\"ghs_leaked\",\"message\":\"bad\"}");

        assertThatThrownBy(() -> tokens.tokenFor(INSTALLATION))
                .isInstanceOf(GitHubApiException.class)
                .hasMessageContaining("403")
                .hasMessageNotContaining("ghs_leaked");
    }

    @Test
    void an_empty_token_is_treated_as_a_failure_rather_than_used() {
        transport.reply(201, "{\"token\":\"\",\"expires_at\":\"" + NOW.plusSeconds(3600) + "\"}");

        assertThatThrownBy(() -> tokens.tokenFor(INSTALLATION))
                .isInstanceOf(GitHubApiException.class)
                .hasMessageContaining("empty");
    }

    @Test
    void says_which_variables_are_missing_when_the_app_is_not_configured() {
        AgentProperties bare = TestProperties.withGitHub(TestProperties.unconfiguredGitHub());
        InstallationTokens unconfigured =
                new InstallationTokens(bare, transport, new LiveSecrets(bare), clock);

        assertThatThrownBy(() -> unconfigured.tokenFor(INSTALLATION))
                .isInstanceOf(GitHubApiException.class)
                .hasMessageContaining("GITHUB_APP_ID");
        assertThat(transport.callCount()).isZero();
    }

    /** A clock the test can push forward, so expiry can be tested without waiting an hour. */
    static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant start) {
            this.now = start;
        }

        void advance(Duration by) {
            now = now.plus(by);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
