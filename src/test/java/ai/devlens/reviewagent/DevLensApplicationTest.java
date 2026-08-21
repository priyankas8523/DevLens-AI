package ai.devlens.reviewagent;

import static org.assertj.core.api.Assertions.assertThat;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.review.ReviewQueue;
import ai.devlens.reviewagent.webhook.GitHubWebhookController;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

/**
 * Starts the whole application with nothing configured, which is how it starts on a laptop
 * that has never been given a credential.
 *
 * <p>It has to come up anyway. An agent that refuses to boot without a private key cannot be
 * developed against, and the pressure that creates — a placeholder value committed "just for
 * local" — is the thing hard rule four exists to prevent. So it boots, and each piece refuses
 * loudly at the moment it is actually asked to do something it has no credential for.
 */
@SpringBootTest
class DevLensApplicationTest {

    @Autowired
    private AgentProperties properties;

    @Autowired
    private GitHubWebhookController webhook;

    @Autowired
    private ReviewQueue queue;

    @Test
    void the_application_starts_with_no_secrets_at_all() {
        assertThat(webhook).isNotNull();
        assertThat(queue).isNotNull();
    }

    /** Everything that must come from the environment and never from the repository. */
    private static final List<String> SECRET_SETTINGS = List.of(
            "webhook-secret", "app-id", "private-key", "api-key", "project-number");

    @Test
    @DisplayName("no secret has a committed default")
    void no_secret_has_a_committed_default() throws IOException {
        // Asserted against the committed file rather than the resolved value, and the
        // difference matters. A resolved value depends on whoever's shell is running the test:
        // it would fail on a developer machine that legitimately exports credentials, and pass
        // on a machine that happens to have none — which is exactly the wrong way round for a
        // rule about what is in the repository.
        //
        // An accidental default is how a test key reaches production.
        String yaml;
        try (InputStream in = getClass().getResourceAsStream("/application.yml")) {
            assertThat(in).as("application.yml on the classpath").isNotNull();
            yaml = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }

        for (String setting : SECRET_SETTINGS) {
            List<String> lines = yaml.lines()
                    .map(String::strip)
                    .filter(line -> line.startsWith(setting + ":"))
                    .toList();

            assertThat(lines).as("a line configuring %s", setting).hasSize(1);
            assertThat(lines.get(0))
                    .as("%s must fall back to nothing, so a missing value fails loudly", setting)
                    .matches("^" + setting + ":\\s*\\$\\{[A-Z0-9_]+:}$");
        }
    }

    @Test
    void a_blank_configuration_knows_it_can_do_nothing() {
        // The properties record's own logic, tested without a Spring context so that it does
        // not depend on what is or is not exported in this shell.
        var blank = new AgentProperties.GitHub("", "", "", null, null, 0, 0);

        assertThat(blank.canVerifyWebhooks()).isFalse();
        assertThat(blank.canAuthenticateAsApp()).isFalse();

        var configured = new AgentProperties.GitHub("a-secret", "123", "a-key", null, null, 0, 0);

        assertThat(configured.canVerifyWebhooks()).isTrue();
        assertThat(configured.canAuthenticateAsApp()).isTrue();
    }

    @Test
    void the_settings_that_are_safe_to_default_have_defaults() {
        assertThat(properties.github().apiBaseUrl()).isEqualTo("https://api.github.com");
        assertThat(properties.github().triggerPhrase()).isEqualTo("/devlens");
        assertThat(properties.anthropic().model()).isEqualTo("claude-opus-5");
        assertThat(properties.limits().maxInlineComments()).isPositive();
        assertThat(properties.limits().reviewQueueCapacity()).isPositive();
    }
}
