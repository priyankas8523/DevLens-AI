package ai.devlens.reviewagent.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Typed view of everything under {@code agent.*}.
 *
 * <p>Compact constructors apply the harmless defaults and leave the dangerous ones blank.
 * A missing image name can safely fall back; a missing webhook secret must not, so it stays
 * empty and {@link GitHub#canVerifyWebhooks()} reports it. The endpoint then fails closed
 * rather than accepting unverified traffic with a placeholder key.
 */
@ConfigurationProperties(prefix = "agent")
public record AgentProperties(
        GitHub github,
        Anthropic anthropic,
        Chat chat,
        Sandbox sandbox,
        Analysers analysers,
        Limits limits
) {

    public AgentProperties {
        github = github == null ? new GitHub(null, null, null, null, null, 0, 0) : github;
        anthropic = anthropic == null ? new Anthropic(null, null) : anthropic;
        chat = chat == null ? new Chat(null) : chat;
        sandbox = sandbox == null ? new Sandbox(null, 0, null, 0) : sandbox;
        analysers = analysers == null ? new Analysers(null, null, null, null, null) : analysers;
        limits = limits == null ? new Limits(0, 0, 0, 0, 0) : limits;
    }

    public record GitHub(
            String webhookSecret,
            String appId,
            String privateKey,
            String apiBaseUrl,
            String triggerPhrase,
            int maxWebhookBodyBytes,
            int deliveryMemoryMinutes
    ) {
        public GitHub {
            webhookSecret = blankToEmpty(webhookSecret);
            appId = blankToEmpty(appId);
            privateKey = blankToEmpty(privateKey);
            apiBaseUrl = isBlank(apiBaseUrl) ? "https://api.github.com" : stripTrailingSlash(apiBaseUrl);
            triggerPhrase = isBlank(triggerPhrase) ? "/devlens" : triggerPhrase.strip();
            maxWebhookBodyBytes = maxWebhookBodyBytes <= 0 ? 2 * 1024 * 1024 : maxWebhookBodyBytes;
            deliveryMemoryMinutes = deliveryMemoryMinutes <= 0 ? 30 : deliveryMemoryMinutes;
        }

        /** False means the endpoint must reject everything: unverified input is not input. */
        public boolean canVerifyWebhooks() {
            return !webhookSecret.isEmpty();
        }

        /** False means no installation token can be minted, so nothing can be read or posted. */
        public boolean canAuthenticateAsApp() {
            return !appId.isEmpty() && !privateKey.isEmpty();
        }

        public Duration deliveryMemory() {
            return Duration.ofMinutes(deliveryMemoryMinutes);
        }
    }

    public record Anthropic(String apiKey, String model) {
        public Anthropic {
            apiKey = blankToEmpty(apiKey);
            model = isBlank(model) ? "claude-opus-5" : model.strip();
        }
    }

    public record Chat(String projectNumber) {
        public Chat {
            projectNumber = blankToEmpty(projectNumber);
        }
    }

    public record Sandbox(String image, int timeoutSeconds, String memory, int cpus) {
        public Sandbox {
            image = isBlank(image) ? "maven:3.9-eclipse-temurin-21" : image.strip();
            timeoutSeconds = timeoutSeconds <= 0 ? 600 : timeoutSeconds;
            memory = isBlank(memory) ? "2g" : memory.strip();
            cpus = cpus <= 0 ? 2 : cpus;
        }

        public Duration timeout() {
            return Duration.ofSeconds(timeoutSeconds);
        }
    }

    /**
     * Which analysers to run and where they live.
     *
     * <p>The Semgrep image is one we build rather than one from the registry, because Semgrep
     * fetches its rules over the network on startup and the container that reads pull request
     * code is not allowed a network. See {@code docker/semgrep-offline/Dockerfile}.
     */
    public record Analysers(
            String pmdImage,
            String pmdRulesets,
            String semgrepImage,
            String semgrepRulesPath,
            String enabled
    ) {
        public Analysers {
            // A pinned version, not :latest. This image reads a stranger's code.
            pmdImage = isBlank(pmdImage) ? "ghcr.io/pmd/pmd:7.26.0" : pmdImage.strip();
            // Categories rather than quickstart.xml: quickstart overlaps with the categories, and
            // PMD reports a rule once per ruleset that contains it, so stacking them double-counts.
            pmdRulesets = isBlank(pmdRulesets)
                    ? "category/java/errorprone.xml,category/java/security.xml,category/java/bestpractices.xml"
                    : pmdRulesets.strip();
            semgrepImage = isBlank(semgrepImage) ? "devlens/semgrep-offline:1" : semgrepImage.strip();
            semgrepRulesPath = isBlank(semgrepRulesPath) ? "/devlens-rules" : semgrepRulesPath.strip();
            enabled = isBlank(enabled) ? "pmd,semgrep" : enabled.strip().toLowerCase(java.util.Locale.ROOT);
        }

        public boolean isEnabled(String analyser) {
            for (String name : enabled.split(",")) {
                if (name.strip().equals(analyser)) {
                    return true;
                }
            }
            return false;
        }

        /** The {@code -R} argument PMD wants: rulesets separated by commas, no spaces. */
        public String pmdRulesetArgument() {
            return pmdRulesets.replace(" ", "");
        }
    }

    public record Limits(
            double dailySpendCapUsd,
            int maxDiffLines,
            int maxInlineComments,
            int reviewQueueCapacity,
            int concurrentReviews
    ) {
        public Limits {
            dailySpendCapUsd = dailySpendCapUsd <= 0 ? 10 : dailySpendCapUsd;
            maxDiffLines = maxDiffLines <= 0 ? 4000 : maxDiffLines;
            maxInlineComments = maxInlineComments <= 0 ? 6 : maxInlineComments;
            reviewQueueCapacity = reviewQueueCapacity <= 0 ? 32 : reviewQueueCapacity;
            concurrentReviews = concurrentReviews <= 0 ? 2 : concurrentReviews;
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    private static String blankToEmpty(String s) {
        return isBlank(s) ? "" : s.strip();
    }

    private static String stripTrailingSlash(String s) {
        String t = s.strip();
        return t.endsWith("/") ? t.substring(0, t.length() - 1) : t;
    }
}
