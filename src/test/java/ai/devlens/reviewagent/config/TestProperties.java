package ai.devlens.reviewagent.config;

/** Builds {@link AgentProperties} for tests without a Spring context or a yaml file. */
public final class TestProperties {

    public static final String WEBHOOK_SECRET = "a-webhook-secret-nobody-uses-in-production";

    private TestProperties() {
    }

    public static AgentProperties defaults() {
        return withGitHub(github("https://api.github.com", "/devlens"));
    }

    public static AgentProperties withGitHub(AgentProperties.GitHub github) {
        return withGitHubAndLimits(github, new AgentProperties.Limits(0, 0, 0, 0, 0));
    }

    public static AgentProperties withGitHubAndLimits(AgentProperties.GitHub github,
                                                      AgentProperties.Limits limits) {
        return new AgentProperties(
                github,
                new AgentProperties.Anthropic(null, null),
                new AgentProperties.Chat(null),
                new AgentProperties.Sandbox(null, 0, null, 0),
                new AgentProperties.Analysers(null, null, null, null, null),
                limits);
    }

    /** Properties with only the named analysers switched on. */
    public static AgentProperties withAnalysers(String enabled) {
        return new AgentProperties(
                github("https://api.github.com", "/devlens"),
                new AgentProperties.Anthropic(null, null),
                new AgentProperties.Chat(null),
                new AgentProperties.Sandbox(null, 0, null, 0),
                new AgentProperties.Analysers(null, null, null, null, enabled),
                new AgentProperties.Limits(0, 0, 0, 0, 0));
    }

    public static AgentProperties.GitHub github(String apiBaseUrl, String triggerPhrase) {
        return new AgentProperties.GitHub(
                WEBHOOK_SECRET, "123456", "", apiBaseUrl, triggerPhrase, 0, 0);
    }

    public static AgentProperties.GitHub githubWithKey(String apiBaseUrl, String privateKeyPem) {
        return new AgentProperties.GitHub(
                WEBHOOK_SECRET, "123456", privateKeyPem, apiBaseUrl, "/devlens", 0, 0);
    }

    /** No webhook secret configured — the state the endpoint must refuse to serve in. */
    public static AgentProperties.GitHub unconfiguredGitHub() {
        return new AgentProperties.GitHub("", "", "", "https://api.github.com", "/devlens", 0, 0);
    }
}
