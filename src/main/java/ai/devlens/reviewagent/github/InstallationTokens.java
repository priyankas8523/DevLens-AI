package ai.devlens.reviewagent.github;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.LiveSecrets;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.security.interfaces.RSAPrivateKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Turns the app's private key into a token scoped to one installation, and keeps it only as
 * long as it is valid.
 *
 * <p>Installation tokens expire after an hour. That is the point of them: the credential that
 * actually touches repositories is short-lived and scoped, so the blast radius of a leak is an
 * hour rather than forever. They are refreshed a minute early, cached per installation, and
 * registered with {@link LiveSecrets} the moment they exist so the redactor can mask them.
 *
 * <p>Nothing here logs a token, and nothing here puts a response body into an exception —
 * that body <em>is</em> the credential.
 */
@Component
public class InstallationTokens {

    private static final Logger log = LoggerFactory.getLogger(InstallationTokens.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Duration REFRESH_MARGIN = Duration.ofMinutes(1);
    private static final Duration ASSUMED_LIFETIME = Duration.ofMinutes(55);

    private final AgentProperties.GitHub config;
    private final GitHubTransport transport;
    private final GitHubWriteGuard guard;
    private final LiveSecrets secrets;
    private final Clock clock;

    private final Map<Long, Cached> byInstallation = new ConcurrentHashMap<>();
    private volatile RSAPrivateKey privateKey;

    public InstallationTokens(AgentProperties props, GitHubTransport transport,
                              LiveSecrets secrets, Clock clock) {
        this.config = props.github();
        this.transport = transport;
        this.guard = new GitHubWriteGuard(props.github().apiBaseUrl());
        this.secrets = secrets;
        this.clock = clock;
    }

    /** A token that is valid right now for this installation, minting a new one if needed. */
    public String tokenFor(long installationId) {
        Instant now = clock.instant();
        Cached cached = byInstallation.get(installationId);
        if (cached != null && cached.usableAt(now)) {
            return cached.token();
        }
        synchronized (this) {
            cached = byInstallation.get(installationId);
            if (cached != null && cached.usableAt(now)) {
                return cached.token();
            }
            Cached minted = mint(installationId, now);
            byInstallation.put(installationId, minted);
            return minted.token();
        }
    }

    /** Drops a cached token, for when GitHub says 401 and the cache is the likely reason. */
    public void invalidate(long installationId) {
        byInstallation.remove(installationId);
    }

    private Cached mint(long installationId, Instant now) {
        if (!config.canAuthenticateAsApp()) {
            throw new GitHubApiException(
                    "GITHUB_APP_ID and GITHUB_PRIVATE_KEY are not set, so no installation token can be minted", 0);
        }
        String assertion = GitHubAppJwt.mint(config.appId(), privateKey(), now);
        String url = config.apiBaseUrl() + "/app/installations/" + installationId + "/access_tokens";

        GitHubRequest request = GitHubRequest.post(url, assertion, "{}");
        guard.check(request.method(), request.url(), request.body());
        GitHubResponse response = transport.send(request);

        if (!response.ok()) {
            // Status only. The body of a successful call is a credential, and the body of a
            // failed one is close enough to it that echoing either is not worth the risk.
            throw new GitHubApiException(
                    "GitHub refused an installation token for installation " + installationId
                            + " (HTTP " + response.status() + ")", response.status());
        }
        String token;
        Instant expiresAt;
        try {
            var json = MAPPER.readTree(response.body());
            token = json.path("token").asText("");
            String raw = json.path("expires_at").asText("");
            expiresAt = raw.isBlank() ? now.plus(ASSUMED_LIFETIME) : Instant.parse(raw);
        } catch (Exception e) {
            throw new GitHubApiException("could not read the installation token response", 0);
        }
        if (token.isEmpty()) {
            throw new GitHubApiException("GitHub returned an empty installation token", 0);
        }
        secrets.remember(token);
        log.info("minted an installation token for installation {}, valid until {}", installationId, expiresAt);
        return new Cached(token, expiresAt);
    }

    /** Parsed once, on first use — so the app still starts on a laptop with no credentials. */
    private RSAPrivateKey privateKey() {
        RSAPrivateKey key = privateKey;
        if (key == null) {
            synchronized (this) {
                key = privateKey;
                if (key == null) {
                    key = PemKeys.rsaPrivateKey(config.privateKey());
                    privateKey = key;
                }
            }
        }
        return key;
    }

    private record Cached(String token, Instant expiresAt) {
        boolean usableAt(Instant now) {
            return now.isBefore(expiresAt.minus(REFRESH_MARGIN));
        }
    }
}
