package ai.devlens.reviewagent.config;

import ai.devlens.reviewagent.security.SecretRedactor;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * The list of values this process must never let out, and the {@link SecretRedactor} built
 * from it.
 *
 * <p>The static secrets are known at startup. Installation tokens are not: they are minted
 * every hour, they are live GitHub credentials while they last, and the redactor cannot mask
 * a value it has never been told about. So every minted token is registered here the moment
 * it exists, which closes the window where a token could be echoed into a public pull request
 * comment and still be usable by whoever read it.
 *
 * <p>Expired tokens are kept rather than dropped. Masking a string that is no longer valid
 * costs nothing; forgetting one that still is costs everything.
 */
@Component
public class LiveSecrets {

    /** Beyond this, the oldest tokens are dropped — they are long dead by then. */
    private static final int MAX_REMEMBERED_TOKENS = 64;

    private final List<String> staticSecrets;
    private final Set<String> mintedTokens = new LinkedHashSet<>();
    private volatile SecretRedactor redactor;

    // Two constructors, so Spring is told which one is the real one.
    @Autowired
    public LiveSecrets(AgentProperties props) {
        this(List.of(
                props.github().webhookSecret(),
                props.github().privateKey(),
                props.anthropic().apiKey(),
                props.chat().projectNumber()
        ));
    }

    LiveSecrets(List<String> staticSecrets) {
        this.staticSecrets = List.copyOf(staticSecrets);
        this.redactor = new SecretRedactor(staticSecrets);
    }

    /** Call this the instant a token is minted, before it is used for anything. */
    public synchronized void remember(String token) {
        if (token == null || token.strip().length() < 8) {
            return;
        }
        if (!mintedTokens.add(token.strip())) {
            return; // already known, redactor unchanged
        }
        while (mintedTokens.size() > MAX_REMEMBERED_TOKENS) {
            var oldest = mintedTokens.iterator();
            oldest.next();
            oldest.remove();
        }
        List<String> all = new ArrayList<>(staticSecrets);
        all.addAll(mintedTokens);
        this.redactor = new SecretRedactor(all);
    }

    /** The redactor to run text through. Fetch it per use; it is replaced as tokens appear. */
    public SecretRedactor redactor() {
        return redactor;
    }

    /** Convenience for the common call. */
    public String scrub(String text) {
        return redactor.scrub(text);
    }
}
