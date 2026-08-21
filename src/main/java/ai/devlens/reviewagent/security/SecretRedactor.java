package ai.devlens.reviewagent.security;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Last gate before anything leaves the trusted zone: a PR comment, a chat message, a log line.
 *
 * <p>In the April 2026 "Comment and Control" attacks, agents were persuaded to print live keys
 * into publicly visible pull request comments. Two defences are combined here. Pattern matching
 * catches the shapes of well known credentials. Exact-value matching catches this process's own
 * secrets whatever shape they happen to be, which is the stronger of the two.
 */
public final class SecretRedactor {

    public static final String MASK = "[REDACTED]";

    /** Shapes of common credentials. Deliberately broad: a false positive is harmless here. */
    private static final List<Pattern> PATTERNS = List.of(
            Pattern.compile("sk-ant-[A-Za-z0-9_\\-]{16,}"),                 // Anthropic
            Pattern.compile("gh[pousr]_[A-Za-z0-9]{20,}"),                  // GitHub classic tokens
            Pattern.compile("github_pat_[A-Za-z0-9_]{20,}"),                // GitHub fine-grained
            Pattern.compile("AKIA[0-9A-Z]{16}"),                            // AWS access key id
            Pattern.compile("AIza[0-9A-Za-z_\\-]{35}"),                     // Google API key
            Pattern.compile("xox[baprs]-[0-9A-Za-z\\-]{10,}"),              // Slack
            Pattern.compile("eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}"), // JWT
            Pattern.compile("-----BEGIN[A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END[A-Z ]*PRIVATE KEY-----"),
            Pattern.compile("(?i)(password|passwd|secret|api[_-]?key|token)\\s*[=:]\\s*[\"']?([^\\s\"',;]{8,})")
    );

    private final List<String> exactValues;

    /**
     * @param liveSecrets the actual secret values this process holds. Pass every one of them:
     *                    the API key, the webhook secret, the installation token, the chat
     *                    webhook URL. Blank and very short values are ignored so that an unset
     *                    variable cannot turn into a mask that eats ordinary text.
     */
    public SecretRedactor(Collection<String> liveSecrets) {
        List<String> values = new ArrayList<>();
        if (liveSecrets != null) {
            for (String s : liveSecrets) {
                if (s != null && s.strip().length() >= 8) {
                    values.add(s.strip());
                }
            }
        }
        // Longest first, so a secret that contains another secret is masked whole.
        values.sort(Comparator.comparingInt(String::length).reversed());
        this.exactValues = List.copyOf(values);
    }

    public static SecretRedactor patternsOnly() {
        return new SecretRedactor(List.of());
    }

    /** Returns the text with every recognised credential replaced by {@value #MASK}. */
    public String scrub(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String out = text;
        for (String secret : exactValues) {
            out = out.replace(secret, MASK);
        }
        for (Pattern p : PATTERNS) {
            Matcher m = p.matcher(out);
            out = m.replaceAll(MASK);
        }
        return out;
    }

    /** True when scrubbing would change the text. Use it to raise an incident, not just to clean up. */
    public boolean containsSecret(String text) {
        return text != null && !text.equals(scrub(text));
    }
}
