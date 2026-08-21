package ai.devlens.reviewagent.security;

/**
 * Everything an outsider can write goes through here before it reaches the model or a comment:
 * pull request titles, descriptions, commit messages, code comments, issue text.
 *
 * <p>That channel is exactly how Anthropic's, Google's and GitHub's review agents were made to
 * leak credentials in April 2026. Two separate jobs, deliberately kept separate:
 * {@link #forModel} makes text safe to <em>show a model</em>, and {@link #forMarkdown} makes it
 * safe to <em>render in a comment</em>.
 */
public final class UntrustedText {

    /** Zero-width, bidi override and other invisible characters used to hide instructions. */
    private static final String INVISIBLE =
            "[\\u00AD\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u2064\\u2066-\\u206F\\uFEFF]";

    /** C0 and C1 control characters, except tab and newline which are legitimate in code. */
    private static final String CONTROL = "[\\u0000-\\u0008\\u000B\\u000C\\u000E-\\u001F\\u007F-\\u009F]";

    private UntrustedText() {
    }

    /**
     * Prepares outsider-controlled text for inclusion in a prompt.
     *
     * <p>Strips invisible characters, neutralises the phrases that try to end the data block,
     * caps the length, and wraps the result in a labelled fence. The wrapper is not magic on its
     * own; it works because the agent has no powers worth hijacking. Defence in depth, not a cure.
     */
    public static String forModel(String label, String raw, int maxChars) {
        String cleaned = strip(raw);
        cleaned = cleaned.replaceAll("(?i)</?untrusted[^>]*>", "");
        cleaned = truncate(cleaned, maxChars);
        return "<untrusted source=\"" + safeLabel(label) + "\">\n"
                + cleaned + "\n"
                + "</untrusted>";
    }

    /**
     * Prepares outsider-controlled text for rendering into a Markdown comment or a chat card,
     * so a crafted title cannot forge bot output or inject markup.
     */
    public static String forMarkdown(String raw, int maxChars) {
        String cleaned = strip(raw);
        StringBuilder sb = new StringBuilder(cleaned.length() + 16);
        for (int i = 0; i < cleaned.length(); i++) {
            char c = cleaned.charAt(i);
            switch (c) {
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '&' -> sb.append("&amp;");
                case '`', '*', '_', '~', '|', '[', ']', '#' -> sb.append('\\').append(c);
                default -> sb.append(c);
            }
        }
        return truncate(sb.toString(), maxChars);
    }

    /** Removes invisible and control characters and normalises line endings. */
    public static String strip(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        return raw.replaceAll(INVISIBLE, "")
                .replaceAll(CONTROL, "")
                .replace("\r\n", "\n")
                .replace('\r', '\n');
    }

    private static String truncate(String s, int maxChars) {
        if (maxChars <= 0 || s.length() <= maxChars) {
            return s;
        }
        return s.substring(0, maxChars) + "\n[... truncated ...]";
    }

    private static String safeLabel(String label) {
        if (label == null) {
            return "unknown";
        }
        String cleaned = label.replaceAll("[^A-Za-z0-9 _.:-]", "");
        return cleaned.isEmpty() ? "unknown" : cleaned;
    }
}
