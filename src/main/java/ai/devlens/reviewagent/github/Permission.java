package ai.devlens.reviewagent.github;

import java.util.Locale;

/**
 * What GitHub says a person may do in a repository.
 *
 * <p>Hard rule: authorisation is this value and nothing else. In June 2026 a review action was
 * compromised because its trigger check trusted any actor whose login ended in {@code [bot]} —
 * a string anybody can register. A login is a claim; this is a fact GitHub owns.
 */
public enum Permission {
    ADMIN,
    MAINTAIN,
    WRITE,
    READ,
    NONE;

    public static Permission parse(String raw) {
        if (raw == null) {
            return NONE;
        }
        return switch (raw.strip().toLowerCase(Locale.ROOT)) {
            case "admin" -> ADMIN;
            case "maintain" -> MAINTAIN;
            case "write" -> WRITE;
            case "read", "triage" -> READ;
            default -> NONE;
        };
    }

    /** Only people who could merge the change may spend the review budget on it. */
    public boolean mayRequestReview() {
        return this == ADMIN || this == MAINTAIN || this == WRITE;
    }
}
