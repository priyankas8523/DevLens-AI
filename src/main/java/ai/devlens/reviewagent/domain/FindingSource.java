package ai.devlens.reviewagent.domain;

import java.util.Objects;

/**
 * Where a finding came from.
 *
 * <p>Non-negotiable rule: every finding says whether a tool proved it or a model judged it,
 * so a reader can always tell the difference between a fact and an opinion.
 */
public record FindingSource(Kind kind, String tool, String ruleId) {

    public enum Kind {
        /** A static analyser said so, with a rule id. Machine-verified. */
        TOOL,
        /** Claude judged it. Must survive the verify pass before it is shown. */
        MODEL,
        /** One of the project's own deterministic checks (ArchUnit, AST walk, pattern). */
        RULE
    }

    public FindingSource {
        Objects.requireNonNull(kind, "kind");
        tool = tool == null ? "" : tool.trim();
        ruleId = ruleId == null ? "" : ruleId.trim();
        if (kind == Kind.TOOL && tool.isEmpty()) {
            throw new IllegalArgumentException("a TOOL finding must name the tool that produced it");
        }
    }

    public static FindingSource tool(String tool, String ruleId) {
        return new FindingSource(Kind.TOOL, tool, ruleId);
    }

    public static FindingSource model() {
        return new FindingSource(Kind.MODEL, "claude", "");
    }

    public static FindingSource projectRule(String ruleId) {
        return new FindingSource(Kind.RULE, "project-rules", ruleId);
    }

    /** True when a deterministic check proved this, so the verify pass can be skipped. */
    public boolean isMachineVerified() {
        return kind == Kind.TOOL || kind == Kind.RULE;
    }

    /** Short label shown to humans, for example {@code spotbugs:NP_NULL_ON_SOME_PATH}. */
    public String label() {
        if (kind == Kind.MODEL) {
            return "claude";
        }
        return ruleId.isEmpty() ? tool : tool + ":" + ruleId;
    }
}
