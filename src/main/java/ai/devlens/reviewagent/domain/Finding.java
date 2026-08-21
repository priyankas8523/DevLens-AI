package ai.devlens.reviewagent.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;

/**
 * One thing worth telling a human about.
 *
 * <p>Deliberately flat and small: this is the shape Claude returns as structured output,
 * and the shape the Google Chat card renders.
 */
public record Finding(
        String file,
        int startLine,
        int endLine,
        Severity severity,
        Category category,
        String title,
        String failureScenario,
        String suggestedFix,
        int confidence,
        FindingSource source
) {

    public Finding {
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(category, "category");
        Objects.requireNonNull(source, "source");
        file = file == null ? "" : file.trim();
        title = title == null ? "" : title.trim();
        failureScenario = failureScenario == null ? "" : failureScenario.trim();
        suggestedFix = suggestedFix == null ? "" : suggestedFix.trim();

        if (title.isEmpty()) {
            throw new IllegalArgumentException("a finding must have a title");
        }
        if (startLine < 0 || endLine < 0) {
            throw new IllegalArgumentException("line numbers cannot be negative");
        }
        if (confidence < 0 || confidence > 100) {
            throw new IllegalArgumentException("confidence must be 0..100, got " + confidence);
        }
        if (endLine != 0 && endLine < startLine) {
            endLine = startLine;
        }
    }

    /** Where it is, for display: {@code RefundService.java : 88}. */
    public String location() {
        if (file.isEmpty()) {
            return "";
        }
        String name = file.substring(file.lastIndexOf('/') + 1);
        return startLine > 0 ? name + " : " + startLine : name;
    }

    /**
     * Stable identity for the "we already said this and you dismissed it" memory.
     *
     * <p>Line numbers are deliberately excluded. If they were included, any unrelated edit
     * that shifted the file would resurrect a finding the team already dismissed.
     */
    public String fingerprint() {
        String basis = String.join(" ",
                file.toLowerCase(Locale.ROOT),
                category.name(),
                source.label().toLowerCase(Locale.ROOT),
                normalisedTitle());
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] digest = sha.digest(basis.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 must be available on any JVM", e);
        }
    }

    /** Collapse case, digits and whitespace so trivial rewording keeps the same identity. */
    private String normalisedTitle() {
        return title.toLowerCase(Locale.ROOT)
                .replaceAll("[0-9]+", "#")
                .replaceAll("\\s+", " ")
                .trim();
    }

    public Finding withSeverity(Severity newSeverity) {
        return new Finding(file, startLine, endLine, newSeverity, category,
                title, failureScenario, suggestedFix, confidence, source);
    }

    public Finding withConfidence(int newConfidence) {
        return new Finding(file, startLine, endLine, severity, category,
                title, failureScenario, suggestedFix, newConfidence, source);
    }

    /**
     * The same finding, said to be somewhere else.
     *
     * <p>Needed because an analyser reports where the file was <em>mounted</em>
     * ({@code /workspace/src/main/java/A.java}) and GitHub only recognises where it lives in the
     * repository ({@code src/main/java/A.java}).
     */
    public Finding withFile(String newFile) {
        return new Finding(newFile, startLine, endLine, severity, category,
                title, failureScenario, suggestedFix, confidence, source);
    }

    /** The same finding, re-attributed — used to tidy a tool name or a rule id, never to blur one. */
    public Finding withSource(FindingSource newSource) {
        return new Finding(file, startLine, endLine, severity, category,
                title, failureScenario, suggestedFix, confidence, newSource);
    }

    /** The same finding, moved onto a nearby line that is actually part of the diff. */
    public Finding withLine(int newStartLine) {
        return new Finding(file, newStartLine, Math.max(newStartLine, endLine), severity, category,
                title, failureScenario, suggestedFix, confidence, source);
    }
}
