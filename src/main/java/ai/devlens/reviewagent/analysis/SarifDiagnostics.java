package ai.devlens.reviewagent.analysis;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Locale;
import java.util.Optional;

/**
 * Reads the part of a SARIF report that says whether the tool itself was happy.
 *
 * <p>Worth its own class because of a trap: SARIF has an {@code executionSuccessful} flag, and it
 * lies. Semgrep sets it to {@code true} on a run that failed to load its rules — the real
 * complaint sits in {@code toolExecutionNotifications} with {@code level: "error"}, next to a
 * results array that is empty for the obvious reason.
 *
 * <p>A pipeline that reads only the exit code and the results array would report that run as a
 * clean pull request. So the notifications are read, and {@code executionSuccessful} is not
 * trusted on its own.
 */
public final class SarifDiagnostics {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private SarifDiagnostics() {
    }

    /**
     * @return the first tool-reported error, if the run recorded one
     */
    public static Optional<String> toolError(String sarifJson) {
        if (sarifJson == null || sarifJson.isBlank()) {
            return Optional.empty();
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(sarifJson);
        } catch (Exception notJson) {
            // Not this method's complaint to make. Output that cannot be parsed is reported by
            // the parser, which says so more precisely; two classes reporting the same fault in
            // different words only makes the log harder to read.
            return Optional.empty();
        }
        for (JsonNode run : root.path("runs")) {
            for (JsonNode invocation : run.path("invocations")) {
                Optional<String> error = firstError(invocation.path("toolExecutionNotifications"));
                if (error.isPresent()) {
                    return error;
                }
                Optional<String> configError = firstError(invocation.path("toolConfigurationNotifications"));
                if (configError.isPresent()) {
                    return configError;
                }
                // Only believe this when it is explicitly false; absent means "not stated".
                JsonNode successful = invocation.path("executionSuccessful");
                if (successful.isBoolean() && !successful.asBoolean()) {
                    return Optional.of("the analyser reported that it did not complete");
                }
            }
        }
        return Optional.empty();
    }

    private static Optional<String> firstError(JsonNode notifications) {
        if (!notifications.isArray()) {
            return Optional.empty();
        }
        for (JsonNode notification : notifications) {
            String level = notification.path("level").asText("").toLowerCase(Locale.ROOT);
            if ("error".equals(level) || "fatal".equals(level)) {
                String message = notification.path("message").path("text").asText("");
                return Optional.of(message.isBlank() ? "the analyser reported an error" : message);
            }
        }
        return Optional.empty();
    }
}
