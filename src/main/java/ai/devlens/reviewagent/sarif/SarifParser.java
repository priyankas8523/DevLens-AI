package ai.devlens.reviewagent.sarif;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import ai.devlens.reviewagent.domain.Category;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import ai.devlens.reviewagent.domain.Severity;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Turns SARIF into findings.
 *
 * <p>The single highest-leverage decision in the pipeline: SpotBugs, Semgrep and PMD all emit
 * SARIF, and GitHub consumes it natively for check-run annotations. Normalising on it means one
 * parser instead of one per tool, and it is why adding a fourth analyser later costs nothing.
 *
 * <p>These findings are facts with a rule id behind them, so they are marked machine-verified
 * and skip the adversarial verify pass.
 */
public class SarifParser {

    private final ObjectMapper mapper;

    /**
     * Fragments of a rule id or message that suggest a category.
     *
     * <p>This is an ordered list, not a map, and the order is load-bearing: a SQL injection rule
     * matches both "sql" and "secur", and it must be reported as a security problem rather than a
     * persistence one. A {@code Map} would decide that by hash order, which is to say at random.
     * Security hints therefore come first, and the first match wins.
     */
    private static final List<Map.Entry<String, Category>> CATEGORY_HINTS = List.of(
            // security first: it outranks every other reading of the same rule
            Map.entry("inject", Category.SECURITY),
            Map.entry("sqli", Category.SECURITY),
            Map.entry("xss", Category.SECURITY),
            Map.entry("crypto", Category.SECURITY),
            Map.entry("hardcoded", Category.SECURITY),
            Map.entry("path-traversal", Category.SECURITY),
            Map.entry("ssrf", Category.SECURITY),
            Map.entry("xxe", Category.SECURITY),
            Map.entry("deserial", Category.SECURITY),
            Map.entry("secur", Category.SECURITY),
            // then the rest
            Map.entry("sql", Category.PERSISTENCE),
            Map.entry("hibernate", Category.PERSISTENCE),
            Map.entry("jpa", Category.PERSISTENCE),
            Map.entry("thread", Category.CONCURRENCY),
            Map.entry("sync", Category.CONCURRENCY),
            Map.entry("concurr", Category.CONCURRENCY),
            Map.entry("resource", Category.RESOURCE_LEAK),
            Map.entry("stream", Category.RESOURCE_LEAK),
            Map.entry("obl_", Category.RESOURCE_LEAK),
            Map.entry("exception", Category.ERROR_HANDLING),
            Map.entry("de_", Category.ERROR_HANDLING),
            Map.entry("perf", Category.PERFORMANCE),
            Map.entry("null", Category.CORRECTNESS),
            Map.entry("np_", Category.CORRECTNESS)
    );

    public SarifParser() {
        this(new ObjectMapper());
    }

    public SarifParser(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    /**
     * @param sarifJson the contents of a SARIF 2.1.0 report
     * @return one finding per result, in file order; never null
     */
    public List<Finding> parse(String sarifJson) {
        if (sarifJson == null || sarifJson.isBlank()) {
            return List.of();
        }
        JsonNode root;
        try {
            root = mapper.readTree(sarifJson);
        } catch (Exception malformed) {
            throw new IllegalArgumentException("not valid SARIF JSON: " + malformed.getMessage(), malformed);
        }

        List<Finding> findings = new ArrayList<>();
        for (JsonNode run : root.path("runs")) {
            String tool = text(run.path("tool").path("driver").path("name"), "unknown-tool");
            Map<String, String> ruleDescriptions = ruleDescriptions(run);
            Map<String, String> ruleLevels = ruleLevels(run);

            for (JsonNode result : run.path("results")) {
                Finding f = toFinding(tool, result, ruleDescriptions, ruleLevels);
                if (f != null) {
                    findings.add(f);
                }
            }
        }
        return List.copyOf(findings);
    }

    private Map<String, String> ruleDescriptions(JsonNode run) {
        Map<String, String> byId = new java.util.HashMap<>();
        for (JsonNode rule : run.path("tool").path("driver").path("rules")) {
            String id = text(rule.path("id"), "");
            if (id.isEmpty()) {
                continue;
            }
            String desc = text(rule.path("shortDescription").path("text"), "");
            if (desc.isEmpty()) {
                desc = text(rule.path("fullDescription").path("text"), "");
            }
            if (!desc.isEmpty()) {
                byId.put(id, desc);
            }
        }
        return byId;
    }

    /**
     * Each rule's declared default level.
     *
     * <p>This is not decoration. Semgrep omits {@code level} from every result and states it once
     * per rule in {@code defaultConfiguration}, so without this a SQL injection arrives with no
     * level at all and is filed as a minor warning. SARIF allows either placement; a reader that
     * only looks at the result is reading half the file.
     */
    private Map<String, String> ruleLevels(JsonNode run) {
        Map<String, String> byId = new java.util.HashMap<>();
        for (JsonNode rule : run.path("tool").path("driver").path("rules")) {
            String id = text(rule.path("id"), "");
            String level = text(rule.path("defaultConfiguration").path("level"), "");
            if (!id.isEmpty() && !level.isEmpty()) {
                byId.put(id, level);
            }
        }
        return byId;
    }

    private Finding toFinding(String tool, JsonNode result, Map<String, String> ruleDescriptions,
                              Map<String, String> ruleLevels) {
        String ruleId = text(result.path("ruleId"), "");
        String message = text(result.path("message").path("text"), "");
        if (message.isBlank()) {
            message = ruleDescriptions.getOrDefault(ruleId, ruleId);
        }
        if (message.isBlank()) {
            return null; // nothing we could show a human
        }

        JsonNode physical = result.path("locations").path(0).path("physicalLocation");
        String file = text(physical.path("artifactLocation").path("uri"), "");
        JsonNode region = physical.path("region");
        int startLine = region.path("startLine").asInt(0);
        int endLine = region.path("endLine").asInt(startLine);

        return new Finding(
                file,
                startLine,
                endLine,
                severityOf(result, ruleLevels.getOrDefault(ruleId, "")),
                categoryOf(ruleId, message),
                message,
                ruleDescriptions.getOrDefault(ruleId, ""),
                "",
                100,                                   // a tool with a rule id is not guessing
                FindingSource.tool(tool.toLowerCase(Locale.ROOT), ruleId)
        );
    }

    /**
     * SARIF levels are coarse. Everything maps to MAJOR at worst here on purpose: deciding what
     * blocks a merge is a policy question for the project, applied later, not something a tool
     * default should quietly decide.
     */
    private Severity severityOf(JsonNode result, String ruleDefaultLevel) {
        String declared = text(result.path("level"), "");
        String level = (declared.isEmpty() ? fallbackLevel(ruleDefaultLevel) : declared)
                .toLowerCase(Locale.ROOT);
        return switch (level) {
            case "error" -> Severity.MAJOR;
            case "warning" -> Severity.MINOR;
            default -> Severity.INFO;
        };
    }

    /** SARIF's own default when neither the result nor the rule says anything is "warning". */
    private static String fallbackLevel(String ruleDefaultLevel) {
        return ruleDefaultLevel == null || ruleDefaultLevel.isBlank() ? "warning" : ruleDefaultLevel;
    }

    private Category categoryOf(String ruleId, String message) {
        String haystack = (ruleId + " " + message).toLowerCase(Locale.ROOT);
        for (Map.Entry<String, Category> hint : CATEGORY_HINTS) {
            if (haystack.contains(hint.getKey())) {
                return hint.getValue();
            }
        }
        return Category.CORRECTNESS;
    }

    private static String text(JsonNode node, String fallback) {
        return node != null && node.isTextual() ? node.asText() : fallback;
    }
}
