package ai.devlens.reviewagent.sarif;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ai.devlens.reviewagent.domain.Category;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.domain.FindingSource;
import ai.devlens.reviewagent.domain.Severity;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SarifParserTest {

    private final SarifParser parser = new SarifParser();

    private static final String SPOTBUGS_SARIF = """
            {
              "version": "2.1.0",
              "runs": [{
                "tool": { "driver": {
                  "name": "SpotBugs",
                  "rules": [{
                    "id": "NP_NULL_ON_SOME_PATH",
                    "shortDescription": { "text": "Possible null pointer dereference" }
                  }]
                }},
                "results": [{
                  "ruleId": "NP_NULL_ON_SOME_PATH",
                  "level": "error",
                  "message": { "text": "Possible null dereference of order in RefundService.refund()" },
                  "locations": [{
                    "physicalLocation": {
                      "artifactLocation": { "uri": "src/main/java/com/acme/RefundService.java" },
                      "region": { "startLine": 88, "endLine": 90 }
                    }
                  }]
                }]
              }]
            }
            """;

    @Test
    @DisplayName("a SpotBugs result becomes a finding with its rule id kept")
    void parsesSpotbugs() {
        List<Finding> findings = parser.parse(SPOTBUGS_SARIF);
        assertEquals(1, findings.size());

        Finding f = findings.get(0);
        assertEquals("src/main/java/com/acme/RefundService.java", f.file());
        assertEquals(88, f.startLine());
        assertEquals(90, f.endLine());
        assertEquals(Severity.MAJOR, f.severity());
        assertTrue(f.title().contains("null dereference"));
        assertEquals("spotbugs:NP_NULL_ON_SOME_PATH", f.source().label());
        assertEquals(FindingSource.Kind.TOOL, f.source().kind());
    }

    @Test
    @DisplayName("tool findings are machine-verified and skip the verify pass")
    void toolFindingsAreFacts() {
        Finding f = parser.parse(SPOTBUGS_SARIF).get(0);
        assertTrue(f.source().isMachineVerified());
        assertEquals(100, f.confidence());
    }

    @Test
    @DisplayName("a security rule is categorised as security whichever tool found it")
    void classifiesSecurityRules() {
        String semgrep = """
                {
                  "version": "2.1.0",
                  "runs": [{
                    "tool": { "driver": { "name": "Semgrep" } },
                    "results": [{
                      "ruleId": "java.lang.security.audit.sqli.jdbc-sqli",
                      "level": "error",
                      "message": { "text": "Detected SQL statement built from user input" },
                      "locations": [{ "physicalLocation": {
                        "artifactLocation": { "uri": "OrderRepo.java" },
                        "region": { "startLine": 12 }
                      }}]
                    }]
                  }]
                }
                """;
        Finding f = parser.parse(semgrep).get(0);
        assertEquals(Category.SECURITY, f.category());
        assertEquals("semgrep:java.lang.security.audit.sqli.jdbc-sqli", f.source().label());
    }

    @Test
    @DisplayName("when a rule reads as both security and something else, security wins")
    void securityOutranksOtherCategories() {
        // Regression guard. This was a real bug: the hints lived in a Map, so "sql" and "secur"
        // both matched a SQL injection rule and hash order picked the winner at random.
        String json = """
                { "version":"2.1.0","runs":[{ "tool":{"driver":{"name":"Semgrep"}},
                  "results":[{ "ruleId":"java.sql.security.sqli.hibernate-sqli","level":"error",
                  "message":{"text":"SQL injection in a Hibernate query built from user input"},
                  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"Repo.java"},
                  "region":{"startLine":9}}}]}]}]}
                """;
        assertEquals(Category.SECURITY, parser.parse(json).get(0).category());
    }

    @Test
    @DisplayName("an ordinary persistence rule is still categorised as persistence")
    void nonSecurityRulesKeepTheirCategory() {
        String json = """
                { "version":"2.1.0","runs":[{ "tool":{"driver":{"name":"PMD"}},
                  "results":[{ "ruleId":"AvoidNPlusOneSqlSelects","level":"warning",
                  "message":{"text":"One SQL select is issued per row"},
                  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"Repo.java"},
                  "region":{"startLine":9}}}]}]}]}
                """;
        assertEquals(Category.PERSISTENCE, parser.parse(json).get(0).category());
    }

    @Test
    @DisplayName("levels map to severities, and nothing blocks a merge by tool default")
    void mapsLevels() {
        assertEquals(Severity.MINOR, parseLevel("warning").severity());
        assertEquals(Severity.INFO, parseLevel("note").severity());
        assertEquals(Severity.MAJOR, parseLevel("error").severity());
    }

    private Finding parseLevel(String level) {
        String json = """
                { "version":"2.1.0","runs":[{ "tool":{"driver":{"name":"PMD"}},
                  "results":[{ "ruleId":"X","level":"%s","message":{"text":"something"},
                  "locations":[{"physicalLocation":{"artifactLocation":{"uri":"A.java"},
                  "region":{"startLine":1}}}]}]}]}
                """.formatted(level);
        return parser.parse(json).get(0);
    }

    @Test
    @DisplayName("an empty or missing report is not an error, it just means nothing was found")
    void handlesEmptyReports() {
        assertTrue(parser.parse(null).isEmpty());
        assertTrue(parser.parse("").isEmpty());
        assertTrue(parser.parse("{\"version\":\"2.1.0\",\"runs\":[]}").isEmpty());
        assertTrue(parser.parse("{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"X\"}},\"results\":[]}]}").isEmpty());
    }

    @Test
    @DisplayName("a corrupt report fails loudly instead of silently reporting a clean review")
    void rejectsGarbage() {
        assertThrows(IllegalArgumentException.class, () -> parser.parse("this is not json"));
    }

    @Test
    @DisplayName("several tools in one report all come through")
    void parsesMultipleRuns() {
        String combined = """
                { "version":"2.1.0","runs":[
                  { "tool":{"driver":{"name":"SpotBugs"}},
                    "results":[{"ruleId":"A","level":"error","message":{"text":"one"},
                    "locations":[{"physicalLocation":{"artifactLocation":{"uri":"A.java"},"region":{"startLine":1}}}]}]},
                  { "tool":{"driver":{"name":"Semgrep"}},
                    "results":[{"ruleId":"B","level":"warning","message":{"text":"two"},
                    "locations":[{"physicalLocation":{"artifactLocation":{"uri":"B.java"},"region":{"startLine":2}}}]}]}
                ]}
                """;
        List<Finding> findings = parser.parse(combined);
        assertEquals(2, findings.size());
        assertNotNull(findings.get(0).source().tool());
    }
}
