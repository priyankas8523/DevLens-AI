package ai.devlens.reviewagent.analysis;

import ai.devlens.reviewagent.sandbox.SandboxResult;
import ai.devlens.reviewagent.sandbox.SandboxSpec;
import java.nio.file.Path;

/**
 * One static analyser, described as data: how to start it, and how to read what it said.
 *
 * <p>Adding a third costs one small class, because everything downstream speaks SARIF. That was
 * the whole point of normalising on SARIF rather than writing a parser per tool.
 *
 * <p>Two things every implementation has to get right, both of which are tool-specific and
 * neither of which is guessable:
 *
 * <ul>
 *   <li><b>Exit codes.</b> "I found problems" is a success, not a failure. PMD returns 4 when it
 *       finds violations. Treating that as a crash would throw away every finding it ever made.
 *   <li><b>Writable space.</b> The container is read-only apart from a tmpfs at {@code /tmp}, and
 *       no environment variable can be passed in. A tool that insists on writing to
 *       {@code $HOME} needs an image that says so itself — see {@code docker/semgrep-offline}.
 * </ul>
 */
public interface Analyser {

    /** Short lower-case name, used in the finding source and in logs. */
    String name();

    /** How to run it over a checkout on the host. Network is off; that is not configurable here. */
    SandboxSpec specFor(Path hostWorkspace);

    /**
     * Whether the run is usable. Note this is not {@link SandboxResult#succeeded()}: a non-zero
     * exit is how most analysers report that they found something.
     */
    boolean ranSuccessfully(SandboxResult result);

    /** Where the SARIF ended up. Both current tools write it to stdout, which crosses the boundary. */
    default String sarifFrom(SandboxResult result) {
        return result.stdout();
    }

    /**
     * A rule-id prefix this tool adds that means nothing to a human, or empty for none.
     * Semgrep prefixes rules with the directory they were loaded from.
     */
    default String rulePrefixToStrip() {
        return "";
    }
}
