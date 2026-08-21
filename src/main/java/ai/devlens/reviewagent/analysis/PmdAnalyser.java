package ai.devlens.reviewagent.analysis;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.sandbox.SandboxResult;
import ai.devlens.reviewagent.sandbox.SandboxSpec;
import java.nio.file.Path;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * PMD, reading Java source directly.
 *
 * <p>Needs no compilation and no dependencies, which is why it goes first: it works on any
 * checkout, including one whose build is broken — and a pull request with a broken build is
 * exactly when a reviewer is most useful.
 *
 * <p>Everything here was checked against {@code ghcr.io/pmd/pmd} running under the real sandbox
 * flags. Two results of that:
 *
 * <ul>
 *   <li>PMD exits <b>4</b> when it finds violations. That is the normal, successful case.
 *   <li>PMD writes SARIF to stdout when no {@code -r} file is given, and puts its progress
 *       warnings on stderr, so stdout stays parseable JSON.
 * </ul>
 */
@Component
public class PmdAnalyser implements Analyser {

    /** PMD's own convention: 0 clean, 4 violations found, anything else genuinely wrong. */
    private static final int VIOLATIONS_FOUND = 4;

    private final AgentProperties.Analysers config;
    private final AgentProperties.Sandbox sandbox;

    public PmdAnalyser(AgentProperties props) {
        this.config = props.analysers();
        this.sandbox = props.sandbox();
    }

    @Override
    public String name() {
        return "pmd";
    }

    @Override
    public SandboxSpec specFor(Path hostWorkspace) {
        List<String> command = List.of(
                "check",
                "-d", "/workspace",
                "-f", "sarif",
                "-R", config.pmdRulesetArgument(),
                "--no-progress",
                // Without this PMD warns about incremental analysis on every run, and that stderr
                // noise ends up quoted in the failure summary of an unrelated problem.
                "--no-cache"
        );
        return new SandboxSpec(
                config.pmdImage(),
                hostWorkspace,
                "/workspace",
                command,
                sandbox.timeout(),
                sandbox.memory(),
                sandbox.cpus(),
                false);
    }

    @Override
    public boolean ranSuccessfully(SandboxResult result) {
        if (result.timedOut()) {
            return false;
        }
        return result.exitCode() == 0 || result.exitCode() == VIOLATIONS_FOUND;
    }
}
