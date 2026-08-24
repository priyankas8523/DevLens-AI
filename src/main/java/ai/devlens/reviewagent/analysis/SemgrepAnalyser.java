package ai.devlens.reviewagent.analysis;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.sandbox.SandboxResult;
import ai.devlens.reviewagent.sandbox.SandboxSpec;
import java.nio.file.Path;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * Semgrep, with its rules already inside the image.
 *
 * <p>Stock Semgrep fetches its rule packs from semgrep.dev the moment it starts. Under
 * {@code --network none} that is a hard failure, not a degraded run — so the image this points
 * at is one we build, with the rules baked in at build time on the host. See
 * {@code docker/semgrep-offline/Dockerfile}. The scan itself then makes no network call at all,
 * which is the only arrangement compatible with running a stranger's code.
 *
 * <p>The same image sets {@code HOME=/tmp}, because Semgrep insists on a writable home and the
 * only writable place in this container is the tmpfs. Setting it in the image rather than
 * passing it in is what keeps {@code SandboxSpec} free of environment variables.
 *
 * <p>Verified against the real image under the real sandbox flags: exit 0, SARIF on stdout,
 * nothing on stderr with {@code --quiet}.
 */
@Component
public class SemgrepAnalyser implements Analyser {

    private final AgentProperties.Analysers config;
    private final AgentProperties.Sandbox sandbox;

    public SemgrepAnalyser(AgentProperties props) {
        this.config = props.analysers();
        this.sandbox = props.sandbox();
    }

    @Override
    public String name() {
        return "semgrep";
    }

    @Override
    public SandboxSpec specFor(Path hostWorkspace) {
        List<String> command = List.of(
                "semgrep", "scan",
                "--sarif",
                "--config", config.semgrepRulesPath(),
                // No usage reporting: it is a network call, and there is no network.
                "--metrics", "off",
                "--quiet",
                // An outbound version check from a container with no network is a wasted DNS
                // timeout inside the review budget at best.
                "--disable-version-check",
                "/workspace"
        );
        return new SandboxSpec(
                config.semgrepImage(),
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
        // 0, and only 0. A completed scan exits 0 whether or not it found anything, because we
        // never pass --error, which is the sole reason Semgrep would exit 1.
        //
        // Accepting 1 as well looked like harmless insurance and was not: the Docker CLI also
        // exits 1 when it cannot reach the daemon, so a stopped Docker Desktop was reported as
        // "exited cleanly but wrote no report" instead of the actual cause, which the CLI had
        // written to stderr all along. PMD, which accepts only 0 and 4, named the real problem.
        // A tolerant exit-code check buys nothing and costs the one message that matters.
        return result.exitCode() == 0;
    }

    /**
     * Semgrep names every rule after the directory the rules came from, so each id arrives as
     * {@code devlens-rules.java.lang.security...}. The prefix is an artefact of our own image.
     */
    @Override
    public String rulePrefixToStrip() {
        String path = config.semgrepRulesPath();
        int lastSlash = path.lastIndexOf('/');
        return lastSlash < 0 ? path : path.substring(lastSlash + 1);
    }
}
