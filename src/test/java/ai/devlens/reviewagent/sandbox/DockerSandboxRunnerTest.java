package ai.devlens.reviewagent.sandbox;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * These assert the security flags themselves. They need no Docker daemon, which is the point:
 * the isolation settings are checked on every build, not only when someone remembers to try.
 */
class DockerSandboxRunnerTest {

    private final DockerSandboxRunner runner = new DockerSandboxRunner();

    private List<String> argsFor(SandboxSpec spec) {
        return runner.dockerArgs(spec);
    }

    private static SandboxSpec offlineSpec() {
        return SandboxSpec.offline("maven:3.9-eclipse-temurin-21", Path.of("/tmp/ws"),
                List.of("mvn", "-q", "verify"));
    }

    @Test
    @DisplayName("the container gets no network, so nothing can be exfiltrated")
    void networkIsDisabled() {
        List<String> args = argsFor(offlineSpec());
        int i = args.indexOf("--network");
        assertTrue(i >= 0, "--network must always be set explicitly");
        assertEquals("none", args.get(i + 1));
    }

    @Test
    @DisplayName("every hardening flag is present")
    void hardeningFlagsArePresent() {
        List<String> args = argsFor(offlineSpec());

        assertTrue(args.contains("--rm"), "container must not survive the run");
        assertTrue(args.contains("--read-only"), "root filesystem must not be writable");
        assertTrue(args.contains("--cap-drop"), "capabilities must be dropped");
        assertTrue(args.contains("ALL"));
        assertTrue(args.contains("--security-opt"));
        assertTrue(args.contains("no-new-privileges"));
        assertTrue(args.contains("--pids-limit"), "a fork bomb must not take the host down");
        assertTrue(args.contains("--memory"));
        assertTrue(args.contains("--cpus"));

        int user = args.indexOf("--user");
        assertTrue(user >= 0, "must not run as root");
        assertEquals("1000:1000", args.get(user + 1));
    }

    @Test
    @DisplayName("the scratch tmpfs is writable by the unprivileged user it runs as")
    void tmpfsIsUsableByTheContainerUser() {
        // mode=1777 is stated rather than left to the default. A runc security change moved the
        // tmpfs default from 1777 to 0755, and on a host with that runc the container cannot
        // write to its own scratch space — a failure that only shows up in production, because
        // Docker Desktop still defaults to 1777.
        List<String> args = argsFor(offlineSpec());
        int i = args.indexOf("--tmpfs");
        assertTrue(i >= 0, "the container needs somewhere writable, or tools that need a home die");

        String tmpfs = args.get(i + 1);
        assertTrue(tmpfs.startsWith("/tmp:"), "expected the scratch mount at /tmp, got " + tmpfs);
        assertTrue(tmpfs.contains("mode=1777"), "expected an explicit mode, got " + tmpfs);
        assertTrue(tmpfs.contains("noexec"), "scratch space must not be executable: " + tmpfs);
        assertTrue(tmpfs.contains("nosuid"), "scratch space must not honour setuid: " + tmpfs);
        assertTrue(tmpfs.contains("size="), "scratch space must be bounded: " + tmpfs);
    }

    @Test
    @DisplayName("the workspace is mounted read-only")
    void workspaceIsReadOnly() {
        List<String> args = argsFor(offlineSpec());
        String mount = args.get(args.indexOf("-v") + 1);
        assertTrue(mount.endsWith(":/workspace:ro"), "expected a read-only mount, got " + mount);
    }

    @Test
    @DisplayName("no environment variable is ever passed to the container")
    void noEnvironmentIsPassed() {
        List<String> args = argsFor(offlineSpec());
        assertFalse(args.contains("-e"), "the sandbox must never receive an env var");
        assertFalse(args.contains("--env"));
        assertFalse(args.contains("--env-file"));
    }

    @Test
    @DisplayName("passing an environment to the sandbox is rejected loudly")
    void environmentIsRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> SandboxSpec.rejectEnvironment(Map.of("ANTHROPIC_API_KEY", "sk-ant-x")));
        SandboxSpec.rejectEnvironment(Map.of());   // empty is fine
        SandboxSpec.rejectEnvironment(null);       // absent is fine
    }

    @Test
    @DisplayName("the dependency-download step may have network, and says so explicitly")
    void networkIsOptInAndSeparate() {
        SandboxSpec online = SandboxSpec.withNetwork("maven:3.9-eclipse-temurin-21",
                Path.of("/tmp/ws"), List.of("mvn", "dependency:go-offline"));
        List<String> args = argsFor(online);
        assertEquals("bridge", args.get(args.indexOf("--network") + 1));
        assertTrue(online.allowNetwork());
        assertFalse(offlineSpec().allowNetwork(), "the default must be no network");
    }

    @Test
    @DisplayName("windows paths are converted to a form docker accepts")
    void convertsHostPath() {
        String converted = DockerSandboxRunner.hostPath(Path.of("C:\\Users\\dev\\ws"));
        assertFalse(converted.contains("\\"), "backslashes break the -v argument");
    }

    @Test
    @DisplayName("an empty command is refused rather than starting an idle container")
    void refusesEmptyCommand() {
        assertThrows(IllegalArgumentException.class,
                () -> SandboxSpec.offline("img", Path.of("/tmp"), List.of()));
    }
}
