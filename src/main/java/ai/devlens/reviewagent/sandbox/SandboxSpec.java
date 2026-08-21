package ai.devlens.reviewagent.sandbox;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What to run inside the locked box.
 *
 * <p>Note what is missing: there is no field for environment variables, and there never will be.
 * That absence is the security design. In June 2026 an agent that was merely <em>told</em> not to
 * read secrets was asked to read its own process environment instead, and complied. An empty
 * environment cannot be talked around.
 */
public record SandboxSpec(
        String image,
        Path hostWorkspace,
        String containerWorkdir,
        List<String> command,
        Duration timeout,
        String memory,
        int cpus,
        boolean allowNetwork
) {

    public SandboxSpec {
        Objects.requireNonNull(image, "image");
        Objects.requireNonNull(hostWorkspace, "hostWorkspace");
        Objects.requireNonNull(command, "command");
        if (command.isEmpty()) {
            throw new IllegalArgumentException("command cannot be empty");
        }
        command = List.copyOf(command);
        containerWorkdir = (containerWorkdir == null || containerWorkdir.isBlank())
                ? "/workspace" : containerWorkdir;
        timeout = timeout == null ? Duration.ofMinutes(10) : timeout;
        memory = (memory == null || memory.isBlank()) ? "2g" : memory;
        if (cpus <= 0) {
            cpus = 2;
        }
    }

    /** The normal case: compile and analyse, no network, ten minute ceiling. */
    public static SandboxSpec offline(String image, Path workspace, List<String> command) {
        return new SandboxSpec(image, workspace, "/workspace", command,
                Duration.ofMinutes(10), "2g", 2, false);
    }

    /**
     * Only for the dependency-download step, which genuinely needs a package registry.
     * Keep it separate from the step that runs project code, and never reuse the container.
     */
    public static SandboxSpec withNetwork(String image, Path workspace, List<String> command) {
        return new SandboxSpec(image, workspace, "/workspace", command,
                Duration.ofMinutes(15), "2g", 2, true);
    }

    /** Guard used by the runner. Kept here so the invariant lives with the type it protects. */
    public static void rejectEnvironment(Map<String, String> env) {
        if (env != null && !env.isEmpty()) {
            throw new IllegalArgumentException(
                    "the sandbox must never receive environment variables: " + env.keySet());
        }
    }
}
