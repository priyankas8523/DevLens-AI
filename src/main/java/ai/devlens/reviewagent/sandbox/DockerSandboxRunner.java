package ai.devlens.reviewagent.sandbox;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Runs a command inside a throwaway Docker container with nothing worth stealing in it.
 *
 * <p>The hardening flags below are the security design, not tuning. Each one closes a specific
 * route: no network stops exfiltration, dropped capabilities and a read-only root stop escape
 * attempts, the pid and memory limits stop a fork bomb from taking the host down with it, and
 * {@code --rm} guarantees nothing survives to the next run.
 */
@Component
public class DockerSandboxRunner implements SandboxRunner {

    private static final Logger log = LoggerFactory.getLogger(DockerSandboxRunner.class);

    @Override
    public SandboxResult run(SandboxSpec spec) {
        List<String> args = dockerArgs(spec);
        log.info("sandbox: {} {}", spec.image(), String.join(" ", spec.command()));

        long started = System.nanoTime();
        Process process = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(args);

            // The docker CLI itself must not inherit this process's environment, or the
            // orchestrator's secrets would be one careless --env-file away from the container.
            pb.environment().clear();
            String path = System.getenv("PATH");
            if (path != null) {
                pb.environment().put("PATH", path);
            }
            String systemRoot = System.getenv("SystemRoot");
            if (systemRoot != null) {
                pb.environment().put("SystemRoot", systemRoot); // Windows needs this to resolve DNS
            }

            process = pb.start();
            String stdout = drain(process.getInputStream());
            String stderr = drain(process.getErrorStream());

            boolean finished = process.waitFor(spec.timeout().toSeconds(), TimeUnit.SECONDS);
            java.time.Duration took = java.time.Duration.ofNanos(System.nanoTime() - started);

            if (!finished) {
                process.destroyForcibly();
                log.warn("sandbox timed out after {}s, killed", spec.timeout().toSeconds());
                return new SandboxResult(-1, stdout, stderr, spec.timeout(), true);
            }
            return new SandboxResult(process.exitValue(), stdout, stderr, took, false);

        } catch (IOException e) {
            return new SandboxResult(-1, "", "could not start docker: " + e.getMessage(),
                    java.time.Duration.ofNanos(System.nanoTime() - started), false);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            if (process != null) {
                process.destroyForcibly();
            }
            return new SandboxResult(-1, "", "interrupted",
                    java.time.Duration.ofNanos(System.nanoTime() - started), false);
        }
    }

    /** Built as a separate method so the flags can be asserted in a test without Docker running. */
    List<String> dockerArgs(SandboxSpec spec) {
        List<String> args = new ArrayList<>(List.of(
                "docker", "run", "--rm",
                "--network", spec.allowNetwork() ? "bridge" : "none",
                "--read-only",
                "--user", "1000:1000",
                "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges",
                "--pids-limit", "512",
                "--memory", spec.memory(),
                "--cpus", String.valueOf(spec.cpus()),
                // writable scratch space that vanishes with the container
                // mode=1777 is stated rather than assumed: a runc security change moved the
                // tmpfs default from 1777 to 0755, and on a host with that runc an unprivileged
                // container cannot write to its own scratch space. That failure only appears in
                // production, because the developer's Docker Desktop still defaults to 1777.
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m,mode=1777",
                "--workdir", spec.containerWorkdir(),
                "-v", hostPath(spec.hostWorkspace()) + ":" + spec.containerWorkdir() + ":ro"
        ));
        args.add(spec.image());
        args.addAll(spec.command());
        return List.copyOf(args);
    }

    /**
     * Docker Desktop on Windows wants {@code C:/Users/...}, while the JVM reports
     * {@code C:\Users\...}. Forward slashes work on every platform.
     */
    static String hostPath(Path path) {
        return path.toAbsolutePath().normalize().toString().replace('\\', '/');
    }

    private static String drain(InputStream in) throws IOException {
        try (in) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
