package ai.devlens.reviewagent.sandbox;

import java.time.Duration;

/**
 * What came back out of the locked box.
 *
 * <p>Only data crosses the trust boundary: an exit code and two text streams. Never a command
 * to run, never a path to execute, never anything the orchestrator will act on unexamined.
 */
public record SandboxResult(
        int exitCode,
        String stdout,
        String stderr,
        Duration took,
        boolean timedOut
) {

    public SandboxResult {
        stdout = stdout == null ? "" : stdout;
        stderr = stderr == null ? "" : stderr;
        took = took == null ? Duration.ZERO : took;
    }

    public boolean succeeded() {
        return exitCode == 0 && !timedOut;
    }

    /**
     * A short description for logs and for the "review unavailable" message.
     * Fail closed: when the box fails, say so rather than falling back to an unsandboxed path.
     */
    public String failureSummary() {
        if (succeeded()) {
            return "";
        }
        if (timedOut) {
            return "the sandbox hit its " + took.toSeconds() + "s time limit";
        }
        String tail = stderr.isBlank() ? stdout : stderr;
        int start = Math.max(0, tail.length() - 400);
        return "exit code " + exitCode + ": " + tail.substring(start).strip();
    }
}
