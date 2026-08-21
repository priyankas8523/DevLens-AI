package ai.devlens.reviewagent.sandbox;

/**
 * Runs untrusted work somewhere it can do no harm.
 *
 * <p>An interface so tests can substitute a fake, and so the isolation technology can change
 * later (gVisor, Kata, a microVM) without touching a line of the review pipeline.
 */
public interface SandboxRunner {

    SandboxResult run(SandboxSpec spec);
}
