package ai.devlens.reviewagent.analysis;

import ai.devlens.reviewagent.config.AgentProperties;
import ai.devlens.reviewagent.config.LiveSecrets;
import ai.devlens.reviewagent.domain.Finding;
import ai.devlens.reviewagent.sandbox.SandboxResult;
import ai.devlens.reviewagent.sandbox.SandboxRunner;
import ai.devlens.reviewagent.sandbox.SandboxSpec;
import ai.devlens.reviewagent.sarif.SarifParser;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Runs every enabled analyser over a checkout and returns findings that mean something to
 * GitHub.
 *
 * <p>This is the trust boundary in action. A container starts, reads code nobody vouches for,
 * and the only thing that comes back out is text on stdout which is parsed as SARIF. No command
 * is taken from it, no path is executed, nothing in the output decides what happens next.
 *
 * <p>The failure policy is deliberately not all-or-nothing. If one analyser dies and another
 * works, the working one's findings are real and worth showing — but the failure travels with
 * them so it can be said in the comment. If <em>every</em> analyser fails, the outcome is
 * unusable and the pipeline reports "review unavailable", which is hard rule seven: fail closed,
 * never fall back to an unsandboxed path and never present silence as a clean result.
 */
@Component
public class AnalysisService {

    private static final Logger log = LoggerFactory.getLogger(AnalysisService.class);
    private static final int MAX_REASON_CHARS = 400;

    private final SandboxRunner sandbox;
    private final List<Analyser> analysers;
    private final AgentProperties.Analysers config;
    private final LiveSecrets secrets;
    private final SarifParser sarif = new SarifParser();

    public AnalysisService(SandboxRunner sandbox, List<Analyser> analysers,
                           AgentProperties props, LiveSecrets secrets) {
        this.sandbox = sandbox;
        this.analysers = List.copyOf(analysers);
        this.config = props.analysers();
        this.secrets = secrets;
    }

    /**
     * Runs the enabled analysers side by side and collects what they found.
     *
     * <p>Concurrent because they are independent and each is a container start plus a full read
     * of the checkout — in series that is the whole of the forty seconds a review is allowed,
     * spent twice. Each analyser reads the same directory read-only and writes nothing, so
     * there is nothing to coordinate.
     *
     * <p>Results are collected in the order the analysers were declared rather than the order
     * they finish, so two identical pull requests produce identical comments.
     */
    public AnalysisOutcome analyse(Path hostWorkspace) {
        long started = System.nanoTime();
        List<Analyser> enabled = analysers.stream()
                .filter(a -> config.isEnabled(a.name()))
                .toList();

        List<Attempt> attempts;
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<Attempt>> running = enabled.stream()
                    .map(analyser -> executor.submit(() -> attempt(analyser, hostWorkspace)))
                    .toList();
            attempts = running.stream().map(AnalysisService::settle).toList();
        }

        List<Finding> findings = new ArrayList<>();
        List<String> ran = new ArrayList<>();
        List<AnalysisOutcome.Failure> failed = new ArrayList<>();
        for (Attempt attempt : attempts) {
            if (attempt.failure() == null) {
                findings.addAll(attempt.findings());
                ran.add(attempt.name());
            } else {
                failed.add(new AnalysisOutcome.Failure(attempt.name(), attempt.failure()));
            }
        }

        Duration took = Duration.ofNanos(System.nanoTime() - started);
        log.info("analysis finished in {}s: {} findings from {}",
                took.toSeconds(), findings.size(), ran.isEmpty() ? "nothing" : String.join(", ", ran));
        return new AnalysisOutcome(findings, ran, failed, took);
    }

    /** One analyser's outcome: findings, or a reason there are none. Never both. */
    private record Attempt(String name, List<Finding> findings, String failure) {
    }

    private Attempt attempt(Analyser analyser, Path hostWorkspace) {
        try {
            return new Attempt(analyser.name(), runOne(analyser, hostWorkspace), null);
        } catch (AnalyserFailed e) {
            log.warn("{} produced nothing: {}", analyser.name(), e.getMessage());
            return new Attempt(analyser.name(), List.of(), e.getMessage());
        } catch (Exception unexpected) {
            // Nothing an analyser does may take the review down with it.
            String reason = shorten(secrets.scrub(String.valueOf(unexpected)));
            log.error("{} failed unexpectedly: {}", analyser.name(), reason);
            return new Attempt(analyser.name(), List.of(), reason);
        }
    }

    private static Attempt settle(Future<Attempt> future) {
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Attempt("unknown", List.of(), "interrupted");
        } catch (ExecutionException e) {
            // attempt() catches everything, so reaching here means the executor itself failed.
            return new Attempt("unknown", List.of(), "did not complete");
        }
    }

    private List<Finding> runOne(Analyser analyser, Path hostWorkspace) {
        SandboxSpec spec = analyser.specFor(hostWorkspace);
        if (spec.allowNetwork()) {
            // No analyser has any business reaching the internet while reading a stranger's code.
            throw new AnalyserFailed("refusing to run " + analyser.name() + " with network access");
        }
        SandboxResult result = sandbox.run(spec);

        if (!analyser.ranSuccessfully(result)) {
            throw new AnalyserFailed(shorten(secrets.scrub(result.failureSummary())));
        }
        String output = analyser.sarifFrom(result);
        if (output == null || output.isBlank()) {
            throw new AnalyserFailed("exited cleanly but wrote no report");
        }
        // A clean exit code is not the same as a clean run: Semgrep exits 0 having failed to
        // load its rules, and records the complaint inside the report rather than on the exit.
        Optional<String> toolError = SarifDiagnostics.toolError(output);
        if (toolError.isPresent()) {
            throw new AnalyserFailed("reported an error of its own: " + shorten(toolError.get()));
        }
        List<Finding> parsed;
        try {
            parsed = sarif.parse(output);
        } catch (IllegalArgumentException notSarif) {
            // The output came from a container reading untrusted code. It gets to be malformed;
            // it does not get to be an exception that stops the review.
            throw new AnalyserFailed("wrote something that is not SARIF");
        }
        List<Finding> normalised =
                SarifNormaliser.normalise(parsed, spec.containerWorkdir(), analyser.rulePrefixToStrip());

        log.info("{} reported {} findings in {}s",
                analyser.name(), normalised.size(), result.took().toSeconds());
        return normalised;
    }

    private static String shorten(String reason) {
        if (reason == null || reason.isBlank()) {
            return "no reason given";
        }
        return reason.length() <= MAX_REASON_CHARS ? reason : reason.substring(0, MAX_REASON_CHARS);
    }

    /** One analyser could not produce a usable report. Not fatal on its own. */
    static class AnalyserFailed extends RuntimeException {
        AnalyserFailed(String message) {
            super(message);
        }
    }
}
