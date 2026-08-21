package ai.devlens.reviewagent.github;

/**
 * Sends a prepared request and returns what GitHub said.
 *
 * <p>An interface so that every test in this project runs without a network, and so the guard
 * in {@link GitHubClient} is provably the only way a request reaches this layer.
 */
public interface GitHubTransport {

    GitHubResponse send(GitHubRequest request);
}
