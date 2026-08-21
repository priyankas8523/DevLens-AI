package ai.devlens.reviewagent.github;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.function.Function;

/**
 * A GitHub that never existed. Records what was sent and replies with whatever the test says.
 *
 * <p>Every test in this project runs with no network and no Docker, so the security properties
 * are checked on every build rather than on the days someone remembers to check them.
 */
public class FakeTransport implements GitHubTransport {

    public final List<GitHubRequest> sent = new ArrayList<>();

    private final Deque<GitHubResponse> canned = new ArrayDeque<>();
    private Function<GitHubRequest, GitHubResponse> handler;

    /** Queue one reply. Replies are handed out in the order they were added. */
    public FakeTransport reply(int status, String body) {
        canned.add(GitHubResponse.of(status, body));
        return this;
    }

    /** Reply based on the request, for tests that make several different calls. */
    public FakeTransport answering(Function<GitHubRequest, GitHubResponse> handler) {
        this.handler = handler;
        return this;
    }

    @Override
    public GitHubResponse send(GitHubRequest request) {
        sent.add(request);
        if (handler != null) {
            return handler.apply(request);
        }
        if (canned.isEmpty()) {
            throw new AssertionError("the test did not queue a reply for " + request);
        }
        return canned.poll();
    }

    public GitHubRequest lastRequest() {
        if (sent.isEmpty()) {
            throw new AssertionError("nothing was sent");
        }
        return sent.get(sent.size() - 1);
    }

    public int callCount() {
        return sent.size();
    }
}
