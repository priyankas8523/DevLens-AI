package ai.devlens.reviewagent.github;

import java.util.regex.Pattern;

/**
 * Which repository. Owner and name arrive from a webhook payload, which makes them outsider
 * input, which makes them the first thing that would be used to build a URL pointing somewhere
 * else — so they are checked against GitHub's own charset here, before they ever reach a URL.
 */
public record RepoRef(String owner, String name) {

    private static final Pattern VALID = Pattern.compile("[A-Za-z0-9._-]{1,100}");

    public RepoRef {
        owner = require(owner, "owner");
        name = require(name, "repository name");
    }

    private static String require(String value, String what) {
        String v = value == null ? "" : value.strip();
        if (!VALID.matcher(v).matches() || v.contains("..")) {
            throw new IllegalArgumentException("not a usable GitHub " + what + ": " + v);
        }
        return v;
    }

    /** {@code /repos/owner/name}, the prefix of nearly every call. */
    public String apiPath() {
        return "/repos/" + owner + "/" + name;
    }

    public String fullName() {
        return owner + "/" + name;
    }

    @Override
    public String toString() {
        return fullName();
    }
}
