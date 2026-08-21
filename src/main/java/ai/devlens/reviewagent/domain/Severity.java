package ai.devlens.reviewagent.domain;

/** How bad a finding is. Rank drives sorting and the "must fix" gate. */
public enum Severity {
    /** Merging causes a real failure: data loss, a security hole, a broken contract. */
    BLOCKER(0),
    /** Will bite in production, but not immediately fatal. */
    MAJOR(1),
    /** Worth fixing, not worth blocking a merge for. */
    MINOR(2),
    /** A note. Never blocking. */
    INFO(3);

    private final int rank;

    Severity(int rank) {
        this.rank = rank;
    }

    public int rank() {
        return rank;
    }

    public boolean blocksMerge() {
        return this == BLOCKER;
    }

    /** True when this severity is at least as serious as the given floor. */
    public boolean atLeast(Severity floor) {
        return this.rank <= floor.rank;
    }
}
