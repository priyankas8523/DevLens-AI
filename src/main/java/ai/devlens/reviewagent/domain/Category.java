package ai.devlens.reviewagent.domain;

/** What kind of problem it is. Drives grouping in the chat card and per-category metrics. */
public enum Category {
    SECURITY,
    CORRECTNESS,
    /** JPA, Hibernate, SQL. */
    PERSISTENCE,
    CONCURRENCY,
    /** Breaking an existing caller of this API. */
    API_CONTRACT,
    PERFORMANCE,
    RESOURCE_LEAK,
    ERROR_HANDLING,
    TESTS,
    /** Liquibase or Flyway. */
    MIGRATION,
    DEPENDENCY,
    /** Came from the project's own written business rules. */
    BUSINESS_RULE,
    MAINTAINABILITY
}
