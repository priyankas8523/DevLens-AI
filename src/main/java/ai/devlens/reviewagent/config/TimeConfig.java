package ai.devlens.reviewagent.config;

import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * A clock as a bean, so replay windows and token expiry can be tested without waiting for
 * real minutes to pass. Anything that compares times takes this rather than calling
 * {@code Instant.now()} where a test cannot reach it.
 */
@Configuration
public class TimeConfig {

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
