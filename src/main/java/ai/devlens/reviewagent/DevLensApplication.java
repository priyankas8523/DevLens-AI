package ai.devlens.reviewagent;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/** DevLens AI — a Java-only pull request review agent driven from Google Chat. */
@SpringBootApplication
@ConfigurationPropertiesScan
public class DevLensApplication {

    public static void main(String[] args) {
        SpringApplication.run(DevLensApplication.class, args);
    }
}
