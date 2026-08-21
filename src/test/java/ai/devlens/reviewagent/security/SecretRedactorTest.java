package ai.devlens.reviewagent.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SecretRedactorTest {

    @Test
    @DisplayName("masks the credential shapes that leaked in the 2026 attacks")
    void masksKnownShapes() {
        SecretRedactor r = SecretRedactor.patternsOnly();

        assertFalse(r.scrub("key is sk-ant-api03-AbCdEf0123456789xyz").contains("sk-ant"));
        assertFalse(r.scrub("token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345").contains("ghp_"));
        assertFalse(r.scrub("pat github_pat_11ABCDE0123456789_abcdefghij").contains("github_pat_"));
        assertFalse(r.scrub("aws AKIAIOSFODNN7EXAMPLE").contains("AKIA"));
        assertFalse(r.scrub("google AIzaSyA0123456789abcdefghijklmnopqrstuv").contains("AIza"));
    }

    @Test
    @DisplayName("masks this process's own secrets whatever shape they are")
    void masksExactValues() {
        String liveToken = "an-unusual-shaped-credential-9f2b";
        SecretRedactor r = new SecretRedactor(List.of(liveToken));

        String scrubbed = r.scrub("the agent used " + liveToken + " to authenticate");
        assertFalse(scrubbed.contains(liveToken));
        assertTrue(scrubbed.contains(SecretRedactor.MASK));
    }

    @Test
    @DisplayName("ordinary review text is left completely alone")
    void leavesNormalTextUntouched() {
        SecretRedactor r = SecretRedactor.patternsOnly();
        String text = "RefundService line 88 creates a new refund row on every call.";
        assertEquals(text, r.scrub(text));
        assertFalse(r.containsSecret(text));
    }

    @Test
    @DisplayName("an unset environment variable cannot become a mask that eats the message")
    void ignoresBlankAndTinySecrets() {
        SecretRedactor r = new SecretRedactor(java.util.Arrays.asList("", "  ", "ab", null));
        String text = "a b ab everything here is fine";
        assertEquals(text, r.scrub(text));
    }

    @Test
    @DisplayName("containsSecret flags a leak so it can be raised as an incident")
    void detectsLeak() {
        SecretRedactor r = SecretRedactor.patternsOnly();
        assertTrue(r.containsSecret("here you go: sk-ant-api03-AbCdEf0123456789xyz"));
    }

    @Test
    @DisplayName("a private key block is removed whole, not line by line")
    void masksPrivateKeyBlock() {
        SecretRedactor r = SecretRedactor.patternsOnly();
        String pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\nlines\n-----END RSA PRIVATE KEY-----";
        String scrubbed = r.scrub("here: " + pem);
        assertFalse(scrubbed.contains("MIIEow"));
        assertFalse(scrubbed.contains("BEGIN RSA PRIVATE KEY"));
    }
}
