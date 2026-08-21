package ai.devlens.reviewagent.github;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.interfaces.RSAPrivateKey;
import java.util.Base64;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class PemKeysTest {

    private static KeyPair pair;

    @BeforeAll
    static void generateOnce() {
        pair = TestKeys.generate();
    }

    @Test
    void reads_the_pkcs1_key_github_hands_out() {
        RSAPrivateKey parsed = PemKeys.rsaPrivateKey(TestKeys.pkcs1Pem(pair));

        assertThat(parsed.getModulus())
                .isEqualTo(((RSAPrivateKey) pair.getPrivate()).getModulus());
    }

    @Test
    void reads_a_pkcs8_key_too() {
        RSAPrivateKey parsed = PemKeys.rsaPrivateKey(TestKeys.pkcs8Pem(pair));

        assertThat(parsed.getModulus())
                .isEqualTo(((RSAPrivateKey) pair.getPrivate()).getModulus());
    }

    @Test
    void survives_the_newlines_being_escaped_by_the_environment() {
        // A PEM pasted into an environment variable nearly always arrives like this.
        String flattened = TestKeys.pkcs1Pem(pair).replace("\n", "\\n");

        assertThat(flattened).doesNotContain("\n");
        assertThat(PemKeys.rsaPrivateKey(flattened).getModulus())
                .isEqualTo(((RSAPrivateKey) pair.getPrivate()).getModulus());
    }

    @Test
    void rewrapping_pkcs1_reproduces_the_original_pkcs8_exactly() {
        // The DER length encoding is the fiddly part: a 2048 bit key needs the two byte form.
        byte[] original = pair.getPrivate().getEncoded();

        assertThat(PemKeys.pkcs1ToPkcs8(TestKeys.innerPkcs1(original))).isEqualTo(original);
    }

    @Test
    void says_so_plainly_when_nothing_is_configured() {
        assertThatThrownBy(() -> PemKeys.rsaPrivateKey("   "))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("no GitHub App private key");
    }

    @Test
    void rejects_a_key_that_is_not_a_key() {
        String pem = "-----BEGIN RSA PRIVATE KEY-----\n"
                + Base64.getEncoder().encodeToString("this is not a key".getBytes())
                + "\n-----END RSA PRIVATE KEY-----";

        assertThatThrownBy(() -> PemKeys.rsaPrivateKey(pem))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void no_failure_message_ever_quotes_the_key_material() {
        // Some JCA providers put the offending bytes in the exception. That must not travel.
        String pem = TestKeys.pkcs8Pem(pair).replace("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY")
                .replace("END PRIVATE KEY", "END RSA PRIVATE KEY");
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");

        assertThatThrownBy(() -> PemKeys.rsaPrivateKey(pem))
                .satisfies(thrown -> assertThat(thrown.getMessage()).doesNotContain(body.substring(0, 40)))
                .satisfies(thrown -> assertThat(thrown.getCause()).isNull());
    }
}
