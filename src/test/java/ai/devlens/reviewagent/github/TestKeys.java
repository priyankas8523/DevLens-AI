package ai.devlens.reviewagent.github;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Arrays;
import java.util.Base64;

/**
 * A throwaway RSA key pair for the tests, plus the two PEM shapes GitHub might hand over.
 *
 * <p>Generated per run, never committed. A test fixture that contains a real private key is
 * how a test key ends up in production.
 */
final class TestKeys {

    private TestKeys() {
    }

    static KeyPair generate() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return generator.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException("RSA must be available", e);
        }
    }

    /** The modern shape: {@code BEGIN PRIVATE KEY}. */
    static String pkcs8Pem(KeyPair pair) {
        return wrap("PRIVATE KEY", pair.getPrivate().getEncoded());
    }

    /** What GitHub actually downloads for you: {@code BEGIN RSA PRIVATE KEY}. */
    static String pkcs1Pem(KeyPair pair) {
        return wrap("RSA PRIVATE KEY", innerPkcs1(pair.getPrivate().getEncoded()));
    }

    /**
     * Pulls the PKCS#1 body back out of a PKCS#8 wrapper, so the test can feed the parser the
     * exact shape GitHub uses. Walks the DER by hand: version, algorithm, then the key.
     */
    static byte[] innerPkcs1(byte[] pkcs8) {
        int cursor = contentStart(pkcs8, 0);   // into the outer SEQUENCE
        cursor = endOf(pkcs8, cursor);         // past version INTEGER
        cursor = endOf(pkcs8, cursor);         // past the algorithm SEQUENCE
        int start = contentStart(pkcs8, cursor);
        return Arrays.copyOfRange(pkcs8, start, endOf(pkcs8, cursor));
    }

    private static String wrap(String label, byte[] der) {
        String body = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
    }

    /** Index of the first content byte of the TLV starting at {@code offset}. */
    private static int contentStart(byte[] der, int offset) {
        return offset + 1 + lengthBytes(der, offset + 1);
    }

    /** Index just past the TLV starting at {@code offset}. */
    private static int endOf(byte[] der, int offset) {
        return contentStart(der, offset) + length(der, offset + 1);
    }

    private static int lengthBytes(byte[] der, int at) {
        int first = der[at] & 0xFF;
        return first < 0x80 ? 1 : 1 + (first & 0x7F);
    }

    private static int length(byte[] der, int at) {
        int first = der[at] & 0xFF;
        if (first < 0x80) {
            return first;
        }
        int size = first & 0x7F;
        int value = 0;
        for (int i = 1; i <= size; i++) {
            value = (value << 8) | (der[at + i] & 0xFF);
        }
        return value;
    }
}
