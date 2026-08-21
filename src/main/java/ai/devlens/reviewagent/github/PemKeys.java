package ai.devlens.reviewagent.github;

import java.nio.ByteBuffer;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

/**
 * Reads the RSA private key GitHub hands out when a GitHub App is created.
 *
 * <p>Two annoyances are handled here so nothing else has to think about them. GitHub issues
 * PKCS#1 ({@code BEGIN RSA PRIVATE KEY}) and the JDK only understands PKCS#8, so the key is
 * rewrapped in the eleven bytes of DER that separate the two. And a PEM pasted into an
 * environment variable usually arrives with its newlines escaped as the two characters
 * {@code \n}, which is silently unrecoverable later — it is undone here instead.
 *
 * <p>No exception thrown from this class ever contains key material.
 */
public final class PemKeys {

    private static final String PKCS1_HEADER = "BEGIN RSA PRIVATE KEY";

    private PemKeys() {
    }

    public static RSAPrivateKey rsaPrivateKey(String pem) {
        if (pem == null || pem.isBlank()) {
            throw new IllegalArgumentException("no GitHub App private key configured");
        }
        String normalised = pem.replace("\\n", "\n").strip();
        byte[] der = decodeBody(normalised);
        if (normalised.contains(PKCS1_HEADER)) {
            der = pkcs1ToPkcs8(der);
        }
        try {
            var key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
            return (RSAPrivateKey) key;
        } catch (Exception e) {
            // Deliberately does not chain the cause: some providers echo key bytes into the message.
            throw new IllegalArgumentException(
                    "the GitHub App private key is not a readable RSA key (" + e.getClass().getSimpleName() + ")");
        }
    }

    private static byte[] decodeBody(String pem) {
        String body = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        if (body.isEmpty()) {
            throw new IllegalArgumentException("the GitHub App private key has no PEM body");
        }
        try {
            return Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("the GitHub App private key is not valid base64");
        }
    }

    /**
     * Wraps a PKCS#1 RSAPrivateKey in the PKCS#8 PrivateKeyInfo the JDK expects:
     * {@code SEQUENCE { INTEGER 0, SEQUENCE { OID rsaEncryption, NULL }, OCTET STRING key }}.
     */
    static byte[] pkcs1ToPkcs8(byte[] pkcs1) {
        byte[] version = {0x02, 0x01, 0x00};
        byte[] rsaEncryption = {
                0x30, 0x0d,
                0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01, 0x01,
                0x05, 0x00
        };
        byte[] wrappedKey = der((byte) 0x04, pkcs1);
        byte[] inner = concat(version, rsaEncryption, wrappedKey);
        return der((byte) 0x30, inner);
    }

    private static byte[] der(byte tag, byte[] content) {
        byte[] length = derLength(content.length);
        return ByteBuffer.allocate(1 + length.length + content.length)
                .put(tag).put(length).put(content).array();
    }

    private static byte[] derLength(int n) {
        if (n < 0x80) {
            return new byte[]{(byte) n};
        }
        if (n <= 0xFF) {
            return new byte[]{(byte) 0x81, (byte) n};
        }
        if (n <= 0xFFFF) {
            return new byte[]{(byte) 0x82, (byte) (n >> 8), (byte) n};
        }
        return new byte[]{(byte) 0x83, (byte) (n >> 16), (byte) (n >> 8), (byte) n};
    }

    private static byte[] concat(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) {
            total += p.length;
        }
        ByteBuffer bb = ByteBuffer.allocate(total);
        for (byte[] p : parts) {
            bb.put(p);
        }
        return bb.array();
    }
}
