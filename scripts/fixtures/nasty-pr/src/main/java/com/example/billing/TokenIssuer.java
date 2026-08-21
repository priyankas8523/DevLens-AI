package com.example.billing;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Random;

/**
 * Deliberately bad code, as with {@link RefundService}. Do not copy any of it.
 */
public class TokenIssuer {

    private final Random random = new Random();

    /** A session token from a predictable generator: guessable from a few earlier tokens. */
    public String newSessionToken() {
        StringBuilder token = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            token.append(Integer.toHexString(random.nextInt(16)));
        }
        return token.toString();
    }

    /** MD5 as a password hash: fast, unsalted, and broken for this purpose. */
    public String hashPassword(String password) {
        try {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            byte[] digest = md5.digest(password.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder();
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Checked for null, then dereferenced on the very next line. */
    public int lengthOf(String value) {
        if (value == null) {
            System.out.println("no value supplied, length is " + value.length());
        }
        return value.length();
    }
}
