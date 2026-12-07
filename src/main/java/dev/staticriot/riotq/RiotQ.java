package dev.staticriot.riotq;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/** Experimental one-time signature construction. Never use for real assets. */
public final class RiotQ {
    public static final int PUBLIC_KEY_BYTES = 64;
    public static final int SIGNATURE_BYTES = 80 * 32;
    private static final int CHAINS = 80, N = 32, TOP = 255;
    private static final byte[] DOMAIN = {0x52, 0x51, 0x00, 0x01};
    private RiotQ() {}

    private static MessageDigest hash(int tag, byte[] salt) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(DOMAIN); md.update((byte) tag); md.update(salt);
            return md;
        } catch (NoSuchAlgorithmException ex) { throw new IllegalStateException(ex); }
    }

    // GF(256), irreducible polynomial x^8+x^4+x^3+x^2+1 (0x11d).
    static int multiply(int a, int b) {
        int result = 0;
        for (int i = 0; i < 8; i++) {
            if ((b & 1) != 0) result ^= a;
            a <<= 1;
            if ((a & 256) != 0) a ^= 0x11d;
            b >>>= 1;
        }
        return result;
    }

    // Evaluate degree <=31 polynomial at 40 distinct nonzero field elements.
    // Complementary positions ensure exactly 40*255 steps in either direction.
    static int[] encode(byte[] digest) {
        if (digest.length != N) throw new IllegalArgumentException("digest length");
        int[] positions = new int[CHAINS];
        for (int i = 0; i < 40; i++) {
            int y = 0;
            for (int j = N - 1; j >= 0; j--) y = multiply(y, i + 1) ^ (digest[j] & 255);
            positions[2*i] = y;
            positions[2*i+1] = TOP - y;
        }
        return positions;
    }

    private static int[] positions(byte[] salt, byte[] message) {
        return encode(hash(1, salt).digest(message));
    }

    private static byte[] chain(byte[] salt, int i, byte[] start, int from, int to) {
        byte[] value = start.clone();
        MessageDigest md = hash(2, salt);
        for (int step = from; step < to; step++) {
            if (step != from) { md.update(DOMAIN); md.update((byte) 2); md.update(salt); }
            md.update((byte) i); md.update((byte) step);
            byte[] next = md.digest(value);
            Arrays.fill(value, (byte) 0);
            value = next;
        }
        return value;
    }

    public static OneTimeKey generate() { return new OneTimeKey(new SecureRandom()); }

    public static final class OneTimeKey {
        private final byte[] salt = new byte[N], publicKey = new byte[PUBLIC_KEY_BYTES];
        private final byte[][] secrets = new byte[CHAINS][N];
        private boolean used;
        private OneTimeKey(SecureRandom rng) {
            rng.nextBytes(salt);
            MessageDigest commitment = hash(3, salt);
            for (int i = 0; i < CHAINS; i++) {
                rng.nextBytes(secrets[i]);
                commitment.update(chain(salt, i, secrets[i], 0, TOP));
            }
            System.arraycopy(salt, 0, publicKey, 0, N);
            System.arraycopy(commitment.digest(), 0, publicKey, N, N);
        }
        public byte[] publicKey() { return publicKey.clone(); }
        public synchronized byte[] sign(byte[] message) {
            if (message == null) throw new IllegalArgumentException("message");
            if (used) throw new IllegalStateException("one-time key already consumed");
            used = true;
            try {
                int[] p = positions(salt, message);
                byte[] sig = new byte[SIGNATURE_BYTES];
                for (int i = 0; i < CHAINS; i++) {
                    byte[] v = chain(salt, i, secrets[i], 0, p[i]);
                    System.arraycopy(v, 0, sig, i*N, N);
                    Arrays.fill(v, (byte) 0);
                }
                return sig;
            } finally { for (byte[] secret : secrets) Arrays.fill(secret, (byte) 0); }
        }
    }

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (publicKey == null || publicKey.length != PUBLIC_KEY_BYTES || message == null ||
            signature == null || signature.length != SIGNATURE_BYTES) return false;
        byte[] salt = Arrays.copyOf(publicKey, N);
        int[] p = positions(salt, message);
        MessageDigest commitment = hash(3, salt);
        for (int i = 0; i < CHAINS; i++) {
            byte[] v = Arrays.copyOfRange(signature, i*N, (i+1)*N);
            commitment.update(chain(salt, i, v, p[i], TOP));
        }
        return MessageDigest.isEqual(commitment.digest(), Arrays.copyOfRange(publicKey, N, 2*N));
    }
}
