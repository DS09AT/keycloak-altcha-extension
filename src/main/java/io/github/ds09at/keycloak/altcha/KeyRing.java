// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * The secrets of the server options: the current pair issues and verifies, the previous pair only
 * verifies, so a rotation does not reject challenges issued just before it.
 */
final class KeyRing {

    static final int MIN_SECRET_BYTES = 32;
    static final KeyRing EMPTY = new KeyRing(List.of());

    private final List<SecretPair> pairs;

    private KeyRing(List<SecretPair> pairs) {
        this.pairs = List.copyOf(pairs);
    }

    /**
     * Validates the four options. Blank means unset. A malformed or short secret, half a pair, a previous
     * pair without a current one, or one value used twice is a deployment error.
     */
    static KeyRing of(Options options) {
        List<SecretPair> pairs = new ArrayList<>(2);
        pair(options.secret(), options.keySecret(), "")
                .ifPresent(pairs::add);
        Optional<SecretPair> previous = pair(options.previousSecret(), options.previousKeySecret(), "-previous");
        if (previous.isPresent() && pairs.isEmpty()) {
            throw new IllegalArgumentException("hmac-secret-previous requires hmac-secret");
        }
        previous.ifPresent(pairs::add);
        requireDistinct(pairs);
        return new KeyRing(pairs);
    }

    boolean isAvailable() {
        return !pairs.isEmpty();
    }

    SecretPair issuing() {
        return pairs.get(0);
    }

    List<SecretPair> accepted() {
        return pairs;
    }

    private static Optional<SecretPair> pair(String secret, String keySecret, String suffix) {
        boolean hasSecret = !isBlank(secret);
        if (hasSecret != !isBlank(keySecret)) {
            throw new IllegalArgumentException("hmac-secret" + suffix + " and hmac-key-secret" + suffix + " must be set together");
        }
        return hasSecret
                ? Optional.of(new SecretPair(validate(secret, "hmac-secret" + suffix), validate(keySecret, "hmac-key-secret" + suffix)))
                : Optional.empty();
    }

    private static String validate(String value, String option) {
        String trimmed = value.trim();
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(trimmed);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(option + " is not valid Base64");
        }
        if (decoded.length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException(option + " must decode to at least " + MIN_SECRET_BYTES + " bytes");
        }
        return trimmed;
    }

    private static void requireDistinct(List<SecretPair> pairs) {
        Set<String> seen = new HashSet<>();
        for (SecretPair pair : pairs) {
            if (!seen.add(pair.signatureSecret()) || !seen.add(pair.keySignatureSecret())) {
                throw new IllegalArgumentException("every HMAC secret option needs its own value");
            }
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    /** The raw option values; any may be {@code null}. */
    record Options(String secret, String keySecret, String previousSecret, String previousKeySecret) {

        @Override
        public String toString() {
            return "Options[redacted]";
        }
    }
}
