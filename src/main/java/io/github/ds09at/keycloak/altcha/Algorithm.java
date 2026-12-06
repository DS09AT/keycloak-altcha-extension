// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import org.altcha.altcha.v2.Altcha;

/**
 * The key derivation functions a challenge may use, each with its secure defaults and bounds. PBKDF2
 * comes from altcha-lib-java, Argon2id from Bouncy Castle through the library's KDF interface.
 */
enum Algorithm {
    PBKDF2_SHA256("PBKDF2/SHA-256", Profile.PBKDF2),
    PBKDF2_SHA384("PBKDF2/SHA-384", Profile.PBKDF2),
    PBKDF2_SHA512("PBKDF2/SHA-512", Profile.PBKDF2),
    ARGON2ID("ARGON2ID", Profile.ARGON2ID);

    private final String value;
    private final Profile profile;

    Algorithm(String value, Profile profile) {
        this.value = value;
        this.profile = profile;
    }

    /** The name in the challenge and in the admin console. */
    String value() {
        return value;
    }

    Profile profile() {
        return profile;
    }

    boolean memoryHard() {
        return profile == Profile.ARGON2ID;
    }

    Altcha.KeyDerivationFunction kdf() {
        return memoryHard() ? Argon2Kdf.INSTANCE : Altcha.pbkdf2();
    }

    static Optional<Algorithm> of(String value) {
        return Arrays.stream(values()).filter(algorithm -> algorithm.value.equals(value)).findFirst();
    }

    static List<String> names() {
        return Arrays.stream(values()).map(Algorithm::value).toList();
    }

    /**
     * Defaults and bounds of one family. {@code workLimit} caps the expected work of the slowest
     * allowed challenge: (most attempts + 1) x cost, times the memory in KiB for Argon2id.
     */
    record Profile(Bound cost, Bound memoryCost, Bound parallelism, Bound counterMin, Bound counterMax, long workLimit) {

        // The server derives one key of this cost per rendered form, so the ceiling also caps that work.
        static final Profile PBKDF2 = new Profile(new Bound(5_000, 1_000, 20_000), new Bound(0, 0, 0),
                new Bound(1, 1, 1), new Bound(200, 1, 5_000), new Bound(1_000, 1, 5_000), 20_000_000L);

        // m=19456 KiB, t=2, p=1 is one of the minimum Argon2id configurations of the OWASP Password
        // Storage Cheat Sheet; here it is the cost of every single attempt.
        static final Profile ARGON2ID = new Profile(new Bound(2, 1, 8), new Bound(19_456, 8_192, 262_144),
                new Bound(1, 1, 4), new Bound(1, 1, 200), new Bound(20, 1, 200), 16_777_216L);

        Work defaults(Algorithm algorithm) {
            return new Work(algorithm, cost.fallback(), memoryCost.fallback(), parallelism.fallback(),
                    counterMin.fallback(), counterMax.fallback());
        }
    }
}
