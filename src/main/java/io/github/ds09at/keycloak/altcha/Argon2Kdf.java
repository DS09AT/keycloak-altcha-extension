// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import org.altcha.altcha.v2.Altcha;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Argon2id for altcha-lib-java, computed by Bouncy Castle, as in the library's own Argon2 example. The
 * parameters map one to one onto those the ALTCHA widget passes to its Argon2id worker.
 */
final class Argon2Kdf implements Altcha.KeyDerivationFunction {

    static final Argon2Kdf INSTANCE = new Argon2Kdf();

    private Argon2Kdf() {
    }

    @Override
    public Altcha.DeriveKeyResult deriveKey(Altcha.ChallengeParameters parameters, byte[] salt, byte[] password) {
        Argon2Parameters argon2 = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withIterations(parameters.cost())
                .withMemoryAsKB(parameters.memoryCost())
                .withParallelism(parameters.parallelism())
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(argon2);
        byte[] derivedKey = new byte[parameters.keyLength()];
        generator.generateBytes(password, derivedKey);
        return new Altcha.DeriveKeyResult(derivedKey);
    }
}
