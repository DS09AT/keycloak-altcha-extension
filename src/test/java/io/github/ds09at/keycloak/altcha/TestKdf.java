// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import org.altcha.altcha.v2.Altcha;

/** Gives the integration tests the extension's key derivation for an algorithm name. */
public final class TestKdf {

    private TestKdf() {
    }

    public static Altcha.KeyDerivationFunction of(String algorithm) {
        return Algorithm.of(algorithm).orElseThrow().kdf();
    }
}
