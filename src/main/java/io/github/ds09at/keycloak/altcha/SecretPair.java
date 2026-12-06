// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

/**
 * The two HMAC secrets ALTCHA uses in deterministic mode: one signs the challenge parameters, the other
 * the derived key the browser has to find.
 */
record SecretPair(String signatureSecret, String keySignatureSecret) {

    @Override
    public String toString() {
        return "SecretPair[redacted]";
    }
}
