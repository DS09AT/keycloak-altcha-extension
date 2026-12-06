// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static io.github.ds09at.keycloak.altcha.Fixtures.KEY_SECRET;
import static io.github.ds09at.keycloak.altcha.Fixtures.OLD_KEY_SECRET;
import static io.github.ds09at.keycloak.altcha.Fixtures.OLD_SECRET;
import static io.github.ds09at.keycloak.altcha.Fixtures.SECRET;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;

class KeyRingTest {

    private static KeyRing ring(String secret, String keySecret, String previous, String previousKey) {
        return KeyRing.of(new KeyRing.Options(secret, keySecret, previous, previousKey));
    }

    private static String message(String secret, String keySecret, String previous, String previousKey) {
        return assertThrows(IllegalArgumentException.class, () -> ring(secret, keySecret, previous, previousKey)).getMessage();
    }

    @Test
    void noSecretsMeansUnavailable() {
        assertFalse(ring(null, " ", "", null).isAvailable());
        assertFalse(KeyRing.EMPTY.isAvailable());
    }

    @Test
    void currentPairIssuesAndVerifies() {
        KeyRing ring = ring(" " + SECRET + "\n", KEY_SECRET, null, null);
        assertTrue(ring.isAvailable());
        assertEquals(new SecretPair(SECRET, KEY_SECRET), ring.issuing());
        assertEquals(List.of(new SecretPair(SECRET, KEY_SECRET)), ring.accepted());
    }

    @Test
    void previousPairOnlyVerifies() {
        KeyRing ring = ring(SECRET, KEY_SECRET, OLD_SECRET, OLD_KEY_SECRET);
        assertEquals(Fixtures.CURRENT, ring.issuing());
        assertEquals(List.of(Fixtures.CURRENT, Fixtures.PREVIOUS), ring.accepted());
    }

    @Test
    void halfAPairIsRejected() {
        assertEquals("hmac-secret and hmac-key-secret must be set together", message(SECRET, null, null, null));
        assertEquals("hmac-secret and hmac-key-secret must be set together", message(null, KEY_SECRET, null, null));
        assertEquals("hmac-secret-previous and hmac-key-secret-previous must be set together",
                message(SECRET, KEY_SECRET, OLD_SECRET, null));
    }

    @Test
    void previousPairNeedsACurrentPair() {
        assertEquals("hmac-secret-previous requires hmac-secret", message(null, null, OLD_SECRET, OLD_KEY_SECRET));
    }

    @Test
    void malformedOrShortSecretsAreRejected() {
        assertEquals("hmac-secret is not valid Base64", message("not base64!", KEY_SECRET, null, null));
        String short31 = Base64.getEncoder().encodeToString(new byte[31]);
        assertEquals("hmac-key-secret must decode to at least 32 bytes", message(SECRET, short31, null, null));
    }

    @Test
    void everySecretNeedsItsOwnValue() {
        assertEquals("every HMAC secret option needs its own value", message(SECRET, SECRET, null, null));
        assertEquals("every HMAC secret option needs its own value", message(SECRET, KEY_SECRET, KEY_SECRET, OLD_KEY_SECRET));
        assertEquals("every HMAC secret option needs its own value", message(SECRET, KEY_SECRET, OLD_SECRET, SECRET));
    }

    @Test
    void secretsStayOutOfToString() {
        assertFalse(Fixtures.CURRENT.toString().contains(SECRET));
        assertFalse(new KeyRing.Options(SECRET, KEY_SECRET, null, null).toString().contains(SECRET));
    }
}
