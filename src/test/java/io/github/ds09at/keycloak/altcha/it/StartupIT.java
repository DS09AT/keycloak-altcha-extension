// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import static org.junit.jupiter.api.Assertions.assertFalse;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;

/** A malformed secret stops the server instead of running with a weakened check. */
class StartupIT {

    /** Deliberately unusable: valid Base64 of the 5-byte word "short", far below the 32-byte minimum. */
    private static final String TOO_SHORT_SECRET = "c2hvcnQ=";

    @Test
    void malformedSecretStopsStartup() throws InterruptedException {
        try (GenericContainer<?> keycloak = KeycloakContainers.keycloak()
                .withEnv("KC_SPI_ALTCHA__DEFAULT__HMAC_SECRET", TOO_SHORT_SECRET)
                .withCommand("start-dev")
                .waitingFor(Wait.forLogMessage(".*hmac-secret must decode to at least 32 bytes.*", 1)
                        .withStartupTimeout(Duration.ofMinutes(2)))) {
            keycloak.start();
            Instant deadline = Instant.now().plusSeconds(60);
            while (keycloak.isRunning() && Instant.now().isBefore(deadline)) {
                Thread.sleep(500);
            }
            assertFalse(keycloak.isRunning(), "Keycloak must stop on a malformed secret");
        }
    }
}
