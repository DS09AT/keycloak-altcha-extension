// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;

import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.MountableFile;

/** Keycloak with the provider JAR built by this project, configured through its server options only. */
final class KeycloakContainers {

    /** Fresh random secrets per test run, so no secret value lives in the repository. */
    static final String SECRET = randomSecret();
    static final String KEY_SECRET = randomSecret();

    private KeycloakContainers() {
    }

    static GenericContainer<?> keycloak() {
        return new GenericContainer<>(System.getProperty("keycloak.image"))
                .withCopyFileToContainer(MountableFile.forHostPath(Path.of(System.getProperty("provider.jar"))),
                        "/opt/keycloak/providers/altcha.jar")
                .withEnv("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
                .withEnv("KC_BOOTSTRAP_ADMIN_PASSWORD", "admin")
                .withEnv("KC_SPI_ALTCHA__DEFAULT__HMAC_SECRET", SECRET)
                .withEnv("KC_SPI_ALTCHA__DEFAULT__HMAC_KEY_SECRET", KEY_SECRET)
                .withExposedPorts(8080)
                .withStartupTimeout(Duration.ofMinutes(4));
    }

    static GenericContainer<?> withTestRealm(GenericContainer<?> keycloak) {
        return keycloak
                .withCopyFileToContainer(MountableFile.forClasspathResource("it/realm-test.json"),
                        "/opt/keycloak/data/import/realm-test.json")
                .waitingFor(Wait.forHttp("/realms/test").forStatusCode(200));
    }

    private static String randomSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    static String url(GenericContainer<?> keycloak) {
        return "http://" + keycloak.getHost() + ":" + keycloak.getMappedPort(8080);
    }
}
