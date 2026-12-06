// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;

/** Two Keycloak nodes in one cluster: a solution accepted on one node is refused on the other. */
class ClusterReplayIT {

    private static final Network NETWORK = Network.newNetwork();
    private static GenericContainer<?> postgres;
    private static GenericContainer<?> node1;
    private static GenericContainer<?> node2;

    private static GenericContainer<?> node(String alias) {
        return KeycloakContainers.keycloak()
                .withNetwork(NETWORK).withNetworkAliases(alias)
                .withEnv("KC_DB", "postgres")
                .withEnv("KC_DB_URL", "jdbc:postgresql://postgres:5432/keycloak")
                .withEnv("KC_DB_USERNAME", "keycloak")
                .withEnv("KC_DB_PASSWORD", "keycloak")
                .withEnv("KC_CACHE", "ispn")
                .withEnv("KC_HTTP_ENABLED", "true")
                .withEnv("KC_HOSTNAME_STRICT", "false")
                .withEnv("KC_HEALTH_ENABLED", "true");
    }

    @BeforeAll
    static void start() {
        postgres = new GenericContainer<>(System.getProperty("postgres.image")).withNetwork(NETWORK).withNetworkAliases("postgres")
                .withEnv("POSTGRES_DB", "keycloak").withEnv("POSTGRES_USER", "keycloak")
                .withEnv("POSTGRES_PASSWORD", "keycloak")
                .waitingFor(Wait.forLogMessage(".*database system is ready to accept connections.*", 2));
        postgres.start();
        node1 = KeycloakContainers.withTestRealm(node("node1")).withCommand("start", "--import-realm");
        node1.start();
        node2 = node("node2").withCommand("start").waitingFor(Wait.forHttp("/realms/test").forStatusCode(200));
        node2.start();
    }

    @AfterAll
    static void stop() {
        node2.stop();
        node1.stop();
        postgres.stop();
        NETWORK.close();
    }

    @Test
    void solutionAcceptedOnOneNodeIsRefusedOnTheOther() throws Exception {
        String url1 = KeycloakContainers.url(node1);
        String url2 = KeycloakContainers.url(node2);
        AdminClient admin = new AdminClient(url1);
        admin.clearEvents();
        admin.clearFailures();

        FormClient first = new FormClient(url1).openLogin();
        String payload = first.solvedPayload();
        first.submit(Map.of("username", "user-a", "password", "wrong", "altcha", payload));
        assertEquals(1, admin.failures("user-a"));

        // The same login session continues on node 2, as behind a load balancer without sticky sessions.
        first.submitVia(url2, Map.of("username", "user-a", "password", "wrong", "altcha", payload));
        assertTrue(first.hasScript(), "node 2 answers with the form and a fresh challenge");
        assertEquals(1, admin.failures("user-a"), "the replay on node 2 must not reach the password check");
        assertTrue(admin.events().stream().anyMatch(e -> e.get("details") instanceof Map<?, ?> d
                && "replayed".equals(d.get("bot_check"))));
    }
}
