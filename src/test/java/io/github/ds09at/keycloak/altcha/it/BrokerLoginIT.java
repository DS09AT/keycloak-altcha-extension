// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.MountableFile;

/**
 * First broker login: linking an external identity to an existing account asks for that account's
 * password, so the re-authentication form gets the same protection as the login form.
 */
class BrokerLoginIT {

    private static GenericContainer<?> keycloak;
    private static String base;
    private static AdminClient admin;

    @BeforeAll
    @SuppressWarnings("unchecked")
    static void start() throws Exception {
        keycloak = KeycloakContainers.withTestRealm(KeycloakContainers.keycloak())
                .withCopyFileToContainer(MountableFile.forClasspathResource("it/realm-idp.json"),
                        "/opt/keycloak/data/import/realm-idp.json")
                .withCommand("start-dev", "--import-realm");
        keycloak.start();
        base = KeycloakContainers.url(keycloak);
        admin = new AdminClient(base);

        admin.raw("POST", "/authentication/flows/first%20broker%20login/copy", "{\"newName\":\"broker-altcha\"}");
        List<Map<String, Object>> executions = (List<Map<String, Object>>) admin.json("/authentication/flows/broker-altcha/executions");
        Map<String, Object> builtIn = executions.stream()
                .filter(e -> "idp-username-password-form".equals(e.get("providerId"))).findFirst().orElseThrow();
        String parent = parentOf(executions, builtIn);
        admin.raw("DELETE", "/authentication/executions/" + builtIn.get("id"), null);
        admin.raw("POST", "/authentication/flows/" + FormClient.encode(parent).replace("+", "%20") + "/executions/execution",
                "{\"provider\":\"altcha-idp-username-password-form\"}");
        executions = (List<Map<String, Object>>) admin.json("/authentication/flows/broker-altcha/executions");
        Map<String, Object> added = executions.stream()
                .filter(e -> "altcha-idp-username-password-form".equals(e.get("providerId"))).findFirst().orElseThrow();
        added.put("requirement", "REQUIRED");
        admin.raw("PUT", "/authentication/flows/broker-altcha/executions", JsonSerialization.writeValueAsString(added));
        admin.raw("POST", "/authentication/executions/" + added.get("id") + "/raise-priority", null);

        Map<String, Object> idp = Map.of("alias", "idp", "providerId", "oidc", "enabled", true,
                "firstBrokerLoginFlowAlias", "broker-altcha",
                "config", Map.of("clientId", "broker", "clientSecret", "it-broker-client-secret",
                        "clientAuthMethod", "client_secret_post",
                        "authorizationUrl", base + "/realms/idp/protocol/openid-connect/auth",
                        "tokenUrl", "http://localhost:8080/realms/idp/protocol/openid-connect/token",
                        "defaultScope", "openid email profile", "validateSignature", "false", "syncMode", "IMPORT"));
        admin.raw("POST", "/identity-provider/instances", JsonSerialization.writeValueAsString(idp));
    }

    private static String parentOf(List<Map<String, Object>> executions, Map<String, Object> child) {
        int level = ((Number) child.get("level")).intValue();
        String parent = null;
        for (Map<String, Object> execution : executions) {
            if (execution == child) {
                return parent;
            }
            if (Boolean.TRUE.equals(execution.get("authenticationFlow")) && ((Number) execution.get("level")).intValue() == level - 1) {
                parent = (String) execution.get("displayName");
            }
        }
        throw new IllegalStateException("no parent flow");
    }

    private static String warnings() {
        return String.join("\n", keycloak.getLogs().lines().filter(l -> l.contains("WARN") || l.contains("ERROR")).toList());
    }

    private static String visible(String page) {
        String text = page.replaceAll("(?s)<head>.*</head>", "").replaceAll("(?s)<[^>]+>", " ").replaceAll("\\s+", " ");
        return text.substring(0, Math.min(800, text.length()));
    }

    @AfterAll
    static void stop() {
        keycloak.stop();
    }

    @Test
    void reauthenticationToLinkAnAccountNeedsAProofOfWork() throws Exception {
        admin.clearFailures();
        admin.clearEvents();
        FormClient client = new FormClient(base).openLogin().follow("/broker/idp/login");
        client.submit(Map.of("username", "user-a", "password", "Idp-pass-1"));
        assertTrue(client.page.contains("linkAccount"), () -> "account exists: confirm link page\n" + client.location + "\n" + visible(client.page) + "\n" + warnings());
        client.submit(Map.of("submitAction", "linkAccount"));
        assertTrue(client.hasScript(), "re-authentication form carries the bot check");

        for (int i = 0; i < 6; i++) {
            client.submit(Map.of("username", "user-a", "password", "wrong-" + i));
        }
        assertEquals(0, admin.failures("user-a"));

        client.submit(Map.of("username", "user-a", "password", "Correct-horse-1", "altcha", client.solvedPayload()));
        assertTrue(client.location.contains("/realms/test/account/"), client.location);
        List<?> links = (List<?>) admin.json("/users/" + admin.userId("user-a") + "/federated-identity");
        assertEquals(1, links.size());
        assertFalse(admin.events().stream().noneMatch(e -> e.get("details") instanceof Map<?, ?> d
                && "passed".equals(d.get("bot_check"))));
    }
}
