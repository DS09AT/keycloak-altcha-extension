// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.models.utils.TimeBasedOTP;
import org.keycloak.util.JsonSerialization;
import org.testcontainers.containers.GenericContainer;

/**
 * Every protected flow against a real Keycloak: without a valid proof of work the built-in step never
 * runs, so no failure is counted, no reset mail is sent and no account is created.
 */
class BotCheckFlowsIT {

    private static final String PASSWORD = "Correct-horse-1";
    private static final String BROWSER = "browser-altcha";
    private static final String IDENTITY_FIRST = "browser-altcha-identity-first";
    private static GenericContainer<?> keycloak;
    private static String base;
    private static AdminClient admin;

    @BeforeAll
    static void start() throws Exception {
        keycloak = KeycloakContainers.withTestRealm(KeycloakContainers.keycloak()).withCommand("start-dev", "--import-realm");
        keycloak.start();
        base = KeycloakContainers.url(keycloak);
        admin = new AdminClient(base);
    }

    @AfterAll
    static void stop() {
        keycloak.stop();
    }

    @BeforeEach
    void reset() throws Exception {
        admin = new AdminClient(base);
        admin.clearFailures();
        admin.clearEvents();
    }

    private static Map<String, String> fields(String... pairs) {
        Map<String, String> fields = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            fields.put(pairs[i], pairs[i + 1]);
        }
        return fields;
    }

    private static List<Map<String, Object>> events(Predicate<Map<String, Object>> filter) throws Exception {
        return admin.events().stream().filter(filter).toList();
    }

    private static String detail(Map<String, Object> event, String name) {
        Object details = event.get("details");
        return details instanceof Map<?, ?> map ? (String) map.get(name) : null;
    }

    @Test
    void loginWithoutProofOfWorkNeverCountsAFailedLogin() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        assertTrue(client.hasScript());
        for (int i = 0; i < 8; i++) {
            client.submit(fields("username", "user-a", "password", "wrong-" + i));
        }
        assertEquals(0, admin.failures("user-a"));
        assertTrue(client.page.contains("We could not confirm"));
        List<Map<String, Object>> refused = events(e -> "bot_check_failed".equals(e.get("error")));
        assertEquals(8, refused.size());
        assertEquals("missing", detail(refused.get(0), "bot_check"));
    }

    @Test
    void passkeyAssertionWithoutProofOfWorkIsRefusedBeforeAnyUserLookup() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        for (int i = 0; i < 6; i++) {
            client.submit(fields("username", "user-a", "authenticatorData", "AAAA", "clientDataJSON", "AAAA",
                    "signature", "AAAA", "credentialId", "AAAA", "userHandle", "AAAA"));
        }
        assertEquals(0, admin.failures("user-a"));
        assertEquals(6, events(e -> "bot_check_failed".equals(e.get("error"))).size());
    }

    @Test
    void validProofOfWorkCountsAWrongPasswordOnceAndCannotBeReplayed() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        String payload = client.solvedPayload();
        client.submit(fields("username", "user-a", "password", "wrong", "altcha", payload));
        assertEquals(1, admin.failures("user-a"));
        assertTrue(client.hasScript(), "the form comes back with a fresh challenge");

        client.submit(fields("username", "user-a", "password", "wrong", "altcha", payload));
        assertEquals(1, admin.failures("user-a"));
        assertEquals(1, events(e -> "replayed".equals(detail(e, "bot_check"))).size());
    }

    @Test
    void solutionFromAnotherLoginSessionIsRefusedWithoutCountingAFailure() throws Exception {
        admin.clearEvents();
        admin.clearFailures();
        String otherSession = new FormClient(base).openLogin().solvedPayload();
        FormClient client = new FormClient(base).openLogin();
        client.submit(fields("username", "user-a", "password", "wrong", "altcha", otherSession));
        assertEquals(0, admin.failures("user-a"));
        assertEquals(1, events(e -> "wrong_purpose".equals(detail(e, "bot_check"))).size());
    }

    @Test
    void solutionIsBoundToItsForm() throws Exception {
        String loginPayload = new FormClient(base).openLogin().solvedPayload();
        FormClient reset = new FormClient(base).openLogin().follow("reset-credentials");
        assertTrue(reset.hasScript());
        reset.submit(fields("username", "user-a", "altcha", loginPayload));
        assertEquals(1, events(e -> "wrong_purpose".equals(detail(e, "bot_check"))).size());
        assertTrue(events(e -> String.valueOf(e.get("type")).startsWith("SEND_RESET_PASSWORD")).isEmpty());
    }

    @Test
    void resetWithoutProofOfWorkSendsNoMailButWithOneTriesTo() throws Exception {
        FormClient reset = new FormClient(base).openLogin().follow("reset-credentials");
        reset.submit(fields("username", "user-a"));
        assertTrue(events(e -> String.valueOf(e.get("type")).startsWith("SEND_RESET_PASSWORD")).isEmpty());

        reset.submit(fields("username", "user-a", "altcha", reset.solvedPayload()));
        List<Map<String, Object>> sent = events(e -> String.valueOf(e.get("type")).startsWith("SEND_RESET_PASSWORD"));
        assertEquals(1, sent.size(), "no SMTP server: the attempt is SEND_RESET_PASSWORD_ERROR");
        assertEquals("passed", detail(sent.get(0), "bot_check"));
    }

    @Test
    void resetWithCancelAndWithoutProofOfWorkSendsNoMail() throws Exception {
        FormClient reset = new FormClient(base).openLogin().follow("reset-credentials");
        reset.submit(fields("username", "user-a", "cancel", "on"));
        assertTrue(events(e -> String.valueOf(e.get("type")).startsWith("SEND_RESET_PASSWORD")).isEmpty());
        assertTrue(reset.page.contains("We could not confirm"));
        List<Map<String, Object>> refused = events(e -> "bot_check_failed".equals(e.get("error")));
        assertEquals(1, refused.size());
        assertEquals("missing", detail(refused.get(0), "bot_check"));

        reset.submit(fields("username", "user-a", "altcha", reset.solvedPayload()));
        assertEquals(1, events(e -> String.valueOf(e.get("type")).startsWith("SEND_RESET_PASSWORD")).size());
    }

    @Test
    void cancelOnTheLoginFormEndsTheFlowWithoutCountingAFailure() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        client.submit(fields("username", "user-a", "password", "wrong", "cancel", "on"));
        assertTrue(client.location.contains("error=access_denied"), client.location);
        assertEquals(0, admin.failures("user-a"));
        assertTrue(events(e -> "bot_check_failed".equals(e.get("error"))).isEmpty());
    }

    private static Map<String, String> registrationForm(String username, String confirmation) {
        return fields("username", username, "email", username + "@example.test", "firstName", "It", "lastName", "Reg",
                "password", "Correct-horse-2", "password-confirm", confirmation);
    }

    @Test
    void rejectedRegistrationNeverCountsAgainstTheRememberedUser() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        client.submit(fields("username", "user-a", "password", "wrong", "altcha", client.solvedPayload()));
        assertEquals(1, admin.failures("user-a"));
        client.follow("registration");
        for (int i = 0; i < 6; i++) {
            client.submit(registrationForm("it-remembered", "Correct-horse-2"));
        }
        assertTrue(client.page.contains("We could not confirm"));
        assertEquals(1, admin.failures("user-a"));
        assertFalse(admin.userExists("it-remembered"));

        FormClient login = new FormClient(base).openLogin();
        login.submit(fields("username", "user-a", "password", PASSWORD, "altcha", login.solvedPayload()));
        assertTrue(login.location.contains("/realms/test/account/"), login.location);
    }

    @Test
    void solvedRegistrationWithOtherErrorsNeverCountsAgainstTheRememberedUser() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        client.submit(fields("username", "user-a", "password", "wrong", "altcha", client.solvedPayload()));
        assertEquals(1, admin.failures("user-a"));
        client.follow("registration");
        Map<String, String> mismatch = registrationForm("it-mismatch", "Other-horse-3");
        mismatch.put("altcha", client.solvedPayload());
        client.submit(mismatch);
        assertFalse(admin.userExists("it-mismatch"));
        assertEquals(1, admin.failures("user-a"));
    }

    @Test
    void solutionFromTheUsernameStepIsRefusedOnThePasswordStep() throws Exception {
        useBrowserFlow(IDENTITY_FIRST);
        try {
            String usernameStepPayload = new FormClient(base).openLogin().solvedPayload();
            FormClient client = new FormClient(base).openLogin();
            client.submit(fields("username", "user-a", "altcha", client.solvedPayload()));
            assertTrue(client.page.contains("name=\"password\""), "the password step follows");
            client.submit(fields("password", "wrong", "altcha", usernameStepPayload));
            assertEquals(0, admin.failures("user-a"));
            List<Map<String, Object>> refused = events(e -> "bot_check_failed".equals(e.get("error")));
            assertEquals(1, refused.size());
            assertEquals("wrong_purpose", detail(refused.get(0), "bot_check"));

            client.submit(fields("password", PASSWORD, "altcha", client.solvedPayload()));
            assertTrue(client.location.contains("/realms/test/account/"), client.location);
        } finally {
            useBrowserFlow(BROWSER);
        }
    }

    private static void useBrowserFlow(String alias) throws Exception {
        admin.raw("PUT", "", JsonSerialization.writeValueAsString(Map.of("browserFlow", alias)));
    }

    @Test
    void registrationNeedsAProofOfWork() throws Exception {
        FormClient registration = new FormClient(base).openLogin().follow("registration");
        assertTrue(registration.hasScript());
        Map<String, String> form = fields("username", "it-reg", "email", "it-reg@example.test", "firstName", "It",
                "lastName", "Reg", "password", "Correct-horse-2", "password-confirm", "Correct-horse-2");
        registration.submit(form);
        assertFalse(admin.userExists("it-reg"));
        assertTrue(registration.page.contains("We could not confirm"));

        form.put("altcha", registration.solvedPayload());
        registration.submit(form);
        assertTrue(admin.userExists("it-reg"));
    }

    @Test
    void loginEventAfterSecondFactorCarriesTheResult() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        client.submit(fields("username", "user-otp", "password", PASSWORD, "altcha", client.solvedPayload()));
        assertTrue(client.page.contains("otp"), "second factor requested");
        String code = new TimeBasedOTP("HmacSHA1", 6, 30, 1).generateTOTP("it-totp-secret-0123456789");
        client.submit(fields("otp", code));
        assertTrue(client.location.contains("/realms/test/account/"), client.location);
        Map<String, Object> login = events(e -> "LOGIN".equals(e.get("type"))).get(0);
        assertEquals("passed", detail(login, "bot_check"));
        assertEquals("enforce", detail(login, "bot_check_mode"));
        assertEquals("42", detail(login, "bot_check_ms"));
    }

    @Test
    void monitorModeLetsRequestsThroughUntilItsEndDate() throws Exception {
        Map<String, Object> config = configOf("altcha-username-password-form");
        String id = (String) config.get("id");
        try {
            config.put("config", Map.of("mode", "monitor", "monitorUntil", LocalDate.now(ZoneOffset.UTC).toString()));
            admin.raw("PUT", "/authentication/config/" + id, JsonSerialization.writeValueAsString(config));
            new FormClient(base).openLogin().submit(fields("username", "user-a", "password", "wrong"));
            assertEquals(1, admin.failures("user-a"));
            Map<String, Object> event = events(e -> "LOGIN_ERROR".equals(e.get("type"))).get(0);
            assertEquals("missing", detail(event, "bot_check"));
            assertEquals("monitor", detail(event, "bot_check_mode"));

            admin.clearFailures();
            config.put("config", Map.of("mode", "monitor", "monitorUntil", "2020-01-01"));
            admin.raw("PUT", "/authentication/config/" + id, JsonSerialization.writeValueAsString(config));
            new FormClient(base).openLogin().submit(fields("username", "user-a", "password", "wrong"));
            assertEquals(0, admin.failures("user-a"), "a past end date enforces");
        } finally {
            config.put("config", Map.of("mode", "enforce"));
            admin.raw("PUT", "/authentication/config/" + id, JsonSerialization.writeValueAsString(config));
        }
    }

    @Test
    void argon2idStepIssuesAndAcceptsMemoryHardChallenges() throws Exception {
        Map<String, Object> config = configOf("altcha-username-password-form");
        String id = (String) config.get("id");
        try {
            config.put("config", Map.of("mode", "enforce", "algorithm", "ARGON2ID", "cost", "1", "memoryCost", "8192",
                    "counterMin", "1", "counterMax", "2"));
            admin.raw("PUT", "/authentication/config/" + id, JsonSerialization.writeValueAsString(config));
            FormClient client = new FormClient(base).openLogin();
            assertEquals("ARGON2ID", client.challengeAlgorithm());
            String payload = client.solvedPayload();
            client.submit(fields("username", "user-a", "password", "wrong", "altcha", payload));
            assertEquals(1, admin.failures("user-a"));
            client.submit(fields("username", "user-a", "password", "wrong", "altcha", payload));
            assertEquals(1, admin.failures("user-a"), "a replayed Argon2id solution is refused before the password check");
            client.submit(fields("username", "user-a", "password", PASSWORD, "altcha", client.solvedPayload()));
            assertTrue(client.location.contains("/realms/test/account/"), client.location);
        } finally {
            config.put("config", Map.of("mode", "enforce"));
            admin.raw("PUT", "/authentication/config/" + id, JsonSerialization.writeValueAsString(config));
        }
    }

    @Test
    void adminConsoleShowsEveryKeyAndExportsNoSecret() throws Exception {
        Map<?, ?> description = (Map<?, ?>) admin.json("/authentication/config-description/altcha-username-password-form");
        List<?> properties = (List<?>) description.get("properties");
        assertEquals(List.of("mode", "monitorUntil", "display", "start", "hideFooter", "algorithm", "cost", "memoryCost",
                "parallelism", "counterMin", "counterMax", "expirySeconds"),
                properties.stream().map(p -> ((Map<?, ?>) p).get("name")).toList());
        FormClient german = new FormClient(base).get("/resources/test/admin/de");
        assertTrue(german.page.contains("Höchstanzahl Versuche"), "the admin console gets the German labels");
        String export = admin.raw("POST", "/partial-export?exportClients=true&exportGroupsAndRoles=true", null);
        assertFalse(export.contains(KeycloakContainers.SECRET));
        assertFalse(export.contains(KeycloakContainers.KEY_SECRET));
        assertTrue(export.contains("altcha-username-password-form"));
    }

    @Test
    void widgetAssetsAreServedFromTheThemeResources() throws Exception {
        FormClient client = new FormClient(base).openLogin();
        String script = client.scriptUrl();
        for (String asset : List.of("altcha-bot-check.js", "altcha.min.js", "pbkdf2.js", "LICENSE.txt")) {
            FormClient fetch = new FormClient(base).get(script.substring(0, script.lastIndexOf('/') + 1) + asset);
            assertFalse(fetch.page.isEmpty(), asset);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> configOf(String providerId) throws Exception {
        List<Map<String, Object>> executions = (List<Map<String, Object>>) admin.json("/authentication/flows/browser-altcha/executions");
        String configId = executions.stream().filter(e -> providerId.equals(e.get("providerId"))).findFirst()
                .map(e -> (String) e.get("authenticationConfig")).orElseThrow();
        return (Map<String, Object>) admin.json("/authentication/config/" + configId);
    }
}
