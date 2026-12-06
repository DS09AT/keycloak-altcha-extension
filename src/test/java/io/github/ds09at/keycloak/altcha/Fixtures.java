// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;
import java.util.Random;

import org.altcha.altcha.v2.Altcha;

/** Challenges from the issuer under test, solved with the official library's own solver. */
final class Fixtures {

    // Obvious dummy values for unit tests: 32 repeated letters each.
    static final String SECRET = Base64.getEncoder().encodeToString("s".repeat(32).getBytes(StandardCharsets.UTF_8));
    static final String KEY_SECRET = Base64.getEncoder().encodeToString("k".repeat(32).getBytes(StandardCharsets.UTF_8));
    static final String OLD_SECRET = Base64.getEncoder().encodeToString("o".repeat(32).getBytes(StandardCharsets.UTF_8));
    static final String OLD_KEY_SECRET = Base64.getEncoder().encodeToString("p".repeat(32).getBytes(StandardCharsets.UTF_8));
    static final SecretPair CURRENT = new SecretPair(SECRET, KEY_SECRET);
    static final SecretPair PREVIOUS = new SecretPair(OLD_SECRET, OLD_KEY_SECRET);
    static final KeyRing KEYS = KeyRing.of(new KeyRing.Options(SECRET, KEY_SECRET, null, null));
    static final KeyRing ROTATED = KeyRing.of(new KeyRing.Options(SECRET, KEY_SECRET, OLD_SECRET, OLD_KEY_SECRET));
    static final String REALM = "realm-id";
    static final String EXECUTION = "execution-id";
    static final String TAB = "tab-id";
    static final Binding LOGIN = new Binding(REALM, Purpose.LOGIN, EXECUTION, TAB);
    /** Cheap settings, so the library solves a challenge in milliseconds. */
    static final Settings CHEAP = Settings.fromConfig(Map.of(Settings.COST, "1000", Settings.COUNTER_MIN, "1",
            Settings.COUNTER_MAX, "3"));
    /** The smallest Argon2id work the bounds allow, so tests solve it quickly. */
    static final Settings CHEAP_ARGON2 = Settings.fromConfig(Map.of(Settings.ALGORITHM, "ARGON2ID", Settings.COST, "1",
            Settings.MEMORY_COST, "8192", Settings.COUNTER_MIN, "1", Settings.COUNTER_MAX, "2"));
    static final DerivationBudget BUDGET = new DerivationBudget(64);

    private Fixtures() {
    }

    static Clock clock() {
        return Clock.fixed(Instant.now(), ZoneOffset.UTC);
    }

    static String challenge(SecretPair secrets, Binding binding) {
        return challenge(CHEAP, secrets, binding);
    }

    static String challenge(Settings settings, SecretPair secrets, Binding binding) {
        return new ChallengeIssuer(new Random(1), clock()).issue(settings, secrets, binding, BUDGET).orElseThrow();
    }

    static Altcha.Challenge parse(String challengeJson) throws Exception {
        String payload = "{\"challenge\":" + challengeJson + ",\"solution\":{\"counter\":0,\"derivedKey\":\"00\"}}";
        return Altcha.parsePayload(base64(payload)).challenge();
    }

    static String solve(String challengeJson) throws Exception {
        Altcha.Challenge challenge = parse(challengeJson);
        Altcha.Solution solution = Altcha.solveChallenge(challenge,
                Algorithm.of(challenge.parameters().algorithm()).orElseThrow().kdf());
        return payload(challengeJson, solution.counter(), solution.derivedKey(), "12.4");
    }

    static String payload(String challengeJson, long counter, String derivedKey, String time) {
        String timeField = time == null ? "" : ",\"time\":" + time;
        return base64("{\"challenge\":" + challengeJson + ",\"solution\":{\"counter\":" + counter
                + ",\"derivedKey\":\"" + derivedKey + "\"" + timeField + "}}");
    }

    static Work work(String... config) {
        Map<String, String> values = new java.util.HashMap<>();
        for (int i = 0; i < config.length; i += 2) {
            values.put(config[i], config[i + 1]);
        }
        return Settings.fromConfig(values).work();
    }

    static String base64(String json) {
        return Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
