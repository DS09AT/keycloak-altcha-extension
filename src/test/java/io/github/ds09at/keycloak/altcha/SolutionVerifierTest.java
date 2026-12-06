// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static io.github.ds09at.keycloak.altcha.Fixtures.CURRENT;
import static io.github.ds09at.keycloak.altcha.Fixtures.KEYS;
import static io.github.ds09at.keycloak.altcha.Fixtures.LOGIN;
import static io.github.ds09at.keycloak.altcha.Fixtures.PREVIOUS;
import static io.github.ds09at.keycloak.altcha.Fixtures.REALM;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.Map;

import org.altcha.altcha.v2.Altcha;
import org.junit.jupiter.api.Test;

class SolutionVerifierTest {

    private final Map<String, Long> claimed = new HashMap<>();
    private final SolutionVerifier.SingleUse store = (key, lifespan) -> claimed.putIfAbsent(key, lifespan) == null;
    private final SolutionVerifier verifier = new SolutionVerifier(Fixtures.clock());

    private SolutionVerifier.Result verify(String payload) {
        return verify(payload, KEYS, LOGIN, Fixtures.CHEAP.work());
    }

    private SolutionVerifier.Result verify(String payload, KeyRing keys, Binding binding, Work work) {
        return verifier.verify(payload, keys, binding, work, store);
    }

    @Test
    void validSolutionPassesOnceAndIsClaimedForItsLifetime() throws Exception {
        String challenge = Fixtures.challenge(CURRENT, LOGIN);
        String payload = Fixtures.solve(challenge);

        SolutionVerifier.Result first = verify(payload);
        assertTrue(first.passed());
        assertEquals(12, first.solveMillis());
        String signature = Fixtures.parse(challenge).signature();
        assertEquals(Map.of("altcha:" + REALM + ":" + signature, 300L + 1 + SolutionVerifier.SKEW_MARGIN_SECONDS), claimed);

        assertEquals(Outcome.REPLAYED, verify(payload).outcome());
    }

    @Test
    void missingSecretsMakeTheCheckUnavailable() {
        assertEquals(Outcome.UNAVAILABLE, verify("x", KeyRing.EMPTY, LOGIN, Fixtures.CHEAP.work()).outcome());
    }

    @Test
    void absentOrBlankPayloadIsMissing() {
        assertEquals(Outcome.MISSING, verify(null).outcome());
        assertEquals(Outcome.MISSING, verify(" ").outcome());
    }

    @Test
    void oversizedOrUnparsablePayloadIsInvalidWithoutAClaim() {
        assertEquals(Outcome.INVALID, verify("A".repeat(SolutionVerifier.MAX_PAYLOAD_LENGTH + 1)).outcome());
        assertEquals(Outcome.INVALID, verify("not base64 !").outcome());
        assertEquals(Outcome.INVALID, verify(Fixtures.base64("{\"challenge\":1}")).outcome());
        assertTrue(claimed.isEmpty());
    }

    @Test
    void wrongSolutionIsInvalidWithoutAClaim() throws Exception {
        String challenge = Fixtures.challenge(CURRENT, LOGIN);
        assertEquals(Outcome.INVALID, verify(Fixtures.payload(challenge, 1, "ab".repeat(32), null)).outcome());
        assertEquals(Outcome.INVALID, verify(Fixtures.payload(challenge, 1, "zz", null)).outcome());
        assertTrue(claimed.isEmpty());
    }

    @Test
    void foreignSignatureIsInvalid() throws Exception {
        String payload = Fixtures.solve(Fixtures.challenge(PREVIOUS, LOGIN));
        assertEquals(Outcome.INVALID, verify(payload).outcome());
        assertTrue(claimed.isEmpty());
    }

    @Test
    void previousSecretsStillVerifyDuringRotation() throws Exception {
        String payload = Fixtures.solve(Fixtures.challenge(PREVIOUS, LOGIN));
        assertTrue(verify(payload, Fixtures.ROTATED, LOGIN, Fixtures.CHEAP.work()).passed());
        assertTrue(verify(Fixtures.solve(Fixtures.challenge(CURRENT, LOGIN)), Fixtures.ROTATED, LOGIN, Fixtures.CHEAP.work()).passed());
    }

    @Test
    void solutionForAnotherFormOrRealmIsRejected() throws Exception {
        String reset = Fixtures.solve(Fixtures.challenge(CURRENT, new Binding(REALM, Purpose.RESET, Fixtures.EXECUTION, Fixtures.TAB)));
        assertEquals(Outcome.WRONG_PURPOSE, verify(reset).outcome());
        String otherRealm = Fixtures.solve(Fixtures.challenge(CURRENT, new Binding("other", Purpose.LOGIN, Fixtures.EXECUTION, Fixtures.TAB)));
        assertEquals(Outcome.WRONG_PURPOSE, verify(otherRealm).outcome());
        assertTrue(claimed.isEmpty());
    }

    @Test
    void solutionFromAnotherStepForTheSameFormIsRejected() throws Exception {
        Binding usernameStep = new Binding(REALM, Purpose.LOGIN, "username-step", Fixtures.TAB);
        Binding passwordStep = new Binding(REALM, Purpose.LOGIN, "password-step", Fixtures.TAB);
        String cheap = Fixtures.solve(Fixtures.challenge(CURRENT, usernameStep));
        Work stricter = Fixtures.work(Settings.COST, "1000", Settings.COUNTER_MIN, "50", Settings.COUNTER_MAX, "60");
        assertEquals(Outcome.WRONG_PURPOSE, verify(cheap, KEYS, passwordStep, stricter).outcome());
        assertTrue(claimed.isEmpty());
        assertTrue(verify(cheap, KEYS, usernameStep, Fixtures.CHEAP.work()).passed());
    }

    @Test
    void solutionFromAnotherLoginSessionIsRejected() throws Exception {
        String otherSession = Fixtures.solve(Fixtures.challenge(CURRENT,
                new Binding(REALM, Purpose.LOGIN, Fixtures.EXECUTION, "other-tab")));
        assertEquals(Outcome.WRONG_PURPOSE, verify(otherSession).outcome());
        assertTrue(claimed.isEmpty());
    }

    @Test
    void challengeBelowTheConfiguredCostIsRejected() throws Exception {
        String payload = Fixtures.solve(Fixtures.challenge(CURRENT, LOGIN));
        assertEquals(Outcome.INVALID, verify(payload, KEYS, LOGIN, Fixtures.work(Settings.COST, "1001", Settings.COUNTER_MIN, "1", Settings.COUNTER_MAX, "3")).outcome());
    }

    @Test
    void expiredChallengeIsRejected() throws Exception {
        Clock past = Clock.fixed(Instant.now().minusSeconds(400), ZoneOffset.UTC);
        String challenge = new ChallengeIssuer(new java.util.Random(2), past).issue(Fixtures.CHEAP, CURRENT, LOGIN, Fixtures.BUDGET).orElseThrow();
        assertEquals(Outcome.EXPIRED, verify(Fixtures.solve(challenge)).outcome());
    }

    /** GHSA-6gvq-jcmp-8959: parameters changed after signing must not verify. */
    @Test
    void splicedParametersAreRejected() throws Exception {
        String challenge = Fixtures.challenge(CURRENT, LOGIN);
        String payload = Fixtures.solve(challenge);
        Altcha.ChallengeParameters p = Fixtures.parse(challenge).parameters();
        long later = p.expiresAt().longValue() + 3_600;
        String[][] splices = {
            {"\"expiresAt\":" + p.expiresAt(), "\"expiresAt\":" + later},
            {"\"cost\":" + p.cost(), "\"cost\":" + (p.cost() + 1)},
            {"\"nonce\":\"" + p.nonce() + "\"", "\"nonce\":\"" + "0".repeat(32) + "\""},
            {"\"salt\":\"" + p.salt() + "\"", "\"salt\":\"" + "0".repeat(32) + "\""},
            {"\"purpose\":\"login\"", "\"purpose\":\"reset\""},
        };
        String json = new String(java.util.Base64.getDecoder().decode(payload), java.nio.charset.StandardCharsets.UTF_8);
        for (String[] splice : splices) {
            assertTrue(json.contains(splice[0]), splice[0]);
            String spliced = Fixtures.base64(json.replace(splice[0], splice[1]));
            assertEquals(Outcome.INVALID, verify(spliced).outcome(), splice[1]);
        }
        assertTrue(claimed.isEmpty());
        assertTrue(verify(payload).passed());
    }

    @Test
    void signedChallengeWithoutKeySignatureOrExpiryIsRejected() throws Exception {
        Altcha.Challenge noKeySignature = Altcha.createChallenge(new Altcha.CreateChallengeOptions()
                .algorithm(Algorithm.PBKDF2_SHA256.value()).cost(1_000).counter(2).data(LOGIN.data())
                .expiresInSeconds(60).hmacSignatureSecret(CURRENT.signatureSecret()));
        assertEquals(Outcome.INVALID, verify(Fixtures.solve(noKeySignature.toJson())).outcome());

        Altcha.Challenge noExpiry = Altcha.createChallenge(new Altcha.CreateChallengeOptions()
                .algorithm(Algorithm.PBKDF2_SHA256.value()).cost(1_000).counter(2).data(LOGIN.data())
                .hmacSignatureSecret(CURRENT.signatureSecret()).hmacKeySignatureSecret(CURRENT.keySignatureSecret()));
        assertEquals(Outcome.INVALID, verify(Fixtures.solve(noExpiry.toJson())).outcome());
        assertTrue(claimed.isEmpty());
    }

    @Test
    void otherAlgorithmIsRejectedEvenWhenSigned() throws Exception {
        Altcha.Challenge sha = Altcha.createChallenge(new Altcha.CreateChallengeOptions()
                .algorithm("SHA-256").cost(1_000).counter(2).data(LOGIN.data()).expiresInSeconds(60)
                .hmacSignatureSecret(CURRENT.signatureSecret()).hmacKeySignatureSecret(CURRENT.keySignatureSecret()));
        Altcha.Solution solution = Altcha.solveChallenge(sha, Altcha.sha());
        String payload = Fixtures.payload(sha.toJson(), solution.counter(), solution.derivedKey(), null);
        assertEquals(Outcome.INVALID, verify(payload).outcome());
    }

    @Test
    void implausibleSolveTimeIsNotReported() throws Exception {
        Altcha.Challenge challenge = Fixtures.parse(Fixtures.challenge(CURRENT, LOGIN));
        Altcha.Solution solution = Altcha.solveChallenge(challenge, Altcha.pbkdf2());
        String json = challenge.toJson();
        assertEquals(-1, verify(Fixtures.payload(json, solution.counter(), solution.derivedKey(), null)).solveMillis());
        claimed.clear();
        assertEquals(-1, verify(Fixtures.payload(json, solution.counter(), solution.derivedKey(), "-1")).solveMillis());
        claimed.clear();
        assertEquals(-1, verify(Fixtures.payload(json, solution.counter(), solution.derivedKey(), "600001")).solveMillis());
        claimed.clear();
        assertEquals(600_000, verify(Fixtures.payload(json, solution.counter(), solution.derivedKey(), "600000")).solveMillis());
    }

    @Test
    void claimOutlivesTheChallengeOnNodesWhoseClocksDiffer() throws Exception {
        Instant issued = Instant.now();
        Settings longest = Settings.fromConfig(Map.of(Settings.COST, "1000", Settings.COUNTER_MIN, "1",
                Settings.COUNTER_MAX, "3", Settings.EXPIRY_SECONDS, "1800"));
        String challenge = new ChallengeIssuer(new java.util.Random(3), Clock.fixed(issued, ZoneOffset.UTC))
                .issue(longest, CURRENT, LOGIN, Fixtures.BUDGET).orElseThrow();
        String payload = Fixtures.solve(challenge);
        long margin = SolutionVerifier.SKEW_MARGIN_SECONDS;

        assertTrue(verifyAt(issued.plusSeconds(120), payload).passed());
        assertEquals(1_800L - 120 + 1 + margin, claimed.values().iterator().next(), "a leading clock");

        claimed.clear();
        assertTrue(verifyAt(issued.minusSeconds(30), payload).passed());
        assertEquals(1_800L + 30 + 1 + margin, claimed.values().iterator().next(), "a lagging clock is not capped");

        claimed.clear();
        assertTrue(verifyAt(issued.plusSeconds(10_000), Fixtures.solve(Fixtures.challenge(CURRENT, LOGIN))).passed());
        assertEquals(1L + margin, claimed.values().iterator().next(), "a clock already past the expiry");
    }

    @Test
    void expiryBeyondTheLongestLifetimeAndTheMarginIsInvalidAndNotClaimed() throws Exception {
        Instant issued = Instant.now();
        Settings longest = Settings.fromConfig(Map.of(Settings.COST, "1000", Settings.COUNTER_MIN, "1",
                Settings.COUNTER_MAX, "3", Settings.EXPIRY_SECONDS, "1800"));
        String payload = Fixtures.solve(new ChallengeIssuer(new java.util.Random(3), Clock.fixed(issued, ZoneOffset.UTC))
                .issue(longest, CURRENT, LOGIN, Fixtures.BUDGET).orElseThrow());
        SolutionVerifier.Result lagging = verifyAt(issued.minusSeconds(SolutionVerifier.SKEW_MARGIN_SECONDS + 1), payload);
        assertEquals(Outcome.INVALID, lagging.outcome());
        assertTrue(lagging.issuedAhead(), "reported so that the clock difference can be logged");
        assertTrue(claimed.isEmpty());
        SolutionVerifier.Result withinMargin = verifyAt(issued.minusSeconds(SolutionVerifier.SKEW_MARGIN_SECONDS), payload);
        assertTrue(withinMargin.passed());
        assertFalse(withinMargin.issuedAhead());
        assertFalse(verifyAt(issued, "").issuedAhead(), "other refusals are no clock difference");
    }

    private SolutionVerifier.Result verifyAt(Instant now, String payload) {
        return new SolutionVerifier(Clock.fixed(now, ZoneOffset.UTC)).verify(payload, KEYS, LOGIN, Fixtures.CHEAP.work(), store);
    }

    @Test
    void argon2idSolutionPassesAndIsBoundToItsWork() throws Exception {
        Work argon2 = Fixtures.CHEAP_ARGON2.work();
        String payload = Fixtures.solve(Fixtures.challenge(Fixtures.CHEAP_ARGON2, CURRENT, LOGIN));
        assertEquals(Outcome.INVALID, verify(payload, KEYS, LOGIN, Fixtures.CHEAP.work()).outcome(),
                "a step set to PBKDF2 rejects an Argon2id challenge");
        assertEquals(Outcome.INVALID, verify(payload, KEYS, LOGIN, Fixtures.work(Settings.ALGORITHM, "ARGON2ID",
                Settings.COST, "1", Settings.MEMORY_COST, "16384", Settings.COUNTER_MIN, "1", Settings.COUNTER_MAX, "2")).outcome(),
                "less memory than configured no longer counts");
        assertTrue(claimed.isEmpty());
        assertTrue(verify(payload, KEYS, LOGIN, argon2).passed());
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"PBKDF2/SHA-384", "PBKDF2/SHA-512"})
    void longerShaSolutionPassesOnlyWhereThatAlgorithmIsConfigured(String algorithm) throws Exception {
        Settings settings = Settings.fromConfig(Map.of(Settings.ALGORITHM, algorithm, Settings.COST, "1000",
                Settings.COUNTER_MIN, "1", Settings.COUNTER_MAX, "3"));
        String challenge = Fixtures.challenge(settings, CURRENT, LOGIN);
        assertEquals(algorithm, Fixtures.parse(challenge).parameters().algorithm());
        String payload = Fixtures.solve(challenge);
        assertEquals(Outcome.INVALID, verify(payload).outcome(), "a SHA-256 step rejects it");
        assertTrue(verify(payload, KEYS, LOGIN, settings.work()).passed());
    }

    @Test
    void signedArgon2idChallengeWithoutMemoryCostIsRejected() throws Exception {
        Altcha.KeyDerivationFunction fixed = (parameters, salt, password) -> new Altcha.DeriveKeyResult(new byte[32]);
        Altcha.Challenge noMemory = Altcha.createChallenge(new Altcha.CreateChallengeOptions()
                .algorithm("ARGON2ID").deriveKey(fixed).cost(1).counter(1).data(LOGIN.data()).expiresInSeconds(60)
                .hmacSignatureSecret(CURRENT.signatureSecret()).hmacKeySignatureSecret(CURRENT.keySignatureSecret()));
        String payload = Fixtures.payload(noMemory.toJson(), 1, "00".repeat(32), null);
        assertEquals(Outcome.INVALID, verify(payload, KEYS, LOGIN, Fixtures.CHEAP_ARGON2.work()).outcome());
        assertTrue(claimed.isEmpty());
    }
}
