// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static io.github.ds09at.keycloak.altcha.Fixtures.CURRENT;
import static io.github.ds09at.keycloak.altcha.Fixtures.LOGIN;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.util.Map;
import java.util.Random;
import java.util.random.RandomGenerator;

import org.altcha.altcha.v2.Altcha;
import org.junit.jupiter.api.Test;

class ChallengeIssuerTest {

    @Test
    void issuesSignedDeterministicChallengeBoundToRealmAndForm() throws Exception {
        Clock clock = Fixtures.clock();
        Altcha.Challenge challenge = Fixtures.parse(new ChallengeIssuer(new Random(1), clock)
                .issue(Settings.DEFAULTS, CURRENT, LOGIN, Fixtures.BUDGET).orElseThrow());
        Altcha.ChallengeParameters parameters = challenge.parameters();
        assertEquals("PBKDF2/SHA-256", parameters.algorithm());
        assertEquals(5_000, parameters.cost());
        assertEquals(clock.instant().getEpochSecond() + 300, parameters.expiresAt().longValue());
        assertEquals(Map.of("realm", Fixtures.REALM, "purpose", "login", "execution", Fixtures.EXECUTION, "tab", Fixtures.TAB),
                parameters.data());
        assertNotNull(parameters.keySignature());
        assertEquals(64, challenge.signature().length());
        assertEquals(32, parameters.keyPrefix().length());
    }

    @Test
    void counterStaysInsideTheConfiguredRange() throws Exception {
        Settings settings = Settings.fromConfig(Map.of(Settings.COST, "1000", Settings.COUNTER_MIN, "4",
                Settings.COUNTER_MAX, "6"));
        ChallengeIssuer issuer = new ChallengeIssuer(new Random(7), Fixtures.clock());
        for (int i = 0; i < 10; i++) {
            Altcha.Solution solution = Altcha.solveChallenge(Fixtures.parse(issuer.issue(settings, CURRENT, LOGIN, Fixtures.BUDGET).orElseThrow()),
                    Altcha.pbkdf2());
            assertTrue(solution.counter() >= 4 && solution.counter() <= 6, String.valueOf(solution.counter()));
        }
    }

    @Test
    void fipsFallbackIssuesThePbkdf2DefaultsInsteadOfTheArgon2idValues() throws Exception {
        Settings fips = Settings.fromConfig(Map.of(Settings.ALGORITHM, "ARGON2ID", Settings.COST, "3",
                Settings.MEMORY_COST, "19456", Settings.PARALLELISM, "1", Settings.COUNTER_MIN, "1",
                Settings.COUNTER_MAX, "20"), new Settings.Context(300, true));
        int[] counterRange = new int[2];
        RandomGenerator recording = new RandomGenerator() {
            @Override
            public long nextLong() {
                return 0;
            }

            @Override
            public int nextInt(int origin, int bound) {
                counterRange[0] = origin;
                counterRange[1] = bound;
                return origin;
            }
        };
        Altcha.ChallengeParameters parameters = Fixtures.parse(new ChallengeIssuer(recording, Fixtures.clock())
                .issue(fips, CURRENT, LOGIN, Fixtures.BUDGET).orElseThrow()).parameters();
        assertEquals("PBKDF2/SHA-256", parameters.algorithm());
        assertEquals(5_000, parameters.cost());
        assertArrayEquals(new int[] {200, 1_001}, counterRange, "the counter comes from 200 to 1000");
    }

    @Test
    void libraryFailureSurfacesAsIllegalState() {
        ChallengeIssuer issuer = new ChallengeIssuer(new Random(1), Fixtures.clock(), options -> {
            throw new java.security.NoSuchAlgorithmException("missing");
        });
        IllegalStateException error = org.junit.jupiter.api.Assertions.assertThrows(IllegalStateException.class,
                () -> issuer.issue(Settings.DEFAULTS, CURRENT, LOGIN, Fixtures.BUDGET));
        assertEquals("missing", error.getCause().getMessage());
    }

    @Test
    void argon2idChallengeCarriesItsMemoryAndLanesAndReturnsTheBudget() throws Exception {
        DerivationBudget budget = new DerivationBudget(32);
        Altcha.ChallengeParameters parameters = Fixtures.parse(new ChallengeIssuer(new Random(1), Fixtures.clock())
                .issue(Fixtures.CHEAP_ARGON2, CURRENT, LOGIN, budget).orElseThrow()).parameters();
        assertEquals("ARGON2ID", parameters.algorithm());
        assertEquals(8_192, parameters.memoryCost());
        assertEquals(1, parameters.parallelism());
        assertEquals(1, parameters.cost());
        assertEquals(32 * 1024, budget.available());
    }

    @Test
    void exhaustedBudgetIssuesNoArgon2idChallengeButPbkdf2StillWorks() {
        DerivationBudget budget = new DerivationBudget(32);
        DerivationBudget.Lease held = budget.acquire(32 * 1024).orElseThrow();
        ChallengeIssuer issuer = new ChallengeIssuer(new Random(1), Fixtures.clock());
        assertTrue(issuer.issue(Fixtures.CHEAP_ARGON2, CURRENT, LOGIN, budget).isEmpty());
        assertTrue(issuer.issue(Fixtures.CHEAP, CURRENT, LOGIN, budget).isPresent());
        held.close();
        assertEquals(32 * 1024, budget.available());
    }

    @Test
    void pbkdf2ChallengeCarriesNoArgon2Parameters() throws Exception {
        Altcha.ChallengeParameters parameters = Fixtures.parse(Fixtures.challenge(CURRENT, LOGIN)).parameters();
        assertEquals(null, parameters.memoryCost());
        assertEquals(null, parameters.parallelism());
    }
}
