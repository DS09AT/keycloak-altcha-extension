// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import org.junit.jupiter.api.Test;

import io.github.ds09at.keycloak.altcha.RateLimitedLog.Key;
import io.github.ds09at.keycloak.altcha.RateLimitedLog.Kind;

class BotCheckTest {

    private final KeycloakMocks kc = new KeycloakMocks();
    private final BotCheck check = BotCheck.create(Fixtures.clock());

    BotCheckTest() throws Exception {
    }

    private String solvedPayload() throws Exception {
        kc.config.put(Settings.COST, "1000");
        kc.config.put(Settings.COUNTER_MIN, "1");
        kc.config.put(Settings.COUNTER_MAX, "2");
        return Fixtures.solve(check.challenge(kc.scope(), Purpose.LOGIN).orElseThrow().challenge());
    }

    @Test
    void validProofOfWorkIsAdmittedAndRecorded() throws Exception {
        kc.form.putSingle(BotCheck.FORM_FIELD, solvedPayload());
        assertTrue(check.admits(kc.scope(), Purpose.LOGIN));
        verify(kc.event).detail(BotCheck.DETAIL, "passed");
        verify(kc.event).detail(BotCheck.DETAIL_MODE, "enforce");
        verify(kc.event).detail(BotCheck.DETAIL_MILLIS, "12");
        verify(kc.authSession).setAuthNote("altcha.bot_check", "passed");
        verify(kc.authSession).setAuthNote("altcha.bot_check_ms", "12");
        assertEquals(1, kc.singleUse.size());
    }

    @Test
    void missingProofOfWorkIsRefusedInEnforceMode() {
        assertFalse(check.admits(kc.scope(), Purpose.LOGIN));
        verify(kc.event).detail(BotCheck.DETAIL, "missing");
        verify(kc.authSession).removeAuthNote("altcha.bot_check_ms");
        verify(kc.event, never()).detail(BotCheck.DETAIL_MILLIS, (String) null);
    }

    @Test
    void monitorModeAdmitsAndRecordsUntilItsEndDate() {
        kc.config.put(Settings.MODE, "monitor");
        kc.config.put(Settings.MONITOR_UNTIL, LocalDate.now(ZoneOffset.UTC).toString());
        assertTrue(check.admits(kc.scope(), Purpose.LOGIN));
        verify(kc.event).detail(BotCheck.DETAIL, "missing");
        verify(kc.event).detail(BotCheck.DETAIL_MODE, "monitor");
    }

    @Test
    void monitorModeWithoutCurrentEndDateEnforces() {
        Clock later = Clock.fixed(Instant.now().plusSeconds(3 * 86_400), ZoneOffset.UTC);
        BotCheck laterCheck = BotCheck.create(later);
        kc.config.put(Settings.MODE, "monitor");
        kc.config.put(Settings.MONITOR_UNTIL, LocalDate.now(ZoneOffset.UTC).toString());
        assertFalse(laterCheck.admits(kc.scope(), Purpose.LOGIN));
        assertFalse(laterCheck.admits(kc.scope(), Purpose.LOGIN));
        kc.config.remove(Settings.MONITOR_UNTIL);
        assertFalse(laterCheck.admits(kc.scope(), Purpose.LOGIN));
    }

    @Test
    void withoutSecretsNoChallengeIsIssuedAndEnforceRefuses() {
        kc.keys = KeyRing.EMPTY;
        assertEquals(Optional.empty(), check.challenge(kc.scope(), Purpose.LOGIN));
        assertEquals(Optional.empty(), check.challenge(kc.scope(), Purpose.LOGIN));
        assertFalse(check.admits(kc.scope(), Purpose.LOGIN));
        verify(kc.event).detail(BotCheck.DETAIL, "unavailable");
        verify(kc.authSession).setAuthNote("altcha.bot_check", "unavailable");
    }

    @Test
    void sharedInstanceExists() {
        assertTrue(BotCheck.instance() == BotCheck.instance());
    }

    @Test
    void unusableSettingFallsBackToEnforceWithDefaults() {
        kc.config.put(Settings.MODE, "monitr");
        kc.config.put(Settings.COST, "abc");
        assertFalse(check.admits(kc.scope(), Purpose.LOGIN));
        assertFalse(check.admits(kc.scope(), Purpose.LOGIN));
        verify(kc.event, org.mockito.Mockito.times(2)).detail(BotCheck.DETAIL_MODE, "enforce");
        assertTrue(check.challenge(kc.scope(), Purpose.LOGIN).isPresent());
    }

    @Test
    void exhaustedMemoryBudgetServesTheFormWithoutChallenge() {
        kc.config.put(Settings.ALGORITHM, "ARGON2ID");
        kc.budget = new DerivationBudget(32);
        DerivationBudget.Lease held = kc.budget.acquire(32 * 1024).orElseThrow();
        assertEquals(Optional.empty(), check.challenge(kc.scope(), Purpose.LOGIN));
        assertEquals(Optional.empty(), check.challenge(kc.scope(), Purpose.LOGIN));
        held.close();
        assertTrue(check.challenge(kc.scope(), Purpose.LOGIN).isPresent());
    }

    @Test
    void memoryCostAboveTheNodeBudgetServesNoChallengeAndWarnsForTheRealm() {
        Clock clock = Fixtures.clock();
        RateLimitedLog warnings = spy(new RateLimitedLog(clock, Duration.ofHours(1)));
        BotCheck watched = new BotCheck(new ChallengeIssuer(new SecureRandom(), clock), new SolutionVerifier(clock), clock,
                warnings);
        kc.config.put(Settings.ALGORITHM, "ARGON2ID");
        kc.config.put(Settings.MEMORY_COST, "65536");
        kc.budget = new DerivationBudget(32);
        assertEquals(Optional.empty(), watched.challenge(kc.scope(), Purpose.LOGIN));
        assertEquals(Optional.empty(), watched.challenge(kc.scope(), Purpose.LOGIN));
        verify(warnings, times(2)).claim(new Key(Kind.REALM_MEMORY, Fixtures.REALM, null));
        verify(warnings, never()).claim(new Key(Kind.NODE_BUDGET, null, null));
        assertEquals(32 * 1024, kc.budget.available());
    }

    @Test
    void formServedWithoutChallengeFailsClosedInEnforceModeAndOnlyLogsInMonitorMode() {
        kc.config.put(Settings.ALGORITHM, "ARGON2ID");
        kc.budget = new DerivationBudget(32);
        DerivationBudget.Lease held = kc.budget.acquire(32 * 1024).orElseThrow();
        assertEquals(Optional.empty(), check.challenge(kc.scope(), Purpose.LOGIN));
        assertFalse(check.admits(kc.scope(), Purpose.LOGIN), "no challenge must never mean no check");
        verify(kc.event).detail(BotCheck.DETAIL, "missing");

        kc.config.put(Settings.MODE, "monitor");
        kc.config.put(Settings.MONITOR_UNTIL, LocalDate.now(ZoneOffset.UTC).toString());
        assertTrue(check.admits(kc.scope(), Purpose.LOGIN));
        held.close();
    }

    private static final String FORGED = "2026-01-01 00:00:00,000 ERROR [x] forged";

    @Test
    void realmNameInUnusableSettingWarningCannotForgeLogLines() {
        when(kc.realm.getName()).thenReturn("evil\n" + FORGED);
        kc.config.put(Settings.COST, "abc");
        try (CapturedLog log = new CapturedLog()) {
            check.admits(kc.scope(), Purpose.LOGIN);
            log.assertSingleLine("evil\\u000a" + FORGED);
        }
    }

    @Test
    void realmNameInMonitorWarningCannotForgeLogLines() {
        when(kc.realm.getName()).thenReturn("evil\r\n" + FORGED);
        kc.config.put(Settings.MODE, "monitor");
        try (CapturedLog log = new CapturedLog()) {
            check.admits(kc.scope(), Purpose.LOGIN);
            log.assertSingleLine("evil\\u000d\\u000a" + FORGED);
        }
    }

    @Test
    void realmNameInMemoryCostWarningCannotForgeLogLines() {
        when(kc.realm.getName()).thenReturn("evil " + FORGED + "\u0085x");
        kc.config.put(Settings.ALGORITHM, "ARGON2ID");
        kc.config.put(Settings.MEMORY_COST, "65536");
        kc.budget = new DerivationBudget(32);
        try (CapturedLog log = new CapturedLog()) {
            check.challenge(kc.scope(), Purpose.LOGIN);
            log.assertSingleLine("evil\\u2028" + FORGED + "\\u0085x");
        }
    }

    @Test
    void loggableEscapesControlAndLineSeparatorCharactersOnly() {
        assertEquals("a\\u000db\\u000ac\\u0009d\\u0000e\\u001bf\\u0085g\\u2028h\\u2029i",
                BotCheck.loggable("a\rb\nc\td\0e\u001bf\u0085g h i"));
        String plain = "Realm-1 äöüß 😀";
        assertEquals(plain, BotCheck.loggable(plain));
        assertEquals("null", BotCheck.loggable(null));
    }

    private BotCheck watched(RateLimitedLog warnings) {
        Clock clock = Fixtures.clock();
        return new BotCheck(new ChallengeIssuer(new SecureRandom(), clock), new SolutionVerifier(clock), clock,
                warnings);
    }

    private void monitorWithoutCurrentDateIn(BotCheck botCheck, String realmId) {
        when(kc.realm.getId()).thenReturn(realmId);
        kc.config.put(Settings.MODE, "monitor");
        assertFalse(botCheck.admits(kc.scope(), Purpose.LOGIN));
        kc.config.remove(Settings.MODE);
        when(kc.realm.getId()).thenReturn(Fixtures.REALM);
    }

    @Test
    void realmWithIdBudgetCannotSuppressTheNodeBudgetWarning() {
        RateLimitedLog warnings = spy(new RateLimitedLog(Fixtures.clock(), Duration.ofHours(1)));
        BotCheck botCheck = watched(warnings);
        monitorWithoutCurrentDateIn(botCheck, "budget");
        kc.config.put(Settings.ALGORITHM, "ARGON2ID");
        kc.budget = new DerivationBudget(32);
        DerivationBudget.Lease held = kc.budget.acquire(32 * 1024).orElseThrow();
        try (CapturedLog log = new CapturedLog()) {
            assertEquals(Optional.empty(), botCheck.challenge(kc.scope(), Purpose.LOGIN));
            assertTrue(log.contains("memory budget of this node stayed exhausted"));
        }
        held.close();
    }

    @Test
    void realmIdCannotSuppressAnotherRealmsMemoryWarning() {
        BotCheck botCheck = watched(new RateLimitedLog(Fixtures.clock(), Duration.ofHours(1)));
        monitorWithoutCurrentDateIn(botCheck, Fixtures.REALM + ":budget");
        kc.config.put(Settings.ALGORITHM, "ARGON2ID");
        kc.config.put(Settings.MEMORY_COST, "65536");
        kc.budget = new DerivationBudget(32);
        try (CapturedLog log = new CapturedLog()) {
            botCheck.challenge(kc.scope(), Purpose.LOGIN);
            assertTrue(log.contains("exceeds the Argon2id memory budget"));
        }
    }

    @Test
    void realmIdCannotSuppressAnotherRealmsSettingWarning() {
        BotCheck botCheck = watched(new RateLimitedLog(Fixtures.clock(), Duration.ofHours(1)));
        monitorWithoutCurrentDateIn(botCheck, Fixtures.REALM + ":" + Settings.COST);
        kc.config.put(Settings.COST, "abc");
        try (CapturedLog log = new CapturedLog()) {
            botCheck.admits(kc.scope(), Purpose.LOGIN);
            assertTrue(log.contains("setting '" + Settings.COST + "' has an unusable value"));
        }
    }

    @Test
    void realmScopedWarningCannotSuppressTheMissingSecretsError() {
        BotCheck botCheck = watched(new RateLimitedLog(Fixtures.clock(), Duration.ofHours(1)));
        monitorWithoutCurrentDateIn(botCheck, "");
        kc.keys = KeyRing.EMPTY;
        try (CapturedLog log = new CapturedLog()) {
            assertEquals(Optional.empty(), botCheck.challenge(kc.scope(), Purpose.LOGIN));
            assertTrue(log.contains("has no secrets"));
        }
    }

    @Test
    void solutionFromANodeWhoseClockRunsAheadIsRefusedAndWarnsOnce() throws Exception {
        Clock ahead = Clock.offset(Fixtures.clock(), Duration.ofMinutes(10));
        BotCheck issuingNode = new BotCheck(new ChallengeIssuer(new SecureRandom(), ahead), new SolutionVerifier(ahead),
                ahead, new RateLimitedLog(ahead, Duration.ofHours(1)));
        kc.config.put(Settings.COST, "1000");
        kc.config.put(Settings.COUNTER_MIN, "1");
        kc.config.put(Settings.COUNTER_MAX, "2");
        kc.config.put(Settings.EXPIRY_SECONDS, "1800");
        kc.form.putSingle(BotCheck.FORM_FIELD,
                Fixtures.solve(issuingNode.challenge(kc.scope(), Purpose.LOGIN).orElseThrow().challenge()));
        BotCheck thisNode = watched(new RateLimitedLog(Fixtures.clock(), Duration.ofHours(1)));
        try (CapturedLog log = new CapturedLog()) {
            assertFalse(thisNode.admits(kc.scope(), Purpose.LOGIN));
            assertFalse(thisNode.admits(kc.scope(), Purpose.LOGIN));
            assertEquals(1, log.count("clock lags more than a minute"), "rate-limited");
        }
        verify(kc.event, times(2)).detail(BotCheck.DETAIL, "invalid");
        assertTrue(kc.singleUse.isEmpty());
    }

    /** Collects what BotCheck logs, through the JDK logging backend that JBoss Logging selects in tests. */
    private static final class CapturedLog extends Handler implements AutoCloseable {

        private final Logger logger = Logger.getLogger(BotCheck.class.getName());
        private final List<String> messages = new ArrayList<>();

        CapturedLog() {
            logger.addHandler(this);
        }

        @Override
        public synchronized void publish(LogRecord logRecord) {
            messages.add(logRecord.getMessage());
        }

        synchronized boolean contains(String text) {
            return messages.stream().anyMatch(message -> message.contains(text));
        }

        synchronized long count(String text) {
            return messages.stream().filter(message -> message.contains(text)).count();
        }

        synchronized void assertSingleLine(String escaped) {
            assertEquals(1, messages.size(), messages::toString);
            String message = messages.get(0);
            assertTrue(message.contains("realm '" + escaped + "'"), message);
            assertTrue(message.codePoints().noneMatch(cp -> Character.isISOControl(cp) || cp == 0x2028
                    || cp == 0x2029), message);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
            logger.removeHandler(this);
        }
    }
}
