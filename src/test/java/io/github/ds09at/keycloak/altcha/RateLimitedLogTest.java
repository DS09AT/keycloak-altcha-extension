// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

import io.github.ds09at.keycloak.altcha.RateLimitedLog.Key;
import io.github.ds09at.keycloak.altcha.RateLimitedLog.Kind;

class RateLimitedLogTest {

    @Test
    void allowsOneWarningPerKeyAndInterval() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-06T10:00:00Z"));
        Clock clock = new Clock() {
            @Override
            public ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };
        RateLimitedLog log = new RateLimitedLog(clock, Duration.ofHours(1));
        Key a = new Key(Kind.MONITOR, "a", null);
        assertTrue(log.claim(a));
        assertFalse(log.claim(new Key(Kind.MONITOR, "a", null)));
        assertTrue(log.claim(new Key(Kind.MONITOR, "b", null)));
        now.set(now.get().plus(Duration.ofMinutes(59)));
        assertFalse(log.claim(a));
        now.set(now.get().plus(Duration.ofMinutes(1)));
        assertTrue(log.claim(a));
        assertFalse(log.claim(a));
    }

    @Test
    void keysOfDifferentKindsNeverCollide() {
        RateLimitedLog log = new RateLimitedLog(Fixtures.clock(), Duration.ofHours(1));
        assertTrue(log.claim(new Key(Kind.MONITOR, "budget", null)));
        assertTrue(log.claim(new Key(Kind.NODE_BUDGET, null, null)));
        assertTrue(log.claim(new Key(Kind.MONITOR, "", null)));
        assertTrue(log.claim(new Key(Kind.MISSING_SECRETS, null, null)));
        assertTrue(log.claim(new Key(Kind.MONITOR, "r", null)));
        assertTrue(log.claim(new Key(Kind.REALM_MEMORY, "r", null)));
        assertTrue(log.claim(new Key(Kind.SETTING, "r", "budget")));
        assertTrue(log.claim(new Key(Kind.SETTING, "r", null)));
        assertFalse(log.claim(new Key(Kind.SETTING, "r", "budget")));
    }
}
