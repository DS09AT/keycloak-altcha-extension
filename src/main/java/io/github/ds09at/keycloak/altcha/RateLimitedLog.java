// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Lets a warning through at most once per interval and key. A key is a warning kind plus the realm ID and
 * setting it concerns, so the map stays bounded by the number of realms and no realm-chosen value can
 * claim the key of another warning.
 */
final class RateLimitedLog {

    enum Kind { MISSING_SECRETS, NODE_BUDGET, REALM_MEMORY, MONITOR, SETTING, CLOCK_SKEW }

    /** {@code realmId} and {@code setting} are {@code null} where the kind does not concern them. */
    record Key(Kind kind, String realmId, String setting) {
    }

    private final Map<Key, Instant> lastLogged = new ConcurrentHashMap<>();
    private final Clock clock;
    private final Duration interval;

    RateLimitedLog(Clock clock, Duration interval) {
        this.clock = clock;
        this.interval = interval;
    }

    boolean claim(Key key) {
        Instant now = clock.instant();
        AtomicBoolean claimed = new AtomicBoolean();
        lastLogged.compute(key, (ignored, last) -> {
            claimed.set(due(last, now));
            return claimed.get() ? now : last;
        });
        return claimed.get();
    }

    private boolean due(Instant last, Instant now) {
        return last == null || !now.isBefore(last.plus(interval));
    }
}
