// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.time.Clock;
import java.time.Duration;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import java.security.SecureRandom;

import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;

import io.github.ds09at.keycloak.altcha.RateLimitedLog.Key;
import io.github.ds09at.keycloak.altcha.RateLimitedLog.Kind;

/**
 * Issues challenges for a form and decides whether a submitted form may reach the step behind it. The
 * outcome is recorded as event details and as authentication-session notes, because the event that ends
 * a login with a second factor belongs to a later request.
 */
final class BotCheck {

    static final String FORM_FIELD = "altcha";
    static final String DETAIL = "bot_check";
    static final String DETAIL_MODE = "bot_check_mode";
    static final String DETAIL_MILLIS = "bot_check_ms";
    static final List<String> NOTED_DETAILS = List.of(DETAIL, DETAIL_MODE, DETAIL_MILLIS);
    static final String NOTE_PREFIX = "altcha.";
    static final String EVENT_ERROR = "bot_check_failed";
    /** Message key shown when a form comes back because the check failed. */
    static final String MESSAGE = "altchaRejected";

    private static final Logger LOG = Logger.getLogger(BotCheck.class);
    private static final BotCheck INSTANCE = create(Clock.systemUTC());

    private final ChallengeIssuer issuer;
    private final SolutionVerifier verifier;
    private final Clock clock;
    private final RateLimitedLog warnings;

    BotCheck(ChallengeIssuer issuer, SolutionVerifier verifier, Clock clock, RateLimitedLog warnings) {
        this.issuer = issuer;
        this.verifier = verifier;
        this.clock = clock;
        this.warnings = warnings;
    }

    static BotCheck instance() {
        return INSTANCE;
    }

    static BotCheck create(Clock clock) {
        return new BotCheck(new ChallengeIssuer(new SecureRandom(), clock), new SolutionVerifier(clock), clock,
                new RateLimitedLog(clock, Duration.ofHours(1)));
    }

    /** A fresh challenge for the form, or empty while the server has no secrets or no memory to spare. */
    Optional<Offer> challenge(CheckScope scope, Purpose purpose) {
        AltchaServer server = server(scope.session());
        if (!server.keyRing().isAvailable()) {
            warnMissingSecrets();
            return Optional.empty();
        }
        Settings settings = settings(scope);
        Optional<String> challenge = issuer.issue(settings, server.keyRing().issuing(), scope.binding(purpose),
                server.derivationBudget());
        if (challenge.isEmpty()) {
            warnNoChallenge(scope, settings.work(), server.derivationBudget());
        }
        return challenge.map(json -> new Offer(json, settings.widget()));
    }

    private void warnNoChallenge(CheckScope scope, Work work, DerivationBudget budget) {
        if (!budget.fits(work.memoryCost())) {
            if (warnings.claim(new Key(Kind.REALM_MEMORY, scope.realm().getId(), null))) {
                LOG.warnf("ALTCHA bot check in realm '%s': the memory per attempt (%d KiB) exceeds the Argon2id"
                        + " memory budget of this node, so its forms are served without a challenge. Lower memoryCost"
                        + " or raise spi-altcha--default--derivation-memory-budget.", loggable(scope.realm().getName()),
                        work.memoryCost());
            }
            return;
        }
        if (warnings.claim(new Key(Kind.NODE_BUDGET, null, null))) {
            LOG.warn("ALTCHA bot check: the Argon2id memory budget of this node stayed exhausted, so a form was"
                    + " served without a challenge. Raise spi-altcha--default--derivation-memory-budget or limit"
                    + " the request rate in front of Keycloak.");
        }
    }

    /** A challenge and how the page should show it. */
    record Offer(String challenge, Widget widget) {
    }

    /**
     * Verifies the submitted proof of work and records the outcome. Returns whether the request may
     * continue: with a valid proof of work, or always while monitor mode is in force.
     */
    boolean admits(CheckScope scope, Purpose purpose) {
        Settings settings = settings(scope);
        SolutionVerifier.Result result = verifier.verify(scope.formParameters().getFirst(FORM_FIELD),
                server(scope.session()).keyRing(), scope.binding(purpose), settings.work(),
                scope.session().singleUseObjects()::putIfAbsent);
        boolean monitoring = monitoring(scope, settings);
        record(scope, result, monitoring);
        if (result.outcome() == Outcome.UNAVAILABLE) {
            warnMissingSecrets();
        }
        if (result.issuedAhead()) {
            warnClockSkew();
        }
        return result.passed() || monitoring;
    }

    private static void record(CheckScope scope, SolutionVerifier.Result result, boolean monitoring) {
        record(scope, DETAIL, result.outcome().detail());
        record(scope, DETAIL_MODE, monitoring ? Settings.MONITOR : Settings.ENFORCE);
        record(scope, DETAIL_MILLIS, result.solveMillis() < 0 ? null : Long.toString(result.solveMillis()));
    }

    /** The step's settings; an unusable value falls back to its default and is logged, never silently. */
    private Settings settings(CheckScope scope) {
        for (String key : Settings.invalidKeys(scope.config(), scope.context())) {
            if (warnings.claim(new Key(Kind.SETTING, scope.realm().getId(), key))) {
                LOG.warnf("ALTCHA bot check in realm '%s': setting '%s' has an unusable value; its default applies.",
                        loggable(scope.realm().getName()), key);
            }
        }
        return scope.settings();
    }

    private boolean monitoring(CheckScope scope, Settings settings) {
        boolean monitoring = settings.monitoring(LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC));
        if (settings.monitorRequested() && !monitoring
                && warnings.claim(new Key(Kind.MONITOR, scope.realm().getId(), null))) {
            LOG.warnf("ALTCHA bot check in realm '%s' is set to monitor without a current 'Monitor until' date"
                    + " (%s); it enforces. Set mode to enforce or a valid end date.", loggable(scope.realm().getName()),
                    settings.monitorUntil());
        }
        return monitoring;
    }

    /** Sets an event detail and its note; {@code null} drops the note a previous check left. */
    private static void record(CheckScope scope, String detail, String value) {
        if (value == null) {
            scope.authSession().removeAuthNote(NOTE_PREFIX + detail);
            return;
        }
        scope.event().detail(detail, value);
        scope.authSession().setAuthNote(NOTE_PREFIX + detail, value);
    }

    private void warnClockSkew() {
        if (warnings.claim(new Key(Kind.CLOCK_SKEW, null, null))) {
            LOG.warn("ALTCHA bot check refused a solution whose challenge expires further ahead than any step"
                    + " issues, so this node's clock lags more than a minute behind the node that issued it."
                    + " Synchronise the clocks of all nodes, for example with NTP.");
        }
    }

    private void warnMissingSecrets() {
        if (warnings.claim(new Key(Kind.MISSING_SECRETS, null, null))) {
            LOG.error("ALTCHA bot check has no secrets; set spi-altcha--default--hmac-secret and"
                    + " spi-altcha--default--hmac-key-secret. Enforcing executions reject every submission.");
        }
    }

    /**
     * The value with control and line-separator characters escaped, because realm administrators choose
     * realm names and a raw line break would let them forge lines in the server log.
     */
    static String loggable(String value) {
        return String.valueOf(value).codePoints()
                .mapToObj(cp -> breaksLogLine(cp) ? String.format("\\u%04x", cp) : Character.toString(cp))
                .collect(Collectors.joining());
    }

    private static boolean breaksLogLine(int codePoint) {
        return Character.isISOControl(codePoint) || codePoint == 0x2028 || codePoint == 0x2029;
    }

    private static AltchaServer server(KeycloakSession session) {
        return session.getProvider(AltchaServer.class);
    }
}
