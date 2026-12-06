// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.time.Clock;
import java.util.Objects;

import org.altcha.altcha.v2.Altcha;

/**
 * Verifies a widget payload with the official library, then checks what the library leaves to the
 * caller: size, realm and form binding, algorithm and work floor, a mandatory bounded expiry, and single use.
 */
final class SolutionVerifier {

    /** The widget sends about 1,000 characters; the limit rejects bulk input before parsing. */
    static final int MAX_PAYLOAD_LENGTH = 4_096;
    static final String SINGLE_USE_PREFIX = "altcha:";
    /** How far the clocks of cluster nodes may differ without opening a replay window. */
    static final long SKEW_MARGIN_SECONDS = 60;
    private static final String HMAC_ALGORITHM = "SHA-256";

    /** Marks a challenge as used; {@code false} when it already was. */
    @FunctionalInterface
    interface SingleUse {
        boolean claim(String key, long lifespanSeconds);
    }

    /** {@code issuedAhead}: the signed expiry lies beyond any lifetime a step issues, see {@link #claim}. */
    record Result(Outcome outcome, long solveMillis, boolean issuedAhead) {
        boolean passed() {
            return outcome == Outcome.PASSED;
        }
    }

    private final Clock clock;

    SolutionVerifier(Clock clock) {
        this.clock = clock;
    }

    Result verify(String payload, KeyRing keys, Binding binding, Work work, SingleUse singleUse) {
        Outcome early = screen(payload, keys);
        if (early != null) {
            return result(early);
        }
        Altcha.Payload parsed = parse(payload);
        return parsed == null ? result(Outcome.INVALID) : verify(parsed, keys, binding, work, singleUse);
    }

    /** Rejects what needs no parsing; {@code null} means the payload is worth parsing. */
    private static Outcome screen(String payload, KeyRing keys) {
        if (!keys.isAvailable()) {
            return Outcome.UNAVAILABLE;
        }
        if (payload == null || payload.isBlank()) {
            return Outcome.MISSING;
        }
        return payload.length() > MAX_PAYLOAD_LENGTH ? Outcome.INVALID : null;
    }

    private Result verify(Altcha.Payload payload, KeyRing keys, Binding binding, Work work, SingleUse singleUse) {
        Outcome signed = verifySignedSolution(payload, keys);
        if (signed != Outcome.PASSED) {
            return result(signed);
        }
        Altcha.ChallengeParameters parameters = payload.challenge().parameters();
        Outcome bound = checkBinding(parameters, binding, work);
        if (bound != Outcome.PASSED) {
            return result(bound);
        }
        if (remaining(payload.challenge()) > Settings.EXPIRY_BOUND.max() + SKEW_MARGIN_SECONDS) {
            return new Result(Outcome.INVALID, -1, true);
        }
        Outcome claimed = claim(payload.challenge(), binding, singleUse);
        return claimed == Outcome.PASSED ? new Result(Outcome.PASSED, solveMillis(payload.solution()), false)
                : result(claimed);
    }

    private long remaining(Altcha.Challenge challenge) {
        return challenge.parameters().expiresAt().longValue() - clock.instant().getEpochSecond();
    }

    /**
     * Claims the challenge until it has expired on every node. The library checks the expiry against the
     * local clock, so the claim also covers clocks that lag behind this node's by up to the margin. The
     * caller refuses an expiry further ahead than any step issues, which keeps every claim bounded; as the
     * expiry is signed, such a challenge comes from a node whose clock runs ahead of this one.
     */
    private Outcome claim(Altcha.Challenge challenge, Binding binding, SingleUse singleUse) {
        long lifespan = Math.max(1, remaining(challenge) + 1) + SKEW_MARGIN_SECONDS;
        return singleUse.claim(SINGLE_USE_PREFIX + binding.realmId() + ":" + challenge.signature(), lifespan)
                ? Outcome.PASSED : Outcome.REPLAYED;
    }

    /** Tries the current secrets, then the previous ones; only a wrong signature moves on. */
    private static Outcome verifySignedSolution(Altcha.Payload payload, KeyRing keys) {
        for (SecretPair secrets : keys.accepted()) {
            Altcha.VerifySolutionResult result = verifySolution(payload, secrets);
            if (result == null || !Boolean.TRUE.equals(result.invalidSignature())) {
                return outcome(result);
            }
        }
        return Outcome.INVALID;
    }

    private static Outcome outcome(Altcha.VerifySolutionResult result) {
        if (result == null || !result.verified() && !result.expired()) {
            return Outcome.INVALID;
        }
        return result.verified() ? Outcome.PASSED : Outcome.EXPIRED;
    }

    /** The library accepts any signed parameters; this server only issues these. */
    private static Outcome checkBinding(Altcha.ChallengeParameters parameters, Binding binding, Work work) {
        if (!binding.matches(parameters.data())) {
            return Outcome.WRONG_PURPOSE;
        }
        return issuedHere(parameters, work) ? Outcome.PASSED : Outcome.INVALID;
    }

    private static boolean issuedHere(Altcha.ChallengeParameters parameters, Work work) {
        return atLeastConfiguredWork(parameters, work)
                && parameters.expiresAt() != null
                && parameters.keySignature() != null;
    }

    /** A challenge issued before the step was hardened, or for another algorithm, no longer counts. */
    private static boolean atLeastConfiguredWork(Altcha.ChallengeParameters parameters, Work work) {
        return work.algorithm().value().equals(parameters.algorithm())
                && parameters.cost() >= work.cost()
                && (!work.algorithm().memoryHard() || atLeast(parameters.memoryCost(), work.memoryCost()));
    }

    private static boolean atLeast(Integer value, int floor) {
        return value != null && value >= floor;
    }

    private static Altcha.Payload parse(String payload) {
        try {
            return Altcha.parsePayload(payload);
        } catch (Exception e) {
            return null;
        }
    }

    // A null KDF keeps verification on the key-signature path; a challenge without one is an error.
    private static Altcha.VerifySolutionResult verifySolution(Altcha.Payload payload, SecretPair secrets) {
        try {
            return Altcha.verifySolution(payload.challenge(), payload.solution(), secrets.signatureSecret(),
                    secrets.keySignatureSecret(), HMAC_ALGORITHM, Altcha.CounterMode.UINT32, null);
        } catch (Exception e) {
            return null;
        }
    }

    /** The widget's own measurement; dropped when it is not a plausible duration. */
    private static long solveMillis(Altcha.Solution solution) {
        double time = Objects.requireNonNullElse(solution.time(), -1d);
        return time >= 0 && time <= 600_000 ? Math.round(time) : -1;
    }

    private static Result result(Outcome outcome) {
        return new Result(outcome, -1, false);
    }
}
