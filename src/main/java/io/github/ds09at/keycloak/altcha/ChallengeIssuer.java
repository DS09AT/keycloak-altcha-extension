// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.time.Clock;
import java.util.Optional;
import java.util.random.RandomGenerator;

import org.altcha.altcha.v2.Altcha;

/**
 * Issues deterministic-mode challenges with the official library: the server picks the counter and
 * signs the derived key, so a verification costs two HMACs instead of a key derivation. Argon2id
 * derivations run only within the node's memory budget.
 */
final class ChallengeIssuer {

    /** The library call, replaceable so tests can make it fail. */
    @FunctionalInterface
    interface Library {
        Altcha.Challenge createChallenge(Altcha.CreateChallengeOptions options) throws Exception;
    }

    private final RandomGenerator random;
    private final Clock clock;
    private final Library library;

    ChallengeIssuer(RandomGenerator random, Clock clock) {
        this(random, clock, Altcha::createChallenge);
    }

    ChallengeIssuer(RandomGenerator random, Clock clock, Library library) {
        this.random = random;
        this.clock = clock;
        this.library = library;
    }

    /** The challenge as the JSON the widget reads, or empty while the memory budget is exhausted. */
    Optional<String> issue(Settings settings, SecretPair secrets, Binding binding, DerivationBudget budget) {
        Work work = settings.work();
        if (!work.algorithm().memoryHard()) {
            return Optional.of(create(settings, secrets, binding));
        }
        return budget.acquire(work.memoryCost()).map(lease -> {
            try (lease) {
                return create(settings, secrets, binding);
            }
        });
    }

    private String create(Settings settings, SecretPair secrets, Binding binding) {
        Work work = settings.work();
        boolean memoryHard = work.algorithm().memoryHard();
        Altcha.CreateChallengeOptions options = new Altcha.CreateChallengeOptions()
                .algorithm(work.algorithm().value())
                .deriveKey(work.algorithm().kdf())
                .cost(work.cost())
                .memoryCost(memoryHard ? work.memoryCost() : null)
                .parallelism(memoryHard ? work.parallelism() : null)
                .counter(random.nextInt(work.counterMin(), work.counterMax() + 1))
                .data(binding.data())
                .expiresAt(clock.instant().getEpochSecond() + settings.expirySeconds())
                .hmacSignatureSecret(secrets.signatureSecret())
                .hmacKeySignatureSecret(secrets.keySignatureSecret());
        try {
            return library.createChallenge(options).toJson();
        } catch (Exception e) {
            throw new IllegalStateException("ALTCHA challenge creation failed", e);
        }
    }
}
