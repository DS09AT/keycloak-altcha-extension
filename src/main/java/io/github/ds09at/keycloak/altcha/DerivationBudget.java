// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * Caps the memory that concurrent Argon2id derivations may hold on this node. Every rendered form with
 * an Argon2id step derives one key, so without a cap a flood of page loads could exhaust the heap.
 */
final class DerivationBudget {

    // Long enough to absorb a short burst, short enough that a flood cannot hold worker threads for long.
    static final Duration WAIT = Duration.ofMillis(250);

    private final int capacityKiB;
    private final Semaphore kibibytes;

    DerivationBudget(int mebibytes) {
        this.capacityKiB = mebibytes * 1024;
        this.kibibytes = new Semaphore(capacityKiB, true);
    }

    /** Whether a lease for {@code memoryKiB} can ever be granted on this node. */
    boolean fits(int memoryKiB) {
        return memoryKiB <= capacityKiB;
    }

    /**
     * A lease for {@code memoryKiB}, or empty if the budget stays exhausted for {@link #WAIT}. A request
     * larger than the whole budget never queues: in the fair queue it would delay every other realm's request.
     */
    Optional<Lease> acquire(int memoryKiB) {
        if (!fits(memoryKiB)) {
            return Optional.empty();
        }
        try {
            return kibibytes.tryAcquire(memoryKiB, WAIT.toMillis(), TimeUnit.MILLISECONDS)
                    ? Optional.of(() -> kibibytes.release(memoryKiB))
                    : Optional.empty();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    int available() {
        return kibibytes.availablePermits();
    }

    @FunctionalInterface
    interface Lease extends AutoCloseable {
        @Override
        void close();
    }
}
