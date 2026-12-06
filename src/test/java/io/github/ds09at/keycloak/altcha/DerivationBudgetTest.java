// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;

import org.junit.jupiter.api.Test;

class DerivationBudgetTest {

    @Test
    void leasesShareTheBudgetAndReturnIt() {
        DerivationBudget budget = new DerivationBudget(1);
        Optional<DerivationBudget.Lease> first = budget.acquire(768);
        assertTrue(first.isPresent());
        assertTrue(budget.acquire(512).isEmpty(), "only 256 KiB are left");
        assertEquals(250, DerivationBudget.WAIT.toMillis());
        first.get().close();
        assertEquals(1_024, budget.available());
        DerivationBudget.Lease second = budget.acquire(1_024).orElseThrow();
        assertEquals(0, budget.available());
        second.close();
        assertEquals(1_024, budget.available());
    }

    @Test
    void requestLargerThanTheWholeBudgetIsRefusedWithoutWaiting() {
        DerivationBudget budget = new DerivationBudget(32);
        long start = System.nanoTime();
        assertTrue(budget.acquire(32 * 1024 + 4).isEmpty());
        assertTrue(elapsedMillis(start) < DerivationBudget.WAIT.toMillis() / 2, "no wait for a lease that can never come");
        assertFalse(budget.fits(32 * 1024 + 4));
        assertTrue(budget.fits(32 * 1024));
        assertEquals(32 * 1024, budget.available());
    }

    @Test
    void requestAtTheWholeBudgetIsGrantedWhenIdle() {
        DerivationBudget budget = new DerivationBudget(32);
        DerivationBudget.Lease lease = budget.acquire(32 * 1024).orElseThrow();
        assertEquals(0, budget.available());
        lease.close();
    }

    @Test
    void oversizedRequestNeverHoldsUpOtherRequests() throws Exception {
        DerivationBudget budget = new DerivationBudget(32);
        Thread oversized = new Thread(() -> budget.acquire(32 * 1024 + 4));
        oversized.start();
        Thread.sleep(50);
        long start = System.nanoTime();
        DerivationBudget.Lease lease = budget.acquire(19_456).orElseThrow();
        assertTrue(elapsedMillis(start) < DerivationBudget.WAIT.toMillis() / 2, "a fitting request is served at once");
        lease.close();
        oversized.join();
    }

    private static long elapsedMillis(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000;
    }

    @Test
    void interruptedWaitGivesUpAndKeepsTheInterrupt() {
        DerivationBudget budget = new DerivationBudget(1);
        Thread.currentThread().interrupt();
        try {
            assertTrue(budget.acquire(512).isEmpty());
            assertTrue(Thread.interrupted());
        } finally {
            Thread.interrupted();
        }
    }
}
