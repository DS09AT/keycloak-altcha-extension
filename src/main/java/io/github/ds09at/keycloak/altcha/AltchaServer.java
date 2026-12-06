// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import org.keycloak.provider.Provider;

/** Server-wide settings of the bot check, read once from the {@code altcha} SPI options. */
public interface AltchaServer extends Provider {

    KeyRing keyRing();

    DerivationBudget derivationBudget();

    @Override
    default void close() {
        // Holds no per-session resources.
    }
}
