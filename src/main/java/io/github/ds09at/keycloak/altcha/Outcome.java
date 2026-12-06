// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.Locale;

/** Result of one check; {@link #detail()} is the value of the {@code bot_check} event detail. */
enum Outcome {
    PASSED, MISSING, INVALID, EXPIRED, REPLAYED, WRONG_PURPOSE, UNAVAILABLE;

    String detail() {
        return name().toLowerCase(Locale.ROOT);
    }
}
