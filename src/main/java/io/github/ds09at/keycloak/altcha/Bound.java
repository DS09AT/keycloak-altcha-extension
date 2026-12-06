// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.Map;
import java.util.function.Consumer;

/** An integer setting with its secure default and allowed range. */
record Bound(int fallback, int min, int max) {

    /** Reads {@code key}; blank means the default, an unusable value is reported and also means the default. */
    int read(String key, Map<String, String> config, Consumer<String> invalid) {
        String value = config.get(key);
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            int parsed = Integer.parseInt(value.trim());
            if (parsed >= min && parsed <= max) {
                return parsed;
            }
        } catch (NumberFormatException e) {
            // Reported below like an out-of-range value.
        }
        invalid.accept(key);
        return fallback;
    }

    int clamp(int value) {
        return Math.max(min, Math.min(max, value));
    }
}
