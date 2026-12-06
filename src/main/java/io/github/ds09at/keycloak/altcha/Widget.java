// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/** How the page shows the check: hidden with a status line, or as the ALTCHA checkbox in the form. */
record Widget(String display, String start, boolean hideFooter) {

    static final String INVISIBLE = "invisible";
    static final String STANDARD = "standard";
    static final String FLOATING = "floating";
    static final List<String> DISPLAYS = List.of(INVISIBLE, STANDARD, FLOATING);
    static final String LOAD = "load";
    static final String FOCUS = "focus";
    static final String SUBMIT = "submit";
    static final List<String> STARTS = List.of(LOAD, FOCUS, SUBMIT);
    static final Widget DEFAULTS = new Widget(INVISIBLE, LOAD, false);

    static Widget read(Map<String, String> config, Consumer<String> invalid) {
        return new Widget(
                choice(Settings.DISPLAY, DISPLAYS, config, invalid),
                choice(Settings.START, STARTS, config, invalid),
                "true".equals(trimmed(config.get(Settings.HIDE_FOOTER))));
    }

    boolean visible() {
        return !INVISIBLE.equals(display);
    }

    private static String choice(String key, List<String> options, Map<String, String> config, Consumer<String> invalid) {
        String value = trimmed(config.get(key));
        if (value == null || value.isEmpty()) {
            return options.get(0);
        }
        if (!options.contains(value)) {
            invalid.accept(key);
            return options.get(0);
        }
        return value;
    }

    private static String trimmed(String value) {
        return value == null ? null : value.trim();
    }
}
