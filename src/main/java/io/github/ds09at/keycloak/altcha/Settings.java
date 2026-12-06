// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

/**
 * The per-execution configuration, read on every request. A missing, malformed or out-of-range value
 * falls back to its secure default, so a configuration mistake never switches the check off.
 */
record Settings(boolean monitorRequested, LocalDate monitorUntil, Work work, int expirySeconds, Widget widget) {

    static final String MODE = "mode";
    static final String MONITOR_UNTIL = "monitorUntil";
    static final String ALGORITHM = "algorithm";
    static final String DISPLAY = "display";
    static final String START = "start";
    static final String HIDE_FOOTER = "hideFooter";
    static final String COST = "cost";
    static final String MEMORY_COST = "memoryCost";
    static final String PARALLELISM = "parallelism";
    static final String COUNTER_MIN = "counterMin";
    static final String COUNTER_MAX = "counterMax";
    static final String EXPIRY_SECONDS = "expirySeconds";
    static final String ENFORCE = "enforce";
    static final String MONITOR = "monitor";
    static final Algorithm DEFAULT_ALGORITHM = Algorithm.PBKDF2_SHA256;
    private static final List<String> WORK_KEYS = List.of(COST, MEMORY_COST, PARALLELISM, COUNTER_MIN, COUNTER_MAX);

    static final Bound EXPIRY_BOUND = new Bound(300, 60, 1_800);

    static final Settings DEFAULTS = fromConfig(Map.of());
    /** Keycloak's default login action timeout, used when no realm is at hand. */
    static final int DEFAULT_LIFETIME = 300;

    /**
     * The admin console translates each label and help text as a key of the messages bundles in
     * theme-resources, so every property has the keys altcha&lt;Name&gt;Label and altcha&lt;Name&gt;Help.
     */
    static final List<ProviderConfigProperty> CONFIG_PROPERTIES = ProviderConfigurationBuilder.create()
            .property(property(MODE, ProviderConfigProperty.LIST_TYPE, List.of(ENFORCE, MONITOR), ENFORCE))
            .property(property(MONITOR_UNTIL, ProviderConfigProperty.STRING_TYPE, null, null))
            .property(property(DISPLAY, ProviderConfigProperty.LIST_TYPE, Widget.DISPLAYS, Widget.INVISIBLE))
            .property(property(START, ProviderConfigProperty.LIST_TYPE, Widget.STARTS, Widget.LOAD))
            .property(property(HIDE_FOOTER, ProviderConfigProperty.BOOLEAN_TYPE, null, "false"))
            .property(property(ALGORITHM, ProviderConfigProperty.LIST_TYPE, Algorithm.names(), DEFAULT_ALGORITHM.value()))
            .property(property(COST, ProviderConfigProperty.INTEGER_TYPE, null, null))
            .property(property(MEMORY_COST, ProviderConfigProperty.INTEGER_TYPE, null, null))
            .property(property(PARALLELISM, ProviderConfigProperty.INTEGER_TYPE, null, null))
            .property(property(COUNTER_MIN, ProviderConfigProperty.INTEGER_TYPE, null, null))
            .property(property(COUNTER_MAX, ProviderConfigProperty.INTEGER_TYPE, null, null))
            .property(property(EXPIRY_SECONDS, ProviderConfigProperty.INTEGER_TYPE, null, null))
            .build();

    static String messageKey(String name, String suffix) {
        return "altcha" + Character.toUpperCase(name.charAt(0)) + name.substring(1) + suffix;
    }

    private static ProviderConfigProperty property(String name, String type, List<String> options, String defaultValue) {
        ProviderConfigProperty property = new ProviderConfigProperty(name, messageKey(name, "Label"),
                messageKey(name, "Help"), type, defaultValue);
        if (options != null) {
            property.setOptions(options);
        }
        return property;
    }

    /** Reads an execution's configuration outside any realm and FIPS mode; an empty map means the defaults. */
    static Settings fromConfig(Map<String, String> config) {
        return fromConfig(config, new Context(DEFAULT_LIFETIME, false));
    }

    static Settings fromConfig(Map<String, String> config, Context context) {
        return read(config, context, ignored -> { });
    }

    /** Keys whose value is set but unusable, so their default applies; blank values count as unset. */
    static List<String> invalidKeys(Map<String, String> config, Context context) {
        List<String> invalid = new ArrayList<>();
        read(config, context, invalid::add);
        return invalid;
    }

    static List<String> invalidKeys(Map<String, String> config) {
        return invalidKeys(config, new Context(DEFAULT_LIFETIME, false));
    }

    private static Settings read(Map<String, String> config, Context context, Consumer<String> invalid) {
        Bound lifetime = new Bound(EXPIRY_BOUND.clamp(context.realmLifetime()), EXPIRY_BOUND.min(), EXPIRY_BOUND.max());
        return new Settings(
                mode(config.get(MODE), invalid),
                date(config.get(MONITOR_UNTIL), invalid),
                work(config, context.fips(), invalid),
                lifetime.read(EXPIRY_SECONDS, config, invalid),
                Widget.read(config, invalid));
    }

    /**
     * What the realm and the server contribute: the realm's login action timeout as the default
     * lifetime, and whether FIPS mode restricts the algorithms.
     */
    record Context(int realmLifetime, boolean fips) {
    }

    /** Whether monitor mode is in force on {@code today} (UTC); anything else enforces. */
    boolean monitoring(LocalDate today) {
        return monitorRequested && monitorUntil != null && !today.isAfter(monitorUntil);
    }

    private static boolean mode(String value, Consumer<String> invalid) {
        String trimmed = isBlank(value) ? ENFORCE : value.trim();
        if (!List.of(ENFORCE, MONITOR).contains(trimmed)) {
            invalid.accept(MODE);
        }
        return MONITOR.equals(trimmed);
    }

    /**
     * Work values belong to the algorithm they were set for, so an unusable algorithm takes them along
     * and the default algorithm applies with all its defaults.
     */
    private static Work work(Map<String, String> config, boolean fips, Consumer<String> invalid) {
        Optional<Algorithm> algorithm = algorithm(config.get(ALGORITHM), fips);
        if (algorithm.isPresent()) {
            return Work.read(algorithm.get(), config, invalid);
        }
        invalid.accept(ALGORITHM);
        WORK_KEYS.stream().filter(key -> !isBlank(config.get(key))).forEach(invalid);
        return DEFAULT_ALGORITHM.profile().defaults(DEFAULT_ALGORITHM);
    }

    /** Argon2id is no FIPS-approved algorithm, so FIPS mode treats it like an unknown one. */
    private static Optional<Algorithm> algorithm(String value, boolean fips) {
        if (isBlank(value)) {
            return Optional.of(DEFAULT_ALGORITHM);
        }
        return Algorithm.of(value.trim()).filter(algorithm -> !(fips && algorithm.memoryHard()));
    }

    private static LocalDate date(String value, Consumer<String> invalid) {
        if (isBlank(value)) {
            return null;
        }
        try {
            return LocalDate.parse(value.trim());
        } catch (DateTimeParseException e) {
            invalid.accept(MONITOR_UNTIL);
            return null;
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
