// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.LocalDate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;
import org.keycloak.provider.ProviderConfigProperty;

class SettingsTest {

    private static final LocalDate TODAY = LocalDate.of(2026, 12, 6);
    private static final Work PBKDF2_DEFAULTS = new Work(Algorithm.PBKDF2_SHA256, 5_000, 0, 1, 200, 1_000);
    private static final Work ARGON2_DEFAULTS = new Work(Algorithm.ARGON2ID, 2, 19_456, 1, 1, 20);

    @Test
    void emptyConfigUsesPbkdf2Sha256WithSecureDefaults() {
        Settings settings = Settings.fromConfig(Map.of());
        assertEquals(new Settings(false, null, PBKDF2_DEFAULTS, 300, Widget.DEFAULTS), settings);
        assertEquals(settings, Settings.DEFAULTS);
        assertFalse(settings.monitoring(TODAY));
        assertEquals(List.of(), Settings.invalidKeys(Map.of()));
    }

    @Test
    void choosingArgon2idAloneSetsEveryWorkValue() {
        assertEquals(ARGON2_DEFAULTS, Settings.fromConfig(Map.of(Settings.ALGORITHM, " ARGON2ID ")).work());
        assertEquals(new Work(Algorithm.PBKDF2_SHA512, 5_000, 0, 1, 200, 1_000),
                Settings.fromConfig(Map.of(Settings.ALGORITHM, "PBKDF2/SHA-512")).work());
    }

    @Test
    void powerUsersCanSetEveryValue() {
        Settings settings = Settings.fromConfig(config(Settings.MODE, " monitor ", Settings.MONITOR_UNTIL, "2026-12-31",
                Settings.ALGORITHM, "ARGON2ID", Settings.COST, "3", Settings.MEMORY_COST, "65536",
                Settings.PARALLELISM, "2", Settings.COUNTER_MIN, "4", Settings.COUNTER_MAX, "12",
                Settings.EXPIRY_SECONDS, "1800", Settings.DISPLAY, "floating", Settings.START, " submit ",
                Settings.HIDE_FOOTER, "true"));
        assertEquals(new Settings(true, LocalDate.of(2026, 12, 31),
                new Work(Algorithm.ARGON2ID, 3, 65_536, 2, 4, 12), 1_800, new Widget("floating", "submit", true)), settings);
        assertTrue(settings.widget().visible());
        assertEquals(List.of(), Settings.invalidKeys(Map.of(Settings.ALGORITHM, "PBKDF2/SHA-384", Settings.COST, "20000",
                Settings.COUNTER_MIN, " ", Settings.COUNTER_MAX, "999", Settings.EXPIRY_SECONDS, "60")));
    }

    @Test
    void whitespaceOnlyValuesCountAsUnset() {
        Map<String, String> blank = Map.of(Settings.MODE, " ", Settings.ALGORITHM, "  ", Settings.MONITOR_UNTIL, "\t",
                Settings.COST, " ");
        assertEquals(Settings.DEFAULTS, Settings.fromConfig(blank));
        assertEquals(List.of(), Settings.invalidKeys(blank));
    }

    @Test
    void pbkdf2IgnoresTheArgon2OnlySettings() {
        Map<String, String> config = Map.of(Settings.MEMORY_COST, "nonsense", Settings.PARALLELISM, "9");
        assertEquals(PBKDF2_DEFAULTS, Settings.fromConfig(config).work());
        assertEquals(List.of(), Settings.invalidKeys(config));
    }

    @Test
    void unusableValuesFallBackAndAreReported() {
        Map<String, String> broken = Map.ofEntries(Map.entry(Settings.MODE, "Monitor"),
                Map.entry(Settings.MONITOR_UNTIL, "tomorrow"), Map.entry(Settings.ALGORITHM, "MD5"),
                Map.entry(Settings.COST, "50000"), Map.entry(Settings.COUNTER_MIN, "x"),
                Map.entry(Settings.EXPIRY_SECONDS, "300 s"), Map.entry(Settings.DISPLAY, "overlay"),
                Map.entry(Settings.START, "never"), Map.entry(Settings.HIDE_FOOTER, "yes"));
        Settings settings = Settings.fromConfig(broken);
        assertEquals(new Settings(false, null, PBKDF2_DEFAULTS, 300, Widget.DEFAULTS), settings);
        assertFalse(settings.widget().visible());
        assertFalse(settings.monitorRequested(), "an unknown mode never monitors");
        assertEquals(Set.of(Settings.MODE, Settings.MONITOR_UNTIL, Settings.ALGORITHM, Settings.COST,
                Settings.COUNTER_MIN, Settings.EXPIRY_SECONDS, Settings.DISPLAY, Settings.START),
                Set.copyOf(Settings.invalidKeys(broken)));
    }

    @Test
    void valuesThatDoNotFitTogetherFallBackAsAWhole() {
        Map<String, String> inverted = Map.of(Settings.COUNTER_MIN, "900", Settings.COUNTER_MAX, "100", Settings.COST, "2000");
        assertEquals(PBKDF2_DEFAULTS, Settings.fromConfig(inverted).work());
        assertEquals(List.of(Settings.COUNTER_MAX), Settings.invalidKeys(inverted));

        Map<String, String> lanes = Map.of(Settings.ALGORITHM, "ARGON2ID", Settings.PARALLELISM, "3");
        assertEquals(ARGON2_DEFAULTS, Settings.fromConfig(lanes).work(), "19456 KiB is no multiple of 4 x 3 lanes");
        assertEquals(List.of(Settings.MEMORY_COST), Settings.invalidKeys(lanes));

        Map<String, String> tooMuch = Map.of(Settings.ALGORITHM, "ARGON2ID", Settings.COST, "8",
                Settings.MEMORY_COST, "262144", Settings.COUNTER_MAX, "200");
        assertEquals(ARGON2_DEFAULTS, Settings.fromConfig(tooMuch).work());
        assertEquals(List.of(Settings.COST), Settings.invalidKeys(tooMuch));

        Map<String, String> pbkdf2TooMuch = Map.of(Settings.COST, "20000", Settings.COUNTER_MAX, "5000");
        assertEquals(PBKDF2_DEFAULTS, Settings.fromConfig(pbkdf2TooMuch).work());
    }

    @Test
    void monitorModeNeedsACurrentEndDate() {
        Map<String, String> config = new HashMap<>(Map.of(Settings.MODE, "monitor"));
        assertFalse(Settings.fromConfig(config).monitoring(TODAY));
        assertNull(Settings.fromConfig(config).monitorUntil());

        config.put(Settings.MONITOR_UNTIL, "2026-12-06");
        assertTrue(Settings.fromConfig(config).monitoring(TODAY));
        assertFalse(Settings.fromConfig(config).monitoring(TODAY.plusDays(1)));

        config.put(Settings.MODE, "enforce");
        assertFalse(Settings.fromConfig(config).monitoring(TODAY));
    }

    @Test
    void everyKeyIsDeclaredWithLabelAndHelpAndOnlyModeAlgorithmAndLifetimeArePrefilled() {
        List<ProviderConfigProperty> properties = Settings.CONFIG_PROPERTIES;
        assertEquals(List.of(Settings.MODE, Settings.MONITOR_UNTIL, Settings.DISPLAY, Settings.START,
                Settings.HIDE_FOOTER, Settings.ALGORITHM, Settings.COST, Settings.MEMORY_COST, Settings.PARALLELISM,
                Settings.COUNTER_MIN, Settings.COUNTER_MAX, Settings.EXPIRY_SECONDS),
                properties.stream().map(ProviderConfigProperty::getName).toList());
        properties.forEach(property -> {
            assertFalse(property.getLabel().isBlank());
            assertFalse(property.getHelpText().isBlank());
            assertFalse(property.getHelpText().contains("—"));
        });
        Set<String> prefilled = properties.stream().filter(p -> p.getDefaultValue() != null)
                .map(ProviderConfigProperty::getName).collect(Collectors.toSet());
        assertEquals(Set.of(Settings.MODE, Settings.DISPLAY, Settings.START, Settings.HIDE_FOOTER, Settings.ALGORITHM),
                prefilled);
        assertEquals(Algorithm.names(), properties.get(5).getOptions());
        assertEquals(Widget.DISPLAYS, properties.get(2).getOptions());
        assertEquals(Widget.STARTS, properties.get(3).getOptions());
    }

    @Test
    void emptyLifetimeFollowsTheRealmsLoginActionTimeoutWithinBounds() {
        assertEquals(900, Settings.fromConfig(Map.of(), new Settings.Context(900, false)).expirySeconds());
        assertEquals(60, Settings.fromConfig(Map.of(), new Settings.Context(10, false)).expirySeconds());
        assertEquals(1_800, Settings.fromConfig(Map.of(), new Settings.Context(36_000, false)).expirySeconds());
        assertEquals(120, Settings.fromConfig(Map.of(Settings.EXPIRY_SECONDS, "120"), new Settings.Context(900, false))
                .expirySeconds(), "an explicit value wins");
        assertEquals(900, Settings.fromConfig(Map.of(Settings.EXPIRY_SECONDS, "5"), new Settings.Context(900, false))
                .expirySeconds(), "an unusable value falls back to the realm's timeout");
        assertEquals(900, Settings.fromConfig(Map.of(Settings.EXPIRY_SECONDS, "1801"), new Settings.Context(900, false))
                .expirySeconds(), "a value above the range falls back too");
        assertEquals(List.of(Settings.EXPIRY_SECONDS), Settings.invalidKeys(Map.of(Settings.EXPIRY_SECONDS, "1801")));
    }

    @Test
    void fipsModeTreatsArgon2idAsUnavailableButKeepsPbkdf2() {
        Settings.Context fips = new Settings.Context(300, true);
        assertEquals(PBKDF2_DEFAULTS, Settings.fromConfig(Map.of(Settings.ALGORITHM, "ARGON2ID"), fips).work());
        assertEquals(List.of(Settings.ALGORITHM), Settings.invalidKeys(Map.of(Settings.ALGORITHM, "ARGON2ID"), fips));
        assertEquals(Algorithm.PBKDF2_SHA512,
                Settings.fromConfig(Map.of(Settings.ALGORITHM, "PBKDF2/SHA-512"), fips).work().algorithm());
        assertEquals(List.of(), Settings.invalidKeys(Map.of(Settings.ALGORITHM, "PBKDF2/SHA-384"), fips));
    }

    @Test
    void fipsFallbackDropsEveryArgon2idWorkValue() {
        Settings.Context fips = new Settings.Context(300, true);
        Map<String, String> argon2 = Map.of(Settings.ALGORITHM, "ARGON2ID", Settings.COST, "3", Settings.MEMORY_COST, "19456",
                Settings.PARALLELISM, "1", Settings.COUNTER_MIN, "1", Settings.COUNTER_MAX, "20");
        assertEquals(PBKDF2_DEFAULTS, Settings.fromConfig(argon2, fips).work());
        assertEquals(List.of(Settings.ALGORITHM, Settings.COST, Settings.MEMORY_COST, Settings.PARALLELISM,
                Settings.COUNTER_MIN, Settings.COUNTER_MAX), Settings.invalidKeys(argon2, fips));

        Map<String, String> counters = Map.of(Settings.ALGORITHM, "ARGON2ID", Settings.COUNTER_MIN, "1",
                Settings.COUNTER_MAX, "20", Settings.COST, " ");
        assertEquals(PBKDF2_DEFAULTS, Settings.fromConfig(counters, fips).work());
        assertEquals(List.of(Settings.ALGORITHM, Settings.COUNTER_MIN, Settings.COUNTER_MAX),
                Settings.invalidKeys(counters, fips));
    }

    @Test
    void unknownAlgorithmDropsEveryWorkValue() {
        for (String unknown : List.of("ARGON2", "pbkdf2", "MD5")) {
            Map<String, String> config = Map.of(Settings.ALGORITHM, unknown, Settings.COST, "5000",
                    Settings.COUNTER_MIN, "1", Settings.COUNTER_MAX, "20");
            assertEquals(PBKDF2_DEFAULTS, Settings.fromConfig(config).work(), unknown);
            assertEquals(List.of(Settings.ALGORITHM, Settings.COST, Settings.COUNTER_MIN, Settings.COUNTER_MAX),
                    Settings.invalidKeys(config), unknown);
        }
    }

    @Test
    void usableAlgorithmKeepsItsWorkValues() {
        Map<String, String> blank = Map.of(Settings.ALGORITHM, " ", Settings.COUNTER_MIN, "1", Settings.COUNTER_MAX, "20");
        assertEquals(new Work(Algorithm.PBKDF2_SHA256, 5_000, 0, 1, 1, 20), Settings.fromConfig(blank).work());
        assertEquals(List.of(), Settings.invalidKeys(blank));

        Settings.Context fips = new Settings.Context(300, true);
        Map<String, String> sha512 = Map.of(Settings.ALGORITHM, "PBKDF2/SHA-512", Settings.COUNTER_MIN, "10",
                Settings.COUNTER_MAX, "50");
        assertEquals(new Work(Algorithm.PBKDF2_SHA512, 5_000, 0, 1, 10, 50), Settings.fromConfig(sha512, fips).work());
        assertEquals(List.of(), Settings.invalidKeys(sha512, fips));
    }

    private static Map<String, String> config(String... pairs) {
        Map<String, String> config = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            config.put(pairs[i], pairs[i + 1]);
        }
        return config;
    }

}
