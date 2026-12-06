// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.keycloak.provider.ProviderConfigProperty;

/** The admin console translates every label and help text from the messages bundles, with the numbers of the code. */
class AdminMessagesTest {

    private static final Algorithm.Profile PBKDF2 = Algorithm.Profile.PBKDF2;
    private static final Algorithm.Profile ARGON2ID = Algorithm.Profile.ARGON2ID;

    /** The numbers each help text has to state, taken from the bounds in the code. */
    private static final Map<String, List<Bound>> NUMBERS = Map.of(
            Settings.COST, List.of(PBKDF2.cost(), ARGON2ID.cost()),
            Settings.MEMORY_COST, List.of(ARGON2ID.memoryCost()),
            Settings.PARALLELISM, List.of(ARGON2ID.parallelism()),
            Settings.COUNTER_MIN, List.of(PBKDF2.counterMin(), ARGON2ID.counterMin()),
            Settings.COUNTER_MAX, List.of(PBKDF2.counterMax(), ARGON2ID.counterMax()));

    private static List<Path> bundles() throws IOException {
        return MessagesTest.bundles().stream()
                .filter(bundle -> MessagesTest.ADMIN_LOCALES.contains(MessagesTest.locale(bundle))).toList();
    }

    private static Properties read(Path bundle) throws IOException {
        return MessagesTest.read(bundle);
    }

    private static boolean states(String text, int number) {
        return Pattern.compile("(?<!\\d)" + number + "(?!\\d)").matcher(text).find();
    }

    @Test
    void everyAdminLanguageTranslatesEveryLabelAndHelpText() throws IOException {
        assertEquals(MessagesTest.ADMIN_LOCALES.size(), bundles().size());
        for (Path bundle : bundles()) {
            assertTrue(read(bundle).stringPropertyNames().containsAll(MessagesTest.adminKeys()), bundle.toString());
        }
    }

    @Test
    void labelsAndHelpTextsAreKeysOfOneScheme() {
        for (ProviderConfigProperty property : Settings.CONFIG_PROPERTIES) {
            assertEquals(Settings.messageKey(property.getName(), "Label"), property.getLabel());
            assertEquals(Settings.messageKey(property.getName(), "Help"), property.getHelpText());
        }
    }

    @Test
    void helpTextsStateTheRangesOfTheCode() throws IOException {
        for (Path bundle : bundles()) {
            Properties texts = read(bundle);
            NUMBERS.forEach((name, bounds) -> {
                String help = texts.getProperty(Settings.messageKey(name, "Help"));
                for (Bound bound : bounds) {
                    for (int number : new int[] {bound.min(), bound.max(), bound.fallback()}) {
                        assertTrue(states(help, number), bundle + " " + name + " lacks " + number);
                    }
                }
            });
            String lifetime = texts.getProperty(Settings.messageKey(Settings.EXPIRY_SECONDS, "Help"));
            assertTrue(states(lifetime, Settings.EXPIRY_BOUND.min()) && states(lifetime, Settings.EXPIRY_BOUND.max()),
                    bundle.toString());
        }
    }
}
