// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

/**
 * Every bundle carries every login key, the languages of the admin console also its keys, and no text needs
 * MessageFormat escaping or uses dashes as punctuation.
 */
class MessagesTest {

    private static final Path DIRECTORY = Path.of("src/main/resources/theme-resources/messages");
    private static final Set<String> KEYS = Set.of(BotCheck.MESSAGE, "altchaVerifying", "altchaFailed", "altchaRetry",
            "altchaNoScript", "altchaLabel", "altchaVerified", "altchaExpired", "altchaRequired", "altchaFooter",
            "altchaLinkLabel");
    /** The languages the admin console ships; it reads its texts from the same bundles. */
    static final Set<String> ADMIN_LOCALES = Set.of("ca", "cs", "de", "el", "en", "es", "eu", "fa", "fr", "hy", "id",
            "it", "ja", "ka", "kk", "ky", "lt", "nl", "no", "pl", "pt_BR", "ro", "ru", "sl", "sv", "tr", "uk", "vi",
            "zh_Hans", "zh_Hant");

    static Set<String> adminKeys() {
        return Settings.CONFIG_PROPERTIES.stream()
                .flatMap(property -> Stream.of(property.getLabel(), property.getHelpText()))
                .collect(Collectors.toSet());
    }

    static String locale(Path bundle) {
        String name = bundle.getFileName().toString();
        return name.substring("messages_".length(), name.length() - ".properties".length());
    }

    private static Set<String> expectedKeys(Path bundle) {
        Set<String> expected = new TreeSet<>(KEYS);
        if (ADMIN_LOCALES.contains(locale(bundle))) {
            expected.addAll(adminKeys());
        }
        return expected;
    }

    static List<Path> bundles() throws IOException {
        try (Stream<Path> files = Files.list(DIRECTORY)) {
            return files.filter(file -> file.getFileName().toString().startsWith("messages_")).sorted().toList();
        }
    }

    static Properties read(Path bundle) throws IOException {
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(bundle, StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        return properties;
    }

    @Test
    void everyBundleHasExactlyTheKnownKeys() throws IOException {
        assertEquals(41, bundles().size(), "one bundle per language Keycloak ships");
        for (Path bundle : bundles()) {
            assertEquals(expectedKeys(bundle), new TreeSet<>(read(bundle).stringPropertyNames()), bundle.toString());
        }
        assertTrue(KEYS.containsAll(WidgetScript.TEXT_KEYS));
        assertTrue(bundles().stream().map(MessagesTest::locale).toList().containsAll(ADMIN_LOCALES));
        for (Path bundle : bundles()) {
            Properties texts = read(bundle);
            // The script turns the word ALTCHA into the link; without it the footer would lose the link.
            assertTrue(texts.getProperty("altchaFooter").contains("ALTCHA"), bundle.toString());
            assertTrue(texts.getProperty("altchaLinkLabel").contains("ALTCHA"), bundle.toString());
        }
    }

    @Test
    void textsNeedNoEscapingAndAvoidDashPunctuation() throws IOException {
        for (Path bundle : bundles()) {
            for (String value : read(bundle).stringPropertyNames().stream().map(read(bundle)::getProperty).toList()) {
                assertFalse(value.isBlank(), bundle.toString());
                assertFalse(value.contains("'") || value.contains("{"), bundle + ": " + value);
                assertFalse(value.contains("—") || value.contains("–"), bundle + ": " + value);
            }
        }
    }
}
