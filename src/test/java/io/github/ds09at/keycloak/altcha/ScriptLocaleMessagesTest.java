// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;

import org.junit.jupiter.api.Test;

/** Locales with a script get the extension's own bundle, which Keycloak's lookup for extensions misses. */
class ScriptLocaleMessagesTest {

    private final ScriptLocaleMessages provider = new ScriptLocaleMessages();

    private static Properties bundle(String locale) throws Exception {
        Properties properties = new Properties();
        try (Reader reader = Files.newBufferedReader(
                Path.of("src/main/resources/theme-resources/messages/messages_" + locale + ".properties"),
                StandardCharsets.UTF_8)) {
            properties.load(reader);
        }
        return properties;
    }

    @Test
    void chineseScriptsGetTheirOwnBundles() throws Exception {
        assertEquals(bundle("zh_Hans"), provider.getMessages("messages", Locale.forLanguageTag("zh-Hans")));
        assertEquals(bundle("zh_Hant"), provider.getMessages("messages", Locale.forLanguageTag("zh-Hant")));
        assertEquals("zh__#Hans", Locale.forLanguageTag("zh-Hans").toString(), "the name Keycloak looks for");
    }

    @Test
    void localesWithoutScriptAreLeftToKeycloak() throws Exception {
        assertTrue(provider.getMessages("messages", Locale.GERMAN).isEmpty());
        assertTrue(provider.getMessages("messages", Locale.forLanguageTag("pt-BR")).isEmpty());
        assertTrue(provider.getMessages("messages", null).isEmpty());
    }

    @Test
    void scriptWithoutBundleAndOtherBundleNamesGiveNothing() throws Exception {
        assertTrue(provider.getMessages("messages", Locale.forLanguageTag("sr-Latn")).isEmpty());
        assertTrue(provider.getMessages("admin-messages", Locale.forLanguageTag("zh-Hans")).isEmpty());
    }

    @Test
    void servesNoTemplatesOrResources() throws Exception {
        assertNull(provider.getTemplate("altcha-bot-check.ftl"));
        assertNull(provider.getResourceAsStream("altcha/altcha-bot-check.js"));
        assertSame(provider, provider.create(null));
        assertEquals(ScriptLocaleMessages.ID, provider.getId());
        provider.init(null);
        provider.postInit(null);
        provider.close();
    }
}
