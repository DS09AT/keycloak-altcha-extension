// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Properties;
import java.util.ResourceBundle;

import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.theme.ThemeResourceProvider;
import org.keycloak.theme.ThemeResourceProviderFactory;

/**
 * Serves the extension's message bundles for locales with a script, such as zh-Hans. Keycloak looks the
 * bundles of extensions up under {@code Locale.toString()}, which is {@code zh__#Hans} for these locales, and
 * so misses {@code messages_zh_Hans.properties}; the standard bundle name finds it.
 */
public final class ScriptLocaleMessages implements ThemeResourceProviderFactory, ThemeResourceProvider {

    static final String ID = "altcha-script-locale-messages";
    private static final String FOLDER = "theme-resources/messages/";
    private static final ResourceBundle.Control NAMES =
            ResourceBundle.Control.getControl(ResourceBundle.Control.FORMAT_PROPERTIES);

    /**
     * Where this extension's classes come from. Keycloak loads all providers through one class loader, so the
     * bundles are read relative to this JAR rather than through the class loader, which would find those of
     * other extensions as well.
     */
    private static final String ROOT = root();

    private static String root() {
        String self = ScriptLocaleMessages.class.getName().replace('.', '/') + ".class";
        String location = ScriptLocaleMessages.class.getClassLoader().getResource(self).toString();
        return location.substring(0, location.length() - self.length());
    }

    @Override
    public Properties getMessages(String baseBundlename, Locale locale) throws IOException {
        Properties messages = new Properties();
        if (locale == null || locale.getScript().isEmpty()) {
            return messages;
        }
        URL bundle = new URL(ROOT + FOLDER + NAMES.toBundleName(baseBundlename, locale) + ".properties");
        try (Reader reader = new InputStreamReader(bundle.openStream(), StandardCharsets.UTF_8)) {
            messages.load(reader);
        } catch (FileNotFoundException missing) {
            // This extension has no bundle for that locale.
        }
        return messages;
    }

    @Override
    public URL getTemplate(String name) {
        return null;
    }

    @Override
    public InputStream getResourceAsStream(String path) {
        return null;
    }

    @Override
    public ThemeResourceProvider create(KeycloakSession session) {
        return this;
    }

    @Override
    public void init(Config.Scope config) {
        // Nothing to configure.
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // Nothing to prepare.
    }

    @Override
    public void close() {
        // Holds no resources.
    }

    @Override
    public String getId() {
        return ID;
    }
}
