// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.text.MessageFormat;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;

import org.keycloak.common.Version;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.theme.Theme;
import org.keycloak.util.JsonSerialization;

/**
 * Adds the bot-check script to a login page. The challenge and the localised texts travel in the
 * fragment of the script URL: the browser never sends a fragment to the server, every theme renders the
 * {@code scripts} list, and no inline script or template change is needed.
 */
final class WidgetScript {

    /** Template attribute that tells the optional {@code altcha-bot-check.ftl} macro to render. */
    static final String ATTRIBUTE = "altchaBotCheck";
    static final String SCRIPT = "altcha/altcha-bot-check.js";
    static final List<String> TEXT_KEYS = List.of("altchaVerifying", "altchaFailed", "altchaRetry", "altchaLabel",
            "altchaVerified", "altchaExpired", "altchaRequired", "altchaFooter", "altchaLinkLabel");

    private WidgetScript() {
    }

    static void attach(LoginFormsProvider form, KeycloakSession session, BotCheck.Offer offer) {
        Theme theme = loginTheme(session);
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("challenge", offer.challenge());
        config.put("display", offer.widget().display());
        config.put("start", offer.widget().start());
        config.put("hideFooter", offer.widget().hideFooter());
        config.put("text", texts(session, theme));
        config.put("buttonClass", classes(theme, "kcButtonClass", "kcButtonSecondaryClass", "kcButtonBlockClass"));
        config.put("errorClass", classes(theme, "kcInputErrorMessageClass"));
        form.setAttribute(ATTRIBUTE, Boolean.TRUE);
        form.addScript(path(session, theme) + "#" + encode(config));
    }

    /** The URL path Keycloak serves {@code theme-resources/resources} under for the current login theme. */
    static String path(KeycloakSession session, Theme theme) {
        String base = session.getContext().getUri().getBaseUri().getRawPath();
        String themeSegment = URLEncoder.encode(theme.getName(), StandardCharsets.UTF_8).replace("+", "%20");
        return (base.endsWith("/") ? base : base + "/") + "resources/" + Version.RESOURCES_VERSION
                + "/login/" + themeSegment + "/" + SCRIPT;
    }

    /** Formatted like Keycloak's {@code msg()}, so escaping in the bundles means the same in both places. */
    private static Map<String, String> texts(KeycloakSession session, Theme theme) {
        Locale locale = session.getContext().resolveLocale(null, Theme.Type.LOGIN);
        Properties messages = read(() -> theme.getEnhancedMessages(session.getContext().getRealm(), locale));
        Map<String, String> texts = new LinkedHashMap<>();
        TEXT_KEYS.forEach(key -> texts.put(key, new MessageFormat(messages.getProperty(key, key), locale).format(new Object[0])));
        return texts;
    }

    /** Joins theme CSS classes, dropping duplicates: themes often repeat the base class in variants. */
    private static String classes(Theme theme, String... properties) {
        Properties values = read(theme::getProperties);
        Set<String> classes = new LinkedHashSet<>();
        for (String property : properties) {
            classes.addAll(Arrays.asList(values.getProperty(property, "").trim().split("\\s+")));
        }
        classes.remove("");
        return String.join(" ", classes);
    }

    private static String encode(Map<String, Object> config) {
        byte[] json = read(() -> JsonSerialization.writeValueAsBytes(config));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json);
    }

    private static Theme loginTheme(KeycloakSession session) {
        return read(() -> session.theme().getTheme(Theme.Type.LOGIN));
    }

    private static <T> T read(IoSupplier<T> supplier) {
        try {
            return supplier.get();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @FunctionalInterface
    private interface IoSupplier<T> {
        T get() throws IOException;
    }
}
