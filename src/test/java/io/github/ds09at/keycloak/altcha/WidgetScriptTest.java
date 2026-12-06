// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.keycloak.common.Version;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.theme.Theme;
import org.keycloak.util.JsonSerialization;
import org.mockito.ArgumentCaptor;

class WidgetScriptTest {

    private final KeycloakMocks kc = new KeycloakMocks();
    private final LoginFormsProvider form = mock(LoginFormsProvider.class);

    WidgetScriptTest() throws Exception {
    }

    @Test
    void scriptUrlCarriesChallengeTextsAndThemeClassesInItsFragment() throws Exception {
        WidgetScript.attach(form, kc.session, new BotCheck.Offer("{\"parameters\":{}}", new Widget("standard", "focus", true)));
        ArgumentCaptor<String> url = ArgumentCaptor.forClass(String.class);
        verify(form).addScript(url.capture());
        verify(form).setAttribute(WidgetScript.ATTRIBUTE, Boolean.TRUE);
        String[] parts = url.getValue().split("#");
        assertEquals("/auth/resources/" + Version.RESOURCES_VERSION + "/login/keycloak.v2/altcha/altcha-bot-check.js", parts[0]);
        assertTrue(parts[1].matches("[A-Za-z0-9_-]+"));
        Map<?, ?> config = JsonSerialization.readValue(Base64.getUrlDecoder().decode(parts[1]), Map.class);
        assertEquals("{\"parameters\":{}}", config.get("challenge"));
        Map<?, ?> texts = (Map<?, ?>) config.get("text");
        assertEquals(WidgetScript.TEXT_KEYS, List.copyOf(texts.keySet()));
        assertEquals("Checking", texts.get("altchaVerifying"));
        assertEquals("altchaRetry", texts.get("altchaRetry"), "a missing text falls back to its key");
        assertEquals("Stays 'quoted'", texts.get("altchaLabel"), "texts are formatted like msg()");
        assertEquals("standard", config.get("display"));
        assertEquals("focus", config.get("start"));
        assertEquals(Boolean.TRUE, config.get("hideFooter"));
        assertEquals("pf-v5-c-button pf-m-secondary", config.get("buttonClass"));
        assertEquals("error", config.get("errorClass"));
        assertTrue(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8).startsWith("{"));
    }

    @Test
    void baseWithoutTrailingSlashAndUnusualThemeNamesStayValidPaths() {
        when(kc.session.getContext().getUri().getBaseUri()).thenReturn(URI.create("https://id.example"));
        when(kc.theme.getName()).thenReturn("my theme");
        assertEquals("/resources/" + Version.RESOURCES_VERSION + "/login/my%20theme/altcha/altcha-bot-check.js",
                WidgetScript.path(kc.session, kc.theme));
        when(kc.theme.getName()).thenReturn("a/b");
        assertTrue(WidgetScript.path(kc.session, kc.theme).contains("/login/a%2Fb/"));
    }

    @Test
    void unreadableThemeSurfacesAsUncheckedError() throws Exception {
        when(kc.session.theme().getTheme(Theme.Type.LOGIN)).thenThrow(new IOException("broken"));
        assertThrows(UncheckedIOException.class,
                () -> WidgetScript.attach(form, kc.session, new BotCheck.Offer("{}", Widget.DEFAULTS)));
    }
}
