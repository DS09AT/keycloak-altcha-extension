// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.net.URI;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;

import org.keycloak.events.EventBuilder;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.ThemeManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.theme.Theme;

/** A Keycloak request as far as the bot check sees it. */
final class KeycloakMocks {

    final KeycloakSession session = mock(KeycloakSession.class);
    final RealmModel realm = mock(RealmModel.class);
    final EventBuilder event = mock(EventBuilder.class);
    final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    final HttpRequest request = mock(HttpRequest.class);
    final Theme theme = mock(Theme.class);
    final MultivaluedMap<String, String> form = new MultivaluedHashMap<>();
    final Map<String, String> config = new HashMap<>();
    final Map<String, Long> singleUse = new HashMap<>();
    KeyRing keys = Fixtures.KEYS;
    DerivationBudget budget = new DerivationBudget(64);

    KeycloakMocks() throws IOException {
        AltchaServer server = mock(AltchaServer.class);
        when(authSession.getTabId()).thenReturn(Fixtures.TAB);
        when(server.keyRing()).thenAnswer(invocation -> keys);
        when(server.derivationBudget()).thenAnswer(invocation -> budget);
        when(session.getProvider(AltchaServer.class)).thenReturn(server);
        SingleUseObjectProvider store = mock(SingleUseObjectProvider.class);
        when(store.putIfAbsent(anyString(), anyLong())).thenAnswer(invocation ->
                singleUse.putIfAbsent(invocation.getArgument(0), invocation.getArgument(1)) == null);
        when(session.singleUseObjects()).thenReturn(store);
        when(realm.getId()).thenReturn(Fixtures.REALM);
        when(realm.getName()).thenReturn("test");
        when(realm.getAccessCodeLifespanUserAction()).thenReturn(300);
        when(request.getDecodedFormParameters()).thenReturn(form);

        KeycloakContext context = mock(KeycloakContext.class);
        KeycloakUriInfo uri = mock(KeycloakUriInfo.class);
        when(uri.getBaseUri()).thenReturn(URI.create("https://id.example/auth/"));
        when(context.getUri()).thenReturn(uri);
        when(context.getRealm()).thenReturn(realm);
        when(context.resolveLocale(any(), any())).thenReturn(java.util.Locale.ENGLISH);
        when(session.getContext()).thenReturn(context);
        ThemeManager themes = mock(ThemeManager.class);
        when(themes.getTheme(Theme.Type.LOGIN)).thenReturn(theme);
        when(session.theme()).thenReturn(themes);
        when(theme.getName()).thenReturn("keycloak.v2");
        Properties messages = new Properties();
        messages.setProperty("altchaVerifying", "Checking");
        messages.setProperty("altchaFailed", "Failed");
        messages.setProperty("altchaLabel", "Stays ''quoted''");
        when(theme.getEnhancedMessages(any(), any())).thenReturn(messages);
        Properties properties = new Properties();
        properties.setProperty("kcButtonClass", "pf-v5-c-button");
        properties.setProperty("kcButtonSecondaryClass", " pf-v5-c-button  pf-m-secondary ");
        properties.setProperty("kcInputErrorMessageClass", "error");
        when(theme.getProperties()).thenReturn(properties);
    }

    CheckScope scope() {
        return new CheckScope(session, realm, Fixtures.EXECUTION, config, event, authSession, form);
    }
}
