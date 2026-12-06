// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

class BotCheckAuthenticatorFactoryTest {

    private static final List<BotCheckAuthenticatorFactory> FACTORIES = List.of(
            new BotCheckUsernamePasswordFormFactory(), new BotCheckUsernameFormFactory(),
            new BotCheckPasswordFormFactory(), new BotCheckIdpUsernamePasswordFormFactory(),
            new BotCheckResetChooseUserFactory());

    @Test
    void idsFitTheExecutionColumnAndNameTheirBuiltInStep() {
        for (BotCheckAuthenticatorFactory factory : FACTORIES) {
            assertTrue(factory.getId().length() <= 36, factory.getId());
            assertTrue(factory.getId().startsWith("altcha-"), factory.getId());
            assertFalse(factory.getDisplayType().isBlank());
            assertFalse(factory.getHelpText().isBlank());
            assertTrue(factory.isConfigurable());
            assertSame(Settings.CONFIG_PROPERTIES, factory.getConfigProperties());
        }
        assertEquals(List.of("auth-username-password-form", "auth-username-form", "auth-password-form",
                "idp-username-password-form", "reset-credentials-choose-user"),
                FACTORIES.stream().map(BotCheckAuthenticatorFactory::delegateId).toList());
    }

    @Test
    void flowBehaviourComesFromTheBuiltInFactory() {
        KeycloakSessionFactory sessionFactory = mock(KeycloakSessionFactory.class);
        KeycloakSession session = mock(KeycloakSession.class);
        AuthenticatorFactory builtIn = mock(AuthenticatorFactory.class);
        Authenticator builtInAuthenticator = mock(Authenticator.class);
        Requirement[] choices = {Requirement.REQUIRED};
        when(sessionFactory.getProviderFactory(Authenticator.class, "auth-username-password-form")).thenReturn(builtIn);
        when(builtIn.create(session)).thenReturn(builtInAuthenticator);
        when(builtIn.getReferenceCategory()).thenReturn("password");
        when(builtIn.getOptionalReferenceCategories(session)).thenReturn(Set.of("webauthn-passwordless"));
        when(builtIn.getRequirementChoices()).thenReturn(choices);
        when(builtIn.isUserSetupAllowed()).thenReturn(true);

        BotCheckAuthenticatorFactory factory = FACTORIES.get(0);
        factory.init(null);
        factory.postInit(sessionFactory);
        assertInstanceOf(BotCheckAuthenticator.class, factory.create(session));
        assertEquals("password", factory.getReferenceCategory());
        assertEquals(Set.of("webauthn-passwordless"), factory.getOptionalReferenceCategories(session));
        assertArrayEquals(choices, factory.getRequirementChoices());
        assertTrue(factory.isUserSetupAllowed());
        factory.close();
    }

    @Test
    void onlyTheLoginFormsLetACancelEndTheFlow() throws Exception {
        Map<String, Boolean> cancels = Map.of(BotCheckUsernamePasswordFormFactory.PROVIDER_ID, true,
                BotCheckUsernameFormFactory.PROVIDER_ID, true, BotCheckPasswordFormFactory.PROVIDER_ID, true,
                BotCheckIdpUsernamePasswordFormFactory.PROVIDER_ID, true, BotCheckResetChooseUserFactory.PROVIDER_ID, false);
        for (BotCheckAuthenticatorFactory factory : FACTORIES) {
            KeycloakMocks kc = new KeycloakMocks();
            kc.form.putSingle("cancel", "on");
            kc.form.putSingle("username", "user-a");
            AuthenticationFlowContext context = context(kc);
            Authenticator builtInAuthenticator = mock(Authenticator.class);
            AuthenticatorFactory builtIn = mock(AuthenticatorFactory.class);
            when(builtIn.create(kc.session)).thenReturn(builtInAuthenticator);
            KeycloakSessionFactory sessionFactory = mock(KeycloakSessionFactory.class);
            when(sessionFactory.getProviderFactory(Authenticator.class, factory.delegateId())).thenReturn(builtIn);
            factory.postInit(sessionFactory);

            factory.create(kc.session).action(context);
            boolean cancelled = cancels.get(factory.getId());
            verify(context, times(cancelled ? 1 : 0)).cancelLogin();
            verify(builtInAuthenticator, never()).action(context);
            verify(builtInAuthenticator, times(cancelled ? 0 : 1)).authenticate(context);
            verify(kc.event, times(cancelled ? 0 : 1)).error(BotCheck.EVENT_ERROR);
        }
    }

    private static AuthenticationFlowContext context(KeycloakMocks kc) {
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        when(context.getSession()).thenReturn(kc.session);
        when(context.getRealm()).thenReturn(kc.realm);
        when(context.getEvent()).thenReturn(kc.event);
        when(context.getAuthenticationSession()).thenReturn(kc.authSession);
        when(context.getHttpRequest()).thenReturn(kc.request);
        when(context.form()).thenReturn(mock(LoginFormsProvider.class));
        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setId(Fixtures.EXECUTION);
        when(context.getExecution()).thenReturn(execution);
        return context;
    }

    @Test
    void missingBuiltInStepFailsClearly() {
        BotCheckAuthenticatorFactory factory = new BotCheckResetChooseUserFactory();
        factory.postInit(mock(KeycloakSessionFactory.class));
        IllegalStateException error = assertThrows(IllegalStateException.class, factory::getReferenceCategory);
        assertEquals("Built-in authenticator 'reset-credentials-choose-user' is not available for altcha-reset-choose-user",
                error.getMessage());
    }
}
