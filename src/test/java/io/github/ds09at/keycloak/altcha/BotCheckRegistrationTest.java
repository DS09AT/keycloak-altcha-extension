// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

class BotCheckRegistrationTest {

    private final KeycloakMocks kc = new KeycloakMocks();
    private final BotCheck check = mock(BotCheck.class);
    private final BotCheckRegistration action = new BotCheckRegistration(check);
    private final ValidationContext context = mock(ValidationContext.class);

    BotCheckRegistrationTest() throws Exception {
        when(context.getSession()).thenReturn(kc.session);
        when(context.getRealm()).thenReturn(kc.realm);
        when(context.getEvent()).thenReturn(kc.event);
        when(context.getAuthenticationSession()).thenReturn(kc.authSession);
        when(context.getHttpRequest()).thenReturn(kc.request);
        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setId(Fixtures.EXECUTION);
        when(context.getExecution()).thenReturn(execution);
    }

    @Test
    void pageGetsTheScriptWhenAChallengeExists() {
        LoginFormsProvider form = mock(LoginFormsProvider.class);
        when(check.challenge(any(), eq(Purpose.REGISTRATION))).thenReturn(Optional.of(new BotCheck.Offer("{}", Widget.DEFAULTS)));
        action.buildPage((FormContext) context, form);
        verify(form).addScript(startsWith("/auth/resources/"));
        LoginFormsProvider withoutSecrets = mock(LoginFormsProvider.class);
        when(check.challenge(any(), eq(Purpose.REGISTRATION))).thenReturn(Optional.empty());
        action.buildPage((FormContext) context, withoutSecrets);
        verify(withoutSecrets, never()).addScript(anyString());
    }

    @Test
    void validProofOfWorkLetsTheRegistrationContinue() {
        when(check.admits(any(), eq(Purpose.REGISTRATION))).thenReturn(true);
        action.validate(context);
        verify(context).success();
        verify(context, never()).error(anyString());
    }

    @Test
    void refusedProofOfWorkHidesAllOtherErrors() {
        action.validate(context);
        verify(context).error(BotCheck.EVENT_ERROR);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<FormMessage>> errors = ArgumentCaptor.forClass(List.class);
        verify(context).validationError(eq(kc.form), errors.capture());
        assertEquals(1, errors.getValue().size());
        assertEquals(FormMessage.GLOBAL, errors.getValue().get(0).getField());
        assertEquals(BotCheck.MESSAGE, errors.getValue().get(0).getMessage());
        verify(context).excludeOtherErrors();
        verify(context, never()).success();
    }

    @Test
    void refusedProofOfWorkDetachesTheRememberedUser() {
        when(kc.authSession.getAuthenticatedUser()).thenReturn(mock(UserModel.class));
        action.validate(context);
        InOrder order = inOrder(kc.authSession, check);
        order.verify(kc.authSession).removeAuthNote("ATTEMPTED_USERNAME");
        order.verify(kc.authSession).setAuthenticatedUser(null);
        order.verify(check).admits(any(), eq(Purpose.REGISTRATION));
        verify(context, never()).success();
        verify(context).validationError(eq(kc.form), any());
        verify(context).excludeOtherErrors();
    }

    @Test
    void acceptedProofOfWorkAlsoDetachesTheRememberedUser() {
        when(kc.authSession.getAuthenticatedUser()).thenReturn(mock(UserModel.class));
        when(check.admits(any(), eq(Purpose.REGISTRATION))).thenReturn(true);
        action.validate(context);
        verify(kc.authSession).removeAuthNote("ATTEMPTED_USERNAME");
        verify(kc.authSession).setAuthenticatedUser(null);
        verify(context).success();
    }

    @Test
    void noAuthenticatedUserIsLeftUntouched() {
        action.validate(context);
        verify(kc.authSession).removeAuthNote("ATTEMPTED_USERNAME");
        verify(kc.authSession, never()).setAuthenticatedUser(any());
    }

    @Test
    void factoryMetadata() {
        BotCheckRegistration factory = new BotCheckRegistration();
        assertEquals("altcha-registration", factory.getId());
        assertSame(factory, factory.create(kc.session));
        assertArrayEquals(new Requirement[] {Requirement.REQUIRED, Requirement.DISABLED}, factory.getRequirementChoices());
        assertSame(Settings.CONFIG_PROPERTIES, factory.getConfigProperties());
        assertTrue(factory.isConfigurable());
        assertTrue(factory.configuredFor(kc.session, kc.realm, null));
        assertFalse(factory.requiresUser());
        assertFalse(factory.isUserSetupAllowed());
        assertNull(factory.getReferenceCategory());
        assertFalse(factory.getDisplayType().isBlank());
        assertFalse(factory.getHelpText().isBlank());
        factory.success(context);
        factory.setRequiredActions(kc.session, kc.realm, null);
        factory.init(null);
        factory.postInit(null);
        factory.close();
    }
}
