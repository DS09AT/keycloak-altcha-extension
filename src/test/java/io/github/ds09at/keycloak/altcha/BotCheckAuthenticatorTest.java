// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.UserModel;
import org.mockito.InOrder;

class BotCheckAuthenticatorTest {

    private final KeycloakMocks kc = new KeycloakMocks();
    private final AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
    private final LoginFormsProvider form = mock(LoginFormsProvider.class);
    private final Authenticator delegate = mock(Authenticator.class);
    private final BotCheck check = mock(BotCheck.class);
    private final BotCheckAuthenticator authenticator = new BotCheckAuthenticator(delegate, check, Purpose.LOGIN, true);
    private final BotCheckAuthenticator reset = new BotCheckAuthenticator(delegate, check, Purpose.RESET, false);

    BotCheckAuthenticatorTest() throws Exception {
        when(context.getSession()).thenReturn(kc.session);
        when(context.getRealm()).thenReturn(kc.realm);
        when(context.getEvent()).thenReturn(kc.event);
        when(context.getAuthenticationSession()).thenReturn(kc.authSession);
        when(context.getHttpRequest()).thenReturn(kc.request);
        when(context.getAuthenticatorConfig()).thenReturn(new AuthenticatorConfigModel());
        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setId(Fixtures.EXECUTION);
        when(context.getExecution()).thenReturn(execution);
        when(context.form()).thenReturn(form);
        when(check.challenge(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq(Purpose.LOGIN)))
                .thenReturn(Optional.of(new BotCheck.Offer("{}", Widget.DEFAULTS)));
    }

    @Test
    void renderingTheFormAddsTheScriptBeforeTheDelegateRenders() {
        authenticator.authenticate(context);
        InOrder order = inOrder(form, delegate);
        order.verify(form).addScript(startsWith("/auth/resources/"));
        order.verify(delegate).authenticate(context);
    }

    @Test
    void withoutSecretsTheFormRendersWithoutScript() {
        when(check.challenge(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                .thenReturn(Optional.empty());
        authenticator.authenticate(context);
        verify(form, never()).addScript(anyString());
        verify(delegate).authenticate(context);
    }

    @Test
    void admittedSubmissionReachesTheDelegate() {
        when(check.admits(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq(Purpose.LOGIN))).thenReturn(true);
        authenticator.action(context);
        verify(delegate).action(context);
        verify(kc.event, never()).error(anyString());
    }

    @Test
    void cancelOnALoginFormEndsTheFlowWithoutTheDelegate() {
        kc.form.putSingle("cancel", "on");
        authenticator.action(context);
        verify(context).cancelLogin();
        verify(delegate, never()).action(context);
        verify(check, never()).admits(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
        verify(check, never()).challenge(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
        verify(context, never()).failureChallenge(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
        verify(context, never()).failure(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void cancelOnAFormWithoutCancelIsCheckedLikeAnySubmission() {
        kc.form.putSingle("cancel", "on");
        kc.form.putSingle("username", "user-a");
        reset.action(context);
        verify(check, times(1)).admits(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq(Purpose.RESET));
        verify(delegate, never()).action(context);
        verify(context, never()).cancelLogin();
        verify(kc.event).error(BotCheck.EVENT_ERROR);
        verify(form).setError(BotCheck.MESSAGE);
        verify(delegate).authenticate(context);
        verify(context, never()).failureChallenge(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
        verify(context, never()).failure(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void admittedCancelOnAFormWithoutCancelReachesTheDelegate() {
        kc.form.putSingle("cancel", "on");
        when(check.admits(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq(Purpose.RESET))).thenReturn(true);
        reset.action(context);
        verify(delegate, times(1)).action(context);
        verify(context, never()).cancelLogin();
    }

    @Test
    void refusedSubmissionNeverReachesTheDelegateAndCountsNoFailure() {
        authenticator.action(context);
        verify(delegate, never()).action(context);
        verify(kc.event).error(BotCheck.EVENT_ERROR);
        verify(form).setError(BotCheck.MESSAGE);
        verify(delegate).authenticate(context);
        verify(context, never()).failureChallenge(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
        verify(context, never()).failure(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void lifecycleMethodsDelegate() {
        UserModel user = mock(UserModel.class);
        when(delegate.requiresUser()).thenReturn(true);
        when(delegate.configuredFor(kc.session, kc.realm, user)).thenReturn(false);
        assertTrue(authenticator.requiresUser());
        assertFalse(authenticator.configuredFor(kc.session, kc.realm, user));
        authenticator.setRequiredActions(kc.session, kc.realm, user);
        authenticator.close();
        verify(delegate).setRequiredActions(kc.session, kc.realm, user);
        verify(delegate).close();
    }
}
