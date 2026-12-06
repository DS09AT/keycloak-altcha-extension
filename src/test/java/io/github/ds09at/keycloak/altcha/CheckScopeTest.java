// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.FormContext;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;

class CheckScopeTest {

    private final KeycloakMocks kc = new KeycloakMocks();

    CheckScopeTest() throws Exception {
    }

    @Test
    void readsAnAuthenticatorContext() {
        AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
        when(context.getSession()).thenReturn(kc.session);
        when(context.getRealm()).thenReturn(kc.realm);
        when(context.getEvent()).thenReturn(kc.event);
        when(context.getAuthenticationSession()).thenReturn(kc.authSession);
        when(context.getHttpRequest()).thenReturn(kc.request);
        AuthenticatorConfigModel config = new AuthenticatorConfigModel();
        config.setConfig(Map.of(Settings.COST, "2000"));
        when(context.getAuthenticatorConfig()).thenReturn(config);
        when(context.getExecution()).thenReturn(execution("username-step"));
        CheckScope scope = CheckScope.of(context);
        assertEquals(2_000, scope.settings().work().cost());
        assertSame(kc.form, scope.formParameters());
        assertSame(kc.authSession, scope.authSession());
        assertEquals("username-step", scope.executionId());
        assertEquals(new Binding(Fixtures.REALM, Purpose.LOGIN, "username-step", Fixtures.TAB), scope.binding(Purpose.LOGIN));

        when(context.getExecution()).thenReturn(execution("password-step"));
        assertNotEquals(scope.binding(Purpose.LOGIN), CheckScope.of(context).binding(Purpose.LOGIN),
                "steps with the same form get different bindings");

        Binding firstSession = CheckScope.of(context).binding(Purpose.LOGIN);
        when(kc.authSession.getTabId()).thenReturn("other-tab");
        assertNotEquals(firstSession, CheckScope.of(context).binding(Purpose.LOGIN),
                "login sessions get different bindings");
    }

    @Test
    void readsAFormContextWithoutConfig() {
        FormContext context = mock(FormContext.class);
        when(context.getSession()).thenReturn(kc.session);
        when(context.getRealm()).thenReturn(kc.realm);
        when(context.getHttpRequest()).thenReturn(kc.request);
        when(context.getExecution()).thenReturn(execution("registration-step"));
        assertEquals(Settings.DEFAULTS, CheckScope.of(context).settings());
        assertEquals("registration-step", CheckScope.of(context).executionId());
        AuthenticatorConfigModel withoutMap = mock(AuthenticatorConfigModel.class);
        when(withoutMap.getConfig()).thenReturn(null);
        when(context.getAuthenticatorConfig()).thenReturn(withoutMap);
        assertEquals(Map.of(), CheckScope.of(context).config());
    }

    private static AuthenticationExecutionModel execution(String id) {
        AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
        execution.setId(id);
        return execution;
    }
}
