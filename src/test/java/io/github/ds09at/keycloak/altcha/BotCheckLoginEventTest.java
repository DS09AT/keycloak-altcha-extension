// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.events.EventBuilder;
import org.keycloak.sessions.AuthenticationSessionModel;

class BotCheckLoginEventTest {

    private final BotCheckLoginEvent action = new BotCheckLoginEvent();
    private final RequiredActionContext context = mock(RequiredActionContext.class);
    private final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    private final EventBuilder event = mock(EventBuilder.class);

    BotCheckLoginEventTest() {
        when(context.getAuthenticationSession()).thenReturn(authSession);
        when(context.getEvent()).thenReturn(event);
    }

    @Test
    void copiesTheNotedResultIntoTheLoginEvent() {
        when(authSession.getAuthNote("altcha.bot_check")).thenReturn("passed");
        when(authSession.getAuthNote("altcha.bot_check_mode")).thenReturn("enforce");
        action.evaluateTriggers(context);
        verify(event).detail("bot_check", "passed");
        verify(event).detail("bot_check_mode", "enforce");
        verify(event, times(2)).detail(anyString(), anyString());
    }

    @Test
    void addsNothingWithoutACheck() {
        action.evaluateTriggers(context);
        verify(event, never()).detail(anyString(), anyString());
    }

    @Test
    void completesAtOnceWhenAssignedToAUser() {
        action.requiredActionChallenge(context);
        action.processAction(context);
        verify(context, times(2)).success();
    }

    @Test
    void factoryMetadata() {
        assertEquals("altcha-login-event", action.getId());
        assertSame(action, action.create(null));
        assertFalse(action.getDisplayText().isBlank());
        action.init(null);
        action.postInit(null);
        action.close();
    }
}
