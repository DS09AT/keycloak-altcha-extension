// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.Map;

import jakarta.ws.rs.core.MultivaluedMap;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.FormContext;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * What a check needs from a request. Authenticators and form actions get different context types with
 * the same getters; this record lets one implementation serve both.
 */
record CheckScope(KeycloakSession session, RealmModel realm, String executionId, Map<String, String> config,
        EventBuilder event, AuthenticationSessionModel authSession, MultivaluedMap<String, String> formParameters) {

    static CheckScope of(AuthenticationFlowContext context) {
        return new CheckScope(context.getSession(), context.getRealm(), context.getExecution().getId(),
                config(context.getAuthenticatorConfig()), context.getEvent(), context.getAuthenticationSession(),
                context.getHttpRequest().getDecodedFormParameters());
    }

    static CheckScope of(FormContext context) {
        return new CheckScope(context.getSession(), context.getRealm(), context.getExecution().getId(),
                config(context.getAuthenticatorConfig()), context.getEvent(), context.getAuthenticationSession(),
                context.getHttpRequest().getDecodedFormParameters());
    }

    Binding binding(Purpose purpose) {
        return new Binding(realm.getId(), purpose, executionId, authSession.getTabId());
    }

    Settings settings() {
        return Settings.fromConfig(config, context());
    }

    Settings.Context context() {
        return new Settings.Context(realm.getAccessCodeLifespanUserAction(), FipsMode.enabled());
    }

    private static Map<String, String> config(AuthenticatorConfigModel model) {
        return model == null || model.getConfig() == null ? Map.of() : model.getConfig();
    }
}
