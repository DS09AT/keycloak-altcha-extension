// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Copies the result of the last bot check into the event that ends the login. Keycloak evaluates the
 * triggers of every enabled required action on the builder of the final {@code LOGIN} event, also when
 * a second factor finished the login in a later request than the check. It never asks the user anything.
 */
public final class BotCheckLoginEvent implements RequiredActionFactory, RequiredActionProvider {

    public static final String PROVIDER_ID = "altcha-login-event";

    @Override
    public void evaluateTriggers(RequiredActionContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        for (String detail : BotCheck.NOTED_DETAILS) {
            String value = authSession.getAuthNote(BotCheck.NOTE_PREFIX + detail);
            if (value != null) {
                context.getEvent().detail(detail, value);
            }
        }
    }

    // Reached only if an administrator assigns the action to a user; it completes at once.
    @Override
    public void requiredActionChallenge(RequiredActionContext context) {
        context.success();
    }

    @Override
    public void processAction(RequiredActionContext context) {
        context.success();
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return this;
    }

    @Override
    public void init(Config.Scope config) {
        // Reads no options.
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // Needs no other provider.
    }

    @Override
    public void close() {
        // Holds no resources.
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayText() {
        return "Bot check result in the login event";
    }
}
