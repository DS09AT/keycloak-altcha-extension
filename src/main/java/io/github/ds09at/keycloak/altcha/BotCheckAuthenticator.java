// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * A built-in form step with a proof-of-work check in front of it. Every submission, passkey assertions
 * included, is checked before the delegate sees it, so a rejected request looks up no user and counts no
 * failed login against any account. On forms whose built-in step offers a cancel, a cancel ends the
 * login here without the check and without reaching the delegate.
 */
final class BotCheckAuthenticator implements Authenticator {

    private final Authenticator delegate;
    private final BotCheck check;
    private final Purpose purpose;
    private final boolean cancelEndsFlow;

    BotCheckAuthenticator(Authenticator delegate, BotCheck check, Purpose purpose, boolean cancelEndsFlow) {
        this.delegate = delegate;
        this.check = check;
        this.purpose = purpose;
        this.cancelEndsFlow = cancelEndsFlow;
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        offer(context);
        delegate.authenticate(context);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        if (cancelEndsFlow && context.getHttpRequest().getDecodedFormParameters().containsKey("cancel")) {
            context.cancelLogin();
            return;
        }
        // The delegate may answer with its form again (wrong password), so that form needs a challenge too.
        offer(context);
        if (check.admits(CheckScope.of(context), purpose)) {
            delegate.action(context);
            return;
        }
        // Not failureChallenge(): that would count a failed login against the user named in the form.
        context.getEvent().error(BotCheck.EVENT_ERROR);
        context.form().setError(BotCheck.MESSAGE);
        delegate.authenticate(context);
    }

    private void offer(AuthenticationFlowContext context) {
        check.challenge(CheckScope.of(context), purpose)
                .ifPresent(offer -> WidgetScript.attach(context.form(), context.getSession(), offer));
    }

    @Override
    public boolean requiresUser() {
        return delegate.requiresUser();
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return delegate.configuredFor(session, realm, user);
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        delegate.setRequiredActions(session, realm, user);
    }

    @Override
    public void close() {
        delegate.close();
    }
}
