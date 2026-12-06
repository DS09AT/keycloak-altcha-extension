// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.List;

import org.keycloak.Config;
import org.keycloak.authentication.FormAction;
import org.keycloak.authentication.FormActionFactory;
import org.keycloak.authentication.FormContext;
import org.keycloak.authentication.ValidationContext;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Proof-of-work check for the registration form, added as a step of the form flow. A failed check
 * hides the other validation errors, so the form cannot be used to probe for existing usernames.
 */
public final class BotCheckRegistration implements FormAction, FormActionFactory {

    public static final String PROVIDER_ID = "altcha-registration";

    /** Auth note of Keycloak's username form authenticators that names the user a login attempt is for. */
    private static final String ATTEMPTED_USERNAME = "ATTEMPTED_USERNAME";

    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
            AuthenticationExecutionModel.Requirement.REQUIRED, AuthenticationExecutionModel.Requirement.DISABLED};

    private final BotCheck check;

    public BotCheckRegistration() {
        this(BotCheck.instance());
    }

    BotCheckRegistration(BotCheck check) {
        this.check = check;
    }

    @Override
    public void buildPage(FormContext context, LoginFormsProvider form) {
        check.challenge(CheckScope.of(context), Purpose.REGISTRATION)
                .ifPresent(offer -> WidgetScript.attach(form, context.getSession(), offer));
    }

    @Override
    public void validate(ValidationContext context) {
        detachRememberedUser(context.getAuthenticationSession());
        if (check.admits(CheckScope.of(context), Purpose.REGISTRATION)) {
            context.success();
            return;
        }
        context.error(BotCheck.EVENT_ERROR);
        context.validationError(context.getHttpRequest().getDecodedFormParameters(),
                List.of(new FormMessage(null, BotCheck.MESSAGE)));
        context.excludeOtherErrors();
    }

    /**
     * Keycloak counts every failed registration form as a failed login of the user the authentication
     * session remembers from an earlier login step. A registration signs in no existing account, so it
     * forgets that user before anything can fail.
     */
    private static void detachRememberedUser(AuthenticationSessionModel authSession) {
        authSession.removeAuthNote(ATTEMPTED_USERNAME);
        if (authSession.getAuthenticatedUser() != null) {
            authSession.setAuthenticatedUser(null);
        }
    }

    @Override
    public void success(FormContext context) {
        // The check happens entirely in validate().
    }

    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
        // Needs no required action.
    }

    @Override
    public FormAction create(KeycloakSession session) {
        return this;
    }

    @Override
    public void init(Config.Scope config) {
        // Reads no options; the secrets belong to the altcha SPI.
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
    public String getDisplayType() {
        return "Bot check (ALTCHA)";
    }

    @Override
    public String getHelpText() {
        return "Self-hosted ALTCHA proof of work for the registration form. Without a valid proof of work no"
                + " account is created and no other field is validated.";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENT_CHOICES.clone();
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Settings.CONFIG_PROPERTIES;
    }
}
