// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.List;
import java.util.Set;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Registers a bot-check variant of a built-in authenticator. Everything that decides how Keycloak uses
 * the step (requirement choices, credential categories) comes from the built-in factory, which is looked
 * up through the public SPI rather than extended.
 */
abstract class BotCheckAuthenticatorFactory implements AuthenticatorFactory {

    private final String id;
    private final String delegateId;
    private final Purpose purpose;
    private final String displayType;
    private final String helpText;
    private final boolean cancelEndsFlow;
    private KeycloakSessionFactory sessionFactory;

    /**
     * {@code cancelEndsFlow} is true only where the built-in step treats a {@code cancel} field as the
     * user cancelling the login; elsewhere that field is checked like any other submission.
     */
    BotCheckAuthenticatorFactory(String id, String delegateId, Purpose purpose, boolean cancelEndsFlow,
            String displayType, String helpText) {
        this.id = id;
        this.delegateId = delegateId;
        this.purpose = purpose;
        this.cancelEndsFlow = cancelEndsFlow;
        this.displayType = displayType;
        this.helpText = helpText;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new BotCheckAuthenticator(delegate().create(session), BotCheck.instance(), purpose, cancelEndsFlow);
    }

    @Override
    public void init(Config.Scope config) {
        // Reads no options; the secrets belong to the altcha SPI.
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        sessionFactory = factory;
    }

    @Override
    public void close() {
        // Holds no resources.
    }

    @Override
    public String getId() {
        return id;
    }

    @Override
    public String getDisplayType() {
        return displayType;
    }

    @Override
    public String getHelpText() {
        return helpText;
    }

    @Override
    public String getReferenceCategory() {
        return delegate().getReferenceCategory();
    }

    @Override
    public Set<String> getOptionalReferenceCategories(KeycloakSession session) {
        return delegate().getOptionalReferenceCategories(session);
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return delegate().getRequirementChoices();
    }

    @Override
    public boolean isUserSetupAllowed() {
        return delegate().isUserSetupAllowed();
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return Settings.CONFIG_PROPERTIES;
    }

    String delegateId() {
        return delegateId;
    }

    private AuthenticatorFactory delegate() {
        AuthenticatorFactory delegate = (AuthenticatorFactory) sessionFactory.getProviderFactory(Authenticator.class, delegateId);
        if (delegate == null) {
            throw new IllegalStateException("Built-in authenticator '" + delegateId + "' is not available for " + id);
        }
        return delegate;
    }
}
