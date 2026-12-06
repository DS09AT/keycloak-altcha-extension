// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

/** Bot-check variant of {@code idp-username-password-form}. */
public final class BotCheckIdpUsernamePasswordFormFactory extends BotCheckAuthenticatorFactory {

    public static final String PROVIDER_ID = "altcha-idp-username-password-form";

    public BotCheckIdpUsernamePasswordFormFactory() {
        super(PROVIDER_ID, "idp-username-password-form", Purpose.BROKER_LOGIN, true,
                "Username Password Form for identity provider reauthentication with bot check",
                "Keycloak's re-authentication form of the first broker login flow behind a self-hosted ALTCHA proof of work.");
    }
}
