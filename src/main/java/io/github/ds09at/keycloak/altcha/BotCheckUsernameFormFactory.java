// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

/** Bot-check variant of {@code auth-username-form}. */
public final class BotCheckUsernameFormFactory extends BotCheckAuthenticatorFactory {

    public static final String PROVIDER_ID = "altcha-username-form";

    public BotCheckUsernameFormFactory() {
        super(PROVIDER_ID, "auth-username-form", Purpose.LOGIN, true,
                "Username Form with bot check",
                "Keycloak's username form (identity-first login, passkey sign-in) behind a self-hosted ALTCHA proof of work.");
    }
}
