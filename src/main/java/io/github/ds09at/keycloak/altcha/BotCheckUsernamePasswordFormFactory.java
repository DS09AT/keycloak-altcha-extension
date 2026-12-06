// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

/** Bot-check variant of {@code auth-username-password-form}. */
public final class BotCheckUsernamePasswordFormFactory extends BotCheckAuthenticatorFactory {

    public static final String PROVIDER_ID = "altcha-username-password-form";

    public BotCheckUsernamePasswordFormFactory() {
        super(PROVIDER_ID, "auth-username-password-form", Purpose.LOGIN, true,
                "Username Password Form with bot check",
                "Keycloak's username and password form, including the passkey sign-in, behind a self-hosted ALTCHA proof of work. Requests without a valid proof of work never reach the password check.");
    }
}
