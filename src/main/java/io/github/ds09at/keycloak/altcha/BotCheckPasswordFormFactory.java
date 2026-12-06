// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

/** Bot-check variant of {@code auth-password-form}. */
public final class BotCheckPasswordFormFactory extends BotCheckAuthenticatorFactory {

    public static final String PROVIDER_ID = "altcha-password-form";

    public BotCheckPasswordFormFactory() {
        super(PROVIDER_ID, "auth-password-form", Purpose.LOGIN, true,
                "Password Form with bot check",
                "Keycloak's password form (identity-first login) behind a self-hosted ALTCHA proof of work. Requests without a valid proof of work never count as a failed login.");
    }
}
