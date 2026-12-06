// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

/** Bot-check variant of {@code reset-credentials-choose-user}. */
public final class BotCheckResetChooseUserFactory extends BotCheckAuthenticatorFactory {

    public static final String PROVIDER_ID = "altcha-reset-choose-user";

    public BotCheckResetChooseUserFactory() {
        super(PROVIDER_ID, "reset-credentials-choose-user", Purpose.RESET, false,
                "Choose User with bot check",
                "Keycloak's forgot-password form behind a self-hosted ALTCHA proof of work. Requests without a valid proof of work send no reset e-mail.");
    }
}
