// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import org.keycloak.provider.Provider;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.provider.Spi;

/**
 * The {@code altcha} SPI. It exists so that operators set the secrets and the memory budget once, as
 * {@code --spi-altcha--default--hmac-secret} and so on, for every bot-check provider.
 */
public class AltchaSpi implements Spi {

    static final String NAME = "altcha";

    @Override
    public boolean isInternal() {
        return false;
    }

    @Override
    public String getName() {
        return NAME;
    }

    @Override
    public Class<? extends Provider> getProviderClass() {
        return AltchaServer.class;
    }

    @Override
    @SuppressWarnings("rawtypes")
    public Class<? extends ProviderFactory> getProviderFactoryClass() {
        return AltchaServerFactory.class;
    }
}
