// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.List;
import java.util.Map;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

/**
 * Reads the HMAC secrets and the Argon2id memory budget from the server options once at startup. A
 * malformed value stops the server, so a typo cannot silently weaken the check. The secrets never
 * enter realm configuration.
 */
public class DefaultAltchaServerFactory implements AltchaServerFactory {

    static final String PROVIDER_ID = "default";

    private static final Logger LOG = Logger.getLogger(DefaultAltchaServerFactory.class);
    private static final String SECRET_HELP = " Base64, at least 32 random bytes, for example from: openssl rand -base64 32.";

    static final String BUDGET_OPTION = "derivation-memory-budget";
    static final Bound MEMORY_BUDGET = new Bound(256, 32, 8_192);

    private KeyRing keyRing = KeyRing.EMPTY;
    private DerivationBudget budget = new DerivationBudget(MEMORY_BUDGET.fallback());

    @Override
    public void init(Config.Scope config) {
        keyRing = KeyRing.of(new KeyRing.Options(
                config.get("hmacSecret"),
                config.get("hmacKeySecret"),
                config.get("hmacSecretPrevious"),
                config.get("hmacKeySecretPrevious")));
        budget = new DerivationBudget(memoryBudget(config.get("derivationMemoryBudget")));
        if (!keyRing.isAvailable()) {
            LOG.warn("ALTCHA bot check has no secrets: set spi-altcha--default--hmac-secret and"
                    + " spi-altcha--default--hmac-key-secret. Enforcing executions reject every submission.");
        }
    }

    /** MiB; unlike realm settings, a malformed value here stops startup instead of falling back. */
    static int memoryBudget(String value) {
        return MEMORY_BUDGET.read(BUDGET_OPTION, value == null ? Map.of() : Map.of(BUDGET_OPTION, value), key -> {
            throw new IllegalArgumentException(key + " must be a whole number of MiB from "
                    + MEMORY_BUDGET.min() + " to " + MEMORY_BUDGET.max());
        });
    }

    @Override
    public AltchaServer create(KeycloakSession session) {
        KeyRing currentKeys = keyRing;
        DerivationBudget currentBudget = budget;
        return new AltchaServer() {
            @Override
            public KeyRing keyRing() {
                return currentKeys;
            }

            @Override
            public DerivationBudget derivationBudget() {
                return currentBudget;
            }
        };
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
    public List<ProviderConfigProperty> getConfigMetadata() {
        return ProviderConfigurationBuilder.create()
                .property().name("hmac-secret").type(ProviderConfigProperty.STRING_TYPE).secret(true)
                .helpText("Signs the challenges." + SECRET_HELP).add()
                .property().name("hmac-key-secret").type(ProviderConfigProperty.STRING_TYPE).secret(true)
                .helpText("Signs the key a browser has to find. Must differ from hmac-secret." + SECRET_HELP).add()
                .property().name("hmac-secret-previous").type(ProviderConfigProperty.STRING_TYPE).secret(true)
                .helpText("Previous hmac-secret, accepted for verification only during a rotation.").add()
                .property().name("hmac-key-secret-previous").type(ProviderConfigProperty.STRING_TYPE).secret(true)
                .helpText("Previous hmac-key-secret, accepted for verification only during a rotation.").add()
                .property().name(BUDGET_OPTION).type(ProviderConfigProperty.INTEGER_TYPE)
                .defaultValue(MEMORY_BUDGET.fallback())
                .helpText("MiB that concurrent Argon2id derivations may use on this node, " + MEMORY_BUDGET.min()
                        + " to " + MEMORY_BUDGET.max() + ". Forms that find the budget exhausted for 250 ms are"
                        + " served without a challenge.").add()
                .build();
    }
}
