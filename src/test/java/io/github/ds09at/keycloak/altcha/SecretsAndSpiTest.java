// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import org.keycloak.provider.ProviderConfigProperty;

class SecretsAndSpiTest {

    private final Config.Scope config = mock(Config.Scope.class);
    private final DefaultAltchaServerFactory factory = new DefaultAltchaServerFactory();

    @Test
    void readsBothSecretPairsFromTheServerOptions() {
        when(config.get("hmacSecret")).thenReturn(Fixtures.SECRET);
        when(config.get("hmacKeySecret")).thenReturn(Fixtures.KEY_SECRET);
        when(config.get("hmacSecretPrevious")).thenReturn(Fixtures.OLD_SECRET);
        when(config.get("hmacKeySecretPrevious")).thenReturn(Fixtures.OLD_KEY_SECRET);
        factory.init(config);
        AltchaServer server = factory.create(null);
        assertEquals(List.of(Fixtures.CURRENT, Fixtures.PREVIOUS), server.keyRing().accepted());
        assertEquals(256 * 1024, server.derivationBudget().available());
        server.close();
    }

    @Test
    void startsWithoutSecretsButReportsThemUnavailable() {
        factory.init(config);
        assertFalse(factory.create(null).keyRing().isAvailable());
    }

    @Test
    void malformedSecretStopsStartup() {
        when(config.get("hmacSecret")).thenReturn("short");
        when(config.get("hmacKeySecret")).thenReturn(Fixtures.KEY_SECRET);
        assertThrows(IllegalArgumentException.class, () -> factory.init(config));
    }

    @Test
    void optionsAreDeclaredAsSecrets() {
        List<ProviderConfigProperty> metadata = factory.getConfigMetadata();
        assertEquals(List.of("hmac-secret", "hmac-key-secret", "hmac-secret-previous", "hmac-key-secret-previous",
                "derivation-memory-budget"), metadata.stream().map(ProviderConfigProperty::getName).toList());
        metadata.subList(0, 4).forEach(property -> assertTrue(property.isSecret()));
        assertEquals("default", factory.getId());
        factory.postInit(null);
        factory.close();
    }

    @Test
    void spiDescribesTheSecretsProvider() {
        AltchaSpi spi = new AltchaSpi();
        assertEquals("altcha", spi.getName());
        assertFalse(spi.isInternal());
        assertSame(AltchaServer.class, spi.getProviderClass());
        assertSame(AltchaServerFactory.class, spi.getProviderFactoryClass());
    }

    @Test
    void memoryBudgetIsReadInMebibytesAndAMalformedValueStopsStartup() {
        when(config.get("derivationMemoryBudget")).thenReturn("1024");
        factory.init(config);
        assertEquals(1024 * 1024, factory.create(null).derivationBudget().available());
        assertEquals(256, DefaultAltchaServerFactory.memoryBudget(null));
        assertEquals(256, DefaultAltchaServerFactory.memoryBudget(" "));
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> DefaultAltchaServerFactory.memoryBudget("16"));
        assertEquals("derivation-memory-budget must be a whole number of MiB from 32 to 8192", error.getMessage());
        assertThrows(IllegalArgumentException.class, () -> DefaultAltchaServerFactory.memoryBudget("lots"));
        assertThrows(IllegalArgumentException.class, () -> DefaultAltchaServerFactory.memoryBudget("8193"),
                "a budget above the range stops startup as well");
        assertEquals(8192, DefaultAltchaServerFactory.memoryBudget("8192"));
    }
}
