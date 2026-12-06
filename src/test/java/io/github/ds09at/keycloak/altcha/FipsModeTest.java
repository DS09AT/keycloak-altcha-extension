// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.common.Profile;
import org.keycloak.common.profile.ProfileConfigResolver;

class FipsModeTest {

    @AfterEach
    void reset() {
        Profile.reset();
    }

    private static void configure(ProfileConfigResolver.FeatureConfig fips) {
        Profile.configure(new ProfileConfigResolver() {
            @Override
            public Profile.ProfileName getProfileName() {
                return null;
            }

            @Override
            public FeatureConfig getFeatureConfig(String feature) {
                return "fips".equals(feature) ? fips : FeatureConfig.UNCONFIGURED;
            }
        });
    }

    @Test
    void offWithoutProfileAndByDefault() {
        Profile.reset();
        assertFalse(FipsMode.enabled());
        configure(ProfileConfigResolver.FeatureConfig.UNCONFIGURED);
        assertFalse(FipsMode.enabled());
    }

    @Test
    void onWhenTheFipsFeatureIsEnabled() {
        configure(ProfileConfigResolver.FeatureConfig.ENABLED);
        assertTrue(FipsMode.enabled());
    }
}
