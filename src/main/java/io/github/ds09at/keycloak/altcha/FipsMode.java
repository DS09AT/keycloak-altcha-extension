// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import org.keycloak.common.Profile;

/** Whether Keycloak runs with its FIPS 140 feature, which allows only approved algorithms. */
final class FipsMode {

    private FipsMode() {
    }

    static boolean enabled() {
        return Profile.getInstance() != null && Profile.isFeatureEnabled(Profile.Feature.FIPS);
    }
}
