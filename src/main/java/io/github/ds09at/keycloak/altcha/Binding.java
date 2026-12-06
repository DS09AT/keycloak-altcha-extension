// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import java.util.Map;

/**
 * The realm, form, flow step and login session a challenge is valid for; signed into the challenge's
 * {@code data}. The step's execution ID keeps a challenge from a step with less work out of a stricter step
 * for the same form. The tab ID of the authentication session keeps a solution out of every other login
 * session, so a node that lost its single-use store in a restart cannot accept a used solution again.
 */
record Binding(String realmId, Purpose purpose, String executionId, String tabId) {

    static final String REALM = "realm";
    static final String PURPOSE = "purpose";
    static final String EXECUTION = "execution";
    static final String TAB = "tab";

    Map<String, Object> data() {
        return Map.of(REALM, realmId, PURPOSE, purpose.value(), EXECUTION, executionId, TAB, tabId);
    }

    boolean matches(Map<String, Object> data) {
        return data().equals(data);
    }
}
