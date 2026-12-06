// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

/**
 * The form a challenge is issued for. The value is signed into the challenge, so a solution for one
 * form is rejected on another.
 */
enum Purpose {
    LOGIN("login"),
    BROKER_LOGIN("broker-login"),
    RESET("reset"),
    REGISTRATION("registration");

    private final String value;

    Purpose(String value) {
        this.value = value;
    }

    String value() {
        return value;
    }
}
