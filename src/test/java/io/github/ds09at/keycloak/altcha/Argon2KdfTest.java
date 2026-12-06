// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.InputStream;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import org.altcha.altcha.v2.Altcha;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.Test;
import org.keycloak.util.JsonSerialization;

class Argon2KdfTest {

    private static final HexFormat HEX = HexFormat.of();

    /** Vectors from hash-wasm, the Argon2 implementation of the widget, written by src/it/browser/argon2-vectors.mjs. */
    @Test
    @SuppressWarnings("unchecked")
    void matchesTheWidgetsArgon2idForEveryVector() throws Exception {
        Map<String, Object> fixture;
        try (InputStream stream = getClass().getResourceAsStream("/argon2id-vectors.json")) {
            fixture = JsonSerialization.readValue(stream, Map.class);
        }
        List<Map<String, Object>> vectors = (List<Map<String, Object>>) fixture.get("vectors");
        assertEquals(4, vectors.size());
        for (Map<String, Object> vector : vectors) {
            Altcha.ChallengeParameters parameters = new Altcha.ChallengeParameters("ARGON2ID", (String) vector.get("nonce"),
                    (String) vector.get("salt"), (Integer) vector.get("cost"), 32, "00", null,
                    (Integer) vector.get("memoryCost"), (Integer) vector.get("parallelism"), null, null);
            byte[] password = new Altcha.PasswordBuffer(HEX.parseHex((String) vector.get("nonce")))
                    .setCounter(((Integer) vector.get("counter")).longValue());
            byte[] derived = Argon2Kdf.INSTANCE.deriveKey(parameters, HEX.parseHex((String) vector.get("salt")), password)
                    .derivedKey();
            assertEquals(vector.get("derived"), HEX.formatHex(derived), vector.toString());
        }
    }

    /** RFC 9106, section 5.3: pins the Bouncy Castle primitive itself, independently of ALTCHA. */
    @Test
    void bouncyCastleMatchesTheRfc9106Argon2idVector() {
        Argon2Parameters parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(repeat(0x02, 16)).withSecret(repeat(0x03, 8)).withAdditional(repeat(0x04, 12))
                .withIterations(3).withMemoryAsKB(32).withParallelism(4).build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] tag = new byte[32];
        generator.generateBytes(repeat(0x01, 32), tag);
        assertArrayEquals(HEX.parseHex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"), tag);
    }

    private static byte[] repeat(int value, int length) {
        byte[] bytes = new byte[length];
        java.util.Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
