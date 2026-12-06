// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.github.dockerjava.api.model.Container;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.ImageNameSubstitutor;

/** The images Testcontainers starts on its own run from the digests pinned in pom.xml. */
class TestcontainersImagesIT {

    @ParameterizedTest
    @CsvSource({
        "TESTCONTAINERS_RYUK_CONTAINER_IMAGE, org.testcontainers.utility.RyukContainer, testcontainers/ryuk",
        "TESTCONTAINERS_TINYIMAGE_CONTAINER_IMAGE, org.testcontainers.DockerClientFactory, alpine"
    })
    void pinnedDigestReplacesTheRequestedTag(String variable, String requester, String repository) throws IOException {
        String requested = requestedImage(requester, repository);
        String pinned = System.getenv(variable);
        assertNotNull(pinned, variable + " must be set by the failsafe configuration");
        assertTrue(pinned.startsWith(requested + "@sha256:"),
                pinned + " must pin " + requested + ", the image this Testcontainers version requests, by digest");
        assertEquals(pinned, ImageNameSubstitutor.instance().apply(DockerImageName.parse(requested))
                .asCanonicalNameString());
    }

    @Test
    void reaperRunsFromThePinnedImageOrNotAtAll() {
        List<Container> reapers = DockerClientFactory.instance().client().listContainersCmd()
                .withShowAll(true)
                .withNameFilter(List.of("testcontainers-ryuk-" + DockerClientFactory.SESSION_ID))
                .exec();
        if (Boolean.parseBoolean(System.getenv("TESTCONTAINERS_RYUK_DISABLED"))) {
            assertEquals(List.of(), reapers);
        } else {
            assertEquals(1, reapers.size());
            assertEquals(System.getenv("TESTCONTAINERS_RYUK_CONTAINER_IMAGE"), reapers.get(0).getImage());
        }
    }

    /** The image reference is a string constant of the class that starts the container. */
    private static String requestedImage(String requester, String repository) throws IOException {
        try (InputStream in = DockerClientFactory.class.getResourceAsStream(
                "/" + requester.replace('.', '/') + ".class")) {
            assertNotNull(in, requester);
            String constants = new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
            Matcher matcher = Pattern.compile(Pattern.quote(repository + ":") + "[0-9][0-9A-Za-z.-]*")
                    .matcher(constants);
            assertTrue(matcher.find(), requester + " requests no " + repository + " image");
            return matcher.group();
        }
    }
}
