// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.keycloak.util.JsonSerialization;

/** The parts of the admin REST API the tests read and change. */
final class AdminClient {

    private final HttpClient http = HttpClient.newHttpClient();
    private final String base;
    private final String token;

    AdminClient(String base) throws Exception {
        this.base = base;
        String body = "grant_type=password&client_id=admin-cli&username=admin&password=admin";
        HttpResponse<String> response = http.send(HttpRequest.newBuilder(URI.create(base + "/realms/master/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        this.token = (String) JsonSerialization.readValue(response.body(), Map.class).get("access_token");
    }

    String raw(String method, String path, String json) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + "/admin/realms/test" + path))
                .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                .method(method, json == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(json));
        HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() >= 300) {
            throw new IllegalStateException(method + " " + path + " -> " + response.statusCode() + " " + response.body());
        }
        return response.body();
    }

    Object json(String path) throws Exception {
        return JsonSerialization.readValue(raw("GET", path, null), Object.class);
    }

    String userId(String username) throws Exception {
        return (String) ((Map<?, ?>) ((List<?>) json("/users?exact=true&username=" + username)).get(0)).get("id");
    }

    int failures(String username) throws Exception {
        return ((Number) ((Map<?, ?>) json("/attack-detection/brute-force/users/" + userId(username))).get("numFailures")).intValue();
    }

    void clearFailures() throws Exception {
        raw("DELETE", "/attack-detection/brute-force/users", null);
    }

    void clearEvents() throws Exception {
        raw("DELETE", "/events", null);
    }

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> events() throws Exception {
        return (List<Map<String, Object>>) json("/events?max=50");
    }

    boolean userExists(String username) throws Exception {
        return !((List<?>) json("/users?exact=true&username=" + username)).isEmpty();
    }
}
