// SPDX-License-Identifier: Apache-2.0
package io.github.ds09at.keycloak.altcha.it;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import io.github.ds09at.keycloak.altcha.TestKdf;

import org.altcha.altcha.v2.Altcha;
import org.keycloak.util.JsonSerialization;

/**
 * A scripted browser without JavaScript: follows redirects, keeps cookies (Keycloak marks them Secure,
 * which the JDK's cookie manager refuses over plain HTTP) and solves challenges with the official library.
 */
final class FormClient {

    private static final Pattern ACTION = Pattern.compile("<form[^>]*action=\"([^\"]+)\"");
    private static final Pattern SCRIPT = Pattern.compile("src=\"([^\"]*altcha-bot-check\\.js#([A-Za-z0-9_-]+))\"");
    private static final Pattern LINK = Pattern.compile("href=\"([^\"]*%s[^\"]*)\"");

    private final HttpClient http = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
    /** Cookie values keyed by path and name: both realms set cookies of the same name on their own path. */
    private final Map<String, Map<String, String>> cookies = new LinkedHashMap<>();
    private final String base;
    String page = "";
    String location = "";

    FormClient(String base) {
        this.base = base;
    }

    static String authUrl(String base) {
        return base + "/realms/test/protocol/openid-connect/auth?client_id=account-console&response_type=code&scope=openid"
                + "&code_challenge_method=S256&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
                + "&redirect_uri=" + encode(base + "/realms/test/account/");
    }

    FormClient openLogin() throws Exception {
        return get(authUrl(base));
    }

    FormClient get(String url) throws Exception {
        return send(HttpRequest.newBuilder(URI.create(absolute(url))).GET());
    }

    FormClient follow(String linkPart) throws Exception {
        Matcher link = Pattern.compile(String.format(LINK.pattern(), Pattern.quote(linkPart))).matcher(page);
        if (!link.find()) {
            throw new IllegalStateException("no link containing " + linkPart);
        }
        return get(unescape(link.group(1)));
    }

    /** Submits the page's first form with the given fields. */
    FormClient submit(Map<String, String> fields) throws Exception {
        Matcher action = ACTION.matcher(page);
        if (!action.find()) {
            throw new IllegalStateException("no form on page: " + page.substring(0, Math.min(300, page.length())));
        }
        String body = fields.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(Collectors.joining("&"));
        return send(HttpRequest.newBuilder(URI.create(absolute(unescape(action.group(1)))))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)));
    }

    /** Submits the page's first form to the same path on another node, within the same login session. */
    FormClient submitVia(String otherBase, Map<String, String> fields) throws Exception {
        Matcher action = ACTION.matcher(page);
        if (!action.find()) {
            throw new IllegalStateException("no form on page");
        }
        URI target = URI.create(absolute(unescape(action.group(1))));
        String body = fields.entrySet().stream().map(e -> encode(e.getKey()) + "=" + encode(e.getValue()))
                .collect(Collectors.joining("&"));
        return send(HttpRequest.newBuilder(URI.create(otherBase + target.getRawPath() + "?" + target.getRawQuery()))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)));
    }

    boolean hasScript() {
        return SCRIPT.matcher(page).find();
    }

    /** The challenge the page carries, solved like the widget would. */
    String solvedPayload() throws Exception {
        Matcher script = SCRIPT.matcher(page);
        if (!script.find()) {
            throw new IllegalStateException("page carries no bot-check script");
        }
        Map<?, ?> config = JsonSerialization.readValue(Base64.getUrlDecoder().decode(script.group(2)), Map.class);
        String challengeJson = (String) config.get("challenge");
        String probe = Base64.getEncoder().encodeToString(("{\"challenge\":" + challengeJson
                + ",\"solution\":{\"counter\":0,\"derivedKey\":\"00\"}}").getBytes(StandardCharsets.UTF_8));
        Altcha.Challenge challenge = Altcha.parsePayload(probe).challenge();
        Altcha.Solution solution = Altcha.solveChallenge(challenge, TestKdf.of(challenge.parameters().algorithm()));
        return Base64.getEncoder().encodeToString(("{\"challenge\":" + challengeJson + ",\"solution\":{\"counter\":"
                + solution.counter() + ",\"derivedKey\":\"" + solution.derivedKey() + "\",\"time\":42}}")
                .getBytes(StandardCharsets.UTF_8));
    }

    /** The algorithm the page's challenge names. */
    String challengeAlgorithm() throws Exception {
        Matcher script = SCRIPT.matcher(page);
        if (!script.find()) {
            throw new IllegalStateException("page carries no bot-check script");
        }
        Map<?, ?> config = JsonSerialization.readValue(Base64.getUrlDecoder().decode(script.group(2)), Map.class);
        Map<?, ?> challenge = JsonSerialization.readValue((String) config.get("challenge"), Map.class);
        return (String) ((Map<?, ?>) challenge.get("parameters")).get("algorithm");
    }

    String scriptUrl() {
        Matcher script = SCRIPT.matcher(page);
        return script.find() ? unescape(script.group(1)).split("#")[0] : null;
    }

    private FormClient send(HttpRequest.Builder request) throws Exception {
        HttpRequest built = request.build();
        String path = built.uri().getPath();
        String header = cookies.entrySet().stream().filter(e -> path.startsWith(e.getKey()))
                .flatMap(e -> e.getValue().entrySet().stream()).map(e -> e.getKey() + "=" + e.getValue())
                .collect(Collectors.joining("; "));
        if (!header.isEmpty()) {
            built = HttpRequest.newBuilder(built, (name, value) -> true).header("Cookie", header).build();
        }
        HttpResponse<String> response = http.send(built, HttpResponse.BodyHandlers.ofString());
        for (String setCookie : response.headers().allValues("Set-Cookie")) {
            String[] parts = setCookie.split(";");
            int eq = parts[0].indexOf('=');
            String cookiePath = "/";
            for (String attribute : parts) {
                if (attribute.trim().toLowerCase(java.util.Locale.ROOT).startsWith("path=")) {
                    cookiePath = attribute.trim().substring(5);
                }
            }
            cookies.computeIfAbsent(cookiePath, ignored -> new LinkedHashMap<>())
                    .put(parts[0].substring(0, eq).trim(), parts[0].substring(eq + 1));
        }
        List<String> next = response.headers().allValues("Location");
        location = next.isEmpty() ? "" : next.get(0);
        if (response.statusCode() / 100 == 3 && !location.contains("/realms/test/account/")) {
            return get(location);
        }
        page = response.body();
        return this;
    }

    private String absolute(String url) {
        return url.startsWith("http") ? url : base + url;
    }

    private static String unescape(String html) {
        return html.replace("&amp;", "&");
    }

    static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}
