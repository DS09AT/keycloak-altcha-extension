#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs src/it/browser/flows.mjs: the real widget in Chromium against Keycloak with the built provider
JAR and a strict Content-Security-Policy. Needs Docker and a prior ./mvnw package."""
import base64
import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYWRIGHT_IMAGE = ("mcr.microsoft.com/playwright:v1.65.2-noble"
                    "@sha256:d25b33f3d4d72b7cdc149823ebe8ced8df5d9cd2ceb543cfc92e1bfac071d2e5")
READY_PROBE = 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /realms/{realm} HTTP/1.0\\r\\n\\r\\n" >&3 && head -n 1 <&3'


def keycloak_image() -> str:
    match = re.search(r"<keycloak\.image>(.+?)</keycloak\.image>", (ROOT / "pom.xml").read_text(encoding="utf-8"))
    if not match:
        sys.exit("keycloak.image is missing in pom.xml")
    return match.group(1)


def provider_jar() -> Path:
    # The exact name of the current version, so a JAR left over from an earlier version is never mounted.
    match = re.search(r"<version>(.+?)</version>\s*<!-- x-release-please-version -->",
                      (ROOT / "pom.xml").read_text(encoding="utf-8"))
    if not match:
        sys.exit("the project version is missing in pom.xml")
    jar = ROOT / "target" / f"keycloak-altcha-extension-{match.group(1)}.jar"
    if not jar.is_file():
        sys.exit(f"{jar.name} is missing in target/; run ./mvnw package first")
    return jar


def random_secret() -> str:
    return base64.b64encode(secrets.token_bytes(32)).decode()


def wait_until_ready(name: str, realm: str = "test") -> None:
    for _ in range(90):
        probe = subprocess.run(["docker", "exec", name, "bash", "-c", READY_PROBE.format(realm=realm)],
                               capture_output=True, text=True)
        if " 200" in probe.stdout:
            return
        time.sleep(2)
    sys.exit("Keycloak did not become ready")


STRICT_CSP = ("frame-src 'self'; frame-ancestors 'self'; object-src 'none'; base-uri 'none';"
              " script-src 'self'; worker-src 'self'")
RUNS = [
    ("PBKDF2/SHA-256, invisible", {"algorithm": "PBKDF2/SHA-256"}, STRICT_CSP, "login,reset credentials,registration"),
    ("PBKDF2/SHA-512", {"algorithm": "PBKDF2/SHA-512"}, STRICT_CSP, "login"),
    # The WebAssembly of Argon2id runs in a worker, which the page's policy does not cover.
    ("ARGON2ID", {"algorithm": "ARGON2ID"}, STRICT_CSP, "login"),
    ("invisible, start on focus", {"start": "focus"}, STRICT_CSP, "login"),
    ("invisible, start on submit", {"start": "submit"}, STRICT_CSP, "login"),
    ("standard checkbox", {"display": "standard"}, STRICT_CSP, "login,reset credentials,registration"),
    ("standard checkbox, start on submit", {"display": "standard", "start": "submit"}, STRICT_CSP, "login"),
    ("standard checkbox, no footer", {"display": "standard", "hideFooter": "true"}, STRICT_CSP, "login"),
    ("floating, start on focus, no footer", {"display": "floating", "start": "focus", "hideFooter": "true"}, STRICT_CSP,
     "login"),
    ("floating, start on submit", {"display": "floating", "start": "submit"}, STRICT_CSP, "floating visible"),
    ("worker unavailable, invisible", {"start": "submit"}, STRICT_CSP, "worker unavailable"),
    ("worker unavailable, standard checkbox", {"display": "standard", "start": "submit"}, STRICT_CSP, "worker unavailable"),
    ("worker unavailable, floating", {"display": "floating", "start": "submit"}, STRICT_CSP, "worker unavailable"),
    ("widget unavailable, invisible", {}, STRICT_CSP, "widget unavailable"),
    ("widget unavailable, standard checkbox", {"display": "standard"}, STRICT_CSP, "widget unavailable"),
    ("identity-first, invisible", {}, STRICT_CSP, "identity-first"),
    ("identity-first, standard checkbox", {"display": "standard"}, STRICT_CSP, "identity-first"),
]
IDENTITY_FIRST_FLOW = "browser-altcha-identity-first"

# Realm texts that try to break out of the footer markup the widget renders as HTML: attribute breakout,
# markup, entities and the $-patterns of String.prototype.replace. Keycloak's own CSP has no script-src,
# so an injected inline handler would run there; under STRICT_CSP it would at least report a violation.
KEYCLOAK_DEFAULT_CSP = "frame-src 'self'; frame-ancestors 'self'; object-src 'none';"
INJECTED_LABEL = 'x" autofocus onfocus="window.__altchaInjected=1" data-injected="1" x="$&'
INJECTED_FOOTER = "Say \"hi\" <b>&amp;</b> $` $' ALTCHA 'q'"
INJECTED_TEXTS = {"altchaLinkLabel": INJECTED_LABEL, "altchaFooter": INJECTED_FOOTER}
TEXT_RUNS = [
    ("realm texts with markup, Keycloak default CSP", INJECTED_TEXTS, KEYCLOAK_DEFAULT_CSP),
    ("realm texts with markup, strict CSP", INJECTED_TEXTS, STRICT_CSP),
    ("realm link label with $-patterns", {"altchaLinkLabel": "$&$`$'"}, STRICT_CSP),
]


# Every bot check step of the test realm, so each run covers login, reset and registration alike.
STEPS = [
    ("browser-altcha", "altcha-username-password-form"),
    ("reset-altcha", "altcha-reset-choose-user"),
    ("registration-altcha", "altcha-registration"),
    (IDENTITY_FIRST_FLOW, "altcha-username-form"),
    (IDENTITY_FIRST_FLOW, "altcha-password-form"),
]


# The test realm has no internationalization, so every page uses its default locale.
TEXT_LOCALE = "en"


class Admin:
    """kcadm inside the Keycloak container, so no admin port has to be published."""

    def __init__(self, container: str, password: str):
        self.container = container
        self.kcadm(["config", "credentials", "--server", "http://localhost:8080", "--realm", "master",
                    "--user", "admin", "--password", password])

    def kcadm(self, args: list[str], body: str | None = None) -> str:
        return subprocess.run(["docker", "exec", "-i", self.container, "/opt/keycloak/bin/kcadm.sh", *args,
                               "--config", "/tmp/kcadm.config"],
                              input=body, check=True, capture_output=True, text=True).stdout

    def configure(self, settings: dict[str, str], csp: str) -> None:
        for flow, provider in STEPS:
            executions = json.loads(self.kcadm(["get", f"authentication/flows/{flow}/executions", "-r", "test"]))
            execution = next(e for e in executions if e.get("providerId") == provider)
            body = {"alias": f"{flow}-{provider}-bot-check", "config": {"mode": "enforce", **settings}}
            if execution.get("authenticationConfig"):
                config_id = execution["authenticationConfig"]
                body["id"] = config_id
                body["alias"] = json.loads(self.kcadm(["get", f"authentication/config/{config_id}", "-r", "test"]))["alias"]
                self.kcadm(["update", f"authentication/config/{config_id}", "-r", "test", "-f", "-"], json.dumps(body))
            else:
                self.kcadm(["create", f"authentication/executions/{execution['id']}/config", "-r", "test", "-f", "-"],
                           json.dumps(body))
        self.kcadm(["update", "realms/test", "-s", f"browserSecurityHeaders.contentSecurityPolicy={csp}"])
        self.kcadm(["delete", "events", "-r", "test"])

    def set_texts(self, texts: dict[str, str]) -> None:
        # The provider formats realm texts like msg(), with MessageFormat, which drops single quotes unless doubled.
        stored = {key: value.replace("'", "''") for key, value in texts.items()}
        self.kcadm(["create", f"realms/test/localization/{TEXT_LOCALE}", "-f", "-"], json.dumps(stored))

    def remove_texts(self, texts: dict[str, str]) -> None:
        for key in texts:
            self.kcadm(["delete", f"realms/test/localization/{TEXT_LOCALE}/{key}"])

    def bind_browser_flow(self, alias: str) -> None:
        self.kcadm(["update", "realms/test", "-s", f"browserFlow={alias}"])

    def solve_times(self) -> list[str]:
        events = json.loads(self.kcadm(["get", "events", "-r", "test", "-q", "type=LOGIN"]))
        return [event.get("details", {}).get("bot_check_ms", "?") for event in events]


def run_flows(name: str, flows: str, settings: dict[str, str], texts: dict[str, str] | None = None) -> int:
    expected = []
    for key, variable in (("altchaLinkLabel", "LINK_LABEL"), ("altchaFooter", "FOOTER_TEXT")):
        if texts and key in texts:
            expected += ["-e", f"{variable}={texts[key]}"]
    return subprocess.run([
        "docker", "run", "--rm", "--network", f"container:{name}", "-e", f"FLOWS={flows}",
        "-e", f"DISPLAY_MODE={settings.get('display', 'invisible')}",
        "-e", f"FOOTER={'hidden' if settings.get('hideFooter') == 'true' else 'shown'}", *expected,
        "-v", f"{ROOT / 'src/it/browser'}:/test", "-w", "/test", PLAYWRIGHT_IMAGE,
        "sh", "-c", "npm ci --ignore-scripts --no-audit --no-fund --loglevel=error && node flows.mjs",
    ]).returncode


def main() -> int:
    name = f"altcha-browser-test-{os.getpid()}"
    admin_password = secrets.token_hex(16)
    subprocess.run([
        "docker", "run", "-d", "--name", name,
        "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={admin_password}",
        "-e", f"KC_SPI_ALTCHA__DEFAULT__HMAC_SECRET={random_secret()}",
        "-e", f"KC_SPI_ALTCHA__DEFAULT__HMAC_KEY_SECRET={random_secret()}",
        "-v", f"{provider_jar()}:/opt/keycloak/providers/altcha.jar:ro",
        "-v", f"{ROOT / 'src/test/resources/it/realm-test.json'}:/opt/keycloak/data/import/realm-test.json:ro",
        keycloak_image(), "start-dev", "--import-realm",
    ], check=True, capture_output=True)
    try:
        wait_until_ready(name)
        admin = Admin(name, admin_password)
        failed = 0
        for label, settings, csp, flows in RUNS:
            print(f"== {label}")
            admin.configure(settings, csp)
            identity_first = "identity-first" in flows
            if identity_first:
                admin.bind_browser_flow(IDENTITY_FIRST_FLOW)
            try:
                failed |= run_flows(name, flows, settings)
            finally:
                if identity_first:
                    admin.bind_browser_flow("browser-altcha")
            print(f"solve times in ms reported by the widget: {', '.join(admin.solve_times())}")
        standard = {"display": "standard"}
        for label, texts, csp in TEXT_RUNS:
            print(f"== {label}")
            admin.configure(standard, csp)
            admin.set_texts(texts)
            try:
                failed |= run_flows(name, "login", standard, texts)
            finally:
                admin.remove_texts(texts)
        return failed
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
