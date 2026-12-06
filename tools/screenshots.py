#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the screenshots in docs/images from a local Keycloak with the built
provider JAR and a synthetic example realm. Needs Docker and a prior ./mvnw package."""
import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

from browser_test import PLAYWRIGHT_IMAGE, ROOT, keycloak_image, provider_jar, random_secret, wait_until_ready

# Readable names for the example realm; the integration tests keep the short aliases.
RENAMES = [
    ("browser-altcha-altcha", "bot check"),
    ("browser-altcha", "browser with bot check"),
    ("reset-altcha", "reset credentials with bot check"),
    ("registration-altcha", "registration with bot check"),
]


def example_realm(target: Path) -> None:
    text = (ROOT / "src/test/resources/it/realm-test.json").read_text(encoding="utf-8")
    for old, new in RENAMES:
        text = text.replace(f'"{old}', f'"{new}')
    realm = json.loads(text)
    realm.update({"realm": "example", "displayName": "Example"})
    realm["users"] = [user for user in realm["users"] if user["username"] == "user-a"]
    # The visible checkbox, so the login page screenshot shows what users see.
    for config in realm["authenticatorConfig"]:
        if config["alias"] == "bot check":
            config["config"]["display"] = "standard"
    target.write_text(json.dumps(realm), encoding="utf-8")


def kcadm(name: str, *args: str) -> None:
    subprocess.run(["docker", "exec", name, "/opt/keycloak/bin/kcadm.sh", *args, "--config", "/tmp/kcadm.config"],
                   check=True, capture_output=True)


def main() -> int:
    name = "altcha-screenshots"
    bootstrap_password = secrets.token_hex(16)
    admin_password = secrets.token_urlsafe(18)
    output = ROOT / "docs/images"
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as folder:
        realm_file = Path(folder) / "realm-example.json"
        example_realm(realm_file)
        subprocess.run([
            "docker", "run", "-d", "--name", name,
            "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", f"KC_BOOTSTRAP_ADMIN_PASSWORD={bootstrap_password}",
            "-e", f"KC_SPI_ALTCHA__DEFAULT__HMAC_SECRET={random_secret()}",
            "-e", f"KC_SPI_ALTCHA__DEFAULT__HMAC_KEY_SECRET={random_secret()}",
            "-v", f"{provider_jar()}:/opt/keycloak/providers/altcha.jar:ro",
            "-v", f"{realm_file}:/opt/keycloak/data/import/realm-example.json:ro",
            keycloak_image(), "start-dev", "--import-realm",
        ], check=True, capture_output=True)
        try:
            wait_until_ready(name, "example")
            # A permanent administrator, so the console shows no temporary-admin banner.
            kcadm(name, "config", "credentials", "--server", "http://localhost:8080", "--realm", "master",
                  "--user", "admin", "--password", bootstrap_password)
            kcadm(name, "create", "users", "-r", "master", "-s", "username=administrator", "-s", "enabled=true",
                  "-s", "firstName=Realm", "-s", "lastName=Administrator", "-s", "email=administrator@example.org")
            kcadm(name, "set-password", "-r", "master", "--username", "administrator", "--new-password", admin_password)
            kcadm(name, "add-roles", "-r", "master", "--uusername", "administrator", "--rolename", "admin")
            return subprocess.run([
                "docker", "run", "--rm", "--network", f"container:{name}",
                "-e", "ADMIN_USER=administrator", "-e", f"ADMIN_PASSWORD={admin_password}",
                "-v", f"{ROOT / 'src/it/browser'}:/test", "-v", f"{output}:/out", "-w", "/test", PLAYWRIGHT_IMAGE,
                "sh", "-c", "npm ci --ignore-scripts --no-audit --no-fund --loglevel=error && node screenshots.mjs",
            ]).returncode
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
