#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Adds the npm packages that the JAR serves to browsers to the CycloneDX SBOM of the Maven build, so the one
release SBOM lists every shipped component. Versions, hashes and licenses come from the npm lockfile.

usage: sbom_merge.py BOM LOCKFILE          merge, then check
       sbom_merge.py --check BOM LOCKFILE  check only
"""
import base64
import binascii
import json
import sys
from pathlib import Path
from urllib.parse import quote


def purl(name: str, version: str) -> str:
    return f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='')}"


def package_name(path: str) -> str:
    return path.rpartition("node_modules/")[2]


def reference(packages: dict, path: str) -> str:
    return purl(package_name(path), packages[path]["version"])


def shipped(packages: dict) -> dict:
    return {path: entry for path, entry in packages.items()
            if path and not entry.get("dev") and not entry.get("devOptional")}


def resolve(packages: dict, path: str, name: str) -> str:
    """Node's lookup: the nearest node_modules folder from the requiring package up to the root."""
    base = path
    while True:
        candidate = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
        if candidate in packages:
            return candidate
        if not base:
            raise SystemExit(f"{path or 'the root package'} depends on {name}, which the lockfile does not install")
        base = base.rpartition("/node_modules/")[0]


def source_url(name: str, version: str) -> str:
    return f"https://registry.npmjs.org/{name}/-/{name.rpartition('/')[2]}-{version}.tgz"


def sha512_hex(path: str, integrity: str) -> str:
    """Accepts only the single sha512 token npm writes, so the SBOM never records a partial or decoy digest."""
    tokens = integrity.split()
    if len(tokens) != 1 or not tokens[0].startswith("sha512-"):
        raise SystemExit(f"{path} has no single sha512 integrity in the lockfile")
    try:
        digest = base64.b64decode(tokens[0].removeprefix("sha512-"), validate=True)
    except binascii.Error:
        digest = b""
    if len(digest) != 64:
        raise SystemExit(f"{path} has a malformed sha512 integrity in the lockfile")
    return digest.hex()


def component(path: str, entry: dict) -> dict:
    """The purl comes from the install path, so the entry must be that package from the npm registry and no alias."""
    name = package_name(path)
    if entry.get("name", name) != name:
        raise SystemExit(f"{path} installs a package under another name")
    if entry.get("resolved") != source_url(name, entry["version"]):
        raise SystemExit(f"{path} does not resolve to its own tarball on the npm registry")
    ref = purl(name, entry["version"])
    item = {"type": "library", "bom-ref": ref, "name": name, "version": entry["version"], "purl": ref,
            "hashes": [{"alg": "SHA-512", "content": sha512_hex(path, entry.get("integrity", ""))}]}
    if "license" in entry:
        item["licenses"] = [{"expression": entry["license"]}]
    return item


def add_edges(bom: dict, ref: str, targets: list) -> None:
    for dependency in bom["dependencies"]:
        if dependency["ref"] == ref:
            existing = dependency.setdefault("dependsOn", [])
            existing.extend(target for target in targets if target not in existing)
            return
    bom["dependencies"].append({"ref": ref, "dependsOn": targets})


def merge(bom: dict, lock: dict) -> dict:
    packages = lock["packages"]
    bom.setdefault("components", [])
    bom.setdefault("dependencies", [])
    for path, entry in shipped(packages).items():
        item = component(path, entry)
        if all(existing.get("purl") != item["purl"] for existing in bom["components"]):
            bom["components"].append(item)
        add_edges(bom, item["bom-ref"],
                  [reference(packages, resolve(packages, path, name)) for name in entry.get("dependencies", {})])
    add_edges(bom, bom["metadata"]["component"]["bom-ref"],
              [reference(packages, resolve(packages, "", name)) for name in packages[""].get("dependencies", {})])
    return bom


def differences(bom: dict, lock: dict) -> list:
    """npm components missing from the SBOM or listed in a version the lockfile does not ship."""
    packages = lock["packages"]
    expected = {reference(packages, path) for path in shipped(packages)}
    listed = {item.get("purl") for item in bom.get("components", []) if str(item.get("purl")).startswith("pkg:npm/")}
    return sorted(expected ^ listed) if expected else ["the lockfile installs no shipped package"]


def main(argv: list) -> int:
    check_only = argv[:1] == ["--check"]
    args = argv[1:] if check_only else argv
    if len(args) != 2:
        sys.exit(__doc__)
    bom_path, lock_path = Path(args[0]), Path(args[1])
    bom = json.loads(bom_path.read_text(encoding="utf-8"))
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    if not check_only:
        bom_path.write_text(json.dumps(merge(bom, lock), indent=2) + "\n", encoding="utf-8")
    problems = differences(bom, lock)
    for problem in problems:
        print(f"::error file={bom_path}::npm component does not match {lock_path}: {problem}")
    print(f"SBOM check: {len(shipped(lock['packages']))} npm packages from {lock_path}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
