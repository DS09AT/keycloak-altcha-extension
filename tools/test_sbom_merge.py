# SPDX-License-Identifier: Apache-2.0
import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path

import sbom_merge

ROOT = Path(__file__).resolve().parent.parent
ROOT_REF = "pkg:maven/org.example/provider@1.0.0?type=jar"
LIBRARY_REF = "pkg:maven/org.example/library@2.0.0?type=jar"
INTEGRITY = "sha512-" + "A" * 86 + "=="
REGISTRY = "https://registry.npmjs.org"


def maven_bom() -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"bom-ref": ROOT_REF, "purl": ROOT_REF}},
            "components": [{"type": "library", "bom-ref": LIBRARY_REF, "purl": LIBRARY_REF}],
            "dependencies": [{"ref": ROOT_REF, "dependsOn": [LIBRARY_REF]}, {"ref": LIBRARY_REF, "dependsOn": []}]}


def lockfile() -> dict:
    return {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"widget": "1.0.0"}, "devDependencies": {"tester": "1.0.0"}},
        "node_modules/widget": {"version": "1.0.0", "resolved": f"{REGISTRY}/widget/-/widget-1.0.0.tgz",
                                "integrity": INTEGRITY, "license": "MIT",
                                "dependencies": {"hasher": "^2.0.0", "@scope/helper": "3.0.0"}},
        "node_modules/hasher": {"version": "2.1.0", "resolved": f"{REGISTRY}/hasher/-/hasher-2.1.0.tgz",
                                "integrity": INTEGRITY, "license": "MIT"},
        "node_modules/hasher-old": {"version": "0.1.0", "resolved": f"{REGISTRY}/hasher-old/-/hasher-old-0.1.0.tgz",
                                    "integrity": INTEGRITY, "dev": True},
        "node_modules/widget/node_modules/@scope/helper": {
            "version": "3.0.0", "resolved": f"{REGISTRY}/@scope/helper/-/helper-3.0.0.tgz", "integrity": INTEGRITY},
        "node_modules/tester": {"version": "1.0.0", "resolved": f"{REGISTRY}/tester/-/tester-1.0.0.tgz",
                                "integrity": INTEGRITY, "dev": True},
    }}


def purls(bom: dict) -> list:
    return [item["purl"] for item in bom["components"]]


def run(*args: str) -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        return sbom_merge.main(list(args))


class MergeTest(unittest.TestCase):

    def test_adds_shipped_packages_and_keeps_maven_components(self):
        bom = sbom_merge.merge(maven_bom(), lockfile())
        self.assertEqual([LIBRARY_REF, "pkg:npm/widget@1.0.0", "pkg:npm/hasher@2.1.0",
                          "pkg:npm/%40scope/helper@3.0.0"], purls(bom))
        self.assertEqual([], sbom_merge.differences(bom, lockfile()))

    def test_links_the_dependency_graph(self):
        edges = {item["ref"]: item["dependsOn"] for item in sbom_merge.merge(maven_bom(), lockfile())["dependencies"]}
        self.assertEqual([LIBRARY_REF, "pkg:npm/widget@1.0.0"], edges[ROOT_REF])
        self.assertEqual(["pkg:npm/hasher@2.1.0", "pkg:npm/%40scope/helper@3.0.0"], edges["pkg:npm/widget@1.0.0"])
        self.assertEqual([], edges["pkg:npm/hasher@2.1.0"])

    def test_records_hash_and_license_from_the_lockfile(self):
        widget = sbom_merge.merge(maven_bom(), lockfile())["components"][1]
        self.assertEqual([{"alg": "SHA-512", "content": "0" * 128}], widget["hashes"])
        self.assertEqual([{"expression": "MIT"}], widget["licenses"])

    def test_merging_twice_adds_nothing(self):
        once = sbom_merge.merge(maven_bom(), lockfile())
        twice = sbom_merge.merge(copy.deepcopy(once), lockfile())
        self.assertEqual(once, twice)

    def test_missing_transitive_package_fails(self):
        lock = lockfile()
        del lock["packages"]["node_modules/hasher"]
        with self.assertRaises(SystemExit):
            sbom_merge.merge(maven_bom(), lock)

    def test_package_without_sha512_integrity_fails(self):
        lock = lockfile()
        lock["packages"]["node_modules/hasher"]["integrity"] = "sha1-AAAA"
        with self.assertRaises(SystemExit):
            sbom_merge.merge(maven_bom(), lock)

    def test_scoped_package_from_the_registry_is_accepted(self):
        helper = sbom_merge.merge(maven_bom(), lockfile())["components"][3]
        self.assertEqual("pkg:npm/%40scope/helper@3.0.0", helper["purl"])
        self.assertEqual("@scope/helper", helper["name"])

    def assert_entry_fails(self, **fields):
        lock = lockfile()
        lock["packages"]["node_modules/hasher"].update(fields)
        with self.assertRaises(SystemExit):
            sbom_merge.merge(maven_bom(), lock)

    def test_tarball_of_another_package_fails(self):
        self.assert_entry_fails(resolved=f"{REGISTRY}/widget/-/widget-1.0.0.tgz")

    def test_tarball_from_another_host_fails(self):
        self.assert_entry_fails(resolved="https://example.invalid/hasher/-/hasher-2.1.0.tgz")

    def test_alias_for_another_package_fails(self):
        self.assert_entry_fails(name="widget")

    def test_package_without_resolved_source_fails(self):
        lock = lockfile()
        del lock["packages"]["node_modules/hasher"]["resolved"]
        with self.assertRaises(SystemExit):
            sbom_merge.merge(maven_bom(), lock)

    def test_several_integrity_tokens_fail(self):
        self.assert_entry_fails(integrity=f"{INTEGRITY} {INTEGRITY}")

    def test_empty_sha512_integrity_fails(self):
        self.assert_entry_fails(integrity="sha512-")

    def test_integrity_with_characters_outside_base64_fails(self):
        self.assert_entry_fails(integrity="sha512-" + "A" * 86 + "!!==")

    def test_integrity_of_the_wrong_length_fails(self):
        self.assert_entry_fails(integrity="sha512-" + "A" * 82 + "==")
        self.assert_entry_fails(integrity="sha512-" + "A" * 88)

    def test_integrity_with_an_option_fails(self):
        self.assert_entry_fails(integrity=INTEGRITY + "?x")

    def test_other_version_in_the_sbom_is_a_difference(self):
        bom = sbom_merge.merge(maven_bom(), lockfile())
        bom["components"].append({"purl": "pkg:npm/hasher@2.0.0"})
        self.assertEqual(["pkg:npm/hasher@2.0.0"], sbom_merge.differences(bom, lockfile()))

    def test_lockfile_without_shipped_packages_is_a_difference(self):
        lock = {"packages": {"": {}}}
        self.assertEqual(["the lockfile installs no shipped package"], sbom_merge.differences(maven_bom(), lock))


class CommandTest(unittest.TestCase):

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.bom = Path(folder.name, "bom.json")
        self.bom.write_text(json.dumps(maven_bom()), encoding="utf-8")
        self.lock = ROOT / "widget" / "package-lock.json"

    def test_widget_lockfile_packages_reach_the_sbom(self):
        packages = json.loads(self.lock.read_text(encoding="utf-8"))["packages"]
        self.assertEqual(1, run("--check", str(self.bom), str(self.lock)))
        self.assertEqual(0, run(str(self.bom), str(self.lock)))
        self.assertEqual(0, run("--check", str(self.bom), str(self.lock)))
        listed = purls(json.loads(self.bom.read_text(encoding="utf-8")))
        for name in ("altcha", "hash-wasm"):
            self.assertIn(f"pkg:npm/{name}@{packages['node_modules/' + name]['version']}", listed)
        self.assertIn(LIBRARY_REF, listed)

    def test_wrong_arguments_print_the_usage(self):
        with self.assertRaises(SystemExit) as raised:
            run(str(self.bom))
        self.assertIn("usage", str(raised.exception.code))


if __name__ == "__main__":
    unittest.main()
