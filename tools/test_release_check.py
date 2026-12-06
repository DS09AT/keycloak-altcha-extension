# SPDX-License-Identifier: Apache-2.0
import contextlib
import io
import json
import unittest

import release_check

SECTIONS = json.loads((release_check.ROOT / "release-please-config.json").read_text(encoding="utf-8"))[
    "changelog-sections"]

BUILD_STEP = """    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000 # v0
      - name: Build with all gates and Docker-based tests
        env:
          VERSION: 1.0.0
{env}        run: |
          ./mvnw -B -ntp verify -Dit
      - name: Collect release files
        run: mkdir dist
"""

DEPENDABOT = """version: 2
updates:
  - package-ecosystem: "maven"
    directory: "/"
    commit-message:
      prefix: "{maven}"
      prefix-development: "{maven_development}"
  - package-ecosystem: "npm"
    directories:
      - "/widget"
      - "/src/it/browser"
    commit-message:
      prefix: "{npm}"
  - package-ecosystem: "github-actions"
    directory: "/"
    commit-message:
      prefix: "{actions}"
"""

SHIPPED_ENTRIES = """version: 2
updates:
  - package-ecosystem: "maven"
    directory: "/"
    commit-message:
      prefix: "fix"
      prefix-development: "chore"
  - package-ecosystem: "npm"
    directory: "/widget"
"""

REORDERED_ENTRY = """  - commit-message:
      prefix: "fix"
      prefix-development: "chore"
    package-ecosystem: "github-actions"
    directories:
      - /
"""


def dependabot(**prefixes: str) -> list:
    values = {"maven": "fix", "maven_development": "chore", "npm": "chore", "actions": "chore", **prefixes}
    return release_check.dependabot_problems(DEPENDABOT.format(**values), SECTIONS)


class ReleaseWorkflowTest(unittest.TestCase):

    def test_reaper_disabled_in_the_docker_test_step(self):
        workflow = BUILD_STEP.format(env='          TESTCONTAINERS_RYUK_DISABLED: "true"\n')
        self.assertEqual([], release_check.release_problems(workflow))

    def test_reaper_enabled_in_the_docker_test_step_fails(self):
        self.assertEqual(1, len(release_check.release_problems(BUILD_STEP.format(env=""))))

    def test_setting_in_another_step_does_not_count(self):
        workflow = BUILD_STEP.format(env="") + '        env:\n          TESTCONTAINERS_RYUK_DISABLED: "true"\n'
        self.assertEqual(1, len(release_check.release_problems(workflow)))

    def test_workflow_without_docker_tests_fails(self):
        self.assertEqual(["no release step runs ./mvnw verify -Dit"], release_check.release_problems("jobs: {}\n"))


class DependabotTest(unittest.TestCase):

    def test_one_prefix_for_shipped_and_test_directories_fails_for_the_shipped_one(self):
        problems = dependabot()
        self.assertEqual(1, len(problems))
        self.assertTrue(problems[0].startswith("npm /widget: prefix 'chore' must be one of"))

    def test_shipped_component_with_hidden_prefix_fails(self):
        problems = dependabot(maven="chore")
        self.assertTrue(any(problem.startswith("maven /: prefix 'chore'") for problem in problems))

    def test_development_update_of_shipped_ecosystem_must_not_release(self):
        problems = dependabot(maven_development="build")
        self.assertIn("maven /: development updates must use one of ['chore']", problems)

    def test_test_and_ci_dependencies_must_not_release(self):
        problems = dependabot(actions="ci")
        self.assertTrue(any(problem.startswith("github-actions /: prefix 'ci'") for problem in problems))

    def test_missing_shipped_entry_fails(self):
        problems = release_check.dependabot_problems("version: 2\nupdates: []\n", SECTIONS)
        self.assertEqual(["maven /: no Dependabot entry", "npm /widget: no Dependabot entry"], problems)

    def test_entry_that_does_not_start_with_the_ecosystem_fails(self):
        problems = release_check.dependabot_problems(SHIPPED_ENTRIES + REORDERED_ENTRY, SECTIONS)
        self.assertIn("dependabot.yml line 10: an update entry must start with package-ecosystem", problems)

    def test_prefixes_of_a_reordered_entry_do_not_reach_the_previous_entry(self):
        problems = release_check.dependabot_problems(SHIPPED_ENTRIES + REORDERED_ENTRY, SECTIONS)
        self.assertTrue(any(problem.startswith("npm /widget: prefix None must be one of") for problem in problems))

    def test_entry_without_a_directory_fails(self):
        text = SHIPPED_ENTRIES + '  - package-ecosystem: "github-actions"\n    commit-message:\n      prefix: "chore"\n'
        problems = release_check.dependabot_problems(text, SECTIONS)
        self.assertIn("github-actions entry has no directory", problems)

    def test_unquoted_directory_fails(self):
        text = SHIPPED_ENTRIES + '  - package-ecosystem: "github-actions"\n    directories:\n      - /\n'
        problems = release_check.dependabot_problems(text, SECTIONS)
        self.assertIn("dependabot.yml line 12: a directory must be a double-quoted absolute path", problems)

    def test_prefix_outside_commit_message_is_not_attributed(self):
        text = SHIPPED_ENTRIES + '    prefix: "fix"\n    prefix-development: "chore"\n'
        problems = release_check.dependabot_problems(text, SECTIONS)
        self.assertTrue(any(problem.startswith("npm /widget: prefix None must be one of") for problem in problems))

    def test_repository_configuration_passes(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, release_check.main())


if __name__ == "__main__":
    unittest.main()
