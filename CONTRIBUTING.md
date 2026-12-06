# Contributing

Contributions are welcome. This project is licensed under the Apache License 2.0. As section 5 of that license states, any contribution you submit is licensed under the same terms, without additional conditions.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md) and report security problems privately as described in [SECURITY.md](SECURITY.md), not in issues or pull requests.

## Branches and releases

- Open pull requests against `develop`.
- Maintainers merge `develop` into `main` through a pull request.
- On `main`, release-please opens a release pull request that updates `CHANGELOG.md` and the version. Because GitHub starts no workflow for pull requests opened by release-please, a maintainer starts CI once by hand before merging: **Actions > CI > Run workflow** on the branch `release-please--branches--main--components--keycloak-altcha-extension`. Merging the release pull request creates the release. Afterwards `main` is merged back into `develop`.
- Dependabot opens security updates only. Updates of components shipped in the JAR are committed as `fix`, so merging one leads to a release pull request. Updates of test and CI dependencies use `chore` and do not.

## Commit messages

release-please derives the version and the changelog from the commit messages, so every commit follows [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `type(scope)!: subject`, for example `fix(reset): keep the challenge after a failed check`. Allowed types: `feat`, `fix`, `perf`, `revert`, `docs`, `style`, `refactor`, `test`, `build`, `ci`, `chore`. A `!` or a `BREAKING CHANGE:` footer marks an incompatible change.

## Sign-off

Every commit needs a `Signed-off-by` trailer with the name and e-mail address of its author. With it you certify the Developer Certificate of Origin below. Git adds the trailer for you:

```sh
git commit -s
```

To sign off commits you already made, run `git rebase --signoff develop`. CI rejects pull requests with commits that lack a matching sign-off or a Conventional Commit subject.

## Before you open a pull request

- `npm ci --ignore-scripts --prefix widget`, then `./mvnw verify` for the unit tests, coverage and complexity gates (the wrapper needs `unzip`), `python3 tools/crap.py`, `python3 tools/spdx_check.py`, `python3 tools/release_check.py` and `python3 -m unittest discover -s tools`.
- With Docker available: `./mvnw verify -Dit` and `python3 tools/browser_test.py`. `python3 tools/screenshots.py` regenerates the images in `docs/images`.
- New source files start with `SPDX-License-Identifier: Apache-2.0` in a comment.
- New or changed user-facing text needs a message key with a translation in every bundle under `src/main/resources/theme-resources/messages/`.
- Tools and scripts are written in Python, using the standard library only.

## Developer Certificate of Origin

```text
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.


Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```
