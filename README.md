# ALTCHA bot check for Keycloak

[![CI](https://github.com/DS09AT/keycloak-altcha-extension/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DS09AT/keycloak-altcha-extension/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DS09AT/keycloak-altcha-extension/badge)](https://scorecard.dev/viewer/?uri=github.com/DS09AT/keycloak-altcha-extension)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

A Keycloak extension that requires a self-hosted [ALTCHA](https://altcha.org) proof of work before Keycloak processes the login, first broker login, password reset or registration form. Requests without a valid solution never reach the password check, so scripts cannot lock accounts out, trigger reset e-mails or create accounts in bulk.

## Features

- Protects login (including passkey sign-in), identity-first login, first broker login, password reset and registration, each as an optional flow step.
- A rejected request is never counted as a failed login.
- Each solution works once and only in the login session it was issued for, across all cluster nodes whose clocks differ by less than a minute.
- Secrets are server options and never appear in realm settings or exports.
- PBKDF2 (SHA-256, SHA-384, SHA-512) or memory-hard Argon2id.
- Invisible by default, or as a visible ALTCHA checkbox.
- Works with `keycloak.v2` and custom themes without template changes.
- Settings in the admin console, with secure defaults and a time-limited monitor mode.
- Results in Keycloak events, including the final `LOGIN` event after a second factor.
- Messages and admin console texts in all languages Keycloak supports.
- No third-party service, no cookies.

## Requirements

- Keycloak 26.8
- JavaScript in the browser
- In a cluster, node clocks that differ by less than a minute (for example through NTP)

## Installation

1. Download `keycloak-altcha-extension-<version>.jar` and `SHA256SUMS` from the [releases](https://github.com/DS09AT/keycloak-altcha-extension/releases) and verify them, where `<commit>` is the commit of the tag `v<version>`:

   ```sh
   sha256sum --check --ignore-missing SHA256SUMS
   gh attestation verify keycloak-altcha-extension-<version>.jar \
     --repo DS09AT/keycloak-altcha-extension \
     --signer-workflow DS09AT/keycloak-altcha-extension/.github/workflows/release-please.yml \
     --source-ref refs/heads/main \
     --source-digest <commit>
   ```

2. Copy the JAR to `/opt/keycloak/providers/` and run `kc.sh build`.
3. Set the two secrets below and start Keycloak.
4. Add the bot check steps to your flows (see [Setting up a flow](#setting-up-a-flow)).

### Secrets

Generate each secret separately with `openssl rand -base64 32` and take it from your secret store.

| Option | Environment variable | Required |
|---|---|---|
| `spi-altcha--default--hmac-secret` | `KC_SPI_ALTCHA__DEFAULT__HMAC_SECRET` | yes |
| `spi-altcha--default--hmac-key-secret` | `KC_SPI_ALTCHA__DEFAULT__HMAC_KEY_SECRET` | yes |
| `spi-altcha--default--hmac-secret-previous` | `KC_SPI_ALTCHA__DEFAULT__HMAC_SECRET_PREVIOUS` | during rotation |
| `spi-altcha--default--hmac-key-secret-previous` | `KC_SPI_ALTCHA__DEFAULT__HMAC_KEY_SECRET_PREVIOUS` | during rotation |

Each value must decode to at least 32 bytes, and all values must differ. Otherwise Keycloak does not start. Without secrets, every protected form in enforce mode rejects all submissions.

To rotate, move the current values to the `-previous` options, set new ones and restart. Remove the `-previous` options after the longest challenge lifetime.

### Memory budget for Argon2id

| Option | Environment variable | Default |
|---|---|---|
| `spi-altcha--default--derivation-memory-budget` | `KC_SPI_ALTCHA__DEFAULT__DERIVATION_MEMORY_BUDGET` | 256 MiB (32 to 8192) |

With Argon2id, the server computes one key per rendered form. This option caps the memory those computations may use per node. When the budget stays exhausted for 250 ms, the form is served without a challenge and its submission is rejected in enforce mode. A flood of page requests can therefore lock legitimate users out of Argon2id steps, so limit the request rate per client at your reverse proxy. A step whose memory per attempt exceeds the whole budget never gets a challenge, and Keycloak logs a warning for its realm. PBKDF2 does not use the budget.

## Setting up a flow

In **Authentication**, duplicate the flow you want to protect, replace the built-in step with its bot check counterpart, set it to **Required**, move it to the position of the step it replaces and bind the copy to the realm. **Add execution** appends the new step at the end of the sub-flow, after the conditional second factor, so it has to be moved up. Searching for "bot check" in **Add execution** lists the available steps:

![Add execution dialog listing the five bot check steps](docs/images/add-step.png)

| Flow | Replace | With |
|---|---|---|
| Browser | Username Password Form | Username Password Form with bot check |
| Browser, identity-first | Username Form, Password Form | Username Form with bot check, Password Form with bot check |
| First broker login | Username Password Form for identity provider reauthentication | the same name with bot check |
| Reset credentials | Choose User | Choose User with bot check |
| Registration | (add to the registration form) | Bot check (ALTCHA) |

![Browser flow with the username and password form replaced by its bot check step](docs/images/flow.png)

If some tool cannot replace your bound first broker login flow, bind the new flow on the identity provider instead.

To get the result in the final `LOGIN` event after a second factor, enable the required action **Bot check result in the login event** under **Authentication > Required actions**. Users never see it.

![Required action "Bot check result in the login event" switched on](docs/images/required-action.png)

## Settings

Open the gear icon of a bot check step. Usually only **Mode**, **Display** and **Algorithm** need a choice. Empty fields use the recommended value for the chosen algorithm.

![Settings dialog of a bot check step](docs/images/step-settings.png)

| Setting | Key | Recommended | Allowed values |
|---|---|---|---|
| Mode | `mode` | `enforce` | `enforce`, `monitor` |
| Monitor until | `monitorUntil` | empty | date `YYYY-MM-DD` (UTC) |
| Display | `display` | `invisible` | `invisible`, `standard`, `floating` |
| Start the check | `start` | `load` | `load`, `focus`, `submit` |
| Hide “Protected by ALTCHA” | `hideFooter` | off | on, off |
| Algorithm | `algorithm` | `PBKDF2/SHA-256` | `PBKDF2/SHA-256`, `PBKDF2/SHA-384`, `PBKDF2/SHA-512`, `ARGON2ID` |
| Work per attempt | `cost` | PBKDF2: 5000, Argon2id: 2 | PBKDF2: 1000 to 20000 iterations, Argon2id: 1 to 8 passes |
| Memory per attempt in KiB | `memoryCost` | 19456 | Argon2id: 8192 to 262144, a multiple of 4 x lanes |
| Parallel lanes | `parallelism` | 1 | Argon2id: 1 to 4 |
| Fewest attempts | `counterMin` | PBKDF2: 200, Argon2id: 1 | PBKDF2: 1 to 5000, Argon2id: 1 to 200 |
| Most attempts | `counterMax` | PBKDF2: 1000, Argon2id: 20 | as above, not below `counterMin` |
| Challenge lifetime in seconds | `expirySeconds` | empty: the realm's login action timeout | 60 to 1800 |

With the recommended values PBKDF2 takes a desktop browser about one second, and slower devices take longer. Unusable values fall back to the recommended ones and are logged. Work per attempt and Most attempts together must also stay within a work limit, so the highest usable work per attempt depends on Most attempts.

**Display.** `invisible` shows nothing unless the user submits before the check has finished. `standard` shows the ALTCHA checkbox above the submit button, `floating` shows it at the submit button while the check runs. **Start the check** decides when the browser begins: when the page opens, at the first input or on submit. **Hide “Protected by ALTCHA”** removes the note, its link and the ALTCHA logo.

![Login page with the standard display after the check](docs/images/login.png)

**Algorithm.** PBKDF2/SHA-256 works everywhere. Argon2id needs memory for every attempt, which makes solving on graphics cards far less efficient. It needs server memory per rendered form. Argon2id is not FIPS-approved, so in Keycloak's FIPS mode a step set to Argon2id uses PBKDF2/SHA-256 with its recommended values instead and logs a warning. The same applies to an unknown algorithm. Work values set for the rejected algorithm are ignored.

**Monitor mode** lets every request through and only records the result. It needs a `monitorUntil` date. After that date, or without one, the step enforces.

## Events

The bot check adds these details to Keycloak's user events, which have to be enabled for the realm (**Realm settings > Events**).

| Detail | Values |
|---|---|
| `bot_check` | `passed`, `missing`, `invalid`, `expired`, `replayed`, `wrong_purpose`, `unavailable` |
| `bot_check_mode` | `enforce`, `monitor` |
| `bot_check_ms` | solve time in milliseconds |

Rejected requests are recorded with the error `bot_check_failed`.

## Themes

The step adds its script through the `scripts` list of the theme's `template.ftl`, which `keycloak.v2` and `base` render. A custom theme works unchanged if it keeps that list. To place the status line yourself, add this inside the form:

```ftl
<#import "altcha-bot-check.ftl" as altcha>
<@altcha.slot/>
```

The scripts are same-origin and work under `script-src 'self'; worker-src 'self'`. Argon2id runs WebAssembly in a worker, and browsers apply the policy of the worker script's own response to it, not the realm's. If a reverse proxy adds a Content-Security-Policy to Keycloak's resource responses, that policy needs `'wasm-unsafe-eval'`.

## Languages

Override the texts per realm under **Realm settings > Localization**.

The administration-console labels and help use `altcha<Setting>Label` and `altcha<Setting>Help`, where `<Setting>` is the [setting key](#settings) with its first letter capitalized. For example, `monitorUntil` uses `altchaMonitorUntilLabel` and `altchaMonitorUntilHelp`.

| Key | Shown when |
|---|---|
| `altchaRejected` | the form comes back because the check failed |
| `altchaVerifying` | the user submits before the check has finished |
| `altchaFailed` | the browser could not complete the check |
| `altchaRetry` | label of the retry button |
| `altchaNoScript` | JavaScript is disabled (only with the macro) |
| `altchaLabel`, `altchaVerified`, `altchaExpired`, `altchaRequired` | states of the checkbox |
| `altchaFooter`, `altchaLinkLabel` | the note “Protected by ALTCHA” and its link |

## Protection against account lockout

Keycloak's brute-force detection locks an account after repeated failures (NIST SP 800-63B-4, section 3.2.2). The bot check runs before that detection:

- Without a valid, unused solution for this realm and flow step, Keycloak looks up no user and counts no failure.
- A registration form never counts a failure against an account, not even after a login attempt in the same session.
- With a valid solution, a wrong password counts once, as usual.

Keep Keycloak's brute-force settings and rate limits at your reverse proxy in place.

## Building from source

The Maven wrapper needs `unzip`, because it verifies the checksum of the zip distribution.

```sh
npm ci --ignore-scripts --prefix widget
./mvnw verify          # add -Dit for the Docker-based integration tests
```

The JAR is written to `target/`. [CONTRIBUTING.md](CONTRIBUTING.md) lists all checks.

## License

Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party components are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).
