# ios-internal-builds

Private. Signs a reviewed revision of one of the studio's small iOS apps and uploads it to TestFlight for **internal testing only** (`testFlightInternalTestingOnly`). The `store` channel (ClockMark only, from 24.12.2026) makes a build that can be submitted to App Review by hand. The workflow never submits anything. Moved here from `pashmak-ios` on 22.12.2026 so the signing secrets are no longer used from a public repository.

Apps: LicenseMark, PourMark, PunchMark, ClockMark, AybRead (repos `keremsek99-wq/<app>-ios`).

## Secrets (Settings → Secrets and variables → Actions)

`IOS_DIST_P12_BASE64`, `IOS_DIST_P12_PASSWORD`, `ASC_KEY_ID`, `ASC_ISSUER_ID`, `ASC_KEY_P8_BASE64` — the same values as in `pashmak-ios`.

## Running a build

Actions → **Internal TestFlight build** → Run workflow, with:

| Input | Example |
|---|---|
| app | LicenseMark |
| rev | full commit hash that was reviewed in the app repo |
| tree | `git rev-parse <rev>^{tree}` |
| build | 7 (higher than the last upload) |
| version | 0.6.0 |

The run refuses to sign if the commit or tree does not match, if the app repo's `tools/check.py` fails, if the App Store Connect record or bundle identifier does not match, or if the profile is not an App Store distribution profile. It never submits anything to App Review or to external testers.

Runs only from `main` of this repository, only when started by hand.
