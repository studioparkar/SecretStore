# Release Process

This repository is source code. Official App Store and TestFlight builds are signed by Studio Parkar. Forks and local builds are not official SecretStore releases.

## Local verification before release

```bash
swift build
swift run AgentSecretsCoreChecks
Scripts/package_app.sh
Scripts/smoke_packaged_cli.sh
Scripts/smoke_cli_parser.sh
```

## App Store / TestFlight release

Release credentials are not stored in the repository. Configure them through environment variables or a local, ignored Fastlane environment file.

Required variables for Fastlane lanes:

```bash
ASC_KEY_ID=...
ASC_ISSUER_ID=...
ASC_KEY_FILEPATH=/path/to/AuthKey_....p8
ASC_TEAM_ID=...
AGENTSECRETS_BUNDLE_ID=com.example.agentsecrets
```

Then run:

```bash
fastlane mac beta
# or
fastlane mac release
```

## Notarized Developer ID build

```bash
AGENTSECRETS_SIGN_IDENTITY="Developer ID Application: Example Team" \
AGENTSECRETS_NOTARY_PROFILE="notarytool-profile" \
Scripts/notarize_app.sh
```

## Reproducibility note

Open source review makes the code inspectable, but it does not prove that an App Store binary was built from a specific commit. A stronger release process would publish:

- the source commit used for each release
- build logs with secret values redacted
- signed checksums for downloadable artifacts
- provenance attestations if the release pipeline later supports them

## Versioning

The current scripts generate UTC timestamp build numbers for release artifacts. Marketing versions are set in `Resources/Packaging/AgentSecrets-Info.plist` and Xcode settings.
