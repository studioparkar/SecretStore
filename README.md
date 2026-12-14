# SecretStore

[![CI](https://github.com/studioparkar/SecretStore/actions/workflows/ci.yml/badge.svg)](https://github.com/studioparkar/SecretStore/actions/workflows/ci.yml)

SecretStore is a local credential firewall for macOS. AI agents call HTTPS APIs through the signed `agent-secrets` CLI, and the SecretStore app attaches the credential itself, so the agent gets the API's answer but never the key. Tokens live in Apple Keychain. Sensitive files such as App Store Connect `.p8` keys are encrypted at rest with per-file keys in Keychain. You approve requests in the app, can save exact rules for repeat requests, and every attempt writes a local receipt. There is no cloud service, account, sync or telemetry.

**The promise:** an agent can use a secret through a narrow, approved, audited operation, and it never receives the raw secret. Every receipt records `secret_exposed:false`. If identity, validation, redaction or receipt writing is uncertain, SecretStore returns an error instead of guessing.

## How it works

```text
Agent process
  -> signed agent-secrets CLI
  -> local IPC to SecretStore.app (peer authenticated by the app)
  -> app derives the invoking agent's identity server-side
  -> lock, pause and request validation checks
  -> exact saved rule, or an approval prompt in the app
  -> app reads the secret from Keychain and sends the HTTPS request
  -> in-flight recheck, then redaction of the response
  -> receipt written
  <- redacted JSON response to the agent, without the secret
```

Secure file operations follow the same path: the app decrypts the file only inside its own process, derives any credential it needs (for example an App Store Connect JWT), runs the narrow operation and redacts the output.

## Quick example

List the API profiles the agent can use. The output contains metadata only, never token values:

```bash
agent-secrets profiles --json
```

Make a brokered call. The first time, the app asks for approval:

```bash
cat <<'JSON' | agent-secrets call --json
{
  "protocol_version": 1,
  "profile": "github-main",
  "purpose": "Check authenticated user",
  "method": "GET",
  "path": "/user",
  "headers": {
    "Accept": "application/json"
  }
}
JSON
```

The response comes back redacted, with a receipt ID and `secret_exposed:false`. The agent never supplies or sees the `Authorization` header; the broker owns it.

Use the exact CLI path shown in **Settings → CLI & Agent Skill**. For the Mac App Store edition this is normally `"/Applications/SecretStore.app/Contents/MacOS/agent-secrets"`. Agents should load the [agent skill](skills/agent-secrets/SKILL.md) before they use the CLI.

## Get SecretStore

- **Mac App Store (coming soon).** The signed SecretStore app on the Mac App Store will be the paid, supported product, with the signed CLI inside the app. Join the waitlist at <https://studioparkar.github.io/SecretStore/>.
- **Build from source.** See [BUILDING.md](BUILDING.md). A self-built copy is for review and testing. It is not the App Store product, and it starts with its own empty vault.

SecretStore requires macOS 26 or later.

## Documentation

The docs live in [`docs/`](docs/) and are also published with GitHub Pages at <https://studioparkar.github.io/SecretStore/docs/>.

- [Overview](docs/index.html)
- [Getting started](docs/getting-started.html)
- [CLI reference](docs/cli.html)
- [Agent skill](docs/agent-skill.html)
- [Secure file vault](docs/secure-files.html)
- [Security model](docs/security-model.html)
- [Troubleshooting](docs/troubleshooting.html)
- [Privacy policy](docs/privacy-policy.html)

## Security

Read [SECURITY.md](SECURITY.md) for the security invariants, the in-scope and out-of-scope lists, and how to report a vulnerability. The [security model](docs/security-model.html) explains identity, approvals, exact rules, redaction and receipts.

SecretStore does not defend against everything. For example, root or kernel compromise, physical access to an unlocked Mac, and an agent misusing a request you approved are out of scope; see the out-of-scope list in SECURITY.md.

Report vulnerabilities privately through GitHub's [private vulnerability reporting](https://github.com/studioparkar/SecretStore/security/advisories/new). Do not open a public issue.

Publishing the source lets you inspect the custody, broker, redaction and receipt code. It does not by itself prove that a given App Store binary was built from a given commit.

## Contributing

Bug reports and feature requests are welcome as GitHub issues. Pull requests are not accepted for now. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

- The repository is licensed under the Functional Source License, Version 1.1, ALv2 Future License (FSL-1.1-ALv2). See [LICENSE.md](LICENSE.md).
- [`Sources/AgentSecretsCLI/`](Sources/AgentSecretsCLI/) and [`skills/agent-secrets/`](skills/agent-secrets/) are under the MIT License; see the `LICENSE` file in each directory. The CLI binary still links the FSL-licensed core.
- The June 2026 preview snapshot (commit `5cd736a`) was released under Apache-2.0 and stays available under those terms. Releases from December 2026 onward are FSL-1.1-ALv2, and each one converts to Apache-2.0 two years after it is published.
- The SecretStore name and app icon are trademarks of Studio Parkar and are not licensed. See [NOTICE](NOTICE).
