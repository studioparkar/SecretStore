# Security Policy

SecretStore is a local credential firewall: its whole job is keeping API secrets away from AI agents. We treat every report that weakens that promise as a priority.

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a security problem.**

Report privately through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Only the maintainers can see the report.

Please include:

- The SecretStore version and build number (Settings → Runtime Info) and your macOS version.
- Whether you tested the Mac App Store build or a locally built copy.
- Which security invariant or claim breaks (see "Scope" below).
- Step-by-step reproduction, ideally a minimal script or `agent-secrets` request.
- The impact as you understand it.

**Never include real secrets.** Use throwaway test tokens and test keys when reproducing. We will never ask you for a real API key, passphrase, Keychain item, or `.p8` file.

## What to expect

| Stage | Target |
| --- | --- |
| Acknowledgement | Within 3 business days |
| Initial assessment and severity | Within 10 business days |
| Fix for critical/high severity | As fast as possible, normally within 30 days |
| Public disclosure | Coordinated with you, at the latest 90 days after the report unless we agree otherwise |

We will keep you updated, credit you in the release notes and the published advisory unless you ask to stay anonymous, and tell you before anything is made public.

## Supported versions

| Version | Supported |
| --- | --- |
| Latest Mac App Store release | Yes |
| `main` branch | Yes |
| Older releases | No. Update to the latest release. |

## Scope

### In scope

Anything that breaks one of SecretStore's security invariants, for example:

- An agent, CLI invocation, or same-user process obtaining a raw secret value, secure-file contents, derived credential (such as a signed JWT), or authentication header.
- Forging or spoofing agent identity: bypassing server-side peer authentication, connecting to the IPC endpoint without the signed CLI, or getting a saved rule to match a different agent.
- Getting an exact rule to match a request it should not: different method, host, path, query, body hash, auth type, or token version.
- Bypassing the approval prompt, the lock state, pause controls, or rule revocation, including while a request is in flight.
- Redaction misses: a secret reaching agent output, errors, receipts, or diagnostics exports in any form (raw, bearer, percent-encoded, JSON-escaped, Base64, or header-like).
- Agent-supplied headers overriding broker-owned authentication headers, cross-host redirects, or requests escaping the profile's host.
- A brokered attempt that completes without writing a receipt, or a receipt that stores secret material.
- Secrets written anywhere other than the Keychain or the encrypted secure-file store (SQLite, logs, temporary files, crash output).
- A CLI command or IPC method that exposes, exports, or injects secrets.

### Out of scope

These are outside SecretStore's threat model (see the security model documentation):

- Attacks that require root, kernel compromise, or disabling System Integrity Protection.
- Physical access to an already-unlocked macOS account.
- A maliciously modified SecretStore binary that the user chooses to run.
- An agent misusing a request the user explicitly approved. SecretStore limits what is approved; it does not judge whether an approved API call is wise.
- The user copying a secret out of the app and leaking it themselves.
- Vulnerabilities in third-party APIs that SecretStore calls on your behalf.
- Denial of service by a same-user process (for example, terminating the app).
- Issues that only affect self-built copies signed with modified entitlements or with signature checks disabled.
- Reports from automated scanners without a demonstrated impact.

## Safe harbor

We will not pursue legal action against good-faith research that:

- tests only on your own Mac and your own accounts, with test credentials;
- does not access, modify, or destroy other people's data;
- gives us reasonable time to fix the issue before disclosure; and
- stays within the scope above.

If you are unsure whether something is in scope, report it anyway.
