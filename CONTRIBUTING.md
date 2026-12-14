# Contributing

Thanks for your interest in SecretStore.

## Issues are welcome

Bug reports, documentation fixes and feature requests are welcome as [GitHub issues](https://github.com/studioparkar/SecretStore/issues/new/choose). Use the issue forms; they ask for the details we need.

## Pull requests are not accepted for now

Please don't open pull requests. They will be closed without review. There are two reasons:

- **Licensing.** The repository is under FSL-1.1-ALv2, which converts each release to Apache-2.0 after two years, and the CLI and agent skill are under MIT. Accepting outside code would mean securing rights to ship it under all of those terms.
- **Provenance.** The signed Mac App Store build is built from this code and sold by Studio Parkar. For now we want every line in that build to come from us, so its origin is clear.

If you have a fix, describe it in an issue, with a patch or snippet inline if that helps. We may write our own change based on it.

## Filing a good issue

- Search the existing issues first.
- Give the SecretStore version and build from **Settings → Runtime Info**, your macOS version, and whether you use the Mac App Store build or a copy you built yourself (see [BUILDING.md](BUILDING.md)).
- List the exact steps, what you expected and what happened instead.
- For CLI problems, include the command you ran and the JSON output, with any sensitive values replaced. The `error_code` field is the most useful part.
- Keep one problem per issue.

## Never paste secrets

Do not put API tokens, passphrases, `.p8` or other private keys, Keychain items, `Authorization` headers or unredacted responses in an issue, comment or screenshot. Use throwaway test credentials when you reproduce a problem. We will never ask you for a real secret.

If you paste a secret by mistake, revoke it with the provider right away. Editing or deleting the comment does not remove it from everyone who already saw it.

## Security reports

Do not report vulnerabilities in public issues. Use GitHub's [private vulnerability reporting](https://github.com/studioparkar/SecretStore/security/advisories/new) as described in [SECURITY.md](SECURITY.md).
