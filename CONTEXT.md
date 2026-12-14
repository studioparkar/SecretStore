# SecretStore Context

SecretStore is a local macOS credential firewall. It keeps raw secret material in app custody while agents request approved, brokered use of that material.

Public name: **SecretStore**. The CLI command and agent skill are named `agent-secrets`. `AgentSecrets*` appears only in internal identifiers (modules, bundle/group IDs, Keychain access group, Application Support path), which stay unchanged so existing vaults keep working.
_Avoid_: "Agent Secrets", "Agent Secrets Manager", "AgentSecrets" in any user-facing text

## Language

**Brokered attempt**:
A single secret-backed action initiated by an agent and mediated by SecretStore. A brokered attempt may be an HTTPS profile call or a secure file operation, and it always produces an allow, deny, block, or failure decision plus a receipt.
_Avoid_: Request, call, operation when talking about the shared security flow.

**Secret profile**:
A user-created API credential profile. It contains non-secret metadata in SQLite and one secret value in Keychain.
_Avoid_: Account, integration, credential row

**Secure file**:
Sensitive credential file material imported into app custody and stored as an encrypted blob with its key in Keychain. Agents can reference a secure file only through approved secure file operations.
_Avoid_: Shared file, export file, mounted secret

**Agent profile**:
The server-derived invoking process identity that a brokered attempt is attributed to. Display names are labels only; saved rules bind to the fingerprint hash.
_Avoid_: Client identity, caller-supplied identity

**Exact rule**:
A saved rule that permits only the same agent fingerprint, target, method or operation, host/path facts, body or input hash, auth or material version, and scope. Exact rules do not generalize beyond the recorded facts.
_Avoid_: Allowlist, broad permission, policy rule

**Receipt**:
A local audit record of an attempted secret-backed action. Receipts store traceability facts, not raw secrets, full request bodies, full response bodies, or hidden authentication material.
_Avoid_: Log entry, transcript, response archive

**Locked state**:
The vault sealed behind re-authentication: secret material is unreachable until the user re-proves identity with the passphrase or Touch ID. Entered on launch, idle timeout, manual lock, macOS session lock, and system sleep.
_Avoid_: Privacy cover / screen blur (a screen that hides the display but dismisses without re-auth — a distinct concept SecretStore does not currently have)

## Flagged ambiguities

**Call vs operation**:
Use **HTTPS profile call** when the target is a secret profile and HTTP request. Use **secure file operation** when the target is a secure file. Use **brokered attempt** when discussing the shared validation, approval, execution, redaction, and receipt flow across both.

## Example dialogue

Dev: "Should the approval prompt logic live in the HTTPS profile call path or the secure file operation path?"

Domain expert: "Neither as the primary home. Approval is part of a brokered attempt. The target-specific modules provide the facts for the prompt, but the brokered attempt owns the decision flow."

Dev: "Does a user test request count as a brokered attempt?"

Domain expert: "No. It uses a secret profile, but it is initiated by the user inside the app. A brokered attempt is initiated by an agent and must be attributed to an agent profile."
