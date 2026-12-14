import AgentSecretsCore
import Foundation

/// App-facing vault mutation module.
///
/// AppModel keeps UI route, selection, sheets, filters, and error projection.
/// This module is the mutation seam for Keychain, metadata, secure file vault,
/// HTTPS user tests, rule revocation, settings, diagnostics, CLI install,
/// and receipt persistence sequencing.
struct VaultActionSnapshot: Sendable, Equatable {
  var profiles: [SecretProfile]
  var secureFiles: [SecureFileRecord]
  var rules: [AccessRule]
  var secureFileRules: [SecureFileOperationRule]
  var receipts: [Receipt]
}

struct SecretProfileMutationDraft: Sendable, Equatable {
  var id: String?
  var serviceType: ServiceType
  var displayName: String
  var baseURL: String
  var authType: AuthType
  var authHeaderName: String
  var tokenReplacement: String
}

struct SecretProfileMutationResult: Sendable, Equatable {
  var snapshot: VaultActionSnapshot
  var selectedProfileID: String?
}

struct ProfileTestOutcome: Sendable, Equatable {
  var statusCode: Int?
  var ok: Bool
  var message: String
}

enum SecretProfileSaveResult: Sendable, Equatable {
  case saved(SecretProfileMutationResult)
  case validationFailed(String)
}

struct SecureFileMutationResult: Sendable, Equatable {
  var snapshot: VaultActionSnapshot
  var selectedSecureFileID: String?
}

struct VaultSettingsMutationDraft: Sendable, Equatable {
  var lockTimeoutMinutes: Int
  var allowProfileDiscoveryWhileLocked: Bool
  var notifyOnLockedVaultAttempt: Bool
  var notifyOnRotationOverdue: Bool
  var receiptRetentionDays: Int
  var receiptMaxRows: Int
}

struct GlobalAccessMutationResult: Sendable, Equatable {
  var snapshot: VaultActionSnapshot
  var isPaused: Bool
}

#if !APP_STORE
  struct CLIInstallMutationResult: Sendable, Equatable {
    var snapshot: VaultActionSnapshot?
    var message: String
    var auditMessage: String?
    var managedCLIURL: URL?
    var repairRecommended: Bool
    var installedOrUpdated: Bool
  }

  struct SkillInstallMutationResult: Sendable, Equatable {
    var snapshot: VaultActionSnapshot
    var message: String
    var installedSkillURL: URL?
  }
#endif

struct DiagnosticsExportMutationResult: Sendable, Equatable {
  var snapshot: VaultActionSnapshot
  var errorMessage: String?
}

struct VaultActionValidationError: LocalizedError, Sendable, Equatable {
  var message: String

  var errorDescription: String? { message }
}

struct VaultActions: Sendable {
  private let metadata: MetadataStore
  private let profileSecrets: any ProfileSecretCustody
  private let custodyMutations: SecretCustodyMutations
  private let httpClient: HTTPBrokerClient
  private let receiptAudit: ReceiptAudit

  private let keychainResetter: any AgentSecretsKeychainResetting
  init(
    metadata: MetadataStore, secureFileVault: SecureFileVault, httpClient: HTTPBrokerClient,
    profileSecrets: any ProfileSecretCustody = DefaultProfileSecretCustody.shared,
    keychainResetter: any AgentSecretsKeychainResetting = KeychainStore.shared
  ) {
    self.metadata = metadata
    self.profileSecrets = profileSecrets
    self.keychainResetter = keychainResetter
    self.httpClient = httpClient
    let audit = ReceiptAudit(writer: metadata)
    self.receiptAudit = audit
    self.custodyMutations = SecretCustodyMutations(
      profileMetadata: metadata, profileSecrets: profileSecrets, receiptAudit: audit,
      secureFileMetadata: metadata, secureFileMaterials: secureFileVault)
  }

  func saveSecretProfile(
    _ draft: SecretProfileMutationDraft, replacingTokenOnly: Bool,
    defaultRotationIntervalDays: Int?, receiptLimit: Int
  ) async throws -> SecretProfileSaveResult {
    let trimmedToken = draft.tokenReplacement.trimmingCharacters(in: .whitespacesAndNewlines)
    if draft.id == nil || !trimmedToken.isEmpty || replacingTokenOnly {
      guard trimmedToken.unicodeScalars.count >= 16 else {
        return .validationFailed(
          "Token must be at least 16 Unicode scalar characters after trimming.")
      }
    }

    let displayName = draft.displayName.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !displayName.isEmpty else {
      return .validationFailed("Display name is required.")
    }

    let serviceType = draft.serviceType
    let baseURL =
      serviceType == .githubAPI
      ? "https://api.github.com" : draft.baseURL.trimmingCharacters(in: .whitespacesAndNewlines)
    guard let components = URLComponents(string: baseURL),
      components.scheme?.lowercased() == "https",
      let host = components.host,
      components.query == nil,
      components.fragment == nil,
      components.user == nil,
      components.password == nil
    else {
      return .validationFailed(
        "Base URL must be HTTPS and must not include credentials, fragments, or query secrets.")
    }

    let authType = serviceType == .githubAPI ? AuthType.bearer : draft.authType
    let headerName =
      authType == .customHeader
      ? draft.authHeaderName.trimmingCharacters(in: .whitespacesAndNewlines) : ""
    if authType == .customHeader {
      guard HTTPValidation.validateHeaderName(headerName),
        !HTTPValidation.isForbiddenHeader(headerName, customAuthHeader: nil)
      else {
        return .validationFailed(
          "Custom header name is invalid or reserved for broker-owned authentication.")
      }
    }

    let now = Date.now
    let selectedID: String
    if let id = draft.id {
      guard var profile = try await metadata.secretProfile(id: id), profile.status != .deleted
      else {
        throw AgentSecretsErrorCode.unknownProfile
      }
      let token = trimmedToken.isEmpty ? nil : Data(trimmedToken.utf8)
      profile.displayName = displayName
      profile.serviceType = serviceType
      profile.baseURL = baseURL
      profile.baseHost = host.lowercased()
      profile.authType = authType
      profile.authHeaderName = authType == .customHeader ? headerName : nil
      profile.updatedAt = now

      if replacingTokenOnly, let token {
        _ = try await custodyMutations.rotateSecretProfileToken(
          profileID: profile.id, newSecret: token, now: now)
      } else {
        _ = try await custodyMutations.editSecretProfile(profile, newSecret: token, now: now)
      }
      selectedID = profile.id
    } else {
      let profile = SecretProfile(
        displayName: displayName,
        serviceType: serviceType,
        baseURL: baseURL,
        baseHost: host.lowercased(),
        authType: authType,
        authHeaderName: authType == .customHeader ? headerName : nil,
        createdAt: now,
        updatedAt: now,
        rotationIntervalDays: defaultRotationIntervalDays,
        lastRotatedAt: now,
        rotationSnoozedUntil: nil
      )
      try await custodyMutations.createSecretProfile(profile, secret: Data(trimmedToken.utf8))
      selectedID = profile.id
    }

    return .saved(
      SecretProfileMutationResult(
        snapshot: try await snapshot(receiptLimit: receiptLimit), selectedProfileID: selectedID))
  }

  func setSecretProfileStatus(_ profile: SecretProfile, status: ProfileStatus, receiptLimit: Int)
    async throws -> SecretProfileMutationResult
  {
    let release = try InFlightRegistry.shared.beginMutation(.profileDisabled, profileID: profile.id)
    defer { release() }
    guard var persisted = try await metadata.secretProfile(id: profile.id),
      persisted.status != .deleted
    else {
      throw AgentSecretsErrorCode.unknownProfile
    }
    persisted.status = status
    persisted.updatedAt = Date.now
    try await metadata.upsertSecretProfile(persisted)
    return SecretProfileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedProfileID: persisted.id)
  }

  func deleteSecretProfile(_ profile: SecretProfile, receiptLimit: Int) async throws
    -> SecretProfileMutationResult
  {
    try await custodyMutations.deleteSecretProfile(profileID: profile.id)
    return SecretProfileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedProfileID: nil)
  }

  func revokeRulesForSecretProfile(
    _ profile: SecretProfile, reason: String = "user_revoked", receiptLimit: Int
  ) async throws -> SecretProfileMutationResult {
    try await custodyMutations.revokeRulesForSecretProfile(profile, reason: reason)
    return SecretProfileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedProfileID: profile.id)
  }

  func revokeAccessRule(_ rule: AccessRule, reason: String = "user_revoked", receiptLimit: Int)
    async throws -> SecretProfileMutationResult
  {
    let profile = try await custodyMutations.revokeAccessRule(rule, reason: reason)
    return SecretProfileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit),
      selectedProfileID: profile?.id ?? rule.secretID)
  }

  func revokeRulesForAgent(
    _ agent: AgentProfile, reason: String = "agent_revoked", receiptLimit: Int
  ) async throws -> VaultActionSnapshot {
    try await custodyMutations.revokeRulesForAgent(agent, reason: reason)
    return try await snapshot(receiptLimit: receiptLimit)
  }

  func testSecretProfile(_ profile: SecretProfile, vaultLocked: Bool, receiptLimit: Int)
    async throws -> (mutation: SecretProfileMutationResult, outcome: ProfileTestOutcome)
  {
    let path = profile.serviceType == .githubAPI ? "/user" : "/"
    var outcome: ProfileTestOutcome
    if vaultLocked {
      try await receiptAudit.recordProfileTest(
        profile: profile, path: path, decision: .blocked, errorCode: .vaultLocked)
      outcome = ProfileTestOutcome(statusCode: nil, ok: false, message: "Vault is locked.")
    } else {
      do {
        let attempt = InFlightRegistry.shared.begin(
          agentFingerprintHash: "", profileID: profile.id, fileID: nil)
        defer { attempt.finish() }
        guard attempt.reason == nil,
          let current = try await metadata.secretProfile(id: profile.id),
          current.status == .active, current.hasSameAuthentication(as: profile)
        else { throw AgentSecretsErrorCode.blockedInFlight }
        let secretData = try await profileSecrets.loadProfileSecret(profileID: profile.id)
        guard attempt.reason == nil else { throw AgentSecretsErrorCode.blockedInFlight }
        guard let secret = String(data: secretData, encoding: .utf8) else {
          throw SecretCustodyError.invalidSecretData
        }
        guard
          let result = await probe(
            attempt: attempt, baseURL: current.baseURL, path: path, authType: current.authType,
            secret: secret, customHeaderName: current.authHeaderName)
        else { throw AgentSecretsErrorCode.blockedInFlight }
        try await receiptAudit.recordProfileTest(
          profile: current, path: path, decision: result.ok ? .allowed : .failed,
          resultStatus: result.statusCode)
        outcome = result
      } catch let code as AgentSecretsErrorCode {
        try await receiptAudit.recordProfileTest(
          profile: profile, path: path, decision: code == .blockedInFlight ? .blocked : .failed,
          errorCode: code)
        outcome = ProfileTestOutcome(statusCode: nil, ok: false, message: code.message)
      } catch {
        try await receiptAudit.recordProfileTest(
          profile: profile, path: path, decision: .failed, errorCode: .internalError)
        outcome = ProfileTestOutcome(statusCode: nil, ok: false, message: "Request failed.")
      }
    }
    return (
      SecretProfileMutationResult(
        snapshot: try await snapshot(receiptLimit: receiptLimit), selectedProfileID: profile.id),
      outcome
    )
  }

  func testDraftSecret(
    baseURL: String, serviceType: ServiceType, authType: AuthType, authHeaderName: String,
    secret: String, vaultLocked: Bool
  ) async -> ProfileTestOutcome {
    let outcome: ProfileTestOutcome
    let errorCode: AgentSecretsErrorCode?
    let decision: Decision
    if vaultLocked {
      errorCode = .vaultLocked
      decision = .blocked
      outcome = ProfileTestOutcome(
        statusCode: nil, ok: false, message: AgentSecretsErrorCode.vaultLocked.message)
    } else if let result = await probe(
      attempt: InFlightRegistry.shared.begin(agentFingerprintHash: "", profileID: nil, fileID: nil),
      baseURL: baseURL, path: serviceType == .githubAPI ? "/user" : "/", authType: authType,
      secret: secret, customHeaderName: authHeaderName.isEmpty ? nil : authHeaderName)
    {
      outcome = result
      decision = result.ok ? .allowed : .failed
      errorCode = result.statusCode == nil ? .networkError : nil
    } else {
      errorCode = .blockedInFlight
      decision = .blocked
      outcome = ProfileTestOutcome(
        statusCode: nil, ok: false, message: AgentSecretsErrorCode.blockedInFlight.message)
    }
    do {
      try await receiptAudit.recordSystemEvent(
        decision: decision, errorCode: errorCode, source: .userTest,
        purpose: "Tested draft credential")
      return outcome
    } catch {
      return ProfileTestOutcome(
        statusCode: nil, ok: false, message: AgentSecretsErrorCode.internalError.message)
    }
  }

  private func probe(
    attempt: InFlightRegistry.Attempt, baseURL: String, path: String, authType: AuthType,
    secret: String, customHeaderName: String?
  ) async -> ProfileTestOutcome? {
    let task = Task<ProfileTestOutcome?, Never> {
      guard !Task.isCancelled, attempt.reason == nil else { return nil }
      let (statusCode, message) = await httpClient.probe(
        baseURL: baseURL, path: path, authType: authType,
        secret: secret, customHeaderName: customHeaderName)
      let ok = statusCode.map { (200..<300).contains($0) } ?? false
      return ProfileTestOutcome(statusCode: statusCode, ok: ok, message: message)
    }
    attempt.onCancel { task.cancel() }
    let result = await withTaskCancellationHandler {
      await task.value
    } onCancel: {
      task.cancel()
    }
    return attempt.finish() == nil ? result : nil
  }

  func importSecureFile(
    from sourceURL: URL, displayName: String, materialType: SecretMaterialType,
    metadata fileMetadata: [String: String], defaultRotationIntervalDays: Int?, receiptLimit: Int
  ) async throws -> SecureFileMutationResult {
    let trimmedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmedName.isEmpty else {
      throw VaultActionValidationError(message: "Display name is required.")
    }
    let file = try await custodyMutations.importSecureFile(
      from: sourceURL, displayName: trimmedName, materialType: materialType, metadata: fileMetadata,
      rotationIntervalDays: defaultRotationIntervalDays)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: file.id)
  }

  func replaceSecureFile(
    _ file: SecureFileRecord, from sourceURL: URL, metadata fileMetadata: [String: String],
    receiptLimit: Int
  ) async throws -> SecureFileMutationResult {
    let updated = try await custodyMutations.replaceSecureFile(
      file, from: sourceURL, metadata: fileMetadata)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: updated.id)
  }

  func importSecureFile(
    data: Data, displayName: String, materialType: SecretMaterialType,
    metadata fileMetadata: [String: String], defaultRotationIntervalDays: Int?, receiptLimit: Int
  ) async throws -> SecureFileMutationResult {
    let trimmedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmedName.isEmpty else {
      throw VaultActionValidationError(message: "Display name is required.")
    }
    let file = try await custodyMutations.importSecureFile(
      plaintext: data, displayName: trimmedName, materialType: materialType, metadata: fileMetadata,
      rotationIntervalDays: defaultRotationIntervalDays)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: file.id)
  }

  func replaceSecureFile(
    _ file: SecureFileRecord, data: Data, metadata fileMetadata: [String: String], receiptLimit: Int
  ) async throws -> SecureFileMutationResult {
    let updated = try await custodyMutations.replaceSecureFile(
      file, plaintext: data, metadata: fileMetadata)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: updated.id)
  }

  func updateSecureFile(
    _ file: SecureFileRecord, displayName: String, metadata fileMetadata: [String: String],
    receiptLimit: Int
  ) async throws -> SecureFileMutationResult {
    let updated = try await custodyMutations.updateSecureFileMetadata(
      fileID: file.id, displayName: displayName, metadata: fileMetadata)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: updated.id)
  }

  func setSecureFileStatus(_ file: SecureFileRecord, status: ProfileStatus, receiptLimit: Int)
    async throws -> SecureFileMutationResult
  {
    let release = try InFlightRegistry.shared.beginMutation(.secureFileDisabled, fileID: file.id)
    defer { release() }
    guard var persisted = try await metadata.secureFile(id: file.id), persisted.status != .deleted
    else {
      throw AgentSecretsErrorCode.unknownSecureFile
    }
    persisted.status = status
    persisted.updatedAt = Date.now
    try await metadata.upsertSecureFile(persisted)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: persisted.id)
  }

  func deleteSecureFile(_ file: SecureFileRecord, receiptLimit: Int) async throws
    -> SecureFileMutationResult
  {
    try await custodyMutations.deleteSecureFile(file)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: nil)
  }

  func removeLegacyDemoSecureFiles(from files: [SecureFileRecord], receiptLimit: Int) async throws
    -> SecureFileMutationResult
  {
    let demoFiles = files.filter(Self.isLegacyDemoSecureFile)
    for file in demoFiles {
      try await custodyMutations.deleteSecureFile(file, purpose: "Removed legacy demo secure file")
    }
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: nil)
  }

  func updateProfileRotationReminder(
    _ profile: SecretProfile, intervalDays: Int?, snoozedUntil: Date?, receiptLimit: Int
  ) async throws -> SecretProfileMutationResult {
    let updated = try await metadata.updateProfileRotationReminder(
      profileID: profile.id, intervalDays: intervalDays, snoozedUntil: snoozedUntil)
    return SecretProfileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedProfileID: updated.id)
  }

  func updateSecureFileRotationReminder(
    _ file: SecureFileRecord, intervalDays: Int?, snoozedUntil: Date?, receiptLimit: Int
  ) async throws -> SecureFileMutationResult {
    let updated = try await metadata.updateSecureFileRotationReminder(
      fileID: file.id, intervalDays: intervalDays, snoozedUntil: snoozedUntil)
    return SecureFileMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), selectedSecureFileID: updated.id)
  }

  func persistSettings(_ draft: VaultSettingsMutationDraft) async throws -> VaultActionSnapshot {
    guard [5, 10, 30, 60].contains(draft.lockTimeoutMinutes),
      [30, 90, 180, 365].contains(draft.receiptRetentionDays),
      [1_000, 10_000, 50_000].contains(draft.receiptMaxRows)
    else {
      throw AgentSecretsErrorCode.invalidRequest
    }

    try await metadata.setSetting(
      key: "lock_timeout_minutes", value: String(draft.lockTimeoutMinutes))
    try await metadata.setSetting(
      key: "allow_profile_discovery_while_locked",
      value: draft.allowProfileDiscoveryWhileLocked ? "true" : "false")
    try await metadata.setSetting(
      key: "notify_on_locked_vault_attempt",
      value: draft.notifyOnLockedVaultAttempt ? "true" : "false")
    try await metadata.setSetting(
      key: "notify_on_rotation_overdue",
      value: draft.notifyOnRotationOverdue ? "true" : "false")
    try await metadata.setSetting(
      key: "receipt_retention_days", value: String(draft.receiptRetentionDays))
    try await metadata.setSetting(key: "receipt_max_rows", value: String(draft.receiptMaxRows))
    return try await snapshot(receiptLimit: draft.receiptMaxRows)
  }

  func persistDefaultRotationIntervalDays(_ intervalDays: Int?, receiptLimit: Int) async throws
    -> VaultActionSnapshot
  {
    guard RotationReminderPolicy.isAllowedIntervalDays(intervalDays) else {
      throw AgentSecretsErrorCode.invalidRequest
    }
    try await metadata.setSetting(
      key: "default_rotation_interval_days",
      value: RotationReminderPolicy.storedSettingValue(for: intervalDays))
    return try await snapshot(receiptLimit: receiptLimit)
  }

  func setGlobalAgentAccessPaused(_ paused: Bool, receiptLimit: Int) async throws
    -> GlobalAccessMutationResult
  {
    try await metadata.setSetting(key: "global_paused", value: paused ? "true" : "false")
    if paused {
      try await receiptAudit.recordSystemEvent(decision: .blocked, errorCode: .paused)
    }
    return GlobalAccessMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), isPaused: paused)
  }

  #if !APP_STORE
    func installCLI(
      fromBundledCandidates candidates: [URL], repair: Bool, receiptLimit: Int
    ) async throws
      -> CLIInstallMutationResult
    {
      let bundledURL = candidates.first { FileManager.default.fileExists(atPath: $0.path) }
      let message: String
      let managedURL: URL?
      let decision: Decision
      let errorCode: AgentSecretsErrorCode?
      let repairRecommended: Bool
      var installedOrUpdated = false

      if let bundledURL {
        do {
          let result = try CLIInstaller().installBundledCLI(from: bundledURL, repair: repair)
          message = result.message
          managedURL = result.managedURL
          decision = .allowed
          errorCode = nil
          repairRecommended = false
          installedOrUpdated = result.installedOrUpdated
        } catch let error as CLIInstallError {
          message = error.description
          managedURL = nil
          decision = .failed
          errorCode = .internalError
          repairRecommended = error.repairRecommended
        } catch {
          message = "Managed CLI install failed: \(error.localizedDescription)"
          managedURL = nil
          decision = .failed
          errorCode = .internalError
          repairRecommended = false
        }
      } else {
        let firstCandidate = candidates.first ?? URL(fileURLWithPath: "agent-secrets")
        message = CLIInstallError.bundledCLIMissing(firstCandidate).description
        managedURL = nil
        decision = .failed
        errorCode = .internalError
        repairRecommended = false
      }

      var auditFailures: [String] = []
      do {
        try await receiptAudit.recordSystemEvent(decision: decision, errorCode: errorCode)
      } catch {
        auditFailures.append(
          "Could not record the CLI install receipt: \(error.localizedDescription)")
      }

      let refreshedSnapshot: VaultActionSnapshot?
      do {
        refreshedSnapshot = try await snapshot(receiptLimit: receiptLimit)
      } catch {
        refreshedSnapshot = nil
        auditFailures.append("Could not refresh vault data: \(error.localizedDescription)")
      }

      return CLIInstallMutationResult(
        snapshot: refreshedSnapshot, message: message,
        auditMessage: auditFailures.isEmpty ? nil : auditFailures.joined(separator: " "),
        managedCLIURL: managedURL, repairRecommended: repairRecommended,
        installedOrUpdated: installedOrUpdated)
    }

    func installAgentSkill(
      fromBundledCandidates candidates: [URL], to target: AgentSkillInstallTarget, receiptLimit: Int
    ) async throws -> SkillInstallMutationResult {
      let bundledURL = candidates.first { FileManager.default.fileExists(atPath: $0.path) }
      let message: String
      let installedURL: URL?
      let decision: Decision
      let errorCode: AgentSecretsErrorCode?

      if let bundledURL {
        do {
          let result = try AgentSkillInstaller().installBundledSkill(from: bundledURL, to: target)
          message = result.message
          installedURL = result.installedURL
          decision = .allowed
          errorCode = nil
        } catch let error as AgentSkillInstallError {
          message = error.description
          installedURL = nil
          decision = .failed
          errorCode = .internalError
        } catch {
          message = "Agent skill install failed: \(error.localizedDescription)"
          installedURL = nil
          decision = .failed
          errorCode = .internalError
        }
      } else {
        let firstCandidate =
          candidates.first ?? URL(fileURLWithPath: "skills/agent-secrets/SKILL.md")
        message = AgentSkillInstallError.bundledSkillMissing(firstCandidate).description
        installedURL = nil
        decision = .failed
        errorCode = .internalError
      }

      try await receiptAudit.recordSystemEvent(
        decision: decision,
        errorCode: errorCode,
        purpose: "Installed SecretStore agent skill",
        displayName: "\(target.displayName) skill install"
      )
      return SkillInstallMutationResult(
        snapshot: try await snapshot(receiptLimit: receiptLimit), message: message,
        installedSkillURL: installedURL)
    }
  #endif

  func deleteAllKeychainItemsForDestructiveUserReset() async throws {
    try await keychainResetter.deleteAllAgentSecretsItemsForDestructiveUserReset()
  }

  func exportDiagnostics(to url: URL, appVersion: String, receiptLimit: Int) async throws
    -> DiagnosticsExportMutationResult
  {
    do {
      _ = try await DiagnosticsExporter.shared.export(
        to: url, metadataStore: metadata, appVersion: appVersion)
    } catch {
      try await receiptAudit.recordSystemEvent(decision: .failed, errorCode: .internalError)
      return DiagnosticsExportMutationResult(
        snapshot: try await snapshot(receiptLimit: receiptLimit),
        errorMessage: error.localizedDescription)
    }

    try await receiptAudit.recordSystemEvent(
      decision: .allowed, errorCode: nil, purpose: "Exported redacted local diagnostics",
      displayName: "Diagnostics export", redactionStatus: .clean)
    return DiagnosticsExportMutationResult(
      snapshot: try await snapshot(receiptLimit: receiptLimit), errorMessage: nil)
  }

  static func isLegacyDemoSecureFile(_ file: SecureFileRecord) -> Bool {
    switch file.materialType {
    case .appStoreConnectP8:
      return file.displayName == "Demo App Store Connect" && file.metadata["key_id"] == "DEMOASC001"
    case .apnsP8:
      return file.displayName == "Demo APNs Key" && file.metadata["key_id"] == "DEMOAPNS01"
        && file.metadata["team_id"] == "ZS25A3DDRL"
    case .genericPEMPrivateKey:
      return file.displayName == "Demo Generic PEM"
    case .googleServiceAccountJSON:
      return false
    }
  }

  private func snapshot(receiptLimit: Int) async throws -> VaultActionSnapshot {
    VaultActionSnapshot(
      profiles: try await metadata.listSecretProfiles(includeDeleted: false),
      secureFiles: try await metadata.listSecureFiles(includeDeleted: false),
      rules: try await metadata.listAccessRules(includeRevoked: true),
      secureFileRules: try await metadata.listOperationRules(includeRevoked: true),
      receipts: try await metadata.listReceipts(limit: receiptLimit)
    )
  }

}
