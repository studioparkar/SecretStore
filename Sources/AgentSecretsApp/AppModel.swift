import AgentSecretsCore
import AppKit
import Foundation
import SwiftUI

@MainActor
final class AppModel: ObservableObject, @unchecked Sendable {
  // AppModel owns SwiftUI-facing route, selection, filter, sheet, onboarding, and lock presentation state.
  // It delegates vault projections and background lock observation mechanics to focused helpers.
  enum Route: Hashable {
    case vault
    case secureFiles
    case receipts
    case agents
    case settings
  }

  enum Sheet: Identifiable {
    case newSecret
    case editSecret(String)
    case replaceToken(String)

    var id: String {
      switch self {
      case .newSecret: "newSecret"
      case .editSecret(let id): "editSecret:\(id)"
      case .replaceToken(let id): "replaceToken:\(id)"
      }
    }
  }
  enum OnboardingStep: Int, CaseIterable, Identifiable {
    case welcome
    case installCLI
    case addFirstSecret
    case secureVault

    var id: Int { rawValue }

    var title: String {
      switch self {
      case .welcome: "Welcome"
      #if APP_STORE
        case .installCLI: "Use the built-in CLI"
      #else
        case .installCLI: "Install the CLI"
      #endif
      case .addFirstSecret: "Add your first secret"
      case .secureVault: "Secure the vault"
      }
    }

    var subtitle: String {
      switch self {
      case .welcome:
        "SecretStore keeps API credentials local, brokers approved HTTPS requests, and returns redacted responses to agents."
      case .installCLI:
        #if APP_STORE
          "Point your local agent to the signed agent-secrets command inside SecretStore. No separate installation is needed."
        #else
          "Install the signed agent-secrets helper so local agents can discover profiles and request brokered API calls."
        #endif
      case .addFirstSecret:
        "Create a GitHub or generic API profile. Tokens stay in Keychain; agents never receive the raw secret."
      case .secureVault:
        "Review lock behavior, optionally enable Touch ID, and confirm how approvals and receipts work."
      }
    }
  }

  /// Outcome of the managed CLI install flow. The detail text stays in `cliInstallMessage`.
  enum CLIInstallStatus: Equatable {
    case notInstalled
    case installed
    case upToDate
    case repaired
    case repairNeeded
    case failed
    case appStoreBundled
  }

  /// Outcome of the agent skill install flow. The detail text stays in `skillInstallMessage`.
  enum AgentSkillInstallStatus: Equatable {
    /// Not installed or checked this session; the sandboxed app can't inspect agent skill folders.
    case unknown
    case installed
    case failed
    case bundledSkillMissing
  }

  struct RuntimeState: Equatable {
    var appSupportURL: URL?
    var databaseURL: URL?
    var socketURL: URL?
    #if !APP_STORE
      var managedCLIURL: URL?
    #endif
    var launchError: String?
  }

  struct SecretDraft: Equatable {
    var id: String?
    var serviceType: ServiceType = .githubAPI
    var displayName = ""
    var baseURL = "https://api.github.com"
    var authType: AuthType = .bearer
    var authHeaderName = ""
    var tokenReplacement = ""
    var validationMessage: String?

    var isEditing: Bool { id != nil }
  }

  struct Settings: Equatable {
    var lockTimeoutMinutes = 10
    var touchIDEnabled = false
    var touchIDAvailable = false
    var allowProfileDiscoveryWhileLocked = false
    var notifyOnLockedVaultAttempt = true
    var notifyOnRotationOverdue = true
    var receiptRetentionDays = 90
    var receiptMaxRows = 10_000
    var defaultRotationIntervalDays: Int? = RotationReminderPolicy.defaultIntervalDays
  }

  @Published var isLocked = true
  @Published var isPaused = false
  @Published var passphrase = ""
  @Published var unlockError: String?
  @Published var requiresPassphraseSetup = false
  @Published var route: Route = .vault
  @Published var selection: SecretProfile.ID?
  @Published var secureFileSelection: SecureFileRecord.ID?
  @Published var presentedSheet: Sheet?
  @Published var pendingApproval: ApprovalPrompt?
  @Published var approvalPromptShownAt: Date?
  @Published var settings = Settings()
  @Published var runtime = RuntimeState()
  @Published var searchText = "" {
    didSet { refreshVaultProjection() }
  }
  @Published var secureFileFilter = "" {
    didSet { refreshVaultProjection() }
  }
  @Published var receiptFilter = "" {
    didSet { refreshVaultProjection() }
  }
  #if !APP_STORE
    @Published var cliInstallMessage: String?
    @Published private(set) var cliStatus: CLIInstallStatus = .notInstalled
    @Published var skillInstallMessage: String?
    @Published private(set) var skillStatus: AgentSkillInstallStatus = .unknown

    var isCLIRepairRecommended: Bool { cliStatus == .repairNeeded }
  #endif
  @Published var agentFilter = "" {
    didSet { refreshVaultProjection() }
  }
  @Published private(set) var profiles: [SecretProfile] = [] {
    didSet { refreshVaultProjection() }
  }
  @Published private(set) var secureFiles: [SecureFileRecord] = [] {
    didSet { refreshVaultProjection() }
  }
  @Published private(set) var agents: [AgentProfile] = [] {
    didSet { refreshVaultProjection() }
  }
  @Published private(set) var rules: [AccessRule] = [] {
    didSet { refreshVaultProjection() }
  }
  @Published private(set) var secureFileRules: [SecureFileOperationRule] = [] {
    didSet { refreshVaultProjection() }
  }
  @Published private(set) var receipts: [Receipt] = [] {
    didSet { refreshVaultProjection() }
  }
  @Published private(set) var filteredReceipts: [Receipt] = []
  @Published private(set) var activeRuleCountsByProfileID: [String: Int] = [:]
  @Published private(set) var activeRuleCountsByAgentID: [String: Int] = [:]
  @Published private(set) var activeRuleCountsBySecureFileID: [String: Int] = [:]
  @Published private(set) var filteredReceiptsByProfileID: [String: [Receipt]] = [:]
  @Published private(set) var filteredReceiptsBySecureFileID: [String: [Receipt]] = [:]
  @Published var isOnboardingPresented = false
  @Published var onboardingStep: OnboardingStep = .welcome

  private let appLock: AppLock
  private let appLockObservation: AppLockObservation
  private var touchIDUnlockInFlight = false
  private let vaultProjection = VaultProjection()
  private var vaultProjectionSnapshot = VaultProjection.Snapshot()
  private var metadata: MetadataStore?
  private let httpClient = HTTPBrokerClient()
  private let approvalPromptQueue = ApprovalPromptQueue()
  private let lockedVaultAttemptNotifier = LockedVaultAttemptNotifier()
  private let rotationOverdueNotifier = RotationOverdueNotifier()
  private var vaultActions: VaultActions?
  private var ipcServer: IPCServer?
  private var retentionPurgeTask: Task<Void, Never>?
  private var rotationNotificationTask: Task<Void, Never>?
  @Published var touchIDEnablePromptPresented = false
  @Published var touchIDPassphrase = ""
  @Published var touchIDError: String?

  init(appLock: AppLock = .shared) {
    self.appLock = appLock
    self.appLockObservation = AppLockObservation(appLock: appLock)
  }

  var filteredProfiles: [SecretProfile] {
    vaultProjectionSnapshot.filteredProfiles
  }

  var selectedProfile: SecretProfile? {
    guard let selection else { return filteredProfiles.first }
    return profiles.first { $0.id == selection }
  }

  var filteredSecureFiles: [SecureFileRecord] {
    vaultProjectionSnapshot.filteredSecureFiles
  }

  var selectedSecureFile: SecureFileRecord? {
    guard let secureFileSelection else { return filteredSecureFiles.first }
    return secureFiles.first { $0.id == secureFileSelection }
  }

  var legacyDemoSecureFiles: [SecureFileRecord] {
    secureFiles.filter(VaultActions.isLegacyDemoSecureFile)
  }

  var rotationWarningDays: Int { RotationReminderPolicy.warningWindowDays }
  var rotationSnoozeDays: Int { RotationReminderPolicy.snoozeDays }

  var profileRotationSummary: RotationSummary {
    vaultProjectionSnapshot.profileRotationSummary
  }

  var secureFileRotationSummary: RotationSummary {
    vaultProjectionSnapshot.secureFileRotationSummary
  }

  func rotationState(for profile: SecretProfile, now: Date = .now) -> RotationReminderState {
    vaultProjection.rotationState(for: profile, now: now)
  }

  func rotationState(for file: SecureFileRecord, now: Date = .now) -> RotationReminderState {
    vaultProjection.rotationState(for: file, now: now)
  }

  func filteredReceipts(forProfileID id: String) -> [Receipt] {
    filteredReceiptsByProfileID[id] ?? []
  }

  func filteredReceipts(forSecureFileID id: String) -> [Receipt] {
    filteredReceiptsBySecureFileID[id] ?? []
  }

  var filteredAgents: [AgentProfile] {
    vaultProjectionSnapshot.filteredAgents
  }

  func launch() async {
    guard ipcServer == nil else { return }

    do {
      try migrateAppSupportIfNeeded()
      try AgentSecretsPaths.ensureAppSupport()
      let support = try AgentSecretsPaths.appSupportDirectory()
      let database = try AgentSecretsPaths.databaseURL()
      let store = try MetadataStore(url: database)
      metadata = store
      try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: database.path)
      let isConfigured = try await appLock.isConfigured()
      if !isConfigured {
        // A missing verifier does not turn an existing vault into a first-run setup.
        guard try await store.setting(key: "onboarding_completed") == nil,
          try await store.listSecretProfiles(includeDeleted: true).isEmpty,
          try await store.listSecureFiles(includeDeleted: true).isEmpty
        else { throw AppLockError.passphraseNotConfigured }
      }

      let fileVault = try SecureFileVault(metadata: store, keychain: .shared)
      vaultActions = VaultActions(
        metadata: store, secureFileVault: fileVault, httpClient: httpClient)
      await lockedVaultAttemptNotifier.configure(openVaultHandler: { [weak self] in
        await MainActor.run {
          self?.openVault()
        }
      })
      let runtimeBridge = AppRuntime(
        metadata: store, appLock: appLock, secureFileVault: fileVault,
        approvalHandler: { [weak self] request in
          guard let self else { throw AgentSecretsErrorCode.approvalDenied }
          return try await self.requestApproval(request)
        },
        secureFileApprovalHandler: { [weak self] request in
          guard let self else { throw AgentSecretsErrorCode.approvalDenied }
          return try await self.requestSecureFileApproval(request)
        })
      let exactRules = ExactRules(persistence: store)
      let broker = LocalBroker(
        vaultState: runtimeBridge, profiles: runtimeBridge, secureFiles: runtimeBridge,
        agents: runtimeBridge, exactRules: exactRules, approvals: runtimeBridge,
        secureFileApprovals: runtimeBridge, secrets: runtimeBridge,
        secureFileMaterials: runtimeBridge, receipts: runtimeBridge, inFlight: runtimeBridge,
        secureFileInFlight: runtimeBridge, httpClient: httpClient,
        lockedVaultAttemptHandler: { [weak self, lockedVaultAttemptNotifier] attempt in
          let shouldNotify = await MainActor.run {
            self?.settings.notifyOnLockedVaultAttempt ?? true
          }
          guard shouldNotify else { return }
          await lockedVaultAttemptNotifier.notify(attempt)
        })
      let server = try IPCServer(peerPolicy: cliPeerPolicy(), broker: broker)
      try server.start()
      ipcServer = server

      profiles = try await store.listSecretProfiles(includeDeleted: false)
      secureFiles = try await store.listSecureFiles(includeDeleted: false)
      agents = try await store.listAgentProfiles()
      rules = try await store.listAccessRules(includeRevoked: true)
      secureFileRules = try await store.listOperationRules(includeRevoked: true)
      let lockTimeoutMinutes =
        Int((try await store.setting(key: "lock_timeout_minutes")) ?? "")
        ?? settings.lockTimeoutMinutes
      let retentionDays =
        Int((try await store.setting(key: "receipt_retention_days")) ?? "")
        ?? settings.receiptRetentionDays
      let maxRows =
        Int((try await store.setting(key: "receipt_max_rows")) ?? "") ?? settings.receiptMaxRows
      let defaultRotationIntervalDays = RotationReminderPolicy.defaultIntervalDays(
        fromStoredValue: try await store.setting(key: "default_rotation_interval_days"))
      settings.lockTimeoutMinutes = lockTimeoutMinutes
      settings.receiptRetentionDays = retentionDays
      settings.receiptMaxRows = maxRows
      settings.defaultRotationIntervalDays = defaultRotationIntervalDays
      await appLock.setIdleTimeout(minutes: lockTimeoutMinutes)
      try await store.purgeReceipts(retentionDays: retentionDays, maxRows: maxRows)
      receipts = try await store.listReceipts(limit: settings.receiptMaxRows)
      settings.allowProfileDiscoveryWhileLocked =
        (try await store.setting(key: "allow_profile_discovery_while_locked")) == "true"
      settings.notifyOnLockedVaultAttempt =
        ((try await store.setting(key: "notify_on_locked_vault_attempt")) ?? "true") != "false"
      settings.notifyOnRotationOverdue =
        ((try await store.setting(key: "notify_on_rotation_overdue")) ?? "true") != "false"
      isPaused = (try await store.setting(key: "global_paused")) == "true"
      let lockState = await appLock.state()
      settings.touchIDEnabled = lockState.touchIDEnabled
      settings.touchIDAvailable = await appLock.biometricsAvailable()
      let onboardingCompleted = (try await store.setting(key: "onboarding_completed")) == "true"
      isOnboardingPresented = isConfigured && !onboardingCompleted
      requiresPassphraseSetup = !isConfigured
      isLocked = lockState.isLocked
      var launchedRuntime = RuntimeState(appSupportURL: support, databaseURL: database)
      launchedRuntime.socketURL = try AgentSecretsPaths.socketURL()
      #if !APP_STORE
        launchedRuntime.managedCLIURL = try AgentSecretsPaths.managedCLIURL()
        if let managedCLIURL = launchedRuntime.managedCLIURL,
          FileManager.default.isExecutableFile(atPath: managedCLIURL.path)
        {
          cliStatus = .installed
        }
      #endif
      runtime = launchedRuntime
      seedInitialAgentIfNeeded()
      appLockObservation.start(
        lockVault: { [weak self] in
          guard let self else { return }
          await self.lockVault()
        },
        updateLockState: { [weak self] isLocked in
          self?.isLocked = isLocked
        })
      scheduleRetentionPurge()
      await configureRotationOverdueNotifications(store: store)
      scheduleRotationOverdueChecks()
    } catch AppLockError.passphraseNotConfigured {
      unlockError =
        "The password record for this vault is missing. Restore access to its Keychain before unlocking."
    } catch {
      runtime.launchError = error.localizedDescription
    }
  }

  func unlock() {
    guard ipcServer != nil else { return }
    let trimmed = passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
    guard trimmed.count >= 8 else {
      unlockError = "Enter the vault password. Minimum length is 8 characters."
      return
    }
    Task {
      do {
        let wasConfigured = try await appLock.isConfigured()
        if wasConfigured {
          try await appLock.unlockWithPassphrase(trimmed)
        } else {
          guard requiresPassphraseSetup else { throw AppLockError.passphraseNotConfigured }
          try await appLock.configurePassphrase(trimmed)
        }
        unlockError = nil
        passphrase = ""
        settings.touchIDAvailable = await appLock.biometricsAvailable()
        let lockState = await appLock.state()
        settings.touchIDEnabled = lockState.touchIDEnabled
        requiresPassphraseSetup = false
        let onboardingCompleted =
          (try? await metadata?.setting(key: "onboarding_completed")) == "true"
        isLocked = await appLock.isLocked()
        guard !isLocked else { return }
        if !wasConfigured || !onboardingCompleted {
          onboardingStep = .welcome
          isOnboardingPresented = true
        }
      } catch AppLockError.passphraseNotConfigured {
        unlockError =
          "The password record for this vault is missing. Restore access to its Keychain before unlocking."
      } catch AppLockError.invalidPassphrase {
        unlockError = "Invalid password."
      } catch AppLockError.unlockDelayed(let date) {
        unlockError =
          "Too many failed attempts. Try again after \(date.formatted(date: .omitted, time: .standard))."
      } catch {
        unlockError = displayMessage(for: error)
      }
    }
  }

  func unlockWithTouchID(auto: Bool = false) {
    guard isLocked, !requiresPassphraseSetup, settings.touchIDEnabled,
      settings.touchIDAvailable, !touchIDUnlockInFlight
    else { return }
    touchIDUnlockInFlight = true
    Task {
      defer { touchIDUnlockInFlight = false }
      do {
        try await appLock.unlockWithTouchID()
        unlockError = nil
        passphrase = ""
        // The successful biometric read is the source of truth here.
        // Re-probing Keychain metadata immediately after auth can report
        // false negatives for access-control protected items on macOS.
        settings.touchIDEnabled = true
        settings.touchIDAvailable = await appLock.biometricsAvailable()
        isLocked = await appLock.isLocked()
      } catch AppLockError.touchIDAuthenticationNotCompleted {
        if !auto { unlockError = "Touch ID was canceled." }
      } catch AppLockError.touchIDAuthenticationFailed {
        unlockError = "Touch ID didn’t match. Try again or enter your vault password."
      } catch AppLockError.touchIDPassphraseRequired {
        settings.touchIDEnabled = false
        unlockError = "Enter your vault password before using Touch ID again."
      } catch AppLockError.touchIDNotEnabled {
        settings.touchIDEnabled = false
        unlockError = "Enter your vault password, then re-enable Touch ID in Settings."
      } catch AppLockError.touchIDUnavailable {
        if !auto { unlockError = "Touch ID is unavailable." }
      } catch {
        // An auto-offer the user dismisses must fall back silently to the
        // passphrase field rather than surfacing an error.
        if !auto { unlockError = displayMessage(for: error) }
      }
    }
  }

  func setTouchIDEnabled(_ enabled: Bool) {
    if !enabled {
      Task {
        do {
          try await appLock.disableTouchIDUnlock()
          settings.touchIDEnabled = false
          touchIDError = nil
        } catch {
          touchIDError = error.localizedDescription
        }
      }
      return
    }
    touchIDPassphrase = ""
    touchIDError = nil
    touchIDEnablePromptPresented = true
  }

  func confirmEnableTouchID() {
    let passphrase = touchIDPassphrase.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !passphrase.isEmpty else {
      touchIDError = "Enter your vault password to enable Touch ID."
      return
    }
    Task {
      do {
        try await appLock.enableTouchIDUnlock(passphrase: passphrase)
        settings.touchIDEnabled = true
        settings.touchIDAvailable = await appLock.biometricsAvailable()
        touchIDPassphrase = ""
        touchIDError = nil
        touchIDEnablePromptPresented = false
      } catch AppLockError.touchIDUnavailable {
        touchIDError = "Touch ID is unavailable."
      } catch AppLockError.invalidPassphrase {
        touchIDError = "Invalid password."
      } catch {
        touchIDError = displayMessage(for: error)
      }
    }
  }

  func cancelEnableTouchID() {
    touchIDPassphrase = ""
    touchIDError = nil
    touchIDEnablePromptPresented = false
  }

  func advanceOnboarding() {
    let steps = OnboardingStep.allCases
    guard let index = steps.firstIndex(of: onboardingStep) else { return }
    if index + 1 < steps.count {
      onboardingStep = steps[index + 1]
    } else {
      Task { await completeOnboarding() }
    }
  }

  func goBackOnboarding() {
    let steps = OnboardingStep.allCases
    guard let index = steps.firstIndex(of: onboardingStep), index > 0 else { return }
    onboardingStep = steps[index - 1]
  }

  func skipOnboarding() {
    Task { await completeOnboarding() }
  }
  func replayOnboardingForTesting() {
    onboardingStep = .welcome
    isOnboardingPresented = true
    route = .vault

    Task {
      do {
        try await metadata?.setSetting(key: "onboarding_completed", value: "false")
      } catch {
        runtime.launchError = "Could not reset onboarding: \(error.localizedDescription)"
      }
    }
  }

  func beginFirstSecretFromOnboarding() {
    route = .vault
    beginNewSecret()
  }

  func completeOnboarding() async {
    isOnboardingPresented = false
    route = .vault
    do {
      try await metadata?.setSetting(key: "onboarding_completed", value: "true")
    } catch {
      runtime.launchError = "Could not save onboarding completion: \(error.localizedDescription)"
    }
  }

  private func displayMessage(for error: Error) -> String {
    if let localized = error as? LocalizedError, let description = localized.errorDescription,
      !description.isEmpty
    {
      return description
    }
    return error.localizedDescription
  }

  private func secureFileDisplayMessage(for error: Error, materialType: SecretMaterialType)
    -> String
  {
    if let validation = error as? SecretMaterialValidationError {
      return validation.errorDescription ?? displayMessage(for: error)
    }
    if let code = error as? AgentSecretsErrorCode {
      switch code {
      case .invalidSecretMaterial:
        return SecureFileMaterialCatalog.invalidSecretMaterialMessage(for: materialType)
      default:
        break
      }
    }
    return displayMessage(for: error)
  }

  private func reloadSettingsFromStore() async {
    guard let metadata else { return }
    do {
      let lockTimeoutMinutes =
        Int((try await metadata.setting(key: "lock_timeout_minutes")) ?? "")
        ?? settings.lockTimeoutMinutes
      let retentionDays =
        Int((try await metadata.setting(key: "receipt_retention_days")) ?? "")
        ?? settings.receiptRetentionDays
      let maxRows =
        Int((try await metadata.setting(key: "receipt_max_rows")) ?? "") ?? settings.receiptMaxRows
      let defaultRotationIntervalDays = RotationReminderPolicy.defaultIntervalDays(
        fromStoredValue: try await metadata.setting(key: "default_rotation_interval_days"))
      settings.lockTimeoutMinutes = lockTimeoutMinutes
      settings.receiptRetentionDays = retentionDays
      settings.receiptMaxRows = maxRows
      settings.defaultRotationIntervalDays = defaultRotationIntervalDays
      settings.allowProfileDiscoveryWhileLocked =
        (try await metadata.setting(key: "allow_profile_discovery_while_locked")) == "true"
      settings.notifyOnLockedVaultAttempt =
        ((try await metadata.setting(key: "notify_on_locked_vault_attempt")) ?? "true") != "false"
      settings.notifyOnRotationOverdue =
        ((try await metadata.setting(key: "notify_on_rotation_overdue")) ?? "true") != "false"
      await appLock.setIdleTimeout(minutes: lockTimeoutMinutes)
    } catch {
      runtime.launchError = "Could not reload settings: \(displayMessage(for: error))"
    }
  }

  func lockVault() async {
    await appLock.lock()
    passphrase = ""
    isLocked = true
    cancelEnableTouchID()
    failPendingApprovals(with: .approvalDenied)
  }

  func openSecureFiles() {
    route = .secureFiles
    activateAppWindow()
  }

  func openVault() {
    route = .vault
    activateAppWindow()
  }

  func openReceipts() {
    route = .receipts
    activateAppWindow()
  }

  func openAgents() {
    route = .agents
    activateAppWindow()
  }

  func openSettings() {
    route = .settings
    activateAppWindow()
  }

  func pauseAllAccess() async {
    guard let vaultActions else {
      runtime.launchError = "Vault actions module is unavailable."
      return
    }
    do {
      let result = try await vaultActions.setGlobalAgentAccessPaused(
        true, receiptLimit: settings.receiptMaxRows)
      apply(result.snapshot)
      isPaused = result.isPaused
      failPendingApprovals(with: .paused)
    } catch {
      runtime.launchError = "Could not pause agent access: \(displayMessage(for: error))"
    }
  }

  func resumeAllAccess() async {
    guard let vaultActions else {
      runtime.launchError = "Vault actions module is unavailable."
      return
    }
    do {
      let result = try await vaultActions.setGlobalAgentAccessPaused(
        false, receiptLimit: settings.receiptMaxRows)
      apply(result.snapshot)
      isPaused = result.isPaused
    } catch {
      runtime.launchError = "Could not resume agent access: \(displayMessage(for: error))"
    }
  }

  func beginNewSecret() {
    presentedSheet = .newSecret
  }

  func beginEditSecret(_ profile: SecretProfile) {
    presentedSheet = .editSecret(profile.id)
  }

  func beginReplaceToken(_ profile: SecretProfile) {
    presentedSheet = .replaceToken(profile.id)
  }

  func makeDraft(for sheet: Sheet) -> SecretDraft {
    switch sheet {
    case .newSecret:
      return SecretDraft()
    case .editSecret(let id):
      guard let profile = profiles.first(where: { $0.id == id }) else { return SecretDraft() }
      return SecretDraft(
        id: profile.id, serviceType: profile.serviceType, displayName: profile.displayName,
        baseURL: profile.baseURL, authType: profile.authType,
        authHeaderName: profile.authHeaderName ?? "", tokenReplacement: "", validationMessage: nil)
    case .replaceToken(let id):
      guard let profile = profiles.first(where: { $0.id == id }) else { return SecretDraft() }
      return SecretDraft(
        id: profile.id, serviceType: profile.serviceType, displayName: profile.displayName,
        baseURL: profile.baseURL, authType: profile.authType,
        authHeaderName: profile.authHeaderName ?? "", tokenReplacement: "", validationMessage: nil)
    }
  }

  func saveSecret(_ draft: SecretDraft, replacingTokenOnly: Bool = false) async -> SecretDraft? {
    var draft = draft
    guard let vaultActions else {
      draft.validationMessage = "Metadata store is unavailable."
      return draft
    }

    let mutationDraft = SecretProfileMutationDraft(
      id: draft.id,
      serviceType: draft.serviceType,
      displayName: draft.displayName,
      baseURL: draft.baseURL,
      authType: draft.authType,
      authHeaderName: draft.authHeaderName,
      tokenReplacement: draft.tokenReplacement
    )

    do {
      switch try await vaultActions.saveSecretProfile(
        mutationDraft, replacingTokenOnly: replacingTokenOnly,
        defaultRotationIntervalDays: settings.defaultRotationIntervalDays,
        receiptLimit: settings.receiptMaxRows)
      {
      case .validationFailed(let message):
        draft.validationMessage = message
        return draft
      case .saved(let result):
        apply(result.snapshot)
        selection = result.selectedProfileID
        presentedSheet = nil
        return nil
      }
    } catch {
      draft.validationMessage = displayMessage(for: error)
      return draft
    }
  }

  func disableProfile(_ profile: SecretProfile) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.setSecretProfileStatus(
          profile, status: .disabled, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        selection = result.selectedProfileID
      } catch {
        runtime.launchError = "Could not disable profile: \(displayMessage(for: error))"
      }
    }
  }

  func enableProfile(_ profile: SecretProfile) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.setSecretProfileStatus(
          profile, status: .active, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        selection = result.selectedProfileID
      } catch {
        runtime.launchError = "Could not enable profile: \(displayMessage(for: error))"
      }
    }
  }

  func deleteProfile(_ profile: SecretProfile) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let wasSelected = selection == profile.id
        let result = try await vaultActions.deleteSecretProfile(
          profile, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        if wasSelected { selection = filteredProfiles.first?.id }
      } catch {
        runtime.launchError = "Could not delete profile: \(displayMessage(for: error))"
      }
    }
  }

  func importSecureFile(
    from sourceURL: URL, displayName: String, materialType: SecretMaterialType,
    metadata: [String: String]
  ) async -> String? {
    guard let vaultActions else { return "Secure file vault is unavailable." }

    do {
      let result = try await vaultActions.importSecureFile(
        from: sourceURL, displayName: displayName, materialType: materialType, metadata: metadata,
        defaultRotationIntervalDays: settings.defaultRotationIntervalDays,
        receiptLimit: settings.receiptMaxRows)
      apply(result.snapshot)
      route = .secureFiles
      secureFileSelection = result.selectedSecureFileID
      return nil
    } catch {
      return secureFileDisplayMessage(for: error, materialType: materialType)
    }
  }

  func replaceSecureFile(_ file: SecureFileRecord, from sourceURL: URL, metadata: [String: String])
    async -> String?
  {
    guard let vaultActions else { return "Secure file vault is unavailable." }

    do {
      let result = try await vaultActions.replaceSecureFile(
        file, from: sourceURL, metadata: metadata, receiptLimit: settings.receiptMaxRows)
      apply(result.snapshot)
      secureFileSelection = result.selectedSecureFileID
      return nil
    } catch {
      return secureFileDisplayMessage(for: error, materialType: file.materialType)
    }
  }

  func importSecureFile(
    data: Data, displayName: String, materialType: SecretMaterialType, metadata: [String: String]
  ) async -> String? {
    guard let vaultActions else { return "Secure file vault is unavailable." }

    do {
      let result = try await vaultActions.importSecureFile(
        data: data, displayName: displayName, materialType: materialType, metadata: metadata,
        defaultRotationIntervalDays: settings.defaultRotationIntervalDays,
        receiptLimit: settings.receiptMaxRows)
      apply(result.snapshot)
      route = .secureFiles
      secureFileSelection = result.selectedSecureFileID
      return nil
    } catch {
      return secureFileDisplayMessage(for: error, materialType: materialType)
    }
  }

  func replaceSecureFile(_ file: SecureFileRecord, data: Data, metadata: [String: String]) async
    -> String?
  {
    guard let vaultActions else { return "Secure file vault is unavailable." }

    do {
      let result = try await vaultActions.replaceSecureFile(
        file, data: data, metadata: metadata, receiptLimit: settings.receiptMaxRows)
      apply(result.snapshot)
      secureFileSelection = result.selectedSecureFileID
      return nil
    } catch {
      return secureFileDisplayMessage(for: error, materialType: file.materialType)
    }
  }

  func disableSecureFile(_ file: SecureFileRecord) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.setSecureFileStatus(
          file, status: .disabled, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        secureFileSelection = result.selectedSecureFileID
      } catch {
        runtime.launchError = "Could not disable secure file: \(displayMessage(for: error))"
      }
    }
  }

  func enableSecureFile(_ file: SecureFileRecord) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.setSecureFileStatus(
          file, status: .active, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        secureFileSelection = result.selectedSecureFileID
      } catch {
        runtime.launchError = "Could not enable secure file: \(displayMessage(for: error))"
      }
    }
  }

  func deleteSecureFile(_ file: SecureFileRecord) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let wasSelected = secureFileSelection == file.id
        let result = try await vaultActions.deleteSecureFile(
          file, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        if wasSelected { secureFileSelection = filteredSecureFiles.first?.id }
      } catch {
        runtime.launchError = "Could not delete secure file: \(displayMessage(for: error))"
      }
    }
  }

  func removeLegacyDemoSecureFiles() {
    let demoFiles = legacyDemoSecureFiles
    guard !demoFiles.isEmpty else { return }

    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let removedSelectedFile = demoFiles.contains { $0.id == secureFileSelection }
        let result = try await vaultActions.removeLegacyDemoSecureFiles(
          from: secureFiles, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        if removedSelectedFile { secureFileSelection = filteredSecureFiles.first?.id }
      } catch {
        runtime.launchError =
          "Could not remove legacy demo secure files: \(displayMessage(for: error))"
      }
    }
  }

  func updateSecureFile(_ file: SecureFileRecord, displayName: String, metadata: [String: String])
    async -> String?
  {
    guard let vaultActions else { return "Secure file vault is unavailable." }

    do {
      let result = try await vaultActions.updateSecureFile(
        file, displayName: displayName, metadata: metadata, receiptLimit: settings.receiptMaxRows)
      apply(result.snapshot)
      secureFileSelection = result.selectedSecureFileID
      return nil
    } catch {
      return secureFileDisplayMessage(for: error, materialType: file.materialType)
    }
  }

  func revokeAllRules(for profile: SecretProfile) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.revokeRulesForSecretProfile(
          profile, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        selection = result.selectedProfileID
      } catch {
        runtime.launchError = "Could not revoke profile rules: \(displayMessage(for: error))"
      }
    }
  }

  func revokeRule(_ rule: AccessRule) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.revokeAccessRule(
          rule, receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        selection = result.selectedProfileID
      } catch {
        runtime.launchError = "Could not revoke rule: \(displayMessage(for: error))"
      }
    }
  }

  func pauseAgent(_ agent: AgentProfile) {
    Task {
      guard let index = agents.firstIndex(where: { $0.id == agent.id }) else { return }
      agents[index].paused = true
      agents[index].pauseUntil = nil
      do {
        try await metadata?.setAgentPaused(id: agent.id, paused: true, pauseUntil: nil)
      } catch {
        runtime.launchError = "Could not pause agent: \(error.localizedDescription)"
      }
    }
  }

  func resumeAgent(_ agent: AgentProfile) {
    Task {
      guard let index = agents.firstIndex(where: { $0.id == agent.id }) else { return }
      agents[index].paused = false
      agents[index].pauseUntil = nil
      do {
        try await metadata?.setAgentPaused(id: agent.id, paused: false, pauseUntil: nil)
      } catch {
        runtime.launchError = "Could not resume agent: \(error.localizedDescription)"
      }
    }
  }

  func revokeAllRules(for agent: AgentProfile) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        apply(
          try await vaultActions.revokeRulesForAgent(agent, receiptLimit: settings.receiptMaxRows))
      } catch {
        runtime.launchError = "Could not revoke agent rules: \(displayMessage(for: error))"
      }
    }
  }

  func testProfile(_ profile: SecretProfile) async -> ProfileTestOutcome {
    guard let vaultActions else {
      return ProfileTestOutcome(
        statusCode: nil, ok: false, message: "Vault actions module is unavailable.")
    }
    do {
      let (mutation, outcome) = try await vaultActions.testSecretProfile(
        profile, vaultLocked: await appLock.isLocked(), receiptLimit: settings.receiptMaxRows)
      apply(mutation.snapshot)
      selection = mutation.selectedProfileID
      return outcome
    } catch {
      return ProfileTestOutcome(statusCode: nil, ok: false, message: displayMessage(for: error))
    }
  }

  func testDraft(_ draft: SecretDraft) async -> ProfileTestOutcome {
    guard let vaultActions else {
      return ProfileTestOutcome(
        statusCode: nil, ok: false, message: "Vault actions module is unavailable.")
    }
    let secret = draft.tokenReplacement
    guard !secret.isEmpty else {
      return ProfileTestOutcome(statusCode: nil, ok: false, message: "Enter a token to test.")
    }
    return await vaultActions.testDraftSecret(
      baseURL: draft.baseURL,
      serviceType: draft.serviceType,
      authType: draft.authType,
      authHeaderName: draft.authHeaderName,
      secret: secret, vaultLocked: await appLock.isLocked()
    )
  }

  func requestApproval(_ request: ApprovalRequest) async throws -> ApprovalOutcome {
    try await approvalPromptQueue.requestApproval(request, present: approvalPresenter())
  }

  func requestSecureFileApproval(_ request: SecureFileApprovalRequest) async throws
    -> ApprovalOutcome
  {
    try await approvalPromptQueue.requestSecureFileApproval(request, present: approvalPresenter())
  }

  func decideApproval(_ type: ApprovalType) {
    Task { await approvalPromptQueue.decide(type) }
  }

  private func approvalPresenter() -> ApprovalPromptQueue.Presenter {
    { [weak self] prompt in
      await MainActor.run {
        guard let self else { return }
        self.pendingApproval = prompt
        self.approvalPromptShownAt = (prompt != nil) ? Date() : nil
        if prompt != nil {
          self.activateAppWindow()
        }
      }
    }
  }

  func updateRotationReminder(for profile: SecretProfile, intervalDays: Int?) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.updateProfileRotationReminder(
          profile, intervalDays: intervalDays, snoozedUntil: nil,
          receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        selection = result.selectedProfileID
      } catch {
        runtime.launchError = "Could not update rotation reminder: \(displayMessage(for: error))"
      }
    }
  }

  func snoozeRotationReminder(for profile: SecretProfile) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let until = Date().addingTimeInterval(TimeInterval(rotationSnoozeDays * 24 * 60 * 60))
        let result = try await vaultActions.updateProfileRotationReminder(
          profile, intervalDays: profile.rotationIntervalDays, snoozedUntil: until,
          receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        selection = result.selectedProfileID
      } catch {
        runtime.launchError = "Could not snooze rotation reminder: \(displayMessage(for: error))"
      }
    }
  }

  func updateRotationReminder(for file: SecureFileRecord, intervalDays: Int?) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.updateSecureFileRotationReminder(
          file, intervalDays: intervalDays, snoozedUntil: nil, receiptLimit: settings.receiptMaxRows
        )
        apply(result.snapshot)
        secureFileSelection = result.selectedSecureFileID
      } catch {
        runtime.launchError =
          "Could not update secure file rotation reminder: \(displayMessage(for: error))"
      }
    }
  }

  func snoozeRotationReminder(for file: SecureFileRecord) {
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let until = Date().addingTimeInterval(TimeInterval(rotationSnoozeDays * 24 * 60 * 60))
        let result = try await vaultActions.updateSecureFileRotationReminder(
          file, intervalDays: file.rotationIntervalDays, snoozedUntil: until,
          receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        secureFileSelection = result.selectedSecureFileID
      } catch {
        runtime.launchError =
          "Could not snooze secure file rotation reminder: \(displayMessage(for: error))"
      }
    }
  }
  func updateSettings(
    lockTimeout: Int? = nil, allowDiscovery: Bool? = nil,
    notifyOnLockedVaultAttempt: Bool? = nil, notifyOnRotationOverdue: Bool? = nil,
    retentionDays: Int? = nil, maxRows: Int? = nil
  ) {
    let previousSettings = settings
    if let lockTimeout, [5, 10, 30, 60].contains(lockTimeout) {
      settings.lockTimeoutMinutes = lockTimeout
    }
    if let allowDiscovery { settings.allowProfileDiscoveryWhileLocked = allowDiscovery }
    if let notifyOnLockedVaultAttempt {
      settings.notifyOnLockedVaultAttempt = notifyOnLockedVaultAttempt
    }
    if let notifyOnRotationOverdue {
      settings.notifyOnRotationOverdue = notifyOnRotationOverdue
    }
    if let retentionDays, [30, 90, 180, 365].contains(retentionDays) {
      settings.receiptRetentionDays = retentionDays
    }
    if let maxRows, [1_000, 10_000, 50_000].contains(maxRows) { settings.receiptMaxRows = maxRows }

    let draft = VaultSettingsMutationDraft(
      lockTimeoutMinutes: settings.lockTimeoutMinutes,
      allowProfileDiscoveryWhileLocked: settings.allowProfileDiscoveryWhileLocked,
      notifyOnLockedVaultAttempt: settings.notifyOnLockedVaultAttempt,
      notifyOnRotationOverdue: settings.notifyOnRotationOverdue,
      receiptRetentionDays: settings.receiptRetentionDays,
      receiptMaxRows: settings.receiptMaxRows
    )

    Task {
      guard let vaultActions else {
        settings = previousSettings
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        apply(try await vaultActions.persistSettings(draft))
        await appLock.setIdleTimeout(minutes: settings.lockTimeoutMinutes)
      } catch {
        settings = previousSettings
        await appLock.setIdleTimeout(minutes: previousSettings.lockTimeoutMinutes)
        runtime.launchError = "Could not save settings: \(displayMessage(for: error))"
        await reloadSettingsFromStore()
      }
    }
  }

  func updateSettings(defaultRotationIntervalDays: Int?) {
    guard RotationReminderPolicy.isAllowedIntervalDays(defaultRotationIntervalDays) else { return }
    let previousSettings = settings
    settings.defaultRotationIntervalDays = defaultRotationIntervalDays

    Task {
      guard let vaultActions else {
        settings = previousSettings
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        apply(
          try await vaultActions.persistDefaultRotationIntervalDays(
            defaultRotationIntervalDays, receiptLimit: settings.receiptMaxRows))
      } catch {
        settings = previousSettings
        runtime.launchError =
          "Could not save rotation reminder settings: \(displayMessage(for: error))"
        await reloadSettingsFromStore()
      }
    }
  }

  #if !APP_STORE
    func installCLI() {
      Task {
        guard let vaultActions else {
          cliStatus = .failed
          cliInstallMessage = "Vault actions module is unavailable."
          return
        }
        let repairRequested = isCLIRepairRecommended
        do {
          let result = try await vaultActions.installCLI(
            fromBundledCandidates: bundledCLICandidateURLs(), repair: repairRequested,
            receiptLimit: settings.receiptMaxRows)
          if result.managedCLIURL != nil {
            cliStatus =
              repairRequested ? .repaired : (result.installedOrUpdated ? .installed : .upToDate)
          } else {
            cliStatus = result.repairRecommended ? .repairNeeded : .failed
          }
          cliInstallMessage = [result.message, result.auditMessage]
            .compactMap { $0 }
            .joined(separator: "\n\n")
          if let managedCLIURL = result.managedCLIURL {
            runtime.managedCLIURL = managedCLIURL
          }
          if let snapshot = result.snapshot {
            apply(snapshot)
          }
        } catch {
          cliInstallMessage = "CLI install receipt failed: \(displayMessage(for: error))"
          cliStatus = .failed
        }
      }
    }

    func installAgentSkill(to target: AgentSkillInstallTarget) {
      installAgentSkill(to: target, securityScopedURL: nil)
    }

    func installAgentSkillToPreset(_ target: AgentSkillInstallTarget) {
      let expectedRoot = target.rootDirectory
      let panel = NSOpenPanel()
      panel.title = "Install SecretStore Skill for \(target.displayName)"
      panel.message =
        "Choose \(expectedRoot.path), or an existing parent folder that can contain it. SecretStore will create or update agent-secrets/SKILL.md inside the \(target.displayName) skills folder."
      panel.prompt = "Authorize Folder"
      panel.directoryURL = nearestExistingDirectory(for: expectedRoot)
      panel.canChooseFiles = false
      panel.canChooseDirectories = true
      panel.allowsMultipleSelection = false
      panel.canCreateDirectories = true
      let response = panel.runModal()
      guard response == .OK, let url = panel.url else { return }
      guard selectedDirectory(url, covers: expectedRoot) else {
        skillStatus = .failed
        skillInstallMessage = "Choose \(expectedRoot.path) or one of its parent folders."
        return
      }
      installAgentSkill(to: target, securityScopedURL: url)
    }

    func installAgentSkillToCustomPath() {
      let panel = NSOpenPanel()
      panel.title = "Install SecretStore Skill"
      panel.message =
        "Choose the parent skills folder. SecretStore will create or update agent-secrets/SKILL.md inside it."
      panel.prompt = "Install Skill"
      panel.canChooseFiles = false
      panel.canChooseDirectories = true
      panel.allowsMultipleSelection = false
      panel.canCreateDirectories = true
      let response = panel.runModal()
      guard response == .OK, let url = panel.url else { return }
      installAgentSkill(to: .custom(url), securityScopedURL: url)
    }

    private func installAgentSkill(to target: AgentSkillInstallTarget, securityScopedURL: URL?) {
      Task {
        let startedSecurityScope =
          securityScopedURL?.startAccessingSecurityScopedResource() ?? false
        defer {
          if startedSecurityScope {
            securityScopedURL?.stopAccessingSecurityScopedResource()
          }
        }
        guard let vaultActions else {
          skillStatus = .failed
          skillInstallMessage = "Vault actions module is unavailable."
          return
        }
        let candidates = bundledAgentSkillCandidateURLs()
        let bundledSkillExists = candidates.contains {
          FileManager.default.fileExists(atPath: $0.path)
        }
        do {
          let result = try await vaultActions.installAgentSkill(
            fromBundledCandidates: candidates, to: target,
            receiptLimit: settings.receiptMaxRows)
          if result.installedSkillURL != nil {
            skillStatus = .installed
          } else {
            skillStatus = bundledSkillExists ? .failed : .bundledSkillMissing
          }
          skillInstallMessage = result.message
          apply(result.snapshot)
        } catch {
          skillStatus = .failed
          skillInstallMessage = "Agent skill install failed: \(displayMessage(for: error))"
        }
      }
    }

    private func selectedDirectory(_ selectedURL: URL, covers targetURL: URL) -> Bool {
      let selectedPath = selectedURL.standardizedFileURL.path
      let targetPath = targetURL.standardizedFileURL.path
      return targetPath == selectedPath || targetPath.hasPrefix(selectedPath + "/")
    }

    private func nearestExistingDirectory(for url: URL) -> URL? {
      var candidate = url.standardizedFileURL
      while candidate.path != "/" {
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: candidate.path, isDirectory: &isDirectory),
          isDirectory.boolValue
        {
          return candidate
        }
        candidate.deleteLastPathComponent()
      }
      return FileManager.default.homeDirectoryForCurrentUser
    }
  #endif

  func eraseAllDataPermanently() async -> String? {
    pendingApproval = nil
    approvalPromptShownAt = nil
    await approvalPromptQueue.cancelAll(with: .blockedInFlight)
    retentionPurgeTask?.cancel()
    retentionPurgeTask = nil
    rotationNotificationTask?.cancel()
    rotationNotificationTask = nil
    await rotationOverdueNotifier.reset()
    appLockObservation.stop()
    ipcServer?.stop()
    ipcServer = nil

    do {
      guard let vaultActions else {
        throw VaultActionValidationError(message: "Vault actions module is unavailable.")
      }
      let localDataReset = LocalDataReset(
        vaultActions: vaultActions,
        appLock: appLock,
        closePersistentState: { [weak self] in
          await self?.metadata?.close()
          await MainActor.run {
            self?.metadata = nil
            self?.vaultActions = nil
          }
        }
      )
      _ = try await localDataReset.eraseAllLocalAgentSecretsData()
      resetPublishedStateAfterDestructiveDataReset()
      await launch()
      runtime.launchError =
        "All local SecretStore data was erased. Set up a new vault password to use the app again."
      return nil
    } catch {
      let message = "Could not erase all local data: \(displayMessage(for: error))"
      runtime.launchError = message
      if metadata == nil || ipcServer == nil {
        await metadata?.close()
        metadata = nil
        vaultActions = nil
        await launch()
        runtime.launchError = message
      }
      return message
    }
  }

  func exportDiagnostics() {
    let panel = NSSavePanel()
    panel.title = "Export SecretStore Diagnostics"
    panel.nameFieldStringValue = "SecretStoreDiagnostics"
    panel.canCreateDirectories = true
    panel.isExtensionHidden = false
    let response = panel.runModal()
    guard response == .OK, let url = panel.url else { return }
    Task {
      guard let vaultActions else {
        runtime.launchError = "Vault actions module is unavailable."
        return
      }
      do {
        let result = try await vaultActions.exportDiagnostics(
          to: url, appVersion: "0.1.0", receiptLimit: settings.receiptMaxRows)
        apply(result.snapshot)
        if let errorMessage = result.errorMessage {
          runtime.launchError = "Diagnostics export failed: \(errorMessage)"
        }
      } catch {
        runtime.launchError = "Diagnostics export failed: \(displayMessage(for: error))"
      }
    }
  }

  private func resetPublishedStateAfterDestructiveDataReset() {
    isLocked = true
    isPaused = false
    passphrase = ""
    unlockError = nil
    requiresPassphraseSetup = false
    route = .vault
    selection = nil
    secureFileSelection = nil
    presentedSheet = nil
    pendingApproval = nil
    approvalPromptShownAt = nil
    settings = Settings()
    searchText = ""
    secureFileFilter = ""
    receiptFilter = ""
    #if !APP_STORE
      cliInstallMessage = nil
      cliStatus = .notInstalled
      skillInstallMessage = nil
      skillStatus = .unknown
    #endif
    agentFilter = ""
    profiles = []
    secureFiles = []
    agents = []
    rules = []
    secureFileRules = []
    receipts = []
    filteredReceipts = []
    vaultProjectionSnapshot = .init()
    activeRuleCountsByProfileID = [:]
    activeRuleCountsByAgentID = [:]
    activeRuleCountsBySecureFileID = [:]
    filteredReceiptsByProfileID = [:]
    filteredReceiptsBySecureFileID = [:]
    isOnboardingPresented = false
    onboardingStep = .welcome
    touchIDEnablePromptPresented = false
    touchIDPassphrase = ""
    touchIDError = nil
    runtime = RuntimeState()
  }

  private func failPendingApprovals(with code: AgentSecretsErrorCode) {
    pendingApproval = nil
    approvalPromptShownAt = nil
    Task { await approvalPromptQueue.cancelAll(with: code) }
  }

  private func scheduleRetentionPurge() {
    retentionPurgeTask?.cancel()
    retentionPurgeTask = Task { [weak self] in
      while !Task.isCancelled {
        try? await Task.sleep(for: .seconds(24 * 60 * 60))
        guard !Task.isCancelled else { return }
        await MainActor.run {
          guard let self, let metadata = self.metadata else { return }
          let days = self.settings.receiptRetentionDays
          let rows = self.settings.receiptMaxRows
          Task {
            try? await metadata.purgeReceipts(retentionDays: days, maxRows: rows)
            if let refreshed = try? await metadata.listReceipts(limit: rows) {
              await MainActor.run { self.receipts = refreshed }
            }
          }
        }
      }
    }
  }

  private func refreshVaultProjection(now: Date = .now) {
    vaultProjectionSnapshot = vaultProjection.snapshot(
      for: VaultProjection.Inputs(
        searchText: searchText,
        secureFileFilter: secureFileFilter,
        agentFilter: agentFilter,
        receiptFilter: receiptFilter,
        profiles: profiles,
        secureFiles: secureFiles,
        agents: agents,
        rules: rules,
        secureFileRules: secureFileRules,
        receipts: receipts
      ),
      now: now
    )
    filteredReceipts = vaultProjectionSnapshot.filteredReceipts
    activeRuleCountsByProfileID = vaultProjectionSnapshot.activeRuleCountsByProfileID
    activeRuleCountsByAgentID = vaultProjectionSnapshot.activeRuleCountsByAgentID
    activeRuleCountsBySecureFileID = vaultProjectionSnapshot.activeRuleCountsBySecureFileID
    filteredReceiptsByProfileID = vaultProjectionSnapshot.filteredReceiptsByProfileID
    filteredReceiptsBySecureFileID = vaultProjectionSnapshot.filteredReceiptsBySecureFileID
  }

  #if APP_STORE
    static var bundledCLIURL: URL {
      Bundle.main.bundleURL.appending(
        path: "Contents/MacOS/agent-secrets", directoryHint: .notDirectory)
    }

    private func cliPeerPolicy() throws -> IPCPeerPolicy {
      let helper = Self.bundledCLIURL
      guard let signature = CLISignatureMetadataResolver.embeddedMetadata(at: helper)
      else {
        throw NSError(
          domain: "AgentSecrets",
          code: 64,
          userInfo: [
            NSLocalizedDescriptionKey:
              "SecretStore couldn’t verify its built-in CLI. Reinstall SecretStore from the App Store."
          ]
        )
      }
      return IPCPeerPolicy(
        expectedBundleIdentifier: signature.bundleIdentifier,
        expectedTeamIdentifier: signature.teamIdentifier,
        expectedExecutablePaths: [helper.path],
        designatedRequirement: signature.designatedRequirement,
        expectedCDHashes: Set(signature.cdHashes.map { Digest.hexString($0) }),
        allowUnsignedForDevelopment: false
      )
    }
  #else
    private func bundledCLICandidateURLs() -> [URL] {
      let embedded = Bundle.main.bundleURL.appendingPathComponent(
        "Contents/Resources/bin/agent-secrets")
      #if DEBUG
        return [
          embedded,
          Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent(
            "agent-secrets"),
        ].compactMap { $0 }
      #else
        return [embedded]
      #endif
    }

    private func bundledAgentSkillCandidateURLs() -> [URL] {
      [
        Bundle.main.resourceURL?.appendingPathComponent("skills/agent-secrets/SKILL.md"),
        Bundle.main.resourceURL?.appendingPathComponent("SKILL.md"),
        Bundle.main.bundleURL.deletingLastPathComponent().appendingPathComponent(
          "skills/agent-secrets/SKILL.md"),
        URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent(
          "skills/agent-secrets/SKILL.md"),
      ].compactMap { $0 }
    }

    private func cliPeerPolicy() throws -> IPCPeerPolicy {
      let managedCLIPath = try AgentSecretsPaths.managedCLIURL().path
      let helper = bundledCLICandidateURLs().first {
        FileManager.default.fileExists(atPath: $0.path)
      }
      #if DEBUG
        return IPCPeerPolicy(
          expectedExecutablePaths: [managedCLIPath, helper?.path].compactMap { $0 },
          allowUnsignedForDevelopment: true
        )
      #else
        guard let helper,
          let releaseMetadata = CLISignatureMetadataResolver.embeddedMetadata(at: helper)
        else {
          throw NSError(
            domain: "AgentSecrets",
            code: 64,
            userInfo: [
              NSLocalizedDescriptionKey:
                "SecretStore couldn’t verify its built-in CLI. Reinstall SecretStore from a trusted source."
            ]
          )
        }
        return IPCPeerPolicy(
          expectedBundleIdentifier: releaseMetadata.bundleIdentifier,
          expectedTeamIdentifier: releaseMetadata.teamIdentifier,
          expectedExecutablePaths: [managedCLIPath, helper.path],
          designatedRequirement: releaseMetadata.designatedRequirement,
          expectedCDHashes: Set(releaseMetadata.cdHashes.map { Digest.hexString($0) }),
          allowUnsignedForDevelopment: false
        )
      #endif
    }
  #endif

  private func apply(_ snapshot: VaultActionSnapshot) {
    profiles = snapshot.profiles
    secureFiles = snapshot.secureFiles
    rules = snapshot.rules
    secureFileRules = snapshot.secureFileRules
    receipts = snapshot.receipts
    refreshRotationOverdueNotifications()
  }

  // MARK: - Overdue rotation notifications

  private nonisolated static let rotationNotificationLogKey = "rotation_overdue_notified_at"

  private func configureRotationOverdueNotifications(store: MetadataStore) async {
    await rotationOverdueNotifier.configure(
      loadLog: { await Self.loadRotationNotificationLog(from: store) },
      saveLog: { log in await Self.saveRotationNotificationLog(log, to: store) },
      open: { [weak self] kind, id in
        await MainActor.run { self?.openRotationTarget(kind: kind, id: id) }
      })
  }

  /// Checks now and then hourly, so a credential is notified within an hour of going overdue.
  private func scheduleRotationOverdueChecks() {
    rotationNotificationTask?.cancel()
    refreshRotationOverdueNotifications()
    rotationNotificationTask = Task { [weak self] in
      while !Task.isCancelled {
        try? await Task.sleep(for: .seconds(60 * 60))
        guard !Task.isCancelled else { return }
        await MainActor.run { self?.refreshRotationOverdueNotifications() }
      }
    }
  }

  private func refreshRotationOverdueNotifications() {
    guard metadata != nil else { return }
    let now = Date()
    // An empty list withdraws everything, which is what turning the setting off should do.
    let credentials = settings.notifyOnRotationOverdue ? rotationOverdueCredentials(now: now) : []
    Task { [rotationOverdueNotifier] in
      await rotationOverdueNotifier.sync(credentials, now: now)
    }
  }

  /// Active profiles and secure files with their rotation state. Disabled ones are skipped:
  /// agents can't use them, so an overdue reminder for them is noise.
  private func rotationOverdueCredentials(now: Date) -> [RotationOverdueNotifier.Credential] {
    let profileCredentials = profiles.filter { $0.status == .active }.map { profile in
      RotationOverdueNotifier.Credential(
        kind: .profile, id: profile.id, displayName: profile.displayName,
        nextRotationDate: RotationReminderPolicy.nextRotationDate(
          lastRotatedAt: profile.lastRotatedAt, intervalDays: profile.rotationIntervalDays),
        state: RotationReminderPolicy.state(
          now: now, lastRotatedAt: profile.lastRotatedAt,
          intervalDays: profile.rotationIntervalDays, snoozedUntil: profile.rotationSnoozedUntil))
    }
    let fileCredentials = secureFiles.filter { $0.status == .active }.map { file in
      RotationOverdueNotifier.Credential(
        kind: .secureFile, id: file.id, displayName: file.displayName,
        nextRotationDate: RotationReminderPolicy.nextRotationDate(
          lastRotatedAt: file.lastRotatedAt, intervalDays: file.rotationIntervalDays),
        state: RotationReminderPolicy.state(
          now: now, lastRotatedAt: file.lastRotatedAt,
          intervalDays: file.rotationIntervalDays, snoozedUntil: file.rotationSnoozedUntil))
    }
    return profileCredentials + fileCredentials
  }

  private func openRotationTarget(kind: RotationOverdueNotifier.Kind, id: String) {
    switch kind {
    case .profile:
      route = .vault
      selection = id
    case .secureFile:
      route = .secureFiles
      secureFileSelection = id
    }
    activateAppWindow()
  }

  /// Last-notified times live in the vault's settings table, so they survive relaunches
  /// and are wiped with the rest of the vault by Erase All Data.
  private nonisolated static func loadRotationNotificationLog(from store: MetadataStore) async
    -> [String: Date]
  {
    guard let json = try? await store.setting(key: rotationNotificationLogKey),
      let raw = try? JSONDecoder().decode([String: Double].self, from: Data(json.utf8))
    else { return [:] }
    return raw.mapValues { Date(timeIntervalSince1970: $0) }
  }

  private nonisolated static func saveRotationNotificationLog(
    _ log: [String: Date], to store: MetadataStore
  ) async {
    guard let data = try? JSONEncoder().encode(log.mapValues(\.timeIntervalSince1970)),
      let json = String(data: data, encoding: .utf8)
    else { return }
    try? await store.setSetting(key: rotationNotificationLogKey, value: json)
  }

  private func seedInitialAgentIfNeeded() {
    guard agents.isEmpty else { return }
    #if APP_STORE
      let cliPath = Self.bundledCLIURL.path
    #else
      let cliPath =
        runtime.managedCLIURL?.path ?? (try? AgentSecretsPaths.managedCLIURL().path)
        ?? "Not initialized"
    #endif
    agents.append(
      AgentProfile(
        displayName: "Official agent-secrets CLI",
        executablePath: cliPath,
        signingStatus: .unknown, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil,
        executableSHA256: nil, fingerprintHash: Digest.sha256Hex(Data("official-cli".utf8))))
  }

  private func activateAppWindow() {
    NSApplication.shared.activate(ignoringOtherApps: true)
  }

  // Migration from the pre-sandbox app support path to the sandboxed container.
  // Runs when the legacy DB is larger than what is in the sandboxed container,
  // which catches both the first-run case (destination missing) and the case
  // where an empty placeholder DB already existed in the container.
  private func migrateAppSupportIfNeeded() throws {
    let fm = FileManager.default
    let legacy = AgentSecretsPaths.legacyAppSupportURL()
    guard let current = try? AgentSecretsPaths.appSupportDirectory() else { return }
    let legacyDB = legacy.appendingPathComponent("metadata.sqlite")
    let currentDB = current.appendingPathComponent("metadata.sqlite")
    guard fm.fileExists(atPath: legacyDB.path) else { return }
    let legacySize = (try? fm.attributesOfItem(atPath: legacyDB.path)[.size] as? Int) ?? 0
    let currentSize = (try? fm.attributesOfItem(atPath: currentDB.path)[.size] as? Int) ?? 0
    guard legacySize > currentSize else { return }
    try fm.createDirectory(at: current, withIntermediateDirectories: true)
    for suffix in ["metadata.sqlite", "metadata.sqlite-shm", "metadata.sqlite-wal"] {
      let src = legacy.appendingPathComponent(suffix)
      let dst = current.appendingPathComponent(suffix)
      if fm.fileExists(atPath: src.path) {
        try? fm.removeItem(at: dst)
        try fm.copyItem(at: src, to: dst)
      } else {
        try? fm.removeItem(at: dst)
      }
    }
    let legacySecureFiles = legacy.appendingPathComponent("SecureFiles", isDirectory: true)
    let currentSecureFiles = current.appendingPathComponent("SecureFiles", isDirectory: true)
    if fm.fileExists(atPath: legacySecureFiles.path),
      !fm.fileExists(atPath: currentSecureFiles.path)
    {
      try fm.copyItem(at: legacySecureFiles, to: currentSecureFiles)
    }
  }
}

extension String {
  fileprivate var nilIfEmpty: String? {
    let trimmed = trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
  }
}
