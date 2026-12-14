@_spi(Checks) import AgentSecretsCore
import Darwin
import Foundation
import Security

extension AgentSecretsCoreChecks {
  static func checkKeychainAndAppLock() async throws {
    let suffix = UUID().uuidString
    let keychain = KeychainStore(
      secretService: "com.agentsecrets.check.secret.\(suffix)",
      lockService: "com.agentsecrets.check.lock.\(suffix)")
    let profileID = "sec_\(suffix)"
    do {
      try await keychain.saveSecretString("check_secret_value_12345", forProfileID: profileID)
      let saved = try await keychain.loadSecretString(forProfileID: profileID)
      try expect(saved == "check_secret_value_12345", "Keychain secret load mismatch")
      try await keychain.updateSecret(
        Data("rotated_secret_value_12345".utf8), forProfileID: profileID)

      let rotated = try await keychain.loadSecretString(forProfileID: profileID)
      try expect(rotated == "rotated_secret_value_12345", "Keychain secret update mismatch")
      try await keychain.deleteSecret(forProfileID: profileID)
      let exists = try await keychain.secretExists(forProfileID: profileID)
      try expect(!exists, "Keychain secret delete failed")

      let lock = AppLock(keychain: keychain)
      try await lock.configurePassphrase("correct horse battery staple")
      do {
        try await lock.unlockWithPassphrase("wrong passphrase")
        throw CheckFailure(description: "Wrong passphrase unlocked app")
      } catch AppLockError.invalidPassphrase {
      }
      try await lock.unlockWithPassphrase("correct horse battery staple")
      let state = await lock.state()
      try expect(state.isLocked == false, "AppLock remained locked after valid passphrase")
      await lock.setIdleTimeout(minutes: 5)
      let timedOut = await lock.isLocked(now: Date().addingTimeInterval(301))
      try expect(timedOut == true, "AppLock idle timeout did not honor configured timeout")
      let idleBase = Date()
      await lock.noteActivity(now: idleBase)
      let beforeWindow = await lock.isLocked(now: idleBase.addingTimeInterval(60))
      try expect(beforeWindow == false, "AppLock locked before the idle window elapsed")
      let afterWindow = await lock.isLocked(now: idleBase.addingTimeInterval(301))
      try expect(afterWindow == true, "AppLock idle window did not elapse")
      await lock.noteActivity(now: idleBase.addingTimeInterval(301))
      let afterPostTimeoutActivity = await lock.isLocked(now: idleBase.addingTimeInterval(302))
      try expect(
        afterPostTimeoutActivity == true, "Post-timeout activity revived an expired idle session")
      let committedIdleLock = await lock.lockIfIdleElapsed(now: idleBase.addingTimeInterval(303))
      try expect(
        committedIdleLock == true, "lockIfIdleElapsed did not report the elapsed idle window")
      await lock.noteActivity(now: idleBase.addingTimeInterval(304))
      let persistedHardLock = await lock.state().isLocked
      try expect(
        persistedHardLock == true, "Committed idle lock did not persist through later activity")
      await lock.lock()
      let relocked = await lock.state()
      try expect(relocked.isLocked == true, "AppLock did not relock")
      try await lock.resetLocalLockDataForDestructiveUserReset()
    } catch KeychainStoreError.unexpectedStatus(-34018) {
      print("Keychain runtime check skipped: host process lacks Keychain entitlement (-34018).")
    }
  }

  static func checkDiagnosticsExport() async throws {
    let database = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
      "AgentSecretsDiagnostics-\(UUID().uuidString).sqlite")
    let exportURL = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
      "AgentSecretsDiagnostics-\(UUID().uuidString)")
    defer {
      try? FileManager.default.removeItem(at: database)
      try? FileManager.default.removeItem(at: exportURL)
    }
    let store = try MetadataStore(url: database)
    // Short, ordinary text must not need to look like a credential to be private.
    let marker = "privatecheck"
    let agent = AgentProfile(
      displayName: marker, executablePath: "/Users/\(marker)/bin/tool", signingStatus: .unsigned,
      bundleIdentifier: "com.\(marker).tool", teamIdentifier: marker, cdhash: nil,
      executableSHA256: marker, fingerprintHash: marker)
    try await store.upsertAgentProfile(agent)
    let profile = SecretProfile(
      id: "sec_\(marker)", displayName: marker, serviceType: .genericAPI,
      baseURL: "https://\(marker).example.com", baseHost: "\(marker).example.com",
      authType: .bearer,
      authHeaderName: nil)
    try await store.upsertSecretProfile(profile)
    try await store.setSetting(key: "receipt_retention_days", value: "90")
    try await store.setSetting(key: "lock_timeout_minutes", value: marker)
    try await store.setSetting(key: "custom_note", value: marker)
    try await store.setSetting(key: "touch_id_enabled", value: marker)
    try await store.insertReceipt(
      Receipt(
        source: .agentCall, agentID: agent.id, agentDisplayNameSnapshot: agent.displayName,
        agentExecutablePathSnapshot: agent.executablePath, agentFingerprintHashSnapshot: marker,
        harnessName: marker, harnessSessionID: marker, secretID: profile.id,
        secretDisplayNameSnapshot: profile.displayName, method: .GET, baseHost: profile.baseHost,
        exactPath: "/projects/\(marker)?q=\(marker)", requestBodySHA256: marker, purpose: marker,
        decision: .blocked, approvalType: nil, resultStatus: nil, errorCode: .vaultLocked,
        redactionStatus: .notApplicable, inFlightBlockReason: marker, finalHost: profile.baseHost))
    let result = try await DiagnosticsExporter().export(
      to: exportURL, metadataStore: store, appVersion: "checks")
    try expect(result.fileURLs.count == 4, "Diagnostics exporter did not create all expected files")
    for file in result.fileURLs {
      let text = try String(contentsOf: file, encoding: .utf8)
      try expect(
        !text.localizedCaseInsensitiveContains(marker),
        "Diagnostics included private metadata from a profile, agent, receipt or setting")
      try expect(
        !text.localizedCaseInsensitiveContains("authorization"),
        "Diagnostics export leaked auth header field")
      try expect(
        !text.localizedCaseInsensitiveContains("keychain"),
        "Diagnostics export leaked Keychain reference")
    }
    let summary =
      try JSONSerialization.jsonObject(
        with: Data(contentsOf: exportURL.appendingPathComponent("diagnostics.json")))
      as? [String: Any]
    let settings = summary?["settings"] as? [String: String]
    let errors = summary?["aggregate_error_code_counts"] as? [String: Int]
    try expect(settings?["receipt_retention_days"] == "90", "Diagnostics lost valid retention data")
    try expect(
      settings?["lock_timeout_minutes"] == nil && settings?["custom_note"] == nil
        && settings?["touch_id_enabled"] == nil,
      "Diagnostics retained malformed, unknown or biometric settings")
    try expect(
      errors?[AgentSecretsErrorCode.vaultLocked.rawValue] == 1,
      "Diagnostic redaction lost aggregate error counts")
    let receipt =
      try JSONSerialization.jsonObject(
        with: Data(contentsOf: exportURL.appendingPathComponent("receipts_redacted.ndjson")))
      as? [String: Any]
    try expect(
      receipt?["error_code"] as? String == AgentSecretsErrorCode.vaultLocked.rawValue,
      "Diagnostic redaction lost the receipt outcome")
    for key in [
      "purpose", "exact_path", "harness_name", "harness_session_id",
      "agent_executable_path_snapshot",
    ] {
      try expect(receipt?[key] == nil, "Diagnostics included private receipt field \(key)")
    }
  }

  static func checkCLIInstaller() throws {
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(
      "AgentSecretsInstall-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: root) }
    let managed = root.appendingPathComponent("group/bin/agent-secrets")
    let unrelated = URL(fileURLWithPath: "/usr/bin/true")
    try expect(
      CLISignatureMetadataResolver.signedExecutableMetadata(at: unrelated.path) == nil,
      "An unrelated signed executable was identified as the official CLI")
    let production = try CLIInstaller(managedURL: managed)
    let rejection = try installFailure(production, from: unrelated)
    guard case .invalidCodeSignature = rejection else {
      throw CheckFailure(description: "Installer did not enforce the official CLI identity")
    }
    try expect(!rejection.repairRecommended, "Signature rejection incorrectly recommended repair")
    try expect(
      !FileManager.default.fileExists(atPath: managed.path),
      "Installer left an unrelated signed executable at the managed path")

    let denied = CLIInstaller.selfTestLaunchFailure(
      at: managed, causedBy: NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES)))
    try expect(
      denied == .selfTestLaunchFailed(managed, EACCES) && !denied.repairRecommended,
      "EACCES launch failure was incorrectly mapped or recommended repair")
    let blocked = CLIInstaller.selfTestLaunchFailure(
      at: managed, causedBy: NSError(domain: NSPOSIXErrorDomain, code: Int(EPERM)))
    try expect(
      blocked == .selfTestLaunchFailed(managed, EPERM) && blocked.repairRecommended,
      "EPERM launch failure did not recommend repair")

    #if DEBUG
      try checkInstallerFixtures(root: root, managed: managed)
    #endif
  }

  private static func installFailure(
    _ installer: CLIInstaller, from source: URL, repair: Bool = false
  ) throws -> CLIInstallError {
    do {
      _ = try installer.installBundledCLI(from: source, repair: repair)
    } catch let error as CLIInstallError {
      return error
    }
    throw CheckFailure(description: "Installer accepted an unsafe or unverified CLI")
  }

  #if DEBUG
    private static func checkInstallerFixtures(root: URL, managed: URL) throws {

      func setQuarantine(on url: URL) throws {
        let value = Array("0081;00000000;AgentSecretsCoreChecks\0".utf8)
        let result = value.withUnsafeBytes { valuePointer in
          url.withUnsafeFileSystemRepresentation { path in
            guard let path else { return Int32(-1) }
            return Darwin.setxattr(
              path, "com.apple.quarantine", valuePointer.baseAddress, value.count - 1, 0, 0)
          }
        }
        guard result == 0 else {
          throw CheckFailure(description: "Could not apply source quarantine attribute")
        }
      }

      func hasQuarantine(_ url: URL) throws -> Bool {
        let (result, code): (Int, Int32) = url.withUnsafeFileSystemRepresentation { path in
          guard let path else { return (-1, Int32(EINVAL)) }
          let result = Darwin.getxattr(path, "com.apple.quarantine", nil, 0, 0, 0)
          return (result, Darwin.errno)
        }
        if result >= 0 { return true }
        if code == ENOATTR { return false }
        throw CheckFailure(description: "Could not inspect quarantine attribute")
      }

      let files = FileManager.default
      let bundled = root.appendingPathComponent("bundle/agent-secrets")
      let updated = root.appendingPathComponent("update/agent-secrets")
      let v1 = Data("fixture-v1".utf8)
      let v2 = Data("fixture-v2".utf8)
      func writeExecutable(_ bytes: Data, to url: URL) throws {
        try files.createDirectory(
          at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try bytes.write(to: url)
        try files.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
      }
      try writeExecutable(v1, to: bundled)
      try writeExecutable(v2, to: updated)
      try setQuarantine(on: bundled)

      func signature(
        for bytes: Data, bundle: String = "com.agentsecrets.cli", team: String = "ZS25A3DDRL",
        hardened: Bool = true
      ) -> CLISignatureMetadata? {
        guard bytes == v1 || bytes == v2 else { return nil }
        return CLISignatureMetadata(
          bundleIdentifier: bundle, teamIdentifier: team,
          designatedRequirement: "identifier \"\(bundle)\" and anchor apple generic",
          cdHashes: [Data((bytes == v1 ? "hash-v1" : "hash-v2").utf8)], hardenedRuntime: hardened,
          buildID: bytes == v1 ? "42" : "43")
      }
      func identity(_ url: URL) -> CLISignatureMetadata? {
        guard let bytes = try? Data(contentsOf: url) else { return nil }
        return signature(for: bytes)
      }
      func version(_ build: String) throws -> Data {
        try JSONSerialization.data(withJSONObject: [
          "ok": true, "protocol_version": AgentSecretsConstants.protocolVersion,
          "cli_version": AgentSecretsConstants.cliVersion, "build_id": build,
        ])
      }
      var versionChecks = 0
      func versionOutput(_ url: URL) throws -> Data {
        versionChecks += 1
        return try version(Data(contentsOf: url) == v1 ? "42" : "43")
      }
      let installer = CLIInstaller(
        managedURL: managed, fixtureSignature: identity, versionOutput: versionOutput)

      for invalid in [
        signature(for: v1, bundle: "com.example.other"),
        signature(for: v1, team: "OTHER12345"),
        signature(for: v1, hardened: false),
      ] {
        let wrongIdentity = CLIInstaller(
          managedURL: managed, fixtureSignature: { _ in invalid }, versionOutput: versionOutput)
        guard case .invalidCodeSignature = try installFailure(wrongIdentity, from: bundled) else {
          throw CheckFailure(description: "Untrusted source did not fail identity validation")
        }
      }
      try expect(versionChecks == 0, "Installer launched an untrusted CLI for a version check")
      for output in [Data(), try version("different-build")] {
        let invalidVersion = CLIInstaller(
          managedURL: managed, fixtureSignature: identity, versionOutput: { _ in output })
        guard case .selfTestInvalidResponse = try installFailure(invalidVersion, from: bundled)
        else {
          throw CheckFailure(description: "Malformed or mismatched CLI build was not rejected")
        }
        try expect(!files.fileExists(atPath: managed.path), "Failed first install published a CLI")
      }

      let result = try installer.installBundledCLI(from: bundled)
      let installed = try Data(contentsOf: managed)
      try expect(
        installed == v1 && versionChecks == 1, "First install did not verify and copy the CLI")
      try expect(result.installedOrUpdated, "Install result did not report managed install")
      try expect(result.managedURL == managed, "Install result reported the wrong managed CLI path")
      try expect(
        result.message.contains(managed.path),
        "Install message did not point at the managed CLI path"
      )
      try expect(
        result.message.contains(managed.deletingLastPathComponent().path),
        "Install message did not explain how to add the managed CLI directory to PATH")
      let mode =
        try FileManager.default.attributesOfItem(atPath: managed.path)[.posixPermissions]
        as? NSNumber
      let executableMode = mode?.intValue ?? -1
      try expect(executableMode & 0o777 == 0o755, "Managed CLI was not installed with mode 0755")
      let bundledRetainsQuarantine = try hasQuarantine(bundled)
      let managedHasQuarantine = try hasQuarantine(managed)
      try expect(bundledRetainsQuarantine, "Installer mutated bundled CLI quarantine")
      try expect(!managedHasQuarantine, "Managed CLI retained a quarantine attribute")

      let initialFile =
        try files.attributesOfItem(atPath: managed.path)[.systemFileNumber] as? NSNumber
      let unchanged = try installer.installBundledCLI(from: bundled)
      let sameFile =
        try files.attributesOfItem(atPath: managed.path)[.systemFileNumber] as? NSNumber
      try expect(
        !unchanged.installedOrUpdated && versionChecks == 1 && initialFile != nil
          && sameFile == initialFile,
        "Healthy identical CLI was replaced or launched instead of being left untouched")

      try setQuarantine(on: managed)
      let needsRepair = try installFailure(installer, from: bundled)
      let remainsQuarantined = try hasQuarantine(managed)
      try expect(
        needsRepair.repairRecommended && remainsQuarantined && versionChecks == 1,
        "Automatic install launched or silently repaired a quarantined CLI")
      let repaired = try installer.installBundledCLI(from: bundled, repair: true)
      let stillQuarantined = try hasQuarantine(managed)
      let sourceQuarantined = try hasQuarantine(bundled)
      try expect(
        !repaired.installedOrUpdated && !stillQuarantined && sourceQuarantined
          && versionChecks == 2,
        "Explicit repair failed to verify the managed CLI or changed the source")

      let other = root.appendingPathComponent("other/bin/agent-secrets")
      let foreignBytes = Data("unrelated".utf8)
      try writeExecutable(foreignBytes, to: other)
      let foreignDestination = CLIInstaller(
        managedURL: other, fixtureSignature: identity, versionOutput: versionOutput)
      guard
        case .unsafeDestination = try installFailure(
          foreignDestination, from: bundled, repair: true)
      else { throw CheckFailure(description: "Explicit repair did not reject an unrelated file") }
      let preserved = try Data(contentsOf: other)
      try expect(preserved == foreignBytes, "Explicit repair overwrote an unrelated file")

      let link = other.deletingLastPathComponent().appendingPathComponent("linked-cli")
      try files.createSymbolicLink(at: link, withDestinationURL: bundled)
      let linkedDirectory = root.appendingPathComponent("linked-bin")
      try files.createSymbolicLink(
        at: linkedDirectory, withDestinationURL: bundled.deletingLastPathComponent())
      for destination in [link, linkedDirectory.appendingPathComponent("agent-secrets")] {
        let linked = CLIInstaller(
          managedURL: destination, fixtureSignature: identity, versionOutput: versionOutput)
        guard case .unsafeDestination = try installFailure(linked, from: updated, repair: true)
        else {
          throw CheckFailure(description: "Explicit repair followed a symbolic link")
        }
      }
      let linkTarget = try files.destinationOfSymbolicLink(atPath: link.path)
      let protectedBytes = try Data(contentsOf: bundled)
      let protectedQuarantine = try hasQuarantine(bundled)
      try expect(
        linkTarget == bundled.path && protectedBytes == v1 && protectedQuarantine
          && versionChecks == 2,
        "Refusing an unsafe destination modified the link or target, or launched the staged CLI")

      for failure in [
        CLIInstallError.selfTestNonzeroExit(updated, 1), .selfTestTerminated(updated, SIGTERM),
        .selfTestLaunchFailed(updated, EPERM),
      ] {
        let failing = CLIInstaller(
          managedURL: managed, fixtureSignature: identity, versionOutput: { _ in throw failure })
        let error = try installFailure(failing, from: updated)
        let prior = try Data(contentsOf: managed)
        try expect(
          error == failure && prior == v1, "Failed version check lost the prior CLI or error")
      }

      let changedDuringCheck = CLIInstaller(
        managedURL: managed, fixtureSignature: identity,
        versionOutput: { staged in
          try foreignBytes.write(to: staged)
          return try version("43")
        })
      guard case .invalidCodeSignature = try installFailure(changedDuringCheck, from: updated)
      else {
        throw CheckFailure(description: "Installer trusted a version response for changed bytes")
      }
      let priorBytes = try Data(contentsOf: managed)
      try expect(
        priorBytes == v1, "A staged CLI modified during verification replaced the prior CLI")

      // The staged update verifies, but the published copy fails its final identity check.
      let failingSwap = CLIInstaller(
        managedURL: managed,
        fixtureSignature: { url in
          if url == managed, (try? Data(contentsOf: url)) == v2 { return nil }
          return identity(url)
        }, versionOutput: versionOutput)
      guard case .invalidCodeSignature = try installFailure(failingSwap, from: updated) else {
        throw CheckFailure(description: "Failed managed signature did not reject the update")
      }
      let restored = try Data(contentsOf: managed)
      try expect(
        restored == v1, "Failed post-install verification did not restore the original CLI")
      let refreshed = try installer.installBundledCLI(from: updated)
      let refreshedBytes = try Data(contentsOf: managed)
      try expect(
        refreshed.installedOrUpdated && refreshedBytes == v2,
        "Valid update did not replace the prior CLI after rollback")
    }
  #endif

  static func checkTouchIDUnlockContract() throws {
    try expect(
      KeychainStore.touchIDFlags == .biometryCurrentSet,
      "Touch ID credentials must be invalidated by enrollment changes")
    var attempts = UnlockAttempts()
    let start = Date(timeIntervalSince1970: 1_700_000_000)
    attempts.recordPassphraseFailure(at: start)
    for _ in 0..<3 { attempts.recordTouchIDFailure(status: errSecUserCanceled) }
    attempts.recordTouchIDFailure(status: errSecAuthFailed)
    attempts.recordTouchIDFailure(status: errSecAuthFailed)
    try expect(!attempts.requiresPassphrase, "Canceled Touch ID prompts counted as failures")
    attempts.recordTouchIDSuccess()
    attempts.recordTouchIDFailure(status: errSecAuthFailed)
    attempts.recordTouchIDFailure(status: errSecAuthFailed)
    try expect(
      !attempts.requiresPassphrase && attempts.failedAttempts(at: start) == 1,
      "Touch ID success did not reset only the biometric failure count")
    attempts.recordTouchIDFailure(status: errSecAuthFailed)
    attempts = try JSONDecoder().decode(UnlockAttempts.self, from: JSONEncoder().encode(attempts))
    try expect(
      attempts.requiresPassphrase, "Third biometric failure did not persist a passphrase gate")
    attempts.recordTouchIDSuccess()
    try expect(attempts.requiresPassphrase, "A late biometric success bypassed the passphrase gate")
    attempts.recordPassphraseSuccess()
    try expect(
      !attempts.requiresPassphrase && attempts.failedAttempts(at: start) == 0,
      "Passphrase success did not clear both failure counters")

    var now = start
    for (index, delay) in [0, 0, 0, 0, 30, 60, 300, 900].enumerated() {
      attempts.recordPassphraseFailure(at: now)
      try expect(
        attempts.failedAttempts(at: now) == index + 1, "Passphrase failure count drifted")
      guard delay > 0 else {
        try expect(attempts.activeDelay(at: now) == nil, "Passphrase cooldown started too early")
        now.addTimeInterval(1)
        continue
      }
      let deadline = now.addingTimeInterval(TimeInterval(delay))
      attempts = try JSONDecoder().decode(UnlockAttempts.self, from: JSONEncoder().encode(attempts))
      try expect(
        attempts.activeDelay(at: now) == deadline
          && attempts.activeDelay(at: deadline.addingTimeInterval(-0.001)) == deadline
          && attempts.activeDelay(at: deadline) == nil,
        "Passphrase cooldown did not honor its persisted deadline at attempt \(index + 1)")
      now = deadline
    }
    try expect(
      attempts.failedAttempts(at: start.addingTimeInterval(599)) == 8
        && attempts.failedAttempts(at: start.addingTimeInterval(600)) == 7,
      "Passphrase failures did not age out individually at the ten-minute boundary")
    try expect(
      attempts.failedAttempts(at: now) == 0
        && attempts.activeDelay(at: now.addingTimeInterval(-1)) == now,
      "Expiring failure history shortened the active cooldown")
    attempts.recordPassphraseFailure(at: now)
    try expect(
      attempts.failedAttempts(at: now) == 1 && attempts.activeDelay(at: now) == nil,
      "An expired rolling window incorrectly escalated a new passphrase failure")
  }

  static func checkAgentSkillInstaller() throws {
    let root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
      "AgentSecretsSkillInstall-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: root) }

    let bundled = root.appendingPathComponent("bundle/skills/agent-secrets/SKILL.md")
    try FileManager.default.createDirectory(
      at: bundled.deletingLastPathComponent(), withIntermediateDirectories: true)
    try Data("# SecretStore skill\n".utf8).write(to: bundled)

    let customRoot = root.appendingPathComponent("custom-skills", isDirectory: true)
    let installer = AgentSkillInstaller()
    let result = try installer.installBundledSkill(from: bundled, to: .custom(customRoot))
    let installed = customRoot.appendingPathComponent("agent-secrets/SKILL.md")
    try expect(
      result.installedURL.path == installed.path,
      "Custom skill install reported the wrong destination")
    try expect(
      FileManager.default.fileExists(atPath: installed.path),
      "Custom skill install did not write SKILL.md")
    let installedText = try String(contentsOf: installed, encoding: .utf8)
    try expect(
      installedText == "# SecretStore skill\n", "Custom skill install wrote unexpected content")

    let second = try installer.installBundledSkill(from: bundled, to: .custom(customRoot))
    try expect(
      second.installedOrUpdated == false,
      "Second identical skill install should not rewrite content")

    let explicitSkillDirectory = root.appendingPathComponent(
      "explicit/agent-secrets", isDirectory: true)
    let explicit = try installer.installBundledSkill(
      from: bundled, to: .custom(explicitSkillDirectory))
    try expect(
      explicit.installedURL.path == explicitSkillDirectory.appendingPathComponent("SKILL.md").path,
      "Custom agent-secrets directory should install SKILL.md directly")

    let occupied = root.appendingPathComponent("occupied", isDirectory: true)
    try FileManager.default.createDirectory(
      at: occupied.deletingLastPathComponent(), withIntermediateDirectories: true)
    try Data("not a directory".utf8).write(to: occupied)
    do {
      _ = try installer.installBundledSkill(from: bundled, to: .custom(occupied))
      throw CheckFailure(description: "Skill installer overwrote an occupied custom root")
    } catch AgentSkillInstallError.targetDirectoryOccupied {
    }

    try expect(
      AgentSkillInstallTarget.defaultClaudeSkillsDirectory().path.hasSuffix("/.claude/skills"),
      "Claude skill target path changed unexpectedly")
    try expect(
      AgentSkillInstallTarget.defaultCodexSkillsDirectory().path.hasSuffix("/.codex/skills"),
      "Codex skill target path changed unexpectedly")
  }
  static func checkLocalDataResetModule() throws {
    let root = try repositoryRoot()
    let sourceURL = root.appendingPathComponent("Sources/AgentSecretsApp/LocalDataReset.swift")
    try expect(
      FileManager.default.fileExists(atPath: sourceURL.path), "Local data reset module is missing")
    let source = try String(contentsOf: sourceURL, encoding: .utf8)

    for required in [
      "struct LocalDataResetResult",
      "struct LocalDataReset: Sendable",
      "init(",
      "vaultActions: VaultActions",
      "appLock: AppLock = .shared",
      "func eraseAllLocalAgentSecretsData() async throws -> LocalDataResetResult",
      "deleteAllKeychainItemsForDestructiveUserReset",
      "resetLocalLockDataForDestructiveUserReset",
      "DestructiveDataReset.removeLocalFiles()",
    ] {
      try expect(
        source.contains(required),
        "Local data reset module is missing required contract: \(required)")
    }

    let clearProfilesRange = try requireRange(
      of: "try await clearSecretProfiles()", in: source,
      message: "Local data reset no longer clears Secret profiles")
    let clearAppLockRange = try requireRange(
      of: "try await clearAppLockData()", in: source,
      message: "Local data reset no longer clears app lock data")
    let removeFilesRange = try requireRange(
      of: "let removedFileArtifacts = try removeFileArtifacts()", in: source,
      message: "Local data reset no longer removes file artifacts")
    try expect(
      clearProfilesRange.lowerBound < clearAppLockRange.lowerBound,
      "Local data reset changed destructive sequence: Secret profiles must clear before app lock data"
    )
    try expect(
      clearAppLockRange.lowerBound < removeFilesRange.lowerBound,
      "Local data reset changed destructive sequence: app lock data must clear before file artifacts"
    )

    let rootReset = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
      "AgentSecretsReset-\(UUID().uuidString)", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: rootReset) }

    let support = rootReset.appendingPathComponent(
      "Application Support/AgentSecrets", isDirectory: true)
    let managed = rootReset.appendingPathComponent(
      "Group Containers/\(AgentSecretsConstants.appGroupID)/bin/agent-secrets")
    let unrelatedManaged = rootReset.appendingPathComponent(
      "Group Containers/\(AgentSecretsConstants.appGroupID)/bin/unrelated-agent-secrets")
    let socket = rootReset.appendingPathComponent("com.agentsecrets.test.sock")

    try FileManager.default.createDirectory(
      at: managed.deletingLastPathComponent(), withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
    try Data("metadata".utf8).write(to: support.appendingPathComponent("metadata.sqlite"))
    try Data("managed".utf8).write(to: managed)
    try Data("other".utf8).write(to: unrelatedManaged)
    try Data("socket".utf8).write(to: socket)

    let result = try DestructiveDataReset.removeLocalFiles(
      appSupportURL: support,
      managedCLIURL: managed,
      socketURL: socket
    )

    try expect(
      result.removedAppSupportDirectory,
      "Local data reset file removal did not report app support removal")
    try expect(
      result.removedSocket, "Local data reset file removal did not report IPC socket removal")
    try expect(
      !FileManager.default.fileExists(atPath: support.path),
      "Local data reset file removal left app support directory")
    #if APP_STORE
      try expect(!result.removedManagedCLI, "Store reset reported removing the standalone CLI")
      let preservedCLI = try Data(contentsOf: managed)
      try expect(preservedCLI == Data("managed".utf8), "Store reset changed the standalone CLI")
    #else
      try expect(
        result.removedManagedCLI, "Local data reset file removal did not report managed CLI removal"
      )
      try expect(
        !FileManager.default.fileExists(atPath: managed.path),
        "Local data reset file removal left the managed CLI")
    #endif
    try expect(
      !FileManager.default.fileExists(atPath: socket.path),
      "Local data reset file removal left IPC socket")
    try expect(
      FileManager.default.fileExists(atPath: unrelatedManaged.path),
      "Local data reset file removal removed an unrelated sibling file")
  }

  private static func requireRange(of needle: String, in haystack: String, message: String) throws
    -> Range<String.Index>
  {
    guard let range = haystack.range(of: needle) else {
      throw CheckFailure(description: message)
    }
    return range
  }

  static func checkAgentSkillContract() throws {
    let root = try repositoryRoot()
    let skillURL = root.appendingPathComponent("skills/agent-secrets/SKILL.md")
    try expect(FileManager.default.fileExists(atPath: skillURL.path), "Agent skill file is missing")
    let text = try String(contentsOf: skillURL, encoding: .utf8)

    for required in [
      "name: agent-secrets",
      "agent-secrets version --json",
      "agent-secrets profiles --json",
      "agent-secrets files --json",
      "agent-secrets call --json",
      "agent-secrets operate --json",
      "agent-secrets call --profile",
      "public_fingerprint",
      "app_store_connect_call",
      "request_context",
      "AGENTSECRETS_HARNESS_NAME",
      "AGENTSECRETS_HARNESS_SESSION_ID",
    ] {
      try expect(text.contains(required), "Agent skill missing required contract text: \(required)")
    }

    for forbiddenCommand in [
      "get-secret",
      "export-secret",
      "reveal-secret",
      "copy-secret",
      "inject-env",
      "write-dotenv",
      "print-token",
      "dump-keychain",
    ] {
      try expect(
        text.contains(forbiddenCommand),
        "Agent skill missing forbidden-command guard: \(forbiddenCommand)")
    }

    for forbiddenHeader in [
      "Authorization",
      "Cookie",
      "Proxy-Authorization",
      "X-API-Key",
      "X-Auth-Token",
      "Host",
      "Content-Length",
      "Transfer-Encoding",
      "Connection",
    ] {
      try expect(
        text.contains(forbiddenHeader),
        "Agent skill missing no-auth-header guard: \(forbiddenHeader)")
    }

    try expect(
      text.contains("secret_exposed:false"),
      "Agent skill missing secret_exposed:false response invariant")
    try expect(
      text.localizedCaseInsensitiveContains("never ask the user to paste"),
      "Agent skill missing no-raw-secret instruction")
    try expect(
      text.localizedCaseInsensitiveContains("never bypass secretstore"),
      "Agent skill missing no-bypass instruction")
    try expect(
      text.localizedCaseInsensitiveContains("do not work around"),
      "Agent skill missing fail-closed response guidance")
    try expect(
      text.localizedCaseInsensitiveContains("audit metadata"),
      "Agent skill missing request-context audit guidance")

    let packageScript = try String(
      contentsOf: root.appendingPathComponent("Scripts/package_app.sh"), encoding: .utf8)
    try expect(
      packageScript.contains("skills/agent-secrets/SKILL.md"),
      "Packaging script does not bundle the SecretStore skill file")
    let xcodeProject = try String(
      contentsOf: root.appendingPathComponent("AgentSecrets.xcodeproj/project.pbxproj"),
      encoding: .utf8)
    try expect(
      xcodeProject.contains("skills in Resources"),
      "Xcode project does not bundle the SecretStore skill resources")
  }

  static func checkIPCProtocolModule() throws {
    let request = BrokerCallRequest(
      profile: "sec_fixture", purpose: "List user", method: .GET, path: "/user",
      headers: ["Accept": "application/json"])
    let envelope = IPCEnvelope(
      command: .call, cliVersion: "0.1.0", buildID: "checks", request: request)
    let framed = try IPCProtocolCodec.encodeEnvelope(envelope)
    try expect(framed.last == 0x0A, "IPC envelope was not newline framed")
    let text = String(decoding: framed, as: UTF8.self)
    try expect(
      text.hasPrefix("{\"build_id\""), "IPC envelope was not encoded with sorted top-level keys")

    let object = try JSONSerialization.jsonObject(with: framed)
    guard let dictionary = object as? [String: Any] else {
      throw CheckFailure(description: "IPC envelope did not encode as a JSON object")
    }
    try expect(
      dictionary["protocol_version"] as? Int == AgentSecretsConstants.protocolVersion,
      "IPC envelope used the wrong protocol_version field")
    try expect(
      dictionary["command"] as? String == "call", "IPC envelope used the wrong command field")
    try expect(dictionary["cli_version"] as? String == "0.1.0", "IPC envelope omitted cli_version")
    try expect(dictionary["build_id"] as? String == "checks", "IPC envelope omitted build_id")
    try expect(dictionary["request"] is [String: Any], "IPC envelope omitted request")
    try expect(
      dictionary["secure_file_request"] == nil, "IPC envelope encoded an empty secure_file_request")

    let decoded = try IPCProtocolCodec.decodeEnvelope(framed)
    try expect(decoded == envelope, "IPC envelope did not round-trip through the shared codec")
    try expectThrowsCode(.incompatibleVersion) {
      _ = try IPCProtocolCodec.decodeEnvelope(
        Data("{\"protocol_version\":2,\"command\":\"profiles\"}".utf8))
    }

    let root = try repositoryRoot()
    let cliText = try String(
      contentsOf: root.appendingPathComponent("Sources/AgentSecretsCLI/main.swift"), encoding: .utf8
    )
    try expect(
      !cliText.contains("private struct IPCEnvelope"),
      "CLI still owns a duplicate IPC envelope implementation")
    try expect(
      !cliText.contains("private struct IPCClient"), "CLI still owns duplicate IPC socket framing")
    try expect(
      !cliText.contains("private enum Command"), "CLI still owns a duplicate IPC command enum")
    let serverText = try String(
      contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/IPCServer.swift"),
      encoding: .utf8)
    try expect(
      serverText.contains("PeerAuthenticator.authenticate"),
      "IPCServer no longer authenticates peers at the server seam")
    try expect(
      serverText.contains("IPCProtocolCodec.decodeEnvelope"),
      "IPCServer is not using the shared IPC protocol codec")
  }

}
