import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkKeychainAndAppLock() async throws {
        let suffix = UUID().uuidString
        let keychain = KeychainStore(secretService: "com.agentsecrets.check.secret.\(suffix)", lockService: "com.agentsecrets.check.lock.\(suffix)")
        let profileID = "sec_\(suffix)"
        do {
            try await keychain.saveSecretString("check_secret_value_12345", forProfileID: profileID)
            let saved = try await keychain.loadSecretString(forProfileID: profileID)
            try expect(saved == "check_secret_value_12345", "Keychain secret load mismatch")
            try await keychain.updateSecret(Data("rotated_secret_value_12345".utf8), forProfileID: profileID)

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
            try expect(afterPostTimeoutActivity == true, "Post-timeout activity revived an expired idle session")
            let committedIdleLock = await lock.lockIfIdleElapsed(now: idleBase.addingTimeInterval(303))
            try expect(committedIdleLock == true, "lockIfIdleElapsed did not report the elapsed idle window")
            await lock.noteActivity(now: idleBase.addingTimeInterval(304))
            let persistedHardLock = await lock.state().isLocked
            try expect(persistedHardLock == true, "Committed idle lock did not persist through later activity")
            await lock.lock()
            let relocked = await lock.state()
            try expect(relocked.isLocked == true, "AppLock did not relock")
            try await lock.resetLocalLockDataForDestructiveUserReset()
        } catch KeychainStoreError.unexpectedStatus(-34018) {
            print("Keychain runtime check skipped: host process lacks Keychain entitlement (-34018).")
        }
    }

    static func checkDiagnosticsExport() async throws {
        let database = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AgentSecretsDiagnostics-\(UUID().uuidString).sqlite")
        let exportURL = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AgentSecretsDiagnostics-\(UUID().uuidString)")
        defer {
            try? FileManager.default.removeItem(at: database)
            try? FileManager.default.removeItem(at: exportURL)
        }
        let store = try MetadataStore(url: database)
        let profile = SecretProfile(id: "sec_diag", displayName: "Diagnostic Profile", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        try await store.upsertSecretProfile(profile)
        try await store.setSetting(key: "receipt_retention_days", value: "90")
        try await store.insertReceipt(Receipt(source: .agentCall, agentID: nil, secretID: profile.id, secretDisplayNameSnapshot: profile.displayName, method: .GET, baseHost: profile.baseHost, exactPath: "/user", requestBodySHA256: nil, purpose: "diagnostic export check", decision: .blocked, approvalType: nil, resultStatus: nil, errorCode: .vaultLocked, redactionStatus: .notApplicable))
        let result = try await DiagnosticsExporter().export(to: exportURL, metadataStore: store, appVersion: "checks")
        try expect(result.fileURLs.count == 4, "Diagnostics exporter did not create all expected files")
        for file in result.fileURLs {
            let text = try String(contentsOf: file, encoding: .utf8)
            try expect(!text.localizedCaseInsensitiveContains("secret_value"), "Diagnostics export leaked a secret-like value")
            try expect(!text.localizedCaseInsensitiveContains("authorization"), "Diagnostics export leaked auth header field")
            try expect(!text.localizedCaseInsensitiveContains("keychain"), "Diagnostics export leaked Keychain reference")
        }
    }
    static func checkCLIInstaller() throws {
        let root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AgentSecretsInstall-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let bundled = root.appendingPathComponent("bundle/bin/agent-secrets")
        let managed = root.appendingPathComponent("support/bin/agent-secrets")
        let shim = root.appendingPathComponent("home/.local/bin/agent-secrets")
        try FileManager.default.createDirectory(at: bundled.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("agent-secrets-binary".utf8).write(to: bundled)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: bundled.path)

        let installer = try CLIInstaller(managedURL: managed, shimURL: shim)
        let result = try installer.installBundledCLI(from: bundled)
        try expect(FileManager.default.fileExists(atPath: managed.path), "Managed CLI was not copied")
        let shimIsSymlink = try shim.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink == true
        try expect(shimIsSymlink, "Shim was not a symlink")
        try expect(result.installedManagedBinary == true, "Install result did not report managed install")
        let second = try installer.installBundledCLI(from: bundled)
        try expect(second.installedManagedBinary == false, "Second identical install should not recopy managed binary")

        let occupied = root.appendingPathComponent("occupied/agent-secrets")
        try FileManager.default.createDirectory(at: occupied.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("other-binary".utf8).write(to: occupied)
        do {
            _ = try CLIInstaller(managedURL: managed, shimURL: occupied).installBundledCLI(from: bundled)
            throw CheckFailure(description: "Installer overwrote occupied non-AgentSecrets target")
        } catch CLIInstallError.targetOccupied {
        }
    }

    static func checkTouchIDUnlockContract() throws {
        let root = try repositoryRoot()
        let appModelURL = root.appendingPathComponent("Sources/AgentSecretsApp/AppModel.swift")
        let appModelSource = try String(contentsOf: appModelURL, encoding: .utf8)
        try expect(appModelSource.contains("settings.touchIDEnabled = true"), "Successful Touch ID unlock should preserve the enabled UI state")
        try expect(!appModelSource.contains("settings.touchIDEnabled = (await appLock.state()).touchIDEnabled"), "Successful Touch ID unlock must not re-probe protected Keychain metadata")
        guard let unlockStart = appModelSource.range(of: "func unlockWithTouchID(auto: Bool = false)"),
              let unlockEnd = appModelSource.range(of: "func setTouchIDEnabled", range: unlockStart.upperBound..<appModelSource.endIndex) else {
            throw CheckFailure(description: "Could not locate Touch ID unlock implementation")
        }
        let unlockSource = String(appModelSource[unlockStart.lowerBound..<unlockEnd.lowerBound])
        try expect(unlockSource.contains("touchIDAuthenticationNotCompleted"), "Touch ID unlock should treat canceled authentication as a non-disabling fallback")
        try expect(!unlockSource.contains("settings.touchIDEnabled = false"), "Touch ID unlock failures must not disable Touch ID")
        try expect(appModelSource.contains("try await appLock.disableTouchIDUnlock()"), "Explicit Settings disable should still remove the Touch ID item")

        let keychainURL = root.appendingPathComponent("Sources/AgentSecretsCore/KeychainStore.swift")
        let keychainSource = try String(contentsOf: keychainURL, encoding: .utf8)
        try expect(keychainSource.contains("requiresUserPresence ? [.biometryAny] : []"), "Touch ID lock items should use biometryAny")
        try expect(!keychainSource.contains(".biometryCurrentSet"), "Touch ID lock items should not be invalidated by biometric set changes")
        try expect(keychainSource.contains("KeychainStoreError.authenticationNotCompleted"), "Canceled Touch ID prompts should not be reported as missing Keychain items")
        try expect(keychainSource.contains("lockItemExists(account: account)"), "Prompted Keychain reads should re-check item existence before reporting item-not-found")
    }

    static func checkAgentSkillInstaller() throws {
        let root = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AgentSecretsSkillInstall-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let bundled = root.appendingPathComponent("bundle/skills/agent-secrets/SKILL.md")
        try FileManager.default.createDirectory(at: bundled.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("# SecretStore skill\n".utf8).write(to: bundled)

        let customRoot = root.appendingPathComponent("custom-skills", isDirectory: true)
        let installer = AgentSkillInstaller()
        let result = try installer.installBundledSkill(from: bundled, to: .custom(customRoot))
        let installed = customRoot.appendingPathComponent("agent-secrets/SKILL.md")
        try expect(result.installedURL.path == installed.path, "Custom skill install reported the wrong destination")
        try expect(FileManager.default.fileExists(atPath: installed.path), "Custom skill install did not write SKILL.md")
        let installedText = try String(contentsOf: installed, encoding: .utf8)
        try expect(installedText == "# SecretStore skill\n", "Custom skill install wrote unexpected content")

        let second = try installer.installBundledSkill(from: bundled, to: .custom(customRoot))
        try expect(second.installedOrUpdated == false, "Second identical skill install should not rewrite content")

        let explicitSkillDirectory = root.appendingPathComponent("explicit/agent-secrets", isDirectory: true)
        let explicit = try installer.installBundledSkill(from: bundled, to: .custom(explicitSkillDirectory))
        try expect(explicit.installedURL.path == explicitSkillDirectory.appendingPathComponent("SKILL.md").path, "Custom agent-secrets directory should install SKILL.md directly")

        let occupied = root.appendingPathComponent("occupied", isDirectory: true)
        try FileManager.default.createDirectory(at: occupied.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("not a directory".utf8).write(to: occupied)
        do {
            _ = try installer.installBundledSkill(from: bundled, to: .custom(occupied))
            throw CheckFailure(description: "Skill installer overwrote an occupied custom root")
        } catch AgentSkillInstallError.targetDirectoryOccupied {
        }

        try expect(AgentSkillInstallTarget.defaultClaudeSkillsDirectory().path.hasSuffix("/.claude/skills"), "Claude skill target path changed unexpectedly")
        try expect(AgentSkillInstallTarget.defaultCodexSkillsDirectory().path.hasSuffix("/.codex/skills"), "Codex skill target path changed unexpectedly")
    }
    static func checkLocalDataResetModule() throws {
        let root = try repositoryRoot()
        let sourceURL = root.appendingPathComponent("Sources/AgentSecretsApp/LocalDataReset.swift")
        try expect(FileManager.default.fileExists(atPath: sourceURL.path), "Local data reset module is missing")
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
            "DestructiveDataReset.removeLocalFiles()"
        ] {
            try expect(source.contains(required), "Local data reset module is missing required contract: \(required)")
        }

        let clearProfilesRange = try requireRange(of: "try await clearSecretProfiles()", in: source, message: "Local data reset no longer clears Secret profiles")
        let clearAppLockRange = try requireRange(of: "try await clearAppLockData()", in: source, message: "Local data reset no longer clears app lock data")
        let removeFilesRange = try requireRange(of: "let removedFileArtifacts = try removeFileArtifacts()", in: source, message: "Local data reset no longer removes file artifacts")
        try expect(clearProfilesRange.lowerBound < clearAppLockRange.lowerBound, "Local data reset changed destructive sequence: Secret profiles must clear before app lock data")
        try expect(clearAppLockRange.lowerBound < removeFilesRange.lowerBound, "Local data reset changed destructive sequence: app lock data must clear before file artifacts")

        let rootReset = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AgentSecretsReset-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: rootReset) }

        let support = rootReset.appendingPathComponent("Application Support/AgentSecrets", isDirectory: true)
        let managed = support.appendingPathComponent("bin/agent-secrets")
        let shim = rootReset.appendingPathComponent("home/.local/bin/agent-secrets")
        let unrelatedManaged = rootReset.appendingPathComponent("other/agent-secrets")
        let unrelatedShim = rootReset.appendingPathComponent("home/.local/bin/unrelated-agent-secrets")
        let socket = rootReset.appendingPathComponent("com.agentsecrets.test.sock")

        try FileManager.default.createDirectory(at: managed.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: shim.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: unrelatedManaged.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data("metadata".utf8).write(to: support.appendingPathComponent("metadata.sqlite"))
        try Data("managed".utf8).write(to: managed)
        try Data("other".utf8).write(to: unrelatedManaged)
        try Data("socket".utf8).write(to: socket)
        try FileManager.default.createSymbolicLink(at: shim, withDestinationURL: managed)
        try FileManager.default.createSymbolicLink(at: unrelatedShim, withDestinationURL: unrelatedManaged)

        let result = try DestructiveDataReset.removeLocalFiles(
            appSupportURL: support,
            managedCLIURL: managed,
            userShimURL: shim,
            socketURL: socket
        )

        try expect(result.removedAppSupportDirectory, "Local data reset file removal did not report app support removal")
        try expect(result.removedUserShim, "Local data reset file removal did not remove the owned user shim")
        try expect(result.removedSocket, "Local data reset file removal did not remove IPC socket")
        try expect(!FileManager.default.fileExists(atPath: support.path), "Local data reset file removal left app support directory")
        try expect(!FileManager.default.fileExists(atPath: shim.path), "Local data reset file removal left owned user shim")
        try expect(!FileManager.default.fileExists(atPath: socket.path), "Local data reset file removal left IPC socket")
        try expect((try? unrelatedShim.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true, "Local data reset file removal removed unrelated shim")
    }
    
    private static func requireRange(of needle: String, in haystack: String, message: String) throws -> Range<String.Index> {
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
            "dump-keychain"
        ] {
            try expect(text.contains(forbiddenCommand), "Agent skill missing forbidden-command guard: \(forbiddenCommand)")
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
            "Connection"
        ] {
            try expect(text.contains(forbiddenHeader), "Agent skill missing no-auth-header guard: \(forbiddenHeader)")
        }

        try expect(text.contains("secret_exposed:false"), "Agent skill missing secret_exposed:false response invariant")
        try expect(text.localizedCaseInsensitiveContains("never ask the user to paste"), "Agent skill missing no-raw-secret instruction")
        try expect(text.localizedCaseInsensitiveContains("never bypass secretstore"), "Agent skill missing no-bypass instruction")
        try expect(text.localizedCaseInsensitiveContains("do not work around"), "Agent skill missing fail-closed response guidance")
        try expect(text.localizedCaseInsensitiveContains("audit metadata"), "Agent skill missing request-context audit guidance")

        let packageScript = try String(contentsOf: root.appendingPathComponent("Scripts/package_app.sh"), encoding: .utf8)
        try expect(packageScript.contains("skills/agent-secrets/SKILL.md"), "Packaging script does not bundle the SecretStore skill file")
        let xcodeProject = try String(contentsOf: root.appendingPathComponent("AgentSecrets.xcodeproj/project.pbxproj"), encoding: .utf8)
        try expect(xcodeProject.contains("skills in Resources"), "Xcode project does not bundle the SecretStore skill resources")
    }

    static func checkCLISignatureMetadata() throws {
        let info: [String: Any] = [
            "AgentSecretsCLIBundleIdentifier": "com.agentsecrets.cli",
            "AgentSecretsCLITeamIdentifier": "TEAM123456",
            "AgentSecretsCLIDesignatedRequirement": "identifier \"com.agentsecrets.cli\" and anchor apple generic"
        ]
        let metadata = CLISignatureMetadataResolver.infoDictionaryMetadata(info)
        try expect(metadata?.bundleIdentifier == "com.agentsecrets.cli", "CLI signature metadata did not read bundle identifier")
        try expect(metadata?.teamIdentifier == "TEAM123456", "CLI signature metadata did not read team identifier")
        try expect(metadata?.designatedRequirement.contains("identifier \"com.agentsecrets.cli\"") == true, "CLI signature metadata did not read designated requirement")
        try expect(CLISignatureMetadataResolver.infoDictionaryMetadata([:]) == nil, "Incomplete CLI signature metadata should not resolve")
    }

    static func checkIPCProtocolModule() throws {
        let request = BrokerCallRequest(profile: "sec_fixture", purpose: "List user", method: .GET, path: "/user", headers: ["Accept": "application/json"])
        let envelope = IPCEnvelope(command: .call, cliVersion: "0.1.0", buildID: "checks", request: request)
        let framed = try IPCProtocolCodec.encodeEnvelope(envelope)
        try expect(framed.last == 0x0A, "IPC envelope was not newline framed")
        let text = String(decoding: framed, as: UTF8.self)
        try expect(text.hasPrefix("{\"build_id\""), "IPC envelope was not encoded with sorted top-level keys")

        let object = try JSONSerialization.jsonObject(with: framed)
        guard let dictionary = object as? [String: Any] else {
            throw CheckFailure(description: "IPC envelope did not encode as a JSON object")
        }
        try expect(dictionary["protocol_version"] as? Int == AgentSecretsConstants.protocolVersion, "IPC envelope used the wrong protocol_version field")
        try expect(dictionary["command"] as? String == "call", "IPC envelope used the wrong command field")
        try expect(dictionary["cli_version"] as? String == "0.1.0", "IPC envelope omitted cli_version")
        try expect(dictionary["build_id"] as? String == "checks", "IPC envelope omitted build_id")
        try expect(dictionary["request"] is [String: Any], "IPC envelope omitted request")
        try expect(dictionary["secure_file_request"] == nil, "IPC envelope encoded an empty secure_file_request")

        let decoded = try IPCProtocolCodec.decodeEnvelope(framed)
        try expect(decoded == envelope, "IPC envelope did not round-trip through the shared codec")
        try expectThrowsCode(.incompatibleVersion) {
            _ = try IPCProtocolCodec.decodeEnvelope(Data("{\"protocol_version\":2,\"command\":\"profiles\"}".utf8))
        }

        let root = try repositoryRoot()
        let cliText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCLI/main.swift"), encoding: .utf8)
        try expect(!cliText.contains("private struct IPCEnvelope"), "CLI still owns a duplicate IPC envelope implementation")
        try expect(!cliText.contains("private struct IPCClient"), "CLI still owns duplicate IPC socket framing")
        try expect(!cliText.contains("private enum Command"), "CLI still owns a duplicate IPC command enum")
        let serverText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/IPCServer.swift"), encoding: .utf8)
        try expect(serverText.contains("PeerAuthenticator.authenticate"), "IPCServer no longer authenticates peers at the server seam")
        try expect(serverText.contains("IPCProtocolCodec.decodeEnvelope"), "IPCServer is not using the shared IPC protocol codec")
    }

}
