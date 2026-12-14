import AgentSecretsCore
import Foundation
import SQLite3

extension AgentSecretsCoreChecks {
    static func checkMetadataRulesAndRetention() async throws {
        let temp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
            "AgentSecretsChecks-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: temp) }
        let store = try MetadataStore(url: temp)
        let profile = SecretProfile(
            id: "sec_test", displayName: "GitHub", serviceType: .githubAPI,
            baseURL: "https://api.github.com", baseHost: "api.github.com", authType: .bearer,
            authHeaderName: nil)
        try await store.upsertSecretProfile(profile)
        let agent = AgentProfile(
            displayName: "agent", executablePath: "/bin/zsh", signingStatus: .unsigned,
            bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc",
            fingerprintHash: "fp")
        try await store.upsertAgentProfile(agent)
        let rule = AccessRule(
            agentID: agent.id, secretID: profile.id, method: .POST, baseHost: profile.baseHost,
            exactPath: "/repos/acme/app/issues", requestBodySHA256: "hash", authType: .bearer,
            tokenVersion: 1, scope: .persistentExact)
        try await store.upsertAccessRule(rule)
        let exactRules = ExactRules(persistence: store)
        let descriptor = ExactRequestDescriptor(
            agentFingerprintHash: agent.fingerprintHash,
            profileID: profile.id,
            method: .POST,
            baseHost: profile.baseHost,
            exactPath: rule.exactPath,
            requestBodySHA256: "hash",
            authType: .bearer,
            tokenVersion: 1
        )
        let found = try await exactRules.reusableProfileRule(for: descriptor, now: Date())
        try expect(found?.id == rule.id, "Exact active rule did not match through ExactRules")
        let linked = InFlightRegistry.shared.begin(
            agentFingerprintHash: agent.fingerprintHash, profileID: profile.id, fileID: nil)
        linked.link(ruleID: rule.id)
        let once = InFlightRegistry.shared.begin(
            agentFingerprintHash: agent.fingerprintHash, profileID: profile.id, fileID: nil)
        once.link(ruleID: nil)
        try await store.revokeRulesForSecret(secretID: profile.id, reason: "token_rotated")
        try expect(
            linked.finish() == .ruleRevoked && once.finish() == nil,
            "Revoking saved rules must spare allow-once requests")
        let revoked = try await exactRules.reusableProfileRule(for: descriptor, now: Date())
        try expect(revoked == nil, "Revoked rule still matched through ExactRules")

        let now = Date()
        try await store.insertReceipt(
            Receipt(
                occurredAt: now.addingTimeInterval(-100 * 24 * 60 * 60), source: .systemBlock,
                agentID: nil, secretID: nil, secretDisplayNameSnapshot: nil, method: nil,
                baseHost: nil, exactPath: nil, requestBodySHA256: nil, purpose: nil,
                decision: .blocked, approvalType: nil, resultStatus: nil, errorCode: .paused,
                redactionStatus: .notApplicable))
        try await store.insertReceipt(
            Receipt(
                occurredAt: now, source: .systemBlock, agentID: agent.id,
                agentDisplayNameSnapshot: "agent", agentExecutablePathSnapshot: "/bin/zsh",
                agentFingerprintHashSnapshot: "fp", harnessName: "oh-my-pi",
                harnessSessionID: "session-123", requestedAt: now, secretID: nil,
                secretDisplayNameSnapshot: nil, method: nil, baseHost: nil, exactPath: nil,
                requestBodySHA256: nil, purpose: nil, decision: .blocked, approvalType: nil,
                resultStatus: nil, errorCode: .paused, redactionStatus: .notApplicable))
        try await store.purgeReceipts(retentionDays: 30, maxRows: 1_000, now: now)
        let receipts = try await store.listReceipts(limit: 10)
        try expect(receipts.count == 1, "Retention purge did not remove old receipt")
        try expect(receipts[0].secretExposed == false, "Receipt secret_exposed must remain false")
        try expect(
            receipts[0].agentDisplayNameSnapshot == "agent",
            "Receipt did not persist agent display snapshot")
        try expect(
            receipts[0].agentExecutablePathSnapshot == "/bin/zsh",
            "Receipt did not persist agent executable snapshot")
        try expect(
            receipts[0].agentFingerprintHashSnapshot == "fp",
            "Receipt did not persist agent fingerprint snapshot")
        try expect(receipts[0].harnessName == "oh-my-pi", "Receipt did not persist harness name")
        try expect(
            receipts[0].harnessSessionID == "session-123", "Receipt did not persist harness session"
        )
        try expect(
            abs(receipts[0].requestedAt?.timeIntervalSince(now) ?? 1) < 0.001,
            "Receipt did not persist request timestamp")

        let migratedOrder = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
            "AgentSecretsMigratedReceipt-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: migratedOrder) }
        try createMigratedReceiptOrderDatabase(at: migratedOrder, now: now)
        let migratedStore = try MetadataStore(url: migratedOrder)
        let migratedReceipts = try await migratedStore.listReceipts(limit: 10)
        try expect(
            migratedReceipts.count == 1, "Migrated receipt-order database did not return receipt")
        try expect(
            migratedReceipts[0].decision == .blocked,
            "Migrated receipt-order database mapped decision incorrectly")
        try expect(
            migratedReceipts[0].redactionStatus == .notApplicable,
            "Migrated receipt-order database mapped redaction status incorrectly")
        try expect(
            migratedReceipts[0].harnessName == "oh-my-pi",
            "Migrated receipt-order database mapped harness name incorrectly")
        let migratedVersion = try await migratedStore.schemaVersion()
        try expect(
            migratedVersion == MetadataStore.schemaVersion,
            "Migrated receipt-order database did not advance schema version")
        try await migratedStore.insertReceipt(
            Receipt(
                source: .secureFileImport, agentID: nil, secretID: nil,
                secretDisplayNameSnapshot: nil, method: nil, baseHost: nil, exactPath: nil,
                requestBodySHA256: nil, purpose: "migrated secure file receipt", decision: .allowed,
                approvalType: nil, resultStatus: nil, errorCode: nil,
                redactionStatus: .notApplicable, targetKind: .secureFile,
                secureFileID: "sfl_migrated", secureFileDisplayNameSnapshot: "Migrated Secure File",
                operationType: .publicFingerprint, fileVersion: 1))
        try checkInFlightRegistry()
        try await checkMetadataInvalidation(
            store: store, agent: agent, profile: profile, rule: rule)
        try await checkLateReceiptBlock(store: store)
    }

    private static func checkInFlightRegistry() throws {
        let registry = InFlightRegistry()
        let request = registry.begin(agentFingerprintHash: "a", profileID: "target", fileID: nil)
        let other = registry.begin(agentFingerprintHash: "b", profileID: "target", fileID: nil)
        let file = registry.begin(agentFingerprintHash: "a", profileID: nil, fileID: "target")
        let signal = registry.begin(agentFingerprintHash: "callback", profileID: nil, fileID: nil)
        request.onCancel {
            if request.finish() == .ruleRevoked {
                registry.invalidate(.agentPause, agentFingerprintHash: "callback")
            }
        }
        registry.invalidate(
            .ruleRevoked, agentFingerprintHash: "a", profileID: "target", ruleID: "r")
        try expect(request.reason == nil, "Revoking an unrelated rule blocked an unlinked attempt")
        request.link(ruleID: "r")
        other.link(ruleID: "r")
        file.link(ruleID: "r")
        try expect(
            signal.finish() == .agentPause,
            "A revocation racing rule lookup did not synchronously cancel")
        try expect(
            request.finish() == .ruleRevoked && request.reason == .ruleRevoked,
            "Repeated finish lost the first reason")
        try expect(
            other.reason == nil && file.reason == nil,
            "Rule invalidation ignored its agent or target filter")

        let release = try registry.beginMutation(.tokenRotated, profileID: "target")
        let during = registry.begin(agentFingerprintHash: "a", profileID: "target", fileID: nil)
        try expect(
            other.reason == .tokenRotated && during.reason == .tokenRotated && file.reason == nil,
            "Mutation did not close just its target")
        do {
            let unexpected = try registry.beginMutation(.profileDeleted, profileID: "target")
            unexpected()
            throw CheckFailure(description: "Overlapping mutation was accepted")
        } catch AgentSecretsErrorCode.internalError {}
        release()
        let next = try registry.beginMutation(.profileDeleted, profileID: "target")
        release()
        let later = registry.begin(agentFingerprintHash: "a", profileID: "target", fileID: nil)
        next()
        let fresh = registry.begin(agentFingerprintHash: "a", profileID: "target", fileID: nil)
        try expect(
            later.finish() == .profileDeleted && fresh.finish() == nil,
            "Stale mutation release reopened the target")
        during.onCancel { registry.invalidate(.vaultLocked) }
        try expect(file.finish() == .vaultLocked, "Late callback registration missed cancellation")
        try expect(
            during.finish() == .tokenRotated && other.finish() == .tokenRotated,
            "A later cancellation replaced the initial reason")
        try expect(fresh.reason == nil, "Finished attempts remained registered")

        let finished = registry.begin(agentFingerprintHash: "a", profileID: "target", fileID: nil)
        weak var retained: InFlightRegistry.Attempt?
        do {
            let captured = registry.begin(
                agentFingerprintHash: "captured", profileID: nil, fileID: nil)
            retained = captured
            finished.onCancel { captured.finish() }
        }
        finished.finish()
        try expect(retained == nil, "Unregistering retained the cancellation handler's captures")

        let delivering = registry.begin(agentFingerprintHash: "a", profileID: "target", fileID: nil)
        do {
            let completed = registry.begin(
                agentFingerprintHash: "completed", profileID: nil, fileID: nil)
            retained = completed
            delivering.onCancel { completed.finish() }
        }
        delivering.onCancel(nil)
        try expect(retained == nil, "Delivery retained an already completed operation")
        registry.invalidate(.vaultLocked)
        try expect(
            delivering.finish() == .vaultLocked,
            "Detaching a task disabled the delivery safety check")
    }

    private static func checkMetadataInvalidation(
        store: MetadataStore, agent: AgentProfile, profile: SecretProfile, rule: AccessRule
    ) async throws {
        let file = SecureFileRecord(
            displayName: "Example", materialType: .genericPEMPrivateKey,
            encryptedBlobPath: "example.sealed", byteCount: 10, sha256: "digest",
            publicFingerprint: nil, metadata: [:])
        try await store.upsertSecureFile(file)
        func start(_ id: String? = nil, forFile: Bool = false) -> InFlightRegistry.Attempt {
            let attempt = InFlightRegistry.shared.begin(
                agentFingerprintHash: agent.fingerprintHash, profileID: forFile ? nil : profile.id,
                fileID: forFile ? file.id : nil)
            attempt.link(ruleID: id)
            return attempt
        }

        let request = start()
        let operation = start(forFile: true)
        try await store.markSecretProfileUsed(id: profile.id)
        try await store.markSecureFileUsed(id: file.id)
        try await store.upsertSecretProfile(profile)
        try await store.upsertSecureFile(file)
        try expect(
            request.reason == nil && operation.reason == nil,
            "Usage-only changes invalidated a request")
        var edited = profile
        edited.baseURL += "/v2"
        try await store.upsertSecretProfile(edited)
        try await store.upsertSecretProfile(profile)
        try expect(
            request.finish() == .tokenRotated && operation.reason == nil,
            "Transient same-version target change escaped or crossed targets")
        var replacement = file
        replacement.metadata["issuer"] = "other"
        try await store.upsertSecureFile(replacement)
        try await store.upsertSecureFile(file)
        try expect(
            operation.finish() == .fileReplaced,
            "Transient same-version file metadata change escaped")

        let rotating = start()
        let replacing = start(forFile: true)
        edited = profile
        edited.tokenVersion += 1
        replacement = file
        replacement.version += 1
        try await store.upsertSecretProfile(edited)
        try await store.upsertSecureFile(replacement)
        try await store.upsertSecretProfile(profile)
        try await store.upsertSecureFile(file)
        try expect(
            rotating.finish() == .tokenRotated && replacing.finish() == .fileReplaced,
            "Rolling back a version change revived a request")

        let paused = start()
        let unaffected = InFlightRegistry.shared.begin(
            agentFingerprintHash: "other", profileID: profile.id, fileID: nil)
        try await store.setAgentPaused(id: agent.id, paused: true, pauseUntil: nil)
        var observation = agent
        observation.displayName = "observed"
        let observed = try await store.observeAgent(observation)
        try expect(
            observed.paused && observed.displayName == agent.displayName,
            "Agent observation overwrote user-managed pause or name")
        try await store.setAgentPaused(id: agent.id, paused: false, pauseUntil: nil)
        try expect(
            paused.finish() == .agentPause && unaffected.reason == nil,
            "Agent pause did not remain latched only for its agent")
        observation.pauseUntil = .distantFuture
        let timed = start(forFile: true)
        try await store.upsertAgentProfile(observation)
        observation.paused = true
        observation.pauseUntil = Date(timeIntervalSince1970: 1_600_000_000)
        try await store.upsertAgentProfile(observation)
        let stillPaused = try await store.isAgentPaused(fingerprintHash: agent.fingerprintHash)
        let expired = try await store.agentProfile(id: agent.id)
        try expect(
            !stillPaused && expired?.pauseUntil == nil && timed.finish() == .agentPause,
            "Temporary pause was lost or did not expire")
        try await store.setSetting(key: "global_paused", value: "true")
        try await store.setSetting(key: "global_paused", value: "false")
        try expect(
            unaffected.finish() == .globalPause,
            "Pause followed immediately by resume did not block active requests")

        let operationRule = SecureFileOperationRule(
            agentID: agent.id, secretFileID: file.id, materialType: file.materialType,
            operationType: .publicFingerprint, operationDescriptorSHA256: "descriptor",
            inputSHA256: nil, fileVersion: file.version, scope: .persistentExact)
        try await store.upsertAccessRule(rule)
        try await store.upsertOperationRule(operationRule)
        let profileRuleAttempt = start(rule.id)
        let fileRuleAttempt = start(operationRule.id, forFile: true)
        let once = start(forFile: true)
        try await store.revokeRulesForAgent(agentID: agent.id, reason: "agent_revoked", at: Date())
        let stored = try await store.operationRule(id: operationRule.id)
        let access = try await store.accessRule(id: rule.id)
        try expect(
            stored?.revokedAt != nil && access?.revokedAt != nil,
            "Agent revocation missed one kind of saved rule")
        try expect(
            profileRuleAttempt.finish() == .ruleRevoked && fileRuleAttempt.finish() == .ruleRevoked
                && once.finish() == nil,
            "Agent revocation did not cancel exactly the linked requests")

        let disabled = start()
        let deleted = start(forFile: true)
        edited = profile
        edited.status = .disabled
        replacement = file
        replacement.status = .deleted
        try await store.upsertSecretProfile(edited)
        try await store.upsertSecureFile(replacement)
        try await store.upsertSecretProfile(profile)
        try await store.upsertSecureFile(file)
        try expect(
            disabled.finish() == .profileDisabled && deleted.finish() == .secureFileDeleted,
            "Restoring a target revived a blocked attempt")
    }

    private static func checkLateReceiptBlock(store: MetadataStore) async throws {
        let allowed = Receipt(
            source: .agentCall, agentID: "agent", secretID: "profile",
            secretDisplayNameSnapshot: nil, method: .GET, baseHost: "example.com", exactPath: "/",
            requestBodySHA256: nil, purpose: nil, decision: .allowed,
            approvalType: .persistentExact, resultStatus: 200, errorCode: nil,
            responseBodyBytes: 50, redactionStatus: .redacted, redactionApplied: true,
            redactionReplacements: 2, linkedRuleID: "rule", redirectCount: 1,
            finalHost: "example.com", derivedCredentialReturned: true)
        try await store.insertReceipt(allowed)
        try await store.markReceiptBlocked(id: allowed.id, reason: .agentPause)
        var denied = allowed
        denied.id = "rcp_denied"
        denied.decision = .denied
        try await store.insertReceipt(denied)
        for id in [allowed.id, denied.id, "missing"] {
            do {
                try await store.markReceiptBlocked(id: id, reason: .globalPause)
                throw CheckFailure(
                    description: "Receipt update accepted a missing, denied, or blocked receipt")
            } catch MetadataStoreError.notFound {}
        }
        guard let blocked = try await store.receipt(id: allowed.id) else {
            throw CheckFailure(description: "Late block lost the original receipt")
        }
        try expect(
            blocked.decision == .blocked && blocked.errorCode == .blockedInFlight
                && blocked.inFlightBlockReason == InFlightBlockReason.agentPause.rawValue,
            "Late block did not preserve the first reason")
        try expect(
            blocked.resultStatus == nil && blocked.responseBodyBytes == 0
                && blocked.redactionStatus == .notApplicable && !blocked.redactionApplied
                && blocked.redactionReplacements == 0 && !blocked.derivedCredentialReturned,
            "Blocked receipt retained success metadata")
        try expect(
            blocked.approvalType == allowed.approvalType
                && blocked.linkedRuleID == allowed.linkedRuleID
                && blocked.redirectCount == allowed.redirectCount
                && blocked.finalHost == allowed.finalHost,
            "Late block lost approval or redirect context")

        var undelivered = allowed
        undelivered.id = "rcp_undelivered"
        try await store.insertReceipt(undelivered)
        try await store.markReceiptFailed(id: undelivered.id, code: .responseTooLarge)
        let failed = try await store.receipt(id: undelivered.id)
        try expect(
            failed?.decision == .failed && failed?.errorCode == .responseTooLarge
                && failed?.resultStatus == nil && failed?.responseBodyBytes == 0
                && failed?.redactionStatus == .notApplicable
                && failed?.derivedCredentialReturned == false,
            "Frame failure retained an allowed result")
        try await store.markReceiptBlocked(id: undelivered.id, reason: .vaultLocked)
        let revoked = try await store.receipt(id: undelivered.id)
        try expect(
            revoked?.decision == .blocked && revoked?.errorCode == .blockedInFlight
                && revoked?.inFlightBlockReason == InFlightBlockReason.vaultLocked.rawValue,
            "Late lock did not override a failed result")
        do {
            try await store.markReceiptFailed(id: undelivered.id, code: .networkError)
            throw CheckFailure(description: "A transport failure replaced a blocked receipt")
        } catch MetadataStoreError.notFound {}
    }

    static func checkRotationMigrationV4ToV5() async throws {
        let temp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
            "AgentSecretsRotationV4-\(UUID().uuidString).sqlite")
        defer { try? FileManager.default.removeItem(at: temp) }
        let now = Date(timeIntervalSince1970: 1_710_000_000)
        let updatedAt = now.addingTimeInterval(-12_345)
        try createV4RotationReminderDatabase(at: temp, updatedAt: updatedAt)

        let store = try MetadataStore(url: temp)
        let migratedSchemaVersion = try await store.schemaVersion()
        try expect(
            migratedSchemaVersion == MetadataStore.schemaVersion,
            "v4 database did not migrate to current schema version")

        let activeProfile = try await store.secretProfile(id: "sec_v4_active")
        try expect(
            activeProfile?.rotationIntervalDays == 90,
            "Migrated profile did not get default rotation interval")
        try expect(
            abs(activeProfile?.lastRotatedAt?.timeIntervalSince(updatedAt) ?? 1) < 0.001,
            "Migrated profile lastRotatedAt did not match updatedAt")
        let deletedProfile = try await store.secretProfile(id: "sec_v4_deleted")
        try expect(
            deletedProfile?.rotationIntervalDays == nil,
            "Deleted profile should keep nil rotation interval")
        let visibleProfiles = try await store.listSecretProfiles()
        try expect(
            !visibleProfiles.contains { $0.id == "sec_v4_deleted" },
            "Deleted profile surfaced in active profile list")

        let activeFile = try await store.secureFile(id: "sfl_v4_active")
        try expect(
            activeFile?.rotationIntervalDays == 90,
            "Migrated secure file did not get default rotation interval")
        try expect(
            abs(activeFile?.lastRotatedAt?.timeIntervalSince(updatedAt) ?? 1) < 0.001,
            "Migrated secure file lastRotatedAt did not match updatedAt")
        let deletedFile = try await store.secureFile(id: "sfl_v4_deleted")
        try expect(
            deletedFile?.rotationIntervalDays == nil,
            "Deleted secure file should keep nil rotation interval")
        let visibleFiles = try await store.listSecureFiles()
        try expect(
            !visibleFiles.contains { $0.id == "sfl_v4_deleted" },
            "Deleted secure file surfaced in active file list")

        let receipts = try await store.listReceipts(limit: 10)
        try expect(receipts.count == 1, "Existing v4 receipt did not survive migration")
        try expect(
            receipts[0].agentID == "agt_v4",
            "Existing v4 receipt agent ID did not survive migration")

        let insertedProfileDate = now.addingTimeInterval(100)
        let insertedProfile = SecretProfile(
            id: "sec_v5_new",
            displayName: "New Profile",
            serviceType: .genericAPI,
            baseURL: "https://api.example.com",
            baseHost: "api.example.com",
            authType: .bearer,
            authHeaderName: nil,
            createdAt: insertedProfileDate,
            updatedAt: insertedProfileDate,
            rotationIntervalDays: 180,
            lastRotatedAt: insertedProfileDate,
            rotationSnoozedUntil: nil
        )
        try await store.upsertSecretProfile(insertedProfile)
        let reloadedProfile = try await store.secretProfile(id: insertedProfile.id)
        try expect(
            reloadedProfile?.rotationIntervalDays == 180,
            "Inserted profile rotation interval did not persist")
        try expect(
            abs(reloadedProfile?.lastRotatedAt?.timeIntervalSince(insertedProfileDate) ?? 1)
                < 0.001, "Inserted profile lastRotatedAt did not persist")

        let insertedFileDate = now.addingTimeInterval(200)
        let insertedFile = SecureFileRecord(
            id: "sfl_v5_new",
            displayName: "New Secure File",
            materialType: .genericPEMPrivateKey,
            encryptedBlobPath: "sfl_v5_new.sealed",
            byteCount: 64,
            sha256: String(repeating: "a", count: 64),
            publicFingerprint: "pub",
            metadata: [:],
            createdAt: insertedFileDate,
            updatedAt: insertedFileDate,
            rotationIntervalDays: 365,
            lastRotatedAt: insertedFileDate,
            rotationSnoozedUntil: nil
        )
        try await store.upsertSecureFile(insertedFile)
        let reloadedFile = try await store.secureFile(id: insertedFile.id)
        try expect(
            reloadedFile?.rotationIntervalDays == 365,
            "Inserted secure-file rotation interval did not persist")
        try expect(
            abs(reloadedFile?.lastRotatedAt?.timeIntervalSince(insertedFileDate) ?? 1) < 0.001,
            "Inserted secure-file lastRotatedAt did not persist")

        try await store.setSetting(key: "default_rotation_interval_days", value: "365")
        let persistedAllowedDefault = try await store.setting(key: "default_rotation_interval_days")
        try expect(
            RotationReminderPolicy.defaultIntervalDays(fromStoredValue: persistedAllowedDefault)
                == 365, "Allowed default rotation setting did not persist")
        try await store.setSetting(key: "default_rotation_interval_days", value: "invalid")
        let persistedInvalidDefault = try await store.setting(key: "default_rotation_interval_days")
        try expect(
            RotationReminderPolicy.defaultIntervalDays(fromStoredValue: persistedInvalidDefault)
                == 90, "Invalid default rotation setting did not fall back to 90")
    }

    static func checkTokenRotationReminderAndRules() async throws {
        let suffix = UUID().uuidString
        let temp = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(
            "AgentSecretsTokenRotation-\(suffix).sqlite")
        defer { try? FileManager.default.removeItem(at: temp) }
        let keychain = KeychainStore(
            secretService: "com.agentsecrets.rotation.secret.\(suffix)",
            lockService: "com.agentsecrets.rotation.lock.\(suffix)")
        let store = try MetadataStore(url: temp)
        let originalRotationDate = Date(timeIntervalSince1970: 1_700_000_000)
        let snoozedUntil = originalRotationDate.addingTimeInterval(7 * 24 * 60 * 60)
        let profile = SecretProfile(
            id: "sec_rotation",
            displayName: "Rotation Profile",
            serviceType: .genericAPI,
            baseURL: "https://api.example.com",
            baseHost: "api.example.com",
            authType: .bearer,
            authHeaderName: nil,
            createdAt: originalRotationDate,
            updatedAt: originalRotationDate,
            rotationIntervalDays: 90,
            lastRotatedAt: originalRotationDate,
            rotationSnoozedUntil: snoozedUntil
        )
        do {
            try await keychain.saveSecretString(
                "original_secret_value_12345", forProfileID: profile.id)
            try await store.upsertSecretProfile(profile)
            let agent = AgentProfile(
                displayName: "rotation-agent", executablePath: "/bin/zsh", signingStatus: .unsigned,
                bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc",
                fingerprintHash: "rotation-fp")
            try await store.upsertAgentProfile(agent)
            let rule = AccessRule(
                agentID: agent.id, secretID: profile.id, method: .GET, baseHost: profile.baseHost,
                exactPath: "/user", requestBodySHA256: nil, authType: .bearer,
                tokenVersion: profile.tokenVersion, scope: .persistentExact)
            try await store.upsertAccessRule(rule)

            let rotationDate = originalRotationDate.addingTimeInterval(91 * 24 * 60 * 60)
            let custody = SecretCustodyMutations(
                profileMetadata: store, profileSecrets: keychain,
                receiptAudit: ReceiptAudit(writer: store))
            let rotated = try await custody.rotateSecretProfileToken(
                profileID: profile.id, newSecret: Data("rotated_secret_value_12345".utf8),
                now: rotationDate)
            try expect(
                rotated.tokenVersion == profile.tokenVersion + 1,
                "Token rotation did not increment token version")
            try expect(
                abs(rotated.lastRotatedAt?.timeIntervalSince(rotationDate) ?? 1) < 0.001,
                "Token rotation did not update lastRotatedAt")
            try expect(rotated.rotationSnoozedUntil == nil, "Token rotation did not clear snooze")
            try expect(
                rotated.rotationIntervalDays == 90, "Token rotation did not preserve interval")

            let exactRules = ExactRules(persistence: store)
            let activeRuleDescriptor = ExactRequestDescriptor(
                agentFingerprintHash: agent.fingerprintHash,
                profileID: profile.id,
                method: .GET,
                baseHost: profile.baseHost,
                exactPath: "/user",
                requestBodySHA256: nil,
                authType: .bearer,
                tokenVersion: profile.tokenVersion
            )
            let activeRule = try await exactRules.reusableProfileRule(
                for: activeRuleDescriptor, now: rotationDate)
            try expect(activeRule == nil, "Token rotation did not revoke active rules")
        } catch KeychainStoreError.unexpectedStatus(-34018) {
            print(
                "Token rotation reminder runtime check skipped: host process lacks Keychain entitlement (-34018)."
            )
        }
    }

    static func createMigratedReceiptOrderDatabase(at url: URL, now: Date) throws {
        var db: OpaquePointer?
        guard
            sqlite3_open_v2(
                url.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                nil) == SQLITE_OK
        else {
            throw CheckFailure(description: "Could not open migrated receipt-order test database")
        }
        defer { sqlite3_close(db) }

        func exec(_ sql: String) throws {
            var error: UnsafeMutablePointer<CChar>?
            if sqlite3_exec(db, sql, nil, nil, &error) != SQLITE_OK {
                let message =
                    error.map { String(cString: $0) } ?? db.flatMap {
                        sqlite3_errmsg($0).map(String.init(cString:))
                    } ?? "Unknown SQLite error"
                sqlite3_free(error)
                throw CheckFailure(description: "Migrated receipt-order SQL failed: \(message)")
            }
        }

        try exec(
            """
            CREATE TABLE secret_profiles (
              id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL,
              service_type TEXT NOT NULL,
              base_url TEXT NOT NULL,
              base_host TEXT NOT NULL,
              auth_type TEXT NOT NULL,
              auth_header_name TEXT,
              token_version INTEGER NOT NULL DEFAULT 1,
              status TEXT NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              last_used_at TEXT
            );
            CREATE TABLE secret_files (
              id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL,
              material_type TEXT NOT NULL,
              encrypted_blob_path TEXT NOT NULL,
              byte_count INTEGER NOT NULL,
              sha256 TEXT NOT NULL,
              public_fingerprint TEXT,
              metadata_json TEXT NOT NULL DEFAULT '{}',
              version INTEGER NOT NULL DEFAULT 1,
              status TEXT NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              last_used_at TEXT
            );
            """
        )

        try exec(
            """
            CREATE TABLE receipts (
              id TEXT PRIMARY KEY,
              occurred_at TEXT NOT NULL,
              source TEXT NOT NULL,
              agent_id TEXT,
              secret_id TEXT,
              secret_display_name_snapshot TEXT,
              method TEXT,
              base_host TEXT,
              exact_path TEXT,
              request_body_sha256 TEXT,
              purpose TEXT,
              decision TEXT NOT NULL,
              approval_type TEXT,
              result_status INTEGER,
              error_code TEXT,
              request_body_bytes INTEGER NOT NULL DEFAULT 0,
              response_body_bytes INTEGER NOT NULL DEFAULT 0,
              redaction_status TEXT NOT NULL,
              redaction_applied INTEGER NOT NULL DEFAULT 0,
              redaction_replacements INTEGER NOT NULL DEFAULT 0,
              secret_exposed INTEGER NOT NULL DEFAULT 0,
              linked_rule_id TEXT,
              identity_mismatch_detected INTEGER NOT NULL DEFAULT 0,
              in_flight_block_reason TEXT,
              redirect_count INTEGER NOT NULL DEFAULT 0,
              final_host TEXT,
              target_kind TEXT NOT NULL DEFAULT 'profile',
              secure_file_id TEXT,
              secure_file_display_name_snapshot TEXT,
              operation_type TEXT,
              operation_descriptor_sha256 TEXT,
              operation_input_sha256 TEXT,
              file_version INTEGER,
              derived_credential_returned INTEGER NOT NULL DEFAULT 0,
              agent_display_name_snapshot TEXT,
              agent_executable_path_snapshot TEXT,
              agent_fingerprint_hash_snapshot TEXT,
              harness_name TEXT,
              harness_session_id TEXT,
              requested_at TEXT
            );
            """
        )
        let timestamp = DateCoding.string(now)
        try exec(
            """
            INSERT INTO receipts (
              id, occurred_at, source, agent_id, secret_id, secret_display_name_snapshot,
              method, base_host, exact_path, request_body_sha256, purpose, decision,
              approval_type, result_status, error_code, request_body_bytes, response_body_bytes,

              redaction_status, redaction_applied, redaction_replacements, secret_exposed,
              linked_rule_id, identity_mismatch_detected, in_flight_block_reason, redirect_count,
              final_host, target_kind, secure_file_id, secure_file_display_name_snapshot,
              operation_type, operation_descriptor_sha256, operation_input_sha256, file_version,
              derived_credential_returned, agent_display_name_snapshot, agent_executable_path_snapshot,
              agent_fingerprint_hash_snapshot, harness_name, harness_session_id, requested_at
            ) VALUES (
              'rcp_migrated', '\(timestamp)', 'agent_call', 'agt_migrated', NULL, NULL,
              'GET', 'api.example.com', '/user', NULL, 'migrated receipt mapping', 'blocked',
              NULL, NULL, 'PAUSED', 0, 0,
              'not_applicable', 0, 0, 0,
              NULL, 0, NULL, 0,
              NULL, 'profile', NULL, NULL,
              NULL, NULL, NULL, NULL,
              0, 'agent', '/bin/zsh',
              'fp', 'oh-my-pi', 'session-123', '\(timestamp)'
            );
            """
        )
        try exec("PRAGMA user_version = 3")
    }

    static func createV4RotationReminderDatabase(at url: URL, updatedAt: Date) throws {
        var db: OpaquePointer?
        guard
            sqlite3_open_v2(
                url.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                nil) == SQLITE_OK
        else {
            throw CheckFailure(description: "Could not open v4 rotation reminder test database")
        }
        defer { sqlite3_close(db) }

        func exec(_ sql: String) throws {
            var error: UnsafeMutablePointer<CChar>?
            if sqlite3_exec(db, sql, nil, nil, &error) != SQLITE_OK {
                let message =
                    error.map { String(cString: $0) } ?? db.flatMap {
                        sqlite3_errmsg($0).map(String.init(cString:))
                    } ?? "Unknown SQLite error"
                sqlite3_free(error)
                throw CheckFailure(description: "v4 rotation reminder SQL failed: \(message)")
            }
        }

        let createdAt = DateCoding.string(updatedAt.addingTimeInterval(-3600))
        let updated = DateCoding.string(updatedAt)
        try exec(
            """
            CREATE TABLE secret_profiles (
              id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL,
              service_type TEXT NOT NULL,
              base_url TEXT NOT NULL,
              base_host TEXT NOT NULL,
              auth_type TEXT NOT NULL,
              auth_header_name TEXT,
              token_version INTEGER NOT NULL DEFAULT 1,
              status TEXT NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              last_used_at TEXT
            );
            CREATE TABLE secret_files (
              id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL,
              material_type TEXT NOT NULL,
              encrypted_blob_path TEXT NOT NULL,
              byte_count INTEGER NOT NULL,
              sha256 TEXT NOT NULL,
              public_fingerprint TEXT,
              metadata_json TEXT NOT NULL DEFAULT '{}',
              version INTEGER NOT NULL DEFAULT 1,
              status TEXT NOT NULL,
              created_at TEXT NOT NULL,
              updated_at TEXT NOT NULL,
              last_used_at TEXT
            );
            CREATE TABLE agent_profiles (
              id TEXT PRIMARY KEY,
              display_name TEXT NOT NULL,
              executable_path TEXT NOT NULL,
              signing_status TEXT NOT NULL,
              bundle_identifier TEXT,
              team_identifier TEXT,
              cdhash TEXT,
              executable_sha256 TEXT,
              fingerprint_hash TEXT NOT NULL UNIQUE,
              paused INTEGER NOT NULL DEFAULT 0,
              pause_until TEXT,
              prompt_count_window_start TEXT,
              prompt_count INTEGER NOT NULL DEFAULT 0,
              first_seen_at TEXT NOT NULL,
              last_seen_at TEXT NOT NULL
            );
            CREATE TABLE access_rules (
              id TEXT PRIMARY KEY,
              agent_id TEXT NOT NULL REFERENCES agent_profiles(id),
              secret_id TEXT NOT NULL REFERENCES secret_profiles(id),
              method TEXT NOT NULL,
              base_host TEXT NOT NULL,
              exact_path TEXT NOT NULL,
              request_body_sha256 TEXT,
              auth_type TEXT NOT NULL,
              token_version INTEGER NOT NULL,
              scope TEXT NOT NULL,
              created_at TEXT NOT NULL,
              expires_at TEXT,
              revoked_at TEXT,
              revoked_reason TEXT
            );
            CREATE TABLE operation_rules (
              id TEXT PRIMARY KEY,
              agent_id TEXT NOT NULL REFERENCES agent_profiles(id),
              secret_file_id TEXT NOT NULL REFERENCES secret_files(id),
              material_type TEXT NOT NULL,
              operation_type TEXT NOT NULL,
              operation_descriptor_sha256 TEXT NOT NULL,
              input_sha256 TEXT,
              file_version INTEGER NOT NULL,
              scope TEXT NOT NULL,
              created_at TEXT NOT NULL,
              expires_at TEXT,
              revoked_at TEXT,
              revoked_reason TEXT
            );
            CREATE TABLE receipts (
              id TEXT PRIMARY KEY,
              occurred_at TEXT NOT NULL,
              source TEXT NOT NULL,
              agent_id TEXT,
              agent_display_name_snapshot TEXT,
              agent_executable_path_snapshot TEXT,
              agent_fingerprint_hash_snapshot TEXT,
              harness_name TEXT,
              harness_session_id TEXT,
              requested_at TEXT,
              secret_id TEXT,
              secret_display_name_snapshot TEXT,
              method TEXT,
              base_host TEXT,
              exact_path TEXT,
              request_body_sha256 TEXT,
              purpose TEXT,
              decision TEXT NOT NULL,
              approval_type TEXT,
              result_status INTEGER,
              error_code TEXT,
              request_body_bytes INTEGER NOT NULL DEFAULT 0,
              response_body_bytes INTEGER NOT NULL DEFAULT 0,
              redaction_status TEXT NOT NULL,
              redaction_applied INTEGER NOT NULL DEFAULT 0,
              redaction_replacements INTEGER NOT NULL DEFAULT 0,
              secret_exposed INTEGER NOT NULL DEFAULT 0,
              linked_rule_id TEXT,
              identity_mismatch_detected INTEGER NOT NULL DEFAULT 0,
              in_flight_block_reason TEXT,
              redirect_count INTEGER NOT NULL DEFAULT 0,
              final_host TEXT,
              target_kind TEXT NOT NULL DEFAULT 'profile',
              secure_file_id TEXT,
              secure_file_display_name_snapshot TEXT,
              operation_type TEXT,
              operation_descriptor_sha256 TEXT,
              operation_input_sha256 TEXT,
              file_version INTEGER,
              derived_credential_returned INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE INDEX access_rules_exact_lookup ON access_rules(agent_id, secret_id, method, base_host, exact_path, request_body_sha256, auth_type, token_version, revoked_at, expires_at);
            CREATE INDEX operation_rules_exact_lookup ON operation_rules(agent_id, secret_file_id, material_type, operation_type, operation_descriptor_sha256, input_sha256, file_version, revoked_at, expires_at);
            CREATE INDEX receipts_occurred_at ON receipts(occurred_at DESC);
            CREATE INDEX receipts_request_context ON receipts(harness_name, harness_session_id, requested_at);
            """
        )
        try exec(
            "INSERT INTO secret_profiles (id, display_name, service_type, base_url, base_host, auth_type, auth_header_name, token_version, status, created_at, updated_at, last_used_at) VALUES ('sec_v4_active', 'Migrated API', 'generic_api', 'https://api.example.com', 'api.example.com', 'bearer', NULL, 1, 'active', '\(createdAt)', '\(updated)', NULL)"
        )
        try exec(
            "INSERT INTO secret_profiles (id, display_name, service_type, base_url, base_host, auth_type, auth_header_name, token_version, status, created_at, updated_at, last_used_at) VALUES ('sec_v4_deleted', 'Deleted API', 'generic_api', 'https://api.example.com', 'api.example.com', 'bearer', NULL, 1, 'deleted', '\(createdAt)', '\(updated)', NULL)"
        )
        try exec(
            "INSERT INTO secret_files (id, display_name, material_type, encrypted_blob_path, byte_count, sha256, public_fingerprint, metadata_json, version, status, created_at, updated_at, last_used_at) VALUES ('sfl_v4_active', 'Migrated File', 'generic_pem_private_key', 'sfl_v4_active.sealed', 64, '\(String(repeating: "b", count: 64))', 'pub', '{}', 1, 'active', '\(createdAt)', '\(updated)', NULL)"
        )
        try exec(
            "INSERT INTO secret_files (id, display_name, material_type, encrypted_blob_path, byte_count, sha256, public_fingerprint, metadata_json, version, status, created_at, updated_at, last_used_at) VALUES ('sfl_v4_deleted', 'Deleted File', 'generic_pem_private_key', 'sfl_v4_deleted.sealed', 64, '\(String(repeating: "c", count: 64))', 'pub', '{}', 1, 'deleted', '\(createdAt)', '\(updated)', NULL)"
        )
        try exec(
            "INSERT INTO agent_profiles (id, display_name, executable_path, signing_status, bundle_identifier, team_identifier, cdhash, executable_sha256, fingerprint_hash, paused, pause_until, prompt_count_window_start, prompt_count, first_seen_at, last_seen_at) VALUES ('agt_v4', 'agent', '/bin/zsh', 'unsigned', NULL, NULL, NULL, 'abc', 'fp-v4', 0, NULL, NULL, 0, '\(createdAt)', '\(updated)')"
        )
        try exec(
            "INSERT INTO access_rules (id, agent_id, secret_id, method, base_host, exact_path, request_body_sha256, auth_type, token_version, scope, created_at, expires_at, revoked_at, revoked_reason) VALUES ('rul_v4', 'agt_v4', 'sec_v4_active', 'GET', 'api.example.com', '/user', NULL, 'bearer', 1, 'persistent_exact', '\(updated)', NULL, NULL, NULL)"
        )
        try exec(
            "INSERT INTO receipts (id, occurred_at, source, agent_id, agent_display_name_snapshot, agent_executable_path_snapshot, agent_fingerprint_hash_snapshot, harness_name, harness_session_id, requested_at, secret_id, secret_display_name_snapshot, method, base_host, exact_path, request_body_sha256, purpose, decision, approval_type, result_status, error_code, request_body_bytes, response_body_bytes, redaction_status, redaction_applied, redaction_replacements, secret_exposed, linked_rule_id, identity_mismatch_detected, in_flight_block_reason, redirect_count, final_host, target_kind, secure_file_id, secure_file_display_name_snapshot, operation_type, operation_descriptor_sha256, operation_input_sha256, file_version, derived_credential_returned) VALUES ('rcp_v4', '\(updated)', 'agent_call', 'agt_v4', 'agent', '/bin/zsh', 'fp-v4', 'oh-my-pi', 'session-v4', '\(updated)', 'sec_v4_active', 'Migrated API', 'GET', 'api.example.com', '/user', NULL, 'migration check', 'blocked', NULL, NULL, 'VAULT_LOCKED', 0, 0, 'not_applicable', 0, 0, 0, NULL, 0, NULL, 0, NULL, 'profile', NULL, NULL, NULL, NULL, NULL, NULL, 0)"
        )
        try exec("PRAGMA user_version = 4")
    }

}
