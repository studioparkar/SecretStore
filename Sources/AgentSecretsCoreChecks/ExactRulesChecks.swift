import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkExactRulesModule() async throws {
        let root = try repositoryRoot()
        let brokerText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/LocalBroker.swift"), encoding: .utf8)
        try expect(brokerText.contains("ExactRules"), "LocalBroker should depend on the ExactRules module seam")
        try expect(!brokerText.contains("struct ExactRequestDescriptor"), "LocalBroker should not own profile exact-rule descriptors")
        try expect(!brokerText.contains("matchingRule(for descriptor"), "LocalBroker should not own exact-rule storage matching")
        let flowText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/BrokeredAttemptFlow.swift"), encoding: .utf8)
        let forbiddenFlowExactFragments = [
            "AccessRule(",
            "SecureFileOperationRule(",
            "method ==",
            "baseHost ==",
            "exactPath ==",
            "requestBodySHA256 ==",
            "tokenVersion ==",
            "operationDescriptorSHA256 ==",
            "inputSHA256 ==",
            "fileVersion =="
        ]
        for fragment in forbiddenFlowExactFragments {
            try expect(!flowText.contains(fragment), "BrokeredAttemptFlow should not own exact-rule matching or save semantics containing \(fragment)")
        }
        let secureFileText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/SecureFileOperations.swift"), encoding: .utf8)
        try expect(!secureFileText.contains("struct SecureFileOperationDescriptor"), "SecureFileOperations should not own secure-file exact-rule descriptors")
        let metadataText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/MetadataStore.swift"), encoding: .utf8)
        try expect(!metadataText.contains("findExactActiveRule"), "MetadataStore should not expose profile exact-rule matching helpers")
        try expect(!metadataText.contains("ExactRequestDescriptor("), "MetadataStore should not construct exact-rule descriptors")
        try expect(!metadataText.contains("SecureFileOperationExactFacts"), "MetadataStore should not construct secure-file exact facts")
        try expect(!metadataText.contains("findExactActiveOperationRule"), "MetadataStore should not expose secure-file exact-rule matching helpers")

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let profile = SecretProfile(id: "sec_exact", displayName: "Exact", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil, tokenVersion: 7)
        let file = SecureFileRecord(id: "sfl_exact", displayName: "Exact File", materialType: .appStoreConnectP8, encryptedBlobPath: "ignored", byteCount: 4, sha256: Digest.sha256Hex(Data("file".utf8)), publicFingerprint: "pub_exact", metadata: ["key_id": "ABC123DEFG", "issuer_id": UUID().uuidString], version: 3)
        let runtime = CheckRuntime(profiles: [profile], secureFiles: [file])
        let exactRules = ExactRules(persistence: runtime)
        let agent = AgentProfile(id: "agt_exact", displayName: "exact-agent", executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fp-exact")
        _ = try await runtime.upsertAgentProfile(agent)

        let bodyA = Data("alpha".utf8)
        let profileRequest = BrokerCallRequest(profile: profile.id, purpose: "Exact module", method: .POST, path: "/resource?x=1", bodyBase64: bodyA.base64EncodedString())
        let profileDescriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: profile, request: profileRequest, body: bodyA)
        let allowOnce = try await exactRules.applyProfileApprovalOutcome(.allowOnce, descriptor: profileDescriptor, persistentRulesAllowed: true, now: now)
        if case .authorized(let authorization) = allowOnce {
            try expect(authorization.linkedRuleID == nil && authorization.approvalType == .allowOnce, "Allow-once exact-rule outcome should not save a linked rule")
        } else {
            throw CheckFailure(description: "Allow-once exact-rule outcome was rejected")
        }
        let allowOnceReusable = try await exactRules.reusableProfileRule(for: profileDescriptor, now: now)
        try expect(allowOnceReusable == nil, "Allow-once should not create a reusable exact rule")

        let denied = try await exactRules.applyProfileApprovalOutcome(.deny, descriptor: profileDescriptor, persistentRulesAllowed: true, now: now)
        if case .rejected(let rejection) = denied {
            try expect(rejection.code == .approvalDenied && rejection.decision == .denied && rejection.approvalType == .denied, "Deny outcome should produce a denied exact-rule rejection")
            try expect(rejection.linkedRuleID == nil && rejection.shouldPauseAgent == false, "Deny outcome should not save a rule or request an agent pause")
        } else {
            throw CheckFailure(description: "Deny exact-rule outcome unexpectedly authorized")
        }
        let denyAndPause = try await exactRules.applyProfileApprovalOutcome(.denyAndPause, descriptor: profileDescriptor, persistentRulesAllowed: true, now: now)
        if case .rejected(let rejection) = denyAndPause {
            try expect(rejection.code == .approvalDenied && rejection.decision == .denied && rejection.approvalType == .denyAndPause, "Deny-and-pause outcome should produce a denied exact-rule rejection")
            try expect(rejection.linkedRuleID == nil && rejection.shouldPauseAgent, "Deny-and-pause outcome should request an agent pause without saving a rule")
        } else {
            throw CheckFailure(description: "Deny-and-pause exact-rule outcome unexpectedly authorized")
        }
        let savedAfterNonSavingOutcomes = await runtime.lastSavedRule()
        try expect(savedAfterNonSavingOutcomes == nil, "Non-saving exact-rule outcomes should not persist a profile rule")

        let temporary = try await exactRules.applyProfileApprovalOutcome(.temporary15m, descriptor: profileDescriptor, persistentRulesAllowed: true, now: now)
        guard case .authorized(let temporaryAuthorization) = temporary, let temporaryRuleID = temporaryAuthorization.linkedRuleID else {
            throw CheckFailure(description: "Temporary exact-rule outcome did not save a linked rule")
        }
        let lastTemporaryRule = await runtime.lastSavedRule()
        let temporaryRule = try requireDate(lastTemporaryRule?.expiresAt, "Temporary exact rule did not set expires_at")
        try expect(abs(temporaryRule.timeIntervalSince(now.addingTimeInterval(ExactRules.temporaryRuleTTL))) < 0.001, "Temporary exact rule did not use the 15m expiry")
        let temporaryReusable = try await exactRules.reusableProfileRule(for: profileDescriptor, now: now)
        try expect(temporaryReusable?.id == temporaryRuleID, "Identical profile descriptor did not reuse temporary exact rule")

        let changedBodyDescriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: profile, request: profileRequest, body: Data("beta".utf8))
        let changedBodyReusable = try await exactRules.reusableProfileRule(for: changedBodyDescriptor, now: now)
        try expect(changedBodyReusable == nil, "Changed body hash reused a profile exact rule")

        let changedPathRequest = BrokerCallRequest(profile: profile.id, purpose: "Exact module", method: .POST, path: "/resource?x=2", bodyBase64: bodyA.base64EncodedString())
        let changedPathDescriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: profile, request: changedPathRequest, body: bodyA)
        let changedPathReusable = try await exactRules.reusableProfileRule(for: changedPathDescriptor, now: now)
        try expect(changedPathReusable == nil, "Changed exact path including query reused a profile exact rule")
        let changedMethodRequest = BrokerCallRequest(profile: profile.id, purpose: "Exact module", method: .PUT, path: profileRequest.path, bodyBase64: bodyA.base64EncodedString())
        let changedMethodDescriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: profile, request: changedMethodRequest, body: bodyA)
        let changedMethodReusable = try await exactRules.reusableProfileRule(for: changedMethodDescriptor, now: now)
        try expect(changedMethodReusable == nil, "Changed HTTP method reused a profile exact rule")
        var customAuthProfile = profile
        customAuthProfile.authType = .customHeader
        customAuthProfile.authHeaderName = "X-AgentSecrets-Token"
        let changedAuthDescriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: customAuthProfile, request: profileRequest, body: bodyA)
        let changedAuthReusable = try await exactRules.reusableProfileRule(for: changedAuthDescriptor, now: now)
        try expect(changedAuthReusable == nil, "Changed auth type reused a profile exact rule")
        var rotatedProfile = profile
        rotatedProfile.tokenVersion += 1
        let rotatedDescriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: rotatedProfile, request: profileRequest, body: bodyA)
        let rotatedReusable = try await exactRules.reusableProfileRule(for: rotatedDescriptor, now: now)
        try expect(rotatedReusable == nil, "Changed token version reused a profile exact rule")
        let otherAgentDescriptor = ExactRequestDescriptor(agentFingerprintHash: "fp-other", profile: profile, request: profileRequest, body: bodyA)
        let otherAgentReusable = try await exactRules.reusableProfileRule(for: otherAgentDescriptor, now: now)
        try expect(otherAgentReusable == nil, "Different agent fingerprint reused a profile exact rule")
        let expiredTemporaryReusable = try await exactRules.reusableProfileRule(for: profileDescriptor, now: now.addingTimeInterval(ExactRules.temporaryRuleTTL + 1))
        try expect(expiredTemporaryReusable == nil, "Expired temporary exact rule was reused")

        let persistent = try await exactRules.applyProfileApprovalOutcome(.persistentExact, descriptor: profileDescriptor, persistentRulesAllowed: true, now: now)
        guard case .authorized(let persistentAuthorization) = persistent, let persistentRuleID = persistentAuthorization.linkedRuleID else {
            throw CheckFailure(description: "Persistent exact-rule outcome did not save a linked rule")
        }
        let lastPersistentRule = await runtime.lastSavedRule()
        try expect(lastPersistentRule?.expiresAt == nil, "Persistent exact rule should not set expires_at")
        let persistentReusable = try await exactRules.reusableProfileRule(for: profileDescriptor, now: now)
        try expect(persistentReusable?.id == persistentRuleID, "Persistent exact rule should be preferred over an active temporary rule")
        await runtime.revokeAccessRule(id: persistentRuleID, at: now.addingTimeInterval(1))
        let fallbackTemporaryReusable = try await exactRules.reusableProfileRule(for: profileDescriptor, now: now.addingTimeInterval(2))
        try expect(fallbackTemporaryReusable?.id == temporaryRuleID, "Revoked persistent exact rule should be excluded while an active temporary rule remains reusable")
        await runtime.revokeAccessRule(id: temporaryRuleID, at: now.addingTimeInterval(3))
        let revokedProfileReusable = try await exactRules.reusableProfileRule(for: profileDescriptor, now: now.addingTimeInterval(4))
        try expect(revokedProfileReusable == nil, "Revoked profile exact rules were reused")

        let deniedPersistent = try await exactRules.applyProfileApprovalOutcome(.persistentExact, descriptor: profileDescriptor, persistentRulesAllowed: false, now: now)
        if case .rejected(let rejection) = deniedPersistent {
            try expect(rejection.code == .approvalDenied && rejection.decision == .denied, "Persistent disallowed outcome should be denied")
        } else {
            throw CheckFailure(description: "Persistent disallowed outcome unexpectedly authorized")
        }

        let secureBody = Data("secure-input".utf8)
        let secureRequest = SecureFileOperationRequest(target: file.id, operation: .appStoreConnectCall, purpose: "Exact secure file", method: .GET, path: "/v1/apps", headers: ["Accept": "application/json"], bodyBase64: secureBody.base64EncodedString())
        let secureCatalog = SecureFileOperationCatalog()
        let secureDescriptor = try secureCatalog.prepare(request: secureRequest, file: file, agentFingerprintHash: agent.fingerprintHash, body: secureBody).descriptor
        let secureAllowOnce = try await exactRules.applySecureFileApprovalOutcome(.allowOnce, descriptor: secureDescriptor, persistentRulesAllowed: true, now: now)
        if case .authorized(let authorization) = secureAllowOnce {
            try expect(authorization.linkedRuleID == nil && authorization.approvalType == .allowOnce, "Secure-file allow-once outcome should not save a linked rule")
        } else {
            throw CheckFailure(description: "Secure-file allow-once exact-rule outcome was rejected")
        }
        let secureSavedAfterAllowOnce = await runtime.lastSavedOperationRule()
        try expect(secureSavedAfterAllowOnce == nil, "Secure-file allow-once should not persist an operation rule")
        let secureDeniedPersistent = try await exactRules.applySecureFileApprovalOutcome(.persistentExact, descriptor: secureDescriptor, persistentRulesAllowed: false, now: now)
        if case .rejected(let rejection) = secureDeniedPersistent {
            try expect(rejection.code == .approvalDenied && rejection.decision == .denied, "Secure-file persistent disallowed outcome should be denied")
        } else {
            throw CheckFailure(description: "Secure-file persistent disallowed outcome unexpectedly authorized")
        }
        let secureSavedAfterDeniedPersistent = await runtime.lastSavedOperationRule()
        try expect(secureSavedAfterDeniedPersistent == nil, "Secure-file persistent disallowed outcome should not persist an operation rule")

        let secureTemporary = try await exactRules.applySecureFileApprovalOutcome(.temporary15m, descriptor: secureDescriptor, persistentRulesAllowed: true, now: now)
        guard case .authorized(let secureAuthorization) = secureTemporary, let secureRuleID = secureAuthorization.linkedRuleID else {
            throw CheckFailure(description: "Secure-file temporary exact-rule outcome did not save a linked rule")
        }
        let secureReusable = try await exactRules.reusableSecureFileRule(for: secureDescriptor, now: now)
        try expect(secureReusable?.id == secureRuleID, "Identical secure-file descriptor did not reuse temporary exact rule")
        let changedInputDescriptor = try secureCatalog.prepare(request: secureRequest, file: file, agentFingerprintHash: agent.fingerprintHash, body: Data("changed".utf8)).descriptor
        let changedInputReusable = try await exactRules.reusableSecureFileRule(for: changedInputDescriptor, now: now)
        try expect(changedInputReusable == nil, "Changed secure-file input hash reused an exact rule")
        let changedDescriptorRequest = SecureFileOperationRequest(target: file.id, operation: .appStoreConnectCall, purpose: "Exact secure file", method: .GET, path: "/v1/builds", headers: ["Accept": "application/json"], bodyBase64: secureBody.base64EncodedString())
        let changedOperationDescriptor = try secureCatalog.prepare(request: changedDescriptorRequest, file: file, agentFingerprintHash: agent.fingerprintHash, body: secureBody).descriptor
        let changedOperationReusable = try await exactRules.reusableSecureFileRule(for: changedOperationDescriptor, now: now)
        try expect(changedOperationReusable == nil, "Changed secure-file operation descriptor reused an exact rule")
        var replacedDescriptor = secureDescriptor
        replacedDescriptor.fileVersion += 1
        let replacedReusable = try await exactRules.reusableSecureFileRule(for: replacedDescriptor, now: now)
        try expect(replacedReusable == nil, "Changed secure-file version reused an exact rule")
        let expiredSecureReusable = try await exactRules.reusableSecureFileRule(for: secureDescriptor, now: now.addingTimeInterval(ExactRules.temporaryRuleTTL + 1))
        try expect(expiredSecureReusable == nil, "Expired secure-file temporary exact rule was reused")
        let securePersistent = try await exactRules.applySecureFileApprovalOutcome(.persistentExact, descriptor: secureDescriptor, persistentRulesAllowed: true, now: now)
        guard case .authorized(let securePersistentAuthorization) = securePersistent, let securePersistentRuleID = securePersistentAuthorization.linkedRuleID else {
            throw CheckFailure(description: "Secure-file persistent exact-rule outcome did not save a linked rule")
        }
        let lastSecurePersistentRule = await runtime.lastSavedOperationRule()
        try expect(lastSecurePersistentRule?.expiresAt == nil, "Secure-file persistent exact rule should not set expires_at")
        let persistentSecureReusable = try await exactRules.reusableSecureFileRule(for: secureDescriptor, now: now)
        try expect(persistentSecureReusable?.id == securePersistentRuleID, "Secure-file persistent exact rule should be preferred over an active temporary rule")
        await runtime.revokeSecureFileRule(id: securePersistentRuleID, at: now.addingTimeInterval(1))
        let fallbackSecureReusable = try await exactRules.reusableSecureFileRule(for: secureDescriptor, now: now.addingTimeInterval(2))
        try expect(fallbackSecureReusable?.id == secureRuleID, "Revoked secure-file persistent exact rule should fall back to an active temporary rule")
        await runtime.revokeSecureFileRule(id: secureRuleID, at: now.addingTimeInterval(3))
        let revokedSecureReusable = try await exactRules.reusableSecureFileRule(for: secureDescriptor, now: now.addingTimeInterval(4))
        try expect(revokedSecureReusable == nil, "Revoked secure-file exact rules were reused")
    }

}
