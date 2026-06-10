import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkReceiptAuditModule() async throws {
        let root = try repositoryRoot()
        let brokerText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/LocalBroker.swift"), encoding: .utf8)
        let flowText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/BrokeredAttemptFlow.swift"), encoding: .utf8)
        try expect(flowText.contains("ReceiptAudit"), "BrokeredAttemptFlow should own the ReceiptAudit module seam")
        let brokerConstructsReceipt = brokerText.split(separator: "\n").contains { line in
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.contains("Receipt(") && !trimmed.contains("writeReceipt(")
        }
        try expect(!brokerConstructsReceipt, "LocalBroker should route brokered-attempt receipts through BrokeredAttemptFlow and ReceiptAudit")
        let appModelText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/AppModel.swift"), encoding: .utf8)
        let vaultActionsText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/VaultActions.swift"), encoding: .utf8)
        let metadataText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/MetadataStore.swift"), encoding: .utf8)
        func hasDirectReceiptConstructor(_ text: String) -> Bool {
            text.split(separator: "\n").contains { line in
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.hasPrefix("Receipt(") || trimmed.contains("= Receipt(") || trimmed.contains("return Receipt(") || trimmed.contains("insertReceipt(Receipt(")
            }
        }
        try expect(!hasDirectReceiptConstructor(appModelText), "AppModel should not manually construct production receipts")
        try expect(!hasDirectReceiptConstructor(vaultActionsText), "VaultActions should route production receipt shaping through ReceiptAudit")
        try expect(!metadataText.contains("insertReceipt(Receipt("), "MetadataStore profile mutations should route receipt shaping through ReceiptAudit")
        try expect(!vaultActionsText.contains("ReceiptAudit.make"), "VaultActions should record receipts through ReceiptAudit instance methods")
        try expect(!metadataText.contains("ReceiptAudit.make"), "MetadataStore should not shape mutation receipts")

        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-receipt-audit", displayName: "zsh", persistentRulesAllowed: true, reparented: false)
        let profile = SecretProfile(id: "sec_receipt_audit", displayName: "Receipt Audit", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)

        let invalidContextRuntime = CheckRuntime(profiles: [profile])
        let invalidContextBroker = LocalBroker(vaultState: invalidContextRuntime, profiles: invalidContextRuntime, agents: invalidContextRuntime, exactRules: ExactRules(persistence: invalidContextRuntime), approvals: invalidContextRuntime, secrets: invalidContextRuntime, receipts: invalidContextRuntime, inFlight: invalidContextRuntime)
        let invalidContext = RequestContext(harnessName: String(repeating: "x", count: RequestContext.maxFieldLength + 1), harnessSessionID: "session-should-not-copy")
        let unknown = await invalidContextBroker.handleCall(BrokerCallRequest(profile: "missing", purpose: "Audit unknown profile", method: .GET, path: "/user", requestContext: invalidContext), peer: peer, identity: identity)
        try expect(unknown.errorCode == .unknownProfile, "Receipt audit invariant setup should return UNKNOWN_PROFILE")
        guard let profileReceipt = await invalidContextRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist profile failure receipt")
        }
        try expect(profileReceipt.targetKind == .profile, "Profile receipt target kind was not normalized")
        try expect(profileReceipt.secretExposed == false, "Profile receipt marked secret_exposed true")
        try expect(profileReceipt.secureFileID == nil, "Profile receipt leaked secure-file id field")
        try expect(profileReceipt.secureFileDisplayNameSnapshot == nil, "Profile receipt leaked secure-file display field")
        try expect(profileReceipt.operationType == nil, "Profile receipt leaked operation type")
        try expect(profileReceipt.operationDescriptorSHA256 == nil, "Profile receipt leaked operation descriptor")
        try expect(profileReceipt.operationInputSHA256 == nil, "Profile receipt leaked operation input")
        try expect(profileReceipt.fileVersion == nil, "Profile receipt leaked file version")
        try expect(profileReceipt.derivedCredentialReturned == false, "Profile receipt should not mark derived credential returned")
        try expect(profileReceipt.decision == .blocked, "Unknown-profile receipt should be blocked")
        try expect(profileReceipt.redactionStatus == .notApplicable, "Unknown-profile receipt should not require redaction")
        try expect(profileReceipt.harnessName == nil && profileReceipt.harnessSessionID == nil, "Invalid request context should not be copied into receipts")
        try expect(profileReceipt.requestedAt != nil, "ReceiptAudit did not stamp requestedAt")

        let failingRuntime = CheckRuntime(profiles: [profile])
        await failingRuntime.setApprovalOutcome(.allowOnce)
        await failingRuntime.setReceiptWriteError(.internalError)
        let failingBroker = LocalBroker(vaultState: failingRuntime, profiles: failingRuntime, agents: failingRuntime, exactRules: ExactRules(persistence: failingRuntime), approvals: failingRuntime, secrets: failingRuntime, receipts: failingRuntime, inFlight: failingRuntime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let writeFailed = await failingBroker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Fail closed on receipt write", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(writeFailed.ok == false && writeFailed.errorCode == .internalError, "Receipt write failure should fail closed with INTERNAL_ERROR")
        try expect(writeFailed.bodyText == nil, "Receipt write failure returned a response body")
        try expect(writeFailed.headers == nil, "Receipt write failure returned response headers")
        try expect(writeFailed.receiptID == nil, "Receipt write failure should not invent a receipt id")

        let fileBytes = Data("receipt-audit-file".utf8)
        let file = SecureFileRecord(id: "sfl_receipt_audit", displayName: "Receipt Audit File", materialType: .genericPEMPrivateKey, encryptedBlobPath: "ignored", byteCount: fileBytes.count, sha256: Digest.sha256Hex(fileBytes), publicFingerprint: "pub_receipt_audit", metadata: [:])
        let fileRuntime = CheckRuntime(profiles: [], secureFiles: [file], secureFileBytes: [file.id: fileBytes])
        await fileRuntime.setApprovalOutcome(.allowOnce)
        let fileBroker = LocalBroker(vaultState: fileRuntime, profiles: fileRuntime, secureFiles: fileRuntime, agents: fileRuntime, exactRules: ExactRules(persistence: fileRuntime), approvals: fileRuntime, secureFileApprovals: fileRuntime, secrets: fileRuntime, secureFileMaterials: fileRuntime, receipts: fileRuntime, inFlight: fileRuntime, secureFileInFlight: fileRuntime)
        let fileResponse = await fileBroker.handleOperateSecureFile(SecureFileOperationRequest(target: file.id, operation: .publicFingerprint, purpose: "Audit secure file receipt", requestContext: RequestContext(harnessName: "oh-my-pi", harnessSessionID: "session-receipt-audit")), peer: peer, identity: identity)
        try expect(fileResponse.ok, "Secure-file receipt audit operation failed: \(fileResponse.errorCode?.rawValue ?? "unknown")")
        guard let fileReceipt = await fileRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist secure-file success receipt")
        }
        try expect(fileReceipt.targetKind == .secureFile, "Secure-file receipt target kind was not normalized")
        try expect(fileReceipt.secretExposed == false, "Secure-file receipt marked secret_exposed true")
        try expect(fileReceipt.secretID == nil && fileReceipt.secretDisplayNameSnapshot == nil, "Secure-file receipt leaked profile target fields")
        try expect(fileReceipt.secureFileID == file.id, "Secure-file receipt missing secure file id")
        try expect(fileReceipt.secureFileDisplayNameSnapshot == file.displayName, "Secure-file receipt missing display snapshot")
        try expect(fileReceipt.operationType == .publicFingerprint, "Secure-file receipt missing operation type")
        try expect(fileReceipt.operationDescriptorSHA256 != nil, "Secure-file receipt missing descriptor hash")
        try expect(fileReceipt.operationInputSHA256 == nil, "Secure-file fingerprint receipt should not have input hash")
        try expect(fileReceipt.fileVersion == file.version, "Secure-file receipt missing file version")
        try expect(fileReceipt.derivedCredentialReturned == false, "Public fingerprint should not mark derived credential returned")
        try expect(fileReceipt.harnessName == "oh-my-pi" && fileReceipt.harnessSessionID == "session-receipt-audit", "Valid request context was not copied into secure-file receipt")

        let mutationAuditRuntime = CheckRuntime(profiles: [])
        let mutationAudit = ReceiptAudit(writer: mutationAuditRuntime)
        let rotatedReceiptID = try await mutationAudit.recordProfileTokenRotated(profile: profile)
        guard let rotatedReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist token-rotation receipt")
        }
        try expect(rotatedReceipt.id == rotatedReceiptID, "Token-rotation receipt id was not returned")
        try expect(rotatedReceipt.secretExposed == false, "Token-rotation receipt should never expose secrets")
        try expect(rotatedReceipt.targetKind == .profile && rotatedReceipt.secureFileID == nil, "Token-rotation receipt should clear secure-file fields")

        let ruleReceiptID = try await mutationAudit.recordProfileRulesRevoked(profile: profile, linkedRuleID: "rule-1")
        guard let ruleReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist rule-revoke receipt")
        }
        try expect(ruleReceipt.id == ruleReceiptID && ruleReceipt.linkedRuleID == "rule-1" && ruleReceipt.secretExposed == false, "Rule revoke receipt should link the rule id safely")

        let userTestReceiptID = try await mutationAudit.recordProfileTest(profile: profile, path: "/health", decision: .allowed, resultStatus: 204, responseBodyBytes: 12, redirectCount: 1, finalHost: profile.baseHost)
        guard let userTestReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist user-test receipt")
        }
        try expect(userTestReceipt.id == userTestReceiptID && userTestReceipt.responseBodyBytes == 12 && userTestReceipt.finalHost == profile.baseHost, "User test receipt should record response facts without bodies")

        let fileMutationReceiptID = try await mutationAudit.recordSecureFileMutation(source: .secureFileImport, file: file, purpose: "Imported secure file")
        guard let fileMutationReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist secure-file mutation receipt")
        }
        try expect(fileMutationReceipt.id == fileMutationReceiptID, "Secure-file mutation receipt id was not returned")
        try expect(fileMutationReceipt.targetKind == .secureFile && fileMutationReceipt.secretID == nil, "Secure-file mutation receipt should clear profile fields")
        try expect(fileMutationReceipt.secureFileID == file.id && fileMutationReceipt.fileVersion == file.version, "Secure-file mutation receipt should record safe file facts")

        let diagnosticsReceiptID = try await mutationAudit.recordSystemEvent(decision: .allowed, errorCode: nil, purpose: "Exported redacted local diagnostics", displayName: "Diagnostics export", redactionStatus: .clean)
        guard let diagnosticsReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist diagnostics receipt")
        }
        try expect(diagnosticsReceipt.id == diagnosticsReceiptID && diagnosticsReceipt.secretExposed == false && diagnosticsReceipt.redactionStatus == .clean, "Diagnostics receipt should be clean and non-secret")
    }

}
