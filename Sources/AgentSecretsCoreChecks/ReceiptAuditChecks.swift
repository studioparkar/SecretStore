@_spi(Checks) import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkReceiptAuditModule() async throws {
        let root = try repositoryRoot()
        let brokerText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/LocalBroker.swift"),
            encoding: .utf8)
        let flowText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsCore/BrokeredAttemptFlow.swift"), encoding: .utf8)
        try expect(
            flowText.contains("ReceiptAudit"),
            "BrokeredAttemptFlow should own the ReceiptAudit module seam")
        let brokerConstructsReceipt = brokerText.split(separator: "\n").contains { line in
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.contains("Receipt(") && !trimmed.contains("writeReceipt(")
        }
        try expect(
            !brokerConstructsReceipt,
            "LocalBroker should route brokered-attempt receipts through BrokeredAttemptFlow and ReceiptAudit"
        )
        let appModelText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/AppModel.swift"),
            encoding: .utf8)
        let vaultActionsText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/VaultActions.swift"),
            encoding: .utf8)
        let metadataText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/MetadataStore.swift"),
            encoding: .utf8)
        func hasDirectReceiptConstructor(_ text: String) -> Bool {
            text.split(separator: "\n").contains { line in
                let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.hasPrefix("Receipt(") || trimmed.contains("= Receipt(")
                    || trimmed.contains("return Receipt(")
                    || trimmed.contains("insertReceipt(Receipt(")
            }
        }
        try expect(
            !hasDirectReceiptConstructor(appModelText),
            "AppModel should not manually construct production receipts")
        try expect(
            !hasDirectReceiptConstructor(vaultActionsText),
            "VaultActions should route production receipt shaping through ReceiptAudit")
        try expect(
            !metadataText.contains("insertReceipt(Receipt("),
            "MetadataStore profile mutations should route receipt shaping through ReceiptAudit")
        try expect(
            !vaultActionsText.contains("ReceiptAudit.make"),
            "VaultActions should record receipts through ReceiptAudit instance methods")
        try expect(
            !metadataText.contains("ReceiptAudit.make"),
            "MetadataStore should not shape mutation receipts")

        let peer = IPCPeer(
            uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets",
            signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(
            pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh",
            signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil,
            executableSHA256: "abc", fingerprintHash: "fixture-agent-receipt-audit",
            displayName: "zsh", persistentRulesAllowed: true, reparented: false)
        let profile = SecretProfile(
            id: "sec_receipt_audit", displayName: "Receipt Audit", serviceType: .genericAPI,
            baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer,
            authHeaderName: nil)
        try checkPeerPins()
        try await checkIPCFailureReceipts(peer: peer, identity: identity)

        let invalidContextRuntime = CheckRuntime(profiles: [profile])
        let invalidContextBroker = LocalBroker(
            vaultState: invalidContextRuntime, profiles: invalidContextRuntime,
            agents: invalidContextRuntime,
            exactRules: ExactRules(persistence: invalidContextRuntime),
            approvals: invalidContextRuntime, secrets: invalidContextRuntime,
            receipts: invalidContextRuntime, inFlight: invalidContextRuntime)
        let invalidContext = RequestContext(
            harnessName: String(repeating: "x", count: RequestContext.maxFieldLength + 1),
            harnessSessionID: "session-should-not-copy")
        let unknown = await invalidContextBroker.handleCall(
            BrokerCallRequest(
                profile: "missing", purpose: "Audit unknown profile", method: .GET, path: "/user",
                requestContext: invalidContext), peer: peer, identity: identity)
        try expect(
            unknown.errorCode == .unknownProfile,
            "Receipt audit invariant setup should return UNKNOWN_PROFILE")
        guard let profileReceipt = await invalidContextRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist profile failure receipt")
        }
        try expect(
            profileReceipt.targetKind == .profile, "Profile receipt target kind was not normalized")
        try expect(
            profileReceipt.secretExposed == false, "Profile receipt marked secret_exposed true")
        try expect(
            profileReceipt.secureFileID == nil, "Profile receipt leaked secure-file id field")
        try expect(
            profileReceipt.secureFileDisplayNameSnapshot == nil,
            "Profile receipt leaked secure-file display field")
        try expect(profileReceipt.operationType == nil, "Profile receipt leaked operation type")
        try expect(
            profileReceipt.operationDescriptorSHA256 == nil,
            "Profile receipt leaked operation descriptor")
        try expect(
            profileReceipt.operationInputSHA256 == nil, "Profile receipt leaked operation input")
        try expect(profileReceipt.fileVersion == nil, "Profile receipt leaked file version")
        try expect(
            profileReceipt.derivedCredentialReturned == false,
            "Profile receipt should not mark derived credential returned")
        try expect(profileReceipt.decision == .blocked, "Unknown-profile receipt should be blocked")
        try expect(
            profileReceipt.redactionStatus == .notApplicable,
            "Unknown-profile receipt should not require redaction")
        try expect(
            profileReceipt.harnessName == nil && profileReceipt.harnessSessionID == nil,
            "Invalid request context should not be copied into receipts")
        try expect(profileReceipt.requestedAt != nil, "ReceiptAudit did not stamp requestedAt")

        let failingRuntime = CheckRuntime(profiles: [profile])
        await failingRuntime.setApprovalOutcome(.allowOnce)
        await failingRuntime.setReceiptWriteError(.internalError)
        let failingBroker = LocalBroker(
            vaultState: failingRuntime, profiles: failingRuntime, agents: failingRuntime,
            exactRules: ExactRules(persistence: failingRuntime), approvals: failingRuntime,
            secrets: failingRuntime, receipts: failingRuntime, inFlight: failingRuntime,
            httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let writeFailed = await failingBroker.handleCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Fail closed on receipt write", method: .GET,
                path: "/resource"), peer: peer, identity: identity)
        try expect(
            writeFailed.ok == false && writeFailed.errorCode == .internalError,
            "Receipt write failure should fail closed with INTERNAL_ERROR")
        try expect(writeFailed.bodyText == nil, "Receipt write failure returned a response body")
        try expect(writeFailed.headers == nil, "Receipt write failure returned response headers")
        try expect(
            writeFailed.receiptID == nil, "Receipt write failure should not invent a receipt id")

        let fileBytes = Data("receipt-audit-file".utf8)
        let file = SecureFileRecord(
            id: "sfl_receipt_audit", displayName: "Receipt Audit File",
            materialType: .genericPEMPrivateKey, encryptedBlobPath: "ignored",
            byteCount: fileBytes.count, sha256: Digest.sha256Hex(fileBytes),
            publicFingerprint: "pub_receipt_audit", metadata: [:])
        let fileRuntime = CheckRuntime(
            profiles: [], secureFiles: [file], secureFileBytes: [file.id: fileBytes])
        await fileRuntime.setApprovalOutcome(.allowOnce)
        let fileBroker = LocalBroker(
            vaultState: fileRuntime, profiles: fileRuntime, secureFiles: fileRuntime,
            agents: fileRuntime, exactRules: ExactRules(persistence: fileRuntime),
            approvals: fileRuntime, secureFileApprovals: fileRuntime, secrets: fileRuntime,
            secureFileMaterials: fileRuntime, receipts: fileRuntime, inFlight: fileRuntime,
            secureFileInFlight: fileRuntime)
        let fileResponse = await fileBroker.handleOperateSecureFile(
            SecureFileOperationRequest(
                target: file.id, operation: .publicFingerprint,
                purpose: "Audit secure file receipt",
                requestContext: RequestContext(
                    harnessName: "oh-my-pi", harnessSessionID: "session-receipt-audit")),
            peer: peer, identity: identity)
        try expect(
            fileResponse.ok,
            "Secure-file receipt audit operation failed: \(fileResponse.errorCode?.rawValue ?? "unknown")"
        )
        guard let fileReceipt = await fileRuntime.lastReceipt() else {
            throw CheckFailure(
                description: "ReceiptAudit did not persist secure-file success receipt")
        }
        try expect(
            fileReceipt.targetKind == .secureFile,
            "Secure-file receipt target kind was not normalized")
        try expect(
            fileReceipt.secretExposed == false, "Secure-file receipt marked secret_exposed true")
        try expect(
            fileReceipt.secretID == nil && fileReceipt.secretDisplayNameSnapshot == nil,
            "Secure-file receipt leaked profile target fields")
        try expect(
            fileReceipt.secureFileID == file.id, "Secure-file receipt missing secure file id")
        try expect(
            fileReceipt.secureFileDisplayNameSnapshot == file.displayName,
            "Secure-file receipt missing display snapshot")
        try expect(
            fileReceipt.operationType == .publicFingerprint,
            "Secure-file receipt missing operation type")
        try expect(
            fileReceipt.operationDescriptorSHA256 != nil,
            "Secure-file receipt missing descriptor hash")
        try expect(
            fileReceipt.operationInputSHA256 == nil,
            "Secure-file fingerprint receipt should not have input hash")
        try expect(
            fileReceipt.fileVersion == file.version, "Secure-file receipt missing file version")
        try expect(
            fileReceipt.derivedCredentialReturned == false,
            "Public fingerprint should not mark derived credential returned")
        try expect(
            fileReceipt.harnessName == "oh-my-pi"
                && fileReceipt.harnessSessionID == "session-receipt-audit",
            "Valid request context was not copied into secure-file receipt")

        let mutationAuditRuntime = CheckRuntime(profiles: [])
        let mutationAudit = ReceiptAudit(writer: mutationAuditRuntime)
        let rotatedReceiptID = try await mutationAudit.recordProfileTokenRotated(profile: profile)
        guard let rotatedReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist token-rotation receipt")
        }
        try expect(
            rotatedReceipt.id == rotatedReceiptID, "Token-rotation receipt id was not returned")
        try expect(
            rotatedReceipt.secretExposed == false,
            "Token-rotation receipt should never expose secrets")
        try expect(
            rotatedReceipt.targetKind == .profile && rotatedReceipt.secureFileID == nil,
            "Token-rotation receipt should clear secure-file fields")

        let ruleReceiptID = try await mutationAudit.recordProfileRulesRevoked(
            profile: profile, linkedRuleID: "rule-1")
        guard let ruleReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist rule-revoke receipt")
        }
        try expect(
            ruleReceipt.id == ruleReceiptID && ruleReceipt.linkedRuleID == "rule-1"
                && ruleReceipt.secretExposed == false,
            "Rule revoke receipt should link the rule id safely")

        let userTestReceiptID = try await mutationAudit.recordProfileTest(
            profile: profile, path: "/health", decision: .allowed, resultStatus: 204,
            responseBodyBytes: 12, redirectCount: 1, finalHost: profile.baseHost)
        guard let userTestReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist user-test receipt")
        }
        try expect(
            userTestReceipt.id == userTestReceiptID && userTestReceipt.responseBodyBytes == 12
                && userTestReceipt.finalHost == profile.baseHost,
            "User test receipt should record response facts without bodies")

        let fileMutationReceiptID = try await mutationAudit.recordSecureFileMutation(
            source: .secureFileImport, file: file, purpose: "Imported secure file")
        guard let fileMutationReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(
                description: "ReceiptAudit did not persist secure-file mutation receipt")
        }
        try expect(
            fileMutationReceipt.id == fileMutationReceiptID,
            "Secure-file mutation receipt id was not returned")
        try expect(
            fileMutationReceipt.targetKind == .secureFile && fileMutationReceipt.secretID == nil,
            "Secure-file mutation receipt should clear profile fields")
        try expect(
            fileMutationReceipt.secureFileID == file.id
                && fileMutationReceipt.fileVersion == file.version,
            "Secure-file mutation receipt should record safe file facts")

        let diagnosticsReceiptID = try await mutationAudit.recordSystemEvent(
            decision: .allowed, errorCode: nil, purpose: "Exported redacted local diagnostics",
            displayName: "Diagnostics export", redactionStatus: .clean)
        guard let diagnosticsReceipt = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "ReceiptAudit did not persist diagnostics receipt")
        }
        try expect(
            diagnosticsReceipt.id == diagnosticsReceiptID
                && diagnosticsReceipt.secretExposed == false
                && diagnosticsReceipt.redactionStatus == .clean,
            "Diagnostics receipt should be clean and non-secret")

        let marker = "audit-private-marker"
        let label = "Bearer \(marker)"
        var unsafeProfile = profile
        unsafeProfile.displayName = label
        try await mutationAudit.recordProfileTest(
            profile: unsafeProfile, path: "/health?filter=\(marker)", decision: .failed,
            errorCode: .redactionFailed)
        guard let sanitized = await mutationAuditRuntime.lastReceipt() else {
            throw CheckFailure(description: "Missing failed-redaction receipt")
        }
        try expect(
            sanitized.decision == .failed && sanitized.redactionStatus == .failed,
            "Redaction failure receipt should not report a clean response")
        try expect(
            sanitized.secretDisplayNameSnapshot == nil && sanitized.exactPath == nil
                && sanitized.purpose == nil,
            "Redaction failure must omit unverified free-form fields")

        var unsafeIdentity = identity
        unsafeIdentity.displayName = label
        unsafeIdentity.executablePath = "/agent?name=\(marker)"
        unsafeIdentity.fingerprintHash = Digest.sha256Hex(Data("metadata-audit-agent".utf8))
        let context = RequestContext(harnessName: label, harnessSessionID: label)
        let rejected = await invalidContextBroker.handleCall(
            BrokerCallRequest(
                profile: "missing", purpose: "Metadata audit", method: .GET,
                path: "/route?item=\(marker)", requestContext: context),
            peer: peer, identity: unsafeIdentity
        )
        guard let denied = await invalidContextRuntime.lastReceipt() else {
            throw CheckFailure(description: "Missing metadata audit receipt")
        }
        try expect(
            denied.id == rejected.receiptID
                && denied.agentFingerprintHashSnapshot == unsafeIdentity.fingerprintHash,
            "Metadata cleaning should retain typed audit identifiers")
        try expect(
            denied.harnessName == Redactor.replacement
                && denied.harnessSessionID == Redactor.replacement,
            "Receipt persisted sensitive request context")
        try expect(
            denied.agentDisplayNameSnapshot == Redactor.replacement
                && denied.agentExecutablePathSnapshot?.contains(marker) == false
                && denied.exactPath?.contains(marker) == false,
            "Receipt persisted sensitive agent or route metadata")

        var unsafeFile = file
        unsafeFile.displayName = label
        try await mutationAudit.recordSecureFileMutation(
            source: .secureFileImport, file: unsafeFile, purpose: label)
        let imported = await mutationAuditRuntime.lastReceipt()
        try expect(
            imported?.secureFileDisplayNameSnapshot == Redactor.replacement
                && imported?.purpose == Redactor.replacement,
            "File audit persisted sensitive labels")

        // Innocuous text and its short encoding evade pattern checks unless the receipt
        // uses the same credential context as the brokered result.
        let phrase = "greenpear"
        let encoded = Data(phrase.utf8).base64EncodedString()
        let runtime = CheckRuntime(profiles: [profile])
        await runtime.setApprovalOutcome(.allowOnce)
        let broker = LocalBroker(
            vaultState: runtime, profiles: runtime, agents: runtime,
            exactRules: ExactRules(persistence: runtime),
            approvals: runtime, secrets: SingleUseSecretStore(secret: phrase), receipts: runtime,
            inFlight: runtime,
            httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let success = await broker.handleCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Read \(phrase) records", method: .GET,
                path: "/records/\(phrase)",
                requestContext: RequestContext(harnessName: "audit", harnessSessionID: encoded)),
            peer: peer, identity: identity)
        guard let receipt = await runtime.lastReceipt(), success.ok, receipt.id == success.receiptID
        else {
            throw CheckFailure(description: "Missing context-aware success receipt")
        }
        try expect(
            receipt.purpose == Redactor.replacement && receipt.exactPath == Redactor.replacement
                && receipt.harnessSessionID == Redactor.replacement
                && receipt.harnessName == "audit",
            "Successful receipt must suppress known credential variants without losing harmless metadata"
        )
    }

    private static func checkPeerPins() throws {
        let path = "/fixture/agent-secrets"
        let hash = String(repeating: "a", count: 40)
        var policy = IPCPeerPolicy(
            expectedBundleIdentifier: "cli", expectedTeamIdentifier: "team",
            expectedExecutablePaths: [path], designatedRequirement: "identifier \"cli\"",
            expectedCDHashes: [hash])
        var peer = IPCPeer(
            uid: getuid(), gid: getgid(), pid: getpid(), executablePath: path,
            signingStatus: .signed, bundleIdentifier: "cli", teamIdentifier: "team", cdhash: hash)
        try expect(
            policy.matches(peer, hardenedRuntime: true), "Matching signed CLI was not accepted")
        try expect(!policy.matches(peer, hardenedRuntime: false), "Unhardened CLI accepted")
        peer.cdhash = String(repeating: "b", count: 40)
        try expect(
            !policy.matches(peer, hardenedRuntime: true),
            "Same-team CLI from another build accepted")
        policy.expectedCDHashes = []
        try expect(
            !policy.matches(peer, hardenedRuntime: true), "Missing CLI build pin failed open")
        policy.expectedCDHashes = [hash]
        peer.cdhash = hash
        peer.executablePath = "/another/agent-secrets"
        try expect(
            !policy.matches(peer, hardenedRuntime: true),
            "Signed peer outside the expected paths accepted")
    }

    private static func checkIPCFailureReceipts(peer: IPCPeer, identity: ProcessIdentity)
        async throws
    {
        let runtime = CheckRuntime(profiles: [])
        let broker = LocalBroker(
            vaultState: runtime, profiles: runtime, agents: runtime,
            exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: runtime,
            receipts: runtime, inFlight: runtime)
        let marker = "untrusted-frame-marker"
        func reject(
            _ expected: AgentSecretsErrorCode, trusted: Bool = true, read: () throws -> Data
        ) async throws {
            let before = await runtime.receiptCount()
            var readAttempted = false
            var reply = Data()
            await IPCServer.serveRequest(
                broker: broker,
                authenticate: {
                    guard trusted else { throw CheckFailure(description: marker) }
                    return (peer, identity)
                },
                readFrame: {
                    readAttempted = true
                    return try read()
                },
                writeFrame: { reply.append($0) }
            )
            let response = try IPCProtocolCodec.decodeResponse(BrokerResponse.self, from: reply)
            let after = await runtime.receiptCount()
            guard let receipt = await runtime.lastReceipt() else {
                throw CheckFailure(description: "Missing IPC rejection receipt")
            }
            try expect(
                readAttempted == trusted, "Untrusted peer payload read before authentication")
            try expect(
                after == before + 1 && response.receiptID == receipt.id,
                "IPC rejection must persist exactly one matching receipt")
            try expect(
                !response.ok && response.errorCode == expected && receipt.errorCode == expected
                    && receipt.source == .systemBlock,
                "IPC rejection returned or recorded the wrong failure")
            try expect(
                receipt.agentID == nil && receipt.agentFingerprintHashSnapshot == nil
                    && receipt.exactPath == nil && receipt.purpose == nil
                    && receipt.harnessName == nil && !receipt.secretExposed,
                "IPC rejection trusted identity or payload metadata")
            let encoded = try JSONEncoder().encode(receipt)
            try expect(
                encoded.range(of: Data(marker.utf8)) == nil
                    && reply.range(of: Data(marker.utf8)) == nil,
                "IPC rejection leaked attacker-controlled data")
        }
        try await reject(.ipcPeerUntrusted, trusted: false) { Data(marker.utf8) }
        try await reject(.invalidRequest) { Data(marker.utf8) }
        try await reject(.requestTooLarge) { throw AgentSecretsErrorCode.requestTooLarge }
        try await reject(.internalError) { throw CheckFailure(description: marker) }
        try await reject(.incompatibleVersion) {
            try IPCProtocolCodec.encodeEnvelope(
                IPCEnvelope(protocolVersion: -1, command: .call, buildID: marker))
        }
        for command in [IPCCommand.call, .operate] {
            try await reject(.invalidRequest) {
                try IPCProtocolCodec.encodeEnvelope(
                    IPCEnvelope(command: command, cliVersion: marker))
            }
        }
        let invalid = BrokerCallRequest(
            protocolVersion: -1, profile: marker, purpose: marker, method: .GET, path: "/\(marker)")
        try await reject(.incompatibleVersion) {
            try IPCProtocolCodec.encodeEnvelope(IPCEnvelope(command: .call, request: invalid))
        }
        try await reject(.invalidRequest) {
            try IPCProtocolCodec.encodeEnvelope(IPCEnvelope(command: .profiles, request: invalid))
        }

        let call = BrokerCallRequest(
            profile: "missing", purpose: "Check disconnected caller", method: .GET,
            path: "/resource")
        for command in [IPCCommand.call, .version] {
            let before = await runtime.receiptCount()
            var writes = 0
            await IPCServer.serveRequest(
                broker: broker, authenticate: { (peer, identity) },
                readFrame: {
                    try IPCProtocolCodec.encodeEnvelope(
                        IPCEnvelope(command: command, request: command == .call ? call : nil))
                },
                writeFrame: { _ in
                    writes += 1
                    throw CheckFailure(description: "Disconnected")
                }
            )
            let after = await runtime.receiptCount()
            let receipt = await runtime.lastReceipt()
            try expect(
                writes == 1 && after == before + 1,
                "A failed IPC write must not retry a partial frame or duplicate the audit")
            try expect(
                receipt?.errorCode == (command == .call ? .unknownProfile : .internalError),
                "IPC write failure lost the original decision")
        }

        await runtime.setReceiptWriteError(.networkError)
        var failed = Data()
        await IPCServer.serveRequest(
            broker: broker, authenticate: { (peer, identity) }, readFrame: { Data() },
            writeFrame: { failed = $0 }
        )
        let response = try IPCProtocolCodec.decodeResponse(BrokerResponse.self, from: failed)
        try expect(
            response == .failure(.internalError),
            "IPC audit failure must return only INTERNAL_ERROR without a receipt ID")
        await runtime.setPaused(true)
        let discovery = await broker.handleFiles(peer: peer, identity: identity)
        try expect(
            !discovery.ok && discovery.errorCode == .internalError && discovery.files.isEmpty,
            "Discovery audit failure must fail closed")
    }

}
