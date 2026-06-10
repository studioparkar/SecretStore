import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkBrokeredAttemptFlowModule() async throws {
        let root = try repositoryRoot()
        let brokerText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/LocalBroker.swift"), encoding: .utf8)
        let flowText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/BrokeredAttemptFlow.swift"), encoding: .utf8)
        try expect(flowText.contains("BrokeredAttemptTarget"), "BrokeredAttemptFlow should model profile and secure-file attempts as target adapters")
        try expect(flowText.contains("runBrokeredAttempt"), "BrokeredAttemptFlow should route shared sequencing through one generic runner")
        try expect(brokerText.contains("BrokeredAttemptFlow"), "LocalBroker should dispatch brokered attempts through BrokeredAttemptFlow")
        try expect(!brokerText.contains("recordProfileSuccess"), "LocalBroker should not own profile attempt receipt success flow")
        try expect(!brokerText.contains("recordSecureFileSuccess"), "LocalBroker should not own secure-file attempt receipt success flow")
        try expect(!brokerText.contains("authorizeBrokeredAttempt("), "LocalBroker should not own brokered attempt authorization flow")
        try expect(flowText.contains("recordProfileSuccess"), "BrokeredAttemptFlow should own profile success receipt ordering")
        try expect(flowText.contains("recordSecureFileSuccess"), "BrokeredAttemptFlow should own secure-file success receipt ordering")
        try expect(flowText.contains("redactBrokeredAttemptOutput"), "BrokeredAttemptFlow should own redaction before response shaping")

        let profile = SecretProfile(id: "sec_flow", displayName: "Flow", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-flow", displayName: "zsh", persistentRulesAllowed: true, reparented: false)

        func makeFlow(
            runtime: CheckRuntime,
            httpClient: HTTPBrokerClient = HTTPBrokerClient(),
            secureFileOperationCatalog: SecureFileOperationCatalog = SecureFileOperationCatalog()
        ) -> BrokeredAttemptFlow {
            BrokeredAttemptFlow(
                vaultState: runtime,
                profiles: runtime,
                secureFiles: runtime,
                agents: runtime,
                exactRules: ExactRules(persistence: runtime),
                approvals: runtime,
                secureFileApprovals: runtime,
                secrets: runtime,
                secureFileMaterials: runtime,
                secureFileOperationCatalog: secureFileOperationCatalog,
                receipts: runtime,
                inFlight: runtime,
                secureFileInFlight: runtime,
                httpClient: httpClient
            )
        }

        let incompatibleRuntime = CheckRuntime(profiles: [profile])
        await incompatibleRuntime.setLocked(true)
        let incompatible = await makeFlow(runtime: incompatibleRuntime).handleProfileCall(
            BrokerCallRequest(protocolVersion: 0, profile: "missing", purpose: "Check version precedence", method: .GET, path: "not-a-path", headers: ["Authorization": "Bearer bad"]),
            identity: identity
        )
        try expect(incompatible.errorCode == .incompatibleVersion, "Incompatible protocol version should win before lock, target resolution, and validation")
        let incompatibleReceipt = await incompatibleRuntime.lastReceipt()
        try expect(incompatibleReceipt?.errorCode == .incompatibleVersion, "Incompatible protocol rejection should write a receipt")

        let lockedRuntime = CheckRuntime(profiles: [profile])
        await lockedRuntime.setLocked(true)
        let locked = await makeFlow(runtime: lockedRuntime).handleProfileCall(
            BrokerCallRequest(profile: "missing", purpose: "Check lock precedence", method: .GET, path: "/resource"),
            identity: identity
        )
        try expect(locked.errorCode == .vaultLocked, "Vault lock should win before target resolution")

        let pausedRuntime = CheckRuntime(profiles: [profile])
        await pausedRuntime.setPaused(true)
        let paused = await makeFlow(runtime: pausedRuntime).handleProfileCall(
            BrokerCallRequest(profile: profile.id, purpose: "Check pause precedence", method: .GET, path: "not-a-path", headers: ["Authorization": "Bearer bad"]),
            identity: identity
        )
        try expect(paused.errorCode == .paused, "Pause should win before request validation")

        let unknownRuntime = CheckRuntime(profiles: [profile])
        let unknown = await makeFlow(runtime: unknownRuntime).handleProfileCall(
            BrokerCallRequest(profile: "missing", purpose: "Unknown target receipt", method: .GET, path: "/resource"),
            identity: identity
        )
        try expect(unknown.errorCode == .unknownProfile, "Unknown profile should return UNKNOWN_PROFILE")
        let unknownReceipt = await unknownRuntime.lastReceipt()
        try expect(unknownReceipt?.errorCode == .unknownProfile, "Unknown profile should write a receipt")

        let unsafeRuntime = CheckRuntime(profiles: [profile])
        let unsafe = await makeFlow(runtime: unsafeRuntime).handleProfileCall(
            BrokerCallRequest(profile: profile.id, purpose: "Unsafe header receipt", method: .GET, path: "/resource", headers: ["Authorization": "Bearer bad"]),
            identity: identity
        )
        try expect(unsafe.errorCode == .unsafeHeader, "Unsafe header should return UNSAFE_HEADER")
        let unsafeReceipt = await unsafeRuntime.lastReceipt()
        try expect(unsafeReceipt?.errorCode == .unsafeHeader, "Unsafe header should write a receipt")

        let deniedRuntime = CheckRuntime(profiles: [profile])
        let denied = await makeFlow(runtime: deniedRuntime).handleProfileCall(
            BrokerCallRequest(profile: profile.id, purpose: "Denied approval receipt", method: .GET, path: "/resource"),
            identity: identity
        )
        let deniedReceipt = await deniedRuntime.lastReceipt()
        try expect(denied.errorCode == .approvalDenied, "Approval denial should return APPROVAL_DENIED")
        try expect(deniedReceipt?.errorCode == .approvalDenied && deniedReceipt?.decision == .denied, "Approval denial should write a denied receipt")

        let successRuntime = CheckRuntime(profiles: [profile])
        await successRuntime.setApprovalOutcome(.allowOnce)
        let success = await makeFlow(runtime: successRuntime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self])).handleProfileCall(
            BrokerCallRequest(profile: profile.id, purpose: "Redact successful response", method: .GET, path: "/resource", headers: ["Accept": "application/json"]),
            identity: identity
        )
        try expect(success.ok, "Approved profile flow failed: \(success.errorCode?.rawValue ?? "unknown")")
        try expect(success.bodyText?.contains("fixture_secret_value_12345") == false, "Profile flow returned an unredacted secret")
        try expect(success.bodyText?.contains("[REDACTED_SECRET]") == true, "Profile flow did not redact response body")

        let receiptFailureRuntime = CheckRuntime(profiles: [profile])
        await receiptFailureRuntime.setApprovalOutcome(.allowOnce)
        await receiptFailureRuntime.setReceiptWriteError(.internalError)
        let receiptFailure = await makeFlow(runtime: receiptFailureRuntime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self])).handleProfileCall(
            BrokerCallRequest(profile: profile.id, purpose: "Fail closed on receipt persistence", method: .GET, path: "/resource"),
            identity: identity
        )
        try expect(receiptFailure.errorCode == .internalError, "Receipt write failure should fail closed with INTERNAL_ERROR")
        try expect(receiptFailure.bodyText == nil && receiptFailure.headers == nil, "Receipt write failure should not return body or headers")

        let blockedRuntime = CheckRuntime(profiles: [profile])
        await blockedRuntime.setApprovalOutcome(.persistentExact)
        let blockedFlow = makeFlow(runtime: blockedRuntime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let seed = await blockedFlow.handleProfileCall(
            BrokerCallRequest(profile: profile.id, purpose: "Seed persistent exact rule", method: .GET, path: "/resource"),
            identity: identity
        )
        try expect(seed.ok, "Persistent rule seed failed")
        if let linkedRuleID = await blockedRuntime.lastSavedRuleID() {
            await blockedRuntime.setBlockedLinkedRuleID(linkedRuleID)
            let blocked = await blockedFlow.handleProfileCall(
                BrokerCallRequest(profile: profile.id, purpose: "Block in flight", method: .GET, path: "/resource"),
                identity: identity
            )
            try expect(blocked.errorCode == .blockedInFlight, "In-flight rule revoke should block the response")
            try expect(blocked.bodyText == nil && blocked.headers == nil, "In-flight block should drop body and headers")
        } else {
            throw CheckFailure(description: "Persistent exact rule was not saved for in-flight block check")
        }

        let pem = try makeECP8PEM()
        let secureFile = SecureFileRecord(
            id: "sfl_flow_asc",
            displayName: "ASC Flow",
            materialType: .appStoreConnectP8,
            encryptedBlobPath: "ignored",
            byteCount: pem.utf8.count,
            sha256: Digest.sha256Hex(Data(pem.utf8)),
            publicFingerprint: "pub_flow_asc",
            metadata: ["key_id": "ABC123DEFG", "issuer_id": UUID().uuidString]
        )
        let secureRuntime = CheckRuntime(profiles: [], secureFiles: [secureFile], secureFileBytes: [secureFile.id: Data(pem.utf8)])
        await secureRuntime.setApprovalOutcome(.allowOnce)
        let secureCatalog = SecureFileOperationCatalog(appStoreConnectExecutor: DefaultSecureFileOperator(httpClient: HTTPBrokerClient(protocolClasses: [AppStoreConnectEchoURLProtocol.self])))
        let secureResponse = await makeFlow(runtime: secureRuntime, secureFileOperationCatalog: secureCatalog).handleSecureFileOperation(
            SecureFileOperationRequest(target: secureFile.id, operation: .appStoreConnectCall, purpose: "Redact ASC credential", method: .GET, path: "/v1/apps", headers: ["Accept": "application/json"]),
            identity: identity
        )
        try expect(secureResponse.ok, "Secure-file flow failed: \(secureResponse.errorCode?.rawValue ?? "unknown")")
        try expect(secureResponse.bodyText?.contains("Bearer [REDACTED_SECRET]") == true, "Secure-file flow did not redact derived ASC bearer token")
        let secureReceipt = await secureRuntime.lastReceipt()
        try expect(secureReceipt?.targetKind == .secureFile, "Secure-file flow did not write a secure-file receipt")
    }

}
