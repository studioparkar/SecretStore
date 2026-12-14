@_spi(Checks) import AgentSecretsCore
import Foundation
import Synchronization

private final class LifecycleURLProtocol: URLProtocol, @unchecked Sendable {
    static let cancellations = Mutex(0)

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url else { return }
        if url.path == "/cancel" {
            // No response: the broker must actively cancel URLSession to finish.
            InFlightRegistry.shared.invalidate(.globalPause)
            return
        }
        let oversized = url.path == "/large"
        let escaped = url.path == "/escaped"
        let data = Data(
            repeating: escaped ? 34 : 65,
            count: oversized
                ? AgentSecretsConstants.responseBodyLimit + 1
                : (escaped ? AgentSecretsConstants.responseBodyLimit : 10))
        let headers = [
            "Content-Type": oversized || escaped ? "text/plain" : "application/octet-stream"
        ]
        let response = HTTPURLResponse(
            url: url, statusCode: 200, httpVersion: nil, headerFields: headers)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {
        if request.url?.path == "/cancel" { Self.cancellations.withLock { $0 += 1 } }
    }
}

private struct MissingRedactionContext: AppStoreConnectCallExecuting {
    func executeAppStoreConnectCall(
        plan: SecureFileOperationPlan, plaintext: Data, baseURL: String, baseHost: String
    ) async throws -> SecureFileOperationExecutionResult {
        SecureFileOperationExecutionResult(
            status: 200, headers: ["x-trace": "private"], bodyText: "private", bodyBytes: 7)
    }
}

extension AgentSecretsCoreChecks {
    static func checkBrokeredAttemptFlowModule() async throws {
        let root = try repositoryRoot()
        let brokerText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/LocalBroker.swift"),
            encoding: .utf8)
        let flowText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsCore/BrokeredAttemptFlow.swift"), encoding: .utf8)
        try expect(
            flowText.contains("BrokeredAttemptTarget"),
            "BrokeredAttemptFlow should model profile and secure-file attempts as target adapters")
        try expect(
            flowText.contains("runBrokeredAttempt"),
            "BrokeredAttemptFlow should route shared sequencing through one generic runner")
        try expect(
            brokerText.contains("BrokeredAttemptFlow"),
            "LocalBroker should dispatch brokered attempts through BrokeredAttemptFlow")
        try expect(
            !brokerText.contains("recordProfileSuccess"),
            "LocalBroker should not own profile attempt receipt success flow")
        try expect(
            !brokerText.contains("recordSecureFileSuccess"),
            "LocalBroker should not own secure-file attempt receipt success flow")
        try expect(
            !brokerText.contains("authorizeBrokeredAttempt("),
            "LocalBroker should not own brokered attempt authorization flow")
        try expect(
            flowText.contains("recordProfileSuccess"),
            "BrokeredAttemptFlow should own profile success receipt ordering")
        try expect(
            flowText.contains("recordSecureFileSuccess"),
            "BrokeredAttemptFlow should own secure-file success receipt ordering")
        try expect(
            flowText.contains("redactBrokeredAttemptOutput"),
            "BrokeredAttemptFlow should own redaction before response shaping")

        let profile = SecretProfile(
            id: "sec_flow", displayName: "Flow", serviceType: .genericAPI,
            baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer,
            authHeaderName: nil)
        let identity = ProcessIdentity(
            pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh",
            signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil,
            executableSHA256: "abc", fingerprintHash: "fixture-agent-flow", displayName: "zsh",
            persistentRulesAllowed: true, reparented: false)

        func makeFlow(
            runtime: CheckRuntime,
            httpClient: HTTPBrokerClient = HTTPBrokerClient(),
            secrets: (any SecretStoring)? = nil,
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
                secrets: secrets ?? runtime,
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
            BrokerCallRequest(
                protocolVersion: 0, profile: "missing", purpose: "Check version precedence",
                method: .GET, path: "not-a-path", headers: ["Authorization": "Bearer bad"]),
            identity: identity
        )
        try expect(
            incompatible.errorCode == .incompatibleVersion,
            "Incompatible protocol version should win before lock, target resolution, and validation"
        )
        let incompatibleReceipt = await incompatibleRuntime.lastReceipt()
        try expect(
            incompatibleReceipt?.errorCode == .incompatibleVersion,
            "Incompatible protocol rejection should write a receipt")

        let lockedRuntime = CheckRuntime(profiles: [profile])
        await lockedRuntime.setLocked(true)
        let locked = await makeFlow(runtime: lockedRuntime).handleProfileCall(
            BrokerCallRequest(
                profile: "missing", purpose: "Check lock precedence", method: .GET,
                path: "/resource"),
            identity: identity
        )
        try expect(
            locked.errorCode == .vaultLocked, "Vault lock should win before target resolution")

        let pausedRuntime = CheckRuntime(profiles: [profile])
        await pausedRuntime.setPaused(true)
        let paused = await makeFlow(runtime: pausedRuntime).handleProfileCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Check pause precedence", method: .GET,
                path: "not-a-path", headers: ["Authorization": "Bearer bad"]),
            identity: identity
        )
        try expect(paused.errorCode == .paused, "Pause should win before request validation")

        let unknownRuntime = CheckRuntime(profiles: [profile])
        let unknown = await makeFlow(runtime: unknownRuntime).handleProfileCall(
            BrokerCallRequest(
                profile: "missing", purpose: "Unknown target receipt", method: .GET,
                path: "/resource"),
            identity: identity
        )
        try expect(
            unknown.errorCode == .unknownProfile, "Unknown profile should return UNKNOWN_PROFILE")
        let unknownReceipt = await unknownRuntime.lastReceipt()
        try expect(
            unknownReceipt?.errorCode == .unknownProfile, "Unknown profile should write a receipt")

        let unsafeRuntime = CheckRuntime(profiles: [profile])
        let unsafe = await makeFlow(runtime: unsafeRuntime).handleProfileCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Unsafe header receipt", method: .GET,
                path: "/resource", headers: ["Authorization": "Bearer bad"]),
            identity: identity
        )
        try expect(unsafe.errorCode == .unsafeHeader, "Unsafe header should return UNSAFE_HEADER")
        let unsafeReceipt = await unsafeRuntime.lastReceipt()
        try expect(
            unsafeReceipt?.errorCode == .unsafeHeader, "Unsafe header should write a receipt")

        let deniedRuntime = CheckRuntime(profiles: [profile])
        let denied = await makeFlow(runtime: deniedRuntime).handleProfileCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Denied approval receipt", method: .GET,
                path: "/resource"),
            identity: identity
        )
        let deniedReceipt = await deniedRuntime.lastReceipt()
        try expect(
            denied.errorCode == .approvalDenied, "Approval denial should return APPROVAL_DENIED")
        try expect(
            deniedReceipt?.errorCode == .approvalDenied && deniedReceipt?.decision == .denied,
            "Approval denial should write a denied receipt")

        let successRuntime = CheckRuntime(profiles: [profile])
        await successRuntime.setApprovalOutcome(.allowOnce)
        let success = await makeFlow(
            runtime: successRuntime,
            httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self])
        ).handleProfileCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Redact fixture_secret_value_12345", method: .GET,
                path: "/resource", headers: ["Accept": "application/json"]),
            identity: identity
        )
        try expect(
            success.ok, "Approved profile flow failed: \(success.errorCode?.rawValue ?? "unknown")")
        try expect(
            success.bodyText?.contains("fixture_secret_value_12345") == false,
            "Profile flow returned an unredacted secret")
        try expect(
            success.bodyText?.contains("[REDACTED_SECRET]") == true,
            "Profile flow did not redact response body")
        let successReceipt = await successRuntime.lastReceipt()
        try expect(
            successReceipt?.purpose?.contains("fixture_secret_value_12345") != true,
            "Stored credentials must not survive in receipt metadata")

        let receiptFailureRuntime = CheckRuntime(profiles: [profile])
        await receiptFailureRuntime.setApprovalOutcome(.allowOnce)
        await receiptFailureRuntime.setReceiptWriteError(.internalError)
        let receiptFailure = await makeFlow(
            runtime: receiptFailureRuntime,
            httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self])
        ).handleProfileCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Fail closed on receipt persistence", method: .GET,
                path: "/resource"),
            identity: identity
        )
        try expect(
            receiptFailure.errorCode == .internalError,
            "Receipt write failure should fail closed with INTERNAL_ERROR")
        try expect(
            receiptFailure.bodyText == nil && receiptFailure.headers == nil,
            "Receipt write failure should not return body or headers")

        let blockedRuntime = CheckRuntime(profiles: [profile])
        await blockedRuntime.setApprovalOutcome(.persistentExact)
        let blockedFlow = makeFlow(
            runtime: blockedRuntime,
            httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let seed = await blockedFlow.handleProfileCall(
            BrokerCallRequest(
                profile: profile.id, purpose: "Seed persistent exact rule", method: .GET,
                path: "/resource"),
            identity: identity
        )
        try expect(seed.ok, "Persistent rule seed failed")
        if let linkedRuleID = await blockedRuntime.lastSavedRuleID() {
            await blockedRuntime.setBlockedLinkedRuleID(linkedRuleID)
            let blocked = await blockedFlow.handleProfileCall(
                BrokerCallRequest(
                    profile: profile.id, purpose: "Block in flight", method: .GET, path: "/resource"
                ),
                identity: identity
            )
            try expect(
                blocked.errorCode == .blockedInFlight,
                "In-flight rule revoke should block the response")
            try expect(
                blocked.bodyText == nil && blocked.headers == nil,
                "In-flight block should drop body and headers")
        } else {
            throw CheckFailure(
                description: "Persistent exact rule was not saved for in-flight block check")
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
        let secureRuntime = CheckRuntime(
            profiles: [], secureFiles: [secureFile],
            secureFileBytes: [secureFile.id: Data(pem.utf8)])
        await secureRuntime.setApprovalOutcome(.allowOnce)
        let secureCatalog = SecureFileOperationCatalog(
            appStoreConnectExecutor: DefaultSecureFileOperator(
                httpClient: HTTPBrokerClient(protocolClasses: [AppStoreConnectEchoURLProtocol.self])
            ))
        let secureResponse = await makeFlow(
            runtime: secureRuntime, secureFileOperationCatalog: secureCatalog
        ).handleSecureFileOperation(
            SecureFileOperationRequest(
                target: secureFile.id, operation: .appStoreConnectCall,
                purpose: "Redact ASC credential", method: .GET, path: "/v1/apps",
                headers: ["Accept": "application/json"]),
            identity: identity
        )
        try expect(
            secureResponse.ok,
            "Secure-file flow failed: \(secureResponse.errorCode?.rawValue ?? "unknown")")
        try expect(
            secureResponse.bodyText?.contains("Bearer [REDACTED_SECRET]") == true,
            "Secure-file flow did not redact derived ASC bearer token")
        let secureReceipt = await secureRuntime.lastReceipt()
        try expect(
            secureReceipt?.targetKind == .secureFile,
            "Secure-file flow did not write a secure-file receipt")

        let call = BrokerCallRequest(
            profile: profile.id, purpose: "Verify response policy", method: .GET, path: "/resource")
        let operation = SecureFileOperationRequest(
            target: secureFile.id, operation: .appStoreConnectCall,
            purpose: "Verify response policy", method: .GET, path: "/v1/apps")
        let echo = HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self])
        let incomplete = makeFlow(
            runtime: secureRuntime,
            secureFileOperationCatalog: SecureFileOperationCatalog(
                appStoreConnectExecutor: MissingRedactionContext()))
        let unscannable = await makeFlow(
            runtime: successRuntime, httpClient: echo, secrets: SingleUseSecretStore(secret: "tiny")
        ).handleProfileCall(call, identity: identity)
        let unscannableReceipt = await successRuntime.lastReceipt()
        try expect(
            unscannable.errorCode == .redactionFailed && unscannable.headers == nil
                && unscannable.bodyText == nil,
            "Unscannable credentials must discard the entire profile response")
        try expect(
            unscannableReceipt?.redactionStatus == .failed
                && unscannableReceipt?.id == unscannable.receiptID,
            "Failed profile redaction must be audited")
        let missing = await incomplete.handleSecureFileOperation(operation, identity: identity)
        let missingReceipt = await secureRuntime.lastReceipt()
        try expect(
            missing.errorCode == .redactionFailed && missing.headers == nil
                && missing.bodyText == nil && missing.fingerprint == nil,
            "Missing credential set released secure-file output")
        try expect(
            missingReceipt?.redactionStatus == .failed && missingReceipt?.id == missing.receiptID,
            "Failed secure-file redaction must be audited")

        let broken = CheckRuntime(profiles: [profile], secureFiles: [secureFile])
        await broken.failTargetResolution()
        let brokenFlow = makeFlow(runtime: broken)
        let brokenCall = await brokenFlow.handleProfileCall(call, identity: identity)
        let brokenFile = await brokenFlow.handleSecureFileOperation(operation, identity: identity)
        let brokenCount = await broken.receiptCount()
        try expect(
            brokenCount == 2 && brokenCall.errorCode == .internalError
                && brokenFile.errorCode == .internalError && brokenCall.receiptID != nil
                && brokenFile.receiptID != nil,
            "Generic target failures need one receipt per attempt")

        let lifecycleClient = HTTPBrokerClient(protocolClasses: [LifecycleURLProtocol.self])
        let lifecycle = makeFlow(runtime: successRuntime, httpClient: lifecycleClient)
        for (path, code) in [
            ("/large", AgentSecretsErrorCode.responseTooLarge),
            ("/binary", .unsupportedResponseType), ("/cancel", .blockedInFlight),
        ] {
            var request = call
            request.path = path
            let response = await lifecycle.handleProfileCall(request, identity: identity)
            let receipt = await successRuntime.lastReceipt()
            try expect(
                response.errorCode == code && response.bodyText == nil && response.headers == nil,
                "Response safety failed for \(path)")
            try expect(
                receipt?.errorCode == code && receipt?.id == response.receiptID,
                "Missing failure receipt for \(path)")
        }
        var cancelledOperation = operation
        cancelledOperation.path = "/cancel"
        let cancelledCatalog = SecureFileOperationCatalog(
            appStoreConnectExecutor: DefaultSecureFileOperator(httpClient: lifecycleClient))
        let cancelled = await makeFlow(
            runtime: secureRuntime, secureFileOperationCatalog: cancelledCatalog
        ).handleSecureFileOperation(cancelledOperation, identity: identity)
        let cancelledReceipt = await secureRuntime.lastReceipt()
        try expect(
            cancelled.errorCode == .blockedInFlight && cancelled.bodyText == nil
                && cancelled.headers == nil
                && cancelledReceipt?.inFlightBlockReason
                    == InFlightBlockReason.globalPause.rawValue,
            "Cancelling ASC must suppress output and audit the pause")
        try expect(
            LifecycleURLProtocol.cancellations.withLock { $0 } == 2,
            "Both pending URLSession tasks must be cancelled")

        let lateProfile = CheckRuntime(profiles: [profile])
        await lateProfile.setApprovalOutcome(.allowOnce)
        await lateProfile.invalidateDuringReceipt(.tokenRotated)
        let rotated = await makeFlow(runtime: lateProfile, httpClient: echo).handleProfileCall(
            call, identity: identity)
        let rotatedCount = await lateProfile.receiptCount()
        let rotatedReceipt = await lateProfile.lastReceipt()
        try expect(
            rotated.errorCode == .blockedInFlight && rotated.bodyText == nil
                && rotated.headers == nil, "Token rotation during audit released the response")
        try expect(
            rotatedCount == 1 && rotatedReceipt?.id == rotated.receiptID
                && rotatedReceipt?.inFlightBlockReason == InFlightBlockReason.tokenRotated.rawValue,
            "Late rotation should leave only the blocked receipt")

        await secureRuntime.invalidateDuringReceipt(.fileReplaced)
        let secureFlow = makeFlow(runtime: secureRuntime, secureFileOperationCatalog: secureCatalog)
        let replaced = await secureFlow.handleSecureFileOperation(operation, identity: identity)
        let replacedReceipt = await secureRuntime.lastReceipt()
        try expect(
            replaced.errorCode == .blockedInFlight && replaced.bodyText == nil
                && replaced.headers == nil
                && replacedReceipt?.inFlightBlockReason
                    == InFlightBlockReason.fileReplaced.rawValue,
            "File replacement during audit released the response")
        await secureRuntime.setReceiptWriteError(.internalError)
        let unwritten = await secureFlow.handleSecureFileOperation(operation, identity: identity)
        try expect(
            unwritten.errorCode == .internalError && unwritten.bodyText == nil
                && unwritten.headers == nil && unwritten.receiptID == nil,
            "Unwritten secure-file receipt must suppress the response")

        try await checkDeliveryGate(profile: profile, identity: identity)
    }

    private static func checkDeliveryGate(profile: SecretProfile, identity: ProcessIdentity)
        async throws
    {
        let peer = IPCPeer(
            uid: getuid(), gid: getgid(), pid: getpid(), executablePath: nil,
            signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let runtime = CheckRuntime(profiles: [profile])
        await runtime.setApprovalOutcome(.allowOnce)
        let broker = LocalBroker(
            vaultState: runtime, profiles: runtime, agents: runtime,
            exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: runtime,
            receipts: runtime, inFlight: runtime,
            httpClient: HTTPBrokerClient(protocolClasses: [LifecycleURLProtocol.self]))
        var request = BrokerCallRequest(
            profile: profile.id, purpose: "Check transport receipt", method: .GET, path: "/escaped")
        var reply = Data()
        await IPCServer.serveRequest(
            broker: broker, authenticate: { (peer, identity) },
            readFrame: {
                try IPCProtocolCodec.encodeEnvelope(.init(command: .call, request: request))
            },
            writeFrame: { reply = $0 })
        let tooLarge = try IPCProtocolCodec.decodeResponse(BrokerResponse.self, from: reply)
        let encodedReceipt = await runtime.lastReceipt()
        try expect(
            tooLarge.errorCode == .responseTooLarge && tooLarge.bodyText == nil
                && encodedReceipt?.id == tooLarge.receiptID && encodedReceipt?.decision == .failed
                && encodedReceipt?.errorCode == .responseTooLarge,
            "Frame expansion must change the allowed receipt to a failure")

        request.path = "/binary"
        await runtime.invalidateDuringReceipt(.vaultLocked)
        await IPCServer.serveRequest(
            broker: broker, authenticate: { (peer, identity) },
            readFrame: {
                try IPCProtocolCodec.encodeEnvelope(.init(command: .call, request: request))
            },
            writeFrame: { reply = $0 })
        let blocked = try IPCProtocolCodec.decodeResponse(BrokerResponse.self, from: reply)
        let blockedReceipt = await runtime.lastReceipt()
        let count = await runtime.receiptCount()
        try expect(
            count == 2 && blocked.errorCode == .blockedInFlight
                && blockedReceipt?.id == blocked.receiptID
                && blockedReceipt?.inFlightBlockReason == InFlightBlockReason.vaultLocked.rawValue,
            "Invalidation during a failed receipt must win before IPC delivery")
    }
}
