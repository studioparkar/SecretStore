import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkApprovalPromptQueueModule() async throws {
        let root = try repositoryRoot()
        let appModelText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/AppModel.swift"), encoding: .utf8)
        let viewsText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/ApprovalPromptView.swift"), encoding: .utf8)
        let localBrokerText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/LocalBroker.swift"), encoding: .utf8)
        let flowText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/BrokeredAttemptFlow.swift"), encoding: .utf8)
        let appRuntimeText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/AppRuntime.swift"), encoding: .utf8)
        try expect(!appModelText.contains("CheckedContinuation<ApprovalOutcome"), "AppModel should not own approval continuations")
        try expect(!appModelText.contains("approvalTimeoutTask"), "AppModel should not own approval timeout tasks")
        try expect(!appModelText.contains("approvalQueue"), "AppModel should not own approval queue storage")
        try expect(!appRuntimeText.contains("activePrompts"), "AppRuntime should not own approval rate-limit state")
        try expect(!appRuntimeText.contains("promptHistory"), "AppRuntime should not own approval rate-limit history")
        try expect(!appRuntimeText.contains("ApprovalCoordinating"), "AppRuntime should not surface approval-coordinator seams")
        try expect(!appRuntimeText.contains("reservePrompt("), "AppRuntime should not own prompt reservation behavior")
        try expect(!appRuntimeText.contains("finishPrompt("), "AppRuntime should not own prompt completion bookkeeping")
        try expect(!localBrokerText.contains("ApprovalCoordinating"), "LocalBroker should not depend on an approval-coordinator seam")
        try expect(!flowText.contains("approvalCoordinator"), "BrokeredAttemptFlow should not coordinate prompt reservation outside ApprovalPromptQueue")
        try expect(!flowText.contains("reservePrompt("), "BrokeredAttemptFlow should not reserve prompts directly")
        try expect(!flowText.contains("finishPrompt("), "BrokeredAttemptFlow should not finish prompts directly")
        try expect(viewsText.contains("prompt.targetLabel"), "ApprovalPromptView should render target labels from prompt facts")
        try expect(viewsText.contains("prompt.actionLabel"), "ApprovalPromptView should render action labels from prompt facts")
        try expect(viewsText.contains("prompt.payloadByteLabel"), "ApprovalPromptView should render payload labels from prompt facts")
        try expect(!viewsText.contains("prompt.profileDisplayName"), "ApprovalPromptView should not bend secure-file prompts through profile labels")

        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let agent = AgentProfile(
            id: "agt_prompt",
            displayName: "Prompt Agent",
            executablePath: "/usr/bin/agent",
            signingStatus: .signed,
            bundleIdentifier: nil,
            teamIdentifier: nil,
            cdhash: nil,
            executableSHA256: "agent-sha",
            fingerprintHash: "fingerprint_prompt",
            firstSeenAt: now,
            lastSeenAt: now
        )
        let profile = SecretProfile(id: "sec_prompt", displayName: "Prompt Profile", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let descriptor = ExactRequestDescriptor(agentFingerprintHash: agent.fingerprintHash, profile: profile, request: BrokerCallRequest(profile: profile.id, purpose: "Prompt approval", method: .POST, path: "/v1/items?limit=1"), body: Data("{}".utf8))
        let request = ApprovalRequest(agent: agent, profile: profile, purpose: "Prompt approval", descriptor: descriptor, destructive: true, persistentRulesAllowed: true, bodyByteCount: 2)

        let display = ApprovalPromptDisplayRecorder()
        let queue = ApprovalPromptQueue(timeoutSeconds: 30)
        let firstTask = Task { try await queue.requestApproval(request, present: { prompt in await display.record(prompt) }) }
        try await waitForApprovalPromptCount(display, atLeast: 1)
        let firstPrompt = try await display.requireLastPrompt()
        try expect(firstPrompt.agentDisplayName == agent.displayName, "Approval prompt did not project agent display name")
        try expect(firstPrompt.targetLabel == "Profile", "Approval prompt did not project the profile target label")
        try expect(firstPrompt.targetDisplayName == profile.displayName, "Approval prompt did not project profile display name")
        try expect(firstPrompt.actionLabel == "Request" && firstPrompt.actionValue == "POST https://api.example.com/v1/items?limit=1", "Approval prompt did not project exact request summary")
        try expect(firstPrompt.payloadByteLabel == "Body bytes" && firstPrompt.payloadHashLabel == "Body SHA-256", "Approval prompt did not project profile payload labels")
        try expect(firstPrompt.payloadByteCount == 2 && firstPrompt.payloadSHA256 == Digest.sha256Hex(Data("{}".utf8)), "Approval prompt did not project body facts")
        try expect(firstPrompt.warningText != nil, "Destructive approval prompt should carry a warning")
        try expect(firstPrompt.persistentRulesAllowed, "Approval prompt for a verified agent should offer saved exact rules")
        await queue.decide(.allowOnce)
        let firstOutcome = try await firstTask.value
        try expect(firstOutcome == .allowOnce, "Allow-once button did not map to allow-once outcome")

        let secureFile = SecureFileRecord(id: "sfl_prompt", displayName: "Prompt Key", materialType: .genericPEMPrivateKey, encryptedBlobPath: "ignored", byteCount: 128, sha256: String(repeating: "a", count: 64), publicFingerprint: "pub_prompt", metadata: [:])
        let secureDescriptor = SecureFileOperationDescriptor(agentFingerprintHash: agent.fingerprintHash, secretFileID: secureFile.id, materialType: secureFile.materialType, operationType: .publicFingerprint, method: nil, baseHost: nil, exactPath: nil, requestHeaders: [:], requestBodySHA256: nil, fileVersion: secureFile.version)
        let secureRequest = SecureFileApprovalRequest(agent: agent, file: secureFile, purpose: "Read public fingerprint", descriptor: secureDescriptor, destructive: false, persistentRulesAllowed: true, approvalFacts: SecureFileOperationApprovalFacts(destructive: false, operationLabel: "Public fingerprint"), bodyByteCount: 0)
        let secureDisplay = ApprovalPromptDisplayRecorder()
        let secureQueue = ApprovalPromptQueue(timeoutSeconds: 30)
        let secureTask = Task { try await secureQueue.requestSecureFileApproval(secureRequest, present: { prompt in await secureDisplay.record(prompt) }) }
        try await waitForApprovalPromptCount(secureDisplay, atLeast: 1)
        let securePrompt = try await secureDisplay.requireLastPrompt()
        try expect(securePrompt.targetLabel == "Secure file", "Secure-file prompt did not project the secure-file target label")
        try expect(securePrompt.targetDisplayName == secureFile.displayName, "Secure-file prompt did not project secure-file display name")
        try expect(securePrompt.actionLabel == "Operation" && securePrompt.actionValue == "Public fingerprint", "Secure-file prompt did not project operation summary")
        try expect(securePrompt.payloadByteLabel == "Input bytes" && securePrompt.payloadHashLabel == "Input SHA-256", "Secure-file prompt did not project input labels")
        try expect(securePrompt.payloadByteCount == 0 && securePrompt.payloadSHA256 == nil, "Secure-file prompt did not project input facts")
        try expect(securePrompt.persistentRulesAllowed, "Secure-file prompt for a verified agent should offer saved exact rules")
        await secureQueue.decide(.allowOnce)
        let secureOutcome = try await secureTask.value
        try expect(secureOutcome == .allowOnce, "Secure-file prompt decision did not resume continuation")

        let unverifiedAgent = AgentProfile(id: "agt_prompt_unverified", displayName: "unknown agent", executablePath: "", signingStatus: .unknown, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: nil, fingerprintHash: "fingerprint_prompt_unverified", firstSeenAt: now, lastSeenAt: now)
        let unverifiedDescriptor = ExactRequestDescriptor(agentFingerprintHash: unverifiedAgent.fingerprintHash, profile: profile, request: BrokerCallRequest(profile: profile.id, purpose: "Unverified approval", method: .GET, path: "/v1/items"), body: nil)
        let unverifiedRequest = ApprovalRequest(agent: unverifiedAgent, profile: profile, purpose: "Unverified approval", descriptor: unverifiedDescriptor, destructive: false, persistentRulesAllowed: false, bodyByteCount: 0)
        let unverifiedDisplay = ApprovalPromptDisplayRecorder()
        let unverifiedQueue = ApprovalPromptQueue(timeoutSeconds: 30)
        let unverifiedTask = Task { try await unverifiedQueue.requestApproval(unverifiedRequest, present: { prompt in await unverifiedDisplay.record(prompt) }) }
        try await waitForApprovalPromptCount(unverifiedDisplay, atLeast: 1)
        let unverifiedPrompt = try await unverifiedDisplay.requireLastPrompt()
        try expect(!unverifiedPrompt.persistentRulesAllowed, "Approval prompt for an unverified agent must not offer saved exact rules")
        await unverifiedQueue.decide(.denied)
        _ = try await unverifiedTask.value

        let unverifiedSecureDescriptor = SecureFileOperationDescriptor(agentFingerprintHash: unverifiedAgent.fingerprintHash, secretFileID: secureFile.id, materialType: secureFile.materialType, operationType: .publicFingerprint, method: nil, baseHost: nil, exactPath: nil, requestHeaders: [:], requestBodySHA256: nil, fileVersion: secureFile.version)
        let unverifiedSecureRequest = SecureFileApprovalRequest(agent: unverifiedAgent, file: secureFile, purpose: "Unverified fingerprint", descriptor: unverifiedSecureDescriptor, destructive: false, persistentRulesAllowed: false, approvalFacts: SecureFileOperationApprovalFacts(destructive: false, operationLabel: "Public fingerprint"), bodyByteCount: 0)
        let unverifiedSecureTask = Task { try await unverifiedQueue.requestSecureFileApproval(unverifiedSecureRequest, present: { prompt in await unverifiedDisplay.record(prompt) }) }
        try await waitForApprovalPromptCount(unverifiedDisplay, atLeast: 2)
        let unverifiedSecurePrompt = try await unverifiedDisplay.requireLastPrompt()
        try expect(unverifiedSecurePrompt.purpose == "Unverified fingerprint" && !unverifiedSecurePrompt.persistentRulesAllowed, "Secure-file prompt for an unverified agent must not offer saved exact rules")
        await unverifiedQueue.decide(.denied)
        _ = try await unverifiedSecureTask.value

        for (button, outcome) in [(ApprovalType.denied, ApprovalOutcome.deny), (.temporary15m, .temporary15m), (.persistentExact, .persistentExact), (.denyAndPause, .denyAndPause)] {
            let expectedPromptCount = await display.nonNilPromptCount() + 1
            let task = Task { try await queue.requestApproval(request, present: { prompt in await display.record(prompt) }) }
            try await waitForApprovalPromptCount(display, atLeast: expectedPromptCount)
            await queue.decide(button)
            let mappedOutcome = try await task.value
            try expect(mappedOutcome == outcome, "Approval button \(button.rawValue) mapped to wrong outcome")
        }

        let queuedDisplay = ApprovalPromptDisplayRecorder()
        let queuedQueue = ApprovalPromptQueue(timeoutSeconds: 30)
        let queuedFirst = Task { try await queuedQueue.requestApproval(request, present: { prompt in await queuedDisplay.record(prompt) }) }
        try await waitForApprovalPromptCount(queuedDisplay, atLeast: 1)
        let secondAgent = AgentProfile(id: "agt_prompt_two", displayName: "Prompt Agent Two", executablePath: "/usr/bin/agent-two", signingStatus: .signed, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "agent-sha-two", fingerprintHash: "fingerprint_prompt_two", firstSeenAt: now, lastSeenAt: now)
        let secondProfile = SecretProfile(id: "sec_prompt_two", displayName: "Prompt Profile Two", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let secondDescriptor = ExactRequestDescriptor(agentFingerprintHash: secondAgent.fingerprintHash, profile: secondProfile, request: BrokerCallRequest(profile: secondProfile.id, purpose: "Second approval", method: .GET, path: "/v1/other"), body: nil)
        let secondRequest = ApprovalRequest(agent: secondAgent, profile: secondProfile, purpose: "Second approval", descriptor: secondDescriptor, destructive: false, persistentRulesAllowed: true, bodyByteCount: 0)
        let queuedSecond = Task { try await queuedQueue.requestApproval(secondRequest, present: { prompt in await queuedDisplay.record(prompt) }) }
        try await Task.sleep(nanoseconds: 1_000_000)
        let queuedNonNilCount = await queuedDisplay.nonNilPromptCount()
        try expect(queuedNonNilCount == 1, "Queued prompt should not display before current prompt completes")
        await queuedQueue.decide(.allowOnce)
        _ = try await queuedFirst.value
        try await waitForApprovalPromptCount(queuedDisplay, atLeast: 2)
        let displayedSecondPrompt = await queuedDisplay.lastNonNilPrompt()
        try expect(displayedSecondPrompt?.purpose == "Second approval", "Queued prompt did not start after current prompt completed")
        await queuedQueue.decide(.temporary15m)
        let secondOutcome = try await queuedSecond.value
        try expect(secondOutcome == .temporary15m, "Queued prompt decision did not resume second continuation")

        let duplicateDisplay = ApprovalPromptDisplayRecorder()
        let duplicateQueue = ApprovalPromptQueue(timeoutSeconds: 30)
        let duplicateFirst = Task { try await duplicateQueue.requestApproval(request, present: { prompt in await duplicateDisplay.record(prompt) }) }
        try await waitForApprovalPromptCount(duplicateDisplay, atLeast: 1)
        do {
            _ = try await duplicateQueue.requestApproval(request, present: { prompt in await duplicateDisplay.record(prompt) })
            throw CheckFailure(description: "Duplicate active prompt for the same agent unexpectedly succeeded")
        } catch let code as AgentSecretsErrorCode {
            try expect(code == .approvalRateLimited, "Duplicate active prompt should fail with APPROVAL_RATE_LIMITED")
        }
        await duplicateQueue.decide(.allowOnce)
        _ = try await duplicateFirst.value

        let timeoutDisplay = ApprovalPromptDisplayRecorder()
        let timeoutQueue = ApprovalPromptQueue(timeoutSeconds: 0.01)
        let timeoutTask = Task { try await timeoutQueue.requestApproval(request, present: { prompt in await timeoutDisplay.record(prompt) }) }
        try await waitForApprovalPromptCount(timeoutDisplay, atLeast: 1)
        do {
            _ = try await timeoutTask.value
            throw CheckFailure(description: "Timed-out approval unexpectedly returned an outcome")
        } catch let code as AgentSecretsErrorCode {
            try expect(code == .approvalTimeout, "Timed-out approval returned \(code.rawValue) instead of APPROVAL_TIMEOUT")
        }

        let cancelDisplay = ApprovalPromptDisplayRecorder()
        let cancelQueue = ApprovalPromptQueue(timeoutSeconds: 30)
        let cancelTask = Task { try await cancelQueue.requestApproval(request, present: { prompt in await cancelDisplay.record(prompt) }) }
        try await waitForApprovalPromptCount(cancelDisplay, atLeast: 1)
        await cancelQueue.cancelAll(with: .paused)
        do {
            _ = try await cancelTask.value
            throw CheckFailure(description: "Cancelled approval unexpectedly returned an outcome")
        } catch let code as AgentSecretsErrorCode {
            try expect(code == .paused, "Cancelled approval returned \(code.rawValue) instead of PAUSED")
        }

        let rateQueue = ApprovalPromptQueue(timeoutSeconds: 30)
        let rateDisplay = ApprovalPromptDisplayRecorder()
        for index in 0..<5 {
            let task = Task { try await rateQueue.requestApproval(request, present: { prompt in await rateDisplay.record(prompt) }) }
            try await waitForApprovalPromptCount(rateDisplay, atLeast: index + 1)
            await rateQueue.decide(.allowOnce)
            let rateOutcome = try await task.value
            try expect(rateOutcome == .allowOnce, "Prompt reservation \(index) should be accepted")
        }
        do {
            _ = try await rateQueue.requestApproval(request, present: { prompt in await rateDisplay.record(prompt) })
            throw CheckFailure(description: "Sixth prompt in rate window unexpectedly succeeded")
        } catch let code as AgentSecretsErrorCode {
            try expect(code == .approvalRateLimited, "Sixth prompt in rate window should fail with APPROVAL_RATE_LIMITED")
        }
    }

}
