import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkBrokerFailurePrecedenceAndReceipts() async throws {
        let profile = SecretProfile(id: "sec_fixture", displayName: "GitHub", serviceType: .githubAPI, baseURL: "https://api.github.com", baseHost: "api.github.com", authType: .bearer, authHeaderName: nil)
        let runtime = CheckRuntime(profiles: [profile])
        let lockedAttemptRecorder = LockedVaultAttemptRecorder()
        let broker = LocalBroker(
            vaultState: runtime,
            profiles: runtime,
            agents: runtime,
            exactRules: ExactRules(persistence: runtime),
            approvals: runtime,
            secrets: runtime,
            receipts: runtime,
            inFlight: runtime,
            lockedVaultAttemptHandler: { attempt in
                await lockedAttemptRecorder.record(attempt)
            }
        )
        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent", displayName: "zsh", persistentRulesAllowed: true, reparented: false)

        await runtime.setLocked(true)
        let locked = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "List user", method: .GET, path: "/user"), peer: peer, identity: identity)
        try expect(locked.ok == false && locked.errorCode == .vaultLocked, "Locked call did not return VAULT_LOCKED")
        let lockedAttempts = await lockedAttemptRecorder.snapshot()
        try expect(lockedAttempts.count == 1, "Locked call should notify once")
        try expect(lockedAttempts[0].agentDisplayName == "zsh", "Locked notification did not preserve agent display name")
        try expect(lockedAttempts[0].agentFingerprintHash == "fixture-agent", "Locked notification did not preserve agent fingerprint")
        switch lockedAttempts[0].target {
        case .profileCall(let profileNameOrID, let method, let path):
            try expect(profileNameOrID == profile.id, "Locked notification did not preserve requested profile")
            try expect(method == .GET, "Locked notification did not preserve requested method")
            try expect(path == "/user", "Locked notification did not preserve requested path")
        default:
            throw CheckFailure(description: "Locked profile call produced the wrong notification target kind")
        }
        await runtime.setLocked(false)

        let unknown = await broker.handleCall(BrokerCallRequest(profile: "missing", purpose: "List user", method: .GET, path: "/user"), peer: peer, identity: identity)
        try expect(unknown.ok == false && unknown.errorCode == .unknownProfile, "Unknown profile did not return UNKNOWN_PROFILE")

        let unsafe = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "List user", method: .GET, path: "/user", headers: ["Authorization": "Bearer bad"]), peer: peer, identity: identity)
        try expect(unsafe.ok == false && unsafe.errorCode == .unsafeHeader, "Unsafe header did not return UNSAFE_HEADER")
        let receipts = await runtime.receiptCount()
        try expect(receipts >= 3, "Broker did not write receipts for blocked attempts")
    }

    static func checkApprovedHTTPSCallRedacts() async throws {
        let profile = SecretProfile(id: "sec_fixture", displayName: "Fixture", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let runtime = CheckRuntime(profiles: [profile])
        await runtime.setApprovalOutcome(.allowOnce)
        let broker = LocalBroker(vaultState: runtime, profiles: runtime, agents: runtime, exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: runtime, receipts: runtime, inFlight: runtime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-approved", displayName: "zsh", persistentRulesAllowed: true, reparented: false)
        let response = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Fetch fixture", method: .GET, path: "/resource", headers: ["Accept": "application/json"], requestContext: RequestContext(harnessName: "oh-my-pi", harnessSessionID: "session-approved")), peer: peer, identity: identity)
        try expect(response.ok == true, "Approved broker call failed: \(response.errorCode?.rawValue ?? "unknown")")
        try expect(response.secretExposed == false, "Broker response reported secret exposure")
        try expect(response.bodyText?.contains("fixture_secret_value_12345") == false, "Broker body leaked raw secret")
        try expect(response.bodyText?.contains("[REDACTED_SECRET]") == true, "Broker body did not redact secret")
        try expect(response.headers?["set-cookie"] == nil, "Broker returned sensitive Set-Cookie header")
        try expect(response.headers?["x-trace"] == "[REDACTED_SECRET]", "Broker did not redact header secret")
        let receipt = await runtime.lastReceipt()
        try expect(receipt?.agentDisplayNameSnapshot == "zsh", "Broker receipt did not snapshot agent display name")
        try expect(receipt?.agentExecutablePathSnapshot == "/bin/zsh", "Broker receipt did not snapshot agent executable path")
        try expect(receipt?.agentFingerprintHashSnapshot == "fixture-agent-approved", "Broker receipt did not snapshot agent fingerprint")
        try expect(receipt?.harnessName == "oh-my-pi", "Broker receipt did not persist harness name")
        try expect(receipt?.harnessSessionID == "session-approved", "Broker receipt did not persist harness session")
        try expect(receipt?.requestedAt != nil, "Broker receipt did not persist request timestamp")
        let oneShotSecrets = SingleUseSecretStore(secret: "fixture_secret_value_12345")
        let oneShotBroker = LocalBroker(vaultState: runtime, profiles: runtime, agents: runtime, exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: oneShotSecrets, receipts: runtime, inFlight: runtime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let oneShotResponse = await oneShotBroker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Fetch fixture one-shot", method: .GET, path: "/resource", headers: ["Accept": "application/json"]), peer: peer, identity: identity)
        try expect(oneShotResponse.ok == true, "One-shot secret broker call failed: \(oneShotResponse.errorCode?.rawValue ?? "unknown")")
        try expect(oneShotResponse.bodyText?.contains("fixture_secret_value_12345") == false, "One-shot secret broker call leaked raw secret")
        let oneShotReads = await oneShotSecrets.readCount()
        try expect(oneShotReads == 1, "Brokered attempt should not re-read the secret after execution")
    }

    static func checkHTTPProbeSafety() async throws {
        let success = await HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]).probe(
            baseURL: "https://api.example.com",
            path: "/resource",
            authType: .bearer,
            secret: "fixture_secret_value_12345",
            customHeaderName: nil
        )
        try expect(success.statusCode == 200, "Credential probe did not report the HTTP status")

        let invalidHeader = await HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]).probe(
            baseURL: "https://api.example.com",
            path: "/resource",
            authType: .customHeader,
            secret: "fixture_secret_value_12345",
            customHeaderName: "Authorization"
        )
        try expect(invalidHeader.statusCode == nil, "Credential probe allowed a broker-owned custom auth header")

        let crossHostRedirect = await HTTPBrokerClient(protocolClasses: [CrossHostRedirectURLProtocol.self]).probe(
            baseURL: "https://api.example.com",
            path: "/redirect",
            authType: .bearer,
            secret: "fixture_secret_value_12345",
            customHeaderName: nil
        )
        try expect(crossHostRedirect.statusCode == nil, "Credential probe followed a cross-host redirect")

        let root = try repositoryRoot()
        let vaultActionsSource = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/VaultActions.swift"), encoding: .utf8)
        try expect(!vaultActionsSource.contains("(statusCode ?? 0) < 300"), "Credential test outcomes must not treat nil HTTP status as success")
    }

    static func checkLockedProfileDiscoveryWhenAllowed() async throws {
        let profile = SecretProfile(id: "sec_visible", displayName: "Visible", serviceType: .githubAPI, baseURL: "https://api.github.com", baseHost: "api.github.com", authType: .bearer, authHeaderName: nil)
        let runtime = CheckRuntime(profiles: [profile])
        await runtime.setLocked(true)
        await runtime.setAllowProfileDiscoveryWhileLocked(true)
        let broker = LocalBroker(vaultState: runtime, profiles: runtime, agents: runtime, exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: runtime, receipts: runtime, inFlight: runtime)
        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-profiles", displayName: "zsh", persistentRulesAllowed: true, reparented: false)
        let response = await broker.handleProfiles(peer: peer, identity: identity)
        try expect(response.ok == true, "Locked profile discovery should succeed when explicitly allowed")
        try expect(response.profiles.count == 1, "Expected one discoverable profile")
        try expect(response.profiles[0].displayName == "Visible", "Profile summary display name mismatch")
        try expect(response.profiles[0].baseHost == "api.github.com", "Profile summary host mismatch")
    }

    static func checkRuleReuseAndBodyHash() async throws {
        let profile = SecretProfile(id: "sec_rules", displayName: "Rules", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let runtime = CheckRuntime(profiles: [profile])
        await runtime.setApprovalOutcome(.temporary15m)
        let broker = LocalBroker(vaultState: runtime, profiles: runtime, agents: runtime, exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: runtime, receipts: runtime, inFlight: runtime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-rules", displayName: "zsh", persistentRulesAllowed: true, reparented: false)

        let bodyA = Data("alpha".utf8).base64EncodedString()
        let first = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Create rule", method: .POST, path: "/resource", headers: [:], bodyBase64: bodyA), peer: peer, identity: identity)
        try expect(first.ok == true, "First temporary-rule call failed")
        let approvalsAfterFirst = await runtime.approvalCallCount()

        let second = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Reuse rule", method: .POST, path: "/resource", headers: [:], bodyBase64: bodyA), peer: peer, identity: identity)
        try expect(second.ok == true, "Second exact temporary-rule call failed")
        let approvalsAfterSecond = await runtime.approvalCallCount()
        try expect(approvalsAfterSecond == approvalsAfterFirst, "Exact repeated request should not prompt again while temporary rule is active")

        let bodyB = Data("beta".utf8).base64EncodedString()
        let third = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Different body", method: .POST, path: "/resource", headers: [:], bodyBase64: bodyB), peer: peer, identity: identity)
        try expect(third.ok == true, "Changed-body request failed unexpectedly")
        let approvalsAfterThird = await runtime.approvalCallCount()
        try expect(approvalsAfterThird == approvalsAfterFirst + 1, "Changed body hash should prompt again")
    }

    static func checkPausedAmbiguousAndPromptErrors() async throws {
        let duplicateA = SecretProfile(id: "sec_dup_a", displayName: "Duplicate", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let duplicateB = SecretProfile(id: "sec_dup_b", displayName: "Duplicate", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let runtime = CheckRuntime(profiles: [duplicateA, duplicateB])
        let broker = LocalBroker(vaultState: runtime, profiles: runtime, agents: runtime, exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: runtime, receipts: runtime, inFlight: runtime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-errors", displayName: "zsh", persistentRulesAllowed: true, reparented: false)

        let ambiguous = await broker.handleCall(BrokerCallRequest(profile: "Duplicate", purpose: "Ambiguous", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(ambiguous.errorCode == .ambiguousProfile, "Duplicate display name should return AMBIGUOUS_PROFILE")

        await runtime.setPaused(true)
        let paused = await broker.handleCall(BrokerCallRequest(profile: duplicateA.id, purpose: "Paused", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(paused.errorCode == .paused, "Paused runtime should return PAUSED")
        await runtime.setPaused(false)

        await runtime.setApprovalError(.approvalRateLimited)
        let rateLimited = await broker.handleCall(BrokerCallRequest(profile: duplicateA.id, purpose: "Rate limited", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(rateLimited.errorCode == .approvalRateLimited, "Approval queue rate limit should return APPROVAL_RATE_LIMITED")
        await runtime.setApprovalError(nil)

        await runtime.setApprovalError(.approvalTimeout)
        let timedOut = await broker.handleCall(BrokerCallRequest(profile: duplicateA.id, purpose: "Timeout", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(timedOut.errorCode == .approvalTimeout, "Approval error should return APPROVAL_TIMEOUT")
        await runtime.setApprovalError(nil)
    }

    static func checkDenyAndPauseAndPersistentRule() async throws {
        let profile = SecretProfile(id: "sec_persistent", displayName: "Persistent", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        let runtime = CheckRuntime(profiles: [profile])
        let broker = LocalBroker(vaultState: runtime, profiles: runtime, agents: runtime, exactRules: ExactRules(persistence: runtime), approvals: runtime, secrets: runtime, receipts: runtime, inFlight: runtime, httpClient: HTTPBrokerClient(protocolClasses: [CheckURLProtocol.self]))
        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-persistent", displayName: "zsh", persistentRulesAllowed: true, reparented: false)

        await runtime.setApprovalOutcome(.denyAndPause)
        let denied = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Pause me", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(denied.errorCode == .approvalDenied, "Deny-and-pause should deny the request")
        let paused = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Paused follow-up", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(paused.errorCode == .paused, "Subsequent request should be paused after deny-and-pause")

        await runtime.clearPausedAgents()
        await runtime.setApprovalOutcome(.persistentExact)
        let allowed = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Save persistent rule", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(allowed.ok == true, "Persistent rule seed request failed")
        let approvalsAfterAllow = await runtime.approvalCallCount()
        let repeatAllowed = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Reuse persistent rule", method: .GET, path: "/resource"), peer: peer, identity: identity)
        try expect(repeatAllowed.ok == true, "Persistent rule repeat request failed")
        let approvalsAfterRepeat = await runtime.approvalCallCount()
        try expect(approvalsAfterRepeat == approvalsAfterAllow, "Persistent exact rule should bypass repeated approval")
        if let linkedRuleID = await runtime.lastSavedRuleID() {
            await runtime.setBlockedLinkedRuleID(linkedRuleID)
            let blocked = await broker.handleCall(BrokerCallRequest(profile: profile.id, purpose: "Revoked in flight", method: .GET, path: "/resource"), peer: peer, identity: identity)
            try expect(blocked.errorCode == .blockedInFlight, "Revoked exact rule should block in-flight response")
            await runtime.setBlockedLinkedRuleID(nil)
        }
    }

}
