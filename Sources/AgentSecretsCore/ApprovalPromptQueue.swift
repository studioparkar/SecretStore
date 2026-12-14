import Foundation

public enum ApprovalPromptTargetKind: String, Sendable, Equatable {
    case profile
    case secureFile
}

public struct ApprovalPrompt: Identifiable, Sendable, Equatable {
    public var id: String
    public var agentID: String
    public var agentDisplayName: String
    public var executablePath: String
    public var signingStatus: SigningStatus
    /// Server-derived eligibility for "Always allow exact" rules; mirrors the
    /// invoking identity's `persistentRulesAllowed` that `ExactRules` enforces.
    public var persistentRulesAllowed: Bool
    public var purpose: String
    public var targetKind: ApprovalPromptTargetKind
    public var targetID: String
    public var targetLabel: String
    public var targetDisplayName: String
    public var actionLabel: String
    public var actionValue: String
    public var payloadByteLabel: String
    public var payloadHashLabel: String
    public var payloadByteCount: Int
    public var payloadSHA256: String?
    public var warningText: String?

    public init(
        id: String = IDGenerator.make("apv"),
        agentID: String,
        agentDisplayName: String,
        executablePath: String,
        signingStatus: SigningStatus,
        persistentRulesAllowed: Bool,
        purpose: String,
        targetKind: ApprovalPromptTargetKind,
        targetID: String,
        targetLabel: String,
        targetDisplayName: String,
        actionLabel: String,
        actionValue: String,
        payloadByteLabel: String,
        payloadHashLabel: String,
        payloadByteCount: Int,
        payloadSHA256: String?,
        warningText: String?
    ) {
        self.id = id
        self.agentID = agentID
        self.agentDisplayName = agentDisplayName
        self.executablePath = executablePath
        self.signingStatus = signingStatus
        self.persistentRulesAllowed = persistentRulesAllowed
        self.purpose = purpose
        self.targetKind = targetKind
        self.targetID = targetID
        self.targetLabel = targetLabel
        self.targetDisplayName = targetDisplayName
        self.actionLabel = actionLabel
        self.actionValue = actionValue
        self.payloadByteLabel = payloadByteLabel
        self.payloadHashLabel = payloadHashLabel
        self.payloadByteCount = payloadByteCount
        self.payloadSHA256 = payloadSHA256
        self.warningText = warningText
    }
}

public actor ApprovalPromptQueue {
    public typealias Presenter = @Sendable (ApprovalPrompt?) async -> Void

    private struct QueueItem {
        var agentFingerprintHash: String
        var prompt: ApprovalPrompt
        var presenter: Presenter
        var continuation: CheckedContinuation<ApprovalOutcome, Error>
    }

    private let timeoutDuration: Duration
    private var current: QueueItem?
    private var queued: [QueueItem] = []
    private var timeoutTask: Task<Void, Never>?
    private var activePrompts = Set<String>()
    private var promptHistory: [String: [Date]] = [:]

    public init(timeoutSeconds: TimeInterval = AgentSecretsConstants.approvalTimeoutSeconds) {
        let seconds = max(0, timeoutSeconds)
        self.timeoutDuration = .nanoseconds(Int64(seconds * 1_000_000_000))
    }

    public func requestApproval(_ request: ApprovalRequest, present: @escaping Presenter) async throws -> ApprovalOutcome {
        let prompt = ApprovalPrompt(
            agentID: request.agent.id,
            agentDisplayName: request.agent.displayName,
            executablePath: request.agent.executablePath,
            signingStatus: request.agent.signingStatus,
            persistentRulesAllowed: request.persistentRulesAllowed,
            purpose: request.purpose,
            targetKind: .profile,
            targetID: request.profile.id,
            targetLabel: "Profile",
            targetDisplayName: request.profile.displayName,
            actionLabel: "Request",
            actionValue: "\(request.descriptor.method.rawValue) https://\(request.descriptor.baseHost)\(request.descriptor.exactPath)",
            payloadByteLabel: "Body bytes",
            payloadHashLabel: "Body SHA-256",
            payloadByteCount: request.bodyByteCount,
            payloadSHA256: request.descriptor.requestBodySHA256,
            warningText: request.destructive ? "Destructive request requires explicit approval." : nil
        )
        return try await enqueue(agentFingerprintHash: request.agent.fingerprintHash, prompt: prompt, present: present)
    }

    public func requestSecureFileApproval(_ request: SecureFileApprovalRequest, present: @escaping Presenter) async throws -> ApprovalOutcome {
        let actionValue: String
        if let method = request.descriptor.method,
           let host = request.descriptor.baseHost,
           let path = request.descriptor.exactPath {
            actionValue = "\(request.operationLabel) · \(method.rawValue) https://\(host)\(path)"
        } else if let method = request.descriptor.method,
                  let path = request.descriptor.exactPath {
            actionValue = "\(request.operationLabel) · \(method.rawValue) \(path)"
        } else {
            actionValue = request.operationLabel
        }

        let prompt = ApprovalPrompt(
            agentID: request.agent.id,
            agentDisplayName: request.agent.displayName,
            executablePath: request.agent.executablePath,
            signingStatus: request.agent.signingStatus,
            persistentRulesAllowed: request.persistentRulesAllowed,
            purpose: request.purpose,
            targetKind: .secureFile,
            targetID: request.file.id,
            targetLabel: "Secure file",
            targetDisplayName: request.file.displayName,
            actionLabel: "Operation",
            actionValue: actionValue,
            payloadByteLabel: "Input bytes",
            payloadHashLabel: "Input SHA-256",
            payloadByteCount: request.bodyByteCount,
            payloadSHA256: request.descriptor.inputSHA256,
            warningText: request.destructive ? "Destructive operation requires explicit approval." : nil
        )
        return try await enqueue(agentFingerprintHash: request.agent.fingerprintHash, prompt: prompt, present: present)
    }

    public func decide(_ type: ApprovalType) async {
        await completeCurrent(.success(Self.outcome(for: type)))
    }

    public func cancelAll(with code: AgentSecretsErrorCode) async {
        timeoutTask?.cancel()
        timeoutTask = nil

        let currentItem = current
        current = nil
        let queuedItems = queued
        queued.removeAll()

        if let currentItem {
            finishPromptReservation(for: currentItem.agentFingerprintHash)
            currentItem.continuation.resume(throwing: code)
            await currentItem.presenter(nil)
        }
        for item in queuedItems {
            finishPromptReservation(for: item.agentFingerprintHash)
            item.continuation.resume(throwing: code)
        }
    }

    private func enqueue(agentFingerprintHash: String, prompt: ApprovalPrompt, present: @escaping Presenter) async throws -> ApprovalOutcome {
        let now = Date()
        guard reservePromptSlot(for: agentFingerprintHash, now: now) else {
            throw AgentSecretsErrorCode.approvalRateLimited
        }

        return try await withCheckedThrowingContinuation { continuation in
            let item = QueueItem(agentFingerprintHash: agentFingerprintHash, prompt: prompt, presenter: present, continuation: continuation)
            if current == nil {
                current = item
                scheduleTimeout(for: prompt.id)
                Task { await present(prompt) }
            } else {
                queued.append(item)
            }
        }
    }

    private func completeCurrent(_ result: Result<ApprovalOutcome, Error>) async {
        guard let item = current else { return }
        current = nil
        timeoutTask?.cancel()
        timeoutTask = nil
        finishPromptReservation(for: item.agentFingerprintHash)

        switch result {
        case .success(let outcome):
            item.continuation.resume(returning: outcome)
        case .failure(let error):
            item.continuation.resume(throwing: error)
        }
        await item.presenter(nil)
        await presentNextIfNeeded()
    }

    private func presentNextIfNeeded() async {
        guard current == nil, !queued.isEmpty else { return }
        let item = queued.removeFirst()
        current = item
        scheduleTimeout(for: item.prompt.id)
        await item.presenter(item.prompt)
    }

    private func reservePromptSlot(for agentFingerprintHash: String, now: Date) -> Bool {
        let cutoff = now.addingTimeInterval(-5 * 60)
        let recent = (promptHistory[agentFingerprintHash] ?? []).filter { $0 >= cutoff }
        guard recent.count < 5, !activePrompts.contains(agentFingerprintHash), activePrompts.count < 5 else {
            promptHistory[agentFingerprintHash] = recent
            return false
        }
        activePrompts.insert(agentFingerprintHash)
        promptHistory[agentFingerprintHash] = recent + [now]
        return true
    }

    private func finishPromptReservation(for agentFingerprintHash: String) {
        activePrompts.remove(agentFingerprintHash)
    }

    private func scheduleTimeout(for promptID: String) {
        timeoutTask?.cancel()
        let timeoutDuration = timeoutDuration
        timeoutTask = Task { [weak self] in
            try? await Task.sleep(for: timeoutDuration)
            guard !Task.isCancelled else { return }
            await self?.timeout(promptID: promptID)
        }
    }

    private func timeout(promptID: String) async {
        guard current?.prompt.id == promptID else { return }
        await completeCurrent(.failure(AgentSecretsErrorCode.approvalTimeout))
    }

    private static func outcome(for type: ApprovalType) -> ApprovalOutcome {
        switch type {
        case .denied: .deny
        case .allowOnce: .allowOnce
        case .temporary15m: .temporary15m
        case .persistentExact: .persistentExact
        case .denyAndPause: .denyAndPause
        }
    }
}
