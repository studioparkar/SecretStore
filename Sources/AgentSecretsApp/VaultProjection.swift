import AgentSecretsCore
import Foundation

struct VaultProjection {
    struct Inputs: Sendable, Equatable {
        var searchText: String
        var secureFileFilter: String
        var agentFilter: String
        var receiptFilter: String
        var profiles: [SecretProfile]
        var secureFiles: [SecureFileRecord]
        var agents: [AgentProfile]
        var rules: [AccessRule]
        var secureFileRules: [SecureFileOperationRule]
        var receipts: [Receipt]
    }

    struct Snapshot: Sendable, Equatable {
        var filteredProfiles: [SecretProfile] = []
        var filteredSecureFiles: [SecureFileRecord] = []
        var filteredAgents: [AgentProfile] = []
        var filteredReceipts: [Receipt] = []
        var filteredReceiptsByProfileID: [String: [Receipt]] = [:]
        var filteredReceiptsBySecureFileID: [String: [Receipt]] = [:]
        var activeRuleCountsByProfileID: [String: Int] = [:]
        var activeRuleCountsByAgentID: [String: Int] = [:]
        var activeRuleCountsBySecureFileID: [String: Int] = [:]
        var profilesDueForRotation: [SecretProfile] = []
        var secureFilesDueForRotation: [SecureFileRecord] = []
        var rotationSummaryText = "No rotation reminders are due."
    }

    func snapshot(for inputs: Inputs, now: Date = .now) -> Snapshot {
        let filteredProfiles = filteredProfiles(from: inputs.profiles, query: inputs.searchText)
        let filteredSecureFiles = filteredSecureFiles(
            from: inputs.secureFiles, query: inputs.secureFileFilter)
        let filteredAgents = filteredAgents(from: inputs.agents, query: inputs.agentFilter)
        let filteredReceipts = filteredReceipts(from: inputs.receipts, query: inputs.receiptFilter)
        // Owner-scoped receipt lists no longer expose a search box, so they must
        // ignore the global Receipts-screen query. Sort newest-first (matching
        // filteredReceipts(from:query:)) but keep every receipt for the owner.
        let sortedReceipts = inputs.receipts.sorted { $0.occurredAt > $1.occurredAt }
        let activeRuleCounts = activeRuleCounts(
            from: inputs.rules, secureFileRules: inputs.secureFileRules, now: now)
        let receiptsByOwner = filteredReceiptsByOwner(from: sortedReceipts)
        let profilesDueForRotation = profilesDueForRotation(from: inputs.profiles, now: now)
        let secureFilesDueForRotation = secureFilesDueForRotation(
            from: inputs.secureFiles, now: now)

        return Snapshot(
            filteredProfiles: filteredProfiles,
            filteredSecureFiles: filteredSecureFiles,
            filteredAgents: filteredAgents,
            filteredReceipts: filteredReceipts,
            filteredReceiptsByProfileID: receiptsByOwner.byProfileID,
            filteredReceiptsBySecureFileID: receiptsByOwner.bySecureFileID,
            activeRuleCountsByProfileID: activeRuleCounts.byProfileID,
            activeRuleCountsByAgentID: activeRuleCounts.byAgentID,
            activeRuleCountsBySecureFileID: activeRuleCounts.bySecureFileID,
            profilesDueForRotation: profilesDueForRotation,
            secureFilesDueForRotation: secureFilesDueForRotation,
            rotationSummaryText: rotationSummaryText(
                profileCount: profilesDueForRotation.count,
                fileCount: secureFilesDueForRotation.count)
        )
    }

    func rotationState(for profile: SecretProfile, now: Date = .now) -> RotationReminderState {
        RotationReminderPolicy.state(
            now: now,
            lastRotatedAt: profile.lastRotatedAt,
            intervalDays: profile.rotationIntervalDays,
            snoozedUntil: profile.rotationSnoozedUntil
        )
    }

    func rotationState(for secureFile: SecureFileRecord, now: Date = .now) -> RotationReminderState
    {
        RotationReminderPolicy.state(
            now: now,
            lastRotatedAt: secureFile.lastRotatedAt,
            intervalDays: secureFile.rotationIntervalDays,
            snoozedUntil: secureFile.rotationSnoozedUntil
        )
    }

    private func filteredProfiles(from profiles: [SecretProfile], query: String) -> [SecretProfile]
    {
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedQuery.isEmpty else {
            return profiles.filter { $0.status != .deleted }
        }

        return profiles.filter { profile in
            profile.status != .deleted
                && (profile.displayName.localizedStandardContains(trimmedQuery)
                    || profile.baseHost.localizedStandardContains(trimmedQuery))
        }
    }

    private func filteredSecureFiles(from secureFiles: [SecureFileRecord], query: String)
        -> [SecureFileRecord]
    {
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedQuery.isEmpty else {
            return secureFiles.filter { $0.status != .deleted }
        }

        return secureFiles.filter { secureFile in
            secureFile.status != .deleted
                && (secureFile.displayName.localizedStandardContains(trimmedQuery)
                    || secureFile.materialType.rawValue.localizedStandardContains(trimmedQuery))
        }
    }

    private func filteredAgents(from agents: [AgentProfile], query: String) -> [AgentProfile] {
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedQuery.isEmpty else { return agents }

        return agents.filter { agent in
            agent.displayName.localizedStandardContains(trimmedQuery)
                || agent.executablePath.localizedStandardContains(trimmedQuery)
                || agent.signingStatus.rawValue.localizedStandardContains(trimmedQuery)
        }
    }

    private func filteredReceipts(from receipts: [Receipt], query: String) -> [Receipt] {
        let sortedReceipts = receipts.sorted { $0.occurredAt > $1.occurredAt }
        let trimmedQuery = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedQuery.isEmpty else { return sortedReceipts }

        return sortedReceipts.filter { receipt in
            [
                receipt.secretDisplayNameSnapshot,
                receipt.secureFileDisplayNameSnapshot,
                receipt.agentDisplayNameSnapshot,
                receipt.agentExecutablePathSnapshot,
                receipt.agentFingerprintHashSnapshot,
                receipt.harnessName,
                receipt.harnessSessionID,
                receipt.baseHost,
                receipt.exactPath,
                receipt.errorCode?.rawValue,
                receipt.method?.rawValue,
                receipt.decision.rawValue,
            ]
            .compactMap(\.self)
            .contains { $0.localizedStandardContains(trimmedQuery) }
        }
    }

    private func activeRuleCounts(
        from rules: [AccessRule],
        secureFileRules: [SecureFileOperationRule],
        now: Date
    ) -> (byProfileID: [String: Int], byAgentID: [String: Int], bySecureFileID: [String: Int]) {
        var countsByProfileID: [String: Int] = [:]
        var countsByAgentID: [String: Int] = [:]
        for rule in rules where rule.revokedAt == nil && (rule.expiresAt ?? .distantFuture) > now {
            countsByProfileID[rule.secretID, default: 0] += 1
            countsByAgentID[rule.agentID, default: 0] += 1
        }

        var countsBySecureFileID: [String: Int] = [:]
        for rule in secureFileRules
        where rule.revokedAt == nil && (rule.expiresAt ?? .distantFuture) > now {
            countsBySecureFileID[rule.secretFileID, default: 0] += 1
        }

        return (countsByProfileID, countsByAgentID, countsBySecureFileID)
    }

    private func filteredReceiptsByOwner(from receipts: [Receipt]) -> (
        byProfileID: [String: [Receipt]], bySecureFileID: [String: [Receipt]]
    ) {
        var receiptsByProfileID: [String: [Receipt]] = [:]
        var receiptsBySecureFileID: [String: [Receipt]] = [:]
        for receipt in receipts {
            if let profileID = receipt.secretID {
                receiptsByProfileID[profileID, default: []].append(receipt)
            }
            if let secureFileID = receipt.secureFileID {
                receiptsBySecureFileID[secureFileID, default: []].append(receipt)
            }
        }
        return (receiptsByProfileID, receiptsBySecureFileID)
    }

    private func profilesDueForRotation(from profiles: [SecretProfile], now: Date)
        -> [SecretProfile]
    {
        profiles.filter { profile in
            guard profile.status != .deleted else { return false }
            let state = rotationState(for: profile, now: now)
            return state == .due || state == .upcoming
        }
    }

    private func secureFilesDueForRotation(from secureFiles: [SecureFileRecord], now: Date)
        -> [SecureFileRecord]
    {
        secureFiles.filter { secureFile in
            guard secureFile.status != .deleted else { return false }
            let state = rotationState(for: secureFile, now: now)
            return state == .due || state == .upcoming
        }
    }

    private func rotationSummaryText(profileCount: Int, fileCount: Int) -> String {
        switch (profileCount, fileCount) {
        case (0, 0):
            return "No rotation reminders are due."
        case (_, 0):
            return
                "\(profileCount) API \(profileCount == 1 ? "secret needs" : "secrets need") rotation soon."
        case (0, _):
            return
                "\(fileCount) secure \(fileCount == 1 ? "file needs" : "files need") rotation soon."
        default:
            return
                "\(profileCount) API \(profileCount == 1 ? "secret" : "secrets") and \(fileCount) secure \(fileCount == 1 ? "file need" : "files need") rotation soon."
        }
    }
}
