import AgentSecretsCore
import SwiftUI

struct ReceiptsView: View {
    @EnvironmentObject private var model: AppModel
    let receipts: [Receipt]
    var isEmbedded: Bool = false
    @State private var selectedReceiptID: Receipt.ID?
    @State private var presentedReceipt: Receipt?

    var selectedReceipt: Receipt? {
        guard let selectedReceiptID else { return receipts.first }
        return receipts.first { $0.id == selectedReceiptID }
    }

    @ViewBuilder
    var body: some View {
        if isEmbedded {
            content
                .onChange(of: selectedReceiptID) { _, newID in
                    guard let newID else { return }
                    presentedReceipt = receipts.first { $0.id == newID }
                }
                .sheet(item: $presentedReceipt, onDismiss: { selectedReceiptID = nil }) {
                    receipt in
                    ReceiptDetailSheet(receipt: receipt)
                        .environmentObject(model)
                }
        } else {
            content
                .navigationTitle("Receipts")
                .searchable(
                    text: $model.receiptFilter,
                    prompt: Text(
                        "Filter by date, agent, profile, decision, host, method, error code, or status code"
                    )
                )
        }
    }

    private var content: some View {
        GeometryReader { proxy in
            let useCompactLayout = isEmbedded || proxy.size.width < 780

            Group {
                if useCompactLayout {
                    compactLayout(showDetail: !isEmbedded)
                } else {
                    splitLayout
                }
            }
            .frame(width: proxy.size.width, height: proxy.size.height, alignment: .topLeading)
        }
    }

    private var receiptList: some View {
        List(receipts, selection: $selectedReceiptID) { receipt in
            ReceiptRow(receipt: receipt, isSelected: isRowSelected(receipt))
                .listRowInsets(EdgeInsets(top: 4, leading: 12, bottom: 4, trailing: 12))
                .listRowSeparator(.hidden)
                .listRowBackground(Color.clear)
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(Theme.paneBackground)
        .accessibilityLabel("Receipt timeline list")
    }

    /// Embedded lists show detail in a sheet, so only an explicit selection highlights;
    /// the full list highlights the receipt shown in its detail pane.
    private func isRowSelected(_ receipt: Receipt) -> Bool {
        if isEmbedded { return selectedReceiptID == receipt.id }
        return selectedReceiptID == receipt.id
            || (selectedReceiptID == nil && receipt.id == receipts.first?.id)
    }

    @ViewBuilder
    private func compactLayout(showDetail: Bool) -> some View {
        VStack(spacing: 0) {
            receiptList
                .frame(minHeight: 180)
            if showDetail, let selectedReceipt {
                Divider()
                ReceiptDetailView(receipt: selectedReceipt)
                    .frame(minHeight: 320)
            }
        }
    }

    private var splitLayout: some View {
        HSplitView {
            VStack(spacing: 0) {
                receiptList
            }
            .frame(minWidth: 300, idealWidth: 380, maxWidth: 520)

            if let selectedReceipt {
                ReceiptDetailView(receipt: selectedReceipt)
                    .frame(minWidth: 360, idealWidth: 440)
            } else {
                ContentUnavailableView("No receipts", systemImage: "doc.text")
                    .frame(minWidth: 360, idealWidth: 440)
            }
        }
    }
}

/// Sheet wrapper so embedded receipt lists reuse the same detail view.
private struct ReceiptDetailSheet: View {
    @Environment(\.dismiss) private var dismiss
    let receipt: Receipt

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Receipt")
                    .font(.headline)
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.lg)
            Divider()
            ReceiptDetailView(receipt: receipt)
        }
        .frame(minWidth: 520, idealWidth: 600, minHeight: 560, idealHeight: 680)
    }
}

struct ReceiptRow: View {
    let receipt: Receipt
    let isSelected: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                Text(receiptSubjectName(receipt))
                    .font(.headline)
                    .lineLimit(2)
                    .help(receiptSubjectName(receipt))
                Spacer(minLength: Theme.Spacing.sm)
                Text(dateTime(receipt.occurredAt))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            PillFlowLayout(spacing: Theme.Spacing.xs) {
                DecisionBadge(decision: receipt.decision)
                ForEach(receiptStatusPills(receipt)) { pill in
                    StatusPill(pill.label, tone: pill.tone, systemImage: pill.systemImage)
                }
            }

            Text(receiptTargetLine(receipt))
                .technicalStyle()
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .help(receiptTargetLine(receipt))

            Text(receiptRequesterLine(receipt))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .help(receiptRequesterLine(receipt))
        }
        .premiumListRow(isSelected: isSelected)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(accessibilityText)
    }

    private var accessibilityText: String {
        let pills = receiptStatusPills(receipt).map(\.label)
        return
            ([
                "Receipt for \(receiptSubjectName(receipt))",
                "decision \(receipt.decision.rawValue)",
            ] + pills
            + ["secret exposed \(receipt.secretExposed ? "Yes" : "No")"])
            .joined(separator: ", ")
    }
}

struct ReceiptDetailView: View {
    @EnvironmentObject private var model: AppModel
    let receipt: Receipt

    private enum LinkedRule {
        case access(AccessRule)
        case secureFile(SecureFileOperationRule)
    }

    /// Resolves the linked rule across profile rules and secure-file operation rules.
    private var linkedRule: LinkedRule? {
        guard let linkedRuleID = receipt.linkedRuleID else { return nil }
        if let rule = model.rules.first(where: { $0.id == linkedRuleID }) {
            return .access(rule)
        }
        if let rule = model.secureFileRules.first(where: { $0.id == linkedRuleID }) {
            return .secureFile(rule)
        }
        return nil
    }

    private var hasRequestTarget: Bool {
        receipt.targetKind == .profile || receipt.method != nil || receipt.baseHost != nil
            || receipt.exactPath != nil
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                decisionSection
                requesterSection
                requestSection
                resultSection
                linkedRuleSection
            }
            .padding(Theme.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Theme.paneBackground)
        .accessibilityLabel("Receipt detail drawer")
    }

    private var decisionSection: some View {
        PremiumSection("Decision") {
            VStack(spacing: 0) {
                PremiumFieldRow("Decision") { DecisionBadge(decision: receipt.decision) }
                if let approvalType = receipt.approvalType {
                    detailDivider
                    PremiumFieldRow("Approval") { Text(receiptApprovalLabel(approvalType)) }
                }
                detailDivider
                PremiumFieldRow("HTTP status") {
                    if let status = receipt.resultStatus {
                        let pill = httpStatusPill(status)
                        StatusPill(pill.label, tone: pill.tone, systemImage: pill.systemImage)
                    } else {
                        emptyValue
                    }
                }
                if let errorCode = receipt.errorCode {
                    detailDivider
                    PremiumFieldRow("Error") {
                        let pill = receiptErrorPill(
                            errorCode, inFlightBlockReason: receipt.inFlightBlockReason)
                        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                            StatusPill(pill.label, tone: pill.tone, systemImage: pill.systemImage)
                            Text(errorCode.message)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                            TechnicalText(errorCode.rawValue)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                if let reason = receipt.inFlightBlockReason {
                    detailDivider
                    PremiumFieldRow("In-flight block reason") {
                        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                            Text(inFlightBlockReasonLabel(reason))
                            TechnicalText(reason)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                detailDivider
                PremiumFieldRow("Secret exposed") {
                    if receipt.secretExposed {
                        StatusPill(
                            "Secret exposed", tone: .danger,
                            systemImage: "exclamationmark.shield.fill")
                    } else {
                        StatusPill("Not exposed", tone: .ok, systemImage: "checkmark.shield.fill")
                    }
                }
                if receipt.identityMismatchDetected {
                    detailDivider
                    PremiumFieldRow("Identity") {
                        StatusPill(
                            "Identity mismatch", tone: .danger,
                            systemImage: "person.crop.circle.badge.exclamationmark")
                    }
                }
                detailDivider
                PremiumFieldRow("Source") { Text(receiptSourceLabel(receipt.source)) }
                detailDivider
                PremiumFieldRow("Requested at") {
                    Text(dateTime(receipt.requestedAt ?? receipt.occurredAt))
                }
                detailDivider
                PremiumFieldRow("Receipt ID") {
                    CopyValueView(value: receipt.id, copyLabel: "receipt ID", monospaced: true)
                }
            }
        }
    }

    private var requesterSection: some View {
        PremiumSection("Requester") {
            VStack(spacing: 0) {
                PremiumFieldRow("Agent") { Text(receipt.agentDisplayNameSnapshot ?? "—") }
                detailDivider
                PremiumFieldRow("Executable") {
                    technicalValue(
                        receipt.agentExecutablePathSnapshot, copyLabel: "executable path")
                }
                detailDivider
                PremiumFieldRow("Agent fingerprint") {
                    technicalValue(
                        receipt.agentFingerprintHashSnapshot, copyLabel: "agent fingerprint")
                }
                detailDivider
                PremiumFieldRow("Harness") { Text(receipt.harnessName ?? "—") }
                detailDivider
                PremiumFieldRow("Session") {
                    technicalValue(receipt.harnessSessionID, copyLabel: "session ID")
                }
            }
        }
    }

    private var requestSection: some View {
        PremiumSection("Request summary") {
            VStack(spacing: 0) {
                if receipt.targetKind == .secureFile {
                    PremiumFieldRow("Secure file") {
                        Text(receipt.secureFileDisplayNameSnapshot ?? "—")
                    }
                    detailDivider
                    PremiumFieldRow("Operation") {
                        Text(receipt.operationType.map(secureFileOperationLabel) ?? "—")
                    }
                    detailDivider
                    PremiumFieldRow("File version") {
                        Text(receipt.fileVersion.map { "v\($0)" } ?? "—")
                    }
                    detailDivider
                    PremiumFieldRow("Descriptor SHA-256") {
                        technicalValue(
                            receipt.operationDescriptorSHA256,
                            copyLabel: "operation descriptor SHA-256")
                    }
                    detailDivider
                    PremiumFieldRow("Input SHA-256") {
                        technicalValue(receipt.operationInputSHA256, copyLabel: "input SHA-256")
                    }
                } else {
                    PremiumFieldRow("Profile") {
                        Text(receipt.secretDisplayNameSnapshot ?? "—")
                    }
                }
                if hasRequestTarget {
                    detailDivider
                    PremiumFieldRow("Method") { Text(receipt.method?.rawValue ?? "—") }
                    detailDivider
                    PremiumFieldRow("Host") {
                        technicalValue(receipt.baseHost, copyLabel: "host")
                    }
                    detailDivider
                    PremiumFieldRow("Exact path") {
                        technicalValue(receipt.exactPath, copyLabel: "exact path")
                    }
                }
                detailDivider
                PremiumFieldRow("Purpose") {
                    Text(receipt.purpose ?? "—")
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                detailDivider
                PremiumFieldRow("Request body bytes") {
                    Text("\(receipt.requestBodyBytes)")
                }
                detailDivider
                PremiumFieldRow("Request body SHA-256") {
                    technicalValue(receipt.requestBodySHA256, copyLabel: "request body SHA-256")
                }
            }
        }
    }

    private var resultSection: some View {
        PremiumSection("Result") {
            VStack(spacing: 0) {
                PremiumFieldRow("Response body bytes") {
                    Text("\(receipt.responseBodyBytes)")
                }
                detailDivider
                PremiumFieldRow("Redaction") {
                    let pill = receiptRedactionPill(receipt)
                    StatusPill(pill.label, tone: pill.tone, systemImage: pill.systemImage)
                }
                detailDivider
                PremiumFieldRow("Redirects") {
                    Text("\(receipt.redirectCount)")
                }
                detailDivider
                PremiumFieldRow("Final host") {
                    technicalValue(receipt.finalHost, copyLabel: "final host")
                }
            }
        }
    }

    private var linkedRuleSection: some View {
        PremiumSection("Linked rule") {
            TimelineView(.periodic(from: .now, by: 15)) { context in
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    switch linkedRule {
                    case .access(let rule):
                        AccessRuleSummary(rule: rule, now: context.date)
                        if RuleLifecycle(
                            expiresAt: rule.expiresAt, revokedAt: rule.revokedAt,
                            now: context.date
                        ).isActive {
                            Button("Revoke linked rule") { model.revokeRule(rule) }
                                .accessibilityLabel("Revoke linked rule")
                        }
                    case .secureFile(let rule):
                        SecureFileRuleSummary(rule: rule, now: context.date)
                    case nil:
                        if let linkedRuleID = receipt.linkedRuleID {
                            Text("Linked rule is no longer stored.")
                                .foregroundStyle(.secondary)
                            TechnicalText(linkedRuleID)
                                .foregroundStyle(.secondary)
                        } else {
                            Text("No linked rule")
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    @ViewBuilder
    private func technicalValue(_ value: String?, copyLabel: String) -> some View {
        if let value, !value.isEmpty {
            CopyValueView(value: value, copyLabel: copyLabel, monospaced: true)
        } else {
            emptyValue
        }
    }

    private var emptyValue: some View {
        Text("—").foregroundStyle(.secondary)
    }

    private var detailDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }
}

// MARK: - Receipt presentation helpers

/// A status pill description, so rows, details and accessibility share one mapping.
struct ReceiptPillContent: Identifiable, Equatable {
    let label: String
    let tone: StatusTone
    let systemImage: String

    var id: String { label }
}

/// Extra state pills shown beside the decision pill, most severe facts last.
func receiptStatusPills(_ receipt: Receipt) -> [ReceiptPillContent] {
    var pills: [ReceiptPillContent] = []
    if let status = receipt.resultStatus {
        pills.append(httpStatusPill(status))
    }
    // "Denied by you" would repeat the Denied decision pill.
    if let errorCode = receipt.errorCode,
        !(receipt.decision == .denied && errorCode == .approvalDenied)
    {
        pills.append(receiptErrorPill(errorCode, inFlightBlockReason: receipt.inFlightBlockReason))
    }
    if receipt.redactionStatus == .redacted
        || (receipt.redactionApplied && receipt.redactionReplacements > 0)
    {
        pills.append(receiptRedactionPill(receipt))
    } else if receipt.redactionStatus == .failed, receipt.errorCode != .redactionFailed {
        pills.append(receiptRedactionPill(receipt))
    }
    if receipt.identityMismatchDetected {
        pills.append(
            ReceiptPillContent(
                label: "Identity mismatch", tone: .danger,
                systemImage: "person.crop.circle.badge.exclamationmark"))
    }
    if receipt.secretExposed {
        pills.append(
            ReceiptPillContent(
                label: "Secret exposed", tone: .danger, systemImage: "exclamationmark.shield.fill"))
    }
    return pills
}

func httpStatusPill(_ status: Int) -> ReceiptPillContent {
    let tone: StatusTone =
        switch status {
        case 200..<400: .ok
        case 400..<500: .warning
        default: .danger
        }
    return ReceiptPillContent(label: "HTTP \(status)", tone: tone, systemImage: "network")
}

func receiptRedactionPill(_ receipt: Receipt) -> ReceiptPillContent {
    switch receipt.redactionStatus {
    case .failed:
        return ReceiptPillContent(
            label: "Redaction failed", tone: .danger,
            systemImage: "eye.trianglebadge.exclamationmark")
    case .redacted:
        return ReceiptPillContent(
            label: "Redacted · \(receipt.redactionReplacements)", tone: .neutral,
            systemImage: "eye.slash.fill")
    case .clean:
        if receipt.redactionApplied && receipt.redactionReplacements > 0 {
            return ReceiptPillContent(
                label: "Redacted · \(receipt.redactionReplacements)", tone: .neutral,
                systemImage: "eye.slash.fill")
        }
        return ReceiptPillContent(label: "Clean", tone: .ok, systemImage: "checkmark.shield.fill")
    case .notApplicable:
        return ReceiptPillContent(
            label: "Not applicable", tone: .neutral, systemImage: "minus.circle.fill")
    }
}

/// Human label, tone and symbol for every broker error code.
func receiptErrorPill(_ code: AgentSecretsErrorCode, inFlightBlockReason: String?)
    -> ReceiptPillContent
{
    let (label, tone, symbol): (String, StatusTone, String) =
        switch code {
        case .appNotRunning: ("App not running", .warning, "power")
        case .ipcPeerUntrusted: ("Untrusted caller", .danger, "person.crop.circle.badge.xmark")
        case .incompatibleVersion:
            ("Incompatible CLI version", .warning, "arrow.triangle.2.circlepath")
        case .vaultLocked: ("Vault locked", .warning, "lock.fill")
        case .paused: ("Access paused", .warning, "pause.circle.fill")
        case .unknownProfile: ("Unknown profile", .warning, "questionmark.circle.fill")
        case .ambiguousProfile: ("Ambiguous profile", .warning, "questionmark.circle.fill")
        case .profileDisabled: ("Profile disabled", .warning, "pause.circle.fill")
        case .unknownSecureFile: ("Unknown secure file", .warning, "questionmark.circle.fill")
        case .ambiguousSecureFile: ("Ambiguous secure file", .warning, "questionmark.circle.fill")
        case .secureFileDisabled: ("Secure file disabled", .warning, "pause.circle.fill")
        case .unsupportedOperation: ("Unsupported operation", .warning, "nosign")
        case .invalidSecretMaterial: ("Invalid secret material", .danger, "xmark.octagon.fill")
        case .invalidRequest: ("Invalid request", .warning, "exclamationmark.triangle.fill")
        case .invalidURL: ("Invalid URL", .warning, "link")
        case .unsafeHeader: ("Unsafe header", .danger, "nosign")
        case .requestTooLarge: ("Request too large", .danger, "arrow.up.doc.fill")
        case .approvalRateLimited: ("Rate limited", .warning, "hourglass")
        case .approvalTimeout: ("Timed out", .warning, "clock.fill")
        case .approvalDenied: ("Denied by you", .warning, "hand.raised.fill")
        case .networkError: ("Network error", .danger, "wifi.exclamationmark")
        case .responseTooLarge: ("Response too large", .danger, "arrow.down.doc.fill")
        case .unsupportedResponseType: ("Unsupported response type", .danger, "doc.badge.ellipsis")
        case .redactionFailed: ("Redaction failed", .danger, "eye.trianglebadge.exclamationmark")
        case .blockedInFlight:
            (
                inFlightBlockReason.map { "Blocked · \(inFlightBlockReasonLabel($0))" }
                    ?? "Blocked in flight", .danger, "nosign"
            )
        case .internalError: ("Internal error", .danger, "xmark.octagon.fill")
        }
    return ReceiptPillContent(label: label, tone: tone, systemImage: symbol)
}

/// Readable text for the broker's in-flight block reasons; unknown values are title-cased.
func inFlightBlockReasonLabel(_ reason: String) -> String {
    guard let known = InFlightBlockReason(rawValue: reason) else {
        return titleCasedCode(reason)
    }
    return switch known {
    case .vaultLocked: "Vault locked"
    case .globalPause: "Access paused"
    case .agentPause: "Agent paused"
    case .ruleRevoked: "Rule revoked"
    case .profileDisabled: "Profile disabled"
    case .profileDeleted: "Profile deleted"
    case .tokenRotated: "Token replaced"
    case .secureFileDisabled: "Secure file disabled"
    case .secureFileDeleted: "Secure file deleted"
    case .fileReplaced: "Secure file replaced"
    }
}

private func titleCasedCode(_ code: String) -> String {
    code.split(whereSeparator: { $0 == "_" || $0 == "-" || $0 == " " })
        .map { $0.lowercased().capitalized }
        .joined(separator: " ")
}

private func receiptApprovalLabel(_ approvalType: ApprovalType) -> String {
    switch approvalType {
    case .denied: "Denied"
    case .allowOnce: "Allow once"
    case .temporary15m: "15 min"
    case .persistentExact: "Always (exact)"
    case .denyAndPause: "Denied and paused for 15 min"
    }
}

private func receiptSourceLabel(_ source: ReceiptSource) -> String {
    switch source {
    case .agentCall: "Agent call"
    case .userTest: "Profile test"
    case .userRotate: "Token replaced"
    case .profileDelete: "Profile deleted"
    case .ruleRevoke: "Rule revoked"
    case .secureFileImport: "Secure file imported"
    case .secureFileReplace: "Secure file replaced"
    case .secureFileDelete: "Secure file deleted"
    case .systemBlock: "System block"
    }
}

private func receiptSubjectName(_ receipt: Receipt) -> String {
    receipt.secretDisplayNameSnapshot ?? receipt.secureFileDisplayNameSnapshot
        ?? receiptSourceLabel(receipt.source)
}

/// "GET host/path" for HTTPS receipts; the operation for secure-file receipts.
private func receiptTargetLine(_ receipt: Receipt) -> String {
    let request = [receipt.method?.rawValue, receipt.baseHost].compactMap { $0 }
        .joined(separator: " ")
    if !request.isEmpty { return request }
    if let operation = receipt.operationType { return secureFileOperationLabel(operation) }
    return "Local"
}

/// "agent · harness · session" on its own line. User-initiated receipts have no agent.
private func receiptRequesterLine(_ receipt: Receipt) -> String {
    let requester: String
    switch receipt.source {
    case .agentCall:
        requester = receipt.agentDisplayNameSnapshot ?? "Unknown agent"
    case .systemBlock:
        requester = receipt.agentDisplayNameSnapshot ?? "SecretStore"
    case .userTest, .userRotate, .profileDelete, .ruleRevoke, .secureFileImport,
        .secureFileReplace, .secureFileDelete:
        requester = "You, in SecretStore"
    }
    return [requester, receipt.harnessName, receipt.harnessSessionID]
        .compactMap { $0 }
        .joined(separator: " · ")
}

/// Wraps fixed-size pills onto as many lines as needed instead of overflowing.
private struct PillFlowLayout: Layout {
    var spacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let rows = arrange(subviews: subviews, maxWidth: proposal.width ?? .infinity)
        let width = rows.map(\.width).max() ?? 0
        let height = rows.map(\.height).reduce(0, +) + spacing * CGFloat(max(0, rows.count - 1))
        return CGSize(width: width, height: height)
    }

    func placeSubviews(
        in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()
    ) {
        var y = bounds.minY
        for row in arrange(subviews: subviews, maxWidth: bounds.width) {
            var x = bounds.minX
            for index in row.indices {
                let size = subviews[index].sizeThatFits(.unspecified)
                subviews[index].place(
                    at: CGPoint(x: x, y: y + (row.height - size.height) / 2),
                    proposal: ProposedViewSize(size))
                x += size.width + spacing
            }
            y += row.height + spacing
        }
    }

    private struct Row {
        var indices: [Int] = []
        var width: CGFloat = 0
        var height: CGFloat = 0
    }

    private func arrange(subviews: Subviews, maxWidth: CGFloat) -> [Row] {
        var rows: [Row] = []
        var current = Row()
        for index in subviews.indices {
            let size = subviews[index].sizeThatFits(.unspecified)
            let proposedWidth =
                current.indices.isEmpty ? size.width : current.width + spacing + size.width
            if !current.indices.isEmpty, proposedWidth > maxWidth {
                rows.append(current)
                current = Row()
            }
            current.width =
                current.indices.isEmpty ? size.width : current.width + spacing + size.width
            current.height = max(current.height, size.height)
            current.indices.append(index)
        }
        if !current.indices.isEmpty { rows.append(current) }
        return rows
    }
}
