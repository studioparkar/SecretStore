import AgentSecretsCore
import SwiftUI

struct ReceiptsView: View {
    @EnvironmentObject private var model: AppModel
    let receipts: [Receipt]
    var isEmbedded: Bool = false
    @State private var selectedReceiptID: Receipt.ID?

    var selectedReceipt: Receipt? {
        guard let selectedReceiptID else { return receipts.first }
        return receipts.first { $0.id == selectedReceiptID }
    }

    @ViewBuilder
    var body: some View {
        if isEmbedded {
            content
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
            ReceiptRow(
                receipt: receipt,
                isSelected: selectedReceiptID == receipt.id
                    || (selectedReceiptID == nil && receipt.id == receipts.first?.id)
            )
            .listRowInsets(EdgeInsets(top: 4, leading: 12, bottom: 4, trailing: 12))
            .listRowSeparator(.hidden)
            .listRowBackground(Color.clear)
        }
        .listStyle(.plain)
        .scrollContentBackground(.hidden)
        .background(Theme.paneBackground)
        .accessibilityLabel("Receipt timeline list")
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

struct ReceiptRow: View {
    let receipt: Receipt
    let isSelected: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.sm) {
                DecisionBadge(decision: receipt.decision)
                Text(receipt.secretDisplayNameSnapshot ?? receipt.source.rawValue)
                    .font(.headline)
                    .lineLimit(1)
                Spacer(minLength: Theme.Spacing.sm)
                Text(dateTime(receipt.occurredAt))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: Theme.Spacing.sm) {
                Text(receipt.method?.rawValue ?? "—")
                Text("•")
                Text(receipt.baseHost ?? "local")
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text("•")
                Text(statusText(receipt))
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            Text(requesterText(receipt))
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .premiumListRow(isSelected: isSelected)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "Receipt, decision \(receipt.decision.rawValue), \(statusText(receipt)), secret exposed \(receipt.secretExposed ? "Yes" : "No")"
        )
    }
}

struct ReceiptDetailView: View {
    @EnvironmentObject private var model: AppModel
    let receipt: Receipt

    var linkedRule: AccessRule? {
        guard let linkedRuleID = receipt.linkedRuleID else { return nil }
        return model.rules.first { $0.id == linkedRuleID }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
                PremiumSection("Decision") {
                    VStack(spacing: 0) {
                        PremiumFieldRow("Decision") { DecisionBadge(decision: receipt.decision) }
                        detailDivider
                        PremiumFieldRow("Source") { Text(receipt.source.rawValue) }
                        detailDivider
                        PremiumFieldRow("Status or error") { Text(statusText(receipt)) }
                        detailDivider
                        PremiumFieldRow("Secret exposed") {
                            Text(receipt.secretExposed ? "Yes" : "No")
                                .foregroundStyle(
                                    receipt.secretExposed ? Theme.statusDanger : .secondary
                                )
                                .fontWeight(receipt.secretExposed ? .bold : .regular)
                        }
                        detailDivider
                        PremiumFieldRow("Requested at") {
                            Text(dateTime(receipt.requestedAt ?? receipt.occurredAt))
                        }
                    }
                }

                PremiumSection("Requester") {
                    VStack(spacing: 0) {
                        PremiumFieldRow("Agent") { Text(receipt.agentDisplayNameSnapshot ?? "—") }
                        detailDivider
                        PremiumFieldRow("Executable") {
                            CopyValueView(
                                value: receipt.agentExecutablePathSnapshot ?? "—",
                                copyLabel: "Executable"
                            )
                        }
                        detailDivider
                        PremiumFieldRow("Agent fingerprint") {
                            CopyValueView(
                                value: receipt.agentFingerprintHashSnapshot.map {
                                    String($0.prefix(16))
                                } ?? "—",
                                copyLabel: "Agent fingerprint"
                            )
                        }
                        detailDivider
                        PremiumFieldRow("Harness") { Text(receipt.harnessName ?? "—") }
                        detailDivider
                        PremiumFieldRow("Session") { Text(receipt.harnessSessionID ?? "—") }
                    }
                }

                PremiumSection("Request summary") {
                    VStack(spacing: 0) {
                        PremiumFieldRow("Profile") {
                            Text(receipt.secretDisplayNameSnapshot ?? "—")
                        }
                        detailDivider
                        PremiumFieldRow("Method") { Text(receipt.method?.rawValue ?? "—") }
                        detailDivider
                        PremiumFieldRow("Host") { Text(receipt.baseHost ?? "—") }
                        detailDivider
                        PremiumFieldRow("Exact path") {
                            CopyValueView(value: receipt.exactPath ?? "—", copyLabel: "Exact path")
                        }
                        detailDivider
                        PremiumFieldRow("Purpose") { Text(receipt.purpose ?? "—") }
                        detailDivider
                        PremiumFieldRow("Request body bytes") {
                            Text("\(receipt.requestBodyBytes)")
                        }
                        detailDivider
                        PremiumFieldRow("Request body SHA-256") {
                            CopyValueView(
                                value: receipt.requestBodySHA256.map { String($0.prefix(12)) }
                                    ?? "none",
                                copyLabel: "Request body SHA-256"
                            )
                        }
                    }
                }

                PremiumSection("Result") {
                    VStack(spacing: 0) {
                        PremiumFieldRow("Response body bytes") {
                            Text("\(receipt.responseBodyBytes)")
                        }
                        detailDivider
                        PremiumFieldRow("Redaction status") {
                            Text(receipt.redactionStatus.rawValue)
                        }
                        detailDivider
                        PremiumFieldRow("Redaction applied count") {
                            Text("\(receipt.redactionReplacements)")
                        }
                        detailDivider
                        PremiumFieldRow("In-flight block reason") {
                            Text(receipt.inFlightBlockReason ?? "—")
                        }
                        detailDivider
                        PremiumFieldRow("Final host") {
                            CopyValueView(value: receipt.finalHost ?? "—", copyLabel: "Final host")
                        }
                    }
                }

                PremiumSection("Linked rule") {
                    VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        if let linkedRule {
                            Text(
                                "\(linkedRule.method.rawValue) \(linkedRule.baseHost)\(linkedRule.exactPath)"
                            )
                            Button("Revoke linked rule") { model.revokeRule(linkedRule) }
                                .accessibilityLabel("Revoke linked rule")
                        } else {
                            Text("No linked rule")
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(Theme.Spacing.lg)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Theme.paneBackground)
        .accessibilityLabel("Receipt detail drawer")
    }

    private var detailDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }
}
