import AgentSecretsCore
import SwiftUI

struct ReceiptsView: View {
    @EnvironmentObject private var model: AppModel
    let receipts: [Receipt]
    let profileID: String?
    @State private var selectedReceiptID: Receipt.ID?

    var selectedReceipt: Receipt? {
        guard let selectedReceiptID else { return receipts.first }
        return receipts.first { $0.id == selectedReceiptID }
    }

    var body: some View {
        GeometryReader { proxy in
            let isEmbedded = profileID != nil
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
        .navigationTitle("Receipts")
    }

    private var receiptList: some View {
        List(receipts, selection: $selectedReceiptID) { receipt in
            ReceiptRow(receipt: receipt)
        }
        .accessibilityLabel("Receipt timeline list")
    }

    private var filterBar: some View {
        HStack {
            TextField("Filter by date, agent, profile, decision, host, method, error code, or status code", text: $model.receiptFilter)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel("Receipt filters")
        }
        .padding()
    }

    @ViewBuilder
    private func compactLayout(showDetail: Bool) -> some View {
        VStack(spacing: 0) {
            if profileID == nil {
                filterBar
            }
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
                if profileID == nil {
                    filterBar
                }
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

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                DecisionBadge(decision: receipt.decision)
                Text(receipt.secretDisplayNameSnapshot ?? receipt.source.rawValue)
                    .font(.headline)
                Spacer()
                Text(dateTime(receipt.occurredAt))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 12) {
                Text(receipt.method?.rawValue ?? "—")
                Text(receipt.baseHost ?? "local")
                Text(statusText(receipt))
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            Text(requesterText(receipt))
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("Receipt, decision \(receipt.decision.rawValue), \(statusText(receipt)), secret exposed \(receipt.secretExposed ? "Yes" : "No")")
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
        Form {
            Section("Decision") {
                LabeledContent("Decision") { DecisionBadge(decision: receipt.decision) }
                LabeledContent("Source", value: receipt.source.rawValue)
                LabeledContent("Status or error", value: statusText(receipt))
                LabeledContent("Secret exposed", value: "No")
                LabeledContent("Requested at", value: dateTime(receipt.requestedAt ?? receipt.occurredAt))
            }

            Section("Requester") {
                LabeledContent("Agent", value: receipt.agentDisplayNameSnapshot ?? "—")
                LabeledContent("Executable", value: receipt.agentExecutablePathSnapshot ?? "—")
                LabeledContent("Agent fingerprint", value: receipt.agentFingerprintHashSnapshot.map { String($0.prefix(16)) } ?? "—")
                LabeledContent("Harness", value: receipt.harnessName ?? "—")
                LabeledContent("Session", value: receipt.harnessSessionID ?? "—")
            }

            Section("Request summary") {
                LabeledContent("Profile", value: receipt.secretDisplayNameSnapshot ?? "—")
                LabeledContent("Method", value: receipt.method?.rawValue ?? "—")
                LabeledContent("Host", value: receipt.baseHost ?? "—")
                LabeledContent("Exact path", value: receipt.exactPath ?? "—")
                LabeledContent("Purpose", value: receipt.purpose ?? "—")
                LabeledContent("Request body bytes", value: "\(receipt.requestBodyBytes)")
                LabeledContent("Request body SHA-256", value: receipt.requestBodySHA256.map { String($0.prefix(12)) } ?? "none")
            }

            Section("Result") {
                LabeledContent("Response body bytes", value: "\(receipt.responseBodyBytes)")
                LabeledContent("Redaction status", value: receipt.redactionStatus.rawValue)
                LabeledContent("Redaction applied count", value: "\(receipt.redactionReplacements)")
                LabeledContent("In-flight block reason", value: receipt.inFlightBlockReason ?? "—")
                LabeledContent("Final host", value: receipt.finalHost ?? "—")
            }

            Section("Linked rule") {
                if let linkedRule {
                    Text("\(linkedRule.method.rawValue) \(linkedRule.baseHost)\(linkedRule.exactPath)")
                    Button("Revoke linked rule") { model.revokeRule(linkedRule) }
                        .accessibilityLabel("Revoke linked rule")
                } else {
                    Text("No linked rule")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .formStyle(.grouped)
        .accessibilityLabel("Receipt detail drawer")
    }
}
