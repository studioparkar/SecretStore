import AgentSecretsCore
import SwiftUI

struct AgentsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: Theme.Spacing.sm) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("Filter agents", text: $model.agentFilter)
                    .textFieldStyle(.plain)
                    .accessibilityLabel("Filter agents")
            }
            .padding(.vertical, 8)
            .padding(.horizontal, 10)
            .background(
                Theme.insetSurface,
                in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
            )
            .padding(Theme.Spacing.lg)

            if model.filteredAgents.isEmpty {
                ContentUnavailableView {
                    Label("No agents yet", systemImage: "terminal")
                } description: {
                    Text(
                        "Agents appear here after they make their first brokered attempt through the CLI."
                    )
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: Theme.Spacing.md) {
                        ForEach(model.filteredAgents) { agent in
                            AgentRow(agent: agent)
                        }
                    }
                    .padding(.horizontal, Theme.Spacing.lg)
                    .padding(.bottom, Theme.Spacing.lg)
                }
                .accessibilityLabel("Agent list")
            }
        }
        .background(Theme.paneBackground)
        .navigationTitle("Agents")
    }
}

struct AgentRow: View {
    @EnvironmentObject private var model: AppModel
    @State private var isConfirmingRevocation = false
    let agent: AgentProfile

    var activeRuleCount: Int {
        model.activeRuleCountsByAgentID[agent.id, default: 0]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(alignment: .top, spacing: Theme.Spacing.md) {
                ZStack {
                    RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                        .fill(Theme.primaryAccent.opacity(0.14))
                    Image(systemName: "terminal.fill")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(Theme.primaryAccent)
                }
                .frame(width: 40, height: 40)

                VStack(alignment: .leading, spacing: 4) {
                    Text(agent.displayName)
                        .font(.headline)
                    Text(agent.executablePath)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                }

                Spacer(minLength: Theme.Spacing.md)

                SigningBadge(status: agent.signingStatus)
            }

            VStack(spacing: 0) {
                PremiumFieldRow("First seen") { Text(dateTime(agent.firstSeenAt)) }
                rowDivider
                PremiumFieldRow("Last seen") { Text(dateTime(agent.lastSeenAt)) }
                rowDivider
                PremiumFieldRow("Active rules") { Text("\(activeRuleCount)") }
                rowDivider
                PremiumFieldRow("Pause until") { Text(agent.pauseUntil.map(dateTime) ?? "—") }
            }

            HStack(spacing: Theme.Spacing.sm) {
                if agent.paused {
                    Button("Resume Agent") { model.resumeAgent(agent) }
                        .accessibilityLabel("Resume agent")
                } else {
                    Button("Pause Agent") { model.pauseAgent(agent) }
                        .accessibilityLabel("Pause agent")
                }
                Button("Revoke All Rules", role: .destructive) { isConfirmingRevocation = true }
                    .accessibilityLabel("Revoke all rules for agent")
            }
        }
        .premiumFieldGroup()
        .confirmationDialog(
            "Revoke all rules for this agent?", isPresented: $isConfirmingRevocation
        ) {
            Button("Revoke All Rules", role: .destructive) { model.revokeAllRules(for: agent) }
        } message: {
            Text("This action cannot be undone.")
        }
        .accessibilityElement(children: .contain)
    }

    private var rowDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }
}
