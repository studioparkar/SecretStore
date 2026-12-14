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

    /// Effective pause, matching `MetadataStore.isAgentPaused`: a timed pause
    /// only counts while `pauseUntil` is in the future; an expired one is Active.
    private var isEffectivelyPaused: Bool {
        agent.pauseUntil.map { $0 > Date() } ?? agent.paused
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            HStack(alignment: .top, spacing: Theme.Spacing.md) {
                ZStack {
                    RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                        .fill(Theme.insetSurface)
                    Image(systemName: "terminal.fill")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
                .frame(width: 40, height: 40)

                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text(agent.displayName)
                        .font(.headline)
                        .fixedSize(horizontal: false, vertical: true)
                    TechnicalText(agent.executablePath)
                        .foregroundStyle(.secondary)
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: Theme.Spacing.xs) { pills }
                        VStack(alignment: .leading, spacing: Theme.Spacing.xs) { pills }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            VStack(spacing: 0) {
                PremiumFieldRow("First seen") { Text(dateTime(agent.firstSeenAt)) }
                rowDivider
                PremiumFieldRow("Last seen") { Text(dateTime(agent.lastSeenAt)) }
                rowDivider
                PremiumFieldRow("Active rules") { Text("\(activeRuleCount)") }
            }

            ViewThatFits(in: .horizontal) {
                HStack(spacing: Theme.Spacing.sm) { actionButtons }
                VStack(alignment: .leading, spacing: Theme.Spacing.sm) { actionButtons }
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

    @ViewBuilder
    private var pills: some View {
        stateBadge
        SigningBadge(status: agent.signingStatus)
    }

    @ViewBuilder
    private var stateBadge: some View {
        if !isEffectivelyPaused {
            StatusPill("Active", tone: .ok, systemImage: "checkmark.circle.fill")
        } else if let pauseUntil = agent.pauseUntil {
            let until =
                Calendar.current.isDateInToday(pauseUntil)
                ? pauseUntil.formatted(date: .omitted, time: .shortened) : dateTime(pauseUntil)
            StatusPill("Paused until \(until)", tone: .warning, systemImage: "pause.circle.fill")
        } else {
            StatusPill("Paused", tone: .warning, systemImage: "pause.circle.fill")
        }
    }

    @ViewBuilder
    private var actionButtons: some View {
        if isEffectivelyPaused {
            Button("Resume Agent") { model.resumeAgent(agent) }
                .accessibilityLabel("Resume agent")
        } else {
            Button("Pause Agent") { model.pauseAgent(agent) }
                .accessibilityLabel("Pause agent")
        }
        Button("Revoke All Rules", role: .destructive) { isConfirmingRevocation = true }
            .accessibilityLabel("Revoke all rules for agent")
    }

    private var rowDivider: some View {
        Divider()
            .overlay(Theme.hairline)
            .padding(.vertical, Theme.Spacing.sm)
    }
}
