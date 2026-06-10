import AgentSecretsCore
import SwiftUI

struct AgentsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                TextField("Filter agents", text: $model.agentFilter)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel("Filter agents")
            }
            .padding()

            List(model.filteredAgents) { agent in
                AgentRow(agent: agent)
            }
            .accessibilityLabel("Agent list")
        }
        .navigationTitle("Agents")
    }
}

struct AgentRow: View {
    @EnvironmentObject private var model: AppModel
    let agent: AgentProfile

    var activeRuleCount: Int {
        model.activeRuleCountsByAgentID[agent.id, default: 0]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(agent.displayName).font(.headline)
                    Text(agent.executablePath).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                SigningBadge(status: agent.signingStatus)
            }

            Grid(alignment: .leading, horizontalSpacing: 24, verticalSpacing: 6) {
                GridRow { Text("First seen").foregroundStyle(.secondary); Text(dateTime(agent.firstSeenAt)) }
                GridRow { Text("Last seen").foregroundStyle(.secondary); Text(dateTime(agent.lastSeenAt)) }
                GridRow { Text("Active rules").foregroundStyle(.secondary); Text("\(activeRuleCount)") }
                GridRow { Text("Pause until").foregroundStyle(.secondary); Text(agent.pauseUntil.map(dateTime) ?? "—") }
            }
            .font(.caption)

            HStack {
                if agent.paused {
                    Button("Resume Agent") { model.resumeAgent(agent) }
                        .accessibilityLabel("Resume agent")
                } else {
                    Button("Pause Agent") { model.pauseAgent(agent) }
                        .accessibilityLabel("Pause agent")
                }
                Button("Revoke All Rules") { model.revokeAllRules(for: agent) }
                    .accessibilityLabel("Revoke all rules for agent")
            }
        }
        .padding(.vertical, 8)
        .accessibilityElement(children: .contain)
    }
}
