import AgentSecretsCore
import SwiftUI

struct VaultListView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                if model.isPaused {
                    PauseBanner()
                }
                if !model.profilesDueForRotation.isEmpty {
                    RotationReminderBanner(text: model.rotationSummaryText)
                }
                HStack {
                    TextField("Search secrets", text: $model.searchText)
                        .textFieldStyle(.roundedBorder)
                        .accessibilityLabel("Search vault")
                    Button("New Secret") { model.beginNewSecret() }
                        .buttonStyle(.borderedProminent)
                        .accessibilityLabel("New secret")
                }
                .padding()

                if model.filteredProfiles.isEmpty {
                    ContentUnavailableView {
                        Label("No API secrets", systemImage: "key")
                    } description: {
                        Text("Add a profile to let agents request approved, redacted API calls without seeing tokens.")
                    } actions: {
                        Button("Add your first API secret") { model.beginNewSecret() }
                            .accessibilityLabel("Add your first API secret")
                    }
                } else {
                    List(model.filteredProfiles, selection: $model.selection) { profile in
                        ProfileRow(profile: profile)
                    }
                    .accessibilityLabel("Vault profile list")
                }
            }
            .frame(minWidth: 280, idealWidth: 360, maxWidth: 440, maxHeight: .infinity)
            .background(Color(nsColor: .windowBackgroundColor))

            if let profile = model.selectedProfile {
                SecretDetailView(profile: profile)
                    .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ContentUnavailableView("Select a secret", systemImage: "key.viewfinder")
                    .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .navigationTitle("Vault")
    }
}

struct ProfileRow: View {
    @EnvironmentObject private var model: AppModel
    let profile: SecretProfile

    var activeRuleCount: Int {
        model.activeRuleCountsByProfileID[profile.id, default: 0]
    }

    private var rotationState: RotationReminderState {
        model.rotationState(for: profile)
    }

    private var rotationStatus: String {
        rotationStatusText(
            state: rotationState,
            nextRotationDate: RotationReminderPolicy.nextRotationDate(lastRotatedAt: profile.lastRotatedAt, intervalDays: profile.rotationIntervalDays),
            snoozedUntil: profile.rotationSnoozedUntil
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(profile.displayName).font(.headline)
                Spacer()
                StatusBadge(status: profile.status)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) { profileMetadata }
                VStack(alignment: .leading, spacing: 2) { profileMetadata }
            }
            .font(.caption)
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(profile.displayName), \(serviceTypeLabel(profile.serviceType)), host \(profile.baseHost), status \(profile.status.rawValue), \(rotationStatus), active rules \(activeRuleCount)")
    }

    @ViewBuilder
    private var profileMetadata: some View {
        Text(serviceTypeLabel(profile.serviceType))
            .lineLimit(1)
        Text(profile.baseHost)
            .lineLimit(1)
            .truncationMode(.middle)
        Text("Rules: \(activeRuleCount)")
            .lineLimit(1)
        Text("Last used: \(profile.lastUsedAt.map(dateTime) ?? "Never")")
            .lineLimit(1)
        Text(rotationStatus)
            .lineLimit(1)
    }
}
