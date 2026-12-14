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
                if !model.profileRotationSummary.isEmpty {
                    RotationReminderBanner(summary: model.profileRotationSummary)
                }
                VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                    HStack(alignment: .center, spacing: Theme.Spacing.md) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("API Secrets")
                                .font(.title3.weight(.semibold))
                            Text("Approved HTTPS profiles")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer(minLength: Theme.Spacing.md)
                        Button("New Secret") { model.beginNewSecret() }
                            .buttonStyle(.borderedProminent)
                            .accessibilityLabel("New secret")
                    }

                    HStack(spacing: Theme.Spacing.sm) {
                        Image(systemName: "magnifyingglass")
                            .foregroundStyle(.secondary)
                        TextField("Search secrets", text: $model.searchText)
                            .textFieldStyle(.plain)
                            .accessibilityLabel("Search vault")
                    }
                    .padding(.vertical, 8)
                    .padding(.horizontal, 10)
                    .background(
                        Theme.insetSurface,
                        in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                    )
                }
                .padding()

                if model.filteredProfiles.isEmpty {
                    ContentUnavailableView {
                        Label("No API secrets", systemImage: "key")
                    } description: {
                        Text(
                            "Add a profile to let agents request approved, redacted API calls without seeing tokens."
                        )
                    } actions: {
                        Button("Add your first API secret") { model.beginNewSecret() }
                            .accessibilityLabel("Add your first API secret")
                    }
                } else {
                    List(model.filteredProfiles, selection: $model.selection) { profile in
                        ProfileRow(profile: profile)
                            .listRowInsets(EdgeInsets(top: 4, leading: 12, bottom: 4, trailing: 12))
                            .listRowSeparator(.hidden)
                            .listRowBackground(Color.clear)
                    }
                    .listStyle(.plain)
                    .scrollContentBackground(.hidden)
                    .background(Theme.paneBackground)
                    .accessibilityLabel("Vault profile list")
                }
            }
            .frame(minWidth: 280, idealWidth: 360, maxWidth: 440, maxHeight: .infinity)
            .premiumPane()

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

    private var nextRotationDate: Date? {
        RotationReminderPolicy.nextRotationDate(
            lastRotatedAt: profile.lastRotatedAt, intervalDays: profile.rotationIntervalDays)
    }

    private var rotationStatus: String {
        rotationStatusText(
            state: rotationState,
            nextRotationDate: nextRotationDate,
            snoozedUntil: profile.rotationSnoozedUntil
        )
    }

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.md) {
            EndpointIconView(host: profile.baseHost)

            VStack(alignment: .leading, spacing: 4) {
                Text(profile.displayName)
                    .font(.headline)
                    .lineLimit(2)
                    .help(profile.displayName)
                Text(profile.baseHost)
                    .technicalStyle()
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
                    .help(profile.baseHost)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: Theme.Spacing.xs) { pills }
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) { pills }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .premiumListRow(isSelected: model.selection == profile.id)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(profile.displayName), \(serviceTypeLabel(profile.serviceType)), host \(profile.baseHost), status \(profile.status.rawValue.capitalized), \(rotationStatus), active rules \(activeRuleCount)"
        )
    }

    @ViewBuilder
    private var pills: some View {
        StatusBadge(status: profile.status)
        RotationPill(
            state: rotationState, nextRotationDate: nextRotationDate,
            snoozedUntil: profile.rotationSnoozedUntil)
    }

}
