import AgentSecretsCore
import SwiftUI

struct AppShellView: View {
  @EnvironmentObject private var model: AppModel

  var body: some View {
    NavigationSplitView {
      AgentSidebarView()
        // Fixed width: the card grid is fixed-size content, and the detail
        // column's minWidth (839) leaves no room for a wider sidebar at the
        // window's minWidth (1120) — a resizable range here can't be honored.
        .navigationSplitViewColumnWidth(280)
    } detail: {
      Group {
        switch model.route {
        case .vault:
          VaultListView()
        case .secureFiles:
          SecureFilesView()
        case .receipts:
          ReceiptsView(receipts: model.filteredReceipts)
        case .agents:
          AgentsView()
        case .settings:
          SettingsView()
        }
      }
      .frame(minWidth: 839, maxWidth: .infinity, maxHeight: .infinity)
      .toolbar {
        ToolbarItemGroup(placement: .primaryAction) {
          Button {
            if model.isPaused {
              Task { await model.resumeAllAccess() }
            } else {
              AgentSecretsTips.invalidatePauseAccess()
              Task { await model.pauseAllAccess() }
            }
          } label: {
            Label(
              model.isPaused ? "Resume Agent Access" : "Pause All Agent Access",
              systemImage: model.isPaused ? "play.circle" : "pause.circle")
          }
          .accessibilityLabel(model.isPaused ? "Resume all agent access" : "Pause all agent access")

          Button {
            Task { await model.lockVault() }
          } label: {
            Label("Lock Vault", systemImage: "lock.fill")
          }
          .accessibilityLabel("Lock vault")
        }
      }
    }
  }
}

private struct AgentSidebarView: View {
  @EnvironmentObject private var model: AppModel
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  private var vaultItems: [AgentSidebarItem] {
    [
      AgentSidebarItem(
        route: .vault, title: "Vault", systemImage: "key.fill", count: model.profiles.count),
      AgentSidebarItem(
        route: .secureFiles, title: "Files", systemImage: "doc.fill",
        count: model.secureFiles.count),
    ]
  }

  private var activityItems: [AgentSidebarItem] {
    [
      AgentSidebarItem(
        route: .receipts, title: "Receipts", systemImage: "doc.text.magnifyingglass",
        count: model.receipts.count),
      AgentSidebarItem(
        route: .agents, title: "Agents", systemImage: "terminal.fill",
        count: model.agents.count),
    ]
  }

  private var systemItems: [AgentSidebarItem] {
    [
      AgentSidebarItem(
        route: .settings, title: "Settings", systemImage: "gearshape.fill", count: nil)
    ]
  }

  var body: some View {
    VStack(spacing: 0) {
      ScrollView {
        VStack(alignment: .leading, spacing: Theme.Spacing.xl) {
          identityHeader

          sidebarSection("Vaults", items: vaultItems)
          sidebarSection("Activity", items: activityItems)
          sidebarSection("System", items: systemItems)
        }
        .padding(.horizontal, 16)
        .padding(.top, 24)
        .padding(.bottom, 12)
      }
      .scrollContentBackground(.hidden)

      sidebarFooter
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    .background(Theme.sidebarBackground)
  }

  private var identityHeader: some View {
    // Pill sits under the title so a wide "Access paused" pill never squeezes or
    // hyphenates the product name.
    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
      VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
        Label("SecretStore", systemImage: "lock.shield.fill")
          .font(.headline.weight(.semibold))
          .foregroundStyle(.primary)
        Text("Local credential firewall")
          .font(.caption)
          .foregroundStyle(.secondary)
      }

      if model.isPaused {
        StatusPill("Access paused", tone: .warning, systemImage: "pause.circle.fill")
      } else {
        StatusPill("Access on", tone: .ok, systemImage: "checkmark.shield.fill")
      }
    }
    .frame(maxWidth: .infinity, alignment: .leading)
    .padding(Theme.Spacing.md)
    .background(
      Theme.elevatedSurface.opacity(0.72),
      in: RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
    )
    .overlay(
      RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
        .stroke(Theme.hairline, lineWidth: 1)
    )
  }

  private func sidebarSection(_ title: String, items: [AgentSidebarItem]) -> some View {
    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
      Text(title)
        .font(.caption.weight(.semibold))
        .foregroundStyle(.secondary)
        .textCase(.uppercase)
        .padding(.horizontal, Theme.Spacing.sm)

      VStack(spacing: Theme.Spacing.xs) {
        ForEach(items) { item in
          AgentSidebarRow(
            item: item,
            isSelected: model.route == item.route
          ) {
            if reduceMotion {
              model.route = item.route
            } else {
              withAnimation(.snappy(duration: 0.16)) {
                model.route = item.route
              }
            }
          }
        }
      }
    }
  }

  @ViewBuilder
  private var sidebarFooter: some View {
    VStack(alignment: .leading, spacing: Theme.Spacing.sm) {
      if model.isPaused {
        Label("Agent access paused", systemImage: "pause.circle.fill")
          .font(.callout.weight(.semibold))
          .foregroundStyle(Theme.statusWarning)
          .accessibilityLabel("Global pause is active")
      }

      Button {
        Task { await model.lockVault() }
      } label: {
        Label("Lock Vault", systemImage: "lock.fill")
          .font(.callout.weight(.medium))
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(.horizontal, Theme.Spacing.md)
          .padding(.vertical, 10)
          .background(
            Theme.insetSurface,
            in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
          )
          .overlay(
            RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
              .stroke(Theme.hairline, lineWidth: 1)
          )
      }
      .buttonStyle(.plain)
      .foregroundStyle(.primary)
      .accessibilityLabel("Lock vault")
    }
    .padding(.horizontal, 16)
    .padding(.vertical, 12)
    .frame(maxWidth: .infinity, alignment: .leading)
    .background(Theme.sidebarBackground)
  }
}

private struct AgentSidebarItem: Identifiable {
  let route: AppModel.Route
  let title: String
  let systemImage: String
  let count: Int?

  var id: AppModel.Route { route }
}

private struct AgentSidebarRow: View {
  let item: AgentSidebarItem
  let isSelected: Bool
  let action: () -> Void

  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  @State private var isHovered = false

  var body: some View {
    Button(action: action) {
      HStack(spacing: Theme.Spacing.md) {
        ZStack {
          RoundedRectangle(cornerRadius: Theme.Radius.sm, style: .continuous)
            .fill(isSelected ? Theme.selectedForeground.opacity(0.12) : Theme.insetSurface)
          Image(systemName: item.systemImage)
            .font(.system(size: 13, weight: .semibold))
            .symbolRenderingMode(.hierarchical)
            .foregroundStyle(
              isSelected ? AnyShapeStyle(Theme.selectedForeground) : AnyShapeStyle(.secondary))
        }
        .frame(width: 28, height: 28)

        Text(item.title)
          .font(.callout.weight(.semibold))
          .foregroundStyle(isSelected ? Theme.selectedForeground : .primary)

        Spacer(minLength: Theme.Spacing.sm)

        if let count = item.count {
          Text(formattedCount(count))
            .font(.caption.weight(.semibold))
            .foregroundStyle(
              isSelected
                ? AnyShapeStyle(Theme.selectedForeground.opacity(0.75)) : AnyShapeStyle(.secondary)
            )
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Theme.insetSurface, in: Capsule())
            .accessibilityLabel("\(count)")
        }
      }
      .padding(.vertical, 8)
      .padding(.horizontal, 10)
      .frame(maxWidth: .infinity, alignment: .leading)
      .background(
        rowBackground, in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
      )
      .contentShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
    }
    .buttonStyle(.plain)
    .onHover { hovering in
      if reduceMotion {
        isHovered = hovering
      } else {
        withAnimation(.snappy(duration: 0.16)) {
          isHovered = hovering
        }
      }
    }
    .accessibilityLabel(accessibilityLabel)
    .accessibilityAddTraits(isSelected ? [.isSelected] : [])
  }

  private var accessibilityLabel: String {
    var parts = [item.title]
    if let count = item.count {
      parts.append("\(count)")
    }
    if isSelected {
      parts.append("selected")
    }
    return parts.joined(separator: ", ")
  }

  private var rowBackground: Color {
    if isSelected {
      return Theme.sidebarSelected
    }
    return isHovered ? Theme.elevatedSurface.opacity(0.75) : .clear
  }

  private func formattedCount(_ count: Int) -> String {
    count > 999 ? "999+" : "\(count)"
  }
}
