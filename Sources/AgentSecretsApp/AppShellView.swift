import AgentSecretsCore
import SwiftUI

struct AppShellView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        NavigationSplitView {
            AgentSidebarView()
                .frame(minWidth: 280, idealWidth: 304, maxWidth: 340)
                .navigationSplitViewColumnWidth(min: 280, ideal: 304, max: 340)
        } detail: {
            Group {
                switch model.route {
                case .vault:
                    VaultListView()
                case .secureFiles:
                    SecureFilesView()
                case .receipts:
                    ReceiptsView(receipts: model.filteredReceipts, profileID: nil)
                case .agents:
                    AgentsView()
                case .settings:
                    SettingsView()
                }
            }
            .frame(minWidth: 839, maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(minWidth: 1120, minHeight: 720)
    }
}

private struct AgentSidebarView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private let columns = [
        GridItem(.fixed(104), spacing: 12, alignment: .top),
        GridItem(.fixed(104), spacing: 12, alignment: .top)
    ]

    private var items: [AgentSidebarItem] {
        [
            AgentSidebarItem(route: .vault, title: "Vault", systemImage: "key.fill", iconColor: .blue, count: model.profiles.count),
            AgentSidebarItem(route: .secureFiles, title: "Files", systemImage: "doc.fill", iconColor: .green, count: model.secureFiles.count),
            AgentSidebarItem(route: .receipts, title: "Receipts", systemImage: "doc.text.magnifyingglass", iconColor: .yellow, count: model.receipts.count),
            AgentSidebarItem(route: .agents, title: "Agents", systemImage: "terminal.fill", iconColor: .cyan, count: model.agents.count),
            AgentSidebarItem(route: .settings, title: "Settings", systemImage: "gearshape.fill", iconColor: .gray, count: nil)
        ]
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                LazyVGrid(columns: columns, alignment: .leading, spacing: 12) {
                    ForEach(items) { item in
                        AgentSidebarCard(
                            item: item,
                            isSelected: model.route == item.route,
                            isPaused: model.isPaused
                        ) {
                            if reduceMotion {
                                model.route = item.route
                            } else {
                                withAnimation(.easeInOut(duration: 0.16)) {
                                    model.route = item.route
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 20)
                .padding(.trailing, 12)
                .padding(.top, 56)
                .padding(.bottom, 12)
            }
            .scrollContentBackground(.hidden)

            sidebarFooter
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(SidebarPalette.background)
    }

    @ViewBuilder
    private var sidebarFooter: some View {
        VStack(alignment: .leading, spacing: 10) {
            if model.isPaused {
                Label("Agent access paused", systemImage: "pause.circle.fill")
                    .font(.callout.weight(.semibold))
                    .foregroundStyle(.orange)
                    .accessibilityLabel("Global pause is active")
            }

            Button {
                Task { await model.lockVault() }
            } label: {
                Label("Lock Vault", systemImage: "lock.fill")
                    .font(.callout.weight(.medium))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(SidebarPalette.card, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            }
            .buttonStyle(.plain)
            .foregroundStyle(.white)
            .accessibilityLabel("Lock vault")
        }
        .padding(.leading, 20)
        .padding(.trailing, 12)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(SidebarPalette.background)
    }
}

private struct AgentSidebarItem: Identifiable {
    let route: AppModel.Route
    let title: String
    let systemImage: String
    let iconColor: Color
    let count: Int?

    var id: AppModel.Route { route }
}

private struct AgentSidebarCard: View {
    let item: AgentSidebarItem
    let isSelected: Bool
    let isPaused: Bool
    let action: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityDifferentiateWithoutColor) private var differentiateWithoutColor

    @State private var isHovered = false

    var body: some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 10) {
                ZStack {
                    Circle()
                        .fill(isSelected ? .white : item.iconColor)
                    Image(systemName: item.systemImage)
                        .font(.system(size: 14, weight: .bold))
                        .symbolRenderingMode(.hierarchical)
                        .foregroundStyle(iconForeground)
                }
                .frame(width: 30, height: 30)

                Spacer(minLength: 0)

                Text(item.title)
                    .font(.body.weight(.medium))
                    .foregroundStyle(textForeground)
                    .lineLimit(2)
                    .minimumScaleFactor(0.85)
            }
            .padding(12)
            .frame(width: 104, height: 84, alignment: .leading)
            .background(cardBackground, in: RoundedRectangle(cornerRadius: 20, style: .continuous))
            .overlay(alignment: .topTrailing) {
                if let count = item.count {
                    Text(formattedCount(count))
                        .font(.callout.weight(.medium))
                        .foregroundStyle(countForeground)
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(countBackground, in: Capsule())
                        .padding(12)
                        .accessibilityLabel("\(count)")
                }
            }
            .overlay(alignment: .topLeading) {
                if isPaused && item.route != .settings {
                    Image(systemName: differentiateWithoutColor ? "pause.fill" : "circle.fill")
                        .font(.system(size: differentiateWithoutColor ? 8 : 6, weight: .bold))
                        .foregroundStyle(.orange)
                        .padding(10)
                        .accessibilityHidden(true)
                }
            }
            .contentShape(RoundedRectangle(cornerRadius: 20, style: .continuous))
            .scaleEffect(reduceMotion ? 1 : (isHovered ? 1.01 : 1))
        }
        .buttonStyle(.plain)
        .onHover { hovering in
            if reduceMotion {
                isHovered = hovering
            } else {
                withAnimation(.easeInOut(duration: 0.12)) {
                    isHovered = hovering
                }
            }
        }
        .accessibilityLabel("\(item.title), \(item.count.map { "\($0)" } ?? "no count")\(isSelected ? ", selected" : "")")
        .accessibilityAddTraits(isSelected ? [.isSelected] : [])
    }

    private var iconForeground: Color {
        if isSelected {
            return SidebarPalette.selected
        }
        return item.route == .vault ? .white : SidebarPalette.iconDark
    }

    private var textForeground: Color {
        isSelected ? SidebarPalette.selectedText : .white
    }

    private var countForeground: Color {
        isSelected ? SidebarPalette.selectedText : SidebarPalette.secondaryText
    }

    private var countBackground: Color {
        isSelected ? Color.white.opacity(0.28) : Color.white.opacity(0.08)
    }

    private var cardBackground: Color {
        if isSelected {
            return SidebarPalette.selected
        }
        return isHovered ? SidebarPalette.cardHover : SidebarPalette.card
    }

    private func formattedCount(_ count: Int) -> String {
        count > 999 ? "999+" : "\(count)"
    }
}

private enum SidebarPalette {
    static let background = Color(red: 0.10, green: 0.09, blue: 0.08)
    static let card = Color(red: 0.15, green: 0.15, blue: 0.14)
    static let cardHover = Color(red: 0.19, green: 0.19, blue: 0.18)
    static let selected = Color(red: 0.24, green: 0.63, blue: 0.20)
    static let selectedText = iconDark
    static let secondaryText = Color.white.opacity(0.72)
    static let iconDark = Color(red: 0.08, green: 0.08, blue: 0.07)
}
