import AppKit
import SwiftUI

extension Color {
    /// Appearance-adaptive color: `light` in Aqua, `dark` in Dark Aqua.
    init(light: Color, dark: Color) {
        self.init(
            nsColor: NSColor(name: nil) { appearance in
                let isDark = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
                return NSColor(isDark ? dark : light)
            })
    }
}

enum Theme {
    enum Spacing {
        static let xs: CGFloat = 4
        static let sm: CGFloat = 8
        static let md: CGFloat = 12
        static let lg: CGFloat = 16
        static let xl: CGFloat = 24
    }

    enum Radius {
        static let sm: CGFloat = 8
        static let md: CGFloat = 12
        static let lg: CGFloat = 16
        static let xl: CGFloat = 20
    }

    enum Sheet {
        static let standard: CGFloat = 480
        static let wide: CGFloat = 640
    }

    static let statusOK = Color.green
    static let statusWarning = Color.orange
    static let statusDanger = Color.red
    static let appBackground = Color(
        light: Color(red: 0.972, green: 0.966, blue: 0.954),
        dark: Color(red: 0.075, green: 0.078, blue: 0.082))
    static let paneBackground = Color(
        light: Color(red: 0.992, green: 0.990, blue: 0.984),
        dark: Color(red: 0.125, green: 0.126, blue: 0.126))
    static let elevatedSurface = Color(
        light: .white, dark: Color(red: 0.165, green: 0.165, blue: 0.160))
    static let insetSurface = Color(
        light: Color(red: 0.944, green: 0.938, blue: 0.926),
        dark: Color(red: 0.095, green: 0.096, blue: 0.098))
    static let sidebarBackground = Color(
        light: Color(red: 0.906, green: 0.898, blue: 0.884),
        dark: Color(red: 0.145, green: 0.190, blue: 0.235))
    static let sidebarSelected = Color(
        light: Color(red: 0.842, green: 0.888, blue: 0.952),
        dark: Color(red: 0.196, green: 0.337, blue: 0.522))
    static let primaryAccent = Color(red: 0.102, green: 0.549, blue: 1.000)
    static let hairline = Color(light: .black.opacity(0.08), dark: .white.opacity(0.10))
    static let cardSurface = elevatedSurface
}

extension View {
    func statusCapsule(_ color: Color) -> some View {
        self
            .font(.caption.bold())
            .padding(.horizontal, Theme.Spacing.sm)
            .padding(.vertical, Theme.Spacing.xs)
            .background(color.opacity(0.15), in: Capsule())
            .foregroundStyle(color)
    }

    func cardSurface() -> some View {
        self
            .padding(Theme.Spacing.lg)
            .background(
                Theme.cardSurface,
                in: RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                    .stroke(Theme.hairline, lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.05), radius: 18, y: 8)
    }

    func premiumPane() -> some View {
        self
            .background(Theme.paneBackground)
            .overlay(alignment: .leading) {
                Rectangle()
                    .fill(Theme.hairline)
                    .frame(width: 1)
            }
    }

    func premiumListRow(isSelected: Bool) -> some View {
        self
            .padding(.vertical, 8)
            .padding(.horizontal, 10)
            .background(
                isSelected ? Theme.sidebarSelected.opacity(0.85) : Color.clear,
                in: RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
            )
            .contentShape(RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous))
    }

    func premiumFieldGroup() -> some View {
        self
            .padding(Theme.Spacing.lg)
            .background(
                Theme.elevatedSurface,
                in: RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                    .stroke(Theme.hairline, lineWidth: 1)
            )
            .shadow(color: .black.opacity(0.05), radius: 18, y: 8)
    }
}

struct PremiumSection<Content: View>: View {
    let title: String
    let subtitle: String?
    let content: Content

    init(_ title: String, subtitle: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.subtitle = subtitle
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.md) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(title)
                    .font(.headline)
                if let subtitle {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            content
                .premiumFieldGroup()
        }
    }
}

struct PremiumFieldRow<Value: View>: View {
    let label: String
    let value: Value

    init(_ label: String, @ViewBuilder value: () -> Value) {
        self.label = label
        self.value = value()
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.md) {
            Text(label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: 140, alignment: .leading)

            value
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
