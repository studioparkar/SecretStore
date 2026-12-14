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

    // Status colors are reserved for state; blue (`primaryAccent`) is reserved for interaction.
    // Light variants are darkened so colored text on tinted pills stays readable on light surfaces.
    static let statusOK = Color(
        light: Color(red: 0.106, green: 0.498, blue: 0.231),
        dark: Color(red: 0.196, green: 0.843, blue: 0.294))
    static let statusWarning = Color(
        light: Color(red: 0.702, green: 0.361, blue: 0.000),
        dark: Color(red: 1.000, green: 0.624, blue: 0.039))
    static let statusDanger = Color(
        light: Color(red: 0.769, green: 0.153, blue: 0.110),
        dark: Color(red: 1.000, green: 0.271, blue: 0.227))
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
        dark: Color(red: 0.102, green: 0.103, blue: 0.104))
    static let sidebarSelected = Color(
        light: Color(red: 0.842, green: 0.888, blue: 0.952),
        dark: Color(red: 0.165, green: 0.255, blue: 0.380))
    /// Text and icon color on a `sidebarSelected` background.
    static let selectedForeground = Color(
        light: Color(red: 0.05, green: 0.10, blue: 0.16), dark: .white)
    /// Interaction accent. The light variant keeps small text at ≥4.5:1 on white.
    static let primaryAccent = Color(
        light: Color(red: 0.039, green: 0.400, blue: 0.820),
        dark: Color(red: 0.102, green: 0.549, blue: 1.000))
    static let hairline = Color(light: .black.opacity(0.08), dark: .white.opacity(0.10))
    static let cardSurface = elevatedSurface
    /// Elevation shadow; dark surfaces rely on hairlines instead.
    static let elevationShadow = Color(light: .black.opacity(0.05), dark: .clear)
    /// Light neutral plate behind third-party favicons, so dark logos stay visible in Dark Aqua.
    static let faviconPlate = Color(light: .white, dark: Color(white: 0.86))
    /// Monospaced font for technical values: paths, hosts, URLs, hashes, IDs.
    static let technicalFont = Font.system(.callout, design: .monospaced)
}

extension View {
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
            .shadow(color: Theme.elevationShadow, radius: 18, y: 8)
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
            .shadow(color: Theme.elevationShadow, radius: 18, y: 8)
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

/// A label/value row. When the value's natural width doesn't fit beside the
/// 140 pt label (long paths, URLs, hashes), the label moves above the value
/// and the value gets the full width instead of being squeezed.
struct PremiumFieldRow<Value: View>: View {
    let label: String
    let value: Value

    init(_ label: String, @ViewBuilder value: () -> Value) {
        self.label = label
        self.value = value()
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.md) {
                labelText
                    .frame(width: 140, alignment: .leading)
                value
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                labelText
                value
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private var labelText: some View {
        Text(label)
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
    }
}

/// Full technical value (path, host, URL, hash, ID): monospaced, wrapping,
/// selectable, never shortened. Use instead of `.lineLimit` + `.truncationMode`.
struct TechnicalText: View {
    let value: String

    init(_ value: String) {
        self.value = value
    }

    var body: some View {
        Text(value)
            .technicalStyle()
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .help(value)
    }
}

extension View {
    /// Monospaced technical font with hyphenation disabled. SwiftUI hyphenates wrapped words
    /// by default, which inserts "-" characters that look like part of a path or URL.
    /// The "zxx" (no linguistic content) typesetting language wraps at characters instead.
    func technicalStyle() -> some View {
        self
            .font(Theme.technicalFont)
            .typesettingLanguage(Locale.Language(identifier: "zxx"))
    }
}
