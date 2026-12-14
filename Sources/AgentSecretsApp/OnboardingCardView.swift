import SwiftUI

struct OnboardingCardView: View {
    let icon: String
    let title: String
    let bullets: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.lg) {
            HStack(spacing: Theme.Spacing.md) {
                ZStack {
                    RoundedRectangle(cornerRadius: Theme.Radius.md, style: .continuous)
                        .fill(Theme.primaryAccent.opacity(0.14))
                    Image(systemName: icon)
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(Theme.primaryAccent)
                }
                .frame(width: 40, height: 40)

                Text(title)
                    .font(.title3.weight(.semibold))
            }

            VStack(alignment: .leading, spacing: Theme.Spacing.md) {
                ForEach(bullets, id: \.self) { bullet in
                    Label {
                        Text(bullet)
                            .fixedSize(horizontal: false, vertical: true)
                    } icon: {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(Theme.primaryAccent)
                    }
                }
            }
        }
        .premiumFieldGroup()
    }
}
