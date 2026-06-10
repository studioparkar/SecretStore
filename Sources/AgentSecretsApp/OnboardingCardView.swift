import SwiftUI

struct OnboardingCardView: View {
    let icon: String
    let title: String
    let bullets: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(title, systemImage: icon)
                .font(.title3.weight(.semibold))
            ForEach(bullets, id: \.self) { bullet in
                Label {
                    Text(bullet)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(.blue)
                }
            }
        }
        .padding(24)
        .background(.quaternary.opacity(0.25))
        .clipShape(.rect(cornerRadius: 18))
    }
}
