import SwiftUI

struct PrivacyPolicyView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Privacy Policy")
                    .font(.largeTitle.bold())

                Text("Last updated: May 2026")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                policySection(
                    title: "What SecretStore stores locally",
                    bullets: [
                        "API tokens in Apple Keychain.",
                        "App lock verifier and Touch ID unlock token in Keychain.",
                        "Secure-file blobs encrypted on disk with per-file keys stored in Keychain.",
                        "Metadata, rules, receipts, and settings in a local SQLite database under Application Support."
                    ]
                )

                policySection(
                    title: "What SecretStore does not do",
                    bullets: [
                        "It does not upload your secrets to a cloud service.",
                        "It does not export tokens or secure-file bytes to agents.",
                        "It does not include analytics or telemetry.",
                        "It does not store raw secrets in SQLite, UserDefaults, or diagnostics bundles."
                    ]
                )

                policySection(
                    title: "How brokered requests work",
                    bullets: [
                        "The app reads the secret locally, performs the approved operation, and returns only the redacted result.",
                        "Secrets, JWTs, and derived bearer tokens are added to the redaction context before any output leaves the app.",
                        "If redaction or receipt writing fails, SecretStore fails closed instead of guessing."
                    ]
                )

                policySection(
                    title: "Receipts and diagnostics",
                    bullets: [
                        "Every allow, deny, block, failure, import, replacement, and delete writes a local receipt.",
                        "Diagnostics export is local and redacted.",
                        "Receipts contain audit metadata, not raw secret material."
                    ]
                )

                HStack {
                    Spacer()
                    Button("Close") { dismiss() }
                        .buttonStyle(.borderedProminent)
                }
            }
            .padding(28)
            .frame(maxWidth: 760, alignment: .leading)
        }
        .frame(minWidth: 760, minHeight: 560)
    }

    private func policySection(title: String, bullets: [String]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.title3.bold())
            ForEach(bullets, id: \.self) { bullet in
                Label(bullet, systemImage: "checkmark.circle.fill")
                    .foregroundStyle(.secondary)
            }
        }
    }
}
