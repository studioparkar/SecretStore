import SwiftUI

struct PrivacyPolicyView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Privacy Policy")
                    .font(.largeTitle.bold())

                Text("Last updated: December 2026")
                    .font(.callout)
                    .foregroundStyle(.secondary)

                policySection(
                    title: "What SecretStore stores locally",
                    bullets: [
                        "API tokens in Apple Keychain.",
                        "App lock verifier and Touch ID unlock token in Keychain.",
                        "Secure-file blobs encrypted on disk with per-file keys stored in Keychain.",
                        "Metadata, rules, receipts, and settings in a local SQLite database under Application Support.",
                    ]
                )

                policySection(
                    title: "What SecretStore does not do",
                    icon: "nosign",
                    bullets: [
                        "It does not sync your vault to the cloud or send a copy to Studio Parkar.",
                        "It does not export tokens or secure-file bytes to agents.",
                        "It does not include analytics or telemetry.",
                        "It does not store raw secrets in SQLite, UserDefaults, or diagnostics bundles.",
                    ]
                )

                policySection(
                    title: "What goes to your service",
                    bullets: [
                        "When you test a credential or approve a request, SecretStore sends the request and authentication over HTTPS to the configured service. An exact rule can authorize repeat requests without another prompt.",
                        "For App Store Connect, Apple receives a signed token, not your private key. Each service handles requests under its own privacy policy.",
                        "SecretStore filters responses before returning them to the requesting agent.",
                    ]
                )

                #if !APP_STORE
                    policySection(
                        title: "Website icons",
                        bullets: [
                            "Viewing a profile can fetch an icon from its host and then its parent host. These automatic requests expose your IP address but send no vault credentials or cookies. Icons are cached on this Mac."
                        ]
                    )
                #endif

                policySection(
                    title: "Receipts and diagnostics",
                    bullets: [
                        "Local receipts can include the requesting app, session label, purpose and request path. Keep secrets out of these fields.",
                        "Settings lets you change the receipt limits (90 days and 10,000 entries by default), pause access, revoke rules or erase the vault.",
                        "Diagnostics are exported locally at your request. Erasing the vault does not remove exported files, original imports or copies held by services.",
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

    private func policySection(
        title: String, icon: String = "checkmark.circle.fill", bullets: [String]
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.title3.bold())
            ForEach(bullets, id: \.self) { bullet in
                Label(bullet, systemImage: icon)
                    .foregroundStyle(.secondary)
            }
        }
    }
}
