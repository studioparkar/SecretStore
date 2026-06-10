import AppKit
import AgentSecretsCore
import SwiftUI
import Combine

struct LockedView: View {
    @EnvironmentObject private var model: AppModel
    @State private var confirmationPassphrase = ""
    @State private var isPrivacyPolicyPresented = false

    var body: some View {
        VStack(spacing: 24) {
            Image(systemName: "lock.shield")
                .font(.system(size: 56, weight: .semibold))
                .accessibilityHidden(true)

            VStack(spacing: 8) {
                Text("SecretStore")
                    .font(.largeTitle.bold())
                Text(model.requiresPassphraseSetup
                     ? "Set up a new vault passphrase. The vault stays local, secrets stay in Keychain, and agents only receive redacted responses."
                     : "Local-only credential firewall for agent API calls. Secrets stay in Keychain and agents receive redacted responses only.")
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 560)
            }

            VStack(alignment: .leading, spacing: 8) {
                SecureField(model.requiresPassphraseSetup ? "Create passphrase" : "Passphrase", text: $model.passphrase)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit(handlePrimaryAction)
                    .accessibilityLabel(model.requiresPassphraseSetup ? "Create vault passphrase" : "Vault passphrase")

                if model.requiresPassphraseSetup {
                    SecureField("Confirm passphrase", text: $confirmationPassphrase)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit(handlePrimaryAction)
                        .accessibilityLabel("Confirm vault passphrase")
                }

                if let unlockError = model.unlockError {
                    Text(unlockError)
                        .font(.callout)
                        .foregroundStyle(.red)
                        .accessibilityLabel("Failed attempt delay message: \(unlockError)")
                } else {
                    Text(model.requiresPassphraseSetup
                         ? "First launch requires an app passphrase. After setup, you can optionally enable Touch ID."
                         : "Vault locks on launch, idle timeout, manual lock, session lock, and sleep.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(width: 420)

            HStack(spacing: 12) {
                Button(model.requiresPassphraseSetup ? "Set Up Vault" : "Unlock", action: handlePrimaryAction)
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityLabel(model.requiresPassphraseSetup ? "Set up vault passphrase" : "Unlock vault")

                if model.settings.touchIDAvailable && model.settings.touchIDEnabled {
                    Button("Use Touch ID") { model.unlockWithTouchID() }
                        .accessibilityLabel("Unlock with Touch ID")
                }

                Button("Quit") { NSApplication.shared.terminate(nil) }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityLabel("Quit SecretStore")
            }

            if model.requiresPassphraseSetup {
                VStack(alignment: .leading, spacing: 10) {
                    Divider()
                    Text("Privacy Policy")
                        .font(.headline)
                    Text("SecretStore stores your lock verifier and tokens locally on this Mac, keeps secure-file blobs encrypted on disk with keys in Keychain, writes local redacted receipts, and does not upload secrets, analytics, or telemetry.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("View Full Privacy Policy") {
                        isPrivacyPolicyPresented = true
                    }
                    .accessibilityLabel("View full privacy policy")
                }
                .frame(maxWidth: 560, alignment: .leading)
            }

            if let launchError = model.runtime.launchError {
                Text("Launch setup failed: \(launchError)")
                    .font(.callout)
                    .foregroundStyle(.red)
                    .frame(maxWidth: 560)
            }
        }
        .padding(48)
        .onChange(of: model.isLocked) { _, isLocked in
            if !isLocked {
                confirmationPassphrase = ""
            }
        }
        .onAppear {
            // Covers locking while the app is focused-but-idle: the user is present,
            // so offer Touch ID immediately. When the app idle-locks in the
            // background it is inactive here, so we wait for it to become active.
            if NSApplication.shared.isActive {
                model.unlockWithTouchID(auto: true)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            model.unlockWithTouchID(auto: true)
        }
        .sheet(isPresented: $isPrivacyPolicyPresented) {
            PrivacyPolicyView()
        }
    }

    private func handlePrimaryAction() {
        if model.requiresPassphraseSetup {
            let trimmed = model.passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
            let confirmation = confirmationPassphrase.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !confirmation.isEmpty else {
                model.unlockError = "Enter your passphrase twice to confirm it."
                return
            }
            guard trimmed == confirmation else {
                model.unlockError = "Passphrases do not match."
                return
            }
        }
        model.unlock()
    }
}
