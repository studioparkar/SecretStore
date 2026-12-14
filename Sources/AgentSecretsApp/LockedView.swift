import AgentSecretsCore
import AppKit
import Combine
import SwiftUI

struct LockedView: View {
    @EnvironmentObject private var model: AppModel
    @State private var confirmationPassword = ""
    @State private var isPasswordVisible = false
    @State private var isPrivacyPolicyPresented = false
    @FocusState private var focusedField: PasswordField?
    @State private var lastFocusedField: PasswordField = .password

    private enum PasswordField: Hashable { case password, confirmation }

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 24) {
                ZStack {
                    RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
                        .fill(Theme.insetSurface)
                        .frame(width: 88, height: 88)
                    RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
                        .stroke(Theme.hairline, lineWidth: 1)
                        .frame(width: 88, height: 88)
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 42, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }

                VStack(spacing: 10) {
                    Text("SecretStore")
                        .font(.system(size: 38, weight: .bold, design: .default))
                    Text(
                        model.requiresPassphraseSetup
                            ? "Create a local vault password."
                            : "Unlock approved agent access."
                    )
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: 520)
                }

                VStack(alignment: .leading, spacing: 10) {
                    passwordField(
                        model.requiresPassphraseSetup ? "Create password" : "Password",
                        text: $model.passphrase,
                        field: .password,
                        accessibilityLabel: model.requiresPassphraseSetup
                            ? "Create vault password" : "Vault password"
                    )

                    if model.requiresPassphraseSetup {
                        passwordField(
                            "Confirm password",
                            text: $confirmationPassword,
                            field: .confirmation,
                            accessibilityLabel: "Confirm vault password"
                        )
                    }

                    Toggle("Show password", isOn: $isPasswordVisible)
                        .toggleStyle(.checkbox)
                        .accessibilityLabel("Show password")

                    if let unlockError = model.unlockError {
                        Label(unlockError, systemImage: "exclamationmark.triangle.fill")
                            .font(.callout)
                            .foregroundStyle(Theme.statusDanger)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityLabel("Failed attempt delay message: \(unlockError)")
                    } else {
                        Label(
                            model.requiresPassphraseSetup
                                ? "Create a password. Touch ID comes next."
                                : "Relocks on launch, idle, manual lock, session lock, and sleep.",
                            systemImage: model.requiresPassphraseSetup ? "key.fill" : "timer"
                        )
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(Theme.Spacing.lg)
                .background(
                    Theme.insetSurface,
                    in: RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                )
                .overlay {
                    RoundedRectangle(cornerRadius: Theme.Radius.lg, style: .continuous)
                        .stroke(Theme.hairline, lineWidth: 1)
                }
                .frame(maxWidth: 430)

                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 12) { lockButtons }
                    VStack(spacing: 8) { lockButtons }
                }

                if model.requiresPassphraseSetup {
                    VStack(alignment: .leading, spacing: 10) {
                        Divider()
                        Label("Privacy Policy", systemImage: "hand.raised.fill")
                            .font(.headline)
                        Text(
                            "Your vault stays on this Mac. Tests and approved requests send credentials to the service you choose."
                        )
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
                        .foregroundStyle(Theme.statusDanger)
                        .multilineTextAlignment(.center)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: 560)
                }
            }
            .padding(44)
            .background(
                Theme.elevatedSurface,
                in: RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
            )
            .overlay {
                RoundedRectangle(cornerRadius: Theme.Radius.xl, style: .continuous)
                    .stroke(Theme.hairline, lineWidth: 1)
            }
            .shadow(color: Theme.elevationShadow, radius: 24, y: 10)
            .frame(maxWidth: 660)
        }
        .padding(.horizontal, 48)
        .padding(.vertical, 44)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background {
            Theme.appBackground
                .ignoresSafeArea()
        }
        .onChange(of: model.isLocked) { _, isLocked in
            if !isLocked {
                confirmationPassword = ""
                isPasswordVisible = false
            }
        }
        .onChange(of: focusedField) { _, newValue in
            if let newValue { lastFocusedField = newValue }
        }
        .onChange(of: isPasswordVisible) { _, _ in
            DispatchQueue.main.async { focusedField = lastFocusedField }
        }
        .onAppear {
            // Covers locking while the app is focused-but-idle: the user is present,
            // so offer Touch ID immediately. When the app idle-locks in the
            // background it is inactive here, so we wait for it to become active.
            if NSApplication.shared.isActive {
                model.unlockWithTouchID(auto: true)
            }
        }
        .onReceive(
            NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
        ) { _ in
            model.unlockWithTouchID(auto: true)
        }
        .sheet(isPresented: $isPrivacyPolicyPresented) {
            PrivacyPolicyView()
        }
    }

    @ViewBuilder
    private var lockButtons: some View {
        Button(
            model.requiresPassphraseSetup ? "Set Up Vault" : "Unlock",
            action: handlePrimaryAction
        )
        .buttonStyle(.borderedProminent)
        .keyboardShortcut(.defaultAction)
        .accessibilityLabel(
            model.requiresPassphraseSetup
                ? "Set up vault password" : "Unlock vault")
        if model.settings.touchIDAvailable && model.settings.touchIDEnabled {
            Button("Use Touch ID") { model.unlockWithTouchID() }
                .accessibilityLabel("Unlock with Touch ID")
        }

        Button("Quit") { NSApplication.shared.terminate(nil) }
            .keyboardShortcut(.cancelAction)
            .accessibilityLabel("Quit SecretStore")
    }

    @ViewBuilder
    private func passwordField(
        _ title: String,
        text: Binding<String>,
        field: PasswordField,
        accessibilityLabel: String
    ) -> some View {
        if isPasswordVisible {
            TextField(title, text: text)
                .textFieldStyle(.roundedBorder)
                .focused($focusedField, equals: field)
                .onSubmit(handlePrimaryAction)
                .accessibilityLabel(accessibilityLabel)
        } else {
            SecureField(title, text: text)
                .textFieldStyle(.roundedBorder)
                .focused($focusedField, equals: field)
                .onSubmit(handlePrimaryAction)
                .accessibilityLabel(accessibilityLabel)
        }
    }

    private func handlePrimaryAction() {
        if model.requiresPassphraseSetup {
            let trimmed = model.passphrase.trimmingCharacters(in: .whitespacesAndNewlines)
            let confirmation = confirmationPassword.trimmingCharacters(
                in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, !confirmation.isEmpty else {
                model.unlockError = "Enter your password twice to confirm it."
                return
            }
            guard trimmed == confirmation else {
                model.unlockError = "Passwords do not match."
                return
            }
        }
        model.unlock()
    }
}
