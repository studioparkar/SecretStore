import AppKit
import TipKit
import SwiftUI

@main
struct AgentSecretsApp: App {
    init() {
        configureTips()
    }

    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup("SecretStore") {
            RootView()
                .environmentObject(model)
                .task { await model.launch() }
                .frame(minWidth: 1120, minHeight: 720)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appTermination) {
                Button("Quit SecretStore") { NSApplication.shared.terminate(nil) }
                    .keyboardShortcut("q", modifiers: .command)
            }

            CommandMenu("Vault") {
                Button("Open Vault") { model.openVault() }
                    .keyboardShortcut("1", modifiers: [.command])
                    .accessibilityLabel("Open vault")

                Button("Open Secure Files") { model.openSecureFiles() }
                    .keyboardShortcut("3", modifiers: [.command])
                    .accessibilityLabel("Open secure files")

                Button("Open Receipts") { model.openReceipts() }
                    .keyboardShortcut("2", modifiers: [.command])
                    .accessibilityLabel("Open receipts")

                Divider()

                if model.isPaused {
                    Button("Resume Agent Access") { resumeAllAccess() }
                        .keyboardShortcut("r", modifiers: [.command, .shift])
                        .accessibilityLabel("Resume all agent access")
                } else {
                    Button("Pause All Agent Access") { pauseAllAccess() }
                        .keyboardShortcut("p", modifiers: [.command, .shift])
                        .accessibilityLabel("Pause all agent access")
                }
            }
        }

        MenuBarExtra("SecretStore", systemImage: model.isPaused ? "pause.circle.fill" : "lock.shield") {
            Button("Open Vault") { model.openVault() }
            Button("Open Receipts") { model.openReceipts() }
            Divider()
            if model.isPaused {
                Button("Resume Agent Access") { resumeAllAccess() }
            } else {
                Button("Pause All Agent Access") { pauseAllAccess() }
            }
            Divider()
            Button("Open Secure Files") { model.openSecureFiles() }
            Button("Quit") { NSApplication.shared.terminate(nil) }
        }
    }

    private func pauseAllAccess() {
        AgentSecretsTips.invalidatePauseAccess()
        Task { await model.pauseAllAccess() }
    }

    private func resumeAllAccess() {
        Task { await model.resumeAllAccess() }
    }
}

@MainActor
private func configureTips() {
    #if DEBUG
    if ProcessInfo.processInfo.arguments.contains("--show-all-tips") {
        Tips.showAllTipsForTesting()
    }
    if ProcessInfo.processInfo.arguments.contains("--hide-all-tips") {
        Tips.hideAllTipsForTesting()
    }
    #endif

    try? Tips.configure([
        .datastoreLocation(.applicationDefault),
        .displayFrequency(.daily)
    ])
}
