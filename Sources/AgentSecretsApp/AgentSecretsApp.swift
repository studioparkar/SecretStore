import AppKit
import SwiftUI
import TipKit

@main
struct AgentSecretsApp: App {
    init() {
        configureTips()
    }

    @StateObject private var model = AppModel()
    #if !APP_STORE
        @StateObject private var iconStore = EndpointIconStore()
    #endif

    var body: some Scene {
        WindowGroup("SecretStore") {
            RootView()
                .environmentObject(model)
                #if !APP_STORE
                    .environmentObject(iconStore)
                #endif
                .task { await model.launch() }
                .frame(minWidth: 1120, minHeight: 720)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .appTermination) {
                Button("Quit SecretStore") { NSApplication.shared.terminate(nil) }
                    .keyboardShortcut("q", modifiers: .command)
            }

            CommandMenu("Navigate") {
                Button("Open Vault") { model.openVault() }
                    .keyboardShortcut("1", modifiers: [.command])
                    .accessibilityLabel("Open vault")

                Button("Open Secure Files") { model.openSecureFiles() }
                    .keyboardShortcut("2", modifiers: [.command])
                    .accessibilityLabel("Open secure files")

                Button("Open Receipts") { model.openReceipts() }
                    .keyboardShortcut("3", modifiers: [.command])
                    .accessibilityLabel("Open receipts")

                Button("Open Agents") { model.openAgents() }
                    .keyboardShortcut("4", modifiers: [.command])
                    .accessibilityLabel("Open agents")

                Button("Open Settings") { model.openSettings() }
                    .keyboardShortcut("5", modifiers: [.command])
                    .accessibilityLabel("Open settings")
                #if APP_STORE
                    copyBundledCLIPathButton
                #endif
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

        MenuBarExtra(
            "SecretStore", systemImage: model.isPaused ? "pause.circle.fill" : "lock.shield"
        ) {
            Button("Open Vault") { model.openVault() }
                .accessibilityLabel("Open vault")
            Button("Open Secure Files") { model.openSecureFiles() }
                .accessibilityLabel("Open secure files")
            Button("Open Receipts") { model.openReceipts() }
                .accessibilityLabel("Open receipts")
            Button("Open Agents") { model.openAgents() }
                .accessibilityLabel("Open agents")
            Button("Open Settings") { model.openSettings() }
                .accessibilityLabel("Open settings")
            #if APP_STORE
                copyBundledCLIPathButton
            #endif
            Divider()
            if model.isPaused {
                Button("Resume Agent Access") { resumeAllAccess() }
                    .accessibilityLabel("Resume all agent access")
            } else {
                Button("Pause All Agent Access") { pauseAllAccess() }
                    .accessibilityLabel("Pause all agent access")
            }
            Divider()
            Button("Quit") { NSApplication.shared.terminate(nil) }
                .accessibilityLabel("Quit SecretStore")
        }
    }

    #if APP_STORE
        private var copyBundledCLIPathButton: some View {
            Button("Copy Bundled CLI Path") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(AppModel.bundledCLIURL.path, forType: .string)
            }
        }
    #endif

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
        .displayFrequency(.daily),
    ])
}
