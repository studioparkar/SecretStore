import AppKit
import AgentSecretsCore
import Foundation

@MainActor
final class AppLockObservation {
    typealias LockVaultHandler = @MainActor () async -> Void
    typealias LockStateHandler = @MainActor (Bool) -> Void

    private let appLock: AppLock
    private var workspaceObservers: [NSObjectProtocol] = []
    private var localActivityMonitor: Any?
    private var lockStateRefreshTask: Task<Void, Never>?
    private var lockVaultHandler: LockVaultHandler?
    private var lockStateHandler: LockStateHandler?

    init(appLock: AppLock) {
        self.appLock = appLock
    }

    func start(lockVault: @escaping LockVaultHandler, updateLockState: @escaping LockStateHandler) {
        lockVaultHandler = lockVault
        lockStateHandler = updateLockState
        installWorkspaceLockObservers()
        installLocalActivityMonitor()
        scheduleLockStateRefresh()
    }

    func stop() {
        lockStateRefreshTask?.cancel()
        lockStateRefreshTask = nil

        if let localActivityMonitor {
            NSEvent.removeMonitor(localActivityMonitor)
            self.localActivityMonitor = nil
        }

        let center = NSWorkspace.shared.notificationCenter
        for observer in workspaceObservers {
            center.removeObserver(observer)
        }
        workspaceObservers.removeAll(keepingCapacity: false)

        lockVaultHandler = nil
        lockStateHandler = nil
    }

    private func scheduleLockStateRefresh() {
        lockStateRefreshTask?.cancel()
        let appLock = self.appLock
        lockStateRefreshTask = Task { [weak self, appLock] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else { return }
                let isLocked = await appLock.lockIfIdleElapsed()
                guard !Task.isCancelled else { return }
                await MainActor.run {
                    self?.lockStateHandler?(isLocked)
                }
            }
        }
    }

    private func installLocalActivityMonitor() {
        guard localActivityMonitor == nil else { return }
        let appLock = self.appLock
        localActivityMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]) { event in
            Task { await appLock.noteActivity() }
            return event
        }
    }

    private func installWorkspaceLockObservers() {
        guard workspaceObservers.isEmpty else { return }
        let center = NSWorkspace.shared.notificationCenter
        let notifications: [NSNotification.Name] = [
            NSWorkspace.sessionDidResignActiveNotification,
            NSWorkspace.willSleepNotification,
            NSWorkspace.screensDidSleepNotification
        ]
        workspaceObservers = notifications.map { name in
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    guard let self, let lockVaultHandler = self.lockVaultHandler else { return }
                    await lockVaultHandler()
                }
            }
        }
    }
}
