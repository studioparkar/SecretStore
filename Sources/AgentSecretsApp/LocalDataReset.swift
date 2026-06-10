import AgentSecretsCore
import Foundation

struct LocalDataResetResult: Sendable, Equatable {
    var clearedSecretProfiles: Bool
    var clearedAppLockData: Bool
    var removedFileArtifacts: DestructiveDataResetResult
}

struct LocalDataReset: Sendable {
    private let clearSecretProfiles: @Sendable () async throws -> Void
    private let clearAppLockData: @Sendable () async throws -> Void
    private let closePersistentState: @Sendable () async -> Void
    private let removeFileArtifacts: @Sendable () throws -> DestructiveDataResetResult

    init(
        vaultActions: VaultActions,
        appLock: AppLock = .shared,
        closePersistentState: @escaping @Sendable () async -> Void = {},
        removeFileArtifacts: @escaping @Sendable () throws -> DestructiveDataResetResult = {
            try DestructiveDataReset.removeLocalFiles()
        }
    ) {
        self.init(
            clearSecretProfiles: {
                try await vaultActions.deleteAllKeychainItemsForDestructiveUserReset()
            },
            clearAppLockData: {
                try await appLock.resetLocalLockDataForDestructiveUserReset()
            },
            closePersistentState: closePersistentState,
            removeFileArtifacts: removeFileArtifacts
        )
    }

    init(
        clearSecretProfiles: @escaping @Sendable () async throws -> Void,
        clearAppLockData: @escaping @Sendable () async throws -> Void,
        closePersistentState: @escaping @Sendable () async -> Void = {},
        removeFileArtifacts: @escaping @Sendable () throws -> DestructiveDataResetResult
    ) {
        self.clearSecretProfiles = clearSecretProfiles
        self.clearAppLockData = clearAppLockData
        self.removeFileArtifacts = removeFileArtifacts
        self.closePersistentState = closePersistentState
    }

    func eraseAllLocalAgentSecretsData() async throws -> LocalDataResetResult {
        try await clearSecretProfiles()
        try await clearAppLockData()
        await closePersistentState()
        let removedFileArtifacts = try removeFileArtifacts()
        return LocalDataResetResult(
            clearedSecretProfiles: true,
            clearedAppLockData: true,
            removedFileArtifacts: removedFileArtifacts
        )
    }
}
