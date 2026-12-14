import Foundation
import LocalAuthentication
import Security

public enum KeychainStoreError: Error, Sendable, Equatable, LocalizedError {
    case itemNotFound
    case duplicateItem
    case authenticationNotCompleted
    case biometryLockedOut
    case unexpectedStatus(OSStatus)
    case invalidData

    public var errorDescription: String? {
        switch self {
        case .itemNotFound:
            return "The requested Keychain item was not found."
        case .duplicateItem:
            return "The Keychain item already exists."
        case .authenticationNotCompleted:
            return "Keychain authentication was not completed."
        case .biometryLockedOut:
            return "Touch ID is locked. Enter the vault password."
        case .unexpectedStatus(let status):
            if let message = SecCopyErrorMessageString(status, nil) as String? {
                return "Keychain operation failed with status \(status): \(message)."
            }
            return "Keychain operation failed with status \(status)."
        case .invalidData:
            return "The Keychain item data was invalid."
        }
    }
}

public struct KeychainSecret: Sendable, Equatable {
    public var profileID: String
    public var value: Data

    public init(profileID: String, value: Data) {
        self.profileID = profileID
        self.value = value
    }
}
public protocol AgentSecretsKeychainResetting: Sendable {
    func deleteAllAgentSecretsItemsForDestructiveUserReset() async throws
}

public actor KeychainStore {
    public static let shared = KeychainStore()
    @_spi(Checks) public static let touchIDFlags: SecAccessControlCreateFlags = .biometryCurrentSet

    // Pin the app's existing default Keychain group. Membership of the shared
    // IPC container is not evidence of the app's Keychain entitlement.
    private static let accessGroup = "ZS25A3DDRL.com.studioparkar.agentsecrets"
    private static let hasAppAccess: Bool = {
        guard let task = SecTaskCreateFromSelf(nil),
            SecTaskCopySigningIdentifier(task, nil) as? String == "com.studioparkar.agentsecrets",
            let groups = SecTaskCopyValueForEntitlement(
                task, "keychain-access-groups" as CFString, nil) as? [String]
        else { return false }
        return groups.contains(accessGroup)
    }()

    private let secretService: String
    private let lockService: String
    private let secureFileKeyService: String

    public init(
        secretService: String = AgentSecretsConstants.keychainSecretService,
        lockService: String = AgentSecretsConstants.keychainLockService,
        secureFileKeyService: String = AgentSecretsConstants.keychainSecureFileKeyService
    ) {
        self.secretService = secretService
        self.lockService = lockService
        self.secureFileKeyService = secureFileKeyService
    }

    public func saveSecret(_ secret: Data, forProfileID profileID: String) throws {
        try saveGenericPassword(secret, service: secretService, account: profileID)
    }

    public func saveSecretString(_ secret: String, forProfileID profileID: String) throws {
        guard let data = secret.data(using: .utf8) else { throw KeychainStoreError.invalidData }
        try saveSecret(data, forProfileID: profileID)
    }

    public func loadSecret(forProfileID profileID: String) throws -> Data {
        try loadGenericPassword(service: secretService, account: profileID)
    }

    public func loadSecretString(forProfileID profileID: String) throws -> String {
        let data = try loadSecret(forProfileID: profileID)
        guard let value = String(data: data, encoding: .utf8) else {
            throw KeychainStoreError.invalidData
        }
        return value
    }

    public func updateSecret(_ secret: Data, forProfileID profileID: String) throws {
        try saveGenericPassword(secret, service: secretService, account: profileID)
    }

    public func deleteSecret(forProfileID profileID: String) throws {
        try deleteGenericPassword(service: secretService, account: profileID)
    }

    public func secretExists(forProfileID profileID: String) throws -> Bool {
        try itemExists(service: secretService, account: profileID)
    }

    func createLockItem(_ data: Data, account: String, requiresBiometrics: Bool = false) throws {
        var query = try baseGenericPasswordQuery(service: lockService, account: account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = try makeAccessControl(
            flags: requiresBiometrics ? Self.touchIDFlags : [])
        try throwIfFailed(SecItemAdd(query as CFDictionary, nil))
    }

    func saveLockItem(_ data: Data, account: String) throws {
        try saveGenericPassword(data, service: lockService, account: account)
    }

    func replaceLockItem(_ data: Data, account: String) throws {
        try updateGenericPassword(data, service: lockService, account: account)
    }

    func loadLockItem(account: String) throws -> Data {
        try loadGenericPassword(service: lockService, account: account)
    }

    func authenticateAndLoadLockItem(account: String, prompt: String) async throws -> Data {
        guard try lockItemExists(account: account) else { throw KeychainStoreError.itemNotFound }
        // Keychain alone can report a dismissed prompt as item-not-found.
        // Ask LA directly so only a genuine authentication failure counts.
        let context = LAContext()
        defer { context.invalidate() }
        context.localizedFallbackTitle = ""
        do {
            guard
                try await context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics, localizedReason: prompt)
            else { throw KeychainStoreError.unexpectedStatus(errSecAuthFailed) }
        } catch let error as LAError {
            switch error.code {
            case .userCancel, .userFallback, .systemCancel, .appCancel:
                throw KeychainStoreError.authenticationNotCompleted
            case .authenticationFailed:
                throw KeychainStoreError.unexpectedStatus(errSecAuthFailed)
            case .biometryLockout:
                throw KeychainStoreError.biometryLockedOut
            default:
                throw error
            }
        }
        // Successful LA evaluation is not sufficient: the same context must
        // actually open the current-enrollment token, with no second prompt.
        context.interactionNotAllowed = true
        return try loadGenericPassword(service: lockService, account: account, context: context)
    }

    func lockItemExists(account: String) throws -> Bool {
        try itemExists(service: lockService, account: account)
    }

    private func itemExists(service: String, account: String) throws -> Bool {
        var query = try baseGenericPasswordQuery(service: service, account: account)
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecItemNotFound { return false }
        if status == errSecInteractionNotAllowed { return true }
        try throwIfFailed(status)
        return true
    }

    func deleteLockItem(account: String) throws {
        try deleteGenericPassword(service: lockService, account: account)
    }

    public func saveSecureFileKey(_ key: Data, fileID: String) throws {
        try saveGenericPassword(key, service: secureFileKeyService, account: fileID)
    }

    public func loadSecureFileKey(fileID: String) throws -> Data {
        try loadGenericPassword(service: secureFileKeyService, account: fileID)
    }

    public func updateSecureFileKey(_ key: Data, fileID: String) throws {
        try saveGenericPassword(key, service: secureFileKeyService, account: fileID)
    }

    public func deleteSecureFileKey(fileID: String) throws {
        try deleteGenericPassword(service: secureFileKeyService, account: fileID)
    }

    public func deleteAllAgentSecretsItemsForDestructiveUserReset() throws {
        try deleteAllGenericPasswords(service: secretService)
        try deleteAllGenericPasswords(service: secureFileKeyService)
        try deleteAllGenericPasswords(service: lockService)
    }

    private func saveGenericPassword(_ data: Data, service: String, account: String) throws {
        var query = try baseGenericPasswordQuery(service: service, account: account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessControl as String] = try makeAccessControl(flags: [])
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            try updateGenericPassword(data, service: service, account: account)
            return
        }
        try throwIfFailed(status)
    }

    private func loadGenericPassword(service: String, account: String, context: LAContext? = nil)
        throws -> Data
    {
        var query = try baseGenericPasswordQuery(service: service, account: account)
        if let context { query[kSecUseAuthenticationContext as String] = context }
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { throw KeychainStoreError.itemNotFound }
        try throwIfFailed(status)
        guard let data = item as? Data else { throw KeychainStoreError.invalidData }
        return data
    }

    private func updateGenericPassword(_ data: Data, service: String, account: String) throws {
        let query = try baseGenericPasswordQuery(service: service, account: account)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessControl as String: try makeAccessControl(flags: []),
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound { throw KeychainStoreError.itemNotFound }
        try throwIfFailed(status)
    }

    private func deleteGenericPassword(service: String, account: String) throws {
        let query = try baseGenericPasswordQuery(service: service, account: account)
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecItemNotFound { return }
        try throwIfFailed(status)
    }

    private func deleteAllGenericPasswords(service: String) throws {
        let query = try baseGenericPasswordQuery(service: service)
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecItemNotFound { return }
        try throwIfFailed(status)
    }

    private func baseGenericPasswordQuery(service: String, account: String? = nil) throws
        -> [String: Any]
    {
        guard Self.hasAppAccess else {
            throw KeychainStoreError.unexpectedStatus(errSecMissingEntitlement)
        }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: Self.accessGroup,
            kSecAttrSynchronizable as String: false,
        ]
        if let account {
            guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
            query[kSecAttrAccount as String] = account
        }
        return query
    }

    private func makeAccessControl(flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        let accessibility: CFString
        if flags.contains(.biometryCurrentSet) {
            accessibility = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        } else {
            accessibility = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }

        var error: Unmanaged<CFError>?
        guard
            let accessControl = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                accessibility,
                flags,
                &error
            )
        else {
            if let error { throw error.takeRetainedValue() as Error }
            throw AgentSecretsErrorCode.internalError
        }
        return accessControl
    }

    private func throwIfFailed(_ status: OSStatus) throws {
        guard status == errSecSuccess else {
            if status == errSecDuplicateItem { throw KeychainStoreError.duplicateItem }
            throw KeychainStoreError.unexpectedStatus(status)
        }
    }
}
