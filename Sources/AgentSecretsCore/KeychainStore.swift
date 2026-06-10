import Foundation
import Security
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif

public enum KeychainStoreError: Error, Sendable, Equatable, LocalizedError {
    case itemNotFound
    case duplicateItem
    case authenticationNotCompleted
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
        guard !profileID.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: secretService, account: profileID)
        query[kSecValueData as String] = secret
        query[kSecAttrSynchronizable as String] = kCFBooleanFalse as Any
        query[kSecAttrAccessControl as String] = try makeAccessControl(flags: [])

        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            try updateSecret(secret, forProfileID: profileID)
            return
        }
        try throwIfFailed(status)
    }

    public func saveSecretString(_ secret: String, forProfileID profileID: String) throws {
        guard let data = secret.data(using: .utf8) else { throw KeychainStoreError.invalidData }
        try saveSecret(data, forProfileID: profileID)
    }

    public func loadSecret(forProfileID profileID: String) throws -> Data {
        guard !profileID.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: secretService, account: profileID)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { throw KeychainStoreError.itemNotFound }
        try throwIfFailed(status)
        guard let data = item as? Data else { throw KeychainStoreError.invalidData }
        return data
    }

    public func loadSecretString(forProfileID profileID: String) throws -> String {
        let data = try loadSecret(forProfileID: profileID)
        guard let value = String(data: data, encoding: .utf8) else { throw KeychainStoreError.invalidData }
        return value
    }

    public func updateSecret(_ secret: Data, forProfileID profileID: String) throws {
        guard !profileID.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let query = baseGenericPasswordQuery(service: secretService, account: profileID)
        let attributes: [String: Any] = [
            kSecValueData as String: secret,
            kSecAttrAccessControl as String: try makeAccessControl(flags: [])
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add[kSecValueData as String] = secret
            add[kSecAttrSynchronizable as String] = kCFBooleanFalse as Any
            add[kSecAttrAccessControl as String] = try makeAccessControl(flags: [])
            try throwIfFailed(SecItemAdd(add as CFDictionary, nil))
            return
        }
        try throwIfFailed(status)
    }

    public func deleteSecret(forProfileID profileID: String) throws {
        guard !profileID.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let status = SecItemDelete(baseGenericPasswordQuery(service: secretService, account: profileID) as CFDictionary)
        if status == errSecItemNotFound { return }
        try throwIfFailed(status)
    }

    public func secretExists(forProfileID profileID: String) throws -> Bool {
        guard !profileID.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: secretService, account: profileID)
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        if status == errSecItemNotFound { return false }
        try throwIfFailed(status)
        return true
    }

    public func saveLockItem(_ data: Data, account: String, requiresUserPresence: Bool = false) throws {
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: lockService, account: account)
        query[kSecValueData as String] = data
        query[kSecAttrSynchronizable as String] = kCFBooleanFalse as Any
        query[kSecAttrAccessControl as String] = try makeAccessControl(flags: requiresUserPresence ? [.biometryAny] : [])

        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            try updateLockItem(data, account: account, requiresUserPresence: requiresUserPresence)
            return
        }
        try throwIfFailed(status)
    }

    public func loadLockItem(account: String, prompt: String? = nil) throws -> Data {
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: lockService, account: account)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        #if canImport(LocalAuthentication)
        let authenticationContext: LAContext?
        if let prompt {
            let context = LAContext()
            context.localizedReason = prompt
            query[kSecUseAuthenticationContext as String] = context
            authenticationContext = context
        } else {
            authenticationContext = nil
        }
        _ = authenticationContext
        #else
        if let prompt {
            query[kSecUseOperationPrompt as String] = prompt
        }
        #endif

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            if prompt != nil, (try? lockItemExists(account: account)) == true {
                throw KeychainStoreError.authenticationNotCompleted
            }
            throw KeychainStoreError.itemNotFound
        }
        if status == errSecUserCanceled || status == errSecAuthFailed {
            throw KeychainStoreError.authenticationNotCompleted
        }
        try throwIfFailed(status)
        guard let data = item as? Data else { throw KeychainStoreError.invalidData }
        return data
    }

    public func lockItemExists(account: String) throws -> Bool {
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: lockService, account: account)
        query[kSecReturnAttributes as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        #if canImport(LocalAuthentication)
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context
        #endif

        let status = SecItemCopyMatching(query as CFDictionary, nil)
        switch status {
        case errSecSuccess, errSecInteractionNotAllowed, errSecAuthFailed:
            return true
        case errSecItemNotFound:
            return false
        default:
            try throwIfFailed(status)
            return true
        }
    }

    public func deleteLockItem(account: String) throws {
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let status = SecItemDelete(baseGenericPasswordQuery(service: lockService, account: account) as CFDictionary)
        if status == errSecItemNotFound { return }
        try throwIfFailed(status)
    }

    public func saveSecureFileKey(_ key: Data, fileID: String) throws {
        try saveGenericPassword(key, service: secureFileKeyService, account: fileID)
    }

    public func loadSecureFileKey(fileID: String) throws -> Data {
        try loadGenericPassword(service: secureFileKeyService, account: fileID)
    }

    public func updateSecureFileKey(_ key: Data, fileID: String) throws {
        try updateGenericPassword(key, service: secureFileKeyService, account: fileID)
    }

    public func deleteSecureFileKey(fileID: String) throws {
        try deleteGenericPassword(service: secureFileKeyService, account: fileID)
    }

    public func deleteAllAgentSecretsItemsForDestructiveUserReset() throws {
        try deleteAllGenericPasswords(service: secretService)
        try deleteAllGenericPasswords(service: lockService)
        try deleteAllGenericPasswords(service: secureFileKeyService)
    }

    private func updateLockItem(_ data: Data, account: String, requiresUserPresence: Bool) throws {
        let query = baseGenericPasswordQuery(service: lockService, account: account)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessControl as String: try makeAccessControl(flags: requiresUserPresence ? [.biometryAny] : [])
        ]
        try throwIfFailed(SecItemUpdate(query as CFDictionary, attributes as CFDictionary))
    }

    private func saveGenericPassword(_ data: Data, service: String, account: String) throws {
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: service, account: account)
        query[kSecValueData as String] = data
        query[kSecAttrSynchronizable as String] = kCFBooleanFalse as Any
        query[kSecAttrAccessControl as String] = try makeAccessControl(flags: [])
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            try updateGenericPassword(data, service: service, account: account)
            return
        }
        try throwIfFailed(status)
    }

    private func loadGenericPassword(service: String, account: String) throws -> Data {
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var query = baseGenericPasswordQuery(service: service, account: account)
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
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let query = baseGenericPasswordQuery(service: service, account: account)
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessControl as String: try makeAccessControl(flags: [])
        ]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            try saveGenericPassword(data, service: service, account: account)
            return
        }
        try throwIfFailed(status)
    }

    private func deleteGenericPassword(service: String, account: String) throws {
        guard !account.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let status = SecItemDelete(baseGenericPasswordQuery(service: service, account: account) as CFDictionary)
        if status == errSecItemNotFound { return }
        try throwIfFailed(status)
    }

    private func deleteAllGenericPasswords(service: String) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecItemNotFound { return }
        try throwIfFailed(status)
    }

    private func baseGenericPasswordQuery(service: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any
        ]
    }

    private func makeAccessControl(flags: SecAccessControlCreateFlags) throws -> SecAccessControl {
        let accessibility: CFString
        if flags.contains(.biometryAny) {
            accessibility = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        } else {
            accessibility = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }

        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            accessibility,
            flags,
            &error
        ) else {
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
