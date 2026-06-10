import CryptoKit
import Foundation

public actor SecureFileVault {
    public static let shared: SecureFileVault = {
        do {
            return try SecureFileVault(metadata: .shared)
        } catch {
            fatalError("SecureFileVault failed to initialize: \(error)\n\nCheck that ~/Library/Application Support/ is writable and has sufficient disk space.")
        }
    }()

    private let metadata: MetadataStore
    private let keychain: KeychainStore
    private let fileManager: FileManager

    public init(metadata: MetadataStore, keychain: KeychainStore = .shared, fileManager: FileManager = .default) throws {
        self.metadata = metadata
        self.keychain = keychain
        self.fileManager = fileManager
        try AgentSecretsPaths.ensureAppSupport()
    }

    public func listFiles(includeDeleted: Bool = false) async throws -> [SecureFileRecord] {
        try await metadata.listSecureFiles(includeDeleted: includeDeleted)
    }

    public func resolveFile(_ idOrName: String) async throws -> SecureFileRecord {
        let files = try await metadata.listSecureFiles(includeDeleted: false)
        if let exactID = files.first(where: { $0.id == idOrName && $0.status != .deleted }) {
            return exactID
        }
        let matchingNames = files.filter { $0.displayName == idOrName && $0.status != .deleted }
        if matchingNames.isEmpty { throw AgentSecretsErrorCode.unknownSecureFile }
        if matchingNames.count > 1 { throw AgentSecretsErrorCode.ambiguousSecureFile }
        return matchingNames[0]
    }

    public func loadSecretBytes(fileID: String) async throws -> Data {
        guard let file = try await metadata.secureFile(id: fileID), file.status != .deleted else {
            throw AgentSecretsErrorCode.unknownSecureFile
        }
        guard file.status != .disabled else { throw AgentSecretsErrorCode.secureFileDisabled }
        let plaintext = try await loadStoredMaterial(fileID: file.id, encryptedBlobPath: file.encryptedBlobPath)
        try await metadata.markSecureFileUsed(id: fileID, at: .now)
        return plaintext
    }

    public func validatedSourcePlaintext(from sourceURL: URL) async throws -> Data {
        try validatedPlaintext(from: sourceURL)
    }

    public func createMaterial(fileID: String, encryptedBlobPath: String, plaintext: Data) async throws {
        let blobURL = try blobURL(forRelativePath: encryptedBlobPath)
        let encryptionKey = SymmetricKey(size: .bits256)
        let ciphertext = try encrypt(plaintext, using: encryptionKey)
        let keyData = Data(encryptionKey.withUnsafeBytes { Data($0) })

        do {
            try ciphertext.write(to: blobURL, options: .atomic)
            try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: blobURL.path)
            try await keychain.saveSecureFileKey(keyData, fileID: fileID)
        } catch {
            try? fileManager.removeItem(at: blobURL)
            try? await keychain.deleteSecureFileKey(fileID: fileID)
            throw error
        }
    }

    public func updateMaterial(fileID: String, encryptedBlobPath: String, plaintext: Data) async throws {
        let blobURL = try blobURL(forRelativePath: encryptedBlobPath)
        let encryptionKey = SymmetricKey(size: .bits256)
        let ciphertext = try encrypt(plaintext, using: encryptionKey)
        let keyData = Data(encryptionKey.withUnsafeBytes { Data($0) })

        try ciphertext.write(to: blobURL, options: .atomic)
        try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: blobURL.path)
        try await keychain.updateSecureFileKey(keyData, fileID: fileID)
    }

    public func snapshotMaterial(fileID: String, encryptedBlobPath: String) async throws -> SecureFileStoredMaterialSnapshot {
        let ciphertext = try Data(contentsOf: blobURL(forRelativePath: encryptedBlobPath))
        let keyData = try await keychain.loadSecureFileKey(fileID: fileID)
        return SecureFileStoredMaterialSnapshot(ciphertext: ciphertext, keyData: keyData)
    }

    public func restoreMaterial(fileID: String, encryptedBlobPath: String, snapshot: SecureFileStoredMaterialSnapshot) async throws {
        let blobURL = try blobURL(forRelativePath: encryptedBlobPath)
        try snapshot.ciphertext.write(to: blobURL, options: .atomic)
        try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: blobURL.path)
        do {
            try await keychain.updateSecureFileKey(snapshot.keyData, fileID: fileID)
        } catch let error as KeychainStoreError where error == .itemNotFound {
            try await keychain.saveSecureFileKey(snapshot.keyData, fileID: fileID)
        }
    }

    public func removeMaterial(fileID: String, encryptedBlobPath: String) async throws {
        let blobURL = try blobURL(forRelativePath: encryptedBlobPath)
        try? fileManager.removeItem(at: blobURL)
        try? await keychain.deleteSecureFileKey(fileID: fileID)
    }

    public func loadStoredMaterial(fileID: String, encryptedBlobPath: String) async throws -> Data {
        let keyData = try await keychain.loadSecureFileKey(fileID: fileID)
        let key = SymmetricKey(data: keyData)
        let ciphertext = try Data(contentsOf: blobURL(forRelativePath: encryptedBlobPath))
        return try decrypt(ciphertext, using: key)
    }

    private func validatedPlaintext(from sourceURL: URL) throws -> Data {
        let values = try sourceURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey, .isSymbolicLinkKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw AgentSecretsErrorCode.invalidRequest
        }
        if let fileSize = values.fileSize, fileSize > AgentSecretsConstants.requestBodyLimit {
            throw AgentSecretsErrorCode.requestTooLarge
        }
        let data = try Data(contentsOf: sourceURL, options: [.mappedIfSafe])
        guard data.count <= AgentSecretsConstants.requestBodyLimit else { throw AgentSecretsErrorCode.requestTooLarge }
        return data
    }

    private func encrypt(_ plaintext: Data, using key: SymmetricKey) throws -> Data {
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else { throw AgentSecretsErrorCode.internalError }
        return combined
    }

    private func decrypt(_ ciphertext: Data, using key: SymmetricKey) throws -> Data {
        let sealed = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(sealed, using: key)
    }

    private func blobURL(forRelativePath relativePath: String) throws -> URL {
        try AgentSecretsPaths.secureFilesDirectory().appendingPathComponent(relativePath)
    }
}
