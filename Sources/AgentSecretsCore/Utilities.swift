import CryptoKit
import Foundation
#if canImport(Darwin)
import Darwin
#endif

public enum AgentSecretsConstants {
    public static let protocolVersion = 1
    public static let cliVersion = "0.1.0"
    public static let appName = "SecretStore"
    public static let appGroupID = "YOURTEAMID.com.example.agentsecrets"
    public static let keychainSecretService = "com.agentsecrets.secret"
    public static let keychainLockService = "com.agentsecrets.lock"
    public static let keychainSecureFileKeyService = "com.agentsecrets.secure-file-key"
    public static let requestBodyLimit = 1_048_576
    public static let responseBodyLimit = 2_097_152
    public static let approvalTimeoutSeconds: TimeInterval = 120
    public static let httpTimeoutSeconds: TimeInterval = 30
}

public enum AgentSecretsPaths {
    // Returns the App Group shared container, falling back to the standard path for
    // non-sandboxed processes (e.g. the CLI) that cannot use the containerURL API.
    public static func groupContainerURL() -> URL {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: AgentSecretsConstants.appGroupID)
            ?? FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Group Containers/\(AgentSecretsConstants.appGroupID)", isDirectory: true)
    }

    public static func appSupportDirectory() throws -> URL {
        let base = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
        return base.appendingPathComponent("AgentSecrets", isDirectory: true)
    }

    // The pre-sandbox app support path, used only for one-time data migration.
    public static func legacyAppSupportURL() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/AgentSecrets", isDirectory: true)
    }

    public static func databaseURL() throws -> URL {
        try appSupportDirectory().appendingPathComponent("metadata.sqlite")
    }

    public static func socketURL() throws -> URL {
        groupContainerURL().appendingPathComponent("daemon.sock")
    }

    public static func managedCLIURL() throws -> URL {
        groupContainerURL()
            .appendingPathComponent("bin", isDirectory: true)
            .appendingPathComponent("agent-secrets")
    }

    public static func secureFilesDirectory() throws -> URL {
        try appSupportDirectory().appendingPathComponent("SecureFiles", isDirectory: true)
    }

    public static func defaultUserCLIURL() -> URL {
        // homeDirectoryForCurrentUser returns the sandbox container home in a sandboxed
        // app, not the real ~/. Read the passwd database instead — it is not affected by
        // the sandbox and always reflects the real home directory.
        let realHome: URL
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir {
            realHome = URL(fileURLWithPath: String(cString: dir), isDirectory: true)
        } else {
            realHome = FileManager.default.homeDirectoryForCurrentUser
        }
        return realHome.appendingPathComponent(".local/bin/agent-secrets")
    }

    public static func ensureAppSupport() throws {
        let support = try appSupportDirectory()
        try FileManager.default.createDirectory(at: support, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
        let secureFiles = try secureFilesDirectory()
        try FileManager.default.createDirectory(at: secureFiles, withIntermediateDirectories: true)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: secureFiles.path)
        let groupBin = groupContainerURL().appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: groupBin, withIntermediateDirectories: true)
    }
}

public struct DestructiveDataResetResult: Sendable, Equatable {
    public var removedAppSupportDirectory: Bool
    public var removedUserShim: Bool
    public var removedSocket: Bool

    public init(removedAppSupportDirectory: Bool, removedUserShim: Bool, removedSocket: Bool) {
        self.removedAppSupportDirectory = removedAppSupportDirectory
        self.removedUserShim = removedUserShim
        self.removedSocket = removedSocket
    }
}

public enum DestructiveDataReset {
    public static func removeLocalFiles(
        appSupportURL: URL? = nil,
        managedCLIURL: URL? = nil,
        userShimURL: URL? = nil,
        socketURL: URL? = nil,
        fileManager: FileManager = .default
    ) throws -> DestructiveDataResetResult {
        let supportURL = try appSupportURL ?? AgentSecretsPaths.appSupportDirectory()
        let managedURL = try managedCLIURL ?? AgentSecretsPaths.managedCLIURL()
        let shimURL = userShimURL ?? AgentSecretsPaths.defaultUserCLIURL()
        let socket = try socketURL ?? AgentSecretsPaths.socketURL()

        let removedShim = try removeUserShimIfOwned(shimURL, managedCLIURL: managedURL, fileManager: fileManager)
        let removedSocket = try removeItemIfPresent(socket, fileManager: fileManager)
        let removedSupport = try removeItemIfPresent(supportURL, fileManager: fileManager)

        return DestructiveDataResetResult(
            removedAppSupportDirectory: removedSupport,
            removedUserShim: removedShim,
            removedSocket: removedSocket
        )
    }

    private static func removeUserShimIfOwned(_ shimURL: URL, managedCLIURL: URL, fileManager: FileManager) throws -> Bool {
        guard fileManager.fileExists(atPath: shimURL.path) || isSymbolicLink(shimURL) else {
            return false
        }
        let values = try shimURL.resourceValues(forKeys: [.isSymbolicLinkKey])
        guard values.isSymbolicLink == true else {
            return false
        }
        let destination = try fileManager.destinationOfSymbolicLink(atPath: shimURL.path)
        let resolved = URL(fileURLWithPath: destination, relativeTo: shimURL.deletingLastPathComponent()).standardizedFileURL
        guard resolved.path == managedCLIURL.standardizedFileURL.path else {
            return false
        }
        try fileManager.removeItem(at: shimURL)
        return true
    }

    private static func removeItemIfPresent(_ url: URL, fileManager: FileManager) throws -> Bool {
        guard fileManager.fileExists(atPath: url.path) || isSymbolicLink(url) else {
            return false
        }
        try fileManager.removeItem(at: url)
        return true
    }

    private static func isSymbolicLink(_ url: URL) -> Bool {
        (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true
    }
}

public enum IDGenerator {
    public static func make(_ prefix: String) -> String {
        let raw = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        return "\(prefix)_\(String(raw.prefix(16)))"
    }
}

public enum DateCoding {
    public static func string(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.string(from: date)
    }

    public static func date(_ string: String?) -> Date? {
        guard let string else { return nil }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return formatter.date(from: string) ?? ISO8601DateFormatter().date(from: string)
    }
}

public enum Digest {
    private static let hexTable = Array("0123456789abcdef".utf8)

    public static func hexString<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 {
        var output = [UInt8]()
        output.reserveCapacity(bytes.underestimatedCount * 2)
        for byte in bytes {
            output.append(hexTable[Int(byte >> 4)])
            output.append(hexTable[Int(byte & 0x0F)])
        }
        return String(decoding: output, as: UTF8.self)
    }

    public static func sha256Hex(_ data: Data) -> String {
        hexString(SHA256.hash(data: data))
    }

    public static func sha256Hex(fileAt url: URL) throws -> String {
        try sha256Hex(Data(contentsOf: url))
    }
}

public enum PurposeNormalizer {
    private static let bidiScalars = Set<UInt32>([
        0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069
    ])

    public static func normalize(_ purpose: String) throws -> String {
        let normalized = purpose.precomposedStringWithCompatibilityMapping.unicodeScalars.reduce(into: String.UnicodeScalarView()) { output, scalar in
            let value = scalar.value
            if value <= 0x1F || (0x7F...0x9F).contains(value) {
                if scalar == "\t" || scalar == "\n" || scalar == "\r" {
                    output.append(" ")
                }
                return
            }
            if bidiScalars.contains(value) { return }
            output.append(scalar)
        }
        let collapsed = String(normalized).split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        let trimmed = collapsed.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let capped = String(trimmed.unicodeScalars.prefix(300))
        guard !capped.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        return capped
    }
}

public enum HTTPValidation {
    private static let forbiddenHeaders: Set<String> = [
        "authorization", "cookie", "proxy-authorization", "x-api-key", "x-auth-token", "host",
        "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer"
    ]

    public static func isForbiddenHeader(_ name: String, customAuthHeader: String?) -> Bool {
        let normalized = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if forbiddenHeaders.contains(normalized) { return true }
        if let customAuthHeader, normalized == customAuthHeader.lowercased() { return true }
        return false
    }

    public static func validateHeaderName(_ name: String) -> Bool {
        guard !name.isEmpty else { return false }
        for scalar in name.unicodeScalars {
            let v = scalar.value
            let allowed = (v >= 0x21 && v <= 0x7E) && !"()<>@,;:\\\"/[]?={} \t".unicodeScalars.contains(scalar)
            if !allowed { return false }
        }
        return true
    }

    public static func validateAgentHeaders(_ headers: [String: String], customAuthHeader: String?) throws {
        for (name, _) in headers {
            guard validateHeaderName(name) else { throw AgentSecretsErrorCode.invalidRequest }
            if isForbiddenHeader(name, customAuthHeader: customAuthHeader) {
                throw AgentSecretsErrorCode.unsafeHeader
            }
        }
    }

    public static func resolvedURL(baseURL: String, path: String) throws -> URL {
        guard path.hasPrefix("/"), !path.hasPrefix("//") else { throw AgentSecretsErrorCode.invalidURL }
        guard var components = URLComponents(string: baseURL), components.scheme?.lowercased() == "https", components.host != nil else {
            throw AgentSecretsErrorCode.invalidURL
        }
        guard !path.contains("#") else { throw AgentSecretsErrorCode.invalidURL }
        let split = path.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        components.path = String(split.first ?? "/")
        components.percentEncodedQuery = split.count == 2 ? String(split[1]) : nil
        components.fragment = nil
        components.user = nil
        components.password = nil
        guard let url = components.url, url.scheme?.lowercased() == "https", url.host?.lowercased() == components.host?.lowercased() else {
            throw AgentSecretsErrorCode.invalidURL
        }
        return url
    }

    public static func responseIsTextual(headers: [String: String], data: Data) -> Bool {
        if String(data: data, encoding: .utf8) == nil { return false }
        guard let contentType = headers.first(where: { $0.key.lowercased() == "content-type" })?.value.lowercased() else {
            return true
        }
        let mediaType = contentType.split(separator: ";", maxSplits: 1).first.map(String.init)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? contentType
        return mediaType == "application/json" || mediaType.hasSuffix("+json") || mediaType.hasPrefix("text/")
    }
}

public struct PBKDF2 {
    public static func deriveSHA256(password: Data, salt: Data, iterations: Int, keyLength: Int) -> Data {
        precondition(iterations > 0)
        precondition(keyLength > 0)
        let hashLength = 32
        let blockCount = Int(ceil(Double(keyLength) / Double(hashLength)))
        var derived = Data()
        for blockIndex in 1...blockCount {
            var saltBlock = Data(salt)
            var be = UInt32(blockIndex).bigEndian
            withUnsafeBytes(of: &be) { saltBlock.append(contentsOf: $0) }
            var u = Data(HMAC<SHA256>.authenticationCode(for: saltBlock, using: SymmetricKey(data: password)))
            var t = u
            if iterations > 1 {
                for _ in 2...iterations {
                    u = Data(HMAC<SHA256>.authenticationCode(for: u, using: SymmetricKey(data: password)))
                    for i in 0..<hashLength { t[i] ^= u[i] }
                }
            }
            derived.append(t)
        }
        return derived.prefix(keyLength)
    }
}

extension Data {
    public mutating func zeroize() {
        guard !isEmpty else { return }
        withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            #if canImport(Darwin)
            memset_s(base, raw.count, 0, raw.count)
            #else
            memset(base, 0, raw.count)
            #endif
        }
    }
}
