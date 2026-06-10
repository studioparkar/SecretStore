import Foundation

public enum CLIInstallError: Error, Sendable, Equatable, CustomStringConvertible {
    case bundledCLIMissing(URL)
    case targetOccupied(URL)
    case managedBinaryUnusable(URL)

    public var description: String {
        switch self {
        case .bundledCLIMissing(let url): "Bundled CLI was not found at \(url.path)."
        case .targetOccupied(let url): "CLI target is occupied by a non-SecretStore file at \(url.path)."
        case .managedBinaryUnusable(let url): "Managed CLI is not executable at \(url.path)."
        }
    }
}

public struct CLIInstallResult: Sendable, Equatable {
    public var managedURL: URL
    public var shimURL: URL
    public var installedManagedBinary: Bool
    public var installedShim: Bool
    public var message: String

    public init(managedURL: URL, shimURL: URL, installedManagedBinary: Bool, installedShim: Bool, message: String) {
        self.managedURL = managedURL
        self.shimURL = shimURL
        self.installedManagedBinary = installedManagedBinary
        self.installedShim = installedShim
        self.message = message
    }
}

public struct CLIInstaller {
    private let fileManager: FileManager
    private let managedURL: URL
    private let shimURL: URL

    public init(fileManager: FileManager = .default, managedURL: URL? = nil, shimURL: URL? = nil) throws {
        self.fileManager = fileManager
        self.managedURL = try managedURL ?? AgentSecretsPaths.managedCLIURL()
        self.shimURL = shimURL ?? AgentSecretsPaths.defaultUserCLIURL()
    }

    public func installBundledCLI(from bundledURL: URL) throws -> CLIInstallResult {
        guard fileManager.fileExists(atPath: bundledURL.path) else { throw CLIInstallError.bundledCLIMissing(bundledURL) }
        let managedDirectory = managedURL.deletingLastPathComponent()
        let shimDirectory = shimURL.deletingLastPathComponent()
        try fileManager.createDirectory(at: managedDirectory, withIntermediateDirectories: true)
        try fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: managedDirectory.path)

        let sourceHash = try Digest.sha256Hex(fileAt: bundledURL)
        var installedManaged = false
        if fileManager.fileExists(atPath: managedURL.path) {
            let currentHash = try Digest.sha256Hex(fileAt: managedURL)
            if currentHash != sourceHash {
                try fileManager.removeItem(at: managedURL)
                try fileManager.copyItem(at: bundledURL, to: managedURL)
                installedManaged = true
            }
        } else {
            try fileManager.copyItem(at: bundledURL, to: managedURL)
            installedManaged = true
        }
        try fileManager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: managedURL.path)
        guard fileManager.isExecutableFile(atPath: managedURL.path) else { throw CLIInstallError.managedBinaryUnusable(managedURL) }

        // Shim creation writes outside the sandbox container. Catch permission denials
        // and surface the manual command rather than failing the whole install.
        var installedShim = false
        var shimNote: String? = nil
        do {
            try fileManager.createDirectory(at: shimDirectory, withIntermediateDirectories: true)
            if fileManager.fileExists(atPath: shimURL.path) || isDanglingSymlink(shimURL) {
                let values = try shimURL.resourceValues(forKeys: [.isSymbolicLinkKey])
                if values.isSymbolicLink == true {
                    let destination = try fileManager.destinationOfSymbolicLink(atPath: shimURL.path)
                    let resolved = URL(fileURLWithPath: destination, relativeTo: shimURL.deletingLastPathComponent()).standardizedFileURL
                    if resolved.path != managedURL.standardizedFileURL.path {
                        try fileManager.removeItem(at: shimURL)
                        try fileManager.createSymbolicLink(at: shimURL, withDestinationURL: managedURL)
                        installedShim = true
                    }
                } else {
                    let targetHash = try Digest.sha256Hex(fileAt: shimURL)
                    guard targetHash == sourceHash else { throw CLIInstallError.targetOccupied(shimURL) }
                }
            } else {
                try fileManager.createSymbolicLink(at: shimURL, withDestinationURL: managedURL)
                installedShim = true
            }
        } catch let cliError as CLIInstallError {
            throw cliError
        } catch {
            shimNote = "Run once to link the CLI: ln -sf '\(managedURL.path)' '\(shimURL.path)'"
        }

        let message = shimNote ?? "Installed agent-secrets at \(shimURL.path). Add \(shimDirectory.path) to PATH if needed."
        return CLIInstallResult(
            managedURL: managedURL,
            shimURL: shimURL,
            installedManagedBinary: installedManaged,
            installedShim: installedShim,
            message: message
        )
    }

    private func isDanglingSymlink(_ url: URL) -> Bool {
        (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == true
    }
}
