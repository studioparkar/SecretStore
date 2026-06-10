import Foundation

public enum AgentSkillInstallTarget: Sendable, Equatable {
    case claude
    case codex
    case custom(URL)

    public var displayName: String {
        switch self {
        case .claude: "Claude"
        case .codex: "Codex"
        case .custom: "Custom"
        }
    }

    public var rootDirectory: URL {
        switch self {
        case .claude:
            Self.defaultClaudeSkillsDirectory()
        case .codex:
            Self.defaultCodexSkillsDirectory()
        case .custom(let url):
            url
        }
    }

    public static func defaultClaudeSkillsDirectory() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".claude", isDirectory: true)
            .appendingPathComponent("skills", isDirectory: true)
    }

    public static func defaultCodexSkillsDirectory() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".codex", isDirectory: true)
            .appendingPathComponent("skills", isDirectory: true)
    }
}

public enum AgentSkillInstallError: Error, Sendable, Equatable, CustomStringConvertible {
    case bundledSkillMissing(URL)
    case targetDirectoryOccupied(URL)
    case targetSkillFileOccupiedByDirectory(URL)

    public var description: String {
        switch self {
        case .bundledSkillMissing(let url):
            "Bundled SecretStore skill was not found at \(url.path)."
        case .targetDirectoryOccupied(let url):
            "Skill target directory is occupied by a file at \(url.path)."
        case .targetSkillFileOccupiedByDirectory(let url):
            "Skill target is occupied by a directory at \(url.path)."
        }
    }
}

public struct AgentSkillInstallResult: Sendable, Equatable {
    public var target: AgentSkillInstallTarget
    public var installedURL: URL
    public var installedOrUpdated: Bool
    public var message: String

    public init(target: AgentSkillInstallTarget, installedURL: URL, installedOrUpdated: Bool, message: String) {
        self.target = target
        self.installedURL = installedURL
        self.installedOrUpdated = installedOrUpdated
        self.message = message
    }
}

public struct AgentSkillInstaller {
    private let fileManager: FileManager

    public init(fileManager: FileManager = .default) {
        self.fileManager = fileManager
    }

    public func installBundledSkill(from bundledSkillURL: URL, to target: AgentSkillInstallTarget) throws -> AgentSkillInstallResult {
        guard fileManager.fileExists(atPath: bundledSkillURL.path) else {
            throw AgentSkillInstallError.bundledSkillMissing(bundledSkillURL)
        }

        let skillDirectory = normalizedSkillDirectory(for: target)
        let skillURL = skillDirectory.appendingPathComponent("SKILL.md", isDirectory: false)
        let parentDirectory = skillDirectory.deletingLastPathComponent()

        try ensureDirectory(parentDirectory)
        if fileManager.fileExists(atPath: skillDirectory.path) {
            guard isDirectory(skillDirectory) else {
                throw AgentSkillInstallError.targetDirectoryOccupied(skillDirectory)
            }
        } else {
            try fileManager.createDirectory(at: skillDirectory, withIntermediateDirectories: true)
        }

        if fileManager.fileExists(atPath: skillURL.path), isDirectory(skillURL) {
            throw AgentSkillInstallError.targetSkillFileOccupiedByDirectory(skillURL)
        }

        let sourceData = try Data(contentsOf: bundledSkillURL)
        let currentData = try? Data(contentsOf: skillURL)
        let changed = currentData != sourceData
        if changed {
            try sourceData.write(to: skillURL, options: .atomic)
        }
        try fileManager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: skillDirectory.path)
        try fileManager.setAttributes([.posixPermissions: 0o644], ofItemAtPath: skillURL.path)

        return AgentSkillInstallResult(
            target: target,
            installedURL: skillURL,
            installedOrUpdated: changed,
            message: "Installed SecretStore skill for \(target.displayName) at \(skillURL.path)."
        )
    }

    private func normalizedSkillDirectory(for target: AgentSkillInstallTarget) -> URL {
        let root = target.rootDirectory.standardizedFileURL
        if root.lastPathComponent == "agent-secrets" {
            return root
        }
        return root.appendingPathComponent("agent-secrets", isDirectory: true)
    }

    private func ensureDirectory(_ url: URL) throws {
        if fileManager.fileExists(atPath: url.path) {
            guard isDirectory(url) else {
                throw AgentSkillInstallError.targetDirectoryOccupied(url)
            }
        } else {
            try fileManager.createDirectory(at: url, withIntermediateDirectories: true)
        }
        try fileManager.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    private func isDirectory(_ url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        guard fileManager.fileExists(atPath: url.path, isDirectory: &isDirectory) else {
            return false
        }
        return isDirectory.boolValue
    }
}
