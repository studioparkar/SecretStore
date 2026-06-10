import Foundation
import Security

public struct CLISignatureMetadata: Sendable, Equatable {
    public let bundleIdentifier: String
    public let teamIdentifier: String
    public let designatedRequirement: String

    public init(bundleIdentifier: String, teamIdentifier: String, designatedRequirement: String) {
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.designatedRequirement = designatedRequirement
    }
}

public enum CLISignatureMetadataResolver {
    public static func infoDictionaryMetadata(_ info: [String: Any]) -> CLISignatureMetadata? {
        guard let bundleIdentifier = normalized(info["AgentSecretsCLIBundleIdentifier"] as? String),
              let teamIdentifier = normalized(info["AgentSecretsCLITeamIdentifier"] as? String),
              let designatedRequirement = normalized(info["AgentSecretsCLIDesignatedRequirement"] as? String) else {
            return nil
        }
        return CLISignatureMetadata(
            bundleIdentifier: bundleIdentifier,
            teamIdentifier: teamIdentifier,
            designatedRequirement: designatedRequirement
        )
    }

    public static func signedExecutableMetadata(at executablePath: String) -> CLISignatureMetadata? {
        let url = URL(fileURLWithPath: executablePath) as CFURL
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url, SecCSFlags(), &staticCode) == errSecSuccess,
              let staticCode,
              SecStaticCodeCheckValidity(staticCode, SecCSFlags(), nil) == errSecSuccess else {
            return nil
        }

        var signingInfo: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &signingInfo) == errSecSuccess,
              let dictionary = signingInfo as? [String: Any],
              let bundleIdentifier = normalized(dictionary[kSecCodeInfoIdentifier as String] as? String),
              let teamIdentifier = normalized(dictionary[kSecCodeInfoTeamIdentifier as String] as? String) else {
            return nil
        }

        var requirement: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(staticCode, SecCSFlags(), &requirement) == errSecSuccess,
              let requirement else {
            return nil
        }

        var requirementString: CFString?
        guard SecRequirementCopyString(requirement, SecCSFlags(), &requirementString) == errSecSuccess,
              let designatedRequirement = normalized(requirementString as String?) else {
            return nil
        }

        return CLISignatureMetadata(
            bundleIdentifier: bundleIdentifier,
            teamIdentifier: teamIdentifier,
            designatedRequirement: designatedRequirement
        )
    }

    private static func normalized(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
