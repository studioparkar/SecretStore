import Foundation
import Security

public struct CLISignatureMetadata: Sendable, Equatable {
    public let bundleIdentifier: String
    public let teamIdentifier: String
    public let designatedRequirement: String
    public let cdHashes: Set<Data>
    public let hardenedRuntime: Bool
    public let buildID: String

    @_spi(Checks) public init(
        bundleIdentifier: String, teamIdentifier: String, designatedRequirement: String,
        cdHashes: Set<Data>, hardenedRuntime: Bool, buildID: String
    ) {
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.designatedRequirement = designatedRequirement
        self.cdHashes = cdHashes
        self.hardenedRuntime = hardenedRuntime
        self.buildID = buildID
    }

    var isOfficial: Bool {
        bundleIdentifier == "com.agentsecrets.cli" && teamIdentifier == "ZS25A3DDRL"
            && hardenedRuntime && !designatedRequirement.isEmpty && !buildID.isEmpty
            && !cdHashes.isEmpty && cdHashes.allSatisfy { !$0.isEmpty }
    }
}

public enum CLISignatureMetadataResolver {
    // SwiftPM tools have no embedded Info.plist. Use the running image's code directory
    // instead of a shared "development" build marker, without hashing a mutable path.
    public static func runningBuildID() -> String? {
        var code: SecCode?
        var image: SecStaticCode?
        var info: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
            SecCodeCopyStaticCode(code, [], &image) == errSecSuccess, let image,
            SecCodeCopySigningInformation(image, [], &info) == errSecSuccess,
            let dictionary = info as? [String: Any],
            let hash = dictionary[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty
        else { return nil }
        return Digest.hexString(hash)
    }

    public static func embeddedMetadata(at url: URL) -> CLISignatureMetadata? {
        guard url.resolvingSymlinksInPath().path == url.path,
            FileManager.default.isExecutableFile(atPath: url.path),
            let metadata = signedExecutableMetadata(at: url.path)
        else { return nil }
        #if APP_STORE
            guard
                url
                    == Bundle.main.bundleURL.appending(
                        path: "Contents/MacOS/agent-secrets", directoryHint: .notDirectory),
                metadata.buildID == Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion")
                    as? String
            else { return nil }
        #elseif !DEBUG
            // The standalone package seals its embedded helper as a resource. A valid
            // signature on a different release is not proof that it shipped with this app.
            let resource = "Resources/bin/agent-secrets"
            var running: SecCode?
            var application: SecStaticCode?
            guard
                url.path
                    == Bundle.main.bundleURL.appendingPathComponent("Contents/\(resource)").path,
                SecCodeCopySelf([], &running) == errSecSuccess, let running,
                SecCodeCopyStaticCode(running, [], &application) == errSecSuccess, let application,
                let bytes = try? Data(contentsOf: url, options: .mappedIfSafe),
                SecCodeValidateFileResource(application, resource as CFString, bytes as CFData, [])
                    == errSecSuccess
            else { return nil }
        #endif
        return metadata
    }

    public static func signedExecutableMetadata(at executablePath: String) -> CLISignatureMetadata?
    {
        let url = URL(fileURLWithPath: executablePath) as CFURL
        var staticCode: SecStaticCode?
        var official: SecRequirement?
        #if APP_STORE
            // Store distribution may replace the leaf certificate. Check the signed Team ID below.
            let requirementText = #"identifier "com.agentsecrets.cli" and anchor apple generic"#
        #else
            let requirementText =
                #"identifier "com.agentsecrets.cli" and anchor apple generic and certificate leaf[subject.OU] = "ZS25A3DDRL""#
        #endif
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)
        guard
            SecRequirementCreateWithString(requirementText as CFString, [], &official)
                == errSecSuccess,
            let official,
            SecStaticCodeCreateWithPath(url, [], &staticCode) == errSecSuccess, let staticCode,
            SecStaticCodeCheckValidity(staticCode, flags, official) == errSecSuccess,
            let primary = metadata(for: staticCode)
        else { return nil }

        // kSecCodeInfoCdHashes lists algorithms, not slices. Pin both native and
        // translated clients of a universal distribution to their actual code directories.
        var hashes = primary.cdHashes
        for architecture in ["arm64", "x86_64"] {
            let attributes = [kSecCodeAttributeArchitecture: architecture] as CFDictionary
            var slice: SecStaticCode?
            guard
                SecStaticCodeCreateWithPathAndAttributes(url, [], attributes, &slice)
                    == errSecSuccess,
                let slice
            else { continue }
            guard let other = metadata(for: slice),
                other.designatedRequirement == primary.designatedRequirement
            else { return nil }
            hashes.formUnion(other.cdHashes)
        }
        return CLISignatureMetadata(
            bundleIdentifier: primary.bundleIdentifier, teamIdentifier: primary.teamIdentifier,
            designatedRequirement: primary.designatedRequirement, cdHashes: hashes,
            hardenedRuntime: primary.hardenedRuntime, buildID: primary.buildID)
    }

    private static func metadata(for staticCode: SecStaticCode) -> CLISignatureMetadata? {
        var signingInfo: CFDictionary?
        guard
            SecCodeCopySigningInformation(
                staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &signingInfo)
                == errSecSuccess,
            let dictionary = signingInfo as? [String: Any],
            let bundleIdentifier = dictionary[kSecCodeInfoIdentifier as String] as? String,
            let teamIdentifier = dictionary[kSecCodeInfoTeamIdentifier as String] as? String,
            let flags = dictionary[kSecCodeInfoFlags as String] as? NSNumber,
            let hash = dictionary[kSecCodeInfoUnique as String] as? Data
        else { return nil }

        var requirement: SecRequirement?
        guard
            SecCodeCopyDesignatedRequirement(staticCode, SecCSFlags(), &requirement)
                == errSecSuccess,
            let requirement,
            SecStaticCodeCheckValidity(staticCode, [], requirement) == errSecSuccess
        else {
            return nil
        }

        var requirementString: CFString?
        guard
            SecRequirementCopyString(requirement, SecCSFlags(), &requirementString)
                == errSecSuccess,
            let designatedRequirement = requirementString as String?
        else {
            return nil
        }

        let plist = dictionary[kSecCodeInfoPList as String] as? [String: Any]
        let metadata = CLISignatureMetadata(
            bundleIdentifier: bundleIdentifier, teamIdentifier: teamIdentifier,
            designatedRequirement: designatedRequirement, cdHashes: [hash],
            hardenedRuntime: flags.uint32Value & 0x10000 != 0,  // kSecCodeSignatureRuntime
            buildID: plist?["CFBundleVersion"] as? String ?? Digest.hexString(hash))
        return metadata.isOfficial ? metadata : nil
    }
}
