import Foundation
import Security

#if canImport(Darwin)
    import Darwin
#endif

public struct ProcessIdentity: Sendable, Equatable {
    public var pid: pid_t
    public var parentPID: pid_t?
    public var uid: uid_t?
    public var executablePath: String?
    public var signingStatus: SigningStatus
    public var bundleIdentifier: String?
    public var teamIdentifier: String?
    public var cdhash: String?
    public var executableSHA256: String?
    public var fingerprintHash: String
    public var displayName: String
    public var persistentRulesAllowed: Bool
    public var reparented: Bool

    public init(
        pid: pid_t, parentPID: pid_t?, uid: uid_t?, executablePath: String?,
        signingStatus: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?,
        cdhash: String?, executableSHA256: String?, fingerprintHash: String, displayName: String,
        persistentRulesAllowed: Bool, reparented: Bool
    ) {
        self.pid = pid
        self.parentPID = parentPID
        self.uid = uid
        self.executablePath = executablePath
        self.signingStatus = signingStatus
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.cdhash = cdhash
        self.executableSHA256 = executableSHA256
        self.fingerprintHash = fingerprintHash
        self.displayName = displayName
        self.persistentRulesAllowed = persistentRulesAllowed
        self.reparented = reparented
    }

    public func agentProfile(now: Date = Date()) -> AgentProfile {
        AgentProfile(
            displayName: displayName,
            executablePath: executablePath ?? "",
            signingStatus: signingStatus,
            bundleIdentifier: bundleIdentifier,
            teamIdentifier: teamIdentifier,
            cdhash: cdhash,
            executableSHA256: executableSHA256,
            fingerprintHash: fingerprintHash,
            firstSeenAt: now,
            lastSeenAt: now
        )
    }
}

public enum AgentIdentityResolver {
    public static func resolveInvokingIdentity(cliPID: pid_t) -> ProcessIdentity {
        let maybeParent = parentPID(of: cliPID)
        guard let parent = maybeParent, parent > 1 else {
            return unknown(cliPID: cliPID, parentPID: maybeParent, reparented: maybeParent == 1)
        }
        guard let uid = uid(of: parent), uid == getuid() else {
            return unknown(cliPID: cliPID, parentPID: parent, reparented: false)
        }
        guard let path = executablePath(pid: parent),
            let signing = signingInfo(pid: parent, executablePath: path)
        else {
            return unknown(cliPID: cliPID, parentPID: parent, reparented: false)
        }
        let normalizedPath = URL(fileURLWithPath: path).standardizedFileURL.path
        let executableSHA =
            signing.status == .unsigned
            ? try? Digest.sha256Hex(fileAt: URL(fileURLWithPath: normalizedPath)) : nil
        let currentParent = parentPID(of: cliPID)
        guard currentParent == parent, Self.uid(of: parent) == uid,
            executablePath(pid: parent) == path,
            (signing.status == .signed && signing.cdhash?.isEmpty == false)
                || (signing.status == .unsigned && executableSHA != nil)
        else {
            return unknown(
                cliPID: cliPID, parentPID: currentParent, reparented: currentParent != parent)
        }
        let displayName =
            URL(fileURLWithPath: normalizedPath).lastPathComponent.isEmpty
            ? "unknown agent" : URL(fileURLWithPath: normalizedPath).lastPathComponent
        let fingerprint = fingerprintHash(
            path: normalizedPath, signing: signing.status,
            bundleIdentifier: signing.bundleIdentifier, teamIdentifier: signing.teamIdentifier,
            cdhash: signing.cdhash, executableSHA: executableSHA)
        return ProcessIdentity(
            pid: parent,
            parentPID: parent,
            uid: uid,
            executablePath: normalizedPath,
            signingStatus: signing.status,
            bundleIdentifier: signing.bundleIdentifier,
            teamIdentifier: signing.teamIdentifier,
            cdhash: signing.cdhash,
            executableSHA256: executableSHA,
            fingerprintHash: fingerprint,
            displayName: displayName,
            persistentRulesAllowed: true,
            reparented: false
        )
    }

    private static func unknown(cliPID: pid_t, parentPID: pid_t?, reparented: Bool)
        -> ProcessIdentity
    {
        let material = "unknown|\(cliPID)|\(parentPID ?? -1)|\(UUID().uuidString)"
        return ProcessIdentity(
            pid: cliPID,
            parentPID: parentPID,
            uid: nil,
            executablePath: nil,
            signingStatus: .unknown,
            bundleIdentifier: nil,
            teamIdentifier: nil,
            cdhash: nil,
            executableSHA256: nil,
            fingerprintHash: Digest.sha256Hex(Data(material.utf8)),
            displayName: "unknown agent",
            persistentRulesAllowed: false,
            reparented: reparented
        )
    }

    private static func fingerprintHash(
        path: String, signing: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?,
        cdhash: String?, executableSHA: String?
    ) -> String {
        let material: String
        if signing == .signed {
            material =
                "signed|\(teamIdentifier ?? "")|\(bundleIdentifier ?? "")|\(cdhash ?? "")|\(path)"
        } else {
            material = "unsigned|\(path)|\(executableSHA ?? "")"
        }
        return Digest.sha256Hex(Data(material.utf8))
    }

    private static func signingInfo(pid: pid_t, executablePath: String) -> (
        status: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?, cdhash: String?
    )? {
        // The live guest, not a potentially replaced file at proc_pidpath, owns the
        // signing identity. Never downgrade a lookup/validation failure to unsigned.
        var guest: SecCode?
        let attributes = [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == errSecSuccess,
            let guest
        else { return nil }
        let status = SecCodeCheckValidity(guest, [], nil)
        if status == errSecCSUnsigned {
            return (.unsigned, bundleIdentifier(forExecutablePath: executablePath), nil, nil)
        }
        guard status == errSecSuccess else { return nil }
        var staticCode: SecStaticCode?
        var info: CFDictionary?
        guard
            SecCodeCopyStaticCode(guest, [], &staticCode) == errSecSuccess, let staticCode,
            SecCodeCopySigningInformation(
                staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
            let dictionary = info as? [String: Any],
            let hash = dictionary[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty
        else { return nil }
        return (
            .signed, dictionary[kSecCodeInfoIdentifier as String] as? String,
            dictionary[kSecCodeInfoTeamIdentifier as String] as? String,
            Digest.hexString(hash)
        )
    }

    private static func bundleIdentifier(forExecutablePath path: String) -> String? {
        var url = URL(fileURLWithPath: path).deletingLastPathComponent()
        for _ in 0..<4 {
            if url.pathExtension == "app", let bundle = Bundle(url: url) {
                return bundle.bundleIdentifier
            }
            let parent = url.deletingLastPathComponent()
            if parent.path == url.path { break }
            url = parent
        }
        return nil
    }

    private static func executablePath(pid: pid_t) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN * 4))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(
            decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func parentPID(of pid: pid_t) -> pid_t? {
        var info = proc_bsdshortinfo()
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            proc_pidinfo(
                pid, PROC_PIDT_SHORTBSDINFO, 0, pointer, Int32(MemoryLayout<proc_bsdshortinfo>.size)
            )
        }
        guard result == Int32(MemoryLayout<proc_bsdshortinfo>.size) else { return nil }
        return pid_t(info.pbsi_ppid)
    }

    private static func uid(of pid: pid_t) -> uid_t? {
        var info = proc_bsdshortinfo()
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            proc_pidinfo(
                pid, PROC_PIDT_SHORTBSDINFO, 0, pointer, Int32(MemoryLayout<proc_bsdshortinfo>.size)
            )
        }
        guard result == Int32(MemoryLayout<proc_bsdshortinfo>.size) else { return nil }
        return info.pbsi_uid
    }

}
