import CryptoKit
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

    public init(pid: pid_t, parentPID: pid_t?, uid: uid_t?, executablePath: String?, signingStatus: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?, cdhash: String?, executableSHA256: String?, fingerprintHash: String, displayName: String, persistentRulesAllowed: Bool, reparented: Bool) {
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
        return resolveProcess(pid: parent, cliPID: cliPID, parentPID: parent, uid: uid, persistentRulesAllowedIfResolved: true, reparented: false)
    }

    public static func resolveProcess(pid: pid_t) -> ProcessIdentity {
        resolveProcess(pid: pid, cliPID: pid, parentPID: parentPID(of: pid), uid: uid(of: pid), persistentRulesAllowedIfResolved: true, reparented: false)
    }

    private static func resolveProcess(pid: pid_t, cliPID: pid_t, parentPID: pid_t?, uid: uid_t?, persistentRulesAllowedIfResolved: Bool, reparented: Bool) -> ProcessIdentity {
        guard let path = executablePath(pid: pid) else {
            return unknown(cliPID: cliPID, parentPID: parentPID, reparented: reparented)
        }
        let normalizedPath = URL(fileURLWithPath: path).standardizedFileURL.path
        let signing = signingInfo(executablePath: normalizedPath)
        let executableSHA = try? Digest.sha256Hex(fileAt: URL(fileURLWithPath: normalizedPath))
        let displayName = URL(fileURLWithPath: normalizedPath).lastPathComponent.isEmpty ? "unknown agent" : URL(fileURLWithPath: normalizedPath).lastPathComponent
        let fingerprint = fingerprintHash(path: normalizedPath, signing: signing.status, bundleIdentifier: signing.bundleIdentifier, teamIdentifier: signing.teamIdentifier, cdhash: signing.cdhash, executableSHA: executableSHA)
        let persistent = persistentRulesAllowedIfResolved && !reparented && signing.status != .unknown
        return ProcessIdentity(
            pid: pid,
            parentPID: parentPID,
            uid: uid,
            executablePath: normalizedPath,
            signingStatus: signing.status,
            bundleIdentifier: signing.bundleIdentifier,
            teamIdentifier: signing.teamIdentifier,
            cdhash: signing.cdhash,
            executableSHA256: executableSHA,
            fingerprintHash: fingerprint,
            displayName: displayName,
            persistentRulesAllowed: persistent,
            reparented: reparented
        )
    }

    private static func unknown(cliPID: pid_t, parentPID: pid_t?, reparented: Bool) -> ProcessIdentity {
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

    private static func fingerprintHash(path: String, signing: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?, cdhash: String?, executableSHA: String?) -> String {
        let material: String
        if signing == .signed {
            material = "signed|\(teamIdentifier ?? "")|\(bundleIdentifier ?? "")|\(cdhash ?? "")|\(path)"
        } else {
            let fileID = fileDeviceAndInode(path: path)
            material = "unsigned|\(path)|\(fileID.device)|\(fileID.inode)|\(executableSHA ?? "")"
        }
        return Digest.sha256Hex(Data(material.utf8))
    }

    private static func signingInfo(executablePath: String) -> (status: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?, cdhash: String?) {
        let url = URL(fileURLWithPath: executablePath) as CFURL
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url, SecCSFlags(), &staticCode) == errSecSuccess, let staticCode else {
            return (.unsigned, bundleIdentifier(forExecutablePath: executablePath), nil, nil)
        }
        let valid = SecStaticCodeCheckValidity(staticCode, SecCSFlags(), nil) == errSecSuccess
        guard valid else { return (.changed, bundleIdentifier(forExecutablePath: executablePath), nil, nil) }
        var info: CFDictionary?
        var teamID: String?
        var cdhash: String?
        var codeIdentifier: String?
        if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess, let dict = info as? [String: Any] {
            teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
            codeIdentifier = dict[kSecCodeInfoIdentifier as String] as? String
            if let cdhashData = dict[kSecCodeInfoUnique as String] as? Data {
                cdhash = Digest.hexString(cdhashData)
            }
        }
        return (.signed, codeIdentifier ?? bundleIdentifier(forExecutablePath: executablePath), teamID, cdhash)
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
        return String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func parentPID(of pid: pid_t) -> pid_t? {
        var info = proc_bsdshortinfo()
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, pointer, Int32(MemoryLayout<proc_bsdshortinfo>.size))
        }
        guard result == Int32(MemoryLayout<proc_bsdshortinfo>.size) else { return nil }
        return pid_t(info.pbsi_ppid)
    }

    private static func uid(of pid: pid_t) -> uid_t? {
        var info = proc_bsdshortinfo()
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, pointer, Int32(MemoryLayout<proc_bsdshortinfo>.size))
        }
        guard result == Int32(MemoryLayout<proc_bsdshortinfo>.size) else { return nil }
        return info.pbsi_uid
    }

    private static func fileDeviceAndInode(path: String) -> (device: UInt64, inode: UInt64) {
        var st = stat()
        guard stat(path, &st) == 0 else { return (0, 0) }
        return (UInt64(st.st_dev), UInt64(st.st_ino))
    }
}
