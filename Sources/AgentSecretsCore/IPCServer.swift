import Foundation
import Security
#if canImport(Darwin)
import Darwin
#endif

public struct IPCPeer: Sendable, Equatable {
    public var uid: uid_t
    public var gid: gid_t
    public var pid: pid_t
    public var executablePath: String?
    public var signingStatus: SigningStatus
    public var bundleIdentifier: String?
    public var teamIdentifier: String?
    public var cdhash: String?

    public init(uid: uid_t, gid: gid_t, pid: pid_t, executablePath: String?, signingStatus: SigningStatus, bundleIdentifier: String?, teamIdentifier: String?, cdhash: String?) {
        self.uid = uid
        self.gid = gid
        self.pid = pid
        self.executablePath = executablePath
        self.signingStatus = signingStatus
        self.bundleIdentifier = bundleIdentifier
        self.teamIdentifier = teamIdentifier
        self.cdhash = cdhash
    }
}

public struct IPCPeerPolicy: Sendable, Equatable {
    public var expectedBundleIdentifier: String?
    public var expectedTeamIdentifier: String?
    public var expectedExecutablePaths: [String]?
    public var designatedRequirement: String?
    public var allowUnsignedForDevelopment: Bool

    public init(expectedBundleIdentifier: String? = nil, expectedTeamIdentifier: String? = nil, expectedExecutablePaths: [String]? = nil, designatedRequirement: String? = nil, allowUnsignedForDevelopment: Bool = false) {
        self.expectedBundleIdentifier = expectedBundleIdentifier
        self.expectedTeamIdentifier = expectedTeamIdentifier
        self.expectedExecutablePaths = expectedExecutablePaths
        self.designatedRequirement = designatedRequirement
        self.allowUnsignedForDevelopment = allowUnsignedForDevelopment
    }
}

public protocol IPCBrokerHandling: Sendable {
    func handleProfiles(peer: IPCPeer, identity: ProcessIdentity) async -> ProfileListResponse
    func handleFiles(peer: IPCPeer, identity: ProcessIdentity) async -> SecureFileListResponse
    func handleCall(_ request: BrokerCallRequest, peer: IPCPeer, identity: ProcessIdentity) async -> BrokerResponse
    func handleOperateSecureFile(_ request: SecureFileOperationRequest, peer: IPCPeer, identity: ProcessIdentity) async -> SecureFileOperationResponse
}

public final class IPCServer: Sendable {
    private let socketURL: URL
    private let peerPolicy: IPCPeerPolicy
    private let broker: any IPCBrokerHandling
    private let state = IPCServerState()
    private let lifecycleLock = NSLock()

    public init(socketURL: URL, peerPolicy: IPCPeerPolicy, broker: any IPCBrokerHandling) {
        self.socketURL = socketURL
        self.peerPolicy = peerPolicy
        self.broker = broker

    }

    public convenience init(peerPolicy: IPCPeerPolicy, broker: any IPCBrokerHandling) throws {
        self.init(socketURL: try AgentSecretsPaths.socketURL(), peerPolicy: peerPolicy, broker: broker)
    }

    public func start() throws {
        try lifecycleLock.withLock {
            guard state.beginStart() else { return }

            var fd: Int32 = -1
            do {
                try AgentSecretsPaths.ensureAppSupport()
                try FileManager.default.createDirectory(at: socketURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                try? FileManager.default.removeItem(at: socketURL)
                fd = socket(AF_UNIX, SOCK_STREAM, 0)
                guard fd >= 0 else { throw AgentSecretsErrorCode.internalError }
                var address = sockaddr_un()
                address.sun_family = sa_family_t(AF_UNIX)
                let pathBytes = Array(socketURL.path.utf8)
                guard pathBytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
                    throw AgentSecretsErrorCode.internalError
                }
                withUnsafeMutableBytes(of: &address.sun_path) { raw in
                    raw.initializeMemory(as: CChar.self, repeating: 0)
                    for index in pathBytes.indices { raw[index] = pathBytes[index] }
                }
                // Restrict the socket file to owner-only at bind() time, eliminating
                // the brief window where the file exists with default umask permissions.
                let savedMask = Darwin.umask(0o177)
                let bindResult = withUnsafePointer(to: &address) { pointer -> Int32 in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                        Darwin.bind(fd, sockaddrPointer, socklen_t(MemoryLayout<sockaddr_un>.size))
                    }
                }
                Darwin.umask(savedMask)
                guard bindResult == 0, listen(fd, 16) == 0 else {
                    throw AgentSecretsErrorCode.internalError
                }
                try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: socketURL.path)
                guard state.completeStart(listenFD: fd) else {
                    close(fd)
                    try? FileManager.default.removeItem(at: socketURL)
                    return
                }
                Task.detached { [weak self] in await self?.acceptLoop() }
            } catch {
                state.failStart()
                if fd >= 0 {
                    close(fd)
                }
                try? FileManager.default.removeItem(at: socketURL)
                throw error
            }
        }
    }

    public func stop() {
        lifecycleLock.withLock {
            let fd = state.stop()
            if fd >= 0 {
                close(fd)
            }
            try? FileManager.default.removeItem(at: socketURL)
        }
    }

    private func acceptLoop() async {
        while let fd = state.runningFileDescriptor() {
            let clientFD = accept(fd, nil, nil)
            if clientFD >= 0 {
                Task.detached { [weak self] in await self?.handle(fd: clientFD) }
            } else if errno != EINTR, !state.isRunning {
                break
            }
        }
    }

    private func handle(fd: Int32) async {
        defer { close(fd) }
        let peer: IPCPeer
        do {
            peer = try PeerAuthenticator.authenticate(fd: fd, policy: peerPolicy)
        } catch let code as AgentSecretsErrorCode {
            sendBrokerFailure(code, fd: fd)
            return
        } catch {
            sendBrokerFailure(.ipcPeerUntrusted, fd: fd)
            return
        }

        let identity = AgentIdentityResolver.resolveInvokingIdentity(cliPID: peer.pid)
        do {
            let requestData = try IPCSocketFraming.readFrame(
                fd: fd,
                maxBytes: IPCProtocolCodec.maxRequestFrameBytes,
                maxExceededError: .requestTooLarge,
                emptyFrameError: .invalidRequest,
                readError: .invalidRequest,
                allowEOFAfterCompleteJSON: true
            )
            let envelope = try IPCProtocolCodec.decodeEnvelope(requestData)
            let responseData: Data
            switch envelope.command {
            case .profiles:
                responseData = try IPCProtocolCodec.encodeResponse(await broker.handleProfiles(peer: peer, identity: identity))
            case .files:
                responseData = try IPCProtocolCodec.encodeResponse(await broker.handleFiles(peer: peer, identity: identity))
            case .call:
                guard let request = envelope.request else {
                    try sendResponse(BrokerResponse.failure(.invalidRequest), fd: fd)
                    return
                }
                responseData = try IPCProtocolCodec.encodeResponse(await broker.handleCall(request, peer: peer, identity: identity))
            case .operate:
                guard let request = envelope.secureFileRequest else {
                    try sendResponse(SecureFileOperationResponse.failure(.invalidRequest), fd: fd)
                    return
                }
                responseData = try IPCProtocolCodec.encodeResponse(await broker.handleOperateSecureFile(request, peer: peer, identity: identity))
            case .version:
                responseData = try IPCProtocolCodec.encodeResponse(ProfileListResponse(ok: true, profiles: []))
            }
            try IPCSocketFraming.writeFramedData(responseData, fd: fd, writeError: .internalError)
        } catch let code as AgentSecretsErrorCode {
            sendBrokerFailure(fallbackCode(for: code), fd: fd)
        } catch {
            sendBrokerFailure(.invalidRequest, fd: fd)
        }
    }

    private func sendResponse<Response: Encodable>(_ response: Response, fd: Int32) throws {
        let data = try IPCProtocolCodec.encodeResponse(response)
        try IPCSocketFraming.writeFramedData(data, fd: fd, writeError: .internalError)
    }

    private func sendBrokerFailure(_ code: AgentSecretsErrorCode, fd: Int32) {
        try? sendResponse(BrokerResponse.failure(code), fd: fd)
    }

    private func fallbackCode(for code: AgentSecretsErrorCode) -> AgentSecretsErrorCode {
        switch code {
        case .incompatibleVersion, .requestTooLarge, .responseTooLarge:
            return code
        default:
            return .invalidRequest
        }
    }
}

private final class IPCServerState: @unchecked Sendable {
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var running = false

    var isRunning: Bool {
        lock.withLock { running }
    }

    func beginStart() -> Bool {
        lock.withLock {
            guard !running else { return false }
            running = true
            listenFD = -1
            return true
        }
    }

    func completeStart(listenFD newListenFD: Int32) -> Bool {
        lock.withLock {
            guard running else { return false }
            listenFD = newListenFD
            return true
        }
    }

    func failStart() {
        lock.withLock {
            running = false
            listenFD = -1
        }
    }

    func stop() -> Int32 {
        lock.withLock {
            running = false
            let fd = listenFD
            listenFD = -1
            return fd
        }
    }

    func runningFileDescriptor() -> Int32? {
        lock.withLock {
            guard running, listenFD >= 0 else { return nil }
            return listenFD
        }
    }
}


public enum PeerAuthenticator {
    public static func authenticate(fd: Int32, policy: IPCPeerPolicy) throws -> IPCPeer {
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid() else { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        guard let pid = peerPID(fd: fd) else { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        let identity = AgentIdentityResolver.resolveProcess(pid: pid)
        if let expectedPaths = policy.expectedExecutablePaths {
            let normalizedIdentityPath = identity.executablePath.map { URL(fileURLWithPath: $0).standardizedFileURL.path }
            let normalizedExpected = Set(expectedPaths.map { URL(fileURLWithPath: $0).standardizedFileURL.path })
            guard let normalizedIdentityPath, normalizedExpected.contains(normalizedIdentityPath) else { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        }
        if let expectedBundle = policy.expectedBundleIdentifier, identity.bundleIdentifier != expectedBundle { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        if let expectedTeam = policy.expectedTeamIdentifier, identity.teamIdentifier != expectedTeam { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        if !policy.allowUnsignedForDevelopment, identity.signingStatus != .signed { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        if let requirement = policy.designatedRequirement, !requirement.isEmpty, !checkDesignatedRequirement(requirement, pid: pid) { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        return IPCPeer(uid: uid, gid: gid, pid: pid, executablePath: identity.executablePath, signingStatus: identity.signingStatus, bundleIdentifier: identity.bundleIdentifier, teamIdentifier: identity.teamIdentifier, cdhash: identity.cdhash)
    }

    private static func guestCode(pid: pid_t) -> SecCode? {
        let attributes: [CFString: Any] = [kSecGuestAttributePid: NSNumber(value: pid)]
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, SecCSFlags(), &code) == errSecSuccess else { return nil }
        return code
    }


    private static func peerPID(fd: Int32) -> pid_t? {
        var pid: pid_t = 0
        var length = socklen_t(MemoryLayout<pid_t>.size)
        let localPeerPID = Int32(2)
        guard getsockopt(fd, 0, localPeerPID, &pid, &length) == 0, pid > 0 else { return nil }
        return pid
    }

    private static func checkDesignatedRequirement(_ requirement: String, pid: pid_t) -> Bool {
        guard let guest = guestCode(pid: pid) else { return false }
        var secRequirement: SecRequirement?
        guard SecRequirementCreateWithString(requirement as CFString, SecCSFlags(), &secRequirement) == errSecSuccess, let secRequirement else { return false }
        return SecCodeCheckValidity(guest, SecCSFlags(), secRequirement) == errSecSuccess
    }
}
