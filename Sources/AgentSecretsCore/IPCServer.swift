import Foundation
import Security
import Synchronization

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

    public init(
        uid: uid_t, gid: gid_t, pid: pid_t, executablePath: String?, signingStatus: SigningStatus,
        bundleIdentifier: String?, teamIdentifier: String?, cdhash: String?
    ) {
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
    public var expectedCDHashes: Set<String>
    public var allowUnsignedForDevelopment: Bool

    public init(
        expectedBundleIdentifier: String? = nil, expectedTeamIdentifier: String? = nil,
        expectedExecutablePaths: [String]? = nil, designatedRequirement: String? = nil,
        expectedCDHashes: Set<String> = [], allowUnsignedForDevelopment: Bool = false
    ) {
        self.expectedBundleIdentifier = expectedBundleIdentifier
        self.expectedTeamIdentifier = expectedTeamIdentifier
        self.expectedExecutablePaths = expectedExecutablePaths
        self.designatedRequirement = designatedRequirement
        self.expectedCDHashes = expectedCDHashes
        self.allowUnsignedForDevelopment = allowUnsignedForDevelopment
    }

    fileprivate var developmentOnly: Bool {
        #if DEBUG
            allowUnsignedForDevelopment && expectedBundleIdentifier == nil
                && expectedTeamIdentifier == nil
                && designatedRequirement == nil && expectedCDHashes.isEmpty
        #else
            false
        #endif
    }

    /// Checks the facts extracted from the validated, audit-token-bound guest.
    @_spi(Checks) public func matches(_ peer: IPCPeer, hardenedRuntime: Bool) -> Bool {
        guard let path = peer.executablePath, path.hasPrefix("/"),
            let expectedExecutablePaths, expectedExecutablePaths.contains(path)
        else { return false }
        if developmentOnly {
            return peer.signingStatus == .signed || peer.signingStatus == .unsigned
        }
        guard peer.signingStatus == .signed, hardenedRuntime,
            let expectedBundleIdentifier, !expectedBundleIdentifier.isEmpty,
            peer.bundleIdentifier == expectedBundleIdentifier,
            let expectedTeamIdentifier, !expectedTeamIdentifier.isEmpty,
            peer.teamIdentifier == expectedTeamIdentifier,
            let designatedRequirement, !designatedRequirement.isEmpty,
            let hash = peer.cdhash, !hash.isEmpty, expectedCDHashes.contains(hash)
        else { return false }
        return true
    }
}

public protocol IPCBrokerHandling: Sendable {
    func handleIPCFailure(_ code: AgentSecretsErrorCode) async -> BrokerResponse
    func handleProfiles(peer: IPCPeer, identity: ProcessIdentity) async -> ProfileListResponse
    func handleFiles(peer: IPCPeer, identity: ProcessIdentity) async -> SecureFileListResponse
    func handleCall(_ request: BrokerCallRequest, peer: IPCPeer, identity: ProcessIdentity) async
        -> BrokerResponse
    func handleOperateSecureFile(
        _ request: SecureFileOperationRequest, peer: IPCPeer, identity: ProcessIdentity
    ) async -> SecureFileOperationResponse
}

/// Transfer just the cancellation ticket and audit identity to the transport.
/// No response or credential is held by the ticket while the socket drains.
final class IPCDelivery: Sendable {
    @TaskLocal static var current: IPCDelivery?

    struct Pending: Sendable {
        let attempt: InFlightRegistry.Attempt
        let audit: ReceiptAudit
        let id: String
        let allowed: Bool
    }

    private let state = Mutex<Pending?>(nil)
    var pending: Pending? { state.withLock { $0 } }

    func stage(_ pending: Pending) {
        state.withLock { $0 = pending }
    }

    /// Change the existing receipt, never append a second decision.
    func finish(failure: AgentSecretsErrorCode? = nil) async -> BrokerResponse? {
        guard let pending else { return nil }
        do {
            if let reason = pending.attempt.finish() {
                try await pending.audit.markReceiptBlocked(id: pending.id, reason: reason)
                return .failure(.blockedInFlight, receiptID: pending.id)
            }
            if let failure, pending.allowed {
                try await pending.audit.markReceiptFailed(id: pending.id, code: failure)
                return .failure(failure, receiptID: pending.id)
            }
            return nil
        } catch {
            return .failure(.internalError)
        }
    }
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
        self.init(
            socketURL: try AgentSecretsPaths.socketURL(), peerPolicy: peerPolicy, broker: broker)
    }

    public func start() throws {
        try lifecycleLock.withLock {
            guard state.beginStart() else { return }

            var fd: Int32 = -1
            do {
                try AgentSecretsPaths.ensureAppSupport()
                try FileManager.default.createDirectory(
                    at: socketURL.deletingLastPathComponent(), withIntermediateDirectories: true)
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
                try FileManager.default.setAttributes(
                    [.posixPermissions: 0o600], ofItemAtPath: socketURL.path)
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
                Task.detached { await self.handle(fd: clientFD) }
            } else if errno != EINTR, !state.isRunning {
                break
            }
        }
    }

    private func handle(fd: Int32) async {
        defer { close(fd) }
        var noSignal: Int32 = 1
        guard
            setsockopt(
                fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal,
                socklen_t(MemoryLayout.size(ofValue: noSignal))) == 0
        else {
            _ = await broker.handleIPCFailure(.internalError)
            return
        }
        do {
            try IPCSocketFraming.setTimeouts(
                fd: fd, timeoutSeconds: AgentSecretsConstants.httpTimeoutSeconds)
        } catch {
            _ = await broker.handleIPCFailure(.internalError)
            return
        }
        await Self.serveRequest(
            broker: broker,
            authenticate: {
                let peer = try PeerAuthenticator.authenticate(fd: fd, policy: peerPolicy)
                return (peer, AgentIdentityResolver.resolveInvokingIdentity(cliPID: peer.pid))
            },
            readFrame: {
                try IPCSocketFraming.readFrame(
                    fd: fd,
                    maxBytes: IPCProtocolCodec.maxRequestFrameBytes,
                    maxExceededError: .requestTooLarge,
                    emptyFrameError: .invalidRequest,
                    readError: .invalidRequest,
                    allowEOFAfterCompleteJSON: true
                )
            },
            writeFrame: { data in
                if let attempt = IPCDelivery.current?.pending?.attempt {
                    // A duplicate keeps the socket alive if a cancellation races
                    // close(fd); shutdown interrupts even a send blocked on space.
                    let duplicate = dup(fd)
                    guard duplicate >= 0 else { throw AgentSecretsErrorCode.internalError }
                    let socket = FileHandle(fileDescriptor: duplicate, closeOnDealloc: true)
                    attempt.onCancel { _ = shutdown(socket.fileDescriptor, SHUT_WR) }
                    guard attempt.reason == nil else { throw AgentSecretsErrorCode.blockedInFlight }
                }
                try IPCSocketFraming.writeFramedData(data, fd: fd, writeError: .internalError)
            }
        )
    }

    @_spi(Checks) public static func serveRequest(
        broker: any IPCBrokerHandling,
        authenticate: () throws -> (IPCPeer, ProcessIdentity),
        readFrame: () throws -> Data,
        writeFrame: (Data) throws -> Void
    ) async {
        let peer: IPCPeer
        let identity: ProcessIdentity
        do {
            (peer, identity) = try authenticate()
        } catch {
            let failure = await broker.handleIPCFailure(.ipcPeerUntrusted)
            try? writeFrame(IPCProtocolCodec.encodeResponse(failure))
            return
        }

        // Once the broker owns the audit, even a failed receipt write is terminal.
        // Never retry it or record a second decision for a transport failure.
        let delivery = IPCDelivery()
        var brokerHandledAudit = false
        var receiptID: String?
        let responseData: Data
        do {
            let envelope = try IPCProtocolCodec.decodeEnvelope(readFrame())
            guard envelope.command == .call || envelope.request == nil,
                envelope.command == .operate || envelope.secureFileRequest == nil
            else {
                throw AgentSecretsErrorCode.invalidRequest
            }
            switch envelope.command {
            case .profiles:
                let response = await broker.handleProfiles(peer: peer, identity: identity)
                brokerHandledAudit = !response.ok
                responseData = try IPCProtocolCodec.encodeResponse(response)
            case .files:
                let response = await broker.handleFiles(peer: peer, identity: identity)
                brokerHandledAudit = !response.ok
                responseData = try IPCProtocolCodec.encodeResponse(response)
            case .call:
                guard let request = envelope.request else {
                    throw AgentSecretsErrorCode.invalidRequest
                }
                guard request.protocolVersion == envelope.protocolVersion else {
                    throw AgentSecretsErrorCode.incompatibleVersion
                }
                let response = await IPCDelivery.$current.withValue(delivery) {
                    await broker.handleCall(request, peer: peer, identity: identity)
                }
                brokerHandledAudit = true
                receiptID = response.receiptID
                responseData = try IPCProtocolCodec.encodeResponse(response)
            case .operate:
                guard let request = envelope.secureFileRequest else {
                    throw AgentSecretsErrorCode.invalidRequest
                }
                guard request.protocolVersion == envelope.protocolVersion else {
                    throw AgentSecretsErrorCode.incompatibleVersion
                }
                let response = await IPCDelivery.$current.withValue(delivery) {
                    await broker.handleOperateSecureFile(request, peer: peer, identity: identity)
                }
                brokerHandledAudit = true
                receiptID = response.receiptID
                responseData = try IPCProtocolCodec.encodeResponse(response)
            case .version:
                responseData = try IPCProtocolCodec.encodeResponse(
                    ProfileListResponse(ok: true, profiles: []))
            }
        } catch {
            let code = error as? AgentSecretsErrorCode ?? .internalError
            let failure =
                if brokerHandledAudit {
                    await delivery.finish(failure: code)
                        ?? BrokerResponse.failure(code, receiptID: receiptID)
                } else {
                    await broker.handleIPCFailure(code)
                }
            try? writeFrame(IPCProtocolCodec.encodeResponse(failure))
            return
        }

        // Encoding may take long enough for a lock or revocation. Nothing
        // has been sent yet, so it is still safe to substitute a failure frame.
        if delivery.pending?.attempt.reason != nil, let blocked = await delivery.finish() {
            try? writeFrame(IPCProtocolCodec.encodeResponse(blocked))
            return
        }
        do {
            try IPCDelivery.$current.withValue(delivery) {
                try writeFrame(responseData)
            }
            _ = await delivery.finish()
        } catch {
            // A partial frame cannot be followed by a second response.
            if brokerHandledAudit {
                _ = await delivery.finish(failure: .internalError)
            } else {
                _ = await broker.handleIPCFailure(.internalError)
            }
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
        var pid: pid_t = 0
        var pidSize = socklen_t(MemoryLayout<pid_t>.size)
        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid(),
            getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &pidSize) == 0,
            pidSize == MemoryLayout<pid_t>.size, pid > 0,
            getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tokenSize) == 0,
            tokenSize == MemoryLayout<audit_token_t>.size
        else { throw AgentSecretsErrorCode.ipcPeerUntrusted }

        // A PID or an executable read back from the filesystem is not the socket's guest.
        let attributes = [
            kSecGuestAttributeAudit as String: withUnsafeBytes(of: token) { Data($0) }
        ]
        var guest: SecCode?
        guard
            SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, SecCSFlags(), &guest)
                == errSecSuccess,
            let guest
        else { throw AgentSecretsErrorCode.ipcPeerUntrusted }

        var requirement: SecRequirement?
        if !policy.developmentOnly {
            guard let text = policy.designatedRequirement, !text.isEmpty,
                SecRequirementCreateWithString(text as CFString, SecCSFlags(), &requirement)
                    == errSecSuccess,
                requirement != nil
            else { throw AgentSecretsErrorCode.ipcPeerUntrusted }
        }
        let status = SecCodeCheckValidity(guest, SecCSFlags(), requirement)
        guard status == errSecSuccess || (policy.developmentOnly && status == errSecCSUnsigned)
        else {
            throw AgentSecretsErrorCode.ipcPeerUntrusted
        }
        var staticCode: SecStaticCode?
        var information: CFDictionary?
        guard SecCodeCopyStaticCode(guest, SecCSFlags(), &staticCode) == errSecSuccess,
            let staticCode,
            SecCodeCopySigningInformation(
                staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
                == errSecSuccess,
            let info = information as? [String: Any],
            let executable = info[kSecCodeInfoMainExecutable as String] as? URL
        else {
            throw AgentSecretsErrorCode.ipcPeerUntrusted
        }
        let peer = IPCPeer(
            uid: uid, gid: gid, pid: pid, executablePath: executable.standardizedFileURL.path,
            signingStatus: status == errSecSuccess ? .signed : .unsigned,
            bundleIdentifier: info[kSecCodeInfoIdentifier as String] as? String,
            teamIdentifier: info[kSecCodeInfoTeamIdentifier as String] as? String,
            cdhash: (info[kSecCodeInfoUnique as String] as? Data).map(Digest.hexString)
        )
        let flags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let hardenedRuntime = flags & 0x10000 != 0  // kSecCodeSignatureRuntime
        guard policy.matches(peer, hardenedRuntime: hardenedRuntime) else {
            throw AgentSecretsErrorCode.ipcPeerUntrusted
        }
        return peer
    }
}
