import Foundation
#if canImport(Darwin)
import Darwin
#endif

public enum IPCCommand: String, Codable, Sendable {
    case profiles
    case files
    case call
    case operate
    case version
}

public struct IPCEnvelope: Codable, Sendable, Equatable {
    public var protocolVersion: Int
    public var command: IPCCommand
    public var cliVersion: String?
    public var buildID: String?
    public var request: BrokerCallRequest?
    public var secureFileRequest: SecureFileOperationRequest?

    public init(
        protocolVersion: Int = AgentSecretsConstants.protocolVersion,
        command: IPCCommand,
        cliVersion: String? = nil,
        buildID: String? = nil,
        request: BrokerCallRequest? = nil,
        secureFileRequest: SecureFileOperationRequest? = nil
    ) {
        self.protocolVersion = protocolVersion
        self.command = command
        self.cliVersion = cliVersion
        self.buildID = buildID
        self.request = request
        self.secureFileRequest = secureFileRequest
    }

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case command
        case cliVersion = "cli_version"
        case buildID = "build_id"
        case request
        case secureFileRequest = "secure_file_request"
    }
}

public enum IPCProtocolCodec {
    public static let maxRequestFrameBytes = AgentSecretsConstants.requestBodyLimit * 2
    public static let maxResponseFrameBytes = AgentSecretsConstants.responseBodyLimit * 2

    public static func encodeEnvelope(_ envelope: IPCEnvelope) throws -> Data {
        try encodeFramedJSON(envelope, maxBytes: maxRequestFrameBytes, maxExceededError: .requestTooLarge)
    }

    public static func decodeEnvelope(_ data: Data) throws -> IPCEnvelope {
        do {
            let probe = try decoder().decode(ProtocolVersionProbe.self, from: data)
            if let protocolVersion = probe.protocolVersion, protocolVersion != AgentSecretsConstants.protocolVersion {
                throw AgentSecretsErrorCode.incompatibleVersion
            }
            return try decoder().decode(IPCEnvelope.self, from: data)
        } catch let code as AgentSecretsErrorCode {
            throw code
        } catch {
            throw AgentSecretsErrorCode.invalidRequest
        }
    }

    public static func encodeResponse<Response: Encodable>(_ response: Response) throws -> Data {
        try encodeFramedJSON(response, maxBytes: maxResponseFrameBytes, maxExceededError: .responseTooLarge)
    }

    public static func decodeResponse<Response: Decodable>(_ responseType: Response.Type, from data: Data) throws -> Response {
        do {
            return try decoder().decode(Response.self, from: data)
        } catch {
            if let failure = try? decoder().decode(IPCFailureResponse.self, from: data), failure.ok == false, let code = failure.errorCode {
                throw code
            }
            throw AgentSecretsErrorCode.appNotRunning
        }
    }

    private static func encodeFramedJSON<Value: Encodable>(_ value: Value, maxBytes: Int, maxExceededError: AgentSecretsErrorCode) throws -> Data {
        let payload = try encoder().encode(value)
        guard payload.count < maxBytes else { throw maxExceededError }
        var framed = payload
        framed.append(0x0A)
        guard framed.count <= maxBytes else { throw maxExceededError }
        return framed
    }

    private static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }

    private static func decoder() -> JSONDecoder {
        JSONDecoder()
    }

    private struct ProtocolVersionProbe: Decodable {
        var protocolVersion: Int?

        enum CodingKeys: String, CodingKey {
            case protocolVersion = "protocol_version"
        }
    }

    private struct IPCFailureResponse: Decodable {
        var ok: Bool?
        var errorCode: AgentSecretsErrorCode?

        enum CodingKeys: String, CodingKey {
            case ok
            case errorCode = "error_code"
        }
    }
}

public enum IPCClient {
    public static func send<Response: Decodable>(_ envelope: IPCEnvelope, responseType: Response.Type) throws -> Response {
        try send(envelope, responseType: responseType, socketURL: try AgentSecretsPaths.socketURL())
    }

    public static func send<Response: Decodable>(
        _ envelope: IPCEnvelope,
        responseType: Response.Type,
        socketURL: URL,
        timeoutSeconds: TimeInterval = AgentSecretsConstants.approvalTimeoutSeconds
    ) throws -> Response {
        let data = try sendRaw(envelope, socketURL: socketURL, timeoutSeconds: timeoutSeconds)
        return try IPCProtocolCodec.decodeResponse(responseType, from: data)
    }

    public static func sendRaw(_ envelope: IPCEnvelope) throws -> Data {
        try sendRaw(envelope, socketURL: try AgentSecretsPaths.socketURL())
    }

    public static func sendRaw(
        _ envelope: IPCEnvelope,
        socketURL: URL,
        timeoutSeconds: TimeInterval = AgentSecretsConstants.approvalTimeoutSeconds
    ) throws -> Data {
        let requestData = try IPCProtocolCodec.encodeEnvelope(envelope)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentSecretsErrorCode.appNotRunning }
        defer { Darwin.close(fd) }

        try IPCSocketFraming.setTimeouts(fd: fd, timeoutSeconds: timeoutSeconds)
        try IPCSocketFraming.connect(fd: fd, path: socketURL.path)
        try IPCSocketFraming.writeFramedData(requestData, fd: fd, writeError: .appNotRunning)
        return try IPCSocketFraming.readFrame(
            fd: fd,
            maxBytes: IPCProtocolCodec.maxResponseFrameBytes,
            maxExceededError: .responseTooLarge,
            emptyFrameError: .appNotRunning,
            readError: .appNotRunning,
            allowEOFAfterCompleteJSON: true
        )
    }
}

enum IPCSocketFraming {
    static func setTimeouts(fd: Int32, timeoutSeconds: TimeInterval) throws {
        let seconds: Int
        if timeoutSeconds.isFinite, timeoutSeconds > 0 {
            seconds = max(1, Int(timeoutSeconds.rounded(.up)))
        } else {
            seconds = max(1, Int(AgentSecretsConstants.approvalTimeoutSeconds.rounded(.up)))
        }
        var timeout = timeval(tv_sec: time_t(seconds), tv_usec: 0)
        let size = socklen_t(MemoryLayout<timeval>.size)
        guard setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, size) == 0,
              setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, size) == 0 else {
            throw AgentSecretsErrorCode.appNotRunning
        }
    }

    static func connect(fd: Int32, path: String) throws {
        var address = sockaddr_un()
        let (configuredAddress, length) = try configuredUnixAddress(path: path, address: &address)
        var mutableAddress = configuredAddress
        let result = withUnsafePointer(to: &mutableAddress) { pointer -> Int32 in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { socketAddress in
                Darwin.connect(fd, socketAddress, length)
            }
        }
        guard result == 0 else { throw AgentSecretsErrorCode.appNotRunning }
    }

    static func readFrame(
        fd: Int32,
        maxBytes: Int,
        maxExceededError: AgentSecretsErrorCode,
        emptyFrameError: AgentSecretsErrorCode,
        readError: AgentSecretsErrorCode,
        allowEOFAfterCompleteJSON: Bool
    ) throws -> Data {
        var data = Data()
        var byte: UInt8 = 0
        while true {
            let count = Darwin.recv(fd, &byte, 1, 0)
            if count == 1 {
                if byte == 0x0A { break }
                data.append(byte)
                if data.count > maxBytes { throw maxExceededError }
            } else if count == 0 {
                if allowEOFAfterCompleteJSON, !data.isEmpty, isCompleteJSONObject(data) { break }
                throw data.isEmpty ? emptyFrameError : readError
            } else if errno == EINTR {
                continue
            } else {
                throw readError
            }
        }
        guard !data.isEmpty else { throw emptyFrameError }
        return data
    }

    static func writeFramedData(_ data: Data, fd: Int32, writeError: AgentSecretsErrorCode) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let written = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                if written > 0 {
                    sent += written
                } else if written < 0, errno == EINTR {
                    continue
                } else {
                    throw writeError
                }
            }
        }
    }

    private static func configuredUnixAddress(path: String, address: inout sockaddr_un) throws -> (sockaddr_un, socklen_t) {
        let pathBytes = Array(path.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
            throw AgentSecretsErrorCode.appNotRunning
        }
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for index in pathBytes.indices {
                raw[index] = pathBytes[index]
            }
        }
        let length = socklen_t(MemoryLayout<sa_family_t>.size + pathBytes.count + 1)
        return (address, length)
    }

    private static func isCompleteJSONObject(_ data: Data) -> Bool {
        do {
            _ = try JSONSerialization.jsonObject(with: data)
            return true
        } catch {
            return false
        }
    }
}
