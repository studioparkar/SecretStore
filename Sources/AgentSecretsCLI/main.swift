import AgentSecretsCore
import Foundation

@main
enum AgentSecretsCLI {
    fileprivate static let buildID =
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String
        ?? CLISignatureMetadataResolver.runningBuildID() ?? "development"
    private static let jsonEncoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }()
    private static let jsonDecoder = JSONDecoder()

    static func main() {
        do {
            try run(arguments: Array(CommandLine.arguments.dropFirst()))
        } catch let error as CLIError {
            writeError(error.code, message: error.message, command: error.command)
            Foundation.exit(Int32(error.exitCode))
        } catch let code as AgentSecretsErrorCode {
            writeError(code, message: code.message, command: nil)
            Foundation.exit(1)
        } catch {
            writeError(
                .internalError, message: AgentSecretsErrorCode.internalError.message, command: nil)
            Foundation.exit(1)
        }
    }

    private static func run(arguments: [String]) throws {
        guard let command = arguments.first else {
            throw CLIError(.invalidRequest, command: nil, message: "Missing command.")
        }

        let rest = Array(arguments.dropFirst())
        switch command {
        case "profiles":
            try runProfiles(arguments: rest)
        case "files":
            try runFiles(arguments: rest)
        case "call":
            try runCall(arguments: rest)
        case "operate":
            try runOperate(arguments: rest)
        case "version":
            try runVersion(arguments: rest)
        default:
            throw CLIError(.invalidRequest, command: nil, message: "Unknown command.")
        }
    }

    private static func makeEnvelope(
        command: IPCCommand, request: BrokerCallRequest? = nil,
        secureFileRequest: SecureFileOperationRequest? = nil
    ) -> IPCEnvelope {
        IPCEnvelope(
            command: command, cliVersion: AgentSecretsConstants.cliVersion, buildID: buildID,
            request: request, secureFileRequest: secureFileRequest)
    }

    private static func sendIPC<Response: Decodable>(
        _ envelope: IPCEnvelope, responseType: Response.Type, command: IPCCommand
    ) throws -> Response {
        do {
            return try IPCClient.send(envelope, responseType: responseType)
        } catch let error as CLIError {
            throw error.withCommand(command)
        } catch let code as AgentSecretsErrorCode {
            throw CLIError(code, command: command, message: code.message)
        } catch {
            throw CLIError(
                .appNotRunning, command: command,
                message: AgentSecretsErrorCode.appNotRunning.message)
        }
    }

    private static func runProfiles(arguments: [String]) throws {
        guard arguments == ["--json"] else {
            throw CLIError(
                .invalidRequest, command: .profiles, message: "profiles supports only --json.")
        }

        let envelope = makeEnvelope(command: .profiles)
        let response = try sendIPC(
            envelope, responseType: ProfileListResponse.self, command: .profiles)
        try writeJSON(response)
    }

    private static func runFiles(arguments: [String]) throws {
        guard arguments == ["--json"] else {
            throw CLIError(.invalidRequest, command: .files, message: "files supports only --json.")
        }

        let envelope = makeEnvelope(command: .files)
        let response = try sendIPC(
            envelope, responseType: SecureFileListResponse.self, command: .files)
        try writeJSON(response)
    }

    private static func runCall(arguments: [String]) throws {
        guard !arguments.isEmpty else {
            throw CLIError(
                .invalidRequest, command: .call, message: "call requires --json or request flags.")
        }

        let request: BrokerCallRequest
        if arguments == ["--json"] {
            let input = FileHandle.standardInput.readDataToEndOfFile()
            try requireProtocolVersion(in: input)
            do {
                var decoded = try jsonDecoder.decode(BrokerCallRequest.self, from: input)
                decoded.cliVersion = AgentSecretsConstants.cliVersion
                decoded.requestContext = try requestContext(decoded.requestContext)
                request = try validatedJSONCallRequest(decoded)
            } catch let error as CLIError {
                throw error
            } catch let code as AgentSecretsErrorCode {
                throw CLIError(code, command: .call, message: code.message)
            } catch {
                throw CLIError(
                    .invalidRequest, command: .call, message: "Invalid call JSON request.")
            }
        } else {
            request = try parseCallFlags(arguments)
        }

        let envelope = makeEnvelope(command: .call, request: request)
        let response = try sendIPC(envelope, responseType: BrokerResponse.self, command: .call)
        try writeJSON(response)
    }

    private static func runOperate(arguments: [String]) throws {
        guard arguments == ["--json"] else {
            throw CLIError(
                .invalidRequest, command: .operate, message: "operate supports only --json.")
        }

        let input = FileHandle.standardInput.readDataToEndOfFile()
        try requireProtocolVersion(in: input)
        let request: SecureFileOperationRequest
        do {
            var decoded = try jsonDecoder.decode(SecureFileOperationRequest.self, from: input)
            decoded.cliVersion = AgentSecretsConstants.cliVersion
            decoded.requestContext = try requestContext(decoded.requestContext)
            request = try validatedSecureFileOperationRequest(decoded)
        } catch let error as CLIError {
            throw error
        } catch let code as AgentSecretsErrorCode {
            throw CLIError(code, command: .operate, message: code.message)
        } catch {
            throw CLIError(
                .invalidRequest, command: .operate, message: "Invalid operate JSON request.")
        }

        let envelope = makeEnvelope(command: .operate, secureFileRequest: request)
        let response = try sendIPC(
            envelope, responseType: SecureFileOperationResponse.self, command: .operate)
        try writeJSON(response)
    }

    private static func runVersion(arguments: [String]) throws {
        guard arguments == ["--json"] else {
            throw CLIError(
                .invalidRequest, command: .version, message: "version supports only --json.")
        }
        try writeJSON(
            VersionResponse(
                ok: true, protocolVersion: AgentSecretsConstants.protocolVersion,
                cliVersion: AgentSecretsConstants.cliVersion, buildID: buildID))
    }

    private static func parseCallFlags(_ arguments: [String]) throws -> BrokerCallRequest {
        var profile: String?
        var purpose: String?
        var method: HTTPMethod?
        var path: String?
        var headers: [String: String] = [:]
        var seenHeaderNames = Set<String>()
        var bodyBase64: String?
        var sawBody = false

        var index = 0
        while index < arguments.count {
            let flag = arguments[index]
            func value(after flag: String) throws -> String {
                let valueIndex = index + 1
                guard valueIndex < arguments.count else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Missing value for \(flag).")
                }
                return arguments[valueIndex]
            }

            switch flag {
            case "--json":
                throw CLIError(
                    .invalidRequest, command: .call,
                    message: "--json is mutually exclusive with request flags.")
            case "--profile":
                guard profile == nil else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Duplicate --profile flag.")
                }
                profile = try value(after: flag)
                index += 2
            case "--purpose":
                guard purpose == nil else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Duplicate --purpose flag.")
                }
                purpose = try PurposeNormalizer.normalize(value(after: flag))
                index += 2
            case "--method":
                guard method == nil else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Duplicate --method flag.")
                }
                guard let parsed = HTTPMethod(rawValue: try value(after: flag)) else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Unsupported HTTP method.")
                }
                method = parsed
                index += 2
            case "--path":
                guard path == nil else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Duplicate --path flag.")
                }
                let parsed = try value(after: flag)
                guard parsed.hasPrefix("/"), !parsed.hasPrefix("//"), !parsed.contains("#") else {
                    throw CLIError(
                        .invalidURL, command: .call,
                        message: AgentSecretsErrorCode.invalidURL.message)
                }
                path = parsed
                index += 2
            case "--body":
                guard !sawBody else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Duplicate --body flag.")
                }
                sawBody = true
                bodyBase64 = try readBodyBase64(path: value(after: flag))
                index += 2
            case "--header":
                let (name, value) = try parseHeader(value(after: flag))
                let normalizedName = name.lowercased()
                guard !seenHeaderNames.contains(normalizedName) else {
                    throw CLIError(
                        .invalidRequest, command: .call, message: "Duplicate header name.")
                }
                seenHeaderNames.insert(normalizedName)
                headers[name] = value
                index += 2
            default:
                throw CLIError(.invalidRequest, command: .call, message: "Unknown call flag.")
            }
        }

        guard let profile, !profile.isEmpty, let purpose, let method, let path else {
            throw CLIError(.invalidRequest, command: .call, message: "Missing required call flag.")
        }
        try HTTPValidation.validateAgentHeaders(headers, customAuthHeader: nil)

        return BrokerCallRequest(
            protocolVersion: AgentSecretsConstants.protocolVersion,
            cliVersion: AgentSecretsConstants.cliVersion,
            profile: profile,
            purpose: purpose,
            method: method,
            path: path,
            headers: headers,
            bodyBase64: bodyBase64,
            requestContext: try requestContext(nil)
        )
    }

    private static func validatedJSONCallRequest(_ request: BrokerCallRequest) throws
        -> BrokerCallRequest
    {
        guard !request.profile.isEmpty else {
            throw CLIError(.invalidRequest, command: .call, message: "Missing profile.")
        }
        guard request.path.hasPrefix("/"), !request.path.hasPrefix("//"),
            !request.path.contains("#")
        else {
            throw CLIError(
                .invalidURL, command: .call, message: AgentSecretsErrorCode.invalidURL.message)
        }
        try HTTPValidation.validateAgentHeaders(request.headers, customAuthHeader: nil)

        var validated = request
        validated.purpose = try PurposeNormalizer.normalize(request.purpose)
        if let bodyBase64 = request.bodyBase64 {
            guard let body = Data(base64Encoded: bodyBase64) else {
                throw CLIError(.invalidRequest, command: .call, message: "Invalid body_base64.")
            }
            guard body.count <= AgentSecretsConstants.requestBodyLimit else {
                throw CLIError(
                    .requestTooLarge, command: .call,
                    message: AgentSecretsErrorCode.requestTooLarge.message)
            }
        }
        validated.requestContext = try requestContext(request.requestContext)
        return validated
    }

    private static func validatedSecureFileOperationRequest(_ request: SecureFileOperationRequest)
        throws -> SecureFileOperationRequest
    {
        guard !request.target.isEmpty else {
            throw CLIError(.invalidRequest, command: .operate, message: "Missing target.")
        }

        var validated = request
        validated.purpose = try PurposeNormalizer.normalize(request.purpose)
        try SecureFileOperationCatalog.validateRequestEnvelope(validated)
        _ = try SecureFileOperationCatalog.decodeBodyBase64(validated.bodyBase64)
        validated.requestContext = try requestContext(request.requestContext)
        return validated
    }

    private static func parseHeader(_ raw: String) throws -> (String, String) {
        guard let colon = raw.firstIndex(of: ":") else {
            throw CLIError(
                .invalidRequest, command: .call, message: "Header must be in 'Name: Value' form.")
        }
        let name = String(raw[..<colon]).trimmingCharacters(in: .whitespacesAndNewlines)
        let valueStart = raw.index(after: colon)
        let value = String(raw[valueStart...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard HTTPValidation.validateHeaderName(name), !value.contains("\r"), !value.contains("\n")
        else {
            throw CLIError(.invalidRequest, command: .call, message: "Invalid header.")
        }
        if HTTPValidation.isForbiddenHeader(name, customAuthHeader: nil) {
            throw CLIError(
                .unsafeHeader, command: .call, message: AgentSecretsErrorCode.unsafeHeader.message)
        }
        return (name, value)
    }

    private static func readBodyBase64(path: String) throws -> String {
        let url = URL(fileURLWithPath: path)
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
            guard values.isRegularFile == true else {
                throw CLIError(
                    .invalidRequest, command: .call, message: "Body must be a regular file.")
            }
            if let fileSize = values.fileSize, fileSize > AgentSecretsConstants.requestBodyLimit {
                throw CLIError(
                    .requestTooLarge, command: .call,
                    message: AgentSecretsErrorCode.requestTooLarge.message)
            }
            let data = try Data(contentsOf: url, options: [.mappedIfSafe])
            guard data.count <= AgentSecretsConstants.requestBodyLimit else {
                throw CLIError(
                    .requestTooLarge, command: .call,
                    message: AgentSecretsErrorCode.requestTooLarge.message)
            }
            return data.base64EncodedString()
        } catch let error as CLIError {
            throw error
        } catch {
            throw CLIError(.invalidRequest, command: .call, message: "Could not read body file.")
        }
    }

    private static func requestContext(_ explicit: RequestContext?) throws -> RequestContext? {
        let context: RequestContext
        if let explicit {
            context = try explicit.validated()
        } else {
            context = try environmentRequestContext().validated()
        }
        return context.isEmpty ? nil : context
    }

    private static func environmentRequestContext() -> RequestContext {
        let environment = ProcessInfo.processInfo.environment
        return RequestContext(
            harnessName: firstEnvironmentValue(
                named: [
                    "AGENTSECRETS_HARNESS_NAME", "OMP_HARNESS_NAME", "PI_HARNESS_NAME",
                    "HARNESS_NAME",
                ], in: environment),
            harnessSessionID: firstEnvironmentValue(
                named: [
                    "AGENTSECRETS_HARNESS_SESSION_ID", "OMP_SESSION_ID", "PI_SESSION_ID",
                    "HARNESS_SESSION_ID",
                ], in: environment)
        )
    }

    private static func firstEnvironmentValue(
        named names: [String], in environment: [String: String]
    ) -> String? {
        for name in names {
            if let value = environment[name],
                !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            {
                return value
            }
        }
        return nil
    }

    private static func requireProtocolVersion(in data: Data) throws {
        do {
            let object = try JSONSerialization.jsonObject(with: data)
            guard let dictionary = object as? [String: Any] else {
                throw AgentSecretsErrorCode.invalidRequest
            }
            guard let version = dictionary["protocol_version"] as? Int else {
                throw AgentSecretsErrorCode.incompatibleVersion
            }
            guard version == AgentSecretsConstants.protocolVersion else {
                throw AgentSecretsErrorCode.incompatibleVersion
            }
        } catch let code as AgentSecretsErrorCode {
            throw code
        } catch {
            throw AgentSecretsErrorCode.invalidRequest
        }
    }

    private static func writeJSON<T: Encodable>(_ value: T) throws {
        let data = try jsonEncoder.encode(value)
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([0x0A]))
    }

    private static func writeError(
        _ code: AgentSecretsErrorCode, message: String, command: IPCCommand?
    ) {
        do {
            switch command {
            case .profiles:
                try writeJSON(ProfileListResponse(ok: false, errorCode: code, message: message))
            case .files:
                try writeJSON(SecureFileListResponse(ok: false, errorCode: code, message: message))
            case .version:
                try writeJSON(
                    VersionResponse(
                        ok: false, protocolVersion: AgentSecretsConstants.protocolVersion,
                        cliVersion: AgentSecretsConstants.cliVersion, buildID: buildID,
                        errorCode: code, message: message))
            case .call, .none:
                try writeJSON(BrokerResponse.failure(code, message: message))
            case .operate:
                try writeJSON(SecureFileOperationResponse.failure(code, message: message))
            }
        } catch {
            let fallback =
                "{\"error_code\":\"INTERNAL_ERROR\",\"message\":\"An internal error occurred.\",\"ok\":false,\"protocol_version\":1,\"secret_exposed\":false}\n"
            FileHandle.standardOutput.write(Data(fallback.utf8))
        }
    }
}

private struct CLIError: Error {
    var code: AgentSecretsErrorCode
    var command: IPCCommand?
    var message: String
    var exitCode: Int

    init(
        _ code: AgentSecretsErrorCode, command: IPCCommand?, message: String? = nil,
        exitCode: Int = 1
    ) {
        self.code = code
        self.command = command
        self.message = message ?? code.message
        self.exitCode = exitCode
    }

    func withCommand(_ command: IPCCommand) -> CLIError {
        CLIError(code, command: self.command ?? command, message: message, exitCode: exitCode)
    }
}

private struct VersionResponse: Codable {
    var ok: Bool
    var protocolVersion: Int
    var cliVersion: String
    var buildID: String
    var errorCode: AgentSecretsErrorCode?
    var message: String?

    enum CodingKeys: String, CodingKey {
        case ok
        case protocolVersion = "protocol_version"
        case cliVersion = "cli_version"
        case buildID = "build_id"
        case errorCode = "error_code"
        case message
    }
}
