import Foundation

public struct RedactionResult: Sendable, Equatable {
    public var text: String
    public var applied: Bool
    public var replacements: Int

    public init(text: String, applied: Bool, replacements: Int) {
        self.text = text
        self.applied = applied
        self.replacements = replacements
    }
}

public struct HeaderRedactionResult: Sendable, Equatable {
    public var headers: [String: String]
    public var applied: Bool
    public var replacements: Int

    public init(headers: [String: String], applied: Bool, replacements: Int) {
        self.headers = headers
        self.applied = applied
        self.replacements = replacements
    }
}

public struct RedactionContext: Sendable, Equatable {
    public var secrets: [String]
    public var customAuthHeaderName: String?
    public var additionalSensitiveHeaderNames: Set<String>

    public init(
        secrets: [String], customAuthHeaderName: String? = nil,
        additionalSensitiveHeaderNames: Set<String> = []
    ) {
        self.secrets = secrets
        self.customAuthHeaderName = customAuthHeaderName
        self.additionalSensitiveHeaderNames = additionalSensitiveHeaderNames
    }
}

public enum Redactor {
    public static let replacement = "[REDACTED_SECRET]"

    private static let baselineSensitiveHeaders: Set<String> = [
        "authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "x-auth-token",
    ]

    private static let unreserved = CharacterSet(
        charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")

    public static func candidates(for secrets: [String]) throws -> [String] {
        guard !secrets.isEmpty else { throw AgentSecretsErrorCode.redactionFailed }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        var output: [String] = []

        func append(_ value: String) {
            // Swift String equality folds canonically equivalent Unicode; literal echoes need both byte sequences.
            if !output.contains(where: { $0.utf8.elementsEqual(value.utf8) }) {
                output.append(value)
            }
        }

        for secret in secrets {
            guard secret.trimmingCharacters(in: .whitespacesAndNewlines).count >= 8
            else {
                throw AgentSecretsErrorCode.redactionFailed
            }
            // The broker normally supplies the raw credential and its Bearer form together.
            let bearer = "Bearer \(secret)"
            let needsBearer =
                !secret.hasPrefix("Bearer ")
                && !secrets.contains(where: { $0.utf8.elementsEqual(bearer.utf8) })
            for value in needsBearer ? [secret, bearer] : [secret] {
                guard let percent = value.addingPercentEncoding(withAllowedCharacters: unreserved),
                    let json = try? encoder.encode(value), json.first == 0x22, json.last == 0x22,
                    let escaped = String(data: json.dropFirst().dropLast(), encoding: .utf8)
                else {
                    throw AgentSecretsErrorCode.redactionFailed
                }
                append(value)
                append(percent)
                append(escaped)
                append(escaped.replacingOccurrences(of: "/", with: "\\/"))

                let base64 = Data(value.utf8).base64EncodedString()
                let urlSafe = base64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(
                    of: "/", with: "_")
                for encoded in [base64, urlSafe, base64.replacingOccurrences(of: "/", with: "\\/")]
                {
                    append(encoded)
                    append(encoded.trimmingBase64Padding())
                }
            }
        }
        guard !containsCandidate(in: replacement, candidates: output) else {
            throw AgentSecretsErrorCode.redactionFailed
        }
        // Match a whole credential before a shorter credential or its unpadded form can hide it.
        return output.sorted { $0.utf8.count > $1.utf8.count }
    }

    public static func redact(_ text: String, context: RedactionContext) throws -> RedactionResult {
        let candidates = try candidates(for: context.secrets)
        var output: NSMutableString?
        var replacements = 0
        for candidate in candidates {
            if output == nil, text.range(of: candidate, options: .literal) == nil { continue }
            let buffer = output ?? NSMutableString(string: text)
            let bearer =
                candidate.hasPrefix("Bearer ")
                && context.secrets.contains(String(candidate.dropFirst(7)))
            replacements += buffer.replaceOccurrences(
                of: candidate, with: bearer ? "Bearer \(replacement)" : replacement,
                options: .literal, range: NSRange(location: 0, length: buffer.length)
            )
            output = buffer
        }
        let result = output.map { $0 as String } ?? text
        try verifyEscapes(in: result, candidates: candidates)
        guard replacements > 0 else {
            return RedactionResult(text: text, applied: false, replacements: 0)
        }
        guard !containsCandidate(in: result, candidates: candidates) else {
            throw AgentSecretsErrorCode.redactionFailed
        }
        return RedactionResult(text: result, applied: true, replacements: replacements)
    }

    public static func redactHeaders(_ headers: [String: String], context: RedactionContext) throws
        -> HeaderRedactionResult
    {
        let candidates = try candidates(for: context.secrets)
        let sensitiveHeaders = sensitiveHeaderNames(context: context)
        var output: [String: String] = [:]
        var replacements = 0
        var applied = false
        for (name, value) in headers {
            let normalizedName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard HTTPValidation.validateHeaderName(normalizedName) else {
                throw AgentSecretsErrorCode.redactionFailed
            }
            if sensitiveHeaders.contains(normalizedName)
                || candidates.contains(where: {
                    normalizedName.range(of: $0, options: [.literal, .caseInsensitive]) != nil
                })
            {
                applied = true
                continue
            }
            if containsCandidate(in: value, candidates: candidates) {
                output[normalizedName] = replacement
                replacements += 1
                applied = true
            } else {
                guard value.rangeOfCharacter(from: .newlines) == nil else {
                    throw AgentSecretsErrorCode.redactionFailed
                }
                try verifyEscapes(in: value, candidates: candidates)
                output[normalizedName] = value
            }
        }
        return HeaderRedactionResult(headers: output, applied: applied, replacements: replacements)
    }

    public static func sensitiveHeaderNames(context: RedactionContext) -> Set<String> {
        var names = baselineSensitiveHeaders.union(
            context.additionalSensitiveHeaderNames.map {
                $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            })
        if let custom = context.customAuthHeaderName?.trimmingCharacters(
            in: .whitespacesAndNewlines), !custom.isEmpty
        {
            names.insert(custom.lowercased())
        }
        return names
    }

    private static func containsCandidate(in value: String, candidates: [String]) -> Bool {
        candidates.contains { value.range(of: $0, options: .literal) != nil }
    }

    // Non-canonical escapes can hide credentials from literal matching. Verify the
    // decoded text too, but never substitute that text for the server's response.
    private static func verifyEscapes(in value: String, candidates: [String]) throws {
        var decoded = value
        if value.contains("\\u") || value.contains("\\/") {
            let decoder = JSONDecoder()
            decoded = try value.replacing(#/(?:\\(?:u[0-9a-fA-F]{4}|["\\/bfnrt]))+/#) { match in
                let literal = Data("\"\(match.output)\"".utf8)
                guard let unescaped = try? decoder.decode(String.self, from: literal) else {
                    throw AgentSecretsErrorCode.redactionFailed
                }
                return unescaped
            }
            guard !containsCandidate(in: decoded, candidates: candidates) else {
                throw AgentSecretsErrorCode.redactionFailed
            }
        }
        if decoded.utf8.contains(0x25), decoded.firstMatch(of: /%[0-9a-fA-F]{2}/) != nil {
            guard let plain = decoded.removingPercentEncoding,
                !containsCandidate(in: plain, candidates: candidates)
            else {
                throw AgentSecretsErrorCode.redactionFailed
            }
        }
    }

    // Audit labels have no credential context. Reject ambiguous text as a whole rather than
    // guessing where a value ends (e.g. a multi-word Authorization or Cookie header).
    private static let unsafeMetadata = try? NSRegularExpression(
        pattern: #"""
            [^\p{L}\p{N}\x20.,!()/'\[\]_-]
            | authorization | cookie | keychain | pass(?:word|phrase) | private[-_ ]?key
            | (?:api|access|auth|signing|session|client)[-_ ]?(?:key|token|secret)
            | (?:bearer|basic|token|secret|credential|auth)(?:[\x20_-]+|$)
            | github_pat_ | gh[pousr]_ | glpat- | xox[baprs]- | (?:sk|rk|tok)[-_]
            | (?:AKIA|ASIA|AIza|eyJ)[a-z0-9_-]{4,} | ya29\.
            | [a-z0-9_-]{32,} | [a-z0-9]{20,}
            """#,
        options: [.caseInsensitive, .allowCommentsAndWhitespace]
    )

    public static func sanitizeMetadata(_ value: String) -> String {
        guard value.utf8.count <= 4096, let unsafeMetadata else { return replacement }
        let query = value.firstIndex(of: "?")
        let label = query.map { String(value[..<$0]) } ?? value
        let range = NSRange(label.startIndex..<label.endIndex, in: label)
        guard unsafeMetadata.firstMatch(in: label, range: range) == nil else { return replacement }
        return query == nil ? label : "\(label)?\(replacement)"
    }
}

extension String {
    fileprivate func trimmingBase64Padding() -> String {
        var copy = self
        while copy.last == "=" { copy.removeLast() }
        return copy
    }
}
