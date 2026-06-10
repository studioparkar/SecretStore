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

    public init(secrets: [String], customAuthHeaderName: String? = nil, additionalSensitiveHeaderNames: Set<String> = []) {
        self.secrets = secrets
        self.customAuthHeaderName = customAuthHeaderName
        self.additionalSensitiveHeaderNames = additionalSensitiveHeaderNames
    }
}

public enum Redactor {
    public static let replacement = "[REDACTED_SECRET]"

    private static let baselineSensitiveHeaders: Set<String> = [
        "authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key", "x-auth-token"
    ]

    public static func candidates(for secrets: [String]) -> [String] {
        var seen = Set<String>()
        var output: [String] = []
        for secret in secrets {
            guard secret.count >= 4 else { continue }
            append(secret, seen: &seen, output: &output)
            append("Bearer \(secret)", seen: &seen, output: &output)
            append(percentEncoded(secret), seen: &seen, output: &output)
            append(jsonEscaped(secret), seen: &seen, output: &output)

            let data = Data(secret.utf8)
            let standardPadded = data.base64EncodedString()
            append(standardPadded, seen: &seen, output: &output)
            append(standardPadded.trimmingBase64Padding(), seen: &seen, output: &output)
            let urlSafePadded = standardPadded.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            append(urlSafePadded, seen: &seen, output: &output)
            append(urlSafePadded.trimmingBase64Padding(), seen: &seen, output: &output)
        }
        return output.filter { $0.count >= 4 }
    }

    public static func redact(_ text: String, context: RedactionContext) -> RedactionResult {
        var redacted = text
        var replacements = 0
        for candidate in candidates(for: context.secrets) {
            let count = redacted.countOccurrences(of: candidate)
            if count > 0 {
                redacted = redacted.replacingOccurrences(of: candidate, with: replacement)
                replacements += count
            }
        }
        return RedactionResult(text: redacted, applied: replacements > 0, replacements: replacements)
    }

    public static func redactHeaders(_ headers: [String: String], context: RedactionContext) -> HeaderRedactionResult {
        let sensitiveHeaders = sensitiveHeaderNames(context: context)
        var output: [String: String] = [:]
        var replacements = 0
        var applied = false
        for (name, value) in headers {
            let normalizedName = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !normalizedName.isEmpty else { continue }
            if sensitiveHeaders.contains(normalizedName) {
                applied = true
                continue
            }
            let redacted = redact(value, context: context)
            replacements += redacted.replacements
            applied = applied || redacted.applied
            output[normalizedName] = redacted.text
        }
        return HeaderRedactionResult(headers: output, applied: applied, replacements: replacements)
    }

    public static func sensitiveHeaderNames(context: RedactionContext) -> Set<String> {
        var names = baselineSensitiveHeaders.union(context.additionalSensitiveHeaderNames.map { $0.lowercased() })
        if let custom = context.customAuthHeaderName?.trimmingCharacters(in: .whitespacesAndNewlines), !custom.isEmpty {
            names.insert(custom.lowercased())
        }
        return names
    }

    private static func append(_ value: String?, seen: inout Set<String>, output: inout [String]) {
        guard let value, value.count >= 4, seen.insert(value).inserted else { return }
        output.append(value)
    }

    private static func percentEncoded(_ value: String) -> String? {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return value.addingPercentEncoding(withAllowedCharacters: allowed)
    }

    private static func jsonEscaped(_ value: String) -> String? {
        guard let data = try? JSONEncoder().encode(value), let encoded = String(data: data, encoding: .utf8), encoded.count >= 2 else {
            return nil
        }
        return String(encoded.dropFirst().dropLast())
    }
}

private extension String {
    func trimmingBase64Padding() -> String {
        var copy = self
        while copy.last == "=" { copy.removeLast() }
        return copy
    }

    func countOccurrences(of needle: String) -> Int {
        guard !needle.isEmpty else { return 0 }
        var count = 0
        var searchStart = startIndex
        while let range = range(of: needle, options: [], range: searchStart..<endIndex) {
            count += 1
            searchStart = range.upperBound
        }
        return count
    }
}
