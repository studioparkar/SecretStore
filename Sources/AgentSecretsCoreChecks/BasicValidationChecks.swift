import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkPurposeNormalization() throws {
        let raw = "\u{202E}\tCreate\nissue\r" + String(repeating: "x", count: 400)
        let normalized = try PurposeNormalizer.normalize(raw)
        try expect(normalized.hasPrefix("Create issue"), "Purpose prefix was not normalized")
        try expect(normalized.unicodeScalars.count == 300, "Purpose was not capped at 300 scalars")
        try expect(!normalized.unicodeScalars.contains { $0.value == 0x202E }, "Bidi control was not removed")
        try expectThrowsCode(.invalidRequest) { _ = try PurposeNormalizer.normalize("\u{202E}\n\t") }
    }

    static func checkHeaderValidation() throws {
        try expectThrowsCode(.unsafeHeader) { try HTTPValidation.validateAgentHeaders(["authorization": "Bearer bad"], customAuthHeader: nil) }
        try expectThrowsCode(.unsafeHeader) { try HTTPValidation.validateAgentHeaders(["X-Custom-Token": "bad"], customAuthHeader: "x-custom-token") }
        try HTTPValidation.validateAgentHeaders(["Accept": "application/json"], customAuthHeader: nil)
    }

    static func checkURLResolution() throws {
        let url = try HTTPValidation.resolvedURL(baseURL: "https://api.example.com/v1", path: "/repos?a=1")
        try expect(url.scheme == "https", "URL scheme was not HTTPS")
        try expect(url.host == "api.example.com", "URL host changed")
        try expect(url.path == "/repos", "URL path incorrect")
        try expect(url.query == "a=1", "URL query incorrect")
        try expectThrowsCode(.invalidURL) { _ = try HTTPValidation.resolvedURL(baseURL: "http://api.example.com", path: "/repos") }
        try expectThrowsCode(.invalidURL) { _ = try HTTPValidation.resolvedURL(baseURL: "https://api.example.com", path: "repos") }
        try expectThrowsCode(.invalidURL) { _ = try HTTPValidation.resolvedURL(baseURL: "https://api.example.com", path: "/repos#fragment") }
    }

    static func checkRedaction() throws {
        let secret = "tok_secret_123456"
        let context = RedactionContext(secrets: [secret], customAuthHeaderName: "X-Private-Token")
        let encoded = Data(secret.utf8).base64EncodedString()
        let percentEncoded = secret.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? secret
        let text = "raw=\(secret) bearer=Bearer \(secret) b64=\(encoded) pct=\(percentEncoded)"
        let result = Redactor.redact(text, context: context)
        try expect(!result.text.contains(secret), "Redacted text still contains raw secret")
        try expect(!result.text.contains(encoded), "Redacted text still contains base64 secret")
        try expect(result.replacements >= 3, "Expected at least 3 redactions")
        let headers = Redactor.redactHeaders([
            "Content-Type": "application/json",
            "Set-Cookie": "a=b",
            "X-Trace": secret,
            "X-Private-Token": "hidden"
        ], context: context)
        try expect(headers.headers["content-type"] == "application/json", "Safe header missing")
        try expect(headers.headers["set-cookie"] == nil, "Sensitive Set-Cookie was not removed")
        try expect(headers.headers["x-private-token"] == nil, "Custom auth header was not removed")
        try expect(headers.headers["x-trace"] == "[REDACTED_SECRET]", "Header secret was not redacted")
    }

    static func checkRotationReminderPolicy() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let lastRotated = now.addingTimeInterval(-90 * 24 * 60 * 60)
        try expect(RotationReminderPolicy.nextRotationDate(lastRotatedAt: now, intervalDays: nil) == nil, "Nil rotation interval should not produce a next date")
        try expect(RotationReminderPolicy.state(now: now, lastRotatedAt: now, intervalDays: nil, snoozedUntil: nil) == .off, "Nil rotation interval should be off")
        try expect(RotationReminderPolicy.state(now: now, lastRotatedAt: lastRotated, intervalDays: 90, snoozedUntil: nil) == .due, "90-day interval should be due exactly at 90 days")

        let upcomingLastRotated = now.addingTimeInterval(-77 * 24 * 60 * 60)
        try expect(RotationReminderPolicy.state(now: now, lastRotatedAt: upcomingLastRotated, intervalDays: 90, snoozedUntil: nil) == .upcoming, "Rotation should be upcoming inside the 14-day window")

        let snoozedUntil = now.addingTimeInterval(7 * 24 * 60 * 60)
        try expect(RotationReminderPolicy.state(now: now, lastRotatedAt: lastRotated, intervalDays: 90, snoozedUntil: snoozedUntil) == .snoozed, "Snoozed due item should report snoozed")

        try expect(RotationReminderPolicy.defaultIntervalDays(fromStoredValue: nil) == 90, "Missing default rotation setting should parse as 90")
        try expect(RotationReminderPolicy.defaultIntervalDays(fromStoredValue: "30") == 30, "Allowed rotation setting did not parse")
        try expect(RotationReminderPolicy.defaultIntervalDays(fromStoredValue: "off") == nil, "Off rotation setting did not parse")
        try expect(RotationReminderPolicy.defaultIntervalDays(fromStoredValue: "17") == 90, "Invalid rotation setting should fall back to 90")
    }

}
