import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkPurposeNormalization() throws {
        let raw = "\u{202E}\tCreate\nissue\r" + String(repeating: "x", count: 400)
        let normalized = try PurposeNormalizer.normalize(raw)
        try expect(normalized.hasPrefix("Create issue"), "Purpose prefix was not normalized")
        try expect(normalized.unicodeScalars.count == 300, "Purpose was not capped at 300 scalars")
        try expect(
            !normalized.unicodeScalars.contains { $0.value == 0x202E },
            "Bidi control was not removed")
        try expectThrowsCode(.invalidRequest) {
            _ = try PurposeNormalizer.normalize("\u{202E}\n\t")
        }
    }

    static func checkHeaderValidation() throws {
        try expectThrowsCode(.unsafeHeader) {
            try HTTPValidation.validateAgentHeaders(
                ["authorization": "Bearer bad"], customAuthHeader: nil)
        }
        try expectThrowsCode(.unsafeHeader) {
            try HTTPValidation.validateAgentHeaders(
                ["X-Custom-Token": "bad"], customAuthHeader: "x-custom-token")
        }
        try HTTPValidation.validateAgentHeaders(
            ["Accept": "application/json"], customAuthHeader: nil)
    }

    static func checkURLResolution() throws {
        let url = try HTTPValidation.resolvedURL(
            baseURL: "https://api.example.com/v1", path: "/repos?a=1")
        try expect(url.scheme == "https", "URL scheme was not HTTPS")
        try expect(url.host == "api.example.com", "URL host changed")
        try expect(url.path == "/repos", "URL path incorrect")
        try expect(url.query == "a=1", "URL query incorrect")
        try expectThrowsCode(.invalidURL) {
            _ = try HTTPValidation.resolvedURL(baseURL: "http://api.example.com", path: "/repos")
        }
        try expectThrowsCode(.invalidURL) {
            _ = try HTTPValidation.resolvedURL(baseURL: "https://api.example.com", path: "repos")
        }
        try expectThrowsCode(.invalidURL) {
            _ = try HTTPValidation.resolvedURL(
                baseURL: "https://api.example.com", path: "/repos#fragment")
        }
    }

    static func checkRedaction() throws {
        let secret = #"aa?aa>+/="\end!!"#
        let context = RedactionContext(
            secrets: [secret, "fixture-trace-key"], customAuthHeaderName: "X-Private-Token",
            additionalSensitiveHeaderNames: [" X-Session "]
        )
        let base64 = Data(secret.utf8).base64EncodedString()
        let urlSafe = base64.replacingOccurrences(of: "+", with: "-").replacingOccurrences(
            of: "/", with: "_")
        let variants = [
            secret, "aa%3Faa%3E%2B%2F%3D%22%5Cend%21%21",
            #"aa?aa>+\/=\"\\end!!"#, #"aa?aa>+/=\"\\end!!"#,
            base64, base64.trimmingCharacters(in: CharacterSet(charactersIn: "=")),
            urlSafe, urlSafe.trimmingCharacters(in: CharacterSet(charactersIn: "=")),
            Data("Bearer \(secret)".utf8).base64EncodedString(),
        ]
        for variant in variants {
            let result = try Redactor.redact("before \(variant) after", context: context)
            try expect(
                result.text == "before [REDACTED_SECRET] after",
                "Encoded credential survived body redaction")
            try expect(
                result.applied && result.replacements == 1, "Encoded redaction was not counted once"
            )
            let headers = try Redactor.redactHeaders(
                ["X-Trace": "before \(variant) after"], context: context)
            try expect(
                headers.headers["x-trace"] == Redactor.replacement,
                "Header containing credential was only partially masked")
        }
        let echo = try Redactor.redact("Bearer \(secret) and \(secret)", context: context)
        try expect(
            echo.text == "Bearer [REDACTED_SECRET] and [REDACTED_SECRET]" && echo.replacements == 2,
            "Bearer echo redaction failed")
        let headers = try Redactor.redactHeaders(
            [
                "Content-Type": "application/json",
                "Set-Cookie": "a=b",
                "X-Fixture-Trace-Key": "ordinary value",
                "X-Session": "opaque",
                "X-Private-Token": "hidden",
            ], context: context)
        try expect(headers.headers["content-type"] == "application/json", "Safe header missing")
        try expect(headers.headers["set-cookie"] == nil, "Sensitive Set-Cookie was not removed")
        try expect(headers.headers["x-private-token"] == nil, "Custom auth header was not removed")
        try expect(
            headers.headers["x-session"] == nil, "Additional sensitive header was not removed")
        try expect(
            headers.headers["x-fixture-trace-key"] == nil, "Header name disclosed a credential")

        for secrets in [[], [""], [secret, "abc"], ["REDACTED_SECRET"]] {
            let invalid = RedactionContext(secrets: secrets)
            try expectThrowsCode(.redactionFailed) {
                _ = try Redactor.redact("unverified", context: invalid)
            }
            try expectThrowsCode(.redactionFailed) {
                _ = try Redactor.redactHeaders([:], context: invalid)
            }
        }
        try expectThrowsCode(.redactionFailed) {
            _ = try Redactor.redactHeaders(["X-Trace": "line one\r\nline two"], context: context)
        }
        try expectThrowsCode(.redactionFailed) {
            _ = try Redactor.redact("aa%3faa%3E%2b%2F%3d%22%5cend!!", context: context)
        }
        try expectThrowsCode(.redactionFailed) {
            _ = try Redactor.redactHeaders(["X-Test": "fix%74ure-trace-key"], context: context)
        }
        try expectThrowsCode(.redactionFailed) {
            _ = try Redactor.redact(#"{"echo":"fix\u0074ure-trace-key"}"#, context: context)
        }

        try expect(
            Redactor.sanitizeMetadata("Inspect build") == "Inspect build",
            "Safe audit label was lost")
        try expect(
            Redactor.sanitizeMetadata("/v1/jobs?first=one&other=two")
                == "/v1/jobs?[REDACTED_SECRET]", "Query values survived audit sanitization")
        for metadata in [
            "Authorization: Bearer multi word", "basic short", "Cookie: a=b; other=value",
            #"{"api_key":"multi word"}"#, "fixture ghp_short", "sk-test", "eyJfixture.a.b",
            "ordinary\u{202E}misleading", "label\ncontinued", "Bearer%20encoded",
        ] {
            try expect(
                Redactor.sanitizeMetadata(metadata) == Redactor.replacement,
                "Unsafe audit metadata survived sanitization")
        }
    }

    static func checkRotationReminderPolicy() throws {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let lastRotated = now.addingTimeInterval(-90 * 24 * 60 * 60)
        try expect(
            RotationReminderPolicy.nextRotationDate(lastRotatedAt: now, intervalDays: nil) == nil,
            "Nil rotation interval should not produce a next date")
        try expect(
            RotationReminderPolicy.state(
                now: now, lastRotatedAt: now, intervalDays: nil, snoozedUntil: nil) == .off,
            "Nil rotation interval should be off")
        try expect(
            RotationReminderPolicy.state(
                now: now, lastRotatedAt: lastRotated, intervalDays: 90, snoozedUntil: nil) == .due,
            "90-day interval should be due exactly at 90 days")

        let upcomingLastRotated = now.addingTimeInterval(-77 * 24 * 60 * 60)
        try expect(
            RotationReminderPolicy.state(
                now: now, lastRotatedAt: upcomingLastRotated, intervalDays: 90, snoozedUntil: nil)
                == .upcoming, "Rotation should be upcoming inside the 14-day window")

        let snoozedUntil = now.addingTimeInterval(7 * 24 * 60 * 60)
        try expect(
            RotationReminderPolicy.state(
                now: now, lastRotatedAt: lastRotated, intervalDays: 90, snoozedUntil: snoozedUntil)
                == .snoozed, "Snoozed due item should report snoozed")

        try expect(
            RotationReminderPolicy.defaultIntervalDays(fromStoredValue: nil) == 90,
            "Missing default rotation setting should parse as 90")
        try expect(
            RotationReminderPolicy.defaultIntervalDays(fromStoredValue: "30") == 30,
            "Allowed rotation setting did not parse")
        try expect(
            RotationReminderPolicy.defaultIntervalDays(fromStoredValue: "off") == nil,
            "Off rotation setting did not parse")
        try expect(
            RotationReminderPolicy.defaultIntervalDays(fromStoredValue: "17") == 90,
            "Invalid rotation setting should fall back to 90")
    }

}
