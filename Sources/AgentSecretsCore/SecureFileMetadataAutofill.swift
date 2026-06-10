import Foundation

public enum SecureFileMetadataAutofill {
    public struct GoogleServiceAccountPreview: Sendable, Equatable {
        public let clientEmail: String
        public let privateKeyID: String
        public let projectID: String
        public let tokenURI: String

        public init(clientEmail: String, privateKeyID: String, projectID: String, tokenURI: String) {
            self.clientEmail = clientEmail
            self.privateKeyID = privateKeyID
            self.projectID = projectID
            self.tokenURI = tokenURI
        }
    }

    public static func suggestedKeyID(fileURL: URL) -> String? {
        let stem = fileURL.deletingPathExtension().lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !stem.isEmpty else { return nil }
        if stem.hasPrefix("AuthKey_") {
            let suffix = String(stem.dropFirst("AuthKey_".count))
            return normalizedIdentifier(suffix)
        }
        return nil
    }

    public static func googleServiceAccountPreview(data: Data) -> GoogleServiceAccountPreview? {
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let dictionary = object as? [String: Any],
              let clientEmail = normalizedString(dictionary["client_email"] as? String),
              let privateKeyID = normalizedString(dictionary["private_key_id"] as? String),
              let projectID = normalizedString(dictionary["project_id"] as? String),
              let tokenURI = normalizedString(dictionary["token_uri"] as? String) else {
            return nil
        }
        return GoogleServiceAccountPreview(clientEmail: clientEmail, privateKeyID: privateKeyID, projectID: projectID, tokenURI: tokenURI)
    }

    private static func normalizedIdentifier(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let allowed = CharacterSet.alphanumerics
        guard trimmed.unicodeScalars.allSatisfy(allowed.contains(_:)) else { return nil }
        return trimmed
    }

    private static func normalizedString(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}
