import Foundation

public enum SecureFileMaterialCatalog {
    public struct MetadataField: Identifiable, Sendable, Equatable {
        public var storageKey: String
        public var label: String

        public var id: String { storageKey }

        public init(storageKey: String, label: String) {
            self.storageKey = storageKey
            self.label = label
        }
    }

    public struct AutofillResult: Sendable, Equatable {
        public var metadataValues: [String: String]
        public var googlePreview: SecureFileMetadataAutofill.GoogleServiceAccountPreview?
        public var suggestedDisplayName: String?

        public init(
            metadataValues: [String: String],
            googlePreview: SecureFileMetadataAutofill.GoogleServiceAccountPreview?,
            suggestedDisplayName: String?
        ) {
            self.metadataValues = metadataValues
            self.googlePreview = googlePreview
            self.suggestedDisplayName = suggestedDisplayName
        }
    }

    public static func metadataFields(for materialType: SecretMaterialType) -> [MetadataField] {
        switch materialType {
        case .appStoreConnectP8:
            [
                MetadataField(storageKey: "key_id", label: "Key ID"),
                MetadataField(storageKey: "issuer_id", label: "Issuer ID")
            ]
        case .apnsP8:
            [
                MetadataField(storageKey: "key_id", label: "Key ID"),
                MetadataField(storageKey: "team_id", label: "Team ID"),
                MetadataField(storageKey: "topic", label: "Topic")
            ]
        case .googleServiceAccountJSON, .genericPEMPrivateKey:
            []
        }
    }

    public static func metadataValues(for materialType: SecretMaterialType, from rawValues: [String: String]) -> [String: String] {
        let allowedKeys = Set(metadataFields(for: materialType).map(\.storageKey))
        return rawValues.reduce(into: [String: String]()) { result, entry in
            if allowedKeys.contains(entry.key) {
                result[entry.key] = entry.value
            }
        }
    }

    public static func supportingLines(for materialType: SecretMaterialType, googlePreview: SecureFileMetadataAutofill.GoogleServiceAccountPreview?) -> [String] {
        switch materialType {
        case .appStoreConnectP8:
            return ["The Key ID is auto-filled from Apple filenames like AuthKey_ABC123DEFG.p8. The Issuer ID is not stored in the .p8 file; copy it from App Store Connect API Keys."]
        case .apnsP8:
            return ["The Key ID is auto-filled from Apple filenames like AuthKey_ABC123DEFG.p8. Team ID comes from your Apple Developer account. Topic is usually the app bundle identifier."]
        case .googleServiceAccountJSON:
            guard let googlePreview else {
                return ["Choose a Google service account JSON file. SecretStore reads client email, private key ID, project ID, and token URI from the file."]
            }
            return [
                "Google service account metadata will be read from the JSON file.",
                "Client: \(googlePreview.clientEmail)",
                "Project: \(googlePreview.projectID)",
                "Private key ID: \(googlePreview.privateKeyID)",
                "Token URI: \(googlePreview.tokenURI)"
            ]
        case .genericPEMPrivateKey:
            return ["No extra metadata is required. SecretStore validates the PEM and records only the public fingerprint."]
        }
    }

    public static func warningMessages(for materialType: SecretMaterialType, metadataValues: [String: String]) -> [String] {
        switch materialType {
        case .appStoreConnectP8:
            if normalized(metadataValues["issuer_id"]).isEmpty {
                return ["Issuer ID is required for App Store Connect .p8 imports and cannot be inferred from the file."]
            }
            return []
        case .apnsP8:
            if normalized(metadataValues["team_id"]).isEmpty || normalized(metadataValues["topic"]).isEmpty {
                return ["Team ID and Topic are required for APNs .p8 imports and cannot be inferred from the file."]
            }
            return []
        case .googleServiceAccountJSON, .genericPEMPrivateKey:
            return []
        }
    }

    public static func preflightValidationMessage(
        for materialType: SecretMaterialType,
        metadataValues: [String: String],
        fileChosen: Bool,
        googlePreview: SecureFileMetadataAutofill.GoogleServiceAccountPreview?
    ) -> String? {
        guard fileChosen else { return nil }

        switch materialType {
        case .appStoreConnectP8:
            if normalized(metadataValues["key_id"]).isEmpty {
                return "Key ID is required. Choose an AuthKey_<KEYID>.p8 file or enter the Key ID from App Store Connect."
            }
            let issuerID = normalized(metadataValues["issuer_id"])
            if issuerID.isEmpty {
                return "Issuer ID is required. It is not inside the .p8 file; copy it from App Store Connect API Keys."
            }
            if UUID(uuidString: issuerID) == nil {
                return "Issuer ID must be a UUID from App Store Connect API Keys."
            }
        case .apnsP8:
            if normalized(metadataValues["key_id"]).isEmpty {
                return "Key ID is required. Choose an AuthKey_<KEYID>.p8 file or enter the Key ID from Apple Developer Certificates, Identifiers & Profiles."
            }
            let teamID = normalized(metadataValues["team_id"])
            if teamID.isEmpty {
                return "Team ID is required. It is not inside the .p8 file; copy it from your Apple Developer membership."
            }
            if teamID.count != 10 {
                return "Team ID must be the 10-character Apple Developer Team ID."
            }
            if normalized(metadataValues["topic"]).isEmpty {
                return "Topic is required for APNs. Use the app bundle identifier that will send pushes."
            }
        case .googleServiceAccountJSON:
            if googlePreview == nil {
                return "Choose a valid Google service account JSON file. It must include client_email, private_key_id, project_id, token_uri, and private_key."
            }
        case .genericPEMPrivateKey:
            break
        }
        return nil
    }

    public static func invalidSecretMaterialMessage(for materialType: SecretMaterialType) -> String {
        switch materialType {
        case .appStoreConnectP8:
            return "Could not validate the App Store Connect .p8 file or metadata. Use the AuthKey_<KEYID>.p8 private key and a valid Issuer ID UUID from App Store Connect API Keys."
        case .apnsP8:
            return "Could not validate the APNs .p8 file or metadata. Use the AuthKey_<KEYID>.p8 private key, the 10-character Team ID, and the app bundle identifier as Topic."
        case .googleServiceAccountJSON:
            return "Could not validate the Google service account JSON. It must include client_email, private_key_id, project_id, token_uri, and private_key."
        case .genericPEMPrivateKey:
            return "Could not validate the PEM private key. Use a supported RSA or EC PEM private key."
        }
    }

    public static func autofill(
        materialType: SecretMaterialType,
        fileURL: URL,
        fileData: Data?,
        existingMetadataValues: [String: String],
        allowReplacement: Bool
    ) -> AutofillResult {
        var values = existingMetadataValues
        var googlePreview: SecureFileMetadataAutofill.GoogleServiceAccountPreview?
        var suggestedDisplayName: String?

        switch materialType {
        case .appStoreConnectP8, .apnsP8:
            if let suggestedKeyID = SecureFileMetadataAutofill.suggestedKeyID(fileURL: fileURL),
               allowReplacement || normalized(values["key_id"]).isEmpty {
                values["key_id"] = suggestedKeyID
            }
        case .googleServiceAccountJSON:
            guard let fileData else {
                return AutofillResult(metadataValues: values, googlePreview: nil, suggestedDisplayName: nil)
            }
            googlePreview = SecureFileMetadataAutofill.googleServiceAccountPreview(data: fileData)
            suggestedDisplayName = googlePreview?.projectID
        case .genericPEMPrivateKey:
            break
        }

        return AutofillResult(
            metadataValues: Self.metadataValues(for: materialType, from: values),
            googlePreview: googlePreview,
            suggestedDisplayName: suggestedDisplayName
        )
    }

    public static func detectMaterialType(filename: String, data: Data) -> SecretMaterialType? {
        switch fileExtension(of: filename) {
        case "json":
            return .googleServiceAccountJSON
        case "p8":
            return .appStoreConnectP8
        case "pem", "key":
            return .genericPEMPrivateKey
        default:
            break
        }
        if looksLikeGoogleServiceAccountJSON(data) {
            return .googleServiceAccountJSON
        }
        if containsPEMPrivateKeyBlock(data) {
            return .genericPEMPrivateKey
        }
        return nil
    }

    private static func fileExtension(of filename: String) -> String {
        URL(fileURLWithPath: filename).pathExtension.lowercased()
    }

    private static func looksLikeGoogleServiceAccountJSON(_ data: Data) -> Bool {
        guard let object = try? JSONSerialization.jsonObject(with: data),
              let dictionary = object as? [String: Any] else {
            return false
        }
        return dictionary["client_email"] != nil && dictionary["private_key"] != nil
    }

    private static func containsPEMPrivateKeyBlock(_ data: Data) -> Bool {
        guard let text = String(data: data, encoding: .utf8) else { return false }
        return text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----")
    }

    private static func normalized(_ rawValue: String?) -> String {
        rawValue?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }
}
