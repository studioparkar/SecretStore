import Foundation
import Security

public struct InspectedSecretMaterial: Sendable, Equatable {
    public var metadata: [String: String]
    public var byteCount: Int
    public var sha256: String
    public var publicFingerprint: String?

    public init(metadata: [String: String], byteCount: Int, sha256: String, publicFingerprint: String?) {
        self.metadata = metadata
        self.byteCount = byteCount
        self.sha256 = sha256
        self.publicFingerprint = publicFingerprint
    }
}

public enum SecretMaterialValidationError: Error, LocalizedError, Equatable, Sendable {
    case emptyMaterial
    case missingMetadata(String)
    case invalidIssuerID
    case invalidTeamID
    case invalidServiceAccountJSON
    case invalidServiceAccountTokenURI
    case invalidPEMUTF8
    case missingPEMBlock
    case unterminatedPEMBlock(String)
    case encryptedPEMUnsupported
    case invalidPEMBase64
    case unsupportedPEMLabel(String)
    case unsupportedKeyAlgorithm(expected: String, actual: String?)
    case unsupportedEllipticCurve(String?)
    case malformedDER(String)
    case missingECPublicKey
    case keyImportFailed(String)
    case publicFingerprintUnavailable

    public var errorDescription: String? {
        switch self {
        case .emptyMaterial:
            "The selected file is empty."
        case .missingMetadata(let key):
            "\(Self.metadataDisplayName(key)) is required."
        case .invalidIssuerID:
            "Issuer ID must be a valid UUID from App Store Connect API Keys."
        case .invalidTeamID:
            "Team ID must be the 10-character Apple Developer Team ID."
        case .invalidServiceAccountJSON:
            "The selected file is not a valid Google service account JSON object."
        case .invalidServiceAccountTokenURI:
            "Google service account token_uri must be an HTTPS URL."
        case .invalidPEMUTF8:
            "The selected key file is not valid UTF-8 PEM text."
        case .missingPEMBlock:
            "The selected file does not contain a PEM private-key block."
        case .unterminatedPEMBlock(let label):
            "The PEM \(label) block is missing its matching END line."
        case .encryptedPEMUnsupported:
            "Encrypted PEM private keys are not supported. Import an unencrypted API key file from the provider."
        case .invalidPEMBase64:
            "The PEM private-key block contains invalid Base64 data."
        case .unsupportedPEMLabel(let label):
            "Unsupported PEM block '\(label)'. Use BEGIN PRIVATE KEY, BEGIN EC PRIVATE KEY, or BEGIN RSA PRIVATE KEY."
        case .unsupportedKeyAlgorithm(let expected, let actual):
            if let actual {
                "The PEM private key uses \(actual), but this operation expects \(expected)."
            } else {
                "The PEM private key uses an unknown algorithm, but this operation expects \(expected)."
            }
        case .unsupportedEllipticCurve(let curve):
            if let curve {
                "The EC private key uses \(curve). App Store Connect and APNs keys must be P-256 (prime256v1/secp256r1)."
            } else {
                "The EC private key uses an unsupported curve. App Store Connect and APNs keys must be P-256 (prime256v1/secp256r1)."
            }
        case .malformedDER(let detail):
            "The private key DER is malformed: \(detail)."
        case .missingECPublicKey:
            "The EC private key is missing embedded public-key coordinates. Export it as an unencrypted PKCS#8 private key PEM."
        case .keyImportFailed(let expected):
            "macOS could not import the private key as \(expected). The file may be damaged or use an unsupported key format."
        case .publicFingerprintUnavailable:
            "macOS imported the private key, but could not derive its public fingerprint."
        }
    }

    public var agentSecretsCode: AgentSecretsErrorCode { .invalidSecretMaterial }

    private static func metadataDisplayName(_ key: String) -> String {
        switch key {
        case "key_id": "Key ID"
        case "issuer_id": "Issuer ID"
        case "team_id": "Team ID"
        case "topic": "Topic"
        case "client_email": "client_email"
        case "private_key_id": "private_key_id"
        case "project_id": "project_id"
        case "token_uri": "token_uri"
        case "private_key": "private_key"
        default: key
        }
    }
}

public enum SecretMaterialInspector {
    public static func inspect(data: Data, materialType: SecretMaterialType, metadata: [String: String]) throws -> InspectedSecretMaterial {
        guard !data.isEmpty else { throw SecretMaterialValidationError.emptyMaterial }

        let inspectedMetadata: [String: String]
        let publicFingerprint: String?

        switch materialType {
        case .appStoreConnectP8:
            guard data.count <= 64 * 1024 else { throw AgentSecretsErrorCode.requestTooLarge }
            let keyID = try required(metadata, key: "key_id")
            let issuerID = try required(metadata, key: "issuer_id")
            guard UUID(uuidString: issuerID) != nil else { throw SecretMaterialValidationError.invalidIssuerID }
            let key = try privateKey(fromPEM: data, preferredKeyTypes: [kSecAttrKeyTypeECSECPrimeRandom as String])
            inspectedMetadata = ["key_id": keyID, "issuer_id": issuerID]
            publicFingerprint = try fingerprint(for: key)
        case .apnsP8:
            guard data.count <= 64 * 1024 else { throw AgentSecretsErrorCode.requestTooLarge }
            let keyID = try required(metadata, key: "key_id")
            let teamID = try required(metadata, key: "team_id")
            let topic = try required(metadata, key: "topic")
            guard teamID.count == 10 else { throw SecretMaterialValidationError.invalidTeamID }
            let key = try privateKey(fromPEM: data, preferredKeyTypes: [kSecAttrKeyTypeECSECPrimeRandom as String])
            inspectedMetadata = ["key_id": keyID, "team_id": teamID, "topic": topic]
            publicFingerprint = try fingerprint(for: key)
        case .googleServiceAccountJSON:
            guard data.count <= 128 * 1024 else { throw AgentSecretsErrorCode.requestTooLarge }
            let object: Any
            do {
                object = try JSONSerialization.jsonObject(with: data)
            } catch {
                throw SecretMaterialValidationError.invalidServiceAccountJSON
            }
            guard let dictionary = object as? [String: Any] else {
                throw SecretMaterialValidationError.invalidServiceAccountJSON
            }
            let clientEmail = try required(dictionary, key: "client_email")
            let privateKeyID = try required(dictionary, key: "private_key_id")
            let projectID = try required(dictionary, key: "project_id")
            let tokenURI = try required(dictionary, key: "token_uri")
            let privateKeyPEM = try required(dictionary, key: "private_key")
            guard URL(string: tokenURI)?.scheme?.lowercased() == "https" else {
                throw SecretMaterialValidationError.invalidServiceAccountTokenURI
            }
            let key = try privateKey(fromPEM: Data(privateKeyPEM.utf8), preferredKeyTypes: [kSecAttrKeyTypeRSA as String, kSecAttrKeyTypeECSECPrimeRandom as String])
            inspectedMetadata = [
                "client_email": clientEmail,
                "private_key_id": privateKeyID,
                "project_id": projectID,
                "token_uri": tokenURI
            ]
            publicFingerprint = try fingerprint(for: key)
        case .genericPEMPrivateKey:
            guard data.count <= 64 * 1024 else { throw AgentSecretsErrorCode.requestTooLarge }
            let key = try privateKey(fromPEM: data, preferredKeyTypes: [kSecAttrKeyTypeECSECPrimeRandom as String, kSecAttrKeyTypeRSA as String])
            inspectedMetadata = metadata
            publicFingerprint = try fingerprint(for: key)
        }

        return InspectedSecretMaterial(
            metadata: inspectedMetadata,
            byteCount: data.count,
            sha256: Digest.sha256Hex(data),
            publicFingerprint: publicFingerprint
        )
    }

    public static func privateKey(fromPEM data: Data, preferredKeyTypes: [String]) throws -> SecKey {
        guard let text = String(data: data, encoding: .utf8) else {
            throw SecretMaterialValidationError.invalidPEMUTF8
        }

        let block = try decodePEM(text)
        let expected = expectedDescription(for: preferredKeyTypes)
        var actualAlgorithm: String?
        var attemptedImport = false

        for keyType in preferredKeyTypes {
            let candidates = try keyCandidates(from: block, keyType: keyType, actualAlgorithm: &actualAlgorithm)
            for candidate in candidates {
                attemptedImport = true
                if let key = createPrivateKey(data: candidate.data, keyType: keyType, keySizeInBits: candidate.keySizeInBits) {
                    return key
                }
            }
        }

        if attemptedImport {
            throw SecretMaterialValidationError.keyImportFailed(expected)
        }

        throw SecretMaterialValidationError.unsupportedKeyAlgorithm(expected: expected, actual: actualAlgorithm)
    }

    private static func required(_ metadata: [String: String], key: String) throws -> String {
        guard let value = metadata[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else {
            throw SecretMaterialValidationError.missingMetadata(key)
        }
        return value
    }

    private static func required(_ dictionary: [String: Any], key: String) throws -> String {
        guard let value = dictionary[key] as? String, !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw SecretMaterialValidationError.missingMetadata(key)
        }
        return value
    }

    private static func decodePEM(_ string: String) throws -> PEMBlock {
        let beginPrefix = "-----BEGIN "
        let endPrefix = "-----END "
        var label: String?
        var base64 = ""
        var foundEnd = false

        for rawLine in string.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }

            if let currentLabel = label {
                if line == "\(endPrefix)\(currentLabel)-----" {
                    foundEnd = true
                    break
                }
                if line.hasPrefix("-----") {
                    throw SecretMaterialValidationError.unterminatedPEMBlock(currentLabel)
                }
                base64 += line
                continue
            }

            guard line.hasPrefix(beginPrefix), line.hasSuffix("-----") else {
                continue
            }

            let start = line.index(line.startIndex, offsetBy: beginPrefix.count)
            let end = line.index(line.endIndex, offsetBy: -5)
            let currentLabel = String(line[start..<end])
            if currentLabel == "ENCRYPTED PRIVATE KEY" {
                throw SecretMaterialValidationError.encryptedPEMUnsupported
            }
            guard Self.supportedPEMLabels.contains(currentLabel) else {
                throw SecretMaterialValidationError.unsupportedPEMLabel(currentLabel)
            }
            label = currentLabel
        }

        guard let label else { throw SecretMaterialValidationError.missingPEMBlock }
        guard foundEnd else { throw SecretMaterialValidationError.unterminatedPEMBlock(label) }
        guard let der = Data(base64Encoded: base64), !der.isEmpty else {
            throw SecretMaterialValidationError.invalidPEMBase64
        }
        return PEMBlock(label: label, der: der)
    }

    private static func keyCandidates(from block: PEMBlock, keyType: String, actualAlgorithm: inout String?) throws -> [KeyCandidate] {
        if keyType == kSecAttrKeyTypeECSECPrimeRandom as String {
            return try ecKeyCandidates(from: block, actualAlgorithm: &actualAlgorithm)
        }
        if keyType == kSecAttrKeyTypeRSA as String {
            return try rsaKeyCandidates(from: block, actualAlgorithm: &actualAlgorithm)
        }
        return []
    }

    private static func ecKeyCandidates(from block: PEMBlock, actualAlgorithm: inout String?) throws -> [KeyCandidate] {
        switch block.label {
        case "EC PRIVATE KEY":
            let candidate = try appleECPrivateKey(fromSEC1DER: block.der, curveOIDOverride: nil)
            return [candidate, KeyCandidate(data: block.der, keySizeInBits: candidate.keySizeInBits)]
        case "RSA PRIVATE KEY":
            actualAlgorithm = "RSA"
            return []
        case "PRIVATE KEY":
            do {
                let pkcs8 = try parsePKCS8(block.der)
                guard pkcs8.algorithmOID == OID.ecPublicKey else {
                    actualAlgorithm = algorithmDescription(forOID: pkcs8.algorithmOID)
                    return []
                }
                let candidate = try appleECPrivateKey(fromSEC1DER: pkcs8.privateKey, curveOIDOverride: pkcs8.parametersOID)
                return [
                    candidate,
                    KeyCandidate(data: pkcs8.privateKey, keySizeInBits: candidate.keySizeInBits),
                    KeyCandidate(data: block.der, keySizeInBits: candidate.keySizeInBits)
                ]
            } catch let error as SecretMaterialValidationError {
                if let rawCandidate = rawAppleECPrivateKeyCandidate(block.der) {
                    return [rawCandidate]
                }
                throw error
            }
        default:
            actualAlgorithm = block.label
            return []
        }
    }

    private static func rsaKeyCandidates(from block: PEMBlock, actualAlgorithm: inout String?) throws -> [KeyCandidate] {
        switch block.label {
        case "RSA PRIVATE KEY":
            return [KeyCandidate(data: block.der, keySizeInBits: nil)]
        case "EC PRIVATE KEY":
            actualAlgorithm = "EC"
            return []
        case "PRIVATE KEY":
            let pkcs8 = try parsePKCS8(block.der)
            guard pkcs8.algorithmOID == OID.rsaEncryption else {
                actualAlgorithm = algorithmDescription(forOID: pkcs8.algorithmOID)
                return []
            }
            return [
                KeyCandidate(data: pkcs8.privateKey, keySizeInBits: nil),
                KeyCandidate(data: block.der, keySizeInBits: nil)
            ]
        default:
            actualAlgorithm = block.label
            return []
        }
    }

    private static func rawAppleECPrivateKeyCandidate(_ data: Data) -> KeyCandidate? {
        guard let first = data.first, first == 0x04 else { return nil }
        switch data.count {
        case 97:
            return KeyCandidate(data: data, keySizeInBits: 256)
        case 145:
            return KeyCandidate(data: data, keySizeInBits: 384)
        case 199:
            return KeyCandidate(data: data, keySizeInBits: 521)
        default:
            return nil
        }
    }

    private static func appleECPrivateKey(fromSEC1DER der: Data, curveOIDOverride: String?) throws -> KeyCandidate {
        let sec1 = try parseSEC1ECPrivateKey(der)
        let curveOID = sec1.curveOID ?? curveOIDOverride
        let curve = try curveInformation(curveOID: curveOID, scalarByteCount: sec1.privateScalar.count)
        let scalar = try normalizedScalar(sec1.privateScalar, byteCount: curve.coordinateByteCount)
        guard let publicKey = sec1.publicKey else {
            throw SecretMaterialValidationError.missingECPublicKey
        }
        guard publicKey.count == 1 + (2 * curve.coordinateByteCount), publicKey.first == 0x04 else {
            throw SecretMaterialValidationError.malformedDER("EC public key is not an uncompressed point for \(curve.description)")
        }

        var raw = Data()
        raw.reserveCapacity(publicKey.count + scalar.count)
        raw.append(publicKey)
        raw.append(scalar)
        return KeyCandidate(data: raw, keySizeInBits: curve.keySizeInBits)
    }

    private static func normalizedScalar(_ scalar: Data, byteCount: Int) throws -> Data {
        if scalar.count == byteCount { return scalar }
        if scalar.count < byteCount {
            var padded = Data(repeating: 0, count: byteCount - scalar.count)
            padded.append(scalar)
            return padded
        }
        if scalar.count == byteCount + 1, scalar.first == 0 {
            return Data(scalar.dropFirst())
        }
        throw SecretMaterialValidationError.malformedDER("EC private scalar has an unexpected length")
    }

    private static func parsePKCS8(_ der: Data) throws -> PKCS8PrivateKey {
        var top = DERReader(data: der)
        let sequence = try top.readElement(tag: 0x30)
        try top.requireEnd()

        var reader = DERReader(data: sequence.value)
        _ = try reader.readElement(tag: 0x02)

        let algorithmSequence = try reader.readElement(tag: 0x30)
        var algorithmReader = DERReader(data: algorithmSequence.value)
        let algorithmOID = try decodeOID(algorithmReader.readElement(tag: 0x06).value)
        var parametersOID: String?
        if !algorithmReader.isAtEnd {
            let parameters = try algorithmReader.readElement()
            if parameters.tag == 0x06 {
                parametersOID = try decodeOID(parameters.value)
            }
        }

        let privateKey = try reader.readElement(tag: 0x04).value
        return PKCS8PrivateKey(algorithmOID: algorithmOID, parametersOID: parametersOID, privateKey: privateKey)
    }

    private static func parseSEC1ECPrivateKey(_ der: Data) throws -> SEC1ECPrivateKey {
        var top = DERReader(data: der)
        let sequence = try top.readElement(tag: 0x30)
        try top.requireEnd()

        var reader = DERReader(data: sequence.value)
        _ = try reader.readElement(tag: 0x02)
        let privateScalar = try reader.readElement(tag: 0x04).value
        var curveOID: String?
        var publicKey: Data?

        while !reader.isAtEnd {
            let element = try reader.readElement()
            switch element.tag {
            case 0xA0:
                var parametersReader = DERReader(data: element.value)
                let oid = try parametersReader.readElement(tag: 0x06)
                curveOID = try decodeOID(oid.value)
            case 0xA1:
                var publicKeyReader = DERReader(data: element.value)
                let bitString = try publicKeyReader.readElement(tag: 0x03)
                publicKey = try decodeBitString(bitString.value)
            default:
                break
            }
        }

        return SEC1ECPrivateKey(privateScalar: privateScalar, publicKey: publicKey, curveOID: curveOID)
    }

    private static func decodeBitString(_ data: Data) throws -> Data {
        guard !data.isEmpty else {
            throw SecretMaterialValidationError.malformedDER("BIT STRING is empty")
        }
        guard data[data.startIndex] == 0 else {
            throw SecretMaterialValidationError.malformedDER("BIT STRING has unused bits")
        }
        return Data(data.dropFirst())
    }

    private static func decodeOID(_ data: Data) throws -> String {
        guard !data.isEmpty else {
            throw SecretMaterialValidationError.malformedDER("OBJECT IDENTIFIER is empty")
        }

        var components: [UInt64] = []
        let first = UInt64(data[data.startIndex])
        if first < 40 {
            components.append(0)
            components.append(first)
        } else if first < 80 {
            components.append(1)
            components.append(first - 40)
        } else {
            components.append(2)
            components.append(first - 80)
        }

        var value: UInt64 = 0
        var hasContinuation = false
        for byte in data.dropFirst() {
            value = (value << 7) | UInt64(byte & 0x7F)
            hasContinuation = byte & 0x80 != 0
            if !hasContinuation {
                components.append(value)
                value = 0
            }
        }
        guard !hasContinuation else {
            throw SecretMaterialValidationError.malformedDER("OBJECT IDENTIFIER ended mid-component")
        }

        return components.map(String.init).joined(separator: ".")
    }

    private static func createPrivateKey(data: Data, keyType: String, keySizeInBits: Int?) -> SecKey? {
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: keyType,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate
        ]
        if let keySizeInBits {
            attributes[kSecAttrKeySizeInBits as String] = keySizeInBits
        }
        return SecKeyCreateWithData(data as CFData, attributes as CFDictionary, nil)
    }

    private static func fingerprint(for privateKey: SecKey) throws -> String {
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              let publicData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw SecretMaterialValidationError.publicFingerprintUnavailable
        }
        return Digest.sha256Hex(publicData)
    }

    private static func curveInformation(curveOID: String?, scalarByteCount: Int) throws -> CurveInformation {
        switch curveOID {
        case OID.prime256v1:
            CurveInformation(coordinateByteCount: 32, keySizeInBits: 256, description: "P-256")
        case OID.secp384r1:
            CurveInformation(coordinateByteCount: 48, keySizeInBits: 384, description: "P-384")
        case OID.secp521r1:
            CurveInformation(coordinateByteCount: 66, keySizeInBits: 521, description: "P-521")
        case .some(let oid):
            throw SecretMaterialValidationError.unsupportedEllipticCurve(curveDescription(forOID: oid))
        case .none:
            switch scalarByteCount {
            case ...32:
                CurveInformation(coordinateByteCount: 32, keySizeInBits: 256, description: "P-256")
            case 33...48:
                CurveInformation(coordinateByteCount: 48, keySizeInBits: 384, description: "P-384")
            case 49...66:
                CurveInformation(coordinateByteCount: 66, keySizeInBits: 521, description: "P-521")
            default:
                throw SecretMaterialValidationError.unsupportedEllipticCurve(nil)
            }
        }
    }

    private static func expectedDescription(for keyTypes: [String]) -> String {
        let descriptions = keyTypes.map { keyType in
            if keyType == kSecAttrKeyTypeECSECPrimeRandom as String {
                return "an EC private key"
            }
            if keyType == kSecAttrKeyTypeRSA as String {
                return "an RSA private key"
            }
            return "a supported private key"
        }
        switch descriptions.count {
        case 0:
            return "a supported private key"
        case 1:
            return descriptions[0]
        default:
            return descriptions.dropLast().joined(separator: ", ") + ", or " + descriptions.last!
        }
    }

    private static func algorithmDescription(forOID oid: String) -> String {
        switch oid {
        case OID.ecPublicKey:
            "EC"
        case OID.rsaEncryption:
            "RSA"
        default:
            "algorithm OID \(oid)"
        }
    }

    private static func curveDescription(forOID oid: String) -> String {
        switch oid {
        case OID.prime256v1:
            "P-256 (prime256v1/secp256r1)"
        case OID.secp384r1:
            "P-384 (secp384r1)"
        case OID.secp521r1:
            "P-521 (secp521r1)"
        default:
            "curve OID \(oid)"
        }
    }

    private static let supportedPEMLabels: Set<String> = [
        "PRIVATE KEY",
        "EC PRIVATE KEY",
        "RSA PRIVATE KEY"
    ]
}

private struct PEMBlock {
    var label: String
    var der: Data
}

private struct KeyCandidate {
    var data: Data
    var keySizeInBits: Int?
}

private struct PKCS8PrivateKey {
    var algorithmOID: String
    var parametersOID: String?
    var privateKey: Data
}

private struct SEC1ECPrivateKey {
    var privateScalar: Data
    var publicKey: Data?
    var curveOID: String?
}

private struct CurveInformation {
    var coordinateByteCount: Int
    var keySizeInBits: Int
    var description: String
}

private enum OID {
    static let ecPublicKey = "1.2.840.10045.2.1"
    static let rsaEncryption = "1.2.840.113549.1.1.1"
    static let prime256v1 = "1.2.840.10045.3.1.7"
    static let secp384r1 = "1.3.132.0.34"
    static let secp521r1 = "1.3.132.0.35"
}

private struct DERElement {
    var tag: UInt8
    var value: Data
}

private struct DERReader {
    var data: Data
    var offset = 0

    var isAtEnd: Bool {
        offset == data.count
    }

    mutating func readElement(tag expectedTag: UInt8? = nil) throws -> DERElement {
        guard offset < data.count else {
            throw SecretMaterialValidationError.malformedDER("unexpected end of data")
        }

        let tag = data[offset]
        offset += 1
        if let expectedTag, tag != expectedTag {
            throw SecretMaterialValidationError.malformedDER("expected tag 0x\(String(expectedTag, radix: 16)), found 0x\(String(tag, radix: 16))")
        }

        let length = try readLength()
        guard length >= 0, offset + length <= data.count else {
            throw SecretMaterialValidationError.malformedDER("length extends past end of data")
        }

        let value = data.subdata(in: offset..<(offset + length))
        offset += length
        return DERElement(tag: tag, value: value)
    }

    mutating func requireEnd() throws {
        guard isAtEnd else {
            throw SecretMaterialValidationError.malformedDER("trailing bytes after DER object")
        }
    }

    private mutating func readLength() throws -> Int {
        guard offset < data.count else {
            throw SecretMaterialValidationError.malformedDER("missing length")
        }

        let first = Int(data[offset])
        offset += 1
        if first & 0x80 == 0 {
            return first
        }

        let byteCount = first & 0x7F
        guard byteCount > 0, byteCount <= MemoryLayout<Int>.size, offset + byteCount <= data.count else {
            throw SecretMaterialValidationError.malformedDER("invalid length encoding")
        }

        var length = 0
        for _ in 0..<byteCount {
            length = (length << 8) | Int(data[offset])
            offset += 1
        }
        return length
    }
}
