import Foundation
import Security

public enum JWTSigner {
    public static func signES256(header: [String: String], payload: [String: Any], privateKey: SecKey) throws -> String {
        let headerData = try JSONSerialization.data(withJSONObject: header.sortedByKeyDictionary)
        let payloadData = try JSONSerialization.data(withJSONObject: payload.sortedByKeyDictionary)
        let headerPart = base64URLEncoded(headerData)
        let payloadPart = base64URLEncoded(payloadData)
        let signingInput = Data("\(headerPart).\(payloadPart)".utf8)
        var error: Unmanaged<CFError>?
        guard let derSignature = SecKeyCreateSignature(privateKey, .ecdsaSignatureMessageX962SHA256, signingInput as CFData, &error) as Data? else {
            if let error { throw error.takeRetainedValue() as Error }
            throw AgentSecretsErrorCode.invalidSecretMaterial
        }
        let joseSignature = try joseSignatureFromDER(derSignature, outputSize: 64)
        return "\(headerPart).\(payloadPart).\(base64URLEncoded(joseSignature))"
    }

    public static func base64URLEncoded(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func joseSignatureFromDER(_ der: Data, outputSize: Int) throws -> Data {
        guard der.count > 8, der[0] == 0x30 else { throw AgentSecretsErrorCode.invalidSecretMaterial }
        let values = try decodeECDSADERSignature(der)
        let componentSize = outputSize / 2
        let r = leftPadded(values.r, to: componentSize)
        let s = leftPadded(values.s, to: componentSize)
        return r + s
    }

    private static func decodeECDSADERSignature(_ data: Data) throws -> (r: Data, s: Data) {
        var index = 1
        _ = try readLength(data, index: &index)
        guard index < data.count, data[index] == 0x02 else { throw AgentSecretsErrorCode.invalidSecretMaterial }
        index += 1
        let rLength = try readLength(data, index: &index)
        let rRange = index..<(index + rLength)
        guard rRange.upperBound <= data.count else { throw AgentSecretsErrorCode.invalidSecretMaterial }
        let r = Data(data[rRange])
        index = rRange.upperBound
        guard index < data.count, data[index] == 0x02 else { throw AgentSecretsErrorCode.invalidSecretMaterial }
        index += 1
        let sLength = try readLength(data, index: &index)
        let sRange = index..<(index + sLength)
        guard sRange.upperBound <= data.count else { throw AgentSecretsErrorCode.invalidSecretMaterial }
        let s = Data(data[sRange])
        return (trimmedInteger(r), trimmedInteger(s))
    }

    private static func readLength(_ data: Data, index: inout Int) throws -> Int {
        guard index < data.count else { throw AgentSecretsErrorCode.invalidSecretMaterial }
        let first = Int(data[index])
        index += 1
        if first & 0x80 == 0 { return first }
        let byteCount = first & 0x7F
        guard byteCount > 0, byteCount <= 4, index + byteCount <= data.count else {
            throw AgentSecretsErrorCode.invalidSecretMaterial
        }
        var length = 0
        for _ in 0..<byteCount {
            length = (length << 8) | Int(data[index])
            index += 1
        }
        return length
    }

    private static func trimmedInteger(_ value: Data) -> Data {
        var bytes = value
        while bytes.count > 1, bytes.first == 0 { bytes.removeFirst() }
        return bytes
    }

    private static func leftPadded(_ value: Data, to size: Int) -> Data {
        if value.count >= size { return value.suffix(size) }
        return Data(repeating: 0, count: size - value.count) + value
    }
}

private extension Dictionary where Key == String {
    var sortedByKeyDictionary: [String: Any] {
        keys.sorted().reduce(into: [String: Any]()) { partialResult, key in
            partialResult[key] = self[key]
        }
    }
}
