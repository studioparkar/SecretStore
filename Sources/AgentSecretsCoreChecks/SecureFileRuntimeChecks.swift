import AgentSecretsCore
import Foundation
import Security

extension AgentSecretsCoreChecks {
    static func checkSecureFileMaterialInspectionAndJWT() throws {
        let pem = try makeECP8PEM()
        let metadata = ["key_id": "ABC123DEFG", "issuer_id": UUID().uuidString]
        try expect(SecureFileMetadataAutofill.suggestedKeyID(fileURL: URL(fileURLWithPath: "/tmp/AuthKey_ABC123DEFG.p8")) == "ABC123DEFG", "P8 filename did not suggest key ID")
        try expect(SecureFileMetadataAutofill.suggestedKeyID(fileURL: URL(fileURLWithPath: "/tmp/not-a-key.p8")) == nil, "Non-AuthKey filename should not suggest key ID")
        let serviceAccountJSON = Data("""
        {"client_email":"agent@example.iam.gserviceaccount.com","private_key_id":"kid123","project_id":"agent-project","token_uri":"https://oauth2.googleapis.com/token"}
        """.utf8)
        let serviceAccountPreview = SecureFileMetadataAutofill.googleServiceAccountPreview(data: serviceAccountJSON)
        try expect(serviceAccountPreview?.clientEmail == "agent@example.iam.gserviceaccount.com", "Google service account preview did not read client email")
        try expect(AgentSecretsErrorCode.invalidSecretMaterial.errorDescription == AgentSecretsErrorCode.invalidSecretMaterial.message, "AgentSecretsErrorCode localized description is not user-facing")
        try expect(SecretMaterialValidationError.invalidIssuerID.errorDescription?.contains("UUID") == true, "Specific secure material validation message should explain invalid issuer IDs")
        do {
            _ = try SecretMaterialInspector.inspect(data: Data(pem.utf8), materialType: .appStoreConnectP8, metadata: ["key_id": "ABC123DEFG", "issuer_id": "not-a-uuid"])
            throw CheckFailure(description: "Invalid ASC issuer ID unexpectedly succeeded")
        } catch let error as SecretMaterialValidationError {
            try expect(error == .invalidIssuerID, "Invalid ASC issuer ID should fail with a specific validation error")
        }
        do {
            _ = try SecretMaterialInspector.inspect(data: Data("not a pem".utf8), materialType: .appStoreConnectP8, metadata: metadata)
            throw CheckFailure(description: "Invalid ASC PEM unexpectedly succeeded")
        } catch let error as SecretMaterialValidationError {
            try expect(error == .missingPEMBlock, "Invalid ASC PEM should fail with a specific missing PEM block error")
        }
        let inspected = try SecretMaterialInspector.inspect(data: Data(pem.utf8), materialType: .appStoreConnectP8, metadata: metadata)
        try expect(inspected.byteCount > 0, "Secure file inspection returned empty byte count")
        try expect(inspected.sha256.count == 64, "Secure file SHA-256 length incorrect")
        try expect(inspected.publicFingerprint != nil, "Secure file fingerprint missing")

        let privateKey = try SecretMaterialInspector.privateKey(fromPEM: Data(pem.utf8), preferredKeyTypes: [kSecAttrKeyTypeECSECPrimeRandom as String])
        let jwt = try JWTSigner.signES256(
            header: ["alg": "ES256", "kid": "ABC123DEFG", "typ": "JWT"],
            payload: ["iss": metadata["issuer_id"]!, "iat": Int(Date.now.timeIntervalSince1970), "exp": Int(Date.now.timeIntervalSince1970) + 1200, "aud": "appstoreconnect-v1"],
            privateKey: privateKey
        )
        try expect(jwt.split(separator: ".").count == 3, "JWT signer did not return a 3-part token")
    }

    static func checkSecureFileListingAndFingerprintOperation() async throws {
        let pem = try makeECP8PEM()
        let file = SecureFileRecord(
            id: "sfl_fixture",
            displayName: "ASC Main",
            materialType: .appStoreConnectP8,
            encryptedBlobPath: "ignored",
            byteCount: pem.utf8.count,
            sha256: Digest.sha256Hex(Data(pem.utf8)),
            publicFingerprint: "pub_fixture",
            metadata: ["key_id": "ABC123DEFG", "issuer_id": UUID().uuidString]
        )
        let runtime = CheckRuntime(profiles: [], secureFiles: [file], secureFileBytes: [file.id: Data(pem.utf8)])
        let lockedAttemptRecorder = LockedVaultAttemptRecorder()
        await runtime.setApprovalOutcome(.allowOnce)
        let broker = LocalBroker(vaultState: runtime, profiles: runtime, secureFiles: runtime, agents: runtime, exactRules: ExactRules(persistence: runtime), approvals: runtime, secureFileApprovals: runtime, secrets: runtime, secureFileMaterials: runtime, receipts: runtime, inFlight: runtime, secureFileInFlight: runtime, lockedVaultAttemptHandler: { attempt in
            await lockedAttemptRecorder.record(attempt)
        })
        let peer = IPCPeer(uid: getuid(), gid: getgid(), pid: getpid(), executablePath: "/usr/bin/agent-secrets", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil)
        let identity = ProcessIdentity(pid: getpid(), parentPID: getppid(), uid: getuid(), executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "fixture-agent-files", displayName: "zsh", persistentRulesAllowed: true, reparented: false)

        let files = await broker.handleFiles(peer: peer, identity: identity)
        try expect(files.ok, "Secure file list response was not OK")
        try expect(files.files.count == 1, "Secure file list did not return the fixture file")

        await runtime.setLocked(true)
        let locked = await broker.handleOperateSecureFile(
            SecureFileOperationRequest(target: file.id, operation: .publicFingerprint, purpose: "Inspect secure file while locked"),
            peer: peer,
            identity: identity
        )
        try expect(locked.ok == false && locked.errorCode == .vaultLocked, "Locked secure-file operation did not return VAULT_LOCKED")
        let lockedAttempts = await lockedAttemptRecorder.snapshot()
        try expect(lockedAttempts.count == 1, "Locked secure-file operation should notify once")
        switch lockedAttempts[0].target {
        case .secureFileOperation(let targetNameOrID, let operation):
            try expect(targetNameOrID == file.id, "Locked secure-file notification did not preserve target")
            try expect(operation == .publicFingerprint, "Locked secure-file notification did not preserve operation type")
        default:
            throw CheckFailure(description: "Locked secure-file operation produced the wrong notification target kind")
        }

        await runtime.setLocked(false)
        let response = await broker.handleOperateSecureFile(
            SecureFileOperationRequest(target: file.id, operation: .publicFingerprint, purpose: "Inspect secure file"),
            peer: peer,
            identity: identity
        )
        try expect(response.ok, "Secure file fingerprint operation failed")
        try expect(response.fingerprint?.id == file.id, "Secure file fingerprint response missing file payload")
        try expect(response.secretExposed == false, "Secure file operation marked secret_exposed true")
    }

    static func checkSecureFileVaultLifecycleAndEdgeCases() async throws {
        do {
            let tempDB = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("AgentSecretsSecureFiles-\(UUID().uuidString).sqlite")
            let tempDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("AgentSecretsSecureFiles-\(UUID().uuidString)", isDirectory: true)
            defer {
                try? FileManager.default.removeItem(at: tempDB)
                try? FileManager.default.removeItem(at: tempDirectory)
            }
            try FileManager.default.createDirectory(at: tempDirectory, withIntermediateDirectories: true)

            let keychain = KeychainStore(
                secretService: "com.agentsecrets.secure-files.secret.\(UUID().uuidString)",
                lockService: "com.agentsecrets.secure-files.lock.\(UUID().uuidString)",
                secureFileKeyService: "com.agentsecrets.secure-files.key.\(UUID().uuidString)"
            )
            let store = try MetadataStore(url: tempDB)
            let vault = try SecureFileVault(metadata: store, keychain: keychain)
            let mutations = SecretCustodyMutations(profileMetadata: store, profileSecrets: keychain, receiptAudit: ReceiptAudit(writer: store), secureFileMetadata: store, secureFileMaterials: vault)

            let firstPEM = try makeECP8PEM()
            let firstURL = tempDirectory.appendingPathComponent("demo-asc.p8")
            try Data(firstPEM.utf8).write(to: firstURL)
            let firstMetadata = ["key_id": "CHECKASC01", "issuer_id": UUID().uuidString]
            let imported = try await mutations.importSecureFile(from: firstURL, displayName: "Demo ASC", materialType: .appStoreConnectP8, metadata: firstMetadata, rotationIntervalDays: 60)
            let loaded = try await vault.loadSecretBytes(fileID: imported.id)
            try expect(loaded == Data(firstPEM.utf8), "Secure file vault did not round-trip imported bytes")
            try expect(imported.rotationIntervalDays == 60, "Imported secure file did not persist requested rotation interval")
            try expect(imported.lastRotatedAt != nil, "Imported secure file did not set lastRotatedAt")
            let importedLastRotatedAt = try requireDate(imported.lastRotatedAt, "Imported secure file missing lastRotatedAt")

            do {
                _ = try await mutations.updateSecureFileMetadata(fileID: imported.id, displayName: "Renamed ASC", metadata: ["key_id": "CHECKASC01", "issuer_id": "not-a-uuid"])
                throw CheckFailure(description: "Invalid secure file metadata unexpectedly succeeded")
            } catch let error as SecretMaterialValidationError {
                try expect(error == .invalidIssuerID, "Invalid metadata should fail with a specific issuer ID validation error")
            }

            let unchanged = try await store.secureFile(id: imported.id)
            try expect(unchanged?.displayName == "Demo ASC", "Failed metadata update should not mutate display name")

            let validUpdate = try await mutations.updateSecureFileMetadata(fileID: imported.id, displayName: "Renamed ASC", metadata: firstMetadata)
            try expect(validUpdate.displayName == "Renamed ASC", "Valid metadata update did not persist new display name")
            try expect(abs(validUpdate.lastRotatedAt?.timeIntervalSince(importedLastRotatedAt) ?? 1) < 0.001, "Metadata-only secure file update changed lastRotatedAt")
            let snoozed = try await store.updateSecureFileRotationReminder(fileID: imported.id, intervalDays: 60, snoozedUntil: Date().addingTimeInterval(7 * 24 * 60 * 60))
            try expect(snoozed.rotationSnoozedUntil != nil, "Secure file reminder snooze did not persist")

            let agent = AgentProfile(displayName: "check-agent", executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "abc", fingerprintHash: "secure-file-fp")
            try await store.upsertAgentProfile(agent)
            let operationRule = SecureFileOperationRule(agentID: agent.id, secretFileID: imported.id, materialType: .appStoreConnectP8, operationType: .publicFingerprint, operationDescriptorSHA256: "desc", inputSHA256: nil, fileVersion: imported.version, scope: .persistentExact)
            try await store.upsertOperationRule(operationRule)

            let secondPEM = try makeECP8PEM()
            let secondURL = tempDirectory.appendingPathComponent("demo-asc-replaced.p8")
            try Data(secondPEM.utf8).write(to: secondURL)
            let replacementDate = importedLastRotatedAt.addingTimeInterval(3600)
            let replaced = try await mutations.replaceSecureFile(imported, from: secondURL, metadata: firstMetadata, now: replacementDate)
            try expect(replaced.rotationIntervalDays == 60, "Replacing a secure file did not preserve rotation interval")
            try expect(abs(replaced.lastRotatedAt?.timeIntervalSince(replacementDate) ?? 1) < 0.001, "Replacing a secure file did not update lastRotatedAt")
            try expect(replaced.rotationSnoozedUntil == nil, "Replacing a secure file did not clear snooze")
            try expect(replaced.version == imported.version + 1, "Replacing a secure file should increment its version")

            let operationRules = try await store.listOperationRules(secretFileID: imported.id, includeRevoked: true)
            try expect(operationRules.contains(where: { $0.id == operationRule.id && $0.revokedAt != nil }), "Replacing a secure file should revoke saved operation rules")

            var disabled = replaced
            disabled.status = .disabled
            try await store.upsertSecureFile(disabled)
            do {
                _ = try await vault.loadSecretBytes(fileID: disabled.id)
                throw CheckFailure(description: "Disabled secure file unexpectedly loaded")
            } catch let error as AgentSecretsErrorCode {
                try expect(error == .secureFileDisabled, "Disabled secure file should fail with SECURE_FILE_DISABLED")
            }

            disabled.status = .active
            try await store.upsertSecureFile(disabled)
            let reloaded = try await vault.loadSecretBytes(fileID: disabled.id)

            try expect(reloaded == Data(secondPEM.utf8), "Reloaded secure file did not match replaced bytes")

            let blobURL = try AgentSecretsPaths.secureFilesDirectory().appendingPathComponent(disabled.encryptedBlobPath)
            try await mutations.deleteSecureFile(disabled)
            try expect(!FileManager.default.fileExists(atPath: blobURL.path), "Secure file delete should remove encrypted blob")
            do {
                _ = try await keychain.loadSecureFileKey(fileID: disabled.id)
                throw CheckFailure(description: "Deleted secure file key still present in Keychain")
            } catch let error as KeychainStoreError {
                try expect(error == .itemNotFound, "Deleted secure file key should be removed from Keychain")
            }

            let listed = try await vault.listFiles(includeDeleted: true)
            try expect(listed.contains(where: { $0.id == disabled.id && $0.status == .deleted }), "Soft deleted secure file should remain as deleted metadata")
        } catch let error as KeychainStoreError where error == .unexpectedStatus(-34018) {
            print("Secure file vault runtime check skipped: host process lacks Keychain entitlement (-34018).")
        }
    }

    static func makeECP8PEM() throws -> String {
        var error: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256
        ]
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            if let error { throw error.takeRetainedValue() as Error }
            throw CheckFailure(description: "Could not generate EC private key")
        }
        guard let data = SecKeyCopyExternalRepresentation(privateKey, &error) as Data? else {
            if let error { throw error.takeRetainedValue() as Error }
            throw CheckFailure(description: "Could not export EC private key")
        }
        guard data.count == 97, data.first == 0x04 else {
            throw CheckFailure(description: "Unexpected EC private key external representation")
        }

        let publicKey = data.prefix(65)
        let privateScalar = data.suffix(32)
        let sec1 = derSequence([
            derInteger(0),
            derOctetString(Data(privateScalar)),
            derTagged(1, derBitString(Data(publicKey)))
        ])
        let algorithm = derSequence([
            derOID([1, 2, 840, 10045, 2, 1]),
            derOID([1, 2, 840, 10045, 3, 1, 7])
        ])
        let pkcs8 = derSequence([
            derInteger(0),
            algorithm,
            derOctetString(sec1)
        ])
        return pem(label: "PRIVATE KEY", der: pkcs8)
    }

    private static func pem(label: String, der: Data) -> String {
        let base64 = der.base64EncodedString()
        let lines = stride(from: 0, to: base64.count, by: 64).map { index -> String in
            let start = base64.index(base64.startIndex, offsetBy: index)
            let end = base64.index(start, offsetBy: min(64, base64.count - index))
            return String(base64[start..<end])
        }
        return (["-----BEGIN \(label)-----"] + lines + ["-----END \(label)-----", ""]).joined(separator: "\n")
    }

    private static func derSequence(_ elements: [Data]) -> Data {
        der(tag: 0x30, content: elements.reduce(into: Data()) { $0.append($1) })
    }

    private static func derTagged(_ tagNumber: UInt8, _ content: Data) -> Data {
        der(tag: 0xA0 + tagNumber, content: content)
    }

    private static func derInteger(_ value: UInt8) -> Data {
        der(tag: 0x02, content: Data([value]))
    }

    private static func derOctetString(_ value: Data) -> Data {
        der(tag: 0x04, content: value)
    }

    private static func derBitString(_ value: Data) -> Data {
        var content = Data([0])
        content.append(value)
        return der(tag: 0x03, content: content)
    }

    private static func derOID(_ components: [Int]) -> Data {
        precondition(components.count >= 2)
        var content = Data([UInt8((components[0] * 40) + components[1])])
        for component in components.dropFirst(2) {
            var encoded = [UInt8(component & 0x7F)]
            var value = component >> 7
            while value > 0 {
                encoded.insert(UInt8((value & 0x7F) | 0x80), at: 0)
                value >>= 7
            }
            content.append(contentsOf: encoded)
        }

        return der(tag: 0x06, content: content)
    }

    private static func der(tag: UInt8, content: Data) -> Data {
        var data = Data([tag])
        data.append(derLength(content.count))
        data.append(content)
        return data
    }

    private static func derLength(_ length: Int) -> Data {
        if length < 128 {
            return Data([UInt8(length)])
        }

        var bytes: [UInt8] = []
        var value = length
        while value > 0 {
            bytes.insert(UInt8(value & 0xFF), at: 0)
            value >>= 8
        }
        var encoded = Data([0x80 | UInt8(bytes.count)])
        encoded.append(contentsOf: bytes)
        return encoded
    }
}
