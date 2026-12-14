import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkSecureFileMaterialCatalog() throws {
        let root = try repositoryRoot()
        let importSheetText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsApp/SecureFileImportSheet.swift"), encoding: .utf8)
        let metadataSheetText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsApp/SecureFileMetadataSheet.swift"), encoding: .utf8)
        let appModelText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/AppModel.swift"),
            encoding: .utf8)
        try expect(
            importSheetText.contains("SecureFileMaterialCatalog"),
            "SecureFileImportSheet should project metadata fields from SecureFileMaterialCatalog")
        try expect(
            metadataSheetText.contains("SecureFileMaterialCatalog"),
            "SecureFileMetadataSheet should project metadata fields from SecureFileMaterialCatalog")
        try expect(
            appModelText.contains("SecureFileMaterialCatalog.invalidSecretMaterialMessage"),
            "AppModel invalid-secret copy should come from SecureFileMaterialCatalog")
        try expect(
            !importSheetText.contains("switch currentMaterialType"),
            "SecureFileImportSheet should not switch over material types directly")
        try expect(
            !metadataSheetText.contains("switch file.materialType"),
            "SecureFileMetadataSheet should not switch over material types directly")
        try expect(
            !appModelText.contains("switch materialType"),
            "AppModel should not switch over material types for invalid-secret copy")

        let ascFields = SecureFileMaterialCatalog.metadataFields(for: .appStoreConnectP8)
        try expect(
            ascFields.map(\.storageKey) == ["key_id", "issuer_id"],
            "App Store Connect metadata fields should come from the catalog")
        let apnsFields = SecureFileMaterialCatalog.metadataFields(for: .apnsP8)
        try expect(
            apnsFields.map(\.storageKey) == ["key_id", "team_id", "topic"],
            "APNs metadata fields should come from the catalog")

        let ascMetadata = SecureFileMaterialCatalog.metadataValues(
            for: .appStoreConnectP8,
            from: [
                "key_id": "ABC123DEFG", "issuer_id": "00000000-0000-0000-0000-000000000000",
                "ignored": "x",
            ])
        try expect(
            ascMetadata == [
                "key_id": "ABC123DEFG", "issuer_id": "00000000-0000-0000-0000-000000000000",
            ], "Catalog should normalize App Store Connect metadata values")
        let apnsMetadata = SecureFileMaterialCatalog.metadataValues(
            for: .apnsP8,
            from: ["key_id": "ABC123DEFG", "team_id": "TEAM123456", "topic": "com.example.app"])
        try expect(
            apnsMetadata == [
                "key_id": "ABC123DEFG", "team_id": "TEAM123456", "topic": "com.example.app",
            ], "Catalog should normalize APNs metadata values")

        let missingIssuer = SecureFileMaterialCatalog.preflightValidationMessage(
            for: .appStoreConnectP8, metadataValues: ["key_id": "ABC123DEFG"], fileChosen: true,
            googlePreview: nil)
        try expect(
            missingIssuer
                == "Issuer ID is required. It is not inside the .p8 file; copy it from App Store Connect API Keys.",
            "Catalog should validate missing App Store Connect issuer id")
        let missingTopic = SecureFileMaterialCatalog.preflightValidationMessage(
            for: .apnsP8, metadataValues: ["key_id": "ABC123DEFG", "team_id": "TEAM123456"],
            fileChosen: true, googlePreview: nil)
        try expect(
            missingTopic
                == "Topic is required for APNs. Use the app bundle identifier that will send pushes.",
            "Catalog should validate missing APNs topic")
        let invalidGoogle = SecureFileMaterialCatalog.preflightValidationMessage(
            for: .googleServiceAccountJSON, metadataValues: [:], fileChosen: true,
            googlePreview: nil)
        try expect(
            invalidGoogle
                == "Choose a valid Google service account JSON file. It must include client_email, private_key_id, project_id, token_uri, and private_key.",
            "Catalog should validate Google preview requirements")

        let keyAutofill = SecureFileMaterialCatalog.autofill(
            materialType: .appStoreConnectP8,
            fileURL: URL(fileURLWithPath: "/tmp/AuthKey_ABC123DEFG.p8"),
            fileData: nil,
            existingMetadataValues: [:],
            allowReplacement: true
        )
        try expect(
            keyAutofill.metadataValues["key_id"] == "ABC123DEFG",
            "Catalog should autofill App Store Connect key ids from filenames")

        let googleJSON = Data(
            #"{"client_email":"bot@example.com","private_key_id":"pkid","project_id":"proj","token_uri":"https://oauth2.googleapis.com/token","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"}"#
                .utf8)
        let googleAutofill = SecureFileMaterialCatalog.autofill(
            materialType: .googleServiceAccountJSON,
            fileURL: URL(fileURLWithPath: "/tmp/service-account.json"),
            fileData: googleJSON,
            existingMetadataValues: [:],
            allowReplacement: false
        )
        try expect(
            googleAutofill.googlePreview?.projectID == "proj",
            "Catalog should surface Google preview metadata")
        try expect(
            googleAutofill.suggestedDisplayName == "proj",
            "Catalog should suggest Google project id as the display name")
        try expect(
            SecureFileMaterialCatalog.invalidSecretMaterialMessage(for: .genericPEMPrivateKey)
                .contains("PEM private key"), "Catalog should provide invalid-material copy")

        let googleServiceAccountJSON = Data(
            #"{"client_email":"bot@example.com","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"}"#
                .utf8)
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(
                filename: "service-account.json", data: googleServiceAccountJSON)
                == .googleServiceAccountJSON,
            "Detection should map .json files to Google service account material")
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(
                filename: "AuthKey_ABC123DEFG.p8", data: Data("ignored".utf8))
                == .appStoreConnectP8,
            "Detection should map .p8 files to App Store Connect material")
        let pemContent = Data("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n".utf8)
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(filename: "key.pem", data: pemContent)
                == .genericPEMPrivateKey, "Detection should map .pem files to generic PEM material")
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(filename: "private.key", data: pemContent)
                == .genericPEMPrivateKey, "Detection should map .key files to generic PEM material")
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(filename: "untitled", data: pemContent)
                == .genericPEMPrivateKey,
            "Detection should sniff PEM private-key content without an extension")
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(
                filename: "untitled", data: googleServiceAccountJSON) == .googleServiceAccountJSON,
            "Detection should sniff Google service account content without an extension")
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(
                filename: "notes.txt", data: Data("hello world".utf8)) == nil,
            "Detection should reject unsupported files")
        try expect(
            SecureFileMaterialCatalog.detectMaterialType(
                filename: "config.json", data: Data(#"{"unrelated":true}"#.utf8))
                == .googleServiceAccountJSON,
            "Detection should trust the .json extension even without service-account keys")

        try expect(
            importSheetText.contains(".onDrop"),
            "SecureFileImportSheet should accept dragged files via .onDrop")
        let secureFilesViewText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsApp/SecureFilesView.swift"), encoding: .utf8)
        try expect(
            secureFilesViewText.contains(".onDrop"),
            "SecureFilesView should accept dragged files via .onDrop")
    }

    static func checkSecureFileOperationCatalog() async throws {
        let root = try repositoryRoot()
        let brokerText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/LocalBroker.swift"),
            encoding: .utf8)
        try expect(
            brokerText.contains("SecureFileOperationCatalog"),
            "LocalBroker should use the secure-file operation catalog seam")
        try expect(
            !brokerText.contains("api.appstoreconnect.apple.com"),
            "LocalBroker should not own operation-specific base hosts")
        let cliText = try String(
            contentsOf: root.appendingPathComponent("Sources/AgentSecretsCLI/main.swift"),
            encoding: .utf8)
        try expect(
            cliText.contains("SecureFileOperationCatalog.validateRequestEnvelope"),
            "CLI secure-file validation should use the shared catalog helper")

        let catalogText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsCore/SecureFileOperationCatalog.swift"), encoding: .utf8)
        try expect(
            catalogText.contains("SecureFileOperationSpec"),
            "Secure-file operations should be modeled as operation specs behind the catalog seam")
        try expect(
            !catalogText.contains("switch request.operation"),
            "Catalog should dispatch to operation specs instead of owning operation-specific switch logic"
        )
        try expect(
            !catalogText.contains("SecureFileOperationExecutorKind"),
            "Catalog should not route operations through an executor enum")
        try expect(
            !catalogText.contains("SecureFileOperationApprovalFacts.defaults"),
            "Operation approval facts should live inside the operation specs")
        let operatorText = try String(
            contentsOf: root.appendingPathComponent(
                "Sources/AgentSecretsCore/DefaultSecureFileOperator.swift"), encoding: .utf8)
        try expect(
            !operatorText.contains("switch plan.executor"),
            "Operation execution dispatch should live with the operation specs")
        let catalog = SecureFileOperationCatalog(
            appStoreConnectExecutor: DefaultSecureFileOperator(
                httpClient: HTTPBrokerClient(protocolClasses: [AppStoreConnectEchoURLProtocol.self])
            ))
        let agentFingerprint = "catalog-agent-fp"
        let genericFile = SecureFileRecord(
            id: "sfl_catalog_generic", displayName: "Generic", materialType: .genericPEMPrivateKey,
            encryptedBlobPath: "ignored", byteCount: 10, sha256: String(repeating: "e", count: 64),
            publicFingerprint: "pub_generic", metadata: [:])
        let fingerprintRequest = SecureFileOperationRequest(
            target: genericFile.id, operation: .publicFingerprint,
            purpose: "Read public fingerprint")
        let fingerprintPlan = try catalog.prepare(
            request: fingerprintRequest, file: genericFile, agentFingerprintHash: agentFingerprint,
            body: nil)
        try expect(
            fingerprintPlan.descriptor.method == nil,
            "Public fingerprint descriptor should not bind a method")
        try expect(
            fingerprintPlan.descriptor.baseHost == nil,
            "Public fingerprint descriptor should not bind a host")
        try expect(
            fingerprintPlan.descriptor.exactPath == nil,
            "Public fingerprint descriptor should not bind a path")
        try expect(
            fingerprintPlan.descriptor.inputSHA256 == nil,
            "Public fingerprint descriptor should not bind an input hash")
        try expect(
            fingerprintPlan.approval.operationLabel == "Public fingerprint",
            "Public fingerprint approval label should come from catalog")
        try expect(
            fingerprintPlan.requiresPlaintext == false,
            "Public fingerprint should not require decrypted file bytes")
        let fingerprintResult = try await catalog.execute(fingerprintPlan, plaintext: nil)
        try expect(
            fingerprintResult.fingerprint?.id == genericFile.id,
            "Public fingerprint execution did not return safe metadata")
        try expect(
            fingerprintResult.sensitiveValues.isEmpty,
            "Public fingerprint should not emit redaction-sensitive values")

        let pem = try makeECP8PEM()
        let ascFile = SecureFileRecord(
            id: "sfl_catalog_asc", displayName: "ASC", materialType: .appStoreConnectP8,
            encryptedBlobPath: "ignored", byteCount: pem.utf8.count,
            sha256: Digest.sha256Hex(Data(pem.utf8)), publicFingerprint: "pub_asc",
            metadata: ["key_id": "ABC123DEFG", "issuer_id": UUID().uuidString], version: 3)
        let bodyA = Data(#"{"filter":"a"}"#.utf8)
        let bodyB = Data(#"{"filter":"b"}"#.utf8)
        let ascRequestA = SecureFileOperationRequest(
            target: ascFile.id, operation: .appStoreConnectCall, purpose: "Fetch ASC apps",
            method: .GET, path: "/v1/apps?limit=1", headers: ["Accept": "application/json"],
            bodyBase64: bodyA.base64EncodedString())
        let ascPlanA = try catalog.prepare(
            request: ascRequestA, file: ascFile, agentFingerprintHash: agentFingerprint, body: bodyA
        )
        let ascPlanB = try catalog.prepare(
            request: ascRequestA, file: ascFile, agentFingerprintHash: agentFingerprint, body: bodyB
        )
        try expect(
            ascPlanA.descriptor.baseHost == SecureFileOperationCatalog.appStoreConnectBaseHost,
            "ASC plan did not bind the catalog base host")
        try expect(
            ascPlanA.descriptor.inputSHA256 != ascPlanB.descriptor.inputSHA256,
            "ASC descriptor input hash did not change with body")
        try expect(
            ascPlanA.approval.operationLabel == "App Store Connect call",
            "ASC approval label should come from catalog")
        try expect(ascPlanA.requiresPlaintext, "ASC operation should require decrypted file bytes")

        let wrongMaterialRequest = SecureFileOperationRequest(
            target: genericFile.id, operation: .appStoreConnectCall, purpose: "Wrong material",
            method: .GET, path: "/v1/apps")
        try expectThrowsCode(.unsupportedOperation) {
            _ = try catalog.prepare(
                request: wrongMaterialRequest, file: genericFile,
                agentFingerprintHash: agentFingerprint, body: nil)
        }
        try expectThrowsCode(.unsupportedOperation) {
            try SecureFileOperationCatalog.validateRequestEnvelope(
                SecureFileOperationRequest(
                    target: ascFile.id, operation: .apnsRequest, purpose: "Unsupported"))
        }
        try expectThrowsCode(.unsupportedOperation) {
            try SecureFileOperationCatalog.validateRequestEnvelope(
                SecureFileOperationRequest(
                    target: ascFile.id, operation: .googleServiceAccountCall, purpose: "Unsupported"
                ))
        }
        try expectThrowsCode(.invalidRequest) {
            try SecureFileOperationCatalog.validateRequestEnvelope(
                SecureFileOperationRequest(
                    target: genericFile.id, operation: .publicFingerprint, purpose: "Invalid shape",
                    method: .GET, path: "/v1/apps"))
        }

        let executionResult = try await catalog.execute(ascPlanA, plaintext: Data(pem.utf8))
        guard let jwt = executionResult.sensitiveValues.first else {
            throw CheckFailure(
                description:
                    "ASC execution did not return generated JWT as a redaction-sensitive value")
        }
        try expect(
            jwt.split(separator: ".").count == 3, "ASC redaction-sensitive value is not a JWT")
        try expect(
            executionResult.bodyText?.contains(jwt) == true,
            "ASC echo fixture did not contain the generated JWT before redaction")
        let redacted = try Redactor.redact(
            executionResult.bodyText ?? "",
            context: RedactionContext(secrets: executionResult.sensitiveValues))
        try expect(
            !redacted.text.contains(jwt), "Redaction context did not redact generated ASC JWT")

    }
}
