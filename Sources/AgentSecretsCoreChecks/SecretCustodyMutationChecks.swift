import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
    static func checkSecretCustodyMutationModule() async throws {
        let root = try repositoryRoot()
        let metadataText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/MetadataStore.swift"), encoding: .utf8)
        let appModelText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/AppModel.swift"), encoding: .utf8)
        let vaultActionsText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/VaultActions.swift"), encoding: .utf8)
        let secureFileVaultText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/SecureFileVault.swift"), encoding: .utf8)
        let custodyText = try String(contentsOf: root.appendingPathComponent("Sources/AgentSecretsCore/SecretCustodyMutations.swift"), encoding: .utf8)
        try expect(!metadataText.contains("KeychainStore"), "MetadataStore should not own Keychain custody workflows")
        try expect(!appModelText.contains("KeychainStore"), "AppModel should not own Keychain custody workflows")
        try expect(vaultActionsText.contains("SecretCustodyMutations"), "VaultActions should delegate custody sequencing to SecretCustodyMutations")
        try expect(!vaultActionsText.contains("metadata.revokeRulesForSecret"), "VaultActions should not revoke profile rules directly")
        try expect(!vaultActionsText.contains("metadata.revokeAccessRule"), "VaultActions should not revoke access rules directly")
        try expect(!vaultActionsText.contains("profileSecrets.saveProfileSecret"), "VaultActions should not create profile secrets directly")
        try expect(!vaultActionsText.contains("profileSecrets.deleteProfileSecret"), "VaultActions should not roll back profile secret creation directly")
        try expect(custodyText.contains("createSecretProfile("), "SecretCustodyMutations should own profile creation sequencing")
        try expect(!secureFileVaultText.contains("public func importFile("), "SecureFileVault should not own secure-file import sequencing")
        try expect(!secureFileVaultText.contains("public func replaceFile("), "SecureFileVault should not own secure-file replace sequencing")
        try expect(!secureFileVaultText.contains("public func updateMetadata("), "SecureFileVault should not own secure-file metadata-update sequencing")
        try expect(!secureFileVaultText.contains("public func softDelete("), "SecureFileVault should not own secure-file delete sequencing")
        try expect(custodyText.contains("importSecureFile("), "SecretCustodyMutations should own secure-file import sequencing")
        try expect(custodyText.contains("replaceSecureFile("), "SecretCustodyMutations should own secure-file replace sequencing")
        try expect(custodyText.contains("updateSecureFileMetadata("), "SecretCustodyMutations should own secure-file metadata-update sequencing")
        try expect(custodyText.contains("deleteSecureFile("), "SecretCustodyMutations should own secure-file delete sequencing")
        try expect(custodyText.contains("revokeRulesForSecretProfile("), "SecretCustodyMutations should own profile-rule revocation sequencing")
        try expect(custodyText.contains("revokeAccessRule("), "SecretCustodyMutations should own single access-rule revocation sequencing")
        try expect(custodyText.contains("revokeRulesForAgent("), "SecretCustodyMutations should own agent-rule revocation sequencing")

        let now = Date(timeIntervalSince1970: 1_850_000_000)
        let profile = SecretProfile(id: "sec_custody", displayName: "Custody", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil, tokenVersion: 3)
        let oldSecret = Data("old_secret_value_12345".utf8)
        let newSecret = Data("new_secret_value_12345".utf8)

        let metadata = SecretProfileCustodyMetadataFake(profile: profile)
        let secrets = ProfileSecretCustodyFake(values: [profile.id: oldSecret])
        let receiptRuntime = CheckRuntime(profiles: [])
        let mutations = SecretCustodyMutations(profileMetadata: metadata, profileSecrets: secrets, receiptAudit: ReceiptAudit(writer: receiptRuntime))


        let createMetadata = SecretProfileCustodyMetadataFake(profile: nil)
        await createMetadata.setFailUpsert(true)
        let createSecrets = ProfileSecretCustodyFake(values: [:])
        let createMutations = SecretCustodyMutations(profileMetadata: createMetadata, profileSecrets: createSecrets, receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])))
        let createdProfile = SecretProfile(id: "sec_created", displayName: "Created", serviceType: .genericAPI, baseURL: "https://api.example.com", baseHost: "api.example.com", authType: .bearer, authHeaderName: nil)
        do {
            try await createMutations.createSecretProfile(createdProfile, secret: newSecret)
            throw CheckFailure(description: "Failing profile creation unexpectedly succeeded")
        } catch {
            let createdSecret = await createSecrets.value(for: createdProfile.id)
            try expect(createdSecret == nil, "Custody profile creation did not clean up the saved secret when metadata failed")
        }
        let profileRule = AccessRule(agentID: "agt_custody", secretID: profile.id, method: .GET, baseHost: profile.baseHost, exactPath: "/profile", requestBodySHA256: nil, authType: .bearer, tokenVersion: profile.tokenVersion, scope: .persistentExact)
        let otherRule = AccessRule(agentID: "agt_custody", secretID: profile.id, method: .POST, baseHost: profile.baseHost, exactPath: "/other", requestBodySHA256: nil, authType: .bearer, tokenVersion: profile.tokenVersion, scope: .temporary15m)
        let ruleMetadata = SecretProfileCustodyMetadataFake(profile: profile, accessRules: [profileRule, otherRule])
        let ruleReceipts = CheckRuntime(profiles: [])
        let ruleMutations = SecretCustodyMutations(profileMetadata: ruleMetadata, profileSecrets: secrets, receiptAudit: ReceiptAudit(writer: ruleReceipts))
        try await ruleMutations.revokeRulesForSecretProfile(profile, reason: "user_revoked", now: now)
        let revokedSecretCount = await ruleMetadata.secretRuleRevokeCount()
        try expect(revokedSecretCount == 1, "Custody profile-rule revoke did not revoke secret rules once")
        guard let secretRuleReceipt = await ruleReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody profile-rule revoke did not write a receipt")
        }
        try expect(secretRuleReceipt.linkedRuleID == nil && secretRuleReceipt.secretExposed == false, "Custody profile-rule revoke receipt was unsafe")

        let singleRuleMetadata = SecretProfileCustodyMetadataFake(profile: profile, accessRules: [profileRule])
        let singleRuleReceipts = CheckRuntime(profiles: [])
        let singleRuleMutations = SecretCustodyMutations(profileMetadata: singleRuleMetadata, profileSecrets: secrets, receiptAudit: ReceiptAudit(writer: singleRuleReceipts))
        let resolvedProfile = try await singleRuleMutations.revokeAccessRule(profileRule, reason: "user_revoked", now: now)
        try expect(resolvedProfile?.id == profile.id, "Custody single-rule revoke did not return the owning profile")
        let revokedRuleIDs = await singleRuleMetadata.revokedRuleIDs()
        try expect(revokedRuleIDs == [profileRule.id], "Custody single-rule revoke did not revoke the expected rule")
        guard let singleRuleReceipt = await singleRuleReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody single-rule revoke did not write a receipt")
        }
        try expect(singleRuleReceipt.linkedRuleID == profileRule.id && singleRuleReceipt.secretExposed == false, "Custody single-rule revoke receipt was unsafe")

        let agent = AgentProfile(id: "agt_custody", displayName: "Custody Agent", executablePath: "/bin/zsh", signingStatus: .unsigned, bundleIdentifier: nil, teamIdentifier: nil, cdhash: nil, executableSHA256: "custody-agent", fingerprintHash: "custody-agent-fp", firstSeenAt: now, lastSeenAt: now)
        let agentRuleMetadata = SecretProfileCustodyMetadataFake(profile: profile, accessRules: [profileRule, otherRule])
        let agentRuleReceipts = CheckRuntime(profiles: [])
        let agentRuleMutations = SecretCustodyMutations(profileMetadata: agentRuleMetadata, profileSecrets: secrets, receiptAudit: ReceiptAudit(writer: agentRuleReceipts))
        try await agentRuleMutations.revokeRulesForAgent(agent, reason: "agent_revoked", now: now)
        let agentRevokedRuleIDs = await agentRuleMetadata.revokedRuleIDs()
        try expect(Set(agentRevokedRuleIDs) == Set([profileRule.id, otherRule.id]), "Custody agent-rule revoke did not revoke every active agent rule")
        guard let agentRuleReceipt = await agentRuleReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody agent-rule revoke did not write a receipt")
        }
        try expect(agentRuleReceipt.agentID == agent.id && agentRuleReceipt.secretExposed == false, "Custody agent-rule revoke receipt was unsafe")
        let rotated = try await mutations.rotateSecretProfileToken(profileID: profile.id, newSecret: newSecret, now: now)
        try expect(rotated.tokenVersion == profile.tokenVersion + 1, "Custody token rotation did not increment token version")
        let rotatedSecret = await secrets.value(for: profile.id)
        try expect(rotatedSecret == newSecret, "Custody token rotation did not update secret value")
        let successfulRevokeCount = await metadata.revokeCount()
        try expect(successfulRevokeCount == 1, "Custody token rotation did not revoke rules on success")
        guard let rotationReceipt = await receiptRuntime.lastReceipt() else {
            throw CheckFailure(description: "Custody token rotation did not write a receipt")
        }
        try expect(rotationReceipt.secretExposed == false && rotationReceipt.source == .userRotate, "Custody token rotation receipt was unsafe")

        let failingMetadata = SecretProfileCustodyMetadataFake(profile: profile)
        await failingMetadata.setFailUpsert(true)
        let failingSecrets = ProfileSecretCustodyFake(values: [profile.id: oldSecret])
        let failingMutations = SecretCustodyMutations(profileMetadata: failingMetadata, profileSecrets: failingSecrets, receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])))
        do {
            _ = try await failingMutations.rotateSecretProfileToken(profileID: profile.id, newSecret: newSecret, now: now)
            throw CheckFailure(description: "Failing metadata rotation unexpectedly succeeded")
        } catch {
            let failedSecret = await failingSecrets.value(for: profile.id)
            try expect(failedSecret == oldSecret, "Custody rotation did not preserve Keychain secret when metadata failed")
            let failedRevokeCount = await failingMetadata.revokeCount()
            try expect(failedRevokeCount == 0, "Custody rotation revoked rules after a failed metadata write")
        }

        let profileDeleteMetadata = SecretProfileCustodyMetadataFake(profile: profile)

        let genericPEM = try makeECP8PEM()
        let genericData = Data(genericPEM.utf8)
        let fileNow = now.addingTimeInterval(600)
        let existingFile = SecureFileRecord(
            id: "sfl_custody",
            displayName: "Custody File",
            materialType: .genericPEMPrivateKey,
            encryptedBlobPath: "sfl_custody.sealed",
            byteCount: genericData.count,
            sha256: Digest.sha256Hex(genericData),
            publicFingerprint: nil,
            metadata: [:],
            version: 1,
            status: .active,
            createdAt: fileNow,
            updatedAt: fileNow,
            lastUsedAt: nil,
            rotationIntervalDays: 30,
            lastRotatedAt: fileNow,
            rotationSnoozedUntil: nil
        )

        let secureProfileMetadata = SecretProfileCustodyMetadataFake(profile: nil)
        let secureProfileSecrets = ProfileSecretCustodyFake(values: [:])
        let importMetadata = SecureFileCustodyMetadataFake(file: nil)
        await importMetadata.setFailSave(true)
        let importMaterials = SecureFileStoredMaterialFake(sourcePlaintext: genericData)
        let importMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])),
            secureFileMetadata: importMetadata,
            secureFileMaterials: importMaterials
        )
        do {
            _ = try await importMutations.importSecureFile(from: URL(fileURLWithPath: "/tmp/import.pem"), displayName: "Imported", materialType: .genericPEMPrivateKey, metadata: [:], rotationIntervalDays: 30, now: fileNow)
            throw CheckFailure(description: "Failing secure-file import unexpectedly succeeded")
        } catch {
            let hasStoredMaterial = await importMaterials.hasStoredMaterial()
            try expect(!hasStoredMaterial, "Custody import did not clean up stored material when metadata failed")
            let importRevokeCount = await importMetadata.revokeCount()
            try expect(importRevokeCount == 0, "Custody import should not revoke secure-file rules on failed save")
        }

        let replacementPEM = try makeECP8PEM()
        let replacementData = Data(replacementPEM.utf8)
        let replaceMetadata = SecureFileCustodyMetadataFake(file: existingFile)
        await replaceMetadata.setFailSave(true)
        let replaceMaterials = SecureFileStoredMaterialFake(sourcePlaintext: replacementData, storedPlaintext: genericData)
        let replaceMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])),
            secureFileMetadata: replaceMetadata,
            secureFileMaterials: replaceMaterials
        )
        do {
            _ = try await replaceMutations.replaceSecureFile(existingFile, from: URL(fileURLWithPath: "/tmp/replace.pem"), metadata: [:], now: fileNow.addingTimeInterval(60))
            throw CheckFailure(description: "Failing secure-file replace unexpectedly succeeded")
        } catch {
            let restoredPlaintext = await replaceMaterials.plaintext()
            try expect(restoredPlaintext == genericData, "Custody replace did not restore previous stored material when metadata failed")
            let restoredRecord = try await replaceMetadata.loadSecureFile(id: existingFile.id)
            try expect(restoredRecord?.version == existingFile.version, "Custody replace did not restore previous metadata when save failed")
            let replaceRevokeCount = await replaceMetadata.revokeCount()
            try expect(replaceRevokeCount == 0, "Custody replace should not revoke rules after a failed save")
        }

        let deleteMetadata = SecureFileCustodyMetadataFake(file: existingFile)
        let deleteMaterials = SecureFileStoredMaterialFake(sourcePlaintext: genericData, storedPlaintext: genericData)
        await deleteMaterials.setFailRemove(true)
        let deleteReceipts = CheckRuntime(profiles: [])
        let deleteMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: deleteReceipts),
            secureFileMetadata: deleteMetadata,
            secureFileMaterials: deleteMaterials
        )
        try await deleteMutations.deleteSecureFile(existingFile, purpose: "Deleted secure file", now: fileNow.addingTimeInterval(120))
        let deletedRecord = try await deleteMetadata.loadSecureFile(id: existingFile.id)
        try expect(deletedRecord?.status == .deleted, "Custody delete did not persist deleted status when material cleanup failed")
        guard let deleteReceipt = await deleteReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody delete did not write a secure-file deletion receipt")
        }
        try expect(deleteReceipt.source == .secureFileDelete && deleteReceipt.secretExposed == false, "Custody delete receipt was unsafe")
        await profileDeleteMetadata.setFailUpsert(true)
        let deleteSecrets = ProfileSecretCustodyFake(values: [profile.id: oldSecret])
        let profileDeleteMutations = SecretCustodyMutations(profileMetadata: profileDeleteMetadata, profileSecrets: deleteSecrets, receiptAudit: ReceiptAudit(writer: CheckRuntime(profiles: [])))
        do {
            try await profileDeleteMutations.deleteSecretProfile(profileID: profile.id, now: now)
            throw CheckFailure(description: "Failing metadata deletion unexpectedly succeeded")
        } catch {
            let restoredDeleteSecret = await deleteSecrets.value(for: profile.id)
            try expect(restoredDeleteSecret == oldSecret, "Custody deletion did not restore Keychain secret when metadata failed")
        }

        let droppedData = Data((try makeECP8PEM()).utf8)
        let decoySourceData = Data("decoy-source-must-not-be-used".utf8)
        let dropImportMetadata = SecureFileCustodyMetadataFake(file: nil)
        let dropImportMaterials = SecureFileStoredMaterialFake(sourcePlaintext: decoySourceData)
        let dropImportReceipts = CheckRuntime(profiles: [])
        let dropImportMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: dropImportReceipts),
            secureFileMetadata: dropImportMetadata,
            secureFileMaterials: dropImportMaterials
        )
        let importedRecord = try await dropImportMutations.importSecureFile(plaintext: droppedData, displayName: "Dropped", materialType: .genericPEMPrivateKey, metadata: [:], rotationIntervalDays: 30, now: fileNow)
        let importedStored = await dropImportMaterials.plaintext()
        try expect(importedStored == droppedData, "Custody data import must store the passed plaintext bytes")
        try expect(importedStored != decoySourceData, "Custody data import must not fall back to a source URL read")
        try expect(importedRecord.version == 1 && importedRecord.materialType == .genericPEMPrivateKey, "Custody data import should create a version-1 record")
        guard let dropImportReceipt = await dropImportReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody data import did not write a receipt")
        }
        try expect(dropImportReceipt.source == .secureFileImport && dropImportReceipt.secretExposed == false, "Custody data import receipt was unsafe")

        let dropReplaceData = Data((try makeECP8PEM()).utf8)
        let dropReplaceMetadata = SecureFileCustodyMetadataFake(file: existingFile)
        let dropReplaceMaterials = SecureFileStoredMaterialFake(sourcePlaintext: decoySourceData, storedPlaintext: genericData)
        let dropReplaceReceipts = CheckRuntime(profiles: [])
        let dropReplaceMutations = SecretCustodyMutations(
            profileMetadata: secureProfileMetadata,
            profileSecrets: secureProfileSecrets,
            receiptAudit: ReceiptAudit(writer: dropReplaceReceipts),
            secureFileMetadata: dropReplaceMetadata,
            secureFileMaterials: dropReplaceMaterials
        )
        let replacedRecord = try await dropReplaceMutations.replaceSecureFile(existingFile, plaintext: dropReplaceData, metadata: [:], now: fileNow.addingTimeInterval(30))
        let replacedStored = await dropReplaceMaterials.plaintext()
        try expect(replacedStored == dropReplaceData, "Custody data replace must store the passed plaintext bytes")
        try expect(replacedStored != decoySourceData, "Custody data replace must not fall back to a source URL read")
        try expect(replacedRecord.version == existingFile.version + 1, "Custody data replace should increment the record version")
        let dropReplaceRevokeCount = await dropReplaceMetadata.revokeCount()
        try expect(dropReplaceRevokeCount == 1, "Custody data replace should revoke prior operation rules")
        guard let dropReplaceReceipt = await dropReplaceReceipts.lastReceipt() else {
            throw CheckFailure(description: "Custody data replace did not write a receipt")
        }
        try expect(dropReplaceReceipt.source == .secureFileReplace && dropReplaceReceipt.secretExposed == false, "Custody data replace receipt was unsafe")
    }

}
