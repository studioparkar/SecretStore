import Foundation
import LocalAuthentication
import Security

public enum AppLockError: Error, Sendable, Equatable {
    case passphraseNotConfigured
    case invalidPassphrase
    case unlockDelayed(until: Date)
    case touchIDUnavailable
    case touchIDNotEnabled
    case touchIDAuthenticationNotCompleted
    case touchIDAuthenticationFailed
    case touchIDPassphraseRequired
    case authenticationInProgress
}

public struct AppLockState: Sendable, Equatable {
    public var isLocked: Bool
    public var failedAttempts: Int
    public var nextAllowedAttemptAt: Date?
    public var touchIDEnabled: Bool

    public init(
        isLocked: Bool, failedAttempts: Int, nextAllowedAttemptAt: Date?, touchIDEnabled: Bool
    ) {
        self.isLocked = isLocked
        self.failedAttempts = failedAttempts
        self.nextAllowedAttemptAt = nextAllowedAttemptAt
        self.touchIDEnabled = touchIDEnabled
    }
}

@_spi(Checks) public struct UnlockAttempts: Codable, Sendable {
    private static let window: TimeInterval = 600
    private static let touchIDLimit = 3
    private var passphraseFailures: [Date] = []
    private var touchIDFailures = 0
    public private(set) var nextAllowedAttemptAt: Date?

    public init() {}

    public var requiresPassphrase: Bool { touchIDFailures >= Self.touchIDLimit }

    public func failedAttempts(at now: Date) -> Int {
        let cutoff = now.addingTimeInterval(-Self.window)
        return passphraseFailures.count { $0 > cutoff }
    }

    public func activeDelay(at now: Date) -> Date? {
        // A 15-minute delay survives even when all its failures have aged out.
        nextAllowedAttemptAt.flatMap { $0 > now ? $0 : nil }
    }

    public mutating func recordPassphraseFailure(at now: Date) {
        let cutoff = now.addingTimeInterval(-Self.window)
        passphraseFailures.removeAll { $0 <= cutoff }
        passphraseFailures.append(now)
        let delay: TimeInterval =
            switch passphraseFailures.count {
            case 1...4: 0
            case 5: 30
            case 6: 60
            case 7: 300
            default: 900
            }
        nextAllowedAttemptAt = delay > 0 ? now.addingTimeInterval(delay) : nil
    }

    public mutating func recordPassphraseSuccess() {
        self = UnlockAttempts()
    }

    public mutating func recordTouchIDFailure(status: OSStatus) {
        guard status == errSecAuthFailed, !requiresPassphrase else { return }
        touchIDFailures += 1
    }

    public mutating func recordTouchIDSuccess() {
        if !requiresPassphrase { touchIDFailures = 0 }
    }

    fileprivate mutating func requirePassphrase() {
        touchIDFailures = Self.touchIDLimit
    }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        if values.contains(.passphraseFailures) {
            passphraseFailures = try values.decode([Date].self, forKey: .passphraseFailures)
            nextAllowedAttemptAt = try values.decodeIfPresent(
                Date.self, forKey: .nextAllowedAttemptAt)
            touchIDFailures = try values.decode(Int.self, forKey: .touchIDFailures)
            guard (0...Self.touchIDLimit).contains(touchIDFailures) else {
                throw KeychainStoreError.invalidData
            }
            return
        }

        // Older records kept a cumulative count, not individual timestamps.
        // Preserve any active deadline and conservatively date the old burst
        // from the last recorded delay (or migration for undated failures).
        struct Legacy: Decodable {
            let failedAttempts: Int
            let windowStart: String?
            let nextAllowedAttemptAt: String?
        }
        let legacy = try Legacy(from: decoder)
        guard legacy.failedAttempts >= 0 else { throw KeychainStoreError.invalidData }
        var lastFailure = DateCoding.date(legacy.windowStart) ?? Date()
        if let deadline = legacy.nextAllowedAttemptAt {
            guard let date = DateCoding.date(deadline) else { throw KeychainStoreError.invalidData }
            nextAllowedAttemptAt = date
            let delay: TimeInterval =
                legacy.failedAttempts < 10 ? 30 : (legacy.failedAttempts < 15 ? 300 : 900)
            lastFailure = date.addingTimeInterval(-delay)
        }
        passphraseFailures = Array(repeating: lastFailure, count: min(legacy.failedAttempts, 8))
    }
}

public actor AppLock {
    public static let shared = AppLock()

    private struct VerifierRecord: Codable, Sendable {
        var version: Int
        var iterations: Int
        var saltBase64: String
        var verifierBase64: String
        var createdAt: String
        var updatedAt: String
    }

    private struct TouchIDTokenRecord: Codable, Sendable {
        var verifierBinding: String
        var createdAt: String
    }

    private static let verifierAccount = "app-passphrase-verifier"
    private static let attemptsAccount = "app-passphrase-attempts"
    // Never open the old token: its access control survived enrollment changes.
    private static let legacyTouchIDAccount = "touch-id-unlock-token"
    private static let touchIDAccount = "touch-id-unlock-token-current-set-v2"
    private static let pbkdf2Iterations = 210_000
    private static let saltByteCount = 32
    private static let verifierByteCount = 32
    private var idleTimeoutSeconds: TimeInterval = 600

    private let keychain: KeychainStore
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private var locked = true
    private var lastActivityAt: Date?
    private var lockGeneration: UInt64 = 0
    private var authenticating = false
    private var resetting = false

    public init(keychain: KeychainStore = .shared) {
        self.keychain = keychain
    }

    public func setIdleTimeout(minutes: Int) {
        let allowed = [5, 10, 30, 60]
        let selected = allowed.contains(minutes) ? minutes : 10
        idleTimeoutSeconds = TimeInterval(selected * 60)
    }

    public func state(now: Date = Date()) async -> AppLockState {
        let attempts = try? await loadAttempts()
        var touchEnabled = false
        if attempts?.requiresPassphrase == false {
            touchEnabled =
                (try? await keychain.lockItemExists(account: Self.touchIDAccount)) ?? false
        }
        return AppLockState(
            isLocked: isLocked(now: now), failedAttempts: attempts?.failedAttempts(at: now) ?? 0,
            nextAllowedAttemptAt: attempts?.activeDelay(at: now), touchIDEnabled: touchEnabled)
    }

    public func biometricsAvailable() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    public func isConfigured() async throws -> Bool {
        // A missing entitlement, locked Keychain or malformed record is not first launch.
        do {
            _ = try await loadVerifier()
            return true
        } catch AppLockError.passphraseNotConfigured {
            return false
        }
    }

    public func isLocked(now: Date = Date()) -> Bool {
        if locked { return true }
        guard let lastActivityAt else { return true }
        return now.timeIntervalSince(lastActivityAt) >= idleTimeoutSeconds
    }

    public func noteActivity(now: Date = Date()) {
        // Once the vault is locked — including after the idle window has elapsed
        // but before the lock is committed — returning input must not revive the
        // session. Only genuine pre-expiry activity refreshes the timer.
        guard !isLocked(now: now) else { return }
        lastActivityAt = now
    }

    /// Commits a hard lock once the idle window has elapsed so a derived idle
    /// expiry becomes a real lock that only re-authentication can clear. Returns
    /// the resulting locked state.
    @discardableResult
    public func lockIfIdleElapsed(now: Date = Date()) -> Bool {
        guard isLocked(now: now) else { return false }
        if !locked { lock() }
        return true
    }

    public func lock() {
        lockGeneration &+= 1
        locked = true
        lastActivityAt = nil
        InFlightRegistry.shared.invalidate(.vaultLocked)
    }

    private func beginAuthentication(now: Date) throws -> UInt64 {
        guard !authenticating, !resetting else { throw AppLockError.authenticationInProgress }
        if !locked && isLocked(now: now) { lock() }
        authenticating = true
        return lockGeneration
    }

    private func checkCurrent(_ generation: UInt64) throws {
        guard generation == lockGeneration else { throw CancellationError() }
        try Task.checkCancellation()
    }

    public func configurePassphrase(_ passphrase: String, now: Date = Date()) async throws {
        let generation = try beginAuthentication(now: now)
        defer { authenticating = false }
        let data = try makeVerifier(passphrase: passphrase, now: now)
        try checkCurrent(generation)
        // Add only. A stale first-run screen must never overwrite an existing vault.
        try await keychain.createLockItem(data, account: Self.verifierAccount)
        try await saveAttempts(UnlockAttempts(), generation: generation)
        try markUnlocked(now: now, generation: generation)
    }

    private func makeVerifier(passphrase: String, now: Date) throws -> Data {
        guard !passphrase.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let salt = try randomData(count: Self.saltByteCount)
        let verifier = derive(passphrase: passphrase, salt: salt)
        let record = VerifierRecord(
            version: 1,
            iterations: Self.pbkdf2Iterations,
            saltBase64: salt.base64EncodedString(),
            verifierBase64: verifier.base64EncodedString(),
            createdAt: DateCoding.string(now),
            updatedAt: DateCoding.string(now)
        )
        return try encoder.encode(record)
    }

    public func changePassphrase(current: String, newPassphrase: String, now: Date = Date())
        async throws
    {
        guard !newPassphrase.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let generation = try beginAuthentication(now: now)
        defer { authenticating = false }
        _ = try await verifyPassphrase(current, now: now, generation: generation)
        let data = try makeVerifier(passphrase: newPassphrase, now: now)
        try await removeTouchIDTokens(generation: generation)
        try checkCurrent(generation)
        try await keychain.replaceLockItem(data, account: Self.verifierAccount)
        try markUnlocked(now: now, generation: generation)
    }

    public func unlockWithPassphrase(_ passphrase: String, now: Date = Date()) async throws {
        let generation = try beginAuthentication(now: now)
        defer { authenticating = false }
        _ = try await verifyPassphrase(passphrase, now: now, generation: generation)
        try markUnlocked(now: now, generation: generation)
    }

    private func verifyPassphrase(_ passphrase: String, now: Date, generation: UInt64) async throws
        -> VerifierRecord
    {
        guard !passphrase.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var attempts = try await loadAttempts()
        if let next = attempts.activeDelay(at: now) {
            throw AppLockError.unlockDelayed(until: next)
        }
        let record = try await loadVerifier()
        guard record.version == 1, record.iterations > 0,
            let salt = Data(base64Encoded: record.saltBase64), salt.count == Self.saltByteCount,
            let expected = Data(base64Encoded: record.verifierBase64),
            expected.count == Self.verifierByteCount
        else {
            throw AgentSecretsErrorCode.internalError
        }
        // Reserve before evaluating: a crash or failed write cannot give a free guess.
        attempts.recordPassphraseFailure(at: now)
        try await saveAttempts(attempts, generation: generation)
        try checkCurrent(generation)
        let actual = PBKDF2.deriveSHA256(
            password: Data(passphrase.utf8), salt: salt, iterations: record.iterations,
            keyLength: expected.count)
        guard constantTimeEquals(actual, expected) else { throw AppLockError.invalidPassphrase }
        attempts.recordPassphraseSuccess()
        try await saveAttempts(attempts, generation: generation)
        try checkCurrent(generation)
        return record
    }

    public func enableTouchIDUnlock(passphrase: String, now: Date = Date()) async throws {
        let generation = try beginAuthentication(now: now)
        defer { authenticating = false }
        let verifier = try await verifyPassphrase(passphrase, now: now, generation: generation)
        guard biometricsAvailable() else { throw AppLockError.touchIDUnavailable }
        let token = TouchIDTokenRecord(
            verifierBinding: touchIDBinding(for: verifier),
            createdAt: DateCoding.string(now)
        )
        try await removeTouchIDTokens(generation: generation)
        try checkCurrent(generation)
        try await keychain.createLockItem(
            encoder.encode(token), account: Self.touchIDAccount, requiresBiometrics: true)
        try markUnlocked(now: now, generation: generation)
    }

    public func unlockWithTouchID(prompt: String = "Unlock SecretStore", now: Date = Date())
        async throws
    {
        guard !prompt.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        let generation = try beginAuthentication(now: now)
        defer { authenticating = false }
        var attempts = try await loadAttempts()
        guard !attempts.requiresPassphrase else { throw AppLockError.touchIDPassphraseRequired }
        let verifier = try await loadVerifier()

        // Fail closed across process death or a failed final write. A completed
        // cancellation restores the original count, not a failed attempt.
        var pending = attempts
        pending.requirePassphrase()
        try await saveAttempts(pending, generation: generation)
        let data: Data
        do {
            try checkCurrent(generation)
            data = try await keychain.authenticateAndLoadLockItem(
                account: Self.touchIDAccount, prompt: prompt)
            try checkCurrent(generation)
        } catch KeychainStoreError.authenticationNotCompleted, is CancellationError {
            // A lock during the prompt cancels its authority, not a retry.
            // Update only: never recreate the record after a destructive reset.
            try await keychain.replaceLockItem(
                encoder.encode(attempts), account: Self.attemptsAccount)
            throw AppLockError.touchIDAuthenticationNotCompleted
        } catch KeychainStoreError.unexpectedStatus(let status) where status == errSecAuthFailed {
            attempts.recordTouchIDFailure(status: status)
            try await keychain.replaceLockItem(
                encoder.encode(attempts), account: Self.attemptsAccount)
            throw attempts.requiresPassphrase
                ? AppLockError.touchIDPassphraseRequired : AppLockError.touchIDAuthenticationFailed
        } catch KeychainStoreError.biometryLockedOut {
            throw AppLockError.touchIDPassphraseRequired
        } catch KeychainStoreError.itemNotFound {
            throw AppLockError.touchIDNotEnabled
        } catch {
            throw AppLockError.touchIDUnavailable
        }
        let token = try decoder.decode(TouchIDTokenRecord.self, from: data)
        guard token.verifierBinding == touchIDBinding(for: verifier) else {
            throw AppLockError.touchIDNotEnabled
        }
        attempts.recordTouchIDSuccess()
        try await saveAttempts(attempts, generation: generation)
        try markUnlocked(now: now, generation: generation)
    }

    public func disableTouchIDUnlock() async throws {
        let generation = try beginAuthentication(now: Date())
        defer { authenticating = false }
        try await removeTouchIDTokens(generation: generation)
    }

    private func removeTouchIDTokens(generation: UInt64) async throws {
        try checkCurrent(generation)
        try await keychain.deleteLockItem(account: Self.touchIDAccount)
        try checkCurrent(generation)
        try await keychain.deleteLockItem(account: Self.legacyTouchIDAccount)
    }

    public func resetLocalLockDataForDestructiveUserReset() async throws {
        lock()
        guard !resetting else { throw AppLockError.authenticationInProgress }
        resetting = true
        defer { resetting = false }
        try await keychain.deleteLockItem(account: Self.touchIDAccount)
        try await keychain.deleteLockItem(account: Self.legacyTouchIDAccount)
        try await keychain.deleteLockItem(account: Self.attemptsAccount)
        try await keychain.deleteLockItem(account: Self.verifierAccount)
    }

    private func markUnlocked(now: Date, generation: UInt64) throws {
        try checkCurrent(generation)
        locked = false
        lastActivityAt = now
    }

    private func loadVerifier() async throws -> VerifierRecord {
        do {
            return try decoder.decode(
                VerifierRecord.self,
                from: try await keychain.loadLockItem(account: Self.verifierAccount))
        } catch KeychainStoreError.itemNotFound {
            throw AppLockError.passphraseNotConfigured
        }
    }

    private func loadAttempts() async throws -> UnlockAttempts {
        do {
            return try decoder.decode(
                UnlockAttempts.self,
                from: try await keychain.loadLockItem(account: Self.attemptsAccount))
        } catch KeychainStoreError.itemNotFound {
            // A passphrase can repair a missing counter. Touch ID cannot.
            var attempts = UnlockAttempts()
            attempts.requirePassphrase()
            return attempts
        }
    }

    private func saveAttempts(_ attempts: UnlockAttempts, generation: UInt64) async throws {
        try checkCurrent(generation)
        let data = try encoder.encode(attempts)
        try await keychain.saveLockItem(data, account: Self.attemptsAccount)
    }

    private func derive(passphrase: String, salt: Data) -> Data {
        PBKDF2.deriveSHA256(
            password: Data(passphrase.utf8), salt: salt, iterations: Self.pbkdf2Iterations,
            keyLength: Self.verifierByteCount)
    }

    private func randomData(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, count, base)
        }
        guard status == errSecSuccess else { throw KeychainStoreError.unexpectedStatus(status) }
        return data
    }

    private func constantTimeEquals(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for index in lhs.indices {
            diff |= lhs[index] ^ rhs[index]
        }
        return diff == 0
    }

    private func touchIDBinding(for verifier: VerifierRecord) -> String {
        let binding = [
            String(verifier.version),
            String(verifier.iterations),
            verifier.saltBase64,
            verifier.verifierBase64,
            verifier.updatedAt,
        ].joined(separator: "|")
        return Digest.sha256Hex(Data(binding.utf8))
    }
}
