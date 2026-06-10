import CryptoKit
import Foundation
#if canImport(LocalAuthentication)
import LocalAuthentication
#endif
import Security

public enum AppLockError: Error, Sendable, Equatable {
    case passphraseNotConfigured
    case invalidPassphrase
    case unlockDelayed(until: Date)
    case touchIDUnavailable
    case touchIDNotEnabled
    case touchIDAuthenticationNotCompleted
}

public struct AppLockState: Sendable, Equatable {
    public var isLocked: Bool
    public var failedAttempts: Int
    public var nextAllowedAttemptAt: Date?
    public var touchIDEnabled: Bool

    public init(isLocked: Bool, failedAttempts: Int, nextAllowedAttemptAt: Date?, touchIDEnabled: Bool) {
        self.isLocked = isLocked
        self.failedAttempts = failedAttempts
        self.nextAllowedAttemptAt = nextAllowedAttemptAt
        self.touchIDEnabled = touchIDEnabled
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

    private struct AttemptRecord: Codable, Sendable {
        var failedAttempts: Int
        var windowStart: String?
        var nextAllowedAttemptAt: String?
    }

    private struct TouchIDTokenRecord: Codable, Sendable {
        var verifierBinding: String
        var createdAt: String
    }

    private static let verifierAccount = "app-passphrase-verifier"
    private static let attemptsAccount = "app-passphrase-attempts"
    private static let touchIDAccount = "touch-id-unlock-token"
    private static let pbkdf2Iterations = 210_000
    private static let saltByteCount = 32
    private static let verifierByteCount = 32
    private static let attemptWindow: TimeInterval = 600
    private var idleTimeoutSeconds: TimeInterval = 600

    private let keychain: KeychainStore
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private var locked = true
    private var lastUnlockAt: Date?
    private var lastActivityAt: Date?

    public init(keychain: KeychainStore = .shared) {
        self.keychain = keychain
    }

    public func setIdleTimeout(minutes: Int) {
        let allowed = [5, 10, 30, 60]
        let selected = allowed.contains(minutes) ? minutes : 10
        idleTimeoutSeconds = TimeInterval(selected * 60)
    }

    public func state(now: Date = Date()) async -> AppLockState {
        let attempts = (try? await loadAttempts()) ?? AttemptRecord(failedAttempts: 0, windowStart: nil, nextAllowedAttemptAt: nil)
        let delayedUntil = DateCoding.date(attempts.nextAllowedAttemptAt).flatMap { $0 > now ? $0 : nil }
        let touchEnabled = (try? await keychain.lockItemExists(account: Self.touchIDAccount)) ?? false
        return AppLockState(isLocked: isLocked(now: now), failedAttempts: attempts.failedAttempts, nextAllowedAttemptAt: delayedUntil, touchIDEnabled: touchEnabled)
    }

    public func biometricsAvailable() -> Bool {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        #else
        return false
        #endif
    }

    public func isConfigured() async -> Bool {
        (try? await keychain.loadLockItem(account: Self.verifierAccount)) != nil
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
        locked = true
        lastUnlockAt = nil
        lastActivityAt = nil
    }

    public func configurePassphrase(_ passphrase: String, now: Date = Date()) async throws {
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
        try await keychain.saveLockItem(encoder.encode(record), account: Self.verifierAccount)
        try await resetAttempts()
        markUnlocked(now: now)
    }

    public func changePassphrase(current: String, newPassphrase: String, now: Date = Date()) async throws {
        try await unlockWithPassphrase(current, now: now)
        try await disableTouchIDUnlock()
        try await configurePassphrase(newPassphrase, now: now)
    }

    public func unlockWithPassphrase(_ passphrase: String, now: Date = Date()) async throws {
        guard !passphrase.isEmpty else { throw AgentSecretsErrorCode.invalidRequest }
        var attempts = try await loadAttempts()
        if let next = DateCoding.date(attempts.nextAllowedAttemptAt), next > now {
            throw AppLockError.unlockDelayed(until: next)
        }
        let record = try await loadVerifier()
        guard let salt = Data(base64Encoded: record.saltBase64), let expected = Data(base64Encoded: record.verifierBase64) else {
            throw AgentSecretsErrorCode.internalError
        }
        let actual = PBKDF2.deriveSHA256(password: Data(passphrase.utf8), salt: salt, iterations: record.iterations, keyLength: expected.count)
        guard constantTimeEquals(actual, expected) else {
            attempts = updatedFailedAttempts(from: attempts, now: now)
            try await saveAttempts(attempts)
            throw AppLockError.invalidPassphrase
        }
        try await resetAttempts()
        markUnlocked(now: now)
    }

    public func enableTouchIDUnlock(passphrase: String, now: Date = Date()) async throws {
        try await unlockWithPassphrase(passphrase, now: now)
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            throw AppLockError.touchIDUnavailable
        }
        #else
        throw AppLockError.touchIDUnavailable
        #endif
        let verifier = try await loadVerifier()
        let token = TouchIDTokenRecord(
            verifierBinding: touchIDBinding(for: verifier),
            createdAt: DateCoding.string(now)
        )
        try await keychain.saveLockItem(encoder.encode(token), account: Self.touchIDAccount, requiresUserPresence: true)
        markUnlocked(now: now)
    }

    public func unlockWithTouchID(prompt: String = "Unlock SecretStore", now: Date = Date()) async throws {
        do {
            let token = try decoder.decode(TouchIDTokenRecord.self, from: try await keychain.loadLockItem(account: Self.touchIDAccount, prompt: prompt))
            let verifier = try await loadVerifier()
            guard token.verifierBinding == touchIDBinding(for: verifier) else {
                try? await disableTouchIDUnlock()
                throw AppLockError.touchIDNotEnabled
            }
            markUnlocked(now: now)
        } catch KeychainStoreError.authenticationNotCompleted {
            throw AppLockError.touchIDAuthenticationNotCompleted
        } catch KeychainStoreError.itemNotFound {
            throw AppLockError.touchIDNotEnabled
        } catch AppLockError.touchIDNotEnabled {
            throw AppLockError.touchIDNotEnabled
        } catch {
            throw AppLockError.touchIDUnavailable
        }
    }

    public func disableTouchIDUnlock() async throws {
        try await keychain.deleteLockItem(account: Self.touchIDAccount)
    }

    public func resetLocalLockDataForDestructiveUserReset() async throws {
        try await keychain.deleteLockItem(account: Self.verifierAccount)
        try await keychain.deleteLockItem(account: Self.attemptsAccount)
        try await keychain.deleteLockItem(account: Self.touchIDAccount)
        lock()
    }

    private func markUnlocked(now: Date) {
        locked = false
        lastUnlockAt = now
        lastActivityAt = now
    }

    private func loadVerifier() async throws -> VerifierRecord {
        do {
            return try decoder.decode(VerifierRecord.self, from: try await keychain.loadLockItem(account: Self.verifierAccount))
        } catch KeychainStoreError.itemNotFound {
            throw AppLockError.passphraseNotConfigured
        }
    }

    private func loadAttempts() async throws -> AttemptRecord {
        do {
            return try decoder.decode(AttemptRecord.self, from: try await keychain.loadLockItem(account: Self.attemptsAccount))
        } catch KeychainStoreError.itemNotFound {
            return AttemptRecord(failedAttempts: 0, windowStart: nil, nextAllowedAttemptAt: nil)
        }
    }

    private func saveAttempts(_ attempts: AttemptRecord) async throws {
        let data = try encoder.encode(attempts)
        try await keychain.saveLockItem(data, account: Self.attemptsAccount)
    }

    private func resetAttempts() async throws {
        try await saveAttempts(AttemptRecord(failedAttempts: 0, windowStart: nil, nextAllowedAttemptAt: nil))
    }

    private func updatedFailedAttempts(from record: AttemptRecord, now: Date) -> AttemptRecord {
        // Counter is cumulative across windows so waiting out a window
        // does not reset the attacker back to zero-delay territory.
        let count = record.failedAttempts + 1
        let delay: TimeInterval
        switch count {
        case 0...4:  delay = 0
        case 5...9:  delay = 30
        case 10...14: delay = 300
        default:     delay = 900
        }
        return AttemptRecord(
            failedAttempts: count,
            windowStart: record.windowStart,
            nextAllowedAttemptAt: delay > 0 ? DateCoding.string(now.addingTimeInterval(delay)) : nil
        )
    }

    private func derive(passphrase: String, salt: Data) -> Data {
        PBKDF2.deriveSHA256(password: Data(passphrase.utf8), salt: salt, iterations: Self.pbkdf2Iterations, keyLength: Self.verifierByteCount)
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
            verifier.updatedAt
        ].joined(separator: "|")
        return Digest.sha256Hex(Data(binding.utf8))
    }
}
