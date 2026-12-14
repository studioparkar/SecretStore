import AgentSecretsCore
import Foundation

struct CheckFailure: Error, CustomStringConvertible {
    let description: String
}

func expect(_ condition: @autoclosure () -> Bool, _ message: String) throws {
    if !condition() { throw CheckFailure(description: message) }
}


func requireDate(_ date: Date?, _ message: String) throws -> Date {
    guard let date else { throw CheckFailure(description: message) }
    return date
}
func expectThrowsCode(_ expected: AgentSecretsErrorCode, _ operation: () throws -> Void) throws {
    do {
        try operation()
    } catch let code as AgentSecretsErrorCode {
        try expect(code == expected, "Expected \(expected.rawValue), got \(code.rawValue)")
        return
    } catch {
        throw CheckFailure(description: "Expected \(expected.rawValue), got \(error)")
    }
    throw CheckFailure(description: "Expected \(expected.rawValue), no error thrown")
}

actor LockedVaultAttemptRecorder {
    private var attempts: [LockedVaultAttempt] = []

    func record(_ attempt: LockedVaultAttempt) {
        attempts.append(attempt)
    }

    func snapshot() -> [LockedVaultAttempt] {
        attempts
    }
}



extension AgentSecretsCoreChecks {
    static func repositoryRoot() throws -> URL {
        let fileManager = FileManager.default
        var candidate = URL(fileURLWithPath: fileManager.currentDirectoryPath, isDirectory: true)
        for _ in 0..<8 {
            if fileManager.fileExists(atPath: candidate.appendingPathComponent("Package.swift").path) {
                return candidate
            }
            let parent = candidate.deletingLastPathComponent()
            if parent.path == candidate.path { break }
            candidate = parent
        }

        candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            if fileManager.fileExists(atPath: candidate.appendingPathComponent("Package.swift").path) {
                return candidate
            }
            let parent = candidate.deletingLastPathComponent()
            if parent.path == candidate.path { break }
            candidate = parent
        }

        throw CheckFailure(description: "Could not locate repository root for agent skill check")
    }

}
