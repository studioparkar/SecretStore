// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "AgentSecrets",
    platforms: [
        .macOS("26.0")
    ],
    products: [
        .executable(name: "AgentSecretsApp", targets: ["AgentSecretsApp"]),
        .executable(name: "agent-secrets", targets: ["AgentSecretsCLI"]),
        .library(name: "AgentSecretsCore", targets: ["AgentSecretsCore"]),
        .executable(name: "AgentSecretsCoreChecks", targets: ["AgentSecretsCoreChecks"]),
    ],
    targets: [
        .target(
            name: "AgentSecretsCore",
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .executableTarget(
            name: "AgentSecretsCLI",
            dependencies: ["AgentSecretsCore"],
            exclude: ["LICENSE"]
        ),
        .executableTarget(
            name: "AgentSecretsApp",
            dependencies: ["AgentSecretsCore"]
        ),
        .executableTarget(
            name: "AgentSecretsCoreChecks",
            dependencies: ["AgentSecretsCore"]
        ),
    ]
)
