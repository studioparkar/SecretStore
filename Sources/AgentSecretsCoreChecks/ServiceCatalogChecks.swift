import AgentSecretsCore
import Foundation

extension AgentSecretsCoreChecks {
  static func checkServiceCatalog() throws {
    let github = ServiceCatalog.entry(id: "github")
    try expect(
      github?.baseURL == "https://api.github.com",
      "GitHub catalog entry should use the GitHub API host")
    try expect(github?.authType == .bearer, "GitHub catalog entry should use bearer auth")

    try expect(
      ServiceCatalog.suggestions(for: "openai").first?.baseURL == "https://api.openai.com",
      "OpenAI should resolve to the known API host first"
    )

    let acmeFromDocs = ServiceCatalog.suggestions(for: "https://acme.com/docs")
    guard
      let apiAcmeIndex = acmeFromDocs.firstIndex(where: { $0.baseURL == "https://api.acme.com" }),
      let enteredAcmeIndex = acmeFromDocs.firstIndex(where: { $0.baseURL == "https://acme.com" })
    else {
      throw CheckFailure(
        description: "Website URL suggestions should include API subdomain and entered origin")
    }
    try expect(
      apiAcmeIndex < enteredAcmeIndex,
      "API subdomain should be suggested before the entered website host")

    let apiAcme = ServiceCatalog.suggestions(for: "api.acme.com")
    try expect(
      apiAcme.first?.baseURL == "https://api.acme.com",
      "Already-api hosts should stay on the entered API host")
    try expect(
      !apiAcme.contains { $0.baseURL == "https://api.api.acme.com" },
      "Suggestions must not generate api.api hosts")

    try expect(
      ServiceCatalog.suggestions(for: "not a host").isEmpty,
      "Unknown non-domain text should not produce suggestions")

    for entry in ServiceCatalog.entries where !entry.requiresBaseURLCompletion {
      let resolved = try HTTPValidation.resolvedURL(baseURL: entry.baseURL, path: "/")
      try expect(
        resolved.host?.lowercased() == entry.baseHost,
        "Complete catalog entry \(entry.id) should have a matching baseHost")
    }

    let supabase = ServiceCatalog.entry(id: "supabase")
    try expect(
      supabase?.requiresBaseURLCompletion == true, "Supabase should require project-ref completion")
    try expect(
      supabase?.baseURL == "https://<project-ref>.supabase.co",
      "Supabase should keep the placeholder base URL")
    try expect(
      supabase?.baseHost == nil, "Supabase placeholder should not have a save-ready baseHost")

    let normalizedAcme = HTTPValidation.normalizedBaseURL(
      fromUserInput: "https://www.Acme.com/docs?utm=1#intro")
    try expect(
      normalizedAcme?.baseURL == "https://acme.com",
      "Normalization should drop www, path, query, and fragment")
    try expect(
      normalizedAcme?.baseHost == "acme.com", "Normalization should return the lowercase host")
    let normalizedPort = HTTPValidation.normalizedBaseURL(fromUserInput: "api.acme.com:8443/docs")
    try expect(
      normalizedPort?.baseURL == "https://api.acme.com:8443",
      "Normalization should preserve explicit ports in the base URL")
    try expect(
      normalizedPort?.baseHost == "api.acme.com",
      "Normalization should keep baseHost as the host without the port")
    try expect(
      HTTPValidation.normalizedBaseURL(fromUserInput: "http://acme.com") == nil,
      "Normalization should reject explicit http")
    try expect(
      HTTPValidation.normalizedBaseURL(fromUserInput: "https://user:pass@acme.com") == nil,
      "Normalization should reject userinfo")

    let root = try repositoryRoot()
    let editorText = try String(
      contentsOf: root.appendingPathComponent("Sources/AgentSecretsApp/SecretEditorSheet.swift"),
      encoding: .utf8)
    try expect(
      editorText.contains("ServiceCatalog.entries"),
      "SecretEditorSheet should project presets from ServiceCatalog.entries")
    try expect(
      editorText.contains("ServiceCatalog.matching"),
      "SecretEditorSheet should match presets through ServiceCatalog")
    try expect(
      !editorText.contains("https://api.openai.com"),
      "SecretEditorSheet should not hardcode the OpenAI host")
    try expect(
      !editorText.contains("https://api.anthropic.com"),
      "SecretEditorSheet should not hardcode the Anthropic host")
    try expect(
      !editorText.contains("https://api.cloudflare.com"),
      "SecretEditorSheet should not hardcode the Cloudflare host")

    let skillText = try String(
      contentsOf: root.appendingPathComponent("skills/agent-secrets/SKILL.md"), encoding: .utf8)
    try expect(
      !skillText.contains("discover-host"), "Agent skill should not expose a host-discovery command"
    )
  }
}
