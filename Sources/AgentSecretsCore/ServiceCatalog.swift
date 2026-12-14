import Foundation

public struct ServiceCatalogEntry: Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let serviceType: ServiceType
    public let displayName: String
    public let baseURL: String
    public let baseHost: String?
    public let authType: AuthType
    public let authHeaderName: String?
    public let aliases: [String]
    public let help: String
    public let requiresBaseURLCompletion: Bool
}

public struct ServiceHostSuggestion: Identifiable, Sendable, Equatable {
    public let id: String
    public let title: String
    public let baseURL: String
    public let baseHost: String?
    public let serviceType: ServiceType
    public let displayName: String
    public let authType: AuthType
    public let authHeaderName: String?
    public let sourceLabel: String
    public let catalogEntryID: String?
    public let requiresUserInput: Bool
}

public enum ServiceCatalog {
    public static let defaultEntryID = "github"

    public static let entries: [ServiceCatalogEntry] = [
        ServiceCatalogEntry(
            id: "github",
            title: "GitHub",
            subtitle: "Bearer · api.github.com",
            serviceType: .githubAPI,
            displayName: "GitHub API",
            baseURL: "https://api.github.com",
            baseHost: "api.github.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["github", "github api", "github.com", "api.github.com"],
            help: "GitHub REST API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "supabase",
            title: "Supabase",
            subtitle: "Custom header · apikey",
            serviceType: .genericAPI,
            displayName: "Supabase",
            baseURL: "https://<project-ref>.supabase.co",
            baseHost: nil,
            authType: .customHeader,
            authHeaderName: "apikey",
            aliases: ["supabase", "supabase.co"],
            help: "Replace <project-ref> with your Supabase project ref before saving.",
            requiresBaseURLCompletion: true
        ),
        ServiceCatalogEntry(
            id: "posthog",
            title: "PostHog",
            subtitle: "Bearer · app.posthog.com",
            serviceType: .genericAPI,
            displayName: "PostHog",
            baseURL: "https://app.posthog.com",
            baseHost: "app.posthog.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["posthog", "posthog.com", "app.posthog.com"],
            help: "PostHog API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "openai",
            title: "OpenAI",
            subtitle: "Bearer · api.openai.com",
            serviceType: .genericAPI,
            displayName: "OpenAI",
            baseURL: "https://api.openai.com",
            baseHost: "api.openai.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["openai", "chatgpt", "openai.com", "api.openai.com"],
            help: "OpenAI API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "anthropic",
            title: "Anthropic",
            subtitle: "Custom header · x-api-key",
            serviceType: .genericAPI,
            displayName: "Anthropic",
            baseURL: "https://api.anthropic.com",
            baseHost: "api.anthropic.com",
            authType: .customHeader,
            authHeaderName: "x-api-key",
            aliases: ["anthropic", "claude", "anthropic.com", "api.anthropic.com"],
            help: "Anthropic API. SecretStore owns the x-api-key header.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "stripe",
            title: "Stripe",
            subtitle: "Bearer · api.stripe.com",
            serviceType: .genericAPI,
            displayName: "Stripe",
            baseURL: "https://api.stripe.com",
            baseHost: "api.stripe.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["stripe", "stripe.com", "api.stripe.com"],
            help: "Stripe API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "linear",
            title: "Linear",
            subtitle: "Bearer · api.linear.app",
            serviceType: .genericAPI,
            displayName: "Linear",
            baseURL: "https://api.linear.app",
            baseHost: "api.linear.app",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["linear", "linear.app", "api.linear.app"],
            help: "Linear API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "vercel",
            title: "Vercel",
            subtitle: "Bearer · api.vercel.com",
            serviceType: .genericAPI,
            displayName: "Vercel",
            baseURL: "https://api.vercel.com",
            baseHost: "api.vercel.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["vercel", "vercel.com", "api.vercel.com"],
            help: "Vercel API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "notion",
            title: "Notion",
            subtitle: "Bearer · api.notion.com",
            serviceType: .genericAPI,
            displayName: "Notion",
            baseURL: "https://api.notion.com",
            baseHost: "api.notion.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["notion", "notion.so", "api.notion.com"],
            help: "Notion API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "cloudflare",
            title: "Cloudflare",
            subtitle: "Bearer · api.cloudflare.com",
            serviceType: .genericAPI,
            displayName: "Cloudflare",
            baseURL: "https://api.cloudflare.com",
            baseHost: "api.cloudflare.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["cloudflare", "cloudflare.com", "api.cloudflare.com"],
            help: "Cloudflare API. Uses Authorization bearer tokens.",
            requiresBaseURLCompletion: false
        ),
        ServiceCatalogEntry(
            id: "slack",
            title: "Slack",
            subtitle: "Bearer · slack.com",
            serviceType: .genericAPI,
            displayName: "Slack",
            baseURL: "https://slack.com",
            baseHost: "slack.com",
            authType: .bearer,
            authHeaderName: nil,
            aliases: ["slack", "slack.com"],
            help: "Slack Web API. Use /api/... paths in agent requests.",
            requiresBaseURLCompletion: false
        ),
    ]

    public static func entry(id: String) -> ServiceCatalogEntry? {
        entries.first { $0.id == id }
    }

    public static func matching(
        serviceType: ServiceType, baseURL: String, authType: AuthType, authHeaderName: String?
    ) -> ServiceCatalogEntry? {
        let normalizedHeaderName = (authHeaderName ?? "").trimmingCharacters(
            in: .whitespacesAndNewlines)
        return entries.first { entry in
            entry.serviceType == serviceType
                && entry.baseURL == baseURL
                && entry.authType == authType
                && (entry.authHeaderName ?? "") == normalizedHeaderName
        }
    }

    public static func suggestions(for query: String, limit: Int = 6) -> [ServiceHostSuggestion] {
        let normalizedQuery = normalizedSearchText(query)
        guard !normalizedQuery.isEmpty, limit > 0 else { return [] }

        let candidate = HTTPValidation.normalizedBaseURL(fromUserInput: query)
        var scoredEntries: [(entry: ServiceCatalogEntry, score: Int)] = []
        for entry in entries {
            guard
                let score = score(
                    entry: entry, normalizedQuery: normalizedQuery, candidate: candidate)
            else { continue }
            scoredEntries.append((entry, score))
        }

        let catalogSuggestions =
            scoredEntries
            .sorted { left, right in
                if left.score != right.score { return left.score > right.score }
                return left.entry.id < right.entry.id
            }
            .map { suggestion(for: $0.entry) }

        var suggestions = catalogSuggestions
        if let candidate, candidate.baseHost.contains(".") {
            suggestions.append(contentsOf: genericSuggestions(for: candidate))
        }

        var seenBaseURLs: Set<String> = []
        var deduplicated: [ServiceHostSuggestion] = []
        for suggestion in suggestions where seenBaseURLs.insert(suggestion.baseURL).inserted {
            deduplicated.append(suggestion)
            if deduplicated.count == limit { break }
        }
        return deduplicated
    }

    private static func suggestion(for entry: ServiceCatalogEntry) -> ServiceHostSuggestion {
        ServiceHostSuggestion(
            id: "catalog:\(entry.id)",
            title: entry.title,
            baseURL: entry.baseURL,
            baseHost: entry.baseHost,
            serviceType: entry.serviceType,
            displayName: entry.displayName,
            authType: entry.authType,
            authHeaderName: entry.authHeaderName,
            sourceLabel: "Known service",
            catalogEntryID: entry.id,
            requiresUserInput: entry.requiresBaseURLCompletion
        )
    }

    private static func genericSuggestions(for candidate: HTTPBaseURLCandidate)
        -> [ServiceHostSuggestion]
    {
        let baseDomain = droppedKnownLeadingLabel(from: candidate.baseHost)
        var suggestions: [ServiceHostSuggestion] = []

        if !candidate.baseHost.hasPrefix("api.") {
            let apiHost = "api.\(baseDomain)"
            suggestions.append(
                ServiceHostSuggestion(
                    id: "generated:api:\(apiHost)",
                    title: "API subdomain",
                    baseURL: "https://\(apiHost)",
                    baseHost: apiHost,
                    serviceType: .genericAPI,
                    displayName: baseDomain,
                    authType: .bearer,
                    authHeaderName: nil,
                    sourceLabel: "Common API host pattern",
                    catalogEntryID: nil,
                    requiresUserInput: false
                ))
        }

        suggestions.append(
            ServiceHostSuggestion(
                id: "generated:origin:\(candidate.baseURL)",
                title: "Entered website host",
                baseURL: candidate.baseURL,
                baseHost: candidate.baseHost,
                serviceType: .genericAPI,
                displayName: candidate.baseHost,
                authType: .bearer,
                authHeaderName: nil,
                sourceLabel: "Entered host",
                catalogEntryID: nil,
                requiresUserInput: false
            ))

        return suggestions
    }

    private static func score(
        entry: ServiceCatalogEntry, normalizedQuery: String, candidate: HTTPBaseURLCandidate?
    ) -> Int? {
        let normalizedTitle = normalizedSearchText(entry.title)
        let normalizedAliases = entry.aliases.map(normalizedSearchText)
        let normalizedBaseHost = entry.baseHost.map(normalizedSearchText)

        if normalizedQuery == entry.id
            || normalizedQuery == normalizedTitle
            || normalizedBaseHost == normalizedQuery
            || normalizedAliases.contains(normalizedQuery)
        {
            return 100
        }

        if let candidate, let entryBaseHost = entry.baseHost, candidate.baseHost == entryBaseHost {
            return 90
        }

        if normalizedTitle.hasPrefix(normalizedQuery)
            || normalizedAliases.contains(where: { $0.hasPrefix(normalizedQuery) })
        {
            return 80
        }

        if normalizedTitle.contains(normalizedQuery)
            || normalizedAliases.contains(where: { $0.contains(normalizedQuery) })
            || normalizedBaseHost?.contains(normalizedQuery) == true
        {
            return 70
        }

        return nil
    }

    private static func droppedKnownLeadingLabel(from host: String) -> String {
        let prefixes = ["www.", "docs.", "developer.", "developers.", "app.", "api."]
        for prefix in prefixes where host.hasPrefix(prefix) {
            return String(host.dropFirst(prefix.count))
        }
        return host
    }

    private static func normalizedSearchText(_ value: String) -> String {
        value
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .folding(
                options: [.diacriticInsensitive, .caseInsensitive],
                locale: Locale(identifier: "en_US_POSIX")
            )
            .lowercased()
    }
}
