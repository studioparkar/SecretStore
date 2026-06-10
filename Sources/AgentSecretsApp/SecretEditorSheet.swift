import AgentSecretsCore
import SwiftUI

private struct SecretProfilePreset: Identifiable, Equatable {
    let id: String
    let title: String
    let subtitle: String
    let systemImage: String
    let serviceType: ServiceType
    let displayName: String
    let baseURL: String
    let authType: AuthType
    let authHeaderName: String
    let help: String

    static let customID = "custom"
    static let defaultID = "github"

    static let custom = SecretProfilePreset(
        id: customID,
        title: "Custom",
        subtitle: "Bearer or custom header",
        systemImage: "slider.horizontal.3",
        serviceType: .genericAPI,
        displayName: "",
        baseURL: "",
        authType: .bearer,
        authHeaderName: "",
        help: "Start blank for any HTTPS API token style SecretStore supports."
    )

    static let all: [SecretProfilePreset] = [
        SecretProfilePreset(
            id: "github",
            title: "GitHub",
            subtitle: "Bearer · api.github.com",
            systemImage: "chevron.left.forwardslash.chevron.right",
            serviceType: .githubAPI,
            displayName: "GitHub",
            baseURL: "https://api.github.com",
            authType: .bearer,
            authHeaderName: "",
            help: "GitHub REST API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "supabase",
            title: "Supabase",
            subtitle: "Custom header · apikey",
            systemImage: "shippingbox",
            serviceType: .genericAPI,
            displayName: "Supabase",
            baseURL: "https://<project-ref>.supabase.co",
            authType: .customHeader,
            authHeaderName: "apikey",
            help: "Replace <project-ref> with your Supabase project ref before saving."
        ),
        SecretProfilePreset(
            id: "posthog",
            title: "PostHog",
            subtitle: "Bearer · app.posthog.com",
            systemImage: "chart.bar",
            serviceType: .genericAPI,
            displayName: "PostHog",
            baseURL: "https://app.posthog.com",
            authType: .bearer,
            authHeaderName: "",
            help: "PostHog API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "openai",
            title: "OpenAI",
            subtitle: "Bearer · api.openai.com",
            systemImage: "sparkles",
            serviceType: .genericAPI,
            displayName: "OpenAI",
            baseURL: "https://api.openai.com",
            authType: .bearer,
            authHeaderName: "",
            help: "OpenAI API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "anthropic",
            title: "Anthropic",
            subtitle: "Custom header · x-api-key",
            systemImage: "text.bubble",
            serviceType: .genericAPI,
            displayName: "Anthropic",
            baseURL: "https://api.anthropic.com",
            authType: .customHeader,
            authHeaderName: "x-api-key",
            help: "Anthropic API. SecretStore owns the x-api-key header."
        ),
        SecretProfilePreset(
            id: "stripe",
            title: "Stripe",
            subtitle: "Bearer · api.stripe.com",
            systemImage: "creditcard",
            serviceType: .genericAPI,
            displayName: "Stripe",
            baseURL: "https://api.stripe.com",
            authType: .bearer,
            authHeaderName: "",
            help: "Stripe API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "linear",
            title: "Linear",
            subtitle: "Bearer · api.linear.app",
            systemImage: "line.3.horizontal",
            serviceType: .genericAPI,
            displayName: "Linear",
            baseURL: "https://api.linear.app",
            authType: .bearer,
            authHeaderName: "",
            help: "Linear GraphQL API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "vercel",
            title: "Vercel",
            subtitle: "Bearer · api.vercel.com",
            systemImage: "cloud",
            serviceType: .genericAPI,
            displayName: "Vercel",
            baseURL: "https://api.vercel.com",
            authType: .bearer,
            authHeaderName: "",
            help: "Vercel API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "notion",
            title: "Notion",
            subtitle: "Bearer · api.notion.com",
            systemImage: "doc.text",
            serviceType: .genericAPI,
            displayName: "Notion",
            baseURL: "https://api.notion.com",
            authType: .bearer,
            authHeaderName: "",
            help: "Notion API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "cloudflare",
            title: "Cloudflare",
            subtitle: "Bearer · api.cloudflare.com",
            systemImage: "globe",
            serviceType: .genericAPI,
            displayName: "Cloudflare",
            baseURL: "https://api.cloudflare.com",
            authType: .bearer,
            authHeaderName: "",
            help: "Cloudflare API. Uses Authorization bearer tokens."
        ),
        SecretProfilePreset(
            id: "slack",
            title: "Slack",
            subtitle: "Bearer · slack.com",
            systemImage: "bubble.left.and.bubble.right",
            serviceType: .genericAPI,
            displayName: "Slack",
            baseURL: "https://slack.com",
            authType: .bearer,
            authHeaderName: "",
            help: "Slack Web API. Use /api/... paths in agent requests."
        ),
        custom
    ]

    static func preset(withID id: String) -> SecretProfilePreset? {
        all.first { $0.id == id }
    }

    static func matching(_ draft: AppModel.SecretDraft) -> SecretProfilePreset? {
        all.first { preset in
            preset.id != customID
                && draft.serviceType == preset.serviceType
                && draft.baseURL == preset.baseURL
                && draft.authType == preset.authType
                && draft.authHeaderName == preset.authHeaderName
        } ?? (draft.serviceType == .genericAPI && draft.baseURL.isEmpty && draft.authType == .bearer && draft.authHeaderName.isEmpty ? custom : nil)
    }

    func matchesSecurityFields(_ draft: AppModel.SecretDraft) -> Bool {
        draft.serviceType == serviceType
            && draft.baseURL == baseURL
            && draft.authType == authType
            && draft.authHeaderName == authHeaderName
    }
}

struct SecretEditorSheet: View {
    @EnvironmentObject private var model: AppModel
    let sheet: AppModel.Sheet
    @State private var draft: AppModel.SecretDraft
    @State private var selectedPresetID: String
    @State private var isTesting = false
    @State private var testOutcome: ProfileTestOutcome?

    init(sheet: AppModel.Sheet, initialDraft: AppModel.SecretDraft) {
        self.sheet = sheet
        _draft = State(initialValue: initialDraft)
        let initialPresetID = initialDraft.isEditing ? SecretProfilePreset.customID : (SecretProfilePreset.matching(initialDraft)?.id ?? SecretProfilePreset.defaultID)
        _selectedPresetID = State(initialValue: initialPresetID)
    }

    var replacingTokenOnly: Bool {
        if case .replaceToken = sheet { return true }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(title).font(.title2.bold())

            if !replacingTokenOnly {
                if showsPresetGrid {
                    presetGrid
                }

                profileFields
            }

            tokenField

            if draft.isEditing && !replacingTokenOnly {
                Text("Stored tokens cannot be revealed. Enter a replacement token only if you want to rotate it.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }

            if let message = draft.validationMessage {
                Text(message)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .accessibilityLabel("Validation error: \(message)")
            }

            if let outcome = testOutcome {
                HStack(spacing: 6) {
                    Image(systemName: outcome.ok ? "checkmark.circle.fill" : "xmark.circle.fill")
                        .foregroundStyle(outcome.ok ? Color.green : Color.red)
                    Text(outcome.message)
                        .font(.callout)
                        .foregroundStyle(outcome.ok ? Color.green : Color.red)
                }
                .accessibilityElement(children: .combine)
                .accessibilityLabel("Test result: \(outcome.message)")
            }

            actionButtons
        }
        .padding(24)
        .frame(width: 640)
    }

    private var title: String {
        switch sheet {
        case .newSecret: "New Secret"
        case .editSecret: "Edit Secret"
        case .replaceToken: "Replace Token"
        }
    }

    private var showsPresetGrid: Bool {
        !draft.isEditing && !replacingTokenOnly
    }

    private var locksGitHubFields: Bool {
        draft.isEditing && draft.serviceType == .githubAPI
    }

    private var presetColumns: [GridItem] {
        [GridItem(.adaptive(minimum: 146, maximum: 188), spacing: 8)]
    }

    private var displayNameBinding: Binding<String> {
        Binding(
            get: { draft.displayName },
            set: { draft.displayName = $0 }
        )
    }

    private var baseURLBinding: Binding<String> {
        Binding(
            get: { draft.baseURL },
            set: {
                draft.baseURL = $0
                markCustomIfPresetFieldsChanged()
                testOutcome = nil
            }
        )
    }

    private var authTypeBinding: Binding<AuthType> {
        Binding(
            get: { draft.authType },
            set: {
                draft.authType = $0
                markCustomIfPresetFieldsChanged()
            }
        )
    }

    private var authHeaderNameBinding: Binding<String> {
        Binding(
            get: { draft.authHeaderName },
            set: {
                draft.authHeaderName = $0
                markCustomIfPresetFieldsChanged()
            }
        )
    }

    private var presetGrid: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Choose a preset")
                .font(.headline)
            Text("Presets fill only editable profile metadata. Tokens still stay in Keychain.")
                .font(.caption)
                .foregroundStyle(.secondary)

            LazyVGrid(columns: presetColumns, alignment: .leading, spacing: 8) {
                ForEach(SecretProfilePreset.all) { preset in
                    presetButton(preset)
                }
            }
        }
        .help("Pick a common API template, or Custom for any supported HTTPS API token.")
        .accessibilityHint("Pick a common API template, or Custom for any supported HTTPS API token.")
    }

    @ViewBuilder
    private var profileFields: some View {
        VStack(alignment: .leading, spacing: 12) {
            if draft.isEditing {
                HStack {
                    Text("Profile type")
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(serviceTypeLabel(draft.serviceType))
                }
                .font(.callout)
                .help("Stored profile type. GitHub profiles keep GitHub API defaults.")
                .accessibilityHint("Stored profile type. GitHub profiles keep GitHub API defaults.")
            }

            TextField("Display name", text: displayNameBinding)
                .textFieldStyle(.roundedBorder)
                .accessibilityLabel("Display name")
                .help("Name shown when choosing this profile.")
                .accessibilityHint("Name shown when choosing this profile.")

            VStack(alignment: .leading, spacing: 4) {
                TextField("Base URL", text: baseURLBinding)
                    .textFieldStyle(.roundedBorder)
                    .disabled(locksGitHubFields)
                    .accessibilityLabel("Base URL")
                    .help("HTTPS base URL. Put request-specific paths in agent requests.")
                    .accessibilityHint("HTTPS base URL. Put request-specific paths in agent requests.")

                if draft.baseURL.contains("<project-ref>") {
                    Text("Replace <project-ref> with your Supabase project ref before saving.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityLabel("Supabase setup note: replace project ref before saving")
                }
            }

            Picker("Auth type", selection: authTypeBinding) {
                Text("Bearer token").tag(AuthType.bearer)
                Text("Custom header token").tag(AuthType.customHeader)
            }
            .disabled(locksGitHubFields)
            .accessibilityLabel("Auth type")
            .help("Bearer uses Authorization. Custom header uses the header name below.")
            .accessibilityHint("Bearer uses Authorization. Custom header uses the header name below.")

            if draft.authType == .customHeader && !locksGitHubFields {
                TextField("Header name", text: authHeaderNameBinding)
                    .textFieldStyle(.roundedBorder)
                    .accessibilityLabel("Custom header name")
                    .help("SecretStore owns this auth header; agents cannot set it.")
                    .accessibilityHint("SecretStore owns this auth header; agents cannot set it.")
            }
        }
    }

    private var tokenField: some View {
        SecureField(replacingTokenOnly || draft.isEditing ? "Replacement token" : "Token", text: $draft.tokenReplacement)
            .textFieldStyle(.roundedBorder)
            .accessibilityLabel(replacingTokenOnly || draft.isEditing ? "Masked token replacement field" : "Masked token field")
            .help("Stored in Keychain. Agents never receive this value.")
            .accessibilityHint("Stored in Keychain. Agents never receive this value.")
    }

    private var actionButtons: some View {
        HStack {
            Button("Cancel") { model.presentedSheet = nil }
            Spacer()
            testButtonIfAvailable
            Button("Save") {
                Task {
                    if let failedDraft = await model.saveSecret(draft, replacingTokenOnly: replacingTokenOnly) {
                        draft = failedDraft
                    }
                }
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
            .accessibilityLabel("Save secret")
            .help("Save metadata locally and keep the token in Keychain.")
            .accessibilityHint("Save metadata locally and keep the token in Keychain.")
        }
    }

    @ViewBuilder
    private var testButtonIfAvailable: some View {
        if !replacingTokenOnly {
            if draft.isEditing, let profile = model.profiles.first(where: { $0.id == draft.id }) {
                Button(isTesting ? "Testing…" : "Test") {
                    runTest { await model.testProfile(profile) }
                }
                .disabled(isTesting)
                .accessibilityLabel(isTesting ? "Testing saved profile" : "Test saved profile")
                .help("Send a live request with the saved credentials and show the HTTP result.")
            } else if !draft.isEditing && !draft.tokenReplacement.isEmpty && !draft.baseURL.isEmpty {
                Button(isTesting ? "Testing…" : "Test") {
                    runTest { await model.testDraft(self.draft) }
                }
                .disabled(isTesting)
                .accessibilityLabel(isTesting ? "Testing draft credentials" : "Test draft credentials")
                .help("Send a live request with the credentials above and show the HTTP result.")
            }
        }
    }

    private func runTest(_ action: @escaping () async -> ProfileTestOutcome) {
        guard !isTesting else { return }
        isTesting = true
        testOutcome = nil
        Task {
            let outcome = await action()
            testOutcome = outcome
            isTesting = false
        }
    }

    @ViewBuilder
    private func presetButton(_ preset: SecretProfilePreset) -> some View {
        let isSelected = selectedPresetID == preset.id

        Button {
            applyPreset(preset)
        } label: {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: preset.systemImage)
                    .frame(width: 18)
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
                    .accessibilityHidden(true)

                VStack(alignment: .leading, spacing: 1) {
                    Text(preset.title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text(preset.subtitle)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                }

                Spacer(minLength: 4)

                if isSelected {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(Color.accentColor)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: 50, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(isSelected ? Color.accentColor.opacity(0.10) : Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(isSelected ? Color.accentColor : Color(nsColor: .separatorColor), lineWidth: isSelected ? 1.25 : 1)
            )
            .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
        .help(preset.help)
        .accessibilityLabel("\(preset.title) preset")
        .accessibilityHint(preset.help)
        .accessibilityValue(isSelected ? "Selected" : "")
    }

    private func applyPreset(_ preset: SecretProfilePreset) {
        selectedPresetID = preset.id
        draft.serviceType = preset.serviceType
        draft.displayName = preset.displayName
        draft.baseURL = preset.baseURL
        draft.authType = preset.authType
        draft.authHeaderName = preset.authHeaderName
        draft.validationMessage = nil
    }

    private func markCustomIfPresetFieldsChanged() {
        guard showsPresetGrid,
              selectedPresetID != SecretProfilePreset.customID,
              let preset = SecretProfilePreset.preset(withID: selectedPresetID),
              !preset.matchesSecurityFields(draft) else {
            return
        }

        selectedPresetID = SecretProfilePreset.customID
        draft.serviceType = .genericAPI
    }
}
