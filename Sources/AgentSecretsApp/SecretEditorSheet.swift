import AgentSecretsCore
import SwiftUI

private struct SecretProfilePreset: Identifiable, Equatable {
  let id: String
  let title: String
  let subtitle: String
  let systemImage: String
  let coreEntry: ServiceCatalogEntry?
  let help: String

  var serviceType: ServiceType { coreEntry?.serviceType ?? .genericAPI }
  var displayName: String { coreEntry?.displayName ?? "" }
  var baseURL: String { coreEntry?.baseURL ?? "" }
  var authType: AuthType { coreEntry?.authType ?? .bearer }
  var authHeaderName: String { coreEntry?.authHeaderName ?? "" }

  static let customID = "custom"
  static let defaultID = ServiceCatalog.defaultEntryID

  static let custom = SecretProfilePreset(
    id: customID,
    title: "Custom",
    subtitle: "Bearer or custom header",
    systemImage: "slider.horizontal.3",
    coreEntry: nil,
    help: "Start blank for any HTTPS API token style SecretStore supports."
  )

  static let all: [SecretProfilePreset] =
    ServiceCatalog.entries.map { entry in
      SecretProfilePreset(
        id: entry.id,
        title: entry.title,
        subtitle: entry.subtitle,
        systemImage: systemImage(forEntryID: entry.id),
        coreEntry: entry,
        help: entry.help
      )
    } + [custom]

  static func preset(withID id: String) -> SecretProfilePreset? {
    all.first { $0.id == id }
  }

  static func matching(_ draft: AppModel.SecretDraft) -> SecretProfilePreset? {
    guard
      let entry = ServiceCatalog.matching(
        serviceType: draft.serviceType,
        baseURL: draft.baseURL,
        authType: draft.authType,
        authHeaderName: draft.authHeaderName.isEmpty ? nil : draft.authHeaderName
      )
    else {
      return draft.serviceType == .genericAPI && draft.baseURL.isEmpty && draft.authType == .bearer
        && draft.authHeaderName.isEmpty ? custom : nil
    }
    return preset(withID: entry.id)
  }

  func matchesSecurityFields(_ draft: AppModel.SecretDraft) -> Bool {
    draft.serviceType == serviceType
      && draft.baseURL == baseURL
      && draft.authType == authType
      && draft.authHeaderName == authHeaderName
  }

  private static func systemImage(forEntryID id: String) -> String {
    switch id {
    case "github": "chevron.left.forwardslash.chevron.right"
    case "supabase": "shippingbox"
    case "posthog": "chart.bar"
    case "openai": "sparkles"
    case "anthropic": "text.bubble"
    case "stripe": "creditcard"
    case "linear": "line.3.horizontal"
    case "vercel": "cloud"
    case "notion": "doc.text"
    case "cloudflare": "globe"
    case "slack": "bubble.left.and.bubble.right"
    default: "slider.horizontal.3"
    }
  }
}

struct SecretEditorSheet: View {
  @EnvironmentObject private var model: AppModel
  let sheet: AppModel.Sheet
  @State private var draft: AppModel.SecretDraft
  @State private var selectedPresetID: String
  @State private var isTesting = false
  @State private var testOutcome: ProfileTestOutcome?
  @State private var hostSuggestionQuery = ""

  init(sheet: AppModel.Sheet, initialDraft: AppModel.SecretDraft) {
    self.sheet = sheet
    _draft = State(initialValue: initialDraft)
    let initialPresetID =
      initialDraft.isEditing
      ? SecretProfilePreset.customID
      : (SecretProfilePreset.matching(initialDraft)?.id ?? SecretProfilePreset.defaultID)
    _selectedPresetID = State(initialValue: initialPresetID)
  }

  var replacingTokenOnly: Bool {
    if case .replaceToken = sheet { return true }
    return false
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      ScrollView {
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
            Text(
              "Stored tokens cannot be revealed. Enter a replacement token only if you want to rotate it."
            )
            .font(.callout)
            .foregroundStyle(.secondary)
          }

          if let message = draft.validationMessage {
            Text(message)
              .font(.callout)
              .foregroundStyle(Theme.statusDanger)
              .fixedSize(horizontal: false, vertical: true)
              .accessibilityLabel("Validation error: \(message)")
          }

          if let outcome = testOutcome {
            VStack(alignment: .leading, spacing: 6) {
              StatusPill(
                outcome.ok ? "Test passed" : "Test failed",
                tone: outcome.ok ? .ok : .danger,
                systemImage: outcome.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
              Text(outcome.message)
                .font(.callout)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel(
              "Test result: \(outcome.ok ? "passed" : "failed"). \(outcome.message)")
          }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
      }

      actionButtons
    }
    .padding(24)
    .frame(width: Theme.Sheet.wide)
    .presentationSizing(.fitted)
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

  private var showsHostSuggestions: Bool {
    selectedPresetID == SecretProfilePreset.customID && !locksGitHubFields && !replacingTokenOnly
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
        TextField("API base URL", text: baseURLBinding)
          .textFieldStyle(.roundedBorder)
          .disabled(locksGitHubFields)
          .accessibilityLabel("API base URL")
          .help(
            "Limits this profile to one HTTPS host. Agents choose request paths later for approval."
          )
          .accessibilityHint(
            "Limits this profile to one HTTPS host. Agents choose request paths later for approval."
          )

        if draft.baseURL.contains("<project-ref>") {
          Text("Replace <project-ref> with your Supabase project ref before saving.")
            .font(.caption)
            .foregroundStyle(.secondary)
            .accessibilityLabel("Supabase setup note: replace project ref before saving")
        }

        if showsHostSuggestions {
          hostSuggestionHelper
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

  @ViewBuilder
  private var hostSuggestionHelper: some View {
    let suggestions = ServiceCatalog.suggestions(for: hostSuggestionQuery, limit: 4)
    VStack(alignment: .leading, spacing: 8) {
      Text(
        "Don't know the API base URL? Enter a service name, website, or docs URL. SecretStore suggests public hosts only and never uses the token."
      )
      .font(.caption)
      .foregroundStyle(.secondary)

      TextField("Service name, website, or docs URL", text: $hostSuggestionQuery)
        .textFieldStyle(.roundedBorder)
        .accessibilityLabel("Service host suggestion query")

      if !hostSuggestionQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        && suggestions.isEmpty
      {
        Text(
          "No public host suggestion found. Enter the HTTPS API base URL manually; agents will still need approval for exact request paths."
        )
        .font(.caption)
        .foregroundStyle(.secondary)
      }

      ForEach(suggestions) { suggestion in
        HStack(alignment: .top, spacing: 8) {
          VStack(alignment: .leading, spacing: 2) {
            Text(suggestion.title)
              .font(.subheadline.weight(.semibold))
              .fixedSize(horizontal: false, vertical: true)
            TechnicalText(suggestion.baseURL)
            Text(suggestion.sourceLabel)
              .font(.caption2)
              .foregroundStyle(.secondary)
              .fixedSize(horizontal: false, vertical: true)
          }
          .frame(maxWidth: .infinity, alignment: .leading)

          Button("Use") {
            applyHostSuggestion(suggestion)
          }
          .buttonStyle(.bordered)
          .accessibilityLabel("Use \(suggestion.title) base URL")
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 8)
        .background(
          Theme.insetSurface,
          in: RoundedRectangle(cornerRadius: 10, style: .continuous))
      }
    }
  }

  private var tokenField: some View {
    SecureField(
      replacingTokenOnly || draft.isEditing ? "Replacement token" : "Token",
      text: $draft.tokenReplacement
    )
    .textFieldStyle(.roundedBorder)
    .accessibilityLabel(
      replacingTokenOnly || draft.isEditing
        ? "Masked token replacement field" : "Masked token field"
    )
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
          if let failedDraft = await model.saveSecret(draft, replacingTokenOnly: replacingTokenOnly)
          {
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
          .foregroundStyle(isSelected ? Theme.primaryAccent : Color.secondary)
          .accessibilityHidden(true)

        VStack(alignment: .leading, spacing: 1) {
          Text(preset.title)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.primary)
          Text(preset.subtitle)
            .font(.caption2)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
        }

        Spacer(minLength: 4)

        if isSelected {
          Image(systemName: "checkmark.circle.fill")
            .foregroundStyle(Theme.primaryAccent)
            .accessibilityHidden(true)
        }
      }
      .padding(.horizontal, 9)
      .padding(.vertical, 8)
      .frame(maxWidth: .infinity, minHeight: 50, alignment: .leading)
      .background(
        RoundedRectangle(cornerRadius: 10, style: .continuous)
          .fill(
            isSelected ? Theme.primaryAccent.opacity(0.10) : Theme.insetSurface
          )
      )
      .overlay(
        RoundedRectangle(cornerRadius: 10, style: .continuous)
          .strokeBorder(
            isSelected ? Theme.primaryAccent : Theme.hairline,
            lineWidth: isSelected ? 1.25 : 1)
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

  private func applyHostSuggestion(_ suggestion: ServiceHostSuggestion) {
    draft.serviceType = suggestion.serviceType
    draft.baseURL = suggestion.baseURL
    draft.authType = suggestion.authType
    draft.authHeaderName = suggestion.authHeaderName ?? ""
    if draft.displayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      draft.displayName = suggestion.displayName
    }
    selectedPresetID = suggestion.catalogEntryID ?? SecretProfilePreset.customID
    draft.validationMessage = nil
    testOutcome = nil
  }

  private func markCustomIfPresetFieldsChanged() {
    guard showsPresetGrid,
      selectedPresetID != SecretProfilePreset.customID,
      let preset = SecretProfilePreset.preset(withID: selectedPresetID),
      !preset.matchesSecurityFields(draft)
    else {
      return
    }

    selectedPresetID = SecretProfilePreset.customID
    draft.serviceType = .genericAPI
  }
}
