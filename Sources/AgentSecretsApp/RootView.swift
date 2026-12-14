import AgentSecretsCore
import SwiftUI

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Group {
            if model.isLocked {
                LockedView()
            } else if model.isOnboardingPresented {
                OnboardingView()
            } else {
                AppShellView()
            }
        }
        .sheet(item: $model.presentedSheet) { sheet in
            SecretEditorSheet(sheet: sheet, initialDraft: model.makeDraft(for: sheet))
                .environmentObject(model)
        }
        .overlay {
            // ApprovalPromptView sizes itself to this space: header and decision
            // buttons stay pinned, the details scroll, and it never runs off-screen.
            if let prompt = model.pendingApproval, !model.isLocked {
                ApprovalPromptView(prompt: prompt)
                    .environmentObject(model)
                    .padding()
            }
        }
    }
}
