import AppKit
import SwiftUI

struct CopyableLabeledContent: View {
    let title: String
    let value: String
    let copyLabel: String

    init(_ title: String, value: String, copyLabel: String? = nil) {
        self.title = title
        self.value = value
        self.copyLabel = copyLabel ?? title
    }

    var body: some View {
        LabeledContent(title) {
            HStack(spacing: 10) {
                Text(value)
                    .textSelection(.enabled)
                Button("Copy", systemImage: "doc.on.doc") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(value, forType: .string)
                }
                .buttonStyle(.borderless)
                .accessibilityLabel("Copy \(copyLabel)")
            }
        }
    }
}
