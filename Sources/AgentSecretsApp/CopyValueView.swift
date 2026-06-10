import AppKit
import SwiftUI

struct CopyValueView: View {
    let value: String
    let copyLabel: String

    var body: some View {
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
