import AppKit
import SwiftUI

/// Shows the full value (wrapping, selectable) with a Copy button.
/// Callers must pass the complete value; never a shortened prefix.
struct CopyValueView: View {
    let value: String
    let copyLabel: String
    var monospaced: Bool = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Group {
                if monospaced {
                    TechnicalText(value)
                } else {
                    Text(value)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .help(value)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            Button("Copy", systemImage: "doc.on.doc") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(value, forType: .string)
            }
            .buttonStyle(.borderless)
            .labelStyle(.iconOnly)
            .help("Copy \(copyLabel)")
            .accessibilityLabel("Copy \(copyLabel)")
        }
    }
}
