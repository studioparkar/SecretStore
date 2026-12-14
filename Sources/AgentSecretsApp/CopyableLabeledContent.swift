import SwiftUI

struct CopyableLabeledContent: View {
    let title: String
    let value: String
    let copyLabel: String
    let monospaced: Bool

    init(_ title: String, value: String, copyLabel: String? = nil, monospaced: Bool = false) {
        self.title = title
        self.value = value
        self.copyLabel = copyLabel ?? title
        self.monospaced = monospaced
    }

    var body: some View {
        LabeledContent(title) {
            CopyValueView(value: value, copyLabel: copyLabel, monospaced: monospaced)
        }
    }
}
