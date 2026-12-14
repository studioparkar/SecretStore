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
            CopyValueView(value: value, copyLabel: copyLabel)
        }
    }
}
