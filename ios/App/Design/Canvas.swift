import SwiftUI

/// A line of small print under a control, in the colour its meaning calls for.
struct StatusLine: View {
    enum Tone {
        case plain
        case warning
        case failure
    }

    var text: String
    var tone: Tone = .plain

    var body: some View {
        Text(text)
            .font(.footnote)
            .foregroundStyle(color)
            .textSelection(.enabled)
    }

    private var color: AnyShapeStyle {
        switch tone {
        case .plain: AnyShapeStyle(.secondary)
        case .warning: AnyShapeStyle(.orange)
        case .failure: AnyShapeStyle(.red)
        }
    }
}

/// The label of a list row that does something which cannot be taken back: red words and a
/// red icon. A row's icon takes the list's tint on its own account, whatever the button's
/// role, and would be the one thing in the row that is not red.
struct DestructiveLabel: View {
    var title: LocalizedStringKey
    var systemImage: String

    @Environment(\.isEnabled) private var isEnabled

    init(_ title: LocalizedStringKey, systemImage: String) {
        self.title = title
        self.systemImage = systemImage
    }

    var body: some View {
        Label {
            Text(title)
        } icon: {
            Image(systemName: systemImage)
                .foregroundStyle(isEnabled ? AnyShapeStyle(.red) : AnyShapeStyle(.tertiary))
        }
    }
}
