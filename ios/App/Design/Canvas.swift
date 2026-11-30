import SwiftUI

extension View {
    /// Puts a list or a form on the app's canvas in place of the system's grouped
    /// background. Rows keep their own backgrounds.
    func onCanvas() -> some View {
        scrollContentBackground(.hidden)
            .background { CanvasBackground() }
    }
}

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
