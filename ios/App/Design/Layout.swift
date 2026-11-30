import SwiftUI
import UIKit

/// A clear view that reports the width it is given, in whole points. It goes behind a
/// layout that arranges itself by its width. The layout itself must not be asked: where
/// its width follows from the answer, however slightly, the two never settle. Home on an
/// iPad once came out a fiftieth of a point wider than the room it was given, measured
/// that, and laid itself out again for as long as the app ran.
struct WidthProbe: View {
    @Binding var width: CGFloat

    var body: some View {
        Color.clear
            .onGeometryChange(for: CGFloat.self) { proxy in
                proxy.size.width.rounded()
            } action: { newWidth in
                width = newWidth
            }
    }
}

enum Column {
    /// The widest a column of rows gets. Wider, a row's two ends lose each other.
    static let readable: CGFloat = 720
}

@MainActor
enum Device {
    /// Whether this is an iPad: the one device whose tab view has a sidebar, and its tab
    /// bar at the top. A wide window alone does not say so: a large iPhone on its side is
    /// as wide as a small iPad, and keeps its tab bar at the bottom.
    static let isPad = UIDevice.current.userInterfaceIdiom == .pad
}

extension View {
    /// For a screen that is a list or a form: on the app's canvas, and in a wide window
    /// its rows in a column of a width that reads well, in the middle, under a small
    /// title. A large title stands at the window's leading edge, a long way from such a
    /// column.
    ///
    /// - Parameters:
    ///   - compactTitle: How the title is shown in a narrow window.
    ///   - isTab: True for a tab's first screen. On an iPad, where the tab bar is at the
    ///     top of a wide window and names the screen, the title is left out.
    func formScreen(compactTitle: ToolbarTitleDisplayMode = .automatic, isTab: Bool = false) -> some View {
        modifier(FormScreen(compactTitle: compactTitle, isTab: isTab))
    }

    /// How a screen's title is shown: small wherever the window is wide (see `formScreen`).
    func screenTitle(compact: ToolbarTitleDisplayMode = .automatic, isTab: Bool = false) -> some View {
        modifier(ScreenTitle(compact: compact, isTab: isTab))
    }
}

private struct FormScreen: ViewModifier {
    var compactTitle: ToolbarTitleDisplayMode
    var isTab: Bool

    @State private var width: CGFloat = 0

    func body(content: Content) -> some View {
        content
            .scrollContentBackground(.hidden)
            // The rows keep to the column; the list itself stays as wide as the window, so
            // that it scrolls from anywhere. As safe area and not as content margins, which
            // would also reach a text editor inside a row.
            .safeAreaPadding(.horizontal, max(0, ((width - Column.readable) / 2).rounded()))
            .background {
                CanvasBackground()
                WidthProbe(width: $width)
            }
            .screenTitle(compact: compactTitle, isTab: isTab)
    }
}

private struct ScreenTitle: ViewModifier {
    var compact: ToolbarTitleDisplayMode
    var isTab: Bool

    @Environment(\.horizontalSizeClass) private var sizeClass

    func body(content: Content) -> some View {
        let wide = sizeClass == .regular
        content
            .toolbarTitleDisplayMode(wide ? .inline : compact)
            .toolbar(removing: wide && isTab && Device.isPad ? .title : nil)
    }
}
