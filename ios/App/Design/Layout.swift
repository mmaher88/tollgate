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

    /// For a screen the iPad's sidebar leads to directly: its name at the head of its
    /// column, which stays while the rows pass under it. Nothing else says it. With the
    /// sidebar away, the bar at the top names the section the place is in (two or three
    /// places share it), and the first screen of a tab gets no title in that bar.
    ///
    /// - Parameter inset: How far the rows of the screen stand in from the column's edge.
    func sidebarPlace(_ title: LocalizedStringKey, inset: CGFloat = 20) -> some View {
        modifier(SidebarPlace(title: title, inset: inset))
    }
}

extension EnvironmentValues {
    /// True on a screen the iPad's sidebar leads to directly, which shows its name itself
    /// (see `sidebarPlace`). A screen opened from one of these is not one.
    @Entry var isSidebarPlace = false
}

private struct SidebarPlace: ViewModifier {
    var title: LocalizedStringKey
    var inset: CGFloat

    func body(content: Content) -> some View {
        content
            .environment(\.isSidebarPlace, true)
            // A bar and not an inset: the rows fade out under a bar the way they do under
            // the system's own.
            .safeAreaBar(edge: .top, spacing: 0) {
                Text(title)
                    .font(.largeTitle.bold())
                    .lineLimit(1)
                    .minimumScaleFactor(0.6)
                    .accessibilityAddTraits(.isHeader)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, inset)
                    .padding(.top, 4)
                    .padding(.bottom, 6)
                    .frame(maxWidth: Column.readable)
                    // A finger put down on the name still moves the rows behind it.
                    .allowsHitTesting(false)
            }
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
    @Environment(\.isSidebarPlace) private var isSidebarPlace

    func body(content: Content) -> some View {
        let wide = sizeClass == .regular
        // Said already, by the bar at the top or by the screen itself.
        let said = isTab || isSidebarPlace
        content
            .toolbarTitleDisplayMode(wide ? .inline : compact)
            .toolbar(removing: wide && said && Device.isPad ? .title : nil)
    }
}
