import SwiftUI
import UIKit

/// The app's colours. They come from its icon: frosted shields around a core of mint light,
/// on a field that runs from teal to deep blue.
enum Palette {
    /// The light at the core of the shield.
    static let mint = Color(hex: 0x7DF5C9)
    static let mintPale = Color(hex: 0xA9FFD9)
    static let aqua = Color(hex: 0x35DCCB)
    static let teal = Color(hex: 0x12BCCB)
    static let sky = Color(hex: 0x1E9BD8)
    static let royal = Color(hex: 0x0A3C96)
    /// Ink for marks drawn on the lit core.
    static let deepTeal = Color(hex: 0x06495A)
    static let midnight = Color(hex: 0x020C1C)

    /// A block by name (DNS) and a blocked request, wherever the two are told apart.
    static let domains = Color(hex: 0xFFB454)
    static let requests = Color(hex: 0xFF7A6B)

    /// The tint of controls on the system's own backgrounds: a teal dark enough to read on
    /// white, and the icon's aqua where the background is dark.
    static let accent = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.31, green: 0.89, blue: 0.80, alpha: 1)
            : UIColor(red: 0.02, green: 0.47, blue: 0.56, alpha: 1)
    })

    /// The tint of the frame of the app where it has a sidebar: the sidebar fills the row
    /// of the place that is showing with it and writes on that in white, which `accent`,
    /// in the dark appearance, is too light for.
    static let chrome = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.055, green: 0.60, blue: 0.62, alpha: 1)
            : UIColor(red: 0.02, green: 0.47, blue: 0.56, alpha: 1)
    })

    /// What lists and forms stand on: the system's grouped background with a breath of the
    /// icon's teal.
    static let canvas = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.016, green: 0.035, blue: 0.066, alpha: 1)
            : UIColor(red: 0.925, green: 0.953, blue: 0.965, alpha: 1)
    })

    /// A row or a card on `canvas`.
    static let card = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.066, green: 0.098, blue: 0.145, alpha: 1)
            : UIColor.white
    })
}

extension Color {
    /// A colour from its hexadecimal sRGB value, such as `0x12BCCB`.
    init(hex: UInt32, opacity: Double = 1) {
        self.init(.sRGB,
                  red: Double((hex >> 16) & 0xFF) / 255,
                  green: Double((hex >> 8) & 0xFF) / 255,
                  blue: Double(hex & 0xFF) / 255,
                  opacity: opacity)
    }
}

extension ShapeStyle where Self == Color {
    /// The app's tint on system backgrounds.
    static var tollgate: Color { Palette.accent }
}
