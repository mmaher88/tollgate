import SwiftUI

/// The field the Home screen stands on: the icon's teal-to-blue ground as a slow aurora. It
/// is lit while protection is on and falls to slate when it is off, so the state of the app
/// can be read from across the room.
struct Aurora: View {
    /// 0 with protection off, 1 with it on. Animatable: a change inside `withAnimation`
    /// runs the colours from one state to the other.
    var energy: Double

    @Environment(\.colorScheme) private var colorScheme
    @MotionAllowed private var motionAllowed

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 30.0, paused: !motionAllowed)) { timeline in
            AuroraMesh(time: motionAllowed ? timeline.date.timeIntervalSinceReferenceDate : 0,
                       energy: energy,
                       dark: colorScheme == .dark)
        }
        .accessibilityHidden(true)
    }
}

/// One frame of the aurora: a four by four mesh whose inner points wander. Of its
/// properties only `energy` is animated: the others say when and where, not how much.
@Animatable
private struct AuroraMesh: View {
    @AnimatableIgnored var time: Double
    var energy: Double
    @AnimatableIgnored var dark: Bool

    var body: some View {
        MeshGradient(width: 4, height: 4, points: points, colors: colors)
    }

    private var points: [SIMD2<Float>] {
        var points: [SIMD2<Float>] = []
        points.reserveCapacity(16)
        for row in 0..<4 {
            for column in 0..<4 {
                var x = Float(column) / 3
                var y = Float(row) / 3
                let phase = Double(row * 4 + column) * 1.7
                let innerRow = row == 1 || row == 2
                let innerColumn = column == 1 || column == 2
                // Corners stay put, edge points slide along their edge, inner points roam.
                if innerColumn {
                    x += Float(sin(time * 0.21 + phase)) * (innerRow ? 0.085 : 0.05)
                }
                if innerRow {
                    y += Float(cos(time * 0.17 + phase * 1.3)) * (innerColumn ? 0.085 : 0.05)
                }
                points.append(SIMD2(x, y))
            }
        }
        return points
    }

    private var colors: [Color] {
        let off = dark ? Self.nightOff : Self.dayOff
        let on = dark ? Self.nightOn : Self.dayOn
        let amount = min(max(energy, 0), 1)
        return zip(off, on).map { $0.mix(with: $1, by: amount) }
    }

    private static func palette(_ values: [UInt32]) -> [Color] {
        values.map { Color(hex: $0) }
    }

    // Four rows of four, from the top. The light sits in the second row, behind the shield.

    private static let nightOn = palette([
        0x04182E, 0x06304A, 0x07405A, 0x05223C,
        0x063350, 0x0E7C93, 0x16B3A6, 0x08456B,
        0x04213C, 0x0A5F86, 0x0B4F8F, 0x062C55,
        0x020A18, 0x04193A, 0x082E78, 0x030F26,
    ])

    private static let nightOff = palette([
        0x0D1117, 0x141A23, 0x161C26, 0x0F141B,
        0x151B25, 0x232B38, 0x2A3140, 0x171D28,
        0x10151D, 0x1C2330, 0x1E2434, 0x121821,
        0x07090D, 0x0C1017, 0x10141F, 0x080A0F,
    ])

    private static let dayOn = palette([
        0x0A7890, 0x0E8FA3, 0x139FAD, 0x0B8098,
        0x0B719B, 0x1699AA, 0x25B5A6, 0x0F72A6,
        0x0A5797, 0x116FAD, 0x125FA9, 0x0A4C96,
        0x073583, 0x083E8E, 0x083282, 0x062A76,
    ])

    private static let dayOff = palette([
        0x5C6B7C, 0x677789, 0x6C7C8E, 0x5F6E80,
        0x56657A, 0x6A7A90, 0x73839A, 0x596980,
        0x485669, 0x55647A, 0x58677F, 0x4A586C,
        0x364354, 0x3D4A5D, 0x3F4C60, 0x374455,
    ])
}

/// The ground under lists and forms: `Palette.canvas` with the aurora's light let in at the
/// top, faint enough that text on it reads as on a plain background.
struct CanvasBackground: View {
    var body: some View {
        ZStack(alignment: .top) {
            Palette.canvas
            LinearGradient(colors: [Palette.teal.opacity(0.22), Palette.sky.opacity(0.08), .clear],
                           startPoint: .top, endPoint: .bottom)
                .frame(height: 340)
                .mask {
                    LinearGradient(colors: [.black, .clear], startPoint: .top, endPoint: .bottom)
                }
        }
        .ignoresSafeArea()
        .accessibilityHidden(true)
    }
}
