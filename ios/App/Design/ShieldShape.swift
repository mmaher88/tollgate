import Foundation
import SwiftUI

/// The shield of the app icon: a low peak, round shoulders and a soft point, 1.15 times as
/// high as wide. The outline is the one `tooling/scripts/draw-icon.py` draws, and as there,
/// a smaller shield is an even inset of it, not a scaled copy, so the band between two
/// shields has the same width all the way round.
///
/// The shield is fitted into the rectangle it is given, centred, at its own proportions.
struct ShieldShape: InsettableShape {
    /// How far inside the outline this shield lies, in points.
    var inset: CGFloat = 0

    /// Height over width.
    static let aspect: CGFloat = 1.15

    func path(in rect: CGRect) -> Path {
        let width = min(rect.width, rect.height / Self.aspect)
        guard width > 0 else { return Path() }
        // The outline is computed once for each inset, at a width of 1000, and scaled.
        let scale = width / ShieldOutlines.width
        let unit = ShieldOutlines.shared.path(inset: inset / scale)
        let origin = CGPoint(x: rect.midX - width / 2, y: rect.midY - width * Self.aspect / 2)
        return unit.applying(CGAffineTransform(translationX: origin.x, y: origin.y).scaledBy(x: scale, y: scale))
    }

    func inset(by amount: CGFloat) -> ShieldShape {
        ShieldShape(inset: inset + amount)
    }
}

/// The outlines `ShieldShape` has asked for, at a width of 1000. A shape's path can be asked
/// for on any thread, hence the lock.
private final class ShieldOutlines: @unchecked Sendable {
    static let shared = ShieldOutlines()
    static let width: CGFloat = 1000

    /// How round the corners are: the icon's 26 points on a shield 610 wide.
    private static let corner: CGFloat = width * 26 / 610

    private let lock = NSLock()
    private var paths: [Int: Path] = [:]

    func path(inset: CGFloat) -> Path {
        // Half a thousandth of the width is finer than a pixel at any size the app draws.
        let key = Int((max(inset, 0) * 2).rounded())
        lock.lock()
        defer { lock.unlock() }
        if let path = paths[key] { return path }
        let path = Self.outline(inset: CGFloat(key) / 2)
        if paths.count > 256 { paths.removeAll() }
        paths[key] = path
        return path
    }

    /// The outline moved inwards by `inset`, with every corner rounded: what is left of the
    /// sharp outline after taking `inset + corner` off all round, grown again by `corner`.
    private static func outline(inset: CGFloat) -> Path {
        let sharp = sharpOutline
        let core = shrink(sharp, by: inset + corner)
        guard !core.isEmpty else { return Path() }
        return core.union(core.strokedPath(StrokeStyle(lineWidth: corner * 2, lineCap: .round, lineJoin: .round)))
    }

    private static func shrink(_ path: Path, by distance: CGFloat) -> Path {
        guard distance > 0 else { return path }
        return path.subtracting(path.strokedPath(StrokeStyle(lineWidth: distance * 2, lineCap: .round, lineJoin: .round)))
    }

    /// The outline before rounding, peak at the top centre. The numbers are the right half
    /// in units of half the width, from the peak down to the point, as in draw-icon.py.
    private static let sharpOutline: Path = {
        let half = width / 2
        func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: half + x * half, y: y * half)
        }
        var path = Path()
        path.move(to: point(0, 0))
        path.addCurve(to: point(0.84, 0.17), control1: point(0.35, 0.10), control2: point(0.62, 0.17))
        path.addCurve(to: point(1.0, 0.31), control1: point(0.93, 0.17), control2: point(1.0, 0.22))
        path.addLine(to: point(1.0, 0.95))
        path.addCurve(to: point(0, 2.30), control1: point(1.0, 1.62), control2: point(0.52, 2.02))
        path.addCurve(to: point(-1.0, 0.95), control1: point(-0.52, 2.02), control2: point(-1.0, 1.62))
        path.addLine(to: point(-1.0, 0.31))
        path.addCurve(to: point(-0.84, 0.17), control1: point(-1.0, 0.22), control2: point(-0.93, 0.17))
        path.addCurve(to: point(0, 0), control1: point(-0.62, 0.17), control2: point(-0.35, 0.10))
        path.closeSubpath()
        return path
    }()
}
