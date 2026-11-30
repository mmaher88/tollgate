import SwiftUI

/// The shield of the app icon: a low peak, round shoulders and a soft point, 1.15 times as
/// high as wide, and the two shields that lie inside it in the icon. An inner shield is an
/// even inset of the outer one, not a scaled copy, so the band between two shields has the
/// same width all the way round.
///
/// The outlines are not computed here. `tooling/scripts/draw-icon.py` writes them into
/// `ShieldOutlines`, from the numbers it draws the icon with. (Computing them here with
/// path unions and subtractions was tried first: on the paths a wide stroke of this outline
/// makes, they did not return.)
///
/// The shield is fitted into the rectangle it is given, centred, at its own proportions.
/// Every layer is placed for the outer shield's box, so layers drawn into one rectangle
/// nest as they do in the icon.
struct ShieldShape: Shape {
    enum Layer: Sendable {
        case outer
        case middle
        case core
    }

    var layer: Layer = .outer

    /// Height over width.
    static let aspect: CGFloat = 1.15

    func path(in rect: CGRect) -> Path {
        let width = min(rect.width, rect.height / Self.aspect)
        guard width > 0, width.isFinite else { return Path() }
        let left = rect.midX - width / 2
        let top = rect.midY - width * Self.aspect / 2
        let numbers: [CGFloat] = switch layer {
        case .outer: ShieldOutlines.outer
        case .middle: ShieldOutlines.middle
        case .core: ShieldOutlines.core
        }
        var path = Path()
        var index = 0
        while index + 1 < numbers.count {
            let point = CGPoint(x: left + numbers[index] * width, y: top + numbers[index + 1] * width)
            if index == 0 {
                path.move(to: point)
            } else {
                path.addLine(to: point)
            }
            index += 2
        }
        path.closeSubpath()
        return path
    }
}
