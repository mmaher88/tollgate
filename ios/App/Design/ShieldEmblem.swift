import SwiftUI

/// What the shield shows.
enum ShieldState: Equatable {
    case off
    /// Starting or stopping.
    case working
    case on
}

/// The app's emblem, alive: the icon's three shields, the outer one of Liquid Glass over
/// whatever is behind it, around a core that is lit while protection is on. While protection
/// starts or stops a light runs round the core; while it is on the light breathes, a glint
/// crosses the glass now and then, and every block the app sees sends a ring outwards.
struct ShieldEmblem: View {
    var state: ShieldState
    /// Counts what was blocked while the app watched; each change sends out a ring.
    var pulse: Int = 0
    var width: CGFloat = 196

    @MotionAllowed private var motionAllowed
    /// Rings the owner sent by touching the shield.
    @State private var touches = 0

    private var height: CGFloat { width * ShieldShape.aspect }
    /// How much of each shield shows around the next one, as in the icon.
    private var band: CGFloat { width * 58 / 610 }

    var body: some View {
        ZStack {
            glow
            ring
            Color.clear
                .glassEffect(.regular, in: ShieldShape())
            middle
            core
            if state == .working { runningLight }
            if state == .on, motionAllowed { glint }
            glyph
        }
        .frame(width: width, height: height)
        .scaleEffect(state == .off ? 0.94 : 1)
        .animation(.protection, value: state)
        .contentShape(ShieldShape())
        .onTapGesture { touches += 1 }
        .sensoryFeedback(.impact(flexibility: .soft, intensity: 0.7), trigger: touches)
        .accessibilityHidden(true)
    }

    // MARK: - Layers

    private var glow: some View {
        Circle()
            .fill(RadialGradient(colors: [Palette.mint.opacity(0.7), Palette.aqua.opacity(0.28), Palette.aqua.opacity(0)],
                                 center: .center, startRadius: 0, endRadius: width * 0.95))
            .frame(width: width * 1.9, height: width * 1.9)
            .blur(radius: width * 0.06)
            .opacity(state == .on ? 0.9 : state == .working ? 0.4 : 0)
            .modifier(Breathing(active: state == .on && motionAllowed, amount: 0.05))
            .allowsHitTesting(false)
    }

    private var ring: some View {
        ShieldShape()
            .stroke(Palette.mintPale, lineWidth: 2)
            .keyframeAnimator(initialValue: RingFrame(), trigger: pulse &+ touches) { content, frame in
                content
                    .scaleEffect(frame.scale)
                    .opacity(frame.opacity)
            } keyframes: { _ in
                KeyframeTrack(\.scale) {
                    LinearKeyframe(1.0, duration: 0.01)
                    CubicKeyframe(1.42, duration: 1.2)
                }
                KeyframeTrack(\.opacity) {
                    LinearKeyframe(0.65, duration: 0.01)
                    CubicKeyframe(0.0, duration: 1.2)
                }
            }
            .allowsHitTesting(false)
    }

    private var middle: some View {
        let shape = ShieldShape(inset: band)
        return shape
            .fill(LinearGradient(colors: [.white.opacity(0.36), .white.opacity(0.14)],
                                 startPoint: .top, endPoint: .bottom))
            .overlay {
                shape.strokeBorder(LinearGradient(colors: [.white.opacity(0.75), .white.opacity(0.06)],
                                                  startPoint: .topLeading, endPoint: .bottomTrailing),
                                   lineWidth: 1)
            }
            .shadow(color: .black.opacity(0.2), radius: width * 0.03, y: width * 0.015)
    }

    private var core: some View {
        let shape = ShieldShape(inset: band * 2)
        let lit: Double = state == .on ? 1 : state == .working ? 0.3 : 0
        return ZStack {
            shape.fill(.white.opacity(0.14))
            shape
                .fill(LinearGradient(colors: [.white, Palette.mintPale], startPoint: .top, endPoint: .bottom))
                .opacity(lit)
            shape.strokeBorder(.white.opacity(0.3 + 0.6 * lit), lineWidth: 1)
        }
        .shadow(color: Palette.mint.opacity(0.8 * lit), radius: width * 0.09)
        .shadow(color: .black.opacity(0.16), radius: width * 0.02, y: width * 0.01)
        .modifier(Breathing(active: state == .on && motionAllowed, amount: 0.012))
    }

    /// A stretch of light going round the core's edge.
    private var runningLight: some View {
        TimelineView(.animation(paused: !motionAllowed)) { timeline in
            let turn = motionAllowed ? timeline.date.timeIntervalSinceReferenceDate * 0.6 : 0.2
            let start = turn - turn.rounded(.down)
            let end = start + 0.24
            let shape = ShieldShape(inset: band * 2)
            let style = StrokeStyle(lineWidth: max(2, width * 0.018), lineCap: .round)
            ZStack {
                shape.trim(from: start, to: min(end, 1)).stroke(Palette.mintPale, style: style)
                // The stretch that has passed the end of the outline goes on from its start.
                if end > 1 {
                    shape.trim(from: 0, to: end - 1).stroke(Palette.mintPale, style: style)
                }
            }
            .shadow(color: Palette.mint, radius: width * 0.03)
        }
        .transition(.opacity)
        .allowsHitTesting(false)
    }

    /// A band of light that crosses the glass every few seconds.
    private var glint: some View {
        TimelineView(.animation) { timeline in
            let period = 7.0
            let seconds = timeline.date.timeIntervalSinceReferenceDate
            let progress = (seconds - (seconds / period).rounded(.down) * period) / 1.3
            LinearGradient(colors: [.white.opacity(0), .white.opacity(0.5), .white.opacity(0)],
                           startPoint: .leading, endPoint: .trailing)
                .frame(width: width * 0.4, height: height * 1.5)
                .rotationEffect(.degrees(22))
                .offset(x: CGFloat(progress - 0.5) * width * 2.2)
                .opacity(progress < 1 ? 1 : 0)
        }
        .blendMode(.plusLighter)
        .mask { ShieldShape() }
        .allowsHitTesting(false)
    }

    private var glyph: some View {
        Image(systemName: state == .on ? "checkmark" : "power")
            .font(.system(size: width * 0.23, weight: .heavy, design: .rounded))
            .foregroundStyle(state == .on ? Palette.deepTeal : Color.white.opacity(0.9))
            .contentTransition(.symbolEffect(.replace))
            .symbolEffect(.pulse, isActive: state == .working)
            // The body of a shield sits above the middle of its height.
            .offset(y: -height * 0.06)
            .allowsHitTesting(false)
    }
}

private struct RingFrame {
    var scale = 1.0
    var opacity = 0.0
}

/// Slow, slight swelling and shrinking, for light that should look alive.
struct Breathing: ViewModifier {
    var active: Bool
    var amount: CGFloat

    func body(content: Content) -> some View {
        if active {
            content.phaseAnimator([false, true]) { view, swollen in
                view.scaleEffect(swollen ? 1 + amount : 1 - amount)
            } animation: { _ in
                .easeInOut(duration: 2.8)
            }
        } else {
            content
        }
    }
}

/// The shield as a small mark: for the tab bar's accessory, a toolbar or a row.
struct ShieldMark: View {
    var state: ShieldState
    var size: CGFloat = 22

    var body: some View {
        ZStack {
            ShieldShape()
                .fill(state == .off ? AnyShapeStyle(.secondary) : AnyShapeStyle(Palette.aqua.gradient))
            ShieldShape(inset: size * 0.17)
                .fill(.white.opacity(state == .on ? 0.95 : 0.35))
        }
        .frame(width: size, height: size * ShieldShape.aspect)
        .animation(.protection, value: state)
        .accessibilityHidden(true)
    }
}
