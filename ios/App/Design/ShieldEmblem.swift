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
    /// Goes up every few seconds while the shield is lit; each change sends a glint across.
    @State private var glints = 0

    private var height: CGFloat { width * ShieldShape.aspect }

    var body: some View {
        ZStack {
            ring
            Color.clear
                .glassEffect(.regular, in: ShieldShape())
            middle
            core
            if state == .working { runningLight }
            if glinting { glint }
            glyph
        }
        .frame(width: width, height: height)
        .task(id: glinting) {
            // The glint is started from here and runs for a second; between two of them
            // nothing is drawn anew on its account.
            while glinting, !Task.isCancelled {
                try? await Task.sleep(for: .seconds(7))
                if !Task.isCancelled { glints += 1 }
            }
        }
        // Behind the shields and not among them: a stack gives its flexible layers the size
        // of its largest one, and the glow is larger than the shield.
        .background { glow }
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
            .fill(RadialGradient(colors: [Palette.mint.opacity(0.75), Palette.aqua.opacity(0.32), Palette.aqua.opacity(0)],
                                 center: .center, startRadius: 0, endRadius: width * 0.72))
            .frame(width: width * 1.44, height: width * 1.44)
            .blur(radius: width * 0.05)
            .opacity(state == .on ? 0.9 : state == .working ? 0.4 : 0)
            .modifier(Breathing(active: state == .on && motionAllowed, amount: 0.05))
            .allowsHitTesting(false)
    }

    private var ring: some View {
        ShieldShape()
            .stroke(Palette.mintPale, lineWidth: 1.5)
            .keyframeAnimator(initialValue: RingFrame(), trigger: pulse &+ touches) { content, frame in
                content
                    .scaleEffect(frame.scale)
                    .opacity(frame.opacity)
            } keyframes: { _ in
                // Straight runs with an easing curve. A cubic run through the jump at the
                // start overshoots, and the ring stays bright until it is at its widest.
                KeyframeTrack(\.scale) {
                    LinearKeyframe(1.0, duration: 0.01)
                    LinearKeyframe(1.17, duration: 1.1, timingCurve: .easeOut)
                }
                KeyframeTrack(\.opacity) {
                    LinearKeyframe(0.6, duration: 0.01)
                    LinearKeyframe(0.0, duration: 1.1, timingCurve: .easeOut)
                }
            }
            .allowsHitTesting(false)
    }

    private var middle: some View {
        let shape = ShieldShape(layer: .middle)
        return shape
            .fill(LinearGradient(colors: [.white.opacity(0.36), .white.opacity(0.14)],
                                 startPoint: .top, endPoint: .bottom))
            .overlay {
                shape.stroke(LinearGradient(colors: [.white.opacity(0.75), .white.opacity(0.06)],
                                            startPoint: .topLeading, endPoint: .bottomTrailing),
                             lineWidth: 1)
            }
            .shadow(color: .black.opacity(0.2), radius: width * 0.03, y: width * 0.015)
    }

    private var core: some View {
        let shape = ShieldShape(layer: .core)
        let lit: Double = state == .on ? 1 : state == .working ? 0.3 : 0
        return ZStack {
            shape.fill(.white.opacity(0.14))
            shape
                .fill(LinearGradient(colors: [.white, Palette.mintPale], startPoint: .top, endPoint: .bottom))
                .opacity(lit)
            shape.stroke(.white.opacity(0.3 + 0.6 * lit), lineWidth: 1)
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
            let shape = ShieldShape(layer: .core)
            let style = StrokeStyle(lineWidth: max(2, width * 0.018), lineCap: .round, lineJoin: .round)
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

    private var glinting: Bool {
        state == .on && motionAllowed
    }

    /// A band of light that crosses the glass every few seconds. It rests beside the
    /// shield, where the mask hides it.
    private var glint: some View {
        // The band lies on a layer of the shield's size, so that the mask is the shield
        // and not a shield of the band's size.
        Color.clear
            .overlay {
                LinearGradient(colors: [.white.opacity(0), .white.opacity(0.5), .white.opacity(0)],
                               startPoint: .leading, endPoint: .trailing)
                    .frame(width: width * 0.4, height: height * 1.5)
                    .rotationEffect(.degrees(22))
                    .keyframeAnimator(initialValue: GlintFrame(), trigger: glints) { band, frame in
                        band.offset(x: frame.position * width * 1.1)
                    } keyframes: { _ in
                        KeyframeTrack(\.position) {
                            LinearKeyframe(-1.0, duration: 0.01)
                            LinearKeyframe(1.0, duration: 1.3, timingCurve: .easeInOut)
                        }
                    }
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

private struct GlintFrame {
    /// Where the band is, in shield widths from the middle: beyond one it is out of sight.
    var position = 1.0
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
            ShieldShape(layer: .core)
                .fill(.white.opacity(state == .on ? 0.95 : 0.35))
        }
        .frame(width: size, height: size * ShieldShape.aspect)
        .animation(.protection, value: state)
        .accessibilityHidden(true)
    }
}
