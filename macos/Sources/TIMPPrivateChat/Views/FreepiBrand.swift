import SwiftUI

/// Freepi brand tokens (free-pi apps/web/app/globals.css + components/logo-mark.tsx).
enum Freepi {
    /// Signature π blue. White text on it is 3.7:1, so use it for icons, links and tints on dark surfaces.
    static let blue = Color(hex: 0x3B82F6)
    /// --fp-focus. White text on it is 5.2:1 (WCAG AA), so filled buttons with labels use this.
    static let blueStrong = Color(hex: 0x2563EB)
    static let orange = Color(hex: 0xF5A03C)
    static let navy = Color(hex: 0x07152B)
    /// Live teal (--fp-live base). 8.6:1 on the app's dark canvas; --fp-live-ink #1c7a68 is the light-surface variant.
    static let live = Color(hex: 0x3EC5A8)
}

extension Color {
    init(hex: UInt32) {
        self.init(
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255
        )
    }
}

/// The Freepi mark: blue π bot with a chevron eye and an orange offset copy behind it, on a white tile.
/// Paths are copied 1:1 from logo-mark.tsx (512×512 viewBox).
struct FreepiLogoMark: View {
    var size: CGFloat = 24

    var body: some View {
        Canvas { ctx, canvas in
            let s = canvas.width / 512
            ctx.scaleBy(x: s, y: s)

            ctx.fill(Path(roundedRect: CGRect(x: 0, y: 0, width: 512, height: 512), cornerRadius: 112),
                     with: .color(.white))

            func stroke(_ path: Path, _ color: Color, _ width: CGFloat) {
                ctx.stroke(path, with: .color(color), style: StrokeStyle(lineWidth: width, lineCap: .round, lineJoin: .round))
            }
            func line(_ a: CGPoint, _ b: CGPoint) -> Path {
                Path { $0.move(to: a); $0.addLine(to: b) }
            }
            func leg(x: CGFloat, y: CGFloat) -> Path {
                // M x y V y+90 Q x y+138 x+40 y+138
                Path {
                    $0.move(to: CGPoint(x: x, y: y))
                    $0.addLine(to: CGPoint(x: x, y: y + 90))
                    $0.addQuadCurve(to: CGPoint(x: x + 40, y: y + 138), control: CGPoint(x: x, y: y + 138))
                }
            }

            // Orange offset shadow π
            stroke(line(CGPoint(x: 216, y: 245), CGPoint(x: 204, y: 379)), Freepi.orange, 100)
            stroke(leg(x: 332, y: 245), Freepi.orange, 100)
            stroke(line(CGPoint(x: 146, y: 181), CGPoint(x: 398, y: 181)), Freepi.orange, 148)
            // Blue π bot
            stroke(line(CGPoint(x: 184, y: 217), CGPoint(x: 172, y: 351)), Freepi.blue, 100)
            stroke(leg(x: 300, y: 217), Freepi.blue, 100)
            stroke(line(CGPoint(x: 114, y: 153), CGPoint(x: 366, y: 153)), Freepi.blue, 148)
            // White › chevron eye
            stroke(Path {
                $0.move(to: CGPoint(x: 182, y: 121))
                $0.addLine(to: CGPoint(x: 220, y: 153))
                $0.addLine(to: CGPoint(x: 182, y: 185))
            }, .white, 26)
            // Navy eye pill
            ctx.fill(Path(roundedRect: CGRect(x: 260, y: 115, width: 40, height: 76), cornerRadius: 20), with: .color(Freepi.navy))
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}
