// Generates the six protocol notice icons (TCP / UDP / ICMP x accepted / rejected) in the
// visual language of the Port Sentry app icon: full-bleed rounded tile with a diagonal
// gradient, translucent radar rings and sector, the white line-art shield with the
// protocol's symbol inside, the orange and cyan accent dots, and a state badge.
// Rejected = the same tile drained to slate, with a red cross.
// Usage: swift Tools/make-protocol-icons.swift App/Resources/Assets.xcassets
import AppKit

let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "."
let S: CGFloat = 512
func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1) -> NSColor { NSColor(red: r, green: g, blue: b, alpha: a) }
func white(_ a: CGFloat) -> NSColor { NSColor.white.withAlphaComponent(a) }

let tiles: [String: (NSColor, NSColor)] = [
    "TCP":  (rgb(0.31, 0.45, 1.00), rgb(0.08, 0.13, 0.52)),   // the app's own blue
    "UDP":  (rgb(0.13, 0.76, 0.82), rgb(0.04, 0.24, 0.50)),
    "ICMP": (rgb(0.62, 0.43, 1.00), rgb(0.20, 0.08, 0.52)),
]
let slate = (rgb(0.56, 0.59, 0.74), rgb(0.21, 0.23, 0.38))

/// Smooth two-colour ramp (an explicit sRGB space and a middle stop avoid visible banding).
func ramp(_ a: NSColor, _ b: NSColor) -> NSGradient {
    let m = a.blended(withFraction: 0.5, of: b) ?? a
    return NSGradient(colors: [a, m, b], atLocations: [0, 0.5, 1], colorSpace: .sRGB)!
}
func withState(_ body: () -> Void) { NSGraphicsContext.current?.saveGraphicsState(); body(); NSGraphicsContext.current?.restoreGraphicsState() }
func disc(_ c: NSPoint, _ r: CGFloat) -> NSBezierPath { NSBezierPath(ovalIn: NSRect(x: c.x - r, y: c.y - r, width: 2 * r, height: 2 * r)) }
func line(_ pts: [NSPoint], width: CGFloat, closed: Bool = false) -> NSBezierPath {
    let p = NSBezierPath(); p.move(to: pts[0]); pts.dropFirst().forEach { p.line(to: $0) }
    if closed { p.close() }
    p.lineWidth = width; p.lineCapStyle = .round; p.lineJoinStyle = .round; return p
}

func shield() -> NSBezierPath {
    let p = NSBezierPath()
    p.move(to: NSPoint(x: 256, y: 452))
    p.line(to: NSPoint(x: 108, y: 398)); p.line(to: NSPoint(x: 108, y: 296))
    p.curve(to: NSPoint(x: 256, y: 78), controlPoint1: NSPoint(x: 108, y: 186), controlPoint2: NSPoint(x: 186, y: 120))
    p.curve(to: NSPoint(x: 404, y: 296), controlPoint1: NSPoint(x: 326, y: 120), controlPoint2: NSPoint(x: 404, y: 186))
    p.line(to: NSPoint(x: 404, y: 398)); p.close()
    p.lineWidth = 22; p.lineJoinStyle = .round
    return p
}

func tile(_ colors: (NSColor, NSColor)) {
    let body = NSBezierPath(roundedRect: NSRect(x: 0, y: 0, width: S, height: S), xRadius: 116, yRadius: 116)
    ramp(colors.0, colors.1).draw(in: body, angle: -55)
    withState {
        body.addClip()
        // translucent radar rings
        white(0.17).setStroke()
        for r in [236.0, 172.0, 112.0] { let d = disc(NSPoint(x: 256, y: 256), CGFloat(r)); d.lineWidth = 6; d.stroke() }
        // radar sector, upper right
        let w = NSBezierPath(); w.move(to: NSPoint(x: 256, y: 256))
        w.appendArc(withCenter: NSPoint(x: 256, y: 256), radius: 236, startAngle: 0, endAngle: 90); w.close()
        white(0.20).setFill(); w.fill()
        // soft light from the top-left
        NSGradient(colors: [white(0.20), white(0)], atLocations: [0, 1], colorSpace: .sRGB)!.draw(in: disc(NSPoint(x: 120, y: 420), 300), relativeCenterPosition: .zero)
    }
}


// ICMP candidates (control/diagnostic messages). 0 = current default.
func icmpGlyph(_ v: Int, _ w: CGFloat) {
    let W = NSColor.white
    func st(_ p: NSBezierPath, _ lw: CGFloat = 20) { p.lineWidth = lw; p.lineCapStyle = .round; p.lineJoinStyle = .round; W.setStroke(); p.stroke() }
    func ln(_ pts: [NSPoint], _ lw: CGFloat = 20) { st(line(pts, width: lw), lw) }
    let c = NSPoint(x: 256, y: 290)
    switch v {
    case 1: // echo: an arrow hits a wall and bounces back
        ln([NSPoint(x: 330, y: 214), NSPoint(x: 330, y: 366)], 24)
        ln([NSPoint(x: 176, y: 340), NSPoint(x: 296, y: 340)])
        ln([NSPoint(x: 264, y: 372), NSPoint(x: 300, y: 340), NSPoint(x: 264, y: 308)])
        ln([NSPoint(x: 300, y: 262), NSPoint(x: 184, y: 262)])
        ln([NSPoint(x: 216, y: 294), NSPoint(x: 180, y: 262), NSPoint(x: 216, y: 230)])
    case 2: // stopwatch: round-trip time of a ping
        st(NSBezierPath(ovalIn: NSRect(x: c.x - 74, y: c.y - 84, width: 148, height: 148)), 20)
        ln([NSPoint(x: c.x, y: c.y - 10), NSPoint(x: c.x, y: c.y + 34)], 18)
        ln([NSPoint(x: c.x, y: c.y - 10), NSPoint(x: c.x + 34, y: c.y - 30)], 18)
        ln([NSPoint(x: c.x - 22, y: c.y + 82), NSPoint(x: c.x + 22, y: c.y + 82)], 18)
        ln([NSPoint(x: c.x, y: c.y + 64), NSPoint(x: c.x, y: c.y + 82)], 18)
    case 3: // traceroute: hops along a path
        let pts = [NSPoint(x: 182, y: 236), NSPoint(x: 232, y: 330), NSPoint(x: 290, y: 250), NSPoint(x: 336, y: 336)]
        ln(pts, 12)
        for (i, q) in pts.enumerated() { W.setFill(); disc(q, i == 3 ? 30 : 24).fill() }
    case 4: // destination unreachable: no-entry sign
        st(NSBezierPath(ovalIn: NSRect(x: c.x - 84, y: c.y - 84, width: 168, height: 168)), 22)
        ln([NSPoint(x: c.x - 50, y: c.y), NSPoint(x: c.x + 50, y: c.y)], 30)
    case 5: // error report: warning triangle
        let t = line([NSPoint(x: 256, y: 366), NSPoint(x: 170, y: 220), NSPoint(x: 342, y: 220)], width: 22, closed: true)
        st(t, 22)
        ln([NSPoint(x: 256, y: 322), NSPoint(x: 256, y: 266)], 22)
        W.setFill(); disc(NSPoint(x: 256, y: 238), 12).fill()
    case 6: // control message: envelope with an exclamation mark
        let e = NSBezierPath(roundedRect: NSRect(x: 164, y: 222, width: 184, height: 132), xRadius: 22, yRadius: 22)
        st(e, 20)
        ln([NSPoint(x: 176, y: 336), NSPoint(x: 256, y: 270), NSPoint(x: 336, y: 336)], 18)
        W.setFill(); disc(NSPoint(x: 256, y: 244), 0).fill()
    case 7: // traffic light: signalling/controlling the flow
        st(NSBezierPath(roundedRect: NSRect(x: 188, y: 196, width: 136, height: 190), xRadius: 44, yRadius: 44), 22)
        W.setFill()
        for y in [342.0, 291.0, 240.0] { disc(NSPoint(x: 256, y: CGFloat(y)), 20).fill() }
    case 8: // control panel: sliders
        for (y, x) in [(346.0, 214.0), (292.0, 300.0), (238.0, 242.0)] {
            ln([NSPoint(x: 172, y: CGFloat(y)), NSPoint(x: 340, y: CGFloat(y))], 14)
            NSColor(white: 1, alpha: 1).setFill(); disc(NSPoint(x: CGFloat(x), y: CGFloat(y)), 26).fill()
        }
    case 9: // information message: "i" in a circle
        st(NSBezierPath(ovalIn: NSRect(x: c.x - 84, y: c.y - 84, width: 168, height: 168)), 20)
        ln([NSPoint(x: 256, y: 270), NSPoint(x: 256, y: 232)], 24)
        W.setFill(); disc(NSPoint(x: 256, y: 336), 14).fill()
    case 10: // sonar ping: a source and the pulses it sends out (the same picture as the module's symbol)
        let o = NSPoint(x: 196, y: 290)
        W.setFill(); disc(o, 24).fill()
        for r in [72.0, 124.0, 176.0] {
            let a = NSBezierPath()
            a.appendArc(withCenter: o, radius: CGFloat(r), startAngle: -46, endAngle: 46)
            st(a, 22)
        }
    default: // 0: message bubble with a gear
        let b = NSBezierPath(roundedRect: NSRect(x: 160, y: 232, width: 192, height: 108), xRadius: 30, yRadius: 30)
        st(b, 16)
        ln([NSPoint(x: 196, y: 238), NSPoint(x: 186, y: 192), NSPoint(x: 236, y: 232)], 16)
    }
}

func shieldBase() {
    let sh = shield()
    white(0.13).setFill(); sh.fill()
    white(1).setStroke(); sh.stroke()
    // the app icon's two accent dots
    rgb(1.0, 0.62, 0.12).setFill(); disc(NSPoint(x: 160, y: 372), 11).fill()
    rgb(0.30, 0.86, 0.94).setFill(); disc(NSPoint(x: 352, y: 372), 11).fill()
}

/// Draws the protocol symbol, then rescales it so every symbol fills the same square box
/// (longest side = `box`), keeping its proportions and centring it inside the shield.
func fittedGlyph(_ proto: String) {
    let box: CGFloat = 188, center = NSPoint(x: 256, y: 280)
    let off = NSImage(size: NSSize(width: S, height: S)); off.lockFocus()
    glyph(proto)
    off.unlockFocus()
    guard let rep = NSBitmapImageRep(data: off.tiffRepresentation!) else { return }
    let sc = CGFloat(rep.pixelsWide) / S
    var minX = rep.pixelsWide, maxX = 0, minY = rep.pixelsHigh, maxY = 0
    for y in 0..<rep.pixelsHigh { for x in 0..<rep.pixelsWide where (rep.colorAt(x: x, y: y)?.alphaComponent ?? 0) > 0.05 {
        minX = min(minX, x); maxX = max(maxX, x); minY = min(minY, y); maxY = max(maxY, y) } }
    guard maxX > minX else { return }
    // bitmap rows run top-down; drawing space runs bottom-up
    let r = NSRect(x: CGFloat(minX) / sc, y: S - CGFloat(maxY + 1) / sc,
                   width: CGFloat(maxX - minX + 1) / sc, height: CGFloat(maxY - minY + 1) / sc)
    let k = box / max(r.width, r.height)
    let dst = NSRect(x: center.x - r.width * k / 2, y: center.y - r.height * k / 2, width: r.width * k, height: r.height * k)
    off.draw(in: dst, from: r, operation: .sourceOver, fraction: 1)
}

func glyph(_ proto: String) {
    NSColor.white.setStroke(); NSColor.white.setFill()
    let w: CGFloat = 20
    switch proto {
    case "TCP": // an acknowledged two-way exchange
        line([NSPoint(x: 168, y: 300), NSPoint(x: 340, y: 300)], width: w).stroke()
        line([NSPoint(x: 312, y: 328), NSPoint(x: 342, y: 300), NSPoint(x: 312, y: 272)], width: w).stroke()
        line([NSPoint(x: 344, y: 236), NSPoint(x: 172, y: 236)], width: w).stroke()
        line([NSPoint(x: 200, y: 264), NSPoint(x: 170, y: 236), NSPoint(x: 200, y: 208)], width: w).stroke()
    case "UDP": // a datagram thrown one way
        let plane = line([NSPoint(x: 352, y: 344), NSPoint(x: 168, y: 292), NSPoint(x: 236, y: 268), NSPoint(x: 258, y: 176)], width: 16, closed: true)
        white(0.18).setFill(); plane.fill(); NSColor.white.setStroke(); plane.stroke()
        line([NSPoint(x: 352, y: 344), NSPoint(x: 236, y: 268)], width: 12).stroke()
        for (i, y) in [250.0, 214.0].enumerated() {
            line([NSPoint(x: 150 + CGFloat(i) * 14, y: CGFloat(y)), NSPoint(x: 196 + CGFloat(i) * 14, y: CGFloat(y) - 14)], width: 14).stroke()
        }
    default: // ICMP = Internet CONTROL Message Protocol
        icmpGlyph(Int(ProcessInfo.processInfo.environment["ICMP_VARIANT"] ?? "10") ?? 0, w)
    }
}

func badge(ok: Bool) {
    let c = NSPoint(x: 388, y: 124), r: CGFloat = 86
    withState {
        let s = NSShadow(); s.shadowBlurRadius = 12; s.shadowOffset = NSSize(width: 0, height: -5); s.shadowColor = NSColor.black.withAlphaComponent(0.35); s.set()
        NSColor.white.setFill(); disc(c, r + 12).fill()
    }
    let d = disc(c, r)
    let g = ok ? (rgb(0.30, 0.84, 0.50), rgb(0.10, 0.62, 0.34)) : (rgb(0.97, 0.38, 0.42), rgb(0.80, 0.14, 0.24))
    ramp(g.0, g.1).draw(in: d, angle: -90)
    let m = NSBezierPath(); m.lineWidth = 26; m.lineCapStyle = .round; m.lineJoinStyle = .round
    if ok { m.move(to: NSPoint(x: c.x - 42, y: c.y - 2)); m.line(to: NSPoint(x: c.x - 12, y: c.y - 32)); m.line(to: NSPoint(x: c.x + 44, y: c.y + 34)) }
    else {
        m.move(to: NSPoint(x: c.x - 34, y: c.y - 34)); m.line(to: NSPoint(x: c.x + 34, y: c.y + 34))
        m.move(to: NSPoint(x: c.x - 34, y: c.y + 34)); m.line(to: NSPoint(x: c.x + 34, y: c.y - 34))
    }
    NSColor.white.setStroke(); m.stroke()
}

func render(proto: String, ok: Bool) -> Data {
    let img = NSImage(size: NSSize(width: S, height: S)); img.lockFocus()
    tile(ok ? tiles[proto]! : slate)
    shieldBase()
    fittedGlyph(proto)
    badge(ok: ok)
    img.unlockFocus()
    return NSBitmapImageRep(data: img.tiffRepresentation!)!.representation(using: .png, properties: [:])!
}

for proto in ["TCP", "UDP", "ICMP"] {
    for ok in [true, false] {
        let asset = "Notice\(proto)\(ok ? "Accepted" : "Rejected")"
        let folder = "\(out)/\(asset).imageset"
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        try render(proto: proto, ok: ok).write(to: URL(fileURLWithPath: "\(folder)/\(asset).png"))
        try """
        {"images":[{"idiom":"universal","filename":"\(asset).png"}],"info":{"author":"xcode","version":1}}
        """.write(toFile: "\(folder)/Contents.json", atomically: true, encoding: .utf8)
    }
}
