// Generates the small "interface" badges (Wi-Fi, Ethernet, Thunderbolt, Bluetooth, VPN, Other)
// that mark which network interface a packet arrived on. Same visual language as the protocol
// notice icons: white ring, flat gradient disc, white line-art glyph. Meant to be composited in a
// corner of a notice icon; also exported on their own.
// Usage: swift Tools/make-interface-badges.swift App/Resources/Assets.xcassets
import AppKit

let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "."
let S: CGFloat = 512
func rgb(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat) -> NSColor { NSColor(red: r, green: g, blue: b, alpha: 1) }
func withState(_ body: () -> Void) { NSGraphicsContext.current?.saveGraphicsState(); body(); NSGraphicsContext.current?.restoreGraphicsState() }
func disc(_ c: NSPoint, _ r: CGFloat) -> NSBezierPath { NSBezierPath(ovalIn: NSRect(x: c.x - r, y: c.y - r, width: 2 * r, height: 2 * r)) }
func poly(_ pts: [NSPoint], width: CGFloat, closed: Bool = false) -> NSBezierPath {
    let p = NSBezierPath(); p.move(to: pts[0]); pts.dropFirst().forEach { p.line(to: $0) }
    if closed { p.close() }
    p.lineWidth = width; p.lineCapStyle = .round; p.lineJoinStyle = .round; return p
}
func ramp(_ a: NSColor, _ b: NSColor) -> NSGradient {
    NSGradient(colors: [a, a.blended(withFraction: 0.5, of: b) ?? a, b], atLocations: [0, 0.5, 1], colorSpace: .sRGB)!
}

struct Kind { let name: String; let top: NSColor; let bottom: NSColor; let draw: () -> Void }
let C = NSPoint(x: 256, y: 256)
let white = NSColor.white

let kinds: [Kind] = [
    Kind(name: "WiFi", top: rgb(0.34, 0.66, 1.0), bottom: rgb(0.08, 0.34, 0.88)) {
        white.setFill(); white.setStroke()
        let o = NSPoint(x: 256, y: 168)
        disc(o, 21).fill()
        for r in [74.0, 126.0, 178.0] {
            let a = NSBezierPath(); a.appendArc(withCenter: o, radius: CGFloat(r), startAngle: 45, endAngle: 135)
            a.lineWidth = 26; a.lineCapStyle = .round; a.stroke()
        }
    },
    Kind(name: "Ethernet", top: rgb(1.0, 0.68, 0.24), bottom: rgb(0.86, 0.38, 0.06)) {
        // an RJ45 socket: body with the latch notch on top and four contacts
        white.setStroke()
        let body = NSBezierPath()
        body.move(to: NSPoint(x: 168, y: 164)); body.line(to: NSPoint(x: 168, y: 322)); body.line(to: NSPoint(x: 226, y: 322))
        body.line(to: NSPoint(x: 226, y: 350)); body.line(to: NSPoint(x: 286, y: 350)); body.line(to: NSPoint(x: 286, y: 322))
        body.line(to: NSPoint(x: 344, y: 322)); body.line(to: NSPoint(x: 344, y: 164)); body.close()
        body.lineWidth = 22; body.lineJoinStyle = .round; body.stroke()
        for x in [204.0, 238.0, 274.0, 308.0] {
            poly([NSPoint(x: x, y: 190), NSPoint(x: x, y: 262)], width: 14).stroke()
        }
    },
    Kind(name: "Thunderbolt", top: rgb(0.98, 0.40, 0.66), bottom: rgb(0.70, 0.10, 0.42)) {
        white.setFill(); white.setStroke()
        let bolt = poly([NSPoint(x: 300, y: 428), NSPoint(x: 174, y: 244), NSPoint(x: 246, y: 244), NSPoint(x: 214, y: 84),
                         NSPoint(x: 342, y: 280), NSPoint(x: 268, y: 280)], width: 12, closed: true)
        bolt.fill(); bolt.stroke()
    },
    Kind(name: "Bluetooth", top: rgb(0.50, 0.50, 1.0), bottom: rgb(0.20, 0.14, 0.74)) {
        white.setStroke()
        poly([NSPoint(x: 176, y: 322), NSPoint(x: 336, y: 194), NSPoint(x: 256, y: 118), NSPoint(x: 256, y: 394),
              NSPoint(x: 336, y: 318), NSPoint(x: 176, y: 190)], width: 24).stroke()
    },
    Kind(name: "VPN", top: rgb(0.34, 0.72, 0.70), bottom: rgb(0.08, 0.38, 0.46)) {
        // a padlock: the tunnel is private
        white.setStroke(); white.setFill()
        let shackle = NSBezierPath(); shackle.appendArc(withCenter: NSPoint(x: 256, y: 270), radius: 58, startAngle: 0, endAngle: 180)
        shackle.lineWidth = 24; shackle.lineCapStyle = .round; shackle.stroke()
        let body = NSBezierPath(roundedRect: NSRect(x: 166, y: 150, width: 180, height: 132), xRadius: 26, yRadius: 26)
        body.fill()
        rgb(0.08, 0.38, 0.46).setFill(); disc(NSPoint(x: 256, y: 224), 16).fill()
        rgb(0.08, 0.38, 0.46).setStroke(); poly([NSPoint(x: 256, y: 224), NSPoint(x: 256, y: 186)], width: 14).stroke()
    },
    Kind(name: "Other", top: rgb(0.66, 0.68, 0.78), bottom: rgb(0.30, 0.32, 0.46)) {
        // a generic network: three linked nodes
        white.setStroke(); white.setFill()
        let a = NSPoint(x: 256, y: 336), b = NSPoint(x: 178, y: 180), c = NSPoint(x: 334, y: 180)
        for (p, q) in [(a, b), (a, c), (b, c)] { poly([p, q], width: 16).stroke() }
        for p in [a, b, c] { disc(p, 34).fill() }
    },
]

func renderBadge(_ k: Kind) -> Data {
    let img = NSImage(size: NSSize(width: S, height: S)); img.lockFocus()
    withState {
        let s = NSShadow(); s.shadowBlurRadius = 10; s.shadowOffset = NSSize(width: 0, height: -4); s.shadowColor = NSColor.black.withAlphaComponent(0.30); s.set()
        white.setFill(); disc(C, 244).fill()
    }
    let d = disc(C, 218)
    ramp(k.top, k.bottom).draw(in: d, angle: -90)
    withState { d.addClip(); k.draw() }
    img.unlockFocus()
    return NSBitmapImageRep(data: img.tiffRepresentation!)!.representation(using: .png, properties: [:])!
}

for k in kinds {
    let asset = "Iface\(k.name)"
    let folder = "\(out)/\(asset).imageset"
    try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
    try renderBadge(k).write(to: URL(fileURLWithPath: "\(folder)/\(asset).png"))
    try """
    {"images":[{"idiom":"universal","filename":"\(asset).png"}],"info":{"author":"xcode","version":1}}
    """.write(toFile: "\(folder)/Contents.json", atomically: true, encoding: .utf8)
}
