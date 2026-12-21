import AppKit

// Draws the app icon: a violet-to-blue rounded square with a white key.
// Usage: swift make-icon.swift <out.iconset-dir>
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.iconset"
try? FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)

func render(_ px: Int) -> Data {
    let s = CGFloat(px)
    let img = NSImage(size: NSSize(width: s, height: s))
    img.lockFocus()
    let inset = s * 0.06
    let rect = NSRect(x: inset, y: inset, width: s - 2 * inset, height: s - 2 * inset)
    let path = NSBezierPath(roundedRect: rect, xRadius: s * 0.22, yRadius: s * 0.22)
    NSGradient(colors: [NSColor(red: 0.42, green: 0.30, blue: 0.95, alpha: 1), NSColor(red: 0.24, green: 0.78, blue: 1.0, alpha: 1)])!
        .draw(in: path, angle: -50)
    if let sym = NSImage(systemSymbolName: "key.horizontal.fill", accessibilityDescription: nil) {
        let cfg = NSImage.SymbolConfiguration(pointSize: s * 0.46, weight: .semibold)
        let tinted = sym.withSymbolConfiguration(cfg)!
        let size = tinted.size
        let r = NSRect(x: (s - size.width) / 2, y: (s - size.height) / 2, width: size.width, height: size.height)
        NSColor.white.set()
        tinted.lockFocus()
        NSColor.white.set()
        NSRect(origin: .zero, size: size).fill(using: .sourceAtop)
        tinted.unlockFocus()
        tinted.draw(in: r)
    }
    img.unlockFocus()
    let rep = NSBitmapImageRep(data: img.tiffRepresentation!)!
    return rep.representation(using: .png, properties: [:])!
}

for (name, px) in [("16x16", 16), ("16x16@2x", 32), ("32x32", 32), ("32x32@2x", 64), ("128x128", 128), ("128x128@2x", 256), ("256x256", 256), ("256x256@2x", 512), ("512x512", 512), ("512x512@2x", 1024)] {
    try render(px).write(to: URL(fileURLWithPath: "\(out)/icon_\(name).png"))
}
