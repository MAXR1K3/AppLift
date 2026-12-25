import AppKit
let folder = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
for size in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let pixels = size * scale
        let image = NSImage(size: NSSize(width: pixels, height: pixels))
        image.lockFocus()
        let bounds = NSRect(x: 0, y: 0, width: pixels, height: pixels)
        let inset = CGFloat(pixels) * 0.065
        let tile = NSBezierPath(roundedRect: bounds.insetBy(dx: inset, dy: inset), xRadius: CGFloat(pixels) * 0.21, yRadius: CGFloat(pixels) * 0.21)
        NSGradient(starting: NSColor(red: 0.20, green: 0.55, blue: 0.95, alpha: 1), ending: NSColor(red: 0.09, green: 0.24, blue: 0.58, alpha: 1))!.draw(in: tile, angle: -75)
        if let symbol = NSImage(systemSymbolName: "app.badge.checkmark", accessibilityDescription: nil)?.withSymbolConfiguration(.init(pointSize: CGFloat(pixels) * 0.49, weight: .medium)) {
            let rect = NSRect(x: CGFloat(pixels) * 0.23, y: CGFloat(pixels) * 0.23, width: CGFloat(pixels) * 0.54, height: CGFloat(pixels) * 0.54)
            let tinted = NSImage(size: symbol.size)
            tinted.lockFocus(); symbol.draw(at: .zero, from: .zero, operation: .sourceOver, fraction: 1)
            NSColor.white.set(); NSRect(origin: .zero, size: symbol.size).fill(using: .sourceAtop); tinted.unlockFocus()
            tinted.draw(in: rect)
        }
        image.unlockFocus()
        let data = NSBitmapImageRep(data: image.tiffRepresentation!)!.representation(using: .png, properties: [:])!
        try data.write(to: folder.appendingPathComponent("icon_\(size)x\(size)\(scale == 2 ? "@2x" : "").png"))
    }
}
