// macOS app icon (Mac-bar, Dock "надета"): dark rounded tile on the macOS icon grid (824 of 1024,
// radius 185) with the red mark. usage: swift tools/mac_app_icon.swift ios/Mac/App/Assets.xcassets/AppIcon.appiconset
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let dir = CommandLine.arguments[1]
let cs = CGColorSpace(name: CGColorSpace.sRGB)!
func rgb(_ h: UInt32, _ a: CGFloat = 1) -> CGColor {
    CGColor(colorSpace: cs, components: [CGFloat(h >> 16 & 255) / 255, CGFloat(h >> 8 & 255) / 255, CGFloat(h & 255) / 255, a])!
}
func render(_ n: Int) -> CGImage {
    let ctx = CGContext(data: nil, width: n, height: n, bitsPerComponent: 8, bytesPerRow: 0, space: cs,
                        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    let k = CGFloat(n) / 1024
    let tile = CGRect(x: 100 * k, y: 100 * k, width: 824 * k, height: 824 * k)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10 * k), blur: 28 * k, color: rgb(0, 0.35))
    ctx.addPath(CGPath(roundedRect: tile, cornerWidth: 185 * k, cornerHeight: 185 * k, transform: nil))
    ctx.setFillColor(rgb(0x0E0E0E))
    ctx.fillPath()
    ctx.restoreGState()
    let w = tile.width * 66 / 96, h = w / 2, s = w / 96
    let m = CGRect(x: tile.midX - w / 2, y: tile.midY - h / 2, width: w, height: h)
    let p = CGMutablePath()
    p.addRoundedRect(in: m, cornerWidth: h / 2, cornerHeight: h / 2)
    for cx in [24.0, 72.0] { p.addEllipse(in: CGRect(x: m.minX + (cx - 13) * s, y: m.minY + 11 * s, width: 26 * s, height: 26 * s)) }
    ctx.addPath(p)
    ctx.setFillColor(rgb(0xFF4A1C))
    ctx.fillPath(using: .evenOdd)
    return ctx.makeImage()!
}
var images: [[String: String]] = []
for (pt, scales) in [(16, [1, 2]), (32, [1, 2]), (128, [1, 2]), (256, [1, 2]), (512, [1, 2])] {
    for sc in scales {
        let name = "icon-\(pt)@\(sc)x.png"
        let dst = CGImageDestinationCreateWithURL(URL(fileURLWithPath: dir + "/" + name) as CFURL, UTType.png.identifier as CFString, 1, nil)!
        CGImageDestinationAddImage(dst, render(pt * sc), nil)
        CGImageDestinationFinalize(dst)
        images.append(["idiom": "mac", "size": "\(pt)x\(pt)", "scale": "\(sc)x", "filename": name])
    }
}
let json: [String: Any] = ["images": images, "info": ["author": "xcode", "version": 1]]
try JSONSerialization.data(withJSONObject: json, options: [.prettyPrinted, .sortedKeys]).write(to: URL(fileURLWithPath: dir + "/Contents.json"))
