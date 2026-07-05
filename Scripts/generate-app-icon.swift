#!/usr/bin/env swift

import AppKit
import Foundation

let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let resources = root.appendingPathComponent("Resources", isDirectory: true)
let source = resources.appendingPathComponent("AppIcon-1024.png")

try FileManager.default.createDirectory(at: resources, withIntermediateDirectories: true)

enum IconGenerationError: LocalizedError {
    case bitmapAllocationFailed
    case pngRenderingFailed

    var errorDescription: String? {
        switch self {
        case .bitmapAllocationFailed:
            return "Unable to allocate icon bitmap."
        case .pngRenderingFailed:
            return "Unable to render icon PNG."
        }
    }
}

func drawIcon(in rect: NSRect) {
    let scale = rect.width / 1024
    NSGraphicsContext.current?.cgContext.scaleBy(x: scale, y: scale)

    NSColor.clear.setFill()
    NSRect(x: 0, y: 0, width: 1024, height: 1024).fill()

    let bounds = NSRect(x: 0, y: 0, width: 1024, height: 1024)
    let background = NSBezierPath(roundedRect: bounds.insetBy(dx: 56, dy: 56), xRadius: 220, yRadius: 220)
    NSGradient(colors: [
        NSColor(calibratedRed: 0.02, green: 0.12, blue: 0.15, alpha: 1.0),
        NSColor(calibratedRed: 0.03, green: 0.31, blue: 0.34, alpha: 1.0),
        NSColor(calibratedRed: 0.46, green: 0.78, blue: 0.62, alpha: 1.0)
    ])?.draw(in: background, angle: 48)

    NSColor.white.withAlphaComponent(0.18).setStroke()
    background.lineWidth = 8
    background.stroke()

    let innerGlow = NSBezierPath(roundedRect: bounds.insetBy(dx: 96, dy: 96), xRadius: 178, yRadius: 178)
    NSColor.white.withAlphaComponent(0.10).setStroke()
    innerGlow.lineWidth = 6
    innerGlow.stroke()

    let shield = NSBezierPath()
    shield.move(to: NSPoint(x: 512, y: 824))
    shield.curve(to: NSPoint(x: 756, y: 722), controlPoint1: NSPoint(x: 604, y: 812), controlPoint2: NSPoint(x: 688, y: 772))
    shield.curve(to: NSPoint(x: 692, y: 292), controlPoint1: NSPoint(x: 742, y: 526), controlPoint2: NSPoint(x: 732, y: 392))
    shield.curve(to: NSPoint(x: 512, y: 176), controlPoint1: NSPoint(x: 650, y: 238), controlPoint2: NSPoint(x: 590, y: 202))
    shield.curve(to: NSPoint(x: 332, y: 292), controlPoint1: NSPoint(x: 434, y: 202), controlPoint2: NSPoint(x: 374, y: 238))
    shield.curve(to: NSPoint(x: 268, y: 722), controlPoint1: NSPoint(x: 292, y: 392), controlPoint2: NSPoint(x: 282, y: 526))
    shield.curve(to: NSPoint(x: 512, y: 824), controlPoint1: NSPoint(x: 336, y: 772), controlPoint2: NSPoint(x: 420, y: 812))
    shield.close()

    NSGradient(colors: [
        NSColor.white.withAlphaComponent(0.78),
        NSColor(calibratedRed: 0.73, green: 0.96, blue: 0.90, alpha: 0.48),
        NSColor(calibratedRed: 0.05, green: 0.48, blue: 0.48, alpha: 0.72)
    ])?.draw(in: shield, angle: -72)

    NSColor.white.withAlphaComponent(0.72).setStroke()
    shield.lineWidth = 12
    shield.stroke()

    let center = NSPoint(x: 512, y: 504)
    for index in 0..<12 {
        let angle = (Double(index) / 12.0) * Double.pi * 2.0
        let startRadius = CGFloat(76)
        let endRadius = CGFloat(index.isMultiple(of: 2) ? 210 : 174)
        let start = NSPoint(x: center.x + cos(angle) * startRadius, y: center.y + sin(angle) * startRadius)
        let end = NSPoint(x: center.x + cos(angle) * endRadius, y: center.y + sin(angle) * endRadius)
        let path = NSBezierPath()
        path.move(to: start)
        path.line(to: end)
        NSColor(calibratedRed: 0.78, green: 1.0, blue: 0.82, alpha: 0.62).setStroke()
        path.lineCapStyle = .round
        path.lineWidth = index.isMultiple(of: 2) ? 18 : 12
        path.stroke()
    }

    let core = NSBezierPath(ovalIn: NSRect(x: 416, y: 408, width: 192, height: 192))
    NSGradient(colors: [
        NSColor(calibratedRed: 0.98, green: 1.0, blue: 0.90, alpha: 0.96),
        NSColor(calibratedRed: 0.44, green: 0.96, blue: 0.64, alpha: 0.92)
    ])?.draw(in: core, angle: 35)
    NSColor(calibratedRed: 0.02, green: 0.23, blue: 0.20, alpha: 0.42).setStroke()
    core.lineWidth = 10
    core.stroke()

    let scanArc = NSBezierPath()
    scanArc.appendArc(withCenter: center, radius: 286, startAngle: 205, endAngle: 328, clockwise: false)
    NSColor(calibratedRed: 0.69, green: 1.0, blue: 0.80, alpha: 0.86).setStroke()
    scanArc.lineWidth = 26
    scanArc.lineCapStyle = .round
    scanArc.stroke()

    let highlight = NSBezierPath(roundedRect: NSRect(x: 192, y: 660, width: 420, height: 82), xRadius: 41, yRadius: 41)
    NSColor.white.withAlphaComponent(0.16).setFill()
    highlight.fill()
}

func renderPNG(pixelSize: Int) throws -> Data {
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelSize,
        pixelsHigh: pixelSize,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else {
        throw IconGenerationError.bitmapAllocationFailed
    }

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    NSGraphicsContext.current?.imageInterpolation = .high
    drawIcon(in: NSRect(x: 0, y: 0, width: pixelSize, height: pixelSize))
    NSGraphicsContext.restoreGraphicsState()

    guard let png = rep.representation(using: .png, properties: [:]) else {
        throw IconGenerationError.pngRenderingFailed
    }
    return png
}

try renderPNG(pixelSize: 1024).write(to: source)
print("Generated \(source.path)")
