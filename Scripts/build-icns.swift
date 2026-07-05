#!/usr/bin/env swift

import Foundation

let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let iconset = root.appendingPathComponent("Resources/AppIcon.iconset", isDirectory: true)
let output = root.appendingPathComponent("Resources/AppIcon.icns")

let chunks: [(String, String)] = [
    ("icp4", "icon_16x16.png"),
    ("icp5", "icon_32x32.png"),
    ("icp6", "icon_32x32@2x.png"),
    ("ic07", "icon_128x128.png"),
    ("ic08", "icon_256x256.png"),
    ("ic09", "icon_512x512.png"),
    ("ic10", "icon_512x512@2x.png"),
    ("ic11", "icon_16x16@2x.png"),
    ("ic12", "icon_32x32@2x.png"),
    ("ic13", "icon_128x128@2x.png"),
    ("ic14", "icon_256x256@2x.png")
]

func ascii(_ string: String) -> Data {
    Data(string.utf8)
}

func bigEndianUInt32(_ value: Int) -> Data {
    var number = UInt32(value).bigEndian
    return Data(bytes: &number, count: MemoryLayout<UInt32>.size)
}

var body = Data()

for (type, filename) in chunks {
    let pngURL = iconset.appendingPathComponent(filename)
    let png = try Data(contentsOf: pngURL)
    body.append(ascii(type))
    body.append(bigEndianUInt32(png.count + 8))
    body.append(png)
}

var icns = Data()
icns.append(ascii("icns"))
icns.append(bigEndianUInt32(body.count + 8))
icns.append(body)
try icns.write(to: output, options: .atomic)

print("Packed \(output.path)")
