// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "ClamAVStudio",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "ClamAVCore", targets: ["ClamAVCore"]),
        .executable(name: "ClamAVStudio", targets: ["ClamAVStudio"]),
        .executable(name: "ClamAVStudioCLI", targets: ["ClamAVStudioCLI"]),
        .executable(name: "ClamAVCoreChecks", targets: ["ClamAVCoreChecks"])
    ],
    targets: [
        .target(name: "ClamAVCore"),
        .executableTarget(
            name: "ClamAVStudio",
            dependencies: ["ClamAVCore"]
        ),
        .executableTarget(
            name: "ClamAVStudioCLI",
            dependencies: ["ClamAVCore"]
        ),
        .executableTarget(
            name: "ClamAVCoreChecks",
            dependencies: ["ClamAVCore"],
            path: "Checks/ClamAVCoreChecks"
        )
    ]
)
