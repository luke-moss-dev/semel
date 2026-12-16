// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SemelNotary",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "SemelNotaryCore",
            targets: ["SemelNotaryCore"]
        ),
        .executable(
            name: "SemelNotary",
            targets: ["SemelNotary"]
        )
    ],
    targets: [
        .target(
            name: "SemelNotaryCore",
            path: "Sources/SemelNotaryCore"
        ),
        .executableTarget(
            name: "SemelNotary",
            dependencies: ["SemelNotaryCore"],
            path: "Sources/SemelNotary",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("ServiceManagement"),
                .linkedFramework("CoreGraphics")
            ]
        ),
        .testTarget(
            name: "SemelNotaryCoreTests",
            dependencies: ["SemelNotaryCore"],
            path: "Tests/SemelNotaryCoreTests"
        )
    ]
)
