// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "PortSentryCore",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "PortSentryCore", targets: ["PortSentryCore"]),
        .executable(name: "pscapture", targets: ["pscapture"]),
        .executable(name: "portsentryd", targets: ["portsentryd"])
    ],
    targets: [
        .target(name: "CBPF"),
        .target(
            name: "PortSentryCore",
            dependencies: ["CBPF"],
            linkerSettings: [
                .linkedLibrary("sqlite3")
            ]
        ),
        .executableTarget(
            name: "pscapture",
            dependencies: ["PortSentryCore"]
        ),
        .executableTarget(
            name: "portsentryd",
            dependencies: ["PortSentryCore"]
        ),
        .testTarget(
            name: "PortSentryCoreTests",
            dependencies: ["PortSentryCore"]
        )
    ]
)
