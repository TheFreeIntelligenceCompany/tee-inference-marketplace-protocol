// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "TIMPPrivateChat",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .executable(
            name: "TIMPPrivateChat",
            targets: ["TIMPPrivateChat"]
        )
    ],
    targets: [
        .executableTarget(
            name: "TIMPPrivateChat",
            path: "Sources/TIMPPrivateChat",
            linkerSettings: [
                .linkedFramework("Security"),
                .linkedFramework("AppKit")
            ]
        ),
        .testTarget(
            name: "TIMPPrivateChatTests",
            dependencies: ["TIMPPrivateChat"],
            path: "Tests/TIMPPrivateChatTests"
        )
    ]
)
