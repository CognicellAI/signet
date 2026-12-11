// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "SignetMenu", platforms: [.macOS(.v13)],
    products: [.executable(name: "SignetMenu", targets: ["SignetMenu"])],
    targets: [.executableTarget(name: "SignetMenu")])
