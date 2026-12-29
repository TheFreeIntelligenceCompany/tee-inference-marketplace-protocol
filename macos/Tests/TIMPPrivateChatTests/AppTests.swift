import XCTest
@testable import TIMPPrivateChat

final class AppTests: XCTestCase {
    private let pins = AttestationClient.Pins(mrtd: "aa", bootRTMRs: ["b0", "b1", "b2"], rtmr3: "cc")

    private func proof(_ provider: [String: Any], rtmr3: String = "cc") -> [String: Any] {
        var pinned = provider
        pinned["url"] = TIMPConfig.enclaveBaseURL.absoluteString
        return [
            "expected_measurements": ["mrtd": ["aa"], "rtmr0": ["b0"], "rtmr1": ["b1"], "rtmr2": ["b2"], "rtmr3": [rtmr3]],
            "pinned_providers": [pinned],
        ]
    }

    func testVerifiedNeedsACurrentCheckUnderTheAppsPins() {
        func status(_ json: [String: Any]) -> VerificationStatus {
            AttestationClient.snapshot(proof: json, pins: pins).status
        }
        XCTAssertEqual(status(proof(["trust_level": "verified_dcap_v4", "policy_current": true])), .verified)
        XCTAssertEqual(status(proof(["trust_level": "verified_dcap_v4", "policy_current": false])), .idle)
        XCTAssertEqual(status(proof(["trust_level": "verified_dcap_v4"])), .idle)
        XCTAssertEqual(status(proof(["trust_level": "registry_allowlist", "policy_current": true])), .idle)
        XCTAssertEqual(status(proof(["trust_level": "verified_dcap_v4", "policy_current": true], rtmr3: "dd")), .mismatch)
        // With no release measurements in the build, nothing verifies.
        XCTAssertEqual(AttestationClient.snapshot(proof: proof(["trust_level": "verified_dcap_v4", "policy_current": true])).status, .mismatch)
    }

    @MainActor
    func testCurlExampleRunsInAShellWithThisLaunchsToken() throws {
        XCTAssertEqual(TIMPConfig.localProxyToken.count, 64)
        // A stand-in curl prints its arguments, one per line.
        let hostile = "m\"}'; echo INJECTED; '"
        for model in [TIMPConfig.defaultModel, hostile] {
            let shell = Process()
            shell.executableURL = URL(fileURLWithPath: "/bin/bash")
            shell.arguments = ["-c", "curl() { printf '%s\\n' \"$@\"; }\n" + SidebarView.curlExample(model: model)]
            let out = Pipe()
            shell.standardOutput = out
            try shell.run()
            let lines = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                .split(separator: "\n").map(String.init)
            XCTAssertFalse(lines.contains("INJECTED"))
            XCTAssertTrue(lines.contains("Authorization: Bearer " + TIMPConfig.localProxyToken))
            let body = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(lines.last!.utf8)) as? [String: Any])
            XCTAssertEqual(body["model"] as? String, model)
        }
    }

    func testAShortWalletKeyIsPaddedAndTheOriginalKept() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = dir.appendingPathComponent("wallet.key")
        let short = "0x" + String(repeating: "ab", count: 31) + "\n"
        try short.write(to: key, atomically: true, encoding: .utf8)

        try TimpBackendManager.repairShortKey(at: key)
        try TimpBackendManager.repairShortKey(at: key)

        XCTAssertEqual(try String(contentsOf: key, encoding: .utf8), "0x00" + String(repeating: "ab", count: 31) + "\n")
        XCTAssertEqual(try String(contentsOf: key.appendingPathExtension("orig"), encoding: .utf8), short)
        let mode = try FileManager.default.attributesOfItem(atPath: key.path)[.posixPermissions] as? Int
        XCTAssertEqual(mode, 0o600)
    }

    func testAProgramAlreadyOnThePortIsNeverUsed() async throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                XCTAssertEqual(Darwin.bind(fd, $0, length), 0)
                XCTAssertEqual(Darwin.listen(fd, 4), 0)
                XCTAssertEqual(getsockname(fd, $0, &length), 0)
            }
        }
        let backend = TimpBackendManager(port: Int(UInt16(bigEndian: addr.sin_port)))

        let owns = await backend.ownsListener()
        XCTAssertFalse(owns)
        let status = await backend.fetchProxyStatus()
        XCTAssertNil(status)
        let started = await backend.startProxy()
        XCTAssertFalse(started.ok)
        XCTAssertTrue(started.message.contains("did not start"), started.message)
    }

    func testStoppingReturnsOnlyWhenTheChildIsGone() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sh")
        child.arguments = ["-c", "trap '' TERM; while :; do sleep 0.1; done"]
        try child.run()
        usleep(200_000)
        TimpBackendManager.stop(child, grace: 0.5)
        XCTAssertFalse(child.isRunning)
    }
}
