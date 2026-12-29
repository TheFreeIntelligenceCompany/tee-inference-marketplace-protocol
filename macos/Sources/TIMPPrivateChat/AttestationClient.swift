import Foundation

/// What the app knows about the enclave. It does not judge a quote itself: the verifying proxy
/// that this app started does the Intel check, and this reads that proxy's proof.
enum AttestationClient {
    struct Pins {
        var mrtd = TIMPConfig.pinnedMRTD
        var bootRTMRs = [TIMPConfig.pinnedRTMR0, TIMPConfig.pinnedRTMR1, TIMPConfig.pinnedRTMR2]
        var rtmr3 = TIMPConfig.pinnedRTMR3
    }

    /// `/timp/proof` of the proxy at `port`. The caller must own that proxy: the request carries its token.
    static func fetchLocalProxyProof(port: Int) async -> AttestationSnapshot? {
        guard let url = URL(string: "http://\(TIMPConfig.localProxyHost):\(port)/timp/proof") else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = 5
        req.setValue("Bearer \(TIMPConfig.localProxyToken)", forHTTPHeaderField: "Authorization")
        guard let (data, resp) = try? await URLSession.shared.data(for: req),
              let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return snapshot(proof: json)
    }

    static func snapshot(proof json: [String: Any], pins: Pins = Pins()) -> AttestationSnapshot {
        let policy = json["expected_measurements"] as? [String: [String]] ?? [:]
        func enforced(_ register: String) -> String {
            (policy[register] ?? [])
                .map { $0.lowercased().replacingOccurrences(of: "0x", with: "", options: .anchored) }
                .joined(separator: ", ")
        }
        var snap = AttestationSnapshot(
            status: .mismatch,
            summary: "Local proxy is not enforcing this app's pinned measurements. Restart it from this app.",
            checkedAt: Date()
        )
        let mrtd = enforced("mrtd")
        let bootRTMRs = [enforced("rtmr0"), enforced("rtmr1"), enforced("rtmr2")]
        let rtmr3 = enforced("rtmr3")
        snap.mrtd = mrtd
        snap.mrtdMatchesPin = !mrtd.isEmpty && mrtd == pins.mrtd.lowercased()
        snap.bootRTMRs = bootRTMRs.joined(separator: "\n")
        snap.bootRTMRsMatchPins = !bootRTMRs.contains("") && bootRTMRs == pins.bootRTMRs.map { $0.lowercased() }
        snap.rtmr3 = rtmr3
        snap.rtmr3MatchesPin = !rtmr3.isEmpty && rtmr3 == pins.rtmr3.lowercased()
        guard snap.measurementsMatchPins else {
            if [pins.mrtd, pins.rtmr3].contains("") || pins.bootRTMRs.contains("") {
                snap.summary = "This build has no release measurements yet, so nothing can be verified."
            }
            return snap
        }

        let enclaveURL = TIMPConfig.enclaveBaseURL.absoluteString
        let checked = (json["pinned_providers"] as? [[String: Any]] ?? []).first { ($0["url"] as? String) == enclaveURL }
        snap.tlsKeySHA256 = checked?["tls_pubkey_sha256"] as? String
        if (checked?["trust_level"] as? String) == "verified_dcap_v4", checked?["policy_current"] as? Bool == true {
            snap.status = .verified
            snap.summary = "Local proxy verified the Intel TDX quote, all five measurements and the TLS key."
        } else {
            snap.status = .idle
            snap.summary = "Local proxy verifies the enclave before sending your first message."
        }
        return snap
    }
}
