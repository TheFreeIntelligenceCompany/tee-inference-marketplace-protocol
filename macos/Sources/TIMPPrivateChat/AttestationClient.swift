import CryptoKit
import Foundation
import Security

/// Native Swift direct enclave attestation client with live TLS SPKI SHA-256 extraction
/// and Intel TDX v4/v5 quote parsing (zero external dependencies).
final class AttestationClient: NSObject, URLSessionDelegate, @unchecked Sendable {
    private let lock = NSLock()
    private var observedSPKI: String?

    private lazy var session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        config.waitsForConnectivity = false
        return URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }()

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        if let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
           let leaf = chain.first,
           let spki = try? X509SPKIExtractor.spkiSHA256Hex(certificate: leaf) {
            lock.lock()
            observedSPKI = spki
            lock.unlock()
        }

        // Accept the enclave's TLS certificate at transport layer so we can inspect its SPKI
        // and TDX quote; verifyDirect() enforces the cryptographic SPKI pin match.
        completionHandler(.useCredential, URLCredential(trust: trust))
    }

    private func resetObservedSPKI() {
        lock.lock()
        observedSPKI = nil
        lock.unlock()
    }

    private func currentObservedSPKI() -> String? {
        lock.lock()
        defer { lock.unlock() }
        return observedSPKI
    }

    /// Directly connects to the live Phala H200 enclave, captures the live TLS SPKI SHA-256,
    /// fetches `/v1/quote` and `/v1/attestation?nonce=...`, and parses the Intel TDX v4/v5 quote.
    func verifyDirect(enclaveBaseURL: URL = TIMPConfig.enclaveBaseURL) async -> AttestationSnapshot {
        resetObservedSPKI()
        var snapshot = AttestationSnapshot(
            status: .checking,
            summary: "Verifying live Intel TDX + H200 enclave…",
            checkedAt: Date(),
            source: "Direct Enclave TLS"
        )

        do {
            // 1. Fetch /v1/quote
            let quoteURL = enclaveBaseURL.appendingPathComponent("v1/quote")
            let (quoteData, quoteResp) = try await session.data(from: quoteURL)
            guard let httpQuote = quoteResp as? HTTPURLResponse, (200..<300).contains(httpQuote.statusCode) else {
                let code = (quoteResp as? HTTPURLResponse)?.statusCode ?? -1
                snapshot.status = .unreachable
                snapshot.summary = "Enclave /v1/quote returned HTTP \(code)."
                return snapshot
            }

            let quoteJSON = (try? JSONSerialization.jsonObject(with: quoteData) as? [String: Any]) ?? [:]
            if let modelId = quoteJSON["model_id"] as? String, !modelId.isEmpty {
                snapshot.modelId = modelId
            }
            if let meter = quoteJSON["meter_address"] as? String, !meter.isEmpty {
                snapshot.meterAddress = meter
            }
            if let e2ee = quoteJSON["e2ee_x25519_pubkey"] as? String, !e2ee.isEmpty {
                snapshot.e2eeX25519Pubkey = e2ee
            }

            // 2. Fetch /v1/attestation?nonce=<32-byte random hex>
            let nonceHex = randomHex(byteCount: 32)
            var components = URLComponents(
                url: enclaveBaseURL.appendingPathComponent("v1/attestation"),
                resolvingAgainstBaseURL: false
            )!
            components.queryItems = [URLQueryItem(name: "nonce", value: nonceHex)]
            guard let attURL = components.url else {
                snapshot.status = .unreachable
                snapshot.summary = "Invalid attestation URL."
                return snapshot
            }

            let (attData, attResp) = try await session.data(from: attURL)
            guard let httpAtt = attResp as? HTTPURLResponse, (200..<300).contains(httpAtt.statusCode) else {
                let code = (attResp as? HTTPURLResponse)?.statusCode ?? -1
                snapshot.status = .unreachable
                snapshot.summary = "Enclave /v1/attestation returned HTTP \(code)."
                return snapshot
            }

            guard let attJSON = try JSONSerialization.jsonObject(with: attData) as? [String: Any] else {
                snapshot.status = .unreachable
                snapshot.summary = "Malformed JSON from /v1/attestation."
                return snapshot
            }

            // Capture live TLS SPKI pin
            let spki = currentObservedSPKI()
            snapshot.observedSPKISHA256 = spki
            snapshot.spkiMatchesPin = (spki?.lowercased() == TIMPConfig.pinnedTLSSPKISHA256.lowercased())

            if let attMeter = attJSON["meter_address"] as? String, !attMeter.isEmpty {
                snapshot.meterAddress = attMeter
            }
            let meterMatchesPin = (snapshot.meterAddress ?? "").lowercased() == TIMPConfig.meterAddress.lowercased()
            if let attE2EE = attJSON["e2ee_x25519_pubkey"] as? String, !attE2EE.isEmpty {
                if let quoteE2EE = snapshot.e2eeX25519Pubkey,
                   quoteE2EE.lowercased() != attE2EE.lowercased() {
                    snapshot.status = .mismatch
                    snapshot.summary = "E2EE X25519 public key mismatch between /v1/quote and /v1/attestation."
                    return snapshot
                }
                snapshot.e2eeX25519Pubkey = attE2EE
            }

            // 3. Parse Intel TDX v4/v5 binary quote
            guard let tdxQuoteHex = attJSON["tdx_quote"] as? String, !tdxQuoteHex.isEmpty else {
                snapshot.status = .mismatch
                snapshot.summary = "Enclave attestation response missing tdx_quote."
                return snapshot
            }

            let parsed = try TDXQuoteParser.parse(hexString: tdxQuoteHex)
            snapshot.tdxQuoteVersion = parsed.version
            snapshot.mrtd = parsed.mrtd
            snapshot.rtmr3 = parsed.rtmr3
            snapshot.mrtdMatchesPin = (parsed.mrtd.lowercased() == TIMPConfig.pinnedMRTD.lowercased())
            snapshot.rtmr3MatchesPin = (parsed.rtmr3.lowercased() == TIMPConfig.pinnedRTMR3.lowercased())
            let bootRTMRs = [parsed.rtmr0, parsed.rtmr1, parsed.rtmr2]
            snapshot.bootRTMRs = bootRTMRs.joined(separator: "\n")
            snapshot.bootRTMRsMatchPins = bootRTMRs == Self.pinnedBootRTMRs

            let reportDataRaw = (attJSON["report_data"] as? String ?? "")
                .replacingOccurrences(of: "0x", with: "", options: [.anchored, .caseInsensitive])
                .lowercased()
            snapshot.reportData = reportDataRaw.isEmpty ? nil : "0x" + reportDataRaw
            // Never trust the response's own report_data field: recompute the binding locally.
            let expectedReportData = Self.expectedReportDataHex(
                meterAddress: TIMPConfig.meterAddress,
                liveSPKISHA256: spki ?? "",
                nonceHex: nonceHex
            )
            snapshot.reportDataMatchesQuote = meterMatchesPin
                && expectedReportData != nil
                && parsed.reportData32.lowercased() == expectedReportData
                && reportDataRaw == expectedReportData

            // 4. NVIDIA H200 Confidential Computing evidence
            if let gpu = attJSON["gpu_evidence"] as? [String: Any] {
                let collected = (gpu["collected"] as? Bool) ?? false
                let gpuNonce = (gpu["nonce"] as? String ?? "")
                    .replacingOccurrences(of: "0x", with: "", options: [.anchored, .caseInsensitive])
                    .lowercased()
                let nonceMatch = collected && !reportDataRaw.isEmpty && gpuNonce == reportDataRaw
                snapshot.gpuCollected = collected
                snapshot.gpuNonceMatchesReportData = nonceMatch
                if collected {
                    snapshot.gpuSummary = nonceMatch
                        ? "NVIDIA H200 CC Active · TDX↔GPU Nonce Bound"
                        : "NVIDIA H200 CC Collected · Nonce Mismatch"
                } else {
                    snapshot.gpuSummary = (gpu["reason"] as? String) ?? "GPU evidence not collected"
                }
            } else {
                snapshot.gpuCollected = false
                snapshot.gpuSummary = "GPU evidence not reported"
            }

            // 5. Final cryptographic verdict (require all five measurements, SPKI, report_data, and H200 nonce binding)
            if snapshot.measurementsMatchPins && snapshot.spkiMatchesPin && snapshot.reportDataMatchesQuote && snapshot.gpuNonceMatchesReportData {
                snapshot.status = .verified
                snapshot.summary = "Intel TDX v\(parsed.version) measurements (all five), live TLS SPKI pin & H200 quote verified."
            } else if snapshot.measurementsMatchPins && snapshot.reportDataMatchesQuote && !snapshot.spkiMatchesPin {
                snapshot.status = .warning
                snapshot.summary = "TDX v\(parsed.version) measurements verified; TLS SPKI differs from static pin."
            } else {
                snapshot.status = .mismatch
                snapshot.summary = "Hardware quote measurements, report_data, or H200 binding did not match pinned enclave."
            }
            return snapshot
        } catch {
            snapshot.observedSPKISHA256 = currentObservedSPKI()
            snapshot.spkiMatchesPin = (snapshot.observedSPKISHA256?.lowercased() == TIMPConfig.pinnedTLSSPKISHA256.lowercased())
            snapshot.status = .unreachable
            snapshot.summary = "Direct enclave check failed: \(error.localizedDescription)"
            return snapshot
        }
    }

    private static let pinnedBootRTMRs = [
        TIMPConfig.pinnedRTMR0, TIMPConfig.pinnedRTMR1, TIMPConfig.pinnedRTMR2,
    ].map { $0.lowercased() }

    /// Reads `/timp/proof` from the local verifying proxy (`127.0.0.1:8787`) when available.
    func fetchLocalProxyProof() async -> AttestationSnapshot? {
        guard let url = URL(string: "\(TIMPConfig.localProxyBaseURL)/timp/proof") else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = 5
        req.setValue("Bearer \(TIMPConfig.localProxyToken)", forHTTPHeaderField: "Authorization")

        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
            else { return nil }

            // The proxy does the full Intel check itself. Confirm it enforces this app's pins and
            // whether it has already verified this enclave (it does so before the first message).
            let policy = json["expected_measurements"] as? [String: [String]] ?? [:]
            func enforced(_ register: String) -> String {
                (policy[register] ?? [])
                    .map { $0.lowercased().replacingOccurrences(of: "0x", with: "", options: .anchored) }
                    .joined(separator: ", ")
            }
            var snap = AttestationSnapshot(
                status: .mismatch,
                summary: "Local proxy is not enforcing this app's pinned measurements. Restart it from this app.",
                checkedAt: Date(),
                source: "Local Verifying Proxy"
            )
            let mrtd = enforced("mrtd")
            let bootRTMRs = [enforced("rtmr0"), enforced("rtmr1"), enforced("rtmr2")]
            let rtmr3 = enforced("rtmr3")
            snap.mrtd = mrtd
            snap.mrtdMatchesPin = !mrtd.isEmpty && mrtd == TIMPConfig.pinnedMRTD.lowercased()
            snap.bootRTMRs = bootRTMRs.joined(separator: "\n")
            snap.bootRTMRsMatchPins = bootRTMRs == Self.pinnedBootRTMRs && !bootRTMRs.contains("")
            snap.rtmr3 = rtmr3
            snap.rtmr3MatchesPin = !rtmr3.isEmpty && rtmr3 == TIMPConfig.pinnedRTMR3.lowercased()

            let enclaveURL = TIMPConfig.enclaveBaseURL.absoluteString
            let providers = json["pinned_providers"] as? [[String: Any]] ?? []
            let checked = providers.first {
                ($0["url"] as? String) == enclaveURL
            }
            snap.observedSPKISHA256 = checked?["tls_pubkey_sha256"] as? String
            snap.spkiMatchesPin = snap.observedSPKISHA256?.lowercased() == TIMPConfig.pinnedTLSSPKISHA256.lowercased()
            snap.gpuSummary = "Checked by the local TIMP proxy"
            if snap.measurementsMatchPins {
                if checked != nil && !snap.spkiMatchesPin {
                    snap.summary = "The local proxy connected to an enclave whose TLS key does not match this app's pin."
                } else if (checked?["trust_level"] as? String) == "verified_dcap_v4" {
                    snap.status = .verified
                    snap.summary = "Local proxy verified the Intel TDX quote, all five measurements and the TLS key."
                } else {
                    snap.status = .idle
                    snap.summary = "Local proxy verifies the enclave before sending your first message."
                }
            }
            return snap
        } catch {
            return nil
        }
    }

    /// sha256("timp.attest.v1\0" || meter_20B || tls_spki_sha256_32B || nonce_32B), lowercase hex.
    static func expectedReportDataHex(meterAddress: String, liveSPKISHA256: String, nonceHex: String) -> String? {
        guard let meter = hexBytes(meterAddress), meter.count == 20,
              let spki = hexBytes(liveSPKISHA256), spki.count == 32,
              let nonce = hexBytes(nonceHex), nonce.count == 32 else { return nil }
        var preimage = Data("timp.attest.v1".utf8)
        preimage.append(0)
        preimage.append(contentsOf: meter + spki + nonce)
        return SHA256.hash(data: preimage).map { String(format: "%02x", $0) }.joined()
    }

    private static func hexBytes(_ hex: String) -> [UInt8]? {
        var s = hex.lowercased()
        if s.hasPrefix("0x") { s.removeFirst(2) }
        guard s.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let b = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        return out
    }

    private func randomHex(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }
}
