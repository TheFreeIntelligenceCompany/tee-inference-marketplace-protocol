import Foundation

struct OnChainBalances: Equatable {
    let ethWeiHex: String
    let ethFormatted: String
    let usdcMicro: UInt64
    let creditMicro: UInt64
}

struct FaucetDripResult: Equatable {
    let ok: Bool
    let status: String
    let message: String
}

/// Zero-dependency Base Sepolia JSON-RPC & Testnet Faucet client.
final class BaseSepoliaRPC: @unchecked Sendable {
    private let session: URLSession

    init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 12
        cfg.timeoutIntervalForResource = 35
        self.session = URLSession(configuration: cfg)
    }

    func fetchBalances(for address: String) async throws -> OnChainBalances {
        let padded = padAddress32(address)
        // balanceOf(address) = 0x70a08231
        // credit(address)    = 0xd5d44d80
        async let ethHex = rpcCall(method: "eth_getBalance", params: [address, "latest"])
        async let usdcHex = rpcCall(
            method: "eth_call",
            params: [["to": TIMPConfig.usdcAddress, "data": "0x70a08231" + padded], "latest"]
        )
        async let creditHex = rpcCall(
            method: "eth_call",
            params: [["to": TIMPConfig.deliveryChannelAddress, "data": "0xd5d44d80" + padded], "latest"]
        )

        let ethResult = try await ethHex
        let usdcResult = try await usdcHex
        let creditResult = try await creditHex

        return OnChainBalances(
            ethWeiHex: ethResult,
            ethFormatted: formatWeiHexToETH(ethResult),
            usdcMicro: parseUInt64Hex(usdcResult),
            creditMicro: parseUInt64Hex(creditResult)
        )
    }

    func dripFaucet(address: String) async -> FaucetDripResult {
        var req = URLRequest(url: TIMPConfig.faucetURL)
        req.httpMethod = "POST"
        req.timeoutInterval = 45
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try? JSONSerialization.data(withJSONObject: ["address": address])

        do {
            let (data, resp) = try await session.data(for: req)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            let json = (try? JSONSerialization.jsonObject(with: data) as? [String: Any]) ?? [:]
            let status = (json["status"] as? String) ?? (code >= 200 && code < 300 ? "funded" : "error")
            let rawText = String(data: data, encoding: .utf8) ?? ""

            if status == "funded" || status == "already_funded" {
                let msg = (json["message"] as? String)
                    ?? (status == "already_funded"
                        ? "Wallet already has starter testnet ETH & USDC."
                        : "Sent Base Sepolia starter ETH + USDC to wallet!")
                return FaucetDripResult(ok: true, status: status, message: msg)
            }
            let errMsg = (json["error"] as? String)
                ?? (json["message"] as? String)
                ?? "Faucet returned HTTP \(code): \(rawText.prefix(160))"
            return FaucetDripResult(ok: false, status: status, message: errMsg)
        } catch {
            return FaucetDripResult(ok: false, status: "network_error", message: error.localizedDescription)
        }
    }

    private func rpcCall(method: String, params: [Any]) async throws -> String {
        var req = URLRequest(url: TIMPConfig.rpcURL)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let body: [String: Any] = [
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        ]
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, resp) = try await session.data(for: req)
        guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            let code = (resp as? HTTPURLResponse)?.statusCode ?? -1
            throw NSError(domain: "BaseSepoliaRPC", code: code, userInfo: [
                NSLocalizedDescriptionKey: "Base Sepolia RPC returned HTTP \(code)"
            ])
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw NSError(domain: "BaseSepoliaRPC", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Invalid JSON-RPC response"
            ])
        }
        if let err = json["error"] as? [String: Any], let msg = err["message"] as? String {
            throw NSError(domain: "BaseSepoliaRPC", code: -2, userInfo: [
                NSLocalizedDescriptionKey: "RPC error: \(msg)"
            ])
        }
        return (json["result"] as? String) ?? "0x0"
    }

    private func padAddress32(_ address: String) -> String {
        var clean = address.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasPrefix("0x") || clean.hasPrefix("0X") {
            clean = String(clean.dropFirst(2))
        }
        let lower = clean.lowercased()
        if lower.count >= 64 { return String(lower.suffix(64)) }
        return String(repeating: "0", count: 64 - lower.count) + lower
    }

    private func parseUInt64Hex(_ hex: String) -> UInt64 {
        var clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasPrefix("0x") || clean.hasPrefix("0X") {
            clean = String(clean.dropFirst(2))
        }
        clean = clean.drop(while: { $0 == "0" }).description
        if clean.isEmpty { return 0 }
        if clean.count > 16 {
            return UInt64(clean.suffix(16), radix: 16) ?? 0
        }
        return UInt64(clean, radix: 16) ?? 0
    }

    private func formatWeiHexToETH(_ hex: String) -> String {
        var clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasPrefix("0x") || clean.hasPrefix("0X") {
            clean = String(clean.dropFirst(2))
        }
        clean = clean.drop(while: { $0 == "0" }).description
        if clean.isEmpty { return "0.0000" }
        // Parse arbitrary hex into Decimal for accurate wei -> ETH display
        var wei = Decimal(0)
        let sixteen = Decimal(16)
        for ch in clean {
            guard let digit = Int(String(ch), radix: 16) else { continue }
            wei = wei * sixteen + Decimal(digit)
        }
        let eth = NSDecimalNumber(decimal: wei).doubleValue / 1e18
        if eth == 0 { return "0.0000" }
        if eth < 0.0001 { return String(format: "%.6f", eth) }
        return String(format: "%.4f", eth)
    }
}
