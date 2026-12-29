import Foundation

enum VerificationStatus: String, Equatable {
    case idle
    case checking
    case verified
    case mismatch
    case unreachable

    var label: String {
        switch self {
        case .idle: return "Not Verified"
        case .checking: return "Verifying TEE…"
        case .verified: return "Hardware Verified"
        case .mismatch: return "Mismatch"
        case .unreachable: return "Unreachable"
        }
    }
}

struct AttestationSnapshot: Equatable {
    var status: VerificationStatus = .idle
    var summary: String = "Turn on the local proxy: it verifies the enclave before your first message."
    var checkedAt: Date?

    // The measurements that the local proxy enforces
    var mrtd: String?
    var mrtdMatchesPin: Bool = false
    var rtmr3: String?
    var rtmr3MatchesPin: Bool = false
    var bootRTMRs: String?
    var bootRTMRsMatchPins: Bool = false
    var measurementsMatchPins: Bool { mrtdMatchesPin && bootRTMRsMatchPins && rtmr3MatchesPin }
    var tlsKeySHA256: String?
}

struct ActiveChannelInfo: Identifiable, Equatable, Codable {
    var id: String { channelId }
    let channelId: String
    let model: String
    let depositMicroUSDC: UInt64
    let remainingMicroUSDC: UInt64
    let secondsRemaining: Int
    let providerURL: String
}

struct WalletSnapshot: Equatable {
    var address: String?
    var ethBalanceWei: String = "0"
    var ethBalanceFormatted: String = "0.0000"
    var usdcBalanceMicro: UInt64 = 0
    var activeChannelRemainingMicro: UInt64 = 0
    var activeChannelDepositMicro: UInt64 = 0
    var activeChannelTTLSeconds: Int = 0
    var withdrawableCreditMicro: UInt64 = 0
    var activeChannels: [ActiveChannelInfo] = []
    var lastUpdated: Date?
    var statusMessage: String?

    var usdcFormatted: String { Self.formatMicroUSDC(usdcBalanceMicro, decimals: 4) }
    var channelFormatted: String { Self.formatMicroUSDC(activeChannelRemainingMicro, decimals: 4) }
    var creditFormatted: String { Self.formatMicroUSDC(withdrawableCreditMicro, decimals: 4) }

    static func formatMicroUSDC(_ micro: UInt64, decimals: Int = 4) -> String {
        let value = Double(micro) / 1_000_000.0
        return String(format: "%.\(decimals)f", value)
    }
}

enum ProxyRunState: Equatable {
    case stopped
    case starting
    case running
    case error(String)

    var isRunning: Bool { self == .running }

    var label: String {
        switch self {
        case .stopped: return "Stopped"
        case .starting: return "Starting…"
        case .running: return "Running"
        case .error: return "Error"
        }
    }
}

struct ChatTurnMeta: Codable, Equatable {
    var promptTokens: Int?
    var completionTokens: Int?
    var totalTokens: Int?
    var costMicroUSDC: Int?
    var latencyMs: Int?
    var encryptedToTEE: Bool
    var model: String?
}

struct ChatMessage: Identifiable, Codable, Equatable {
    enum Role: String, Codable {
        case user
        case assistant
        case system
    }

    let id: UUID
    let role: Role
    var content: String
    var reasoning: String?
    let timestamp: Date
    var meta: ChatTurnMeta?

    init(
        id: UUID = UUID(),
        role: Role,
        content: String,
        reasoning: String? = nil,
        timestamp: Date = Date(),
        meta: ChatTurnMeta? = nil
    ) {
        self.id = id
        self.role = role
        self.content = content
        self.reasoning = reasoning
        self.timestamp = timestamp
        self.meta = meta
    }
}

enum HexCodec {
    static func decode(_ hex: String) -> Data? {
        var clean = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.hasPrefix("0x") || clean.hasPrefix("0X") {
            clean = String(clean.dropFirst(2))
        }
        guard clean.count % 2 == 0 else { return nil }
        var data = Data(capacity: clean.count / 2)
        var idx = clean.startIndex
        while idx < clean.endIndex {
            let next = clean.index(idx, offsetBy: 2)
            guard let byte = UInt8(clean[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }

    static func encode(_ data: Data, prefix: Bool = false) -> String {
        let hex = data.map { String(format: "%02x", $0) }.joined()
        return prefix ? "0x" + hex : hex
    }

    static func short(_ value: String?, head: Int = 10, tail: Int = 6) -> String {
        guard let value, !value.isEmpty else { return "—" }
        if value.count <= head + tail + 1 { return value }
        return "\(value.prefix(head))…\(value.suffix(tail))"
    }
}
