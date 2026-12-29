import Foundation

enum TIMPConfig {
    // Base Mainnet
    static let chainId: Int = 8453
    static let chainName = "Base"
    static let rpcURL = URL(string: "https://mainnet.base.org")!
    static let explorerBaseURL = "https://basescan.org"
    static let usdcAddress = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    static let deliveryChannelAddress = "0x6da15Ff27118f7504641DaB20c2100C32E529963"

    // Live Phala Intel TDX + NVIDIA H200 Enclave
    static let enclaveBaseURL = URL(string: "https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network")!
    static let defaultModel = "Jaython/Qwen4-35B-A3B-FP8-Uncensored"
    static let pinnedMRTD = "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97"
    // The meter and TLS keys change at every enclave start, so only the measurements are pinned.
    // Filled in by protocol/scripts/apply_mainnet_pins.py. An empty pin never matches.
    static let pinnedRTMR0 = ""
    static let pinnedRTMR1 = ""
    static let pinnedRTMR2 = ""
    static let pinnedRTMR3 = ""

    // Local Verifying Proxy
    static let localProxyHost = "127.0.0.1"
    static let localProxyPort = 8787
    /// New at every launch, so only this app and whoever it copies the value to can use its proxy.
    static let localProxyToken: String = {
        var rng = SystemRandomNumberGenerator()
        return (0..<4).map { _ in String(format: "%016llx", rng.next() as UInt64) }.joined()
    }()
    static var localProxyBaseURL: String { "http://\(localProxyHost):\(localProxyPort)" }
    static var localProxyOpenAIBaseURL: String { "\(localProxyBaseURL)/v1" }

    // Local Wallet Paths (compatible with timp-demo / Typo)
    static var walletDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".typo/timp", isDirectory: true)
    }
    static var walletKeyFile: URL { walletDir.appendingPathComponent("wallet.key") }
    static var walletAddrFile: URL { walletDir.appendingPathComponent("wallet.addr") }

    // App Support directory for strictly local chat history
    static var appSupportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("TIMPPrivateChat", isDirectory: true)
    }
    static var chatHistoryFile: URL { appSupportDir.appendingPathComponent("chat_history.json") }
}
