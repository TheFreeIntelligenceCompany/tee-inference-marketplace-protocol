import AppKit
import Foundation
import SwiftUI

@MainActor
final class AppViewModel: ObservableObject {
    @Published var attestation = AttestationSnapshot()
    @Published var wallet = WalletSnapshot()
    @Published var proxyState: ProxyRunState = .stopped
    @Published var messages: [ChatMessage] = []
    @Published var draftPrompt: String = ""
    @Published var isSending: Bool = false
    @Published var isWalletBusy: Bool = false
    @Published var walletBanner: (text: String, isError: Bool)?

    @Published var showAttestationSheet: Bool = false
    @Published var showDepositSheet: Bool = false

    private let attestationClient = AttestationClient()
    private let rpc = BaseSepoliaRPC()
    private let backend = TimpBackendManager()

    init() {
        loadChatHistory()
        wallet.address = backend.readWalletAddress()
    }

    func bootstrap() async {
        // Run attestation, wallet discovery, and proxy probe in parallel
        async let attTask: Void = verifyEnclave()
        async let proxyTask: Void = refreshProxyState()
        async let walletTask: Void = initializeAndRefreshWallet()
        _ = await (attTask, proxyTask, walletTask)
    }

    func shutdown() {
        backend.stopManagedProxy()
    }

    // MARK: - Hardware Attestation

    func verifyEnclave() async {
        attestation.status = .checking
        attestation.summary = "Checking live TLS SPKI pin & Intel TDX + H200 quote…"

        let direct = await attestationClient.verifyDirect()
        if direct.status == .verified || direct.status == .warning || direct.status == .mismatch {
            attestation = direct
            return
        }

        // If direct fetch couldn't reach enclave (e.g. corporate firewall), try local verifying proxy proof
        if let proxyProof = await attestationClient.fetchLocalProxyProof() {
            attestation = proxyProof
            return
        }

        attestation = direct
    }

    // MARK: - Wallet & Base Sepolia Balances

    func initializeAndRefreshWallet() async {
        if wallet.address == nil {
            let initRes = await backend.ensureWalletExists()
            if let addr = initRes.address {
                wallet.address = addr
            } else if let err = initRes.error {
                wallet.statusMessage = err
            }
        }
        await refreshWalletBalances()
    }

    func refreshWalletBalances() async {
        if wallet.address == nil {
            wallet.address = backend.readWalletAddress()
        }

        // 1. Direct Base Sepolia JSON-RPC read (zero dependencies)
        if let addr = wallet.address {
            do {
                let onchain = try await rpc.fetchBalances(for: addr)
                wallet.ethBalanceWei = onchain.ethWeiHex
                wallet.ethBalanceFormatted = onchain.ethFormatted
                wallet.usdcBalanceMicro = onchain.usdcMicro
                wallet.withdrawableCreditMicro = onchain.creditMicro
                wallet.lastUpdated = Date()
            } catch {
                wallet.statusMessage = "RPC read failed: \(error.localizedDescription)"
            }
        }

        // 2. Active channels from local proxy (fast) or CLI status
        let proxyStatus = await backend.fetchProxyStatus()
        let status = proxyStatus != nil ? proxyStatus : await backend.fetchCLIStatus()
        if let status {
            if let addr = status.buyerAddress, !addr.isEmpty {
                wallet.address = addr
            }
            if let usdc = status.usdcBalanceMicro {
                wallet.usdcBalanceMicro = usdc
            }
            wallet.activeChannelRemainingMicro = status.totalRemainingMicro
            wallet.activeChannels = status.activeChannels
            if let primary = status.activeChannels.first {
                wallet.activeChannelDepositMicro = primary.depositMicroUSDC
                wallet.activeChannelTTLSeconds = primary.secondsRemaining
            } else {
                wallet.activeChannelDepositMicro = 0
                wallet.activeChannelTTLSeconds = 0
            }
            wallet.lastUpdated = Date()
        }
    }

    func dripFaucet() async {
        isWalletBusy = true
        walletBanner = ("Requesting Base Sepolia starter ETH + USDC…", false)
        defer { isWalletBusy = false }

        if wallet.address == nil {
            let res = await backend.ensureWalletExists()
            wallet.address = res.address
        }
        guard let addr = wallet.address else {
            walletBanner = ("No wallet address available. Install TIMP runtime first.", true)
            return
        }

        let res = await rpc.dripFaucet(address: addr)
        walletBanner = (res.message, !res.ok)
        if res.ok {
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            await refreshWalletBalances()
        }
    }

    func depositUSDC(amount: Double) async {
        isWalletBusy = true
        walletBanner = ("Opening Base Mainnet channel for \(String(format: "%.2f", amount)) USDC…", false)
        defer { isWalletBusy = false }

        let res = await backend.depositToChannel(usdcAmount: amount, model: attestation.modelId)
        walletBanner = (res.message, !res.ok)
        await refreshWalletBalances()
    }

    func withdrawCredit() async {
        isWalletBusy = true
        walletBanner = ("Closing expired channels & withdrawing credit…", false)
        defer { isWalletBusy = false }

        let res = await backend.withdrawAndReclaim()
        walletBanner = (res.message, !res.ok)
        await refreshWalletBalances()
    }

    // MARK: - Local Proxy Toggle (127.0.0.1:8787)

    func refreshProxyState() async {
        let healthy = await backend.isProxyHealthy()
        if healthy {
            proxyState = .running(external: !backend.hasManagedProxyRunning())
        } else if proxyState != .starting {
            proxyState = .stopped
        }
    }

    func setProxyEnabled(_ enabled: Bool) async {
        if enabled {
            if proxyState.isRunning { return }
            proxyState = .starting
            let res = await backend.startProxy()
            if res.ok {
                proxyState = .running(external: !backend.hasManagedProxyRunning())
                await refreshWalletBalances()
                if attestation.status != .verified {
                    await verifyEnclave()
                }
            } else {
                proxyState = .error(res.message)
            }
        } else {
            backend.stopManagedProxy()
            let stillUp = await backend.isProxyHealthy()
            if stillUp {
                proxyState = .running(external: true)
            } else {
                proxyState = .stopped
            }
        }
    }

    // MARK: - Private Encrypted Chat

    func sendPrompt(_ overrideText: String? = nil) async {
        let raw = (overrideText ?? draftPrompt).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, !isSending else { return }

        if overrideText == nil {
            draftPrompt = ""
        }

        let userMsg = ChatMessage(
            role: .user,
            content: raw,
            meta: ChatTurnMeta(encryptedToTEE: true)
        )
        messages.append(userMsg)
        saveChatHistory()

        isSending = true
        let start = Date()
        defer { isSending = false }

        do {
            if !proxyState.isRunning {
                proxyState = .starting
            }
            let reply = try await backend.sendChatCompletion(
                history: messages,
                model: attestation.modelId
            )
            await refreshProxyState()

            let elapsedMs = Int(Date().timeIntervalSince(start) * 1000)
            let assistantMsg = ChatMessage(
                role: .assistant,
                content: reply.content,
                reasoning: reply.reasoning,
                meta: ChatTurnMeta(
                    promptTokens: reply.promptTokens,
                    completionTokens: reply.completionTokens,
                    totalTokens: reply.totalTokens,
                    costMicroUSDC: reply.costMicroUSDC,
                    latencyMs: elapsedMs,
                    encryptedToTEE: true,
                    model: reply.model
                )
            )
            messages.append(assistantMsg)
            saveChatHistory()
            await refreshWalletBalances()
        } catch {
            await refreshProxyState()
            let errMsg = ChatMessage(
                role: .system,
                content: "Encrypted inference error: \(error.localizedDescription)",
                meta: ChatTurnMeta(encryptedToTEE: false)
            )
            messages.append(errMsg)
        }
    }

    func clearChat() {
        messages.removeAll()
        saveChatHistory()
    }

    // MARK: - Local Persistence & Clipboard

    private func loadChatHistory() {
        guard let data = try? Data(contentsOf: TIMPConfig.chatHistoryFile),
              let decoded = try? JSONDecoder().decode([ChatMessage].self, from: data)
        else { return }
        messages = decoded
    }

    private func saveChatHistory() {
        let fm = FileManager.default
        try? fm.createDirectory(at: TIMPConfig.appSupportDir, withIntermediateDirectories: true)
        let recent = Array(messages.suffix(80))
        if let data = try? JSONEncoder().encode(recent) {
            try? data.write(to: TIMPConfig.chatHistoryFile, options: .atomic)
        }
    }

    func copyToPasteboard(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
    }
}
