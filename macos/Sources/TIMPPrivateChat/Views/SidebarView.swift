import SwiftUI

struct SidebarView: View {
    @ObservedObject var viewModel: AppViewModel
    @State private var copiedAddress = false
    @State private var copiedProxyURL = false
    @State private var copiedCurl = false

    private let surface = Color(red: 0.095, green: 0.105, blue: 0.13)
    private let border = Color.white.opacity(0.08)
    private let emerald = Color(red: 0.16, green: 0.80, blue: 0.52)

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                headerBrand
                teeShieldCard
                walletCard
                localProxyCard
            }
            .padding(14)
        }
        .background(Color(red: 0.065, green: 0.073, blue: 0.092))
    }

    // MARK: - Brand Header

    private var headerBrand: some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [emerald.opacity(0.28), Color.cyan.opacity(0.18)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .stroke(emerald.opacity(0.45), lineWidth: 1)
                    )
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(emerald)
            }
            .frame(width: 34, height: 34)

            VStack(alignment: .leading, spacing: 1) {
                Text("TIMP Private Chat")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(.white)
                Text("Confidential TEE Inference")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.bottom, 2)
    }

    // MARK: - Verified Hardware TEE Shield Card

    private var teeShieldCard: some View {
        Button {
            viewModel.showAttestationSheet = true
        } label: {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Image(systemName: shieldIconName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(statusColor)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("Intel TDX + H200")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.white)
                        Text(viewModel.attestation.status.label)
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(statusColor)
                    }

                    Spacer()

                    if viewModel.attestation.status == .checking {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "chevron.right")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(.secondary)
                    }
                }

                Divider().overlay(border)

                VStack(alignment: .leading, spacing: 5) {
                    attestationMiniRow(
                        label: "MRTD",
                        value: HexCodec.short(viewModel.attestation.mrtd ?? TIMPConfig.pinnedMRTD, head: 10, tail: 6),
                        ok: viewModel.attestation.mrtdMatchesPin
                    )
                    attestationMiniRow(
                        label: "TLS SPKI",
                        value: HexCodec.short(viewModel.attestation.observedSPKISHA256 ?? TIMPConfig.pinnedTLSSPKISHA256, head: 10, tail: 6),
                        ok: viewModel.attestation.spkiMatchesPin
                    )
                    attestationMiniRow(
                        label: "GPU CC",
                        value: viewModel.attestation.gpuCollected ? "H200 Bound" : "Pending",
                        ok: viewModel.attestation.gpuNonceMatchesReportData
                    )
                }

                Text("Inspect hardware quote, RTMR3 & E2EE key")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(surface)
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(statusColor.opacity(viewModel.attestation.status == .verified ? 0.35 : 0.16), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func attestationMiniRow(label: String, value: String, ok: Bool) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.white.opacity(0.9))
            Image(systemName: ok ? "checkmark.circle.fill" : "circle.dashed")
                .font(.system(size: 11))
                .foregroundStyle(ok ? emerald : .secondary)
        }
    }

    private var shieldIconName: String {
        switch viewModel.attestation.status {
        case .verified: return "checkmark.shield.fill"
        case .mismatch: return "exclamationmark.shield.fill"
        case .warning: return "shield.lefthalf.filled"
        default: return "shield.fill"
        }
    }

    private var statusColor: Color {
        switch viewModel.attestation.status {
        case .verified: return emerald
        case .checking: return .cyan
        case .warning: return .orange
        case .mismatch, .unreachable: return .red
        case .idle: return .secondary
        }
    }

    // MARK: - Base Sepolia Wallet & Channel Card

    private var walletCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("Base Sepolia Wallet", systemImage: "wallet.pass.fill")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.white)
                Spacer()
                Button {
                    Task { await viewModel.refreshWalletBalances() }
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 11, weight: .medium))
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .help("Refresh Base Sepolia balances")
            }

            if let addr = viewModel.wallet.address {
                HStack(spacing: 6) {
                    Text(HexCodec.short(addr, head: 10, tail: 8))
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.white.opacity(0.88))
                    Spacer()
                    Button {
                        viewModel.copyToPasteboard(addr)
                        copiedAddress = true
                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copiedAddress = false }
                    } label: {
                        Image(systemName: copiedAddress ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 11))
                            .foregroundStyle(copiedAddress ? emerald : .secondary)
                    }
                    .buttonStyle(.plain)
                    .help("Copy wallet address")

                    if let url = URL(string: "\(TIMPConfig.explorerBaseURL)/address/\(addr)") {
                        Link(destination: url) {
                            Image(systemName: "arrow.up.right.square")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        .help("View on Base Sepolia Basescan")
                    }
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .background(Color.black.opacity(0.28))
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            } else {
                Text("No local wallet yet (~/.typo/timp/wallet.key)")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }

            // Balances Grid
            VStack(spacing: 7) {
                balanceRow(title: "Wallet ETH", value: "\(viewModel.wallet.ethBalanceFormatted) ETH")
                balanceRow(title: "Wallet USDC", value: "\(viewModel.wallet.usdcFormatted) USDC")
                balanceRow(
                    title: "Active Channel",
                    value: "\(viewModel.wallet.channelFormatted) USDC",
                    accent: viewModel.wallet.activeChannelRemainingMicro > 0 ? emerald : nil,
                    subtitle: viewModel.wallet.activeChannelTTLSeconds > 0
                        ? formatTTL(viewModel.wallet.activeChannelTTLSeconds)
                        : nil
                )
                balanceRow(
                    title: "Withdrawable Credit",
                    value: "\(viewModel.wallet.creditFormatted) USDC"
                )
            }

            if let banner = viewModel.walletBanner {
                Text(banner.text)
                    .font(.system(size: 11))
                    .foregroundStyle(banner.isError ? Color.red.opacity(0.95) : emerald)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background((banner.isError ? Color.red : emerald).opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            }

            // Action Buttons
            VStack(spacing: 7) {
                Button {
                    Task { await viewModel.dripFaucet() }
                } label: {
                    HStack {
                        Image(systemName: "drop.fill")
                        Text("Drip Faucet (Free Testnet)")
                    }
                    .font(.system(size: 12, weight: .medium))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                }
                .buttonStyle(.bordered)
                .tint(.cyan)
                .disabled(viewModel.isWalletBusy)

                HStack(spacing: 7) {
                    Button {
                        viewModel.showDepositSheet = true
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.down.circle.fill")
                            Text("Deposit")
                        }
                        .font(.system(size: 12, weight: .medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(emerald)
                    .disabled(viewModel.isWalletBusy)

                    Button {
                        Task { await viewModel.withdrawCredit() }
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.up.circle")
                            Text("Withdraw")
                        }
                        .font(.system(size: 12, weight: .medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 6)
                    }
                    .buttonStyle(.bordered)
                    .disabled(viewModel.isWalletBusy)
                }
            }
        }
        .padding(12)
        .background(surface)
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private func balanceRow(title: String, value: String, accent: Color? = nil, subtitle: String? = nil) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                if let subtitle {
                    Text(subtitle)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary.opacity(0.8))
                }
            }
            Spacer()
            Text(value)
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .foregroundStyle(accent ?? .white.opacity(0.92))
        }
    }

    // MARK: - Local Verifying Proxy Card

    private var localProxyCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Local OpenAI Proxy")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(.white)
                    HStack(spacing: 5) {
                        Circle()
                            .fill(proxyDotColor)
                            .frame(width: 7, height: 7)
                        Text(viewModel.proxyState.label)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { viewModel.proxyState.isRunning || viewModel.proxyState == .starting },
                    set: { enabled in
                        Task { await viewModel.setProxyEnabled(enabled) }
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .tint(emerald)
            }

            HStack(spacing: 6) {
                Text(TIMPConfig.localProxyOpenAIBaseURL)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.white.opacity(0.85))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Button {
                    viewModel.copyToPasteboard(TIMPConfig.localProxyOpenAIBaseURL)
                    copiedProxyURL = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copiedProxyURL = false }
                } label: {
                    Image(systemName: copiedProxyURL ? "checkmark" : "doc.on.doc")
                        .font(.system(size: 11))
                        .foregroundStyle(copiedProxyURL ? emerald : .secondary)
                }
                .buttonStyle(.plain)
                .help("Copy OpenAI base URL")
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .background(Color.black.opacity(0.28))
            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))

            if case .error(let msg) = viewModel.proxyState {
                Text(msg)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.red.opacity(0.9))
                    .fixedSize(horizontal: false, vertical: true)
            }

            Button {
                let snippet = """
                curl \(TIMPConfig.localProxyOpenAIBaseURL)/chat/completions \\
                  -H "Authorization: Bearer \(TIMPConfig.localProxyToken)" \\
                  -H "Content-Type: application/json" \\
                  -d '{"model":"\(viewModel.attestation.modelId)","messages":[{"role":"user","content":"Hello from private TEE!"}]}'
                """
                viewModel.copyToPasteboard(snippet)
                copiedCurl = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { copiedCurl = false }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: copiedCurl ? "checkmark" : "terminal")
                    Text(copiedCurl ? "Copied curl example" : "Copy curl Example")
                }
                .font(.system(size: 11, weight: .medium))
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
        .padding(12)
        .background(surface)
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var proxyDotColor: Color {
        switch viewModel.proxyState {
        case .running: return emerald
        case .starting: return .orange
        case .error: return .red
        case .stopped: return .gray
        }
    }

    private func formatTTL(_ seconds: Int) -> String {
        if seconds <= 0 { return "Expired" }
        let h = seconds / 3600
        let m = (seconds % 3600) / 60
        if h > 0 { return "\(h)h \(m)m left" }
        return "\(m)m left"
    }
}
